use indicatif::{ProgressBar, ProgressStyle};
use lpm_registry::{TarballBodyError, TarballBodyRetry};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::task::AbortOnDropHandle;
use tracing::Instrument as _;

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadyClass {
    Large,
    Ordinary,
}

impl ReadyClass {
    fn for_unpacked_size(size: Option<std::num::NonZeroU64>) -> Self {
        if size.is_some_and(|size| size.get() >= STREAMING_V2_ROLLING_MIN_BYTES) {
            Self::Large
        } else {
            Self::Ordinary
        }
    }
}

type LptReply = tokio::sync::oneshot::Sender<tokio::sync::OwnedSemaphorePermit>;

/// Largest-first (LPT) priority admission queue over the extract permit
/// semaphore. Larger packages jump ahead of tiny queued tarballs to minimize
/// tail makespan, while equal sizes preserve FIFO ticket order and cancelled
/// waiters clean up their entry without losing permits.
struct LptExtractState {
    waiters: std::collections::BTreeMap<(std::cmp::Reverse<u64>, u64), LptReply>,
    next_ticket: u64,
    running: bool,
}

pub(super) struct LptExtractAdmission {
    semaphore: Arc<tokio::sync::Semaphore>,
    contention: Arc<ExtractContention>,
    state: std::sync::Mutex<LptExtractState>,
    changed: tokio::sync::Notify,
}

impl LptExtractAdmission {
    fn new(semaphore: Arc<tokio::sync::Semaphore>, contention: Arc<ExtractContention>) -> Self {
        Self {
            semaphore,
            contention,
            state: std::sync::Mutex::new(LptExtractState {
                waiters: std::collections::BTreeMap::new(),
                next_ticket: 0,
                running: false,
            }),
            changed: tokio::sync::Notify::new(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, LptExtractState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "ready_file_admission",
        skip_all
    )]
    async fn acquire(
        self: &Arc<Self>,
        priority_bytes: u64,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, LpmError> {
        let (receiver, mut ticket, dispatcher) = {
            let mut state = self.state();
            if !state.running && state.waiters.is_empty() {
                match self.semaphore.clone().try_acquire_owned() {
                    Ok(permit) => return Ok(permit),
                    Err(tokio::sync::TryAcquireError::NoPermits) => {}
                    Err(tokio::sync::TryAcquireError::Closed) => {
                        return Err(LpmError::Internal(
                            "fetch extract limiter closed unexpectedly".into(),
                        ));
                    }
                }
            }
            let id = state.next_ticket;
            state.next_ticket = id.checked_add(1).ok_or_else(|| {
                LpmError::Internal("fetch extract limiter ticket overflow".into())
            })?;
            let key = (std::cmp::Reverse(priority_bytes), id);
            let (sender, receiver) = tokio::sync::oneshot::channel();
            state.waiters.insert(key, sender);
            let dispatcher = if state.running {
                None
            } else {
                state.running = true;
                Some(LptExtractDispatcher {
                    admission: Arc::clone(self),
                    armed: true,
                })
            };
            (
                receiver,
                LptTicket {
                    admission: Arc::clone(self),
                    key: Some(key),
                },
                dispatcher,
            )
        };
        if let Some(dispatcher) = dispatcher {
            tokio::spawn(dispatcher.run());
        }
        let _waiting = self.contention.waiting();
        self.changed.notify_one();
        let permit = receiver
            .await
            .map_err(|_| LpmError::Internal("fetch extract limiter closed unexpectedly".into()))?;
        ticket.key = None;
        Ok(permit)
    }
}

struct LptTicket {
    admission: Arc<LptExtractAdmission>,
    key: Option<(std::cmp::Reverse<u64>, u64)>,
}

impl Drop for LptTicket {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            let sender = self.admission.state().waiters.remove(&key);
            drop(sender);
            self.admission.changed.notify_one();
        }
    }
}

struct LptExtractDispatcher {
    admission: Arc<LptExtractAdmission>,
    armed: bool,
}

impl LptExtractDispatcher {
    async fn run(mut self) {
        loop {
            let acquire = self.admission.semaphore.clone().acquire_owned();
            tokio::pin!(acquire);
            let permit = loop {
                let changed = self.admission.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let mut state = self.admission.state();
                    if state.waiters.is_empty() {
                        state.running = false;
                        self.armed = false;
                        self.admission.changed.notify_waiters();
                        return;
                    }
                }
                tokio::select! {
                    biased;
                    result = &mut acquire => break result,
                    () = &mut changed => {}
                }
            };
            let Ok(mut permit) = permit else {
                return;
            };
            loop {
                let next = self
                    .admission
                    .state()
                    .waiters
                    .pop_first()
                    .map(|(_, reply)| reply);
                let Some(reply) = next else {
                    break;
                };
                match reply.send(permit) {
                    Ok(()) => break,
                    Err(returned) => permit = returned,
                }
            }
        }
    }
}

impl Drop for LptExtractDispatcher {
    fn drop(&mut self) {
        if self.armed {
            let waiters = {
                let mut state = self.admission.state();
                state.running = false;
                std::mem::take(&mut state.waiters)
            };
            drop(waiters);
            self.admission.changed.notify_waiters();
        }
    }
}

pub(super) type FetchLock = Arc<AsyncMutex<()>>;
pub(super) type FetchExtractLimiter = Option<Arc<FetchExtractCapacity>>;

pub(super) struct FetchExtractCapacity {
    semaphore: Arc<tokio::sync::Semaphore>,
    permits: usize,
    /// Bounds how many `AdaptiveDownloadedTarball::InMemory` downloads may
    /// queue waiting for an extract permit so 48 concurrent downloads never
    /// overflow the in-memory tarball budget and spill to `TMPDIR`.
    ready_in_memory_extract_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent post-extract `run_inline_project_link` calls so
    /// releasing `extract_permit` early cannot saturate Tokio's blocking pool
    /// when APFS/Btrfs `VolumePopulatePermit` is contended.
    inline_link_slots: Arc<tokio::sync::Semaphore>,
    ready_files: Option<Arc<LptExtractAdmission>>,
    contention: Arc<ExtractContention>,
    #[cfg(test)]
    worker_gate: Option<Arc<super::test_support::BlockingExtractGate>>,
}

/// Ordinary extracts waiting for a permit. A large stream's supplemental
/// permits reserve capacity for its own decoder and writers, which mostly wait
/// on the network, so the stream takes none while an ordinary extract waits,
/// gives back the ones it holds as soon as one starts waiting, and takes them
/// again once none does.
#[derive(Default)]
pub(super) struct ExtractContention {
    waiting: std::sync::atomic::AtomicUsize,
    started: tokio::sync::Notify,
    cleared: tokio::sync::Notify,
}

/// Registers one ordinary extract as waiting until dropped.
pub(super) struct WaitingExtract(Arc<ExtractContention>);

impl ExtractContention {
    pub(super) fn waiting(self: &Arc<Self>) -> WaitingExtract {
        if self
            .waiting
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            == 0
        {
            self.started.notify_waiters();
        }
        WaitingExtract(Arc::clone(self))
    }

    pub(super) fn is_contended(&self) -> bool {
        self.waiting.load(std::sync::atomic::Ordering::Acquire) > 0
    }

    /// Resolves once an ordinary extract is waiting, at once if one already is.
    async fn contended(&self) {
        let started = self.started.notified();
        tokio::pin!(started);
        started.as_mut().enable();
        if !self.is_contended() {
            started.await;
        }
    }

    /// Resolves once no ordinary extract is waiting, at once if none is.
    async fn cleared(&self) {
        let cleared = self.cleared.notified();
        tokio::pin!(cleared);
        cleared.as_mut().enable();
        if self.is_contended() {
            cleared.await;
        }
    }
}

impl Drop for WaitingExtract {
    fn drop(&mut self) {
        if self
            .0
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.0.cleared.notify_waiters();
        }
    }
}

impl FetchExtractCapacity {
    fn new(permits: usize) -> Self {
        Self::with_semaphore(Arc::new(tokio::sync::Semaphore::new(permits)), permits)
    }

    fn with_semaphore(semaphore: Arc<tokio::sync::Semaphore>, permits: usize) -> Self {
        let contention = Arc::new(ExtractContention::default());
        let ready_files =
            (std::env::var("LPM_INTERNAL_READY_FILE_ADMISSION").as_deref() != Ok("0")).then(|| {
                Arc::new(LptExtractAdmission::new(
                    Arc::clone(&semaphore),
                    Arc::clone(&contention),
                ))
            });
        let ready_in_memory_extract_slots = Arc::new(tokio::sync::Semaphore::new(
            permits.saturating_mul(2).max(2),
        ));
        #[cfg(target_os = "macos")]
        let inline_link_slots = Arc::new(tokio::sync::Semaphore::new(permits.clamp(1, 2)));
        #[cfg(not(target_os = "macos"))]
        let inline_link_slots = Arc::new(tokio::sync::Semaphore::new(permits.clamp(2, 4)));
        Self {
            semaphore,
            permits,
            ready_in_memory_extract_slots,
            inline_link_slots,
            ready_files,
            contention,
            #[cfg(test)]
            worker_gate: None,
        }
    }

    /// Capacity whose ready files always queue through the LPT priority queue,
    /// whatever `LPM_INTERNAL_READY_FILE_ADMISSION` says.
    #[cfg(test)]
    fn with_ready_file_admission(permits: usize) -> Self {
        let mut capacity = Self::new(permits);
        capacity.ready_files = Some(Arc::new(LptExtractAdmission::new(
            Arc::clone(&capacity.semaphore),
            Arc::clone(&capacity.contention),
        )));
        capacity
    }

    #[cfg(test)]
    pub(super) fn with_worker_gate(
        permits: usize,
        gate: Arc<super::test_support::BlockingExtractGate>,
    ) -> Self {
        let mut capacity = Self::new(permits);
        capacity.ready_files = Some(Arc::new(LptExtractAdmission::new(
            Arc::clone(&capacity.semaphore),
            Arc::clone(&capacity.contention),
        )));
        capacity.worker_gate = Some(gate);
        capacity
    }

    #[cfg(test)]
    pub(super) fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

pub(super) const DEFAULT_V2_STREAMING_CONCURRENCY: usize = 2;
pub(super) const STREAMING_V2_ROLLING_MIN_BYTES: u64 = 32 * 1024 * 1024;

pub(super) struct V2StreamingSlotGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

pub(super) struct V2StreamingLane {
    slots: Arc<Semaphore>,
    capacity: usize,
    claims: std::sync::atomic::AtomicUsize,
}

impl Default for V2StreamingLane {
    fn default() -> Self {
        const ONE_GIB: u64 = 1024 * 1024 * 1024;
        // Allow 2 concurrent direct-streaming slots on >1 GiB hosts so both
        // `next` and `@next/swc` stream directly without allocating a ~96 MiB
        // `SystemBuffer` mmap on 4-vCPU runners.
        let slots = if lpm_common::resources::effective_memory_limit_bytes()
            .is_some_and(|bytes| bytes <= ONE_GIB)
        {
            1
        } else {
            DEFAULT_V2_STREAMING_CONCURRENCY
        };
        Self::with_slots(slots)
    }
}

impl V2StreamingLane {
    pub(super) fn with_slots(slots: usize) -> Self {
        let capacity = slots.max(1);
        Self {
            slots: Arc::new(Semaphore::new(capacity)),
            capacity,
            claims: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    /// Minimum unpacked size for rolling (non-reserved) streaming claims.
    /// On 4-vCPU hosts (`capacity == 1`), reserve the single streaming slot
    /// for `>= 64 MiB` packages (e.g. `next`) so mid-sized 32–63 MiB packages
    /// don't steal the slot and serialize the critical path.
    pub(super) fn rolling_min_bytes(&self) -> u64 {
        if self.capacity <= 1 {
            LARGE_V2_STREAMING_OBJECT_BYTES
        } else {
            STREAMING_V2_ROLLING_MIN_BYTES
        }
    }

    pub(super) fn try_claim(&self) -> Option<V2StreamingSlotGuard> {
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        self.claims
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(V2StreamingSlotGuard { _permit: permit })
    }

    #[cfg(test)]
    pub(super) fn claims_count(&self) -> usize {
        self.claims.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn claim_all_for_test(&self) -> Vec<V2StreamingSlotGuard> {
        let mut guards = Vec::new();
        while let Some(guard) = self.try_claim() {
            guards.push(guard);
        }
        guards
    }
}

pub(super) enum V2StreamingEligibility<'a> {
    Disabled,
    CriticalCandidate(&'a V2StreamingLane),
}

/// How many of a target's fetch tasks may be alive at once: every download
/// slot busy with one more task queued behind it, and every extraction slot
/// busy, without a task per package waiting in memory.
fn authoritative_fetch_task_limit(
    download_concurrency: usize,
    extract_permits: Option<usize>,
) -> usize {
    download_concurrency
        .saturating_mul(2)
        .saturating_add(extract_permits.unwrap_or(0))
        .max(DEFAULT_V2_STREAMING_CONCURRENCY)
}

/// Where a streamed registry fetch puts its tarball's bytes.
#[derive(Clone, Copy)]
pub(super) enum StreamTarget<'a> {
    /// The v1 store, the explicit rollback path.
    V1,
    /// The virtual store's objects, through a streaming candidate's lane.
    Virtual {
        store: &'a lpm_store::v2::Store,
        lane: &'a V2StreamingLane,
    },
}

/// Where a registry fetch streams its tarball (`fetch_and_store_streaming`),
/// or `None` when it downloads it whole first (`fetch_and_store_legacy`):
/// always into the v1 store, and into the virtual store only for a streaming
/// candidate the store can take a stream for.
fn stream_target<'a>(
    store_v2: Option<&'a lpm_store::v2::Store>,
    eligibility: V2StreamingEligibility<'a>,
) -> Option<StreamTarget<'a>> {
    match (store_v2, eligibility) {
        (None, _) => Some(StreamTarget::V1),
        (Some(store), V2StreamingEligibility::CriticalCandidate(lane))
            if store.supports_streamed_object_ingest() =>
        {
            Some(StreamTarget::Virtual { store, lane })
        }
        (Some(_), _) => None,
    }
}

const ENV_FETCH_EXTRACT_PERMITS: &str = "LPM_FETCH_EXTRACT_PERMITS";
const ENV_EXPERIMENTAL_RESOLVER: &str = "LPM_EXPERIMENTAL_INSTALLER_SPIKE";
const ENV_V2_STREAMING_EXTRACT_WEIGHT: &str = "LPM_V2_STREAMING_EXTRACT_WEIGHT";
pub(super) fn default_bounded_fetch_extract_permits() -> usize {
    lpm_common::resources::default_fetch_extract_permits(
        lpm_common::resources::effective_cpu_count(),
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}
const DEFAULT_LARGE_V2_STREAMING_EXTRACT_WEIGHT: usize = 2;
pub(super) const LARGE_V2_STREAMING_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_RETAINED_SPECULATIVE_TASKS: usize = 128;
fn speculative_file_streaming_min_bytes() -> u64 {
    lpm_extractor::effective_routed_buffered_decode_size() as u64
}
fn unpacked_size_fits_buffered_decode(unpacked_size: Option<std::num::NonZeroU64>) -> bool {
    unpacked_size.is_none_or(|size| {
        size.get() <= lpm_extractor::effective_routed_buffered_decode_size() as u64
    })
}
pub(super) const V2_STREAMING_SUPPLEMENTAL_PERMIT_LEASE: std::time::Duration =
    std::time::Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ArtifactSelection {
    LockfileReplay,
    FreshResolution { lockfiles_preserved: bool },
}

impl ArtifactSelection {
    pub(super) fn from_lockfile_state(used_lockfile: bool, lockfile_existed: bool) -> Self {
        if used_lockfile {
            Self::LockfileReplay
        } else {
            Self::FreshResolution {
                lockfiles_preserved: lockfile_existed,
            }
        }
    }

    pub(super) fn fresh_for_project_dir(project_dir: &Path) -> Self {
        Self::FreshResolution {
            lockfiles_preserved: super::workspace_lockfile::active_lockfile_path(project_dir)
                .exists(),
        }
    }
}

pub(super) struct FusedLinkSessionRecord {
    pub(super) pkg_dir: PathBuf,
    pub(super) claimed_fresh: std::sync::atomic::AtomicBool,
    pub(super) timings: lpm_store::v2::LinkEntryTimings,
    pub(super) manifest_identity: lpm_store::v2::WarmManifestIdentity,
}

/// Computed canonical `sha512-...` SRI from a prefetch/download together with
/// the exact pin(s) that download actually verified against. A subsequent lookup
/// only reuses `sri` when the caller's expected pin matches `sri` or one of
/// `verified_pins`, preventing an unpinned or weak-hash prefetch from bypassing
/// a stronger lockfile `sha512-...` pin.
#[derive(Debug, Clone)]
pub(super) struct PrefetchedIntegrity {
    pub(super) sri: String,
    pub(super) verified_pins: Vec<String>,
}

impl PrefetchedIntegrity {
    pub(super) fn matches_pin(&self, expected_pin: Option<&str>) -> Option<&str> {
        match expected_pin {
            None => Some(self.sri.as_str()),
            Some(pin) if pin == self.sri || self.verified_pins.iter().any(|p| p == pin) => {
                Some(self.sri.as_str())
            }
            Some(_) => None,
        }
    }
}

pub(super) struct FetchCoordinator {
    pub(super) locks: Arc<AsyncMutex<HashMap<String, FetchLock>>>,
    /// Install/workspace-scoped fresh V2 objects extracted during this run so
    /// subsequent prevalidation skips redundant disk `ObjectRecord` JSON reads
    /// & `lstat`s without leaking across separate installs in the same process.
    /// Keyed by `(store_root, is_v3, is_source_policy, security_enabled, source_sri)`.
    pub(super) fresh_v2_objects:
        dashmap::DashMap<(PathBuf, bool, bool, bool, String), lpm_store::v2::ReusableObject>,
    /// Install/workspace-scoped V2 link entries that were extracted and
    /// published in a single fused cold pass during this session.
    /// Keyed by `(store_root, graph_key_digest_hex)`.
    pub(super) fused_v2_links: dashmap::DashMap<(PathBuf, String), FusedLinkSessionRecord>,
    /// Canonical `sha512-...` SRIs computed by resolve-time fetch overlap or
    /// speculation, keyed by `install_pkg_key`, along with the exact pin(s)
    /// verified during those downloads so weak-hash (`sha1-...`) prefetches are
    /// reused only when the expected pin matches.
    pub(super) prefetched_sris: dashmap::DashMap<String, PrefetchedIntegrity>,
    /// Optional packages whose tarball download already failed in fetch overlap
    /// due to a transport or 5xx error, keyed by `install_pkg_key`, so the main
    /// stage skips them without repeating the retry cycle.
    pub(super) failed_optional_downloads: dashmap::DashMap<String, String>,
    #[cfg(test)]
    pub(super) v1_stream_gate: Option<Arc<super::test_support::BlockingExtractGate>>,
    #[cfg(test)]
    pub(super) speculation_task_probe:
        Option<tokio::sync::watch::Sender<super::test_support::SpeculationTaskSnapshot>>,
}

impl Default for FetchCoordinator {
    fn default() -> Self {
        Self {
            locks: Arc::new(AsyncMutex::new(HashMap::new())),
            fresh_v2_objects: dashmap::DashMap::new(),
            fused_v2_links: dashmap::DashMap::new(),
            prefetched_sris: dashmap::DashMap::new(),
            failed_optional_downloads: dashmap::DashMap::new(),
            #[cfg(test)]
            v1_stream_gate: None,
            #[cfg(test)]
            speculation_task_probe: None,
        }
    }
}

impl FetchCoordinator {
    fn shared_process_locks() -> Arc<AsyncMutex<HashMap<String, FetchLock>>> {
        static LOCKS: std::sync::OnceLock<Arc<AsyncMutex<HashMap<String, FetchLock>>>> =
            std::sync::OnceLock::new();
        Arc::clone(LOCKS.get_or_init(|| Arc::new(AsyncMutex::new(HashMap::new()))))
    }

    /// Creates an install- or workspace-scoped coordinator that shares the
    /// process-global download lock table (so concurrent installs deduplicate
    /// fetches) while scoping `fresh_v2_objects` strictly to this session.
    pub(super) fn new_install_session() -> Arc<Self> {
        Arc::new(Self {
            locks: Self::shared_process_locks(),
            fresh_v2_objects: dashmap::DashMap::new(),
            fused_v2_links: dashmap::DashMap::new(),
            prefetched_sris: dashmap::DashMap::new(),
            failed_optional_downloads: dashmap::DashMap::new(),
            #[cfg(test)]
            v1_stream_gate: None,
            #[cfg(test)]
            speculation_task_probe: None,
        })
    }

    pub(super) fn record_prefetched_sri(
        &self,
        key: String,
        computed_sri: String,
        verified_pin: Option<&str>,
    ) {
        let mut entry = self
            .prefetched_sris
            .entry(key)
            .or_insert_with(|| PrefetchedIntegrity {
                sri: computed_sri.clone(),
                verified_pins: Vec::new(),
            });
        if entry.sri != computed_sri {
            entry.sri = computed_sri;
            entry.verified_pins.clear();
        }
        if let Some(pin) = verified_pin
            && pin != entry.sri
            && !entry.verified_pins.iter().any(|existing| existing == pin)
        {
            entry.verified_pins.push(pin.to_string());
        }
    }

    pub(super) fn prefetched_sri_for_pin(
        &self,
        key: &str,
        expected_pin: Option<&str>,
    ) -> Option<String> {
        self.prefetched_sris
            .get(key)
            .and_then(|entry| entry.matches_pin(expected_pin).map(str::to_string))
    }

    pub(super) fn record_fused_v2_link(
        &self,
        store: &lpm_store::v2::Store,
        graph_key: &lpm_store::v2::GraphKey,
        link_entry: &lpm_store::v2::LinkEntry,
        manifest_identity: lpm_store::v2::WarmManifestIdentity,
    ) {
        if store.uses_file_cas()
            || store.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store.security_analysis_policy().is_enabled()
            || lpm_store::v2::clone_guards_distrusted()
        {
            return;
        }
        let key = (store.paths().root().to_path_buf(), graph_key.digest_hex());
        self.fused_v2_links
            .entry(key)
            .or_insert_with(|| FusedLinkSessionRecord {
                pkg_dir: store.paths().link_package_dir(graph_key),
                claimed_fresh: std::sync::atomic::AtomicBool::new(false),
                timings: link_entry.timings,
                manifest_identity,
            });
    }

    pub(super) fn get_fused_v2_link(
        &self,
        store: &lpm_store::v2::Store,
        graph_key: &lpm_store::v2::GraphKey,
        target: &lpm_linker::v2::V2Target,
    ) -> Option<V2LinkTaskResult> {
        if store.uses_file_cas()
            || store.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store.security_analysis_policy().is_enabled()
            || lpm_store::v2::clone_guards_distrusted()
        {
            return None;
        }
        let key = (store.paths().root().to_path_buf(), graph_key.digest_hex());
        let entry = self.fused_v2_links.get(&key)?;
        let first = !entry
            .claimed_fresh
            .swap(true, std::sync::atomic::Ordering::AcqRel);
        let destination = entry.pkg_dir.clone();
        let timings = if first {
            entry.timings
        } else {
            lpm_store::v2::LinkEntryTimings::default()
        };
        let manifest_identity = entry.manifest_identity.clone();
        drop(entry);
        Some(V2LinkTaskResult {
            materialized: lpm_linker::MaterializedPackage {
                instance_id: Some(target.instance_id),
                name: target.target.name.clone(),
                version: target.target.version.clone(),
                analysis_source: None,
                destination,
            },
            freshly_populated: first,
            ms: timings.total_ms,
            timings,
            waits: LinkTaskWaits::default(),
            joined: !first,
            manifest_identity,
        })
    }

    pub(super) fn record_fresh_v2_object_with_dir(
        &self,
        store: &lpm_store::v2::Store,
        extracted: lpm_store::v2::ExtractedObject,
        resolved_dir: PathBuf,
    ) {
        if store.uses_file_cas()
            || store.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store.security_analysis_policy().is_enabled()
        {
            return;
        }
        let (source_sri, mut reusable) = extracted.into_reusable();
        if !store
            .paths()
            .object_dir(&source_sri)
            .is_ok_and(|expected| expected == resolved_dir)
        {
            // Redirected away from canonical `objects/<sri>` (e.g. adopted
            // link dir): never carry `published_record_identity` / `readonly_files`
            // shortcuts onto a non-object path (DECISIONS.md #10).
            reusable.published_record_identity = None;
            reusable.readonly_files = false;
        }
        reusable.path = resolved_dir;
        self.fresh_v2_objects.insert(
            (
                store.paths().root().to_path_buf(),
                store.uses_file_cas(),
                true,
                false,
                source_sri,
            ),
            reusable,
        );
    }

    pub(super) async fn lock_for(&self, key: String) -> FetchLock {
        let mut map = self.locks.lock().await;
        map.entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    pub(super) fn record_fresh_v2_object(
        &self,
        store: &lpm_store::v2::Store,
        extracted: lpm_store::v2::ExtractedObject,
    ) {
        if store.uses_file_cas()
            || store.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store.security_analysis_policy().is_enabled()
        {
            return;
        }
        let (source_sri, reusable) = extracted.into_reusable();
        self.fresh_v2_objects.insert(
            (
                store.paths().root().to_path_buf(),
                store.uses_file_cas(),
                true,
                false,
                source_sri,
            ),
            reusable,
        );
    }

    pub(super) fn get_fresh_v2_object(
        &self,
        store: &lpm_store::v2::Store,
        source_sri: &str,
    ) -> Option<lpm_store::v2::ReusableObject> {
        if store.uses_file_cas()
            || store.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store.security_analysis_policy().is_enabled()
        {
            return None;
        }
        let key = (
            store.paths().root().to_path_buf(),
            false,
            true,
            false,
            source_sri.to_string(),
        );
        // Clone and release the DashMap shard lock BEFORE doing any filesystem
        // I/O or acquiring `object_move_lock` inside `resolved_object_dir`.
        let mut reusable = self
            .fresh_v2_objects
            .get(&key)
            .map(|entry| entry.value().clone())?;
        if fresh_v2_object_dir_is_complete(&reusable.path) {
            return Some(reusable);
        }
        // On direct-rename Linux volumes (ext4/xfs/btrfs/zfs/bcachefs/f2fs/
        // overlayfs/tmpfs), the object may have been adopted directly into its
        // first link entry since extraction. Persist the resolved adopted path
        // under a brief write lock so subsequent lookups skip repeated ENOENT
        // statx + object.json probes.
        if let Ok(resolved) = store.resolved_object_dir(source_sri)
            && fresh_v2_object_dir_is_complete(&resolved)
        {
            let is_canonical_object_dir = store
                .paths()
                .object_dir(source_sri)
                .is_ok_and(|expected| expected == resolved);
            reusable.path = resolved.clone();
            if !is_canonical_object_dir {
                reusable.published_record_identity = None;
                reusable.readonly_files = false;
            }
            if let Some(mut entry) = self.fresh_v2_objects.get_mut(&key) {
                entry.path = resolved;
                if !is_canonical_object_dir {
                    entry.published_record_identity = None;
                    entry.readonly_files = false;
                }
            }
            return Some(reusable);
        }
        None
    }
}

fn fresh_v2_object_dir_is_complete(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir)
        .is_ok_and(|meta| meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta))
        && std::fs::symlink_metadata(dir.join("package.json"))
            .is_ok_and(|meta| meta.is_file() && !lpm_common::is_symlink_or_junction(&meta))
}

/// Default concurrent-tarball-download pool size. Overridable per-invocation
/// via `LPM_CONCURRENT_DOWNLOADS=N` for future network-condition A/B.
///
/// Default bumped 16 → 24 on after the concurrency
/// A/B matrix (/ × 16/24/32 permits, 11-run medians each). Key finding:
/// root-only speculation + 16 permits forced transitive downloads to
/// queue behind the speculation drain. 24 permits keeps the tail
/// parallel without HTTP/1.1 connection thrash. 32 went backwards
/// (CDN-side contention or local socket overhead). See install-source plan
/// doc for the full matrix.
pub(super) const DEFAULT_MAX_CONCURRENT_DOWNLOADS: usize = 24;

/// Read `LPM_CONCURRENT_DOWNLOADS` from the environment. Valid values are
/// integers in `1..=256`. Anything else (unparseable, zero, > 256) falls back
/// to `DEFAULT_MAX_CONCURRENT_DOWNLOADS` AFTER emitting a stderr warning so
/// users notice their override silently didn't apply. Unset → default,
/// silently.
pub(super) fn max_concurrent_downloads() -> usize {
    let default_downloads = lpm_common::resources::default_max_concurrent_downloads(
        lpm_common::resources::effective_memory_limit_bytes(),
    );
    let Some(raw) = std::env::var("LPM_CONCURRENT_DOWNLOADS").ok() else {
        return default_downloads;
    };
    match raw.parse::<usize>() {
        Ok(n) if n > 0 && n <= 256 => n,
        _ => {
            let raw = lpm_common::sanitize_terminal_inline(&raw);
            crate::output::warn(&format!(
                "LPM_CONCURRENT_DOWNLOADS={raw:?} is not a valid integer in 1..=256 \
                 — falling back to default ({default_downloads})"
            ));
            default_downloads
        }
    }
}

fn parse_fetch_extract_permits(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok().filter(|&n| n > 0)
}

fn configured_fetch_extract_permits(
    explicit_permits: Option<&str>,
    experimental_resolver: Option<&str>,
    v2_store_active: bool,
) -> Option<usize> {
    match explicit_permits {
        Some(value) => parse_fetch_extract_permits(value),
        None if experimental_resolver == Some("1") => Some(default_bounded_fetch_extract_permits()),
        None => default_fetch_extract_permits(v2_store_active),
    }
}

fn default_fetch_extract_permits(v2_store_active: bool) -> Option<usize> {
    v2_store_active.then(default_bounded_fetch_extract_permits)
}

pub(super) fn configured_fetch_extract_limiter(v2_store_active: bool) -> FetchExtractLimiter {
    configured_fetch_extract_permits_from_env(v2_store_active)
        .map(FetchExtractCapacity::new)
        .map(Arc::new)
}

pub(super) fn fetch_extract_limiter_with_permits(permits: usize) -> Arc<FetchExtractCapacity> {
    Arc::new(FetchExtractCapacity::new(permits))
}

#[cfg(test)]
pub(super) fn fetch_extract_limiter_with_semaphore(
    semaphore: Arc<tokio::sync::Semaphore>,
    permits: usize,
) -> Arc<FetchExtractCapacity> {
    Arc::new(FetchExtractCapacity::with_semaphore(semaphore, permits))
}

pub(super) fn configured_fetch_extract_permits_from_env(v2_store_active: bool) -> Option<usize> {
    let explicit_permits = std::env::var(ENV_FETCH_EXTRACT_PERMITS).ok();
    let experimental_resolver = std::env::var(ENV_EXPERIMENTAL_RESOLVER).ok();
    configured_fetch_extract_permits(
        explicit_permits.as_deref(),
        experimental_resolver.as_deref(),
        v2_store_active,
    )
}

async fn acquire_fetch_extract_permit(
    limiter: &FetchExtractLimiter,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, LpmError> {
    acquire_fetch_extract_permits(limiter, 1).await
}

async fn acquire_ready_file_extract_permit(
    limiter: &FetchExtractLimiter,
    unpacked_size: Option<std::num::NonZeroU64>,
    v2_store_active: bool,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, LpmError> {
    if v2_store_active
        && let Some(admission) = limiter
            .as_ref()
            .and_then(|limiter| limiter.ready_files.as_ref())
    {
        let priority_bytes = unpacked_size.map_or(0, std::num::NonZeroU64::get);
        return admission.acquire(priority_bytes).await.map(Some);
    }
    acquire_fetch_extract_permit(limiter).await
}

async fn acquire_fetch_extract_permits(
    limiter: &FetchExtractLimiter,
    requested: usize,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, LpmError> {
    match limiter {
        Some(limiter) => {
            let permits = requested.min(limiter.permits).max(1);
            let permits = u32::try_from(permits).map_err(|_| {
                LpmError::Internal("fetch extract permit weight exceeds u32".into())
            })?;
            if let Ok(permit) = limiter.semaphore.clone().try_acquire_many_owned(permits) {
                return Ok(Some(permit));
            }
            let _waiting = limiter.contention.waiting();
            Ok(Some(
                limiter
                    .semaphore
                    .clone()
                    .acquire_many_owned(permits)
                    .await
                    .map_err(|_| {
                        LpmError::Internal("fetch extract limiter closed unexpectedly".into())
                    })?,
            ))
        }
        None => Ok(None),
    }
}

struct V2StreamingExtractAdmission {
    base_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    supplemental_permit: Option<LeasedExtractPermit>,
    requested_weight: usize,
    acquired_weight: usize,
    missing_supplemental: usize,
    lease_started_at: std::time::Instant,
    wait_ms: u128,
}

struct LeasedExtractPermit {
    permit: tokio::sync::OwnedSemaphorePermit,
    acquired_at: std::time::Instant,
}

async fn acquire_v2_streaming_extract_admission(
    limiter: &FetchExtractLimiter,
    requested_weight: usize,
) -> Result<V2StreamingExtractAdmission, LpmError> {
    let wait_start = std::time::Instant::now();
    let Some(limiter) = limiter else {
        return Ok(V2StreamingExtractAdmission {
            base_permit: None,
            supplemental_permit: None,
            requested_weight,
            acquired_weight: 0,
            missing_supplemental: 0,
            lease_started_at: wait_start,
            wait_ms: 0,
        });
    };
    // A waiting base permit counts as contention like any extract's, so a
    // stream retaking its supplemental permits never queues ahead of another
    // stream's admission.
    let base_permit = acquire_fetch_extract_permits(&Some(Arc::clone(limiter)), 1)
        .await?
        .ok_or_else(|| LpmError::Internal("fetch extract limiter closed unexpectedly".into()))?;
    let wait_ms = wait_start.elapsed().as_millis();
    let lease_started_at = std::time::Instant::now();
    let supplemental_wanted = requested_weight.min(limiter.permits).saturating_sub(1);
    let supplemental_requested = if limiter.contention.is_contended() {
        0
    } else {
        supplemental_wanted
    };
    let supplemental_permit = if supplemental_requested == 0 {
        None
    } else {
        let requested = u32::try_from(supplemental_requested)
            .map_err(|_| LpmError::Internal("fetch extract permit weight exceeds u32".into()))?;
        let permit = limiter
            .semaphore
            .clone()
            .try_acquire_many_owned(requested)
            .ok()
            .or_else(|| {
                (supplemental_requested > 1)
                    .then(|| limiter.semaphore.clone().try_acquire_owned().ok())
                    .flatten()
            });
        permit.map(|permit| LeasedExtractPermit {
            permit,
            acquired_at: lease_started_at,
        })
    };
    let initial_supplemental = supplemental_permit
        .as_ref()
        .map_or(0, |supplemental| supplemental.permit.num_permits());
    let acquired_weight = 1 + initial_supplemental;
    let missing_supplemental = supplemental_wanted.saturating_sub(initial_supplemental);
    Ok(V2StreamingExtractAdmission {
        base_permit: Some(base_permit),
        supplemental_permit,
        requested_weight,
        acquired_weight,
        missing_supplemental,
        lease_started_at,
        wait_ms,
    })
}

/// What a large stream's supplemental extract permits did while it ran.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SupplementalLease {
    /// The lease ran out while the stream held supplemental permits.
    expired: bool,
    /// How long the stream held at least one supplemental permit, in total.
    hold_ms: u128,
    /// The most supplemental permits gained after admission at any one time.
    upgraded: usize,
    /// How often it gave its permits back to waiting extracts.
    yields: usize,
}

/// Await a large stream's extract task while it holds supplemental permits:
/// it takes free ones up to its weight, gives them all back whenever an
/// ordinary extract waits, takes them again once none does, and drops them
/// for good when the lease ends.
#[cfg(test)]
async fn await_v2_streaming_extract_task<T, E>(
    task: impl std::future::Future<Output = Result<T, E>>,
    supplemental_permit: Option<LeasedExtractPermit>,
    limiter: FetchExtractLimiter,
    missing_supplemental: usize,
    lease_started_at: std::time::Instant,
    lease: std::time::Duration,
) -> (Result<T, E>, SupplementalLease) {
    await_v2_streaming_extract_task_with_done(
        task,
        supplemental_permit,
        limiter,
        missing_supplemental,
        lease_started_at,
        lease,
        None,
    )
    .await
}

async fn await_v2_streaming_extract_task_with_done<T, E>(
    task: impl std::future::Future<Output = Result<T, E>>,
    supplemental_permit: Option<LeasedExtractPermit>,
    limiter: FetchExtractLimiter,
    missing_supplemental: usize,
    lease_started_at: std::time::Instant,
    lease: std::time::Duration,
    mut extract_done_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> (Result<T, E>, SupplementalLease) {
    tokio::pin!(task);
    let mut outcome = SupplementalLease::default();
    let initial = supplemental_permit
        .as_ref()
        .map_or(0, |supplemental| supplemental.permit.num_permits());
    let wanted = initial.saturating_add(missing_supplemental);
    let Some(limiter) = limiter.filter(|_| wanted > 0) else {
        drop(extract_done_rx);
        return (task.await, outcome);
    };
    let mut held: Vec<tokio::sync::OwnedSemaphorePermit> =
        Vec::with_capacity(missing_supplemental.saturating_add(1));
    let mut held_count = 0usize;
    let mut hold_started_at = None;
    if let Some(supplemental) = supplemental_permit {
        hold_started_at = Some(supplemental.acquired_at);
        held_count = initial;
        held.push(supplemental.permit);
    }
    let deadline =
        tokio::time::sleep_until(tokio::time::Instant::from_std(lease_started_at + lease));
    tokio::pin!(deadline);
    let release = |held: &mut Vec<tokio::sync::OwnedSemaphorePermit>,
                   held_count: &mut usize,
                   hold_started_at: &mut Option<std::time::Instant>,
                   outcome: &mut SupplementalLease| {
        held.clear();
        *held_count = 0;
        if let Some(started) = hold_started_at.take() {
            outcome.hold_ms = outcome
                .hold_ms
                .saturating_add(started.elapsed().as_millis());
        }
    };

    enum Step<T, E> {
        Finished(Result<T, E>),
        Yielded,
        LeaseOver,
        ExtractDone,
    }
    loop {
        // Every exit leaves this block first, so a queued upgrade is dropped
        // before the task is awaited and never swallows a permit freed later.
        let step = loop {
            let wants_more = held_count < wanted;
            let acquire = Arc::clone(&limiter.semaphore).acquire_owned();
            tokio::pin!(acquire);
            let wait_extract_done = async {
                match extract_done_rx.as_mut() {
                    Some(rx) => {
                        let _ = rx.await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                result = &mut task => break Step::Finished(result),
                () = wait_extract_done => {
                    extract_done_rx = None;
                    break Step::ExtractDone;
                }
                () = limiter.contention.contended() => {
                    if held_count > 0 {
                        outcome.yields += 1;
                    }
                    break Step::Yielded;
                }
                () = &mut deadline => {
                    outcome.expired = held_count > 0;
                    break Step::LeaseOver;
                }
                acquired = &mut acquire, if wants_more => {
                    let Ok(extra) = acquired else {
                        break Step::LeaseOver;
                    };
                    hold_started_at.get_or_insert_with(std::time::Instant::now);
                    held.push(extra);
                    held_count += 1;
                    outcome.upgraded = outcome.upgraded.max(held_count.saturating_sub(initial));
                }
            }
        };
        release(
            &mut held,
            &mut held_count,
            &mut hold_started_at,
            &mut outcome,
        );
        match step {
            Step::Finished(result) => return (result, outcome),
            Step::LeaseOver | Step::ExtractDone => return (task.await, outcome),
            Step::Yielded => {}
        }
        let wait_extract_done = async {
            match extract_done_rx.as_mut() {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            result = &mut task => return (result, outcome),
            () = wait_extract_done => return (task.await, outcome),
            () = &mut deadline => return (task.await, outcome),
            () = limiter.contention.cleared() => {}
        }
    }
}

fn parse_v2_streaming_extract_weight(value: &str) -> Option<usize> {
    value
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|&weight| (1..=default_bounded_fetch_extract_permits()).contains(&weight))
}

fn configured_v2_streaming_extract_weight(
    explicit_weight: Option<&str>,
    unpacked_size: Option<std::num::NonZeroU64>,
) -> usize {
    if let Some(weight) = explicit_weight.and_then(parse_v2_streaming_extract_weight) {
        return weight;
    }
    match unpacked_size {
        Some(size) if size.get() >= LARGE_V2_STREAMING_OBJECT_BYTES => {
            DEFAULT_LARGE_V2_STREAMING_EXTRACT_WEIGHT
        }
        _ => 1,
    }
}

fn v2_streaming_extract_weight(unpacked_size: Option<std::num::NonZeroU64>) -> usize {
    let explicit_weight = std::env::var(ENV_V2_STREAMING_EXTRACT_WEIGHT).ok();
    configured_v2_streaming_extract_weight(explicit_weight.as_deref(), unpacked_size)
}

pub(super) async fn handoff_buffered_download_to_extract<P>(
    download_permit: P,
    limiter: &FetchExtractLimiter,
) -> Result<(Option<tokio::sync::OwnedSemaphorePermit>, u128), LpmError> {
    let wait_start = std::time::Instant::now();
    let extract_permit = acquire_fetch_extract_permit(limiter).await?;
    let wait_ms = wait_start.elapsed().as_millis();
    drop(download_permit);
    Ok((extract_permit, wait_ms))
}

pub(super) async fn handoff_file_download_to_extract<P>(
    download_permit: P,
    limiter: &FetchExtractLimiter,
    unpacked_size: Option<std::num::NonZeroU64>,
    v2_store_active: bool,
) -> Result<(Option<tokio::sync::OwnedSemaphorePermit>, u128), LpmError> {
    drop(download_permit);
    let wait_start = std::time::Instant::now();
    let extract_permit =
        acquire_ready_file_extract_permit(limiter, unpacked_size, v2_store_active).await?;
    Ok((extract_permit, wait_start.elapsed().as_millis()))
}

struct StreamBodyPermitReader<R> {
    inner: R,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    started: Option<std::time::Instant>,
    elapsed_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl<R> StreamBodyPermitReader<R> {
    fn new(
        inner: R,
        permit: tokio::sync::OwnedSemaphorePermit,
        elapsed_ms: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self::with_started(inner, permit, None, elapsed_ms)
    }

    fn with_started(
        inner: R,
        permit: tokio::sync::OwnedSemaphorePermit,
        started: Option<std::time::Instant>,
        elapsed_ms: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self {
            inner,
            permit: Some(permit),
            started,
            elapsed_ms,
        }
    }

    fn finish_download(&mut self) {
        if self.permit.take().is_some() {
            self.elapsed_ms.store(
                self.started.map_or(0, |started| {
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                }),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }
}

impl<R: std::io::Read> std::io::Read for StreamBodyPermitReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.started.get_or_insert_with(std::time::Instant::now);
        let result = self.inner.read(buffer);
        if !matches!(result, Ok(bytes) if bytes > 0) {
            self.finish_download();
        }
        result
    }
}

impl<R> Drop for StreamBodyPermitReader<R> {
    fn drop(&mut self) {
        self.finish_download();
    }
}

pub(super) struct OnlineFetchPhaseInput<'a> {
    pub(super) start: Instant,
    pub(super) arc_client: Arc<RegistryClient>,
    pub(super) route_table: RouteTable,
    pub(super) project_dir: &'a Path,
    pub(super) policy_project_dir: &'a Path,
    pub(super) trusted_dependencies_override: Option<&'a lpm_workspace::TrustedDependencies>,
    pub(super) self_package_name: Option<&'a str>,
    pub(super) packages: Vec<InstallPackage>,
    pub(super) packages_for_lockfile: Option<Vec<InstallPackage>>,
    pub(super) store: PackageStore,
    pub(super) store_v2_handle: Option<Arc<lpm_store::v2::Store>>,
    pub(super) fetch_semaphore: Arc<Semaphore>,
    /// How many downloads `fetch_semaphore` lets run at once.
    pub(super) download_concurrency: usize,
    pub(super) fetch_extract_limiter: FetchExtractLimiter,
    pub(super) v2_streaming_lane: Arc<V2StreamingLane>,
    pub(super) fetch_coord: Arc<FetchCoordinator>,
    pub(super) install_accounting: ManagedInstallAccounting,
    pub(super) speculation_join: Option<SpeculationJoin>,
    pub(super) fetch_overlap_join: Option<FetchOverlapJoin>,
    pub(super) preclassification_overlap_drain: Option<FetchOverlapDrain>,
    pub(super) spec_tracker: SpeculativeKeyTracker,
    pub(super) gate_stats: Arc<GateStats>,
    pub(super) current_patches: &'a HashMap<String, PatchedDependencyEntry>,
    pub(super) current_lockfile_patches: &'a lpm_lockfile::LockfilePatches,
    pub(super) require_locked_applied_patches: bool,
    pub(super) dedupe_identical_overlapping_range_patches: bool,
    pub(super) lockfile_provenance:
        &'a std::collections::BTreeMap<String, lpm_lockfile::LockedProvenance>,
    pub(super) trust_policy: &'a lpm_resolver::ResolverPolicy,
    pub(super) used_lockfile: bool,
    pub(super) verified_local_archives: HashMap<PathBuf, (u64, std::time::SystemTime)>,
    pub(super) fresh_non_registry_materialized: HashSet<String>,
    pub(super) lockfile_peer_context_authoritative: bool,
    pub(super) defer_link_for_peer_validation: bool,
    pub(super) force: bool,
    pub(super) force_security_floor: bool,
    pub(super) allow_new: bool,
    pub(super) effective_min_age_secs: u64,
    pub(super) release_age_policy: crate::release_age_config::ReleaseAgePolicy,
    pub(super) release_age_strict: bool,
    pub(super) release_age_checks_locked_versions: bool,
    pub(super) release_age_managed_cooldown_active: bool,
    pub(super) release_age_allow_unverifiable_registries: &'a [String],
    pub(super) release_age_setting: Option<&'static str>,
    pub(super) minimum_release_age_exclude: &'a HashSet<lpm_resolver::ReleaseAgeExclusion>,
    pub(super) drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    pub(super) verify_policy: crate::provenance_fetch::VerifyPolicy,
    pub(super) global_config: &'a lpm_cli_config::GlobalConfig,
    pub(super) lpm_root: &'a lpm_common::LpmRoot,
    pub(super) provenance_timings: &'a Option<crate::provenance_fetch::ProvenanceTimings>,
    pub(super) json_output: bool,
    pub(super) streaming_fetch: bool,
    pub(super) timing_detail_mode: TimingDetailMode,
    pub(super) slow_package_timings: &'a mut SlowPackageTimings,
    pub(super) linker_mode: lpm_linker::LinkerMode,
    pub(super) compatibility_bin_names: &'a [String],
    pub(super) defer_script_detach: bool,
    pub(super) defer_hidden_fallback: bool,
    pub(super) omit_policy_is_default: bool,
    pub(super) strict_peer_dependencies: bool,
    pub(super) removed_peers_empty: bool,
    pub(super) allow_unify_under_security_gates: bool,
    pub(super) workspace_member_names: &'a HashSet<String>,
    pub(super) also_verify_integrities: Arc<HashMap<String, Vec<String>>>,
    pub(super) unverified_empty_deps_remote_tarballs: &'a HashSet<String>,
    pub(super) override_set: &'a lpm_resolver::OverrideSet,
    pub(super) auto_install_peers: bool,
    pub(super) frozen_lockfile_active: bool,
    pub(super) ambient_peer_installs: &'a [String],
}

pub(super) struct OnlineFetchPhaseResult {
    pub(super) packages: Vec<InstallPackage>,
    pub(super) packages_for_lockfile: Option<Vec<InstallPackage>>,
    pub(super) link_targets: Vec<Arc<LinkTarget>>,
    pub(super) unified_optional_peer_ids: HashSet<lpm_common::PackageInstanceId>,
    pub(super) event_driven_link: bool,
    pub(super) event_link_handles: Vec<LinkHandle>,
    pub(super) v2_mode: bool,
    pub(super) v2_event_driven: bool,
    pub(super) v2_plan: Option<Arc<lpm_linker::v2::LinkPlanV2>>,
    pub(super) v2_event_link_handles: Vec<V2LinkHandle>,
    pub(super) v2_link_task_timings: V2LinkTaskTimings,
    pub(super) fetch_ms: u128,
    pub(super) waterfall_start_ms: u128,
    pub(super) waterfall_end_ms: u128,
    pub(super) fetch_stage_timings: FetchStageTimings,
    pub(super) cached: usize,
    pub(super) downloaded: usize,
    pub(super) fetch_breakdown: FetchBreakdown,
    pub(super) walker_summary_final: Option<lpm_resolver::WalkerSummary>,
    pub(super) spec_stats: SpeculativeStats,
    pub(super) install_provenance_status_map:
        HashMap<(String, String), lpm_common::ProvenanceStatus>,
    pub(super) verified_provenance_for_lockfile:
        std::collections::BTreeMap<String, lpm_lockfile::LockedProvenance>,
    pub(super) fresh_urls: HashMap<String, String>,
    pub(super) proven_pins: HashMap<String, ProvenPin>,
    pub(super) blocked_set_prefetch: Option<Arc<lifecycle::BlockedSetMetadataPrefetch>>,
    pub(super) structured_warnings: Vec<serde_json::Value>,
    /// True when a cold mutable replay discovered that an empty-deps remote
    /// tarball row actually declares required unbundled dependencies and needs
    /// fresh online resolution to capture them.
    pub(super) needs_fresh_resolution_for_tarball_deps: bool,
    /// True when one or more optional packages were skipped due to transient
    /// download failures so callers avoid marking the install state up-to-date.
    pub(super) skipped_optional_downloads: bool,
}

pub(super) fn is_skippable_optional_download_error(error: &LpmError) -> bool {
    match error {
        LpmError::Network(_) | LpmError::RateLimited { .. } | LpmError::ArtifactUnavailable(_) => {
            true
        }
        LpmError::Http { status, .. } => *status == 404 || (500..=599).contains(status),
        LpmError::RegistryHttp(answer) => {
            answer.status == 404 || (500..=599).contains(&answer.status)
        }
        _ => false,
    }
}

fn check_registry_tarball_name_mismatch(
    package_name: &str,
    package_version: &str,
    manifest_name: Option<&str>,
    seen: &mut HashSet<(String, String, String)>,
    structured_warnings: &mut Vec<serde_json::Value>,
    json_output: bool,
) {
    let Some(actual_name) = manifest_name else {
        return;
    };
    if actual_name.is_empty() || actual_name == package_name {
        return;
    }
    if !seen.insert((
        package_name.to_string(),
        package_version.to_string(),
        actual_name.to_string(),
    )) {
        return;
    }
    let req_name = lpm_common::sanitize_terminal_inline(package_name);
    let req_ver = lpm_common::sanitize_terminal_inline(package_version);
    let actual = lpm_common::sanitize_terminal_inline(actual_name);
    let message = format!(
        "registry tarball for {req_name}@{req_ver} declares package.json name '{actual}' (expected '{req_name}')"
    );
    if !json_output {
        output::warn(&message);
    }
    structured_warnings.push(serde_json::json!({
        "code": "registry_tarball_name_mismatch",
        "package": package_name,
        "version": package_version,
        "manifest_name": actual_name,
        "message": message,
    }));
}

fn read_manifest_name_from_dir(dir: &Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct ManifestNameOnly {
        #[serde(default)]
        name: Option<String>,
    }
    let text = lpm_common::read_text_file_capped(&dir.join("package.json"), 1024 * 1024).ok()?;
    let stripped = lpm_common::strip_utf8_bom_str(&text);
    serde_json::from_str::<ManifestNameOnly>(stripped)
        .ok()
        .and_then(|m| m.name)
        .filter(|name| !name.is_empty())
}

/// An integrity in a hash the store doesn't keep objects under, and the
/// sha512 of the bytes a fetch checked against it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProvenPin {
    pub(super) pin: String,
    pub(super) sha512: String,
}

/// The weaker integrities this install's fetches proved, by package key.
/// A fetch checks the bytes against the integrity its package carries
/// before it stores them, so the sha512 in `fetched` names the same bytes.
///
/// One fetch serves every package that shares a key. Where those packages
/// carry different integrities, only one was checked and nothing says
/// which, so the key is left out.
///
/// A registry signature is made over a package's name, version and
/// integrity as the registry spelled it. Replacing the integrity of a
/// signed package would leave a signature that no longer verifies, so a
/// signed package proves nothing here and keeps its pin. The store finds
/// it through [`checked_weaker_pins`] instead.
pub(super) fn proven_weaker_pins(
    packages: &[InstallPackage],
    fetched: &HashMap<String, String>,
) -> HashMap<String, ProvenPin> {
    weaker_pins(packages, fetched, |package| {
        package.registry_signatures.is_empty()
    })
}

/// [`proven_weaker_pins`] with the signed packages as well: every pin the
/// store can record beside the sha512 its object is kept under, so that an
/// install whose lockfile keeps the pin finds the object by it.
pub(super) fn checked_weaker_pins(
    packages: &[InstallPackage],
    fetched: &HashMap<String, String>,
) -> HashMap<String, ProvenPin> {
    weaker_pins(packages, fetched, |_| true)
}

fn weaker_pins(
    packages: &[InstallPackage],
    fetched: &HashMap<String, String>,
    counts: impl Fn(&InstallPackage) -> bool,
) -> HashMap<String, ProvenPin> {
    let mut proven = HashMap::new();
    if fetched.is_empty() {
        return proven;
    }
    for package in packages {
        let Some(pin) = package.integrity.as_deref() else {
            continue;
        };
        if names_stored_object(pin) || !counts(package) {
            continue;
        }
        let key = install_pkg_key(package);
        if let Some(sha512) = fetched.get(&key)
            && names_stored_object(sha512)
        {
            proven.entry(key).or_insert_with(|| ProvenPin {
                pin: pin.to_owned(),
                sha512: sha512.clone(),
            });
        }
    }
    if proven.is_empty() {
        return proven;
    }
    for package in packages {
        let key = install_pkg_key(package);
        if proven
            .get(&key)
            .is_some_and(|proven| package.integrity.as_deref() != Some(proven.pin.as_str()))
        {
            proven.remove(&key);
        }
    }
    proven
}

pub(super) fn provenance_lockfile_id(package: &InstallPackage) -> Result<String, LpmError> {
    let source = lpm_lockfile::Source::parse(&package.source).map_err(|error| {
        LpmError::ProvenanceVerification(format!(
            "cannot record provenance for {}@{} with invalid source: {error}",
            package.name, package.version
        ))
    })?;
    Ok(
        lpm_lockfile::PackageKey::new(&package.name, &package.version, source.source_id())
            .lockfile_id(),
    )
}

pub(super) fn locked_provenance_names(
    provenance: &std::collections::BTreeMap<String, lpm_lockfile::LockedProvenance>,
) -> HashSet<&str> {
    let mut names = HashSet::with_capacity(provenance.len());
    for lockfile_id in provenance.keys() {
        let Some((package_and_version, _source)) = lockfile_id.rsplit_once('#') else {
            continue;
        };
        let Some((name, _version)) = package_and_version.rsplit_once('@') else {
            continue;
        };
        names.insert(name);
    }
    names
}

pub(super) fn event_link_targets_by_instance(
    packages: &[InstallPackage],
    targets: &[Arc<lpm_linker::v2::V2Target>],
) -> Result<HashMap<lpm_common::PackageInstanceId, Arc<lpm_linker::v2::V2Target>>, LpmError> {
    if packages.len() != targets.len() {
        return Err(LpmError::Store(format!(
            "virtual-store event linker: package/target cardinality mismatch ({} != {})",
            packages.len(),
            targets.len()
        )));
    }
    let mut by_instance = HashMap::with_capacity(targets.len());
    for (package, target) in packages.iter().zip(targets) {
        let instance_id = package.instance_id.ok_or_else(|| {
            LpmError::Store(format!(
                "virtual-store event linker: missing exact instance ID for {}@{}",
                package.name, package.version
            ))
        })?;
        if instance_id != target.instance_id {
            return Err(LpmError::Store(format!(
                "virtual-store event linker: package/target instance mismatch for {}@{}",
                package.name, package.version
            )));
        }
        if by_instance
            .insert(instance_id, Arc::clone(target))
            .is_some()
        {
            return Err(LpmError::Store(format!(
                "virtual-store event linker: duplicate package instance {instance_id}"
            )));
        }
    }
    Ok(by_instance)
}

fn provenance_downgrade_error(name: &str, version: &str, reason: &str) -> LpmError {
    LpmError::ProvenanceVerification(format!(
        "trust-policy no-downgrade blocked {name}@{version} because an earlier locked version had verified provenance and {reason}"
    ))
}

pub(super) fn trust_downgrade_applies_to_package(
    pkg: &InstallPackage,
    policy: &lpm_resolver::ResolverPolicy,
) -> bool {
    if !policy.trust_policy().is_no_downgrade() {
        return false;
    }
    let has_excludes = policy.has_trust_policy_excludes();
    let cutoff = policy.trust_policy_ignore_after_cutoff_unix();
    if !has_excludes && cutoff.is_none() {
        return true;
    }
    if !has_excludes {
        return !policy
            .trust_policy_ignore_after_exempts_timestamp(pkg.registry_published_at.as_deref());
    }
    let canonical = lpm_resolver::CanonicalKey::from_dep_name(&pkg.name);
    if let Ok(version) = lpm_resolver::NpmVersion::parse(&pkg.version) {
        return policy.trust_policy_applies_to_published_version(
            &canonical,
            &version,
            pkg.registry_published_at.as_deref(),
        );
    }
    policy.trust_policy_applies_to_package(&canonical)
}

pub(super) async fn run_online_fetch_phase(
    input: OnlineFetchPhaseInput<'_>,
) -> Result<OnlineFetchPhaseResult, LpmError> {
    maybe_test_pause_before_local_materialization();
    verify_local_packages_match_resolution(input.project_dir, &input.packages)?;
    let OnlineFetchPhaseInput {
        start,
        arc_client,
        route_table,
        project_dir,
        policy_project_dir,
        trusted_dependencies_override,
        self_package_name,
        mut packages,
        mut packages_for_lockfile,
        store,
        store_v2_handle,
        fetch_semaphore,
        download_concurrency,
        fetch_extract_limiter,
        v2_streaming_lane,
        fetch_coord,
        install_accounting,
        mut speculation_join,
        mut fetch_overlap_join,
        preclassification_overlap_drain: mut pre_drained_overlap,
        spec_tracker,
        gate_stats,
        current_patches,
        current_lockfile_patches,
        require_locked_applied_patches,
        dedupe_identical_overlapping_range_patches,
        lockfile_provenance,
        trust_policy,
        used_lockfile,
        verified_local_archives,
        fresh_non_registry_materialized,
        lockfile_peer_context_authoritative,
        defer_link_for_peer_validation,
        force,
        force_security_floor,
        allow_new,
        effective_min_age_secs,
        release_age_policy,
        release_age_strict,
        release_age_checks_locked_versions,
        release_age_managed_cooldown_active,
        release_age_allow_unverifiable_registries,
        release_age_setting,
        minimum_release_age_exclude,
        mut drift_ignore_policy,
        mut verify_policy,
        global_config,
        lpm_root,
        provenance_timings,
        json_output,
        streaming_fetch,
        timing_detail_mode,
        slow_package_timings,
        linker_mode,
        compatibility_bin_names,
        defer_script_detach,
        defer_hidden_fallback,
        omit_policy_is_default,
        strict_peer_dependencies,
        removed_peers_empty,
        allow_unify_under_security_gates,
        workspace_member_names,
        also_verify_integrities,
        unverified_empty_deps_remote_tarballs,
        override_set,
        auto_install_peers,
        frozen_lockfile_active,
        ambient_peer_installs,
    } = input;
    let mut skipped_optional_downloads = false;
    let mut spec_stats = SpeculativeStats::default();
    let mut walker_summary_final: Option<lpm_resolver::WalkerSummary> = None;
    // Step 3: Download & store (parallel).: `store` is
    // already bound above — speculative dispatcher writes into it
    // during resolve, so by the time we reach here the store may hold
    // tarballs the cache check below picks up as hits.
    let wf_fetch_start_ms = start.elapsed().as_millis();
    let fetch_start = Instant::now();
    let fetch_plan_start = Instant::now();
    let mut fetch_stage_timings = FetchStageTimings::default();
    let v2_link_task_timings = V2LinkTaskTimings::default();
    let workspace_coordinator = workspace_materialization::current();
    let blocked_set_prefetch = (!used_lockfile).then(|| {
        Arc::new(lifecycle::BlockedSetMetadataPrefetch::new(
            arc_client.clone(),
            Arc::new(route_table.clone()),
            workspace_coordinator.clone(),
            &packages,
        ))
    });
    if !force
        && let (Some(coordinator), Some(store_v2)) =
            (workspace_coordinator.as_ref(), store_v2_handle.as_ref())
    {
        let (virtual_store_root, is_shared_store) =
            lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
        if !crate::linker_config::should_trust_existing_local_store(
            project_dir,
            &virtual_store_root,
            is_shared_store,
        ) {
            coordinator.start_union_object_validation(Arc::clone(store_v2));
        }
    }
    let preclassification_overlap_drain = match pre_drained_overlap.take() {
        Some(drain) => Some(drain),
        None if fetch_overlap_join
            .as_ref()
            .is_some_and(FetchOverlapJoin::workspace_shared) =>
        {
            Some(
                fetch_overlap_join
                    .take()
                    .expect("workspace-shared overlap join is present")
                    .drain()
                    .await?,
            )
        }
        None => None,
    };

    // Aggregation buffer for fetch writeback. Populated inside the fetch
    // block with the URL that served each package. Keyed on PackageKey so a registry react@19.0.0
    // and a tarball-URL react@19.0.0 don't clobber each other's writeback.
    let mut fresh_urls: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut integrity_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut warm_authoritative_keys: HashSet<String> = HashSet::new();

    // Pre-compute the per-target patch fingerprint map so each `LinkTarget`
    // carries its own `Some("p-…")` when patched. v2's GraphKey folds it in,
    // splitting patched installs into project-isolated link entries.
    let patch_fingerprints = compute_patch_fingerprints(
        current_patches,
        current_lockfile_patches,
        Some(project_dir),
        require_locked_applied_patches,
        dedupe_identical_overlapping_range_patches,
        packages.iter().map(|pkg| {
            (
                pkg.name.as_str(),
                pkg.version.as_str(),
                pkg.integrity.as_deref(),
            )
        }),
    )?;

    if used_lockfile {
        use futures::stream::{self, StreamExt as _, TryStreamExt as _};

        let mut local_archives = Vec::new();
        for package in &packages {
            let Ok(lpm_lockfile::Source::Tarball { url }) = package.source_kind() else {
                continue;
            };
            let Some(path) = url.strip_prefix("file:") else {
                continue;
            };
            let allowed_by_manifest = project_dir
                .join(path)
                .canonicalize()
                .ok()
                .is_some_and(|canonical| verified_local_archives.contains_key(&canonical));
            if !allowed_by_manifest {
                validate_local_tarball_raw_path(path).map_err(LpmError::Lockfile)?;
            }
            let sri = package
                .integrity
                .as_deref()
                .ok_or_else(|| {
                    LpmError::Lockfile(format!(
                        "local archive {} has no locked integrity",
                        package.name
                    ))
                })?
                .to_string();
            local_archives.push((project_dir.join(path), sri));
        }

        if !local_archives.is_empty() {
            let verified_local_archives = Arc::new(verified_local_archives);
            stream::iter(local_archives.into_iter().map(|(archive_path, sri)| {
                let store = store.clone();
                let store_v2 = store_v2_handle.clone();
                let verified_local_archives = Arc::clone(&verified_local_archives);
                async move {
                    tokio::task::spawn_blocking(move || -> Result<(), LpmError> {
                        let (file, metadata) =
                            lpm_common::open_regular_file_nonblocking(&archive_path)
                                .map_err(LpmError::Io)?;
                        if metadata.len() > MAX_LOCAL_TARBALL_BYTES {
                            return Err(LpmError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!(
                                    "file is {} bytes; exceeds local-tarball ceiling of {} bytes",
                                    metadata.len(),
                                    MAX_LOCAL_TARBALL_BYTES
                                ),
                            )));
                        }

                        let replay_stamp_matches = !force
                            && archive_path
                                .canonicalize()
                                .ok()
                                .and_then(|canonical| verified_local_archives.get(&canonical))
                                .is_some_and(|&(expected_len, expected_mtime)| {
                                    metadata.len() == expected_len
                                        && metadata.modified().ok() == Some(expected_mtime)
                                });

                        if let Some(store_v2) = store_v2.as_deref() {
                            if replay_stamp_matches && store_v2.reusable_object_dir(&sri)?.is_some()
                            {
                                return Ok(());
                            }
                            store_v2.extract_object_from_file_handle(
                                file,
                                &sri,
                                Some(MAX_LOCAL_TARBALL_BYTES),
                            )?;
                        } else {
                            let content_hash = sri_to_sha256_hex(&sri).ok_or_else(|| {
                                LpmError::Lockfile(
                                    "local archive requires SHA-256 integrity".to_string(),
                                )
                            })?;
                            if replay_stamp_matches && store.has_local_tarball(&content_hash) {
                                return Ok(());
                            }
                            store.store_local_tarball_at_cas_path_from_file_handle(
                                &content_hash,
                                file,
                                &sri,
                                MAX_LOCAL_TARBALL_BYTES,
                            )?;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!("local archive verify task panicked: {error}"))
                    })?
                }
            }))
            .buffer_unordered(8)
            .try_collect::<Vec<()>>()
            .await?;
        }
    }

    // Event-driven link mode runs per-package work inside the fetch pipeline,
    // parallel with sibling tarball downloads, then runs final project wiring
    // as one batch. `LPM_SERIAL_LINK=1` reverts to the single-shot
    // `link_packages` path.
    let serial_link = defer_link_for_peer_validation
        || !current_patches.is_empty()
        || linker_mode == lpm_linker::LinkerMode::Hoisted
        || std::env::var("LPM_SERIAL_LINK").is_ok_and(|v| v == "1");
    let v2_mode = store_v2_handle.is_some();
    let strict_hoist = match linker_mode {
        lpm_linker::LinkerMode::Isolated => true,
        lpm_linker::LinkerMode::Hoisted => false,
        lpm_linker::LinkerMode::Linked => {
            crate::linker_config::resolve_effective_strict_hoist_for_project(project_dir)
        }
    };
    let virtual_store_mode = {
        let pkg_content = lpm_common::read_text_file_capped(
            &project_dir.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .unwrap_or_default();
        crate::linker_config::resolve_effective_virtual_store_for_linker_from_bytes(
            linker_mode,
            crate::linker_config::current_virtual_store_override(),
            &pkg_content,
            global_config,
            project_dir,
        )
        .map_err(LpmError::Config)?
    };
    let workspace_fallback_root = crate::linker_config::workspace_global_fallback_root(
        project_dir,
        linker_mode,
        virtual_store_mode,
        strict_hoist,
    );
    let isolate_for_strict_hoist = linker_mode == lpm_linker::LinkerMode::Hoisted
        || virtual_store_mode == lpm_linker::VirtualStoreMode::Global
        || crate::linker_config::member_strict_hoist_differs_from_workspace_root(
            project_dir,
            strict_hoist,
            global_config,
        );
    let provenance_or_cooldown_active =
        (!allow_new && release_age_strict && effective_min_age_secs > 0)
            || trust_policy.trust_policy().is_no_downgrade()
            || crate::provenance_fetch::VerificationScope::from_config(
                global_config.get_sigstore_scope().as_deref(),
            )
            .is_ok_and(|scope| scope.verifies_all())
            || crate::provenance_fetch::AvailabilityMode::from_config(
                global_config.get_sigstore_availability().as_deref(),
            )
            .is_ok_and(|mode| mode.is_strict())
            || {
                let cached_policy = super::linking::cached_security_policy(policy_project_dir);
                let effective_trusted =
                    trusted_dependencies_override.unwrap_or(&cached_policy.trusted_dependencies);
                matches!(
                    effective_trusted,
                    lpm_workspace::TrustedDependencies::Rich(map) if !map.is_empty()
                )
            };
    let can_unify_optional_peers = v2_mode
        && !serial_link
        && !strict_hoist
        && !isolate_for_strict_hoist
        && omit_policy_is_default
        && !strict_peer_dependencies
        && removed_peers_empty
        && allow_unify_under_security_gates
        && !provenance_or_cooldown_active
        && (!used_lockfile || lockfile_peer_context_authoritative)
        && lpm_linker::v2::resolve_virtual_store_root(project_dir).1
        && packages.iter().all(|p| {
            p.instance_id.is_some()
                && (!matches!(
                    p.source_kind(),
                    Ok(lpm_lockfile::Source::Registry { .. }
                        | lpm_lockfile::Source::Tarball { .. }
                        | lpm_lockfile::Source::Git { .. })
                ) || p.integrity.as_deref().is_some_and(names_stored_object))
        });
    let applied_optional_peer_unification = if can_unify_optional_peers
        && let Some(index) = workspace_coordinator
            .as_ref()
            .and_then(|coordinator| coordinator.optional_peer_index())
    {
        index.apply_to_importer(
            project_dir,
            &mut packages,
            &mut packages_for_lockfile,
            workspace_member_names,
        )
    } else {
        super::optional_peer_unification::AppliedOptionalPeerUnification::default()
    };
    let unified_optional_peer_ids = applied_optional_peer_unification.injected_provider_ids;
    let unified_optional_peer_edges = applied_optional_peer_unification.injected_consumer_edges;
    let original_link_target_len = packages
        .len()
        .saturating_sub(unified_optional_peer_ids.len());

    // Build link targets up front so the event-driven path can start
    // per-package linking as each tarball lands.
    // `LinkTarget` fields don't depend on fetch completion — just on
    // resolver output — so building them here is safe. Reused by both
    // the event-driven and serial link paths.
    let source_index = Arc::new(source_dependency_index(&packages));
    let linked_member_dirs = workspace::linked_member_dirs_for_packages(project_dir, &packages);
    let virtual_store = store_v2_handle.is_some();
    let mut graph_linked_members = Vec::new();
    let mut link_targets: Vec<Arc<LinkTarget>> = packages
        .iter()
        .map(|p| -> Result<Arc<LinkTarget>, LpmError> {
            let linked_member_dir = p.linked_member_dir(project_dir, &linked_member_dirs);
            let materialization =
                p.link_materialization(linked_member_dir.is_some(), virtual_store);
            graph_linked_members.extend(linked_member_dir);
            let store_path = if virtual_store
                && matches!(materialization, lpm_linker::Materialization::CasBacked)
                && matches!(p.source_kind(), Ok(lpm_lockfile::Source::Registry { .. }))
            {
                PathBuf::new()
            } else {
                p.store_path_or_err(&store, project_dir, None)?
            };
            let patch_fingerprint = (!patch_fingerprints.is_empty())
                .then(|| {
                    patch_fingerprints
                        .get(&(p.name.clone(), p.version.clone()))
                        .cloned()
                })
                .flatten();
            Ok(Arc::new(LinkTarget {
                name: p.name.clone(),
                version: p.version.clone(),
                store_path,
                dependencies: link_dependencies_for_package(p, &source_index)?,
                aliases: p.aliases.clone(),
                is_direct: p.is_direct,
                root_link_names: p.root_link_names.clone(),
                wrapper_id: p.wrapper_id_for_source(),
                materialization,
                peers: p.peers.clone(),
                patch_fingerprint,
            }))
        })
        .collect::<Result<_, _>>()?;
    workspace::note_graph_linked_members(graph_linked_members);
    if store_v2_handle.is_some() && linker_mode != lpm_linker::LinkerMode::Hoisted {
        super::linking::apply_pnpm_public_hoist_patterns_to_link_targets(
            policy_project_dir,
            &mut link_targets[..original_link_target_len],
            self_package_name,
        );
    }

    if let Some(store_v2) = store_v2_handle.as_ref() {
        fetch_stage_timings.local_source_count +=
            populate_local_folder_objects(project_dir, &link_targets, store_v2).await?;
    }
    // Under v2 mode, `link_packages_v2` needs the full LinkTarget set in one
    // batch so the GraphKey pre-pass can resolve cross-references. The v2
    // event-driven path below uses a separate prepare/one/finalize split.
    let mut event_driven_link = !workspace_resolution::active()
        && !serial_link
        && !v2_mode
        && matches!(linker_mode, lpm_linker::LinkerMode::Isolated);

    // Collection of per-package link handles. Cached packages push into this
    // before the fetch loop; fetch tasks push as each tarball materializes.
    // Awaited during the link-finalize step below.
    let mut event_link_handles: Vec<LinkHandle> = Vec::new();

    // Predicate: the v2 plan can be precomputed BEFORE fetch iff every
    // CAS-backed target arrives with both
    // (a) the SRI its object is stored under: a sha512 one. A fetch stores
    // the object under the sha512 it computes and records that for the
    // target, and a graph key covers each package's source, so a plan
    // made from a declared sha1 or sha256 would name other entries than
    // the links after the fetch and the next install look for; and
    // (b) resolver-threaded peers (`LinkTarget.peers` populated, or
    // the package declares no peer dependencies).
    // Otherwise `link_v2_prepare` would silently produce an
    // empty-peer-context graph key for any target whose peers are
    // discovered post-fetch by reading `objects/<sri>/package.json`,
    // diverging from the serial path. On predicate failure we fall
    // through to today's serial v2 link at the link stage.
    //
    // Local-source targets now get synthetic v2 objects keyed by a
    // stable sha512 of their resolved source identity, so they stay in
    // the same target set as CAS-backed packages during GraphKey
    // derivation and link-entry population.
    //
    // Mode independence: `link_v2_prepare` / `link_v2_one` /
    // `link_v2_finalize` are linker-mode-agnostic for per-package
    // work. Virtual-store link entries under `v2/links/<key>/` share one
    // canonical key across Isolated and Hoisted modes, and
    // `link_v2_finalize` handles project-side wiring identically across modes.
    // So the gate does NOT require Isolated — the default Hoisted mode is
    // fully supported.
    let member_runtime_abi = super::linking::workspace_member_runtime_abi_scope(project_dir);
    let v2_targets_pre: Vec<lpm_linker::v2::V2Target> = if v2_mode
        && !serial_link
        && member_runtime_abi.is_none()
        // Which packages get an entry of the project's own depends on their
        // install scripts, which are known once they are fetched.
        && virtual_store_mode != lpm_linker::VirtualStoreMode::Global
    {
        let scopes = super::linking::ProjectScopes::new(project_dir, &packages);
        let mut acc: Vec<lpm_linker::v2::V2Target> = Vec::with_capacity(link_targets.len());
        let mut all_have_sri = true;
        for (lt, p) in link_targets.iter().zip(packages.iter()) {
            let instance_id = p.instance_id.expect("link inputs have exact instance IDs");
            match lt.materialization {
                lpm_linker::Materialization::CasBacked => match p.integrity.as_deref() {
                    Some(sri) if names_stored_object(sri) => acc.push(lpm_linker::v2::V2Target {
                        instance_id,
                        target: Arc::clone(lt),
                        dependency_targets: p.dependency_targets.clone(),
                        peer_targets: p.peer_targets.clone(),
                        source_sri: sri.to_string(),
                        runtime_abi: None,
                        script_scope: None,
                        project_scope: scopes.scope(&instance_id, lt)?,
                        project_scope_writes_beside_only: scopes
                            .writes_beside_only(&instance_id, lt),
                        verified_object_integrity: None,
                        fresh_object: None,
                        warm_object_hints: None,
                    }),
                    _ => {
                        all_have_sri = false;
                        break;
                    }
                },
                lpm_linker::Materialization::DirectorySource
                | lpm_linker::Materialization::LinkedDirectory => {
                    acc.push(lpm_linker::v2::V2Target {
                        instance_id,
                        target: Arc::clone(lt),
                        dependency_targets: p.dependency_targets.clone(),
                        peer_targets: p.peer_targets.clone(),
                        source_sri: local_source_sri_for_target(lt),
                        runtime_abi: None,
                        script_scope: None,
                        project_scope: scopes.scope(&instance_id, lt)?,
                        project_scope_writes_beside_only: scopes
                            .writes_beside_only(&instance_id, lt),
                        verified_object_integrity: None,
                        fresh_object: None,
                        warm_object_hints: None,
                    });
                }
            }
        }
        if all_have_sri { acc } else { Vec::new() }
    } else {
        Vec::new()
    };
    // Why `v2_linking_can_prepare_before_fetch` instead of
    // `LinkPlanV2::all_targets_have_resolver_threaded_peers`:
    // `LinkTarget.peers` is empty for THREE reasons documented on the
    // field — (a) package declares no peer deps, (b) all declared
    // peers absent from install set, (c) an old lockfile fast-path
    // didn't thread peers. (a) + (b) are legitimate empty results
    // from a live resolver or a current-schema lockfile; (c) is the
    // actual hazard the gate must catch.
    // The library helper `all_targets_have_resolver_threaded_peers`
    // uses `peers.is_empty()` as its sole signal, which conflates
    // (a)+(b) with (c) and would reject most installs (any package
    // with no peer deps fails it). On a fresh resolution, the
    // resolver always traverses peer-context. On a current-schema
    // lockfile fast path, the `peers` field is authoritative: empty
    // means "no resolved peers", not "unknown". Older lockfiles
    // remain conservative and fall back to serial v2.
    let mut v2_event_driven = v2_linking_can_prepare_before_fetch(
        v2_mode,
        serial_link,
        !v2_targets_pre.is_empty(),
        used_lockfile,
        lockfile_peer_context_authoritative,
    );

    // Plan + per-key V2Target index — both shared across the cache-hit
    // dispatch loop and every per-pkg fetch task. `Arc<LinkPlanV2>`
    // because the plan is read-only after build and lives across many
    // blocking tasks. Empty on the !v2_event_driven path; the link
    // stage falls through to `link_packages_v2` unchanged.
    let mut v2_plan: Option<std::sync::Arc<lpm_linker::v2::LinkPlanV2>> = if v2_event_driven {
        let store_v2 = Arc::clone(
            store_v2_handle
                .as_ref()
                .expect("v2_event_driven implies virtual-store store"),
        );
        let authoritative_peer_context = !used_lockfile || lockfile_peer_context_authoritative;
        let project_dir_buf = project_dir.to_path_buf();
        let compat_bins = compatibility_bin_names.to_vec();
        let coordinator_bg = workspace_coordinator.clone();
        let target_platform = lpm_common::platform::TargetPlatform::effective();
        let allow_trust_local_store = !force;
        let defer_store_pruning = crate::commands::install::in_recursive_install();
        let plan = tokio::task::spawn_blocking(move || {
            lpm_common::platform::with_sync_target_platform(target_platform, || {
                let mut plan = match (authoritative_peer_context, coordinator_bg.as_deref()) {
                    (true, Some(coordinator)) => lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names_and_graph_key_cache(
                            &project_dir_buf,
                            v2_targets_pre,
                            &store_v2,
                            linker_mode,
                            &compat_bins,
                            coordinator.graph_key_cache(),
                        ),
                    (true, None) => lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names(
                            &project_dir_buf,
                            v2_targets_pre,
                            &store_v2,
                            linker_mode,
                            &compat_bins,
                        ),
                    (false, Some(coordinator)) => lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names_and_graph_key_cache(
                            &project_dir_buf,
                            v2_targets_pre,
                            &store_v2,
                            linker_mode,
                            &compat_bins,
                            coordinator.graph_key_cache(),
                        ),
                    (false, None) => lpm_linker::v2::link_v2_prepare_with_compatibility_bin_names(
                            &project_dir_buf,
                            v2_targets_pre,
                            &store_v2,
                            linker_mode,
                            &compat_bins,
                        ),
                }?;
                if virtual_store_mode == lpm_linker::VirtualStoreMode::Global {
                    crate::prune_registration::register_before_linking(&project_dir_buf)?;
                    plan = plan
                        .with_virtual_store_mode(virtual_store_mode, &store_v2)
                        .with_workspace_fallback(workspace_fallback_root);
                } else if isolate_for_strict_hoist {
                    plan = plan.with_isolated_virtual_store()?;
                }
                let resolved_import_method = store_v2.package_import_method();
                let recorded_import_method =
                    crate::linker_config::recorded_install_hash_package_import_method(
                        &project_dir_buf,
                    );
                let import_method_tightened =
                    crate::linker_config::package_import_method_tightened(
                        recorded_import_method,
                        resolved_import_method,
                    );
                let trust_local_store = allow_trust_local_store
                    && crate::linker_config::should_trust_existing_local_store(
                        &project_dir_buf,
                        &plan.virtual_store_root,
                        plan.is_shared_workspace_store,
                    );
                let (single_flight_shared, shared_created_fresh, shared_store_index) =
                    if plan.is_shared_workspace_store
                        && let Some(coordinator) = coordinator_bg.as_deref()
                    {
                        (
                            true,
                            coordinator
                                .is_shared_virtual_store_created_fresh(&plan.virtual_store_root),
                            Some(coordinator.shared_store_index_for(&plan.virtual_store_root)),
                        )
                    } else {
                        (false, false, None)
                    };
                let mut plan = plan
                    .with_strict_hoist(strict_hoist)
                    .with_package_import_method(resolved_import_method)
                    .with_import_method_tightened(import_method_tightened)
                    .with_trust_existing_local_store(trust_local_store)
                    .with_deferred_store_pruning(defer_store_pruning)
                    .with_defer_script_detach(defer_script_detach)
                    .with_defer_hidden_fallback(defer_hidden_fallback)
                    .with_shared_store_direct_stage(single_flight_shared, shared_created_fresh);
                if let Some(shared_index) = shared_store_index {
                    plan = plan.with_shared_store_index(shared_index);
                }
                Ok::<_, LpmError>(plan)
            })
        })
        .await
        .map_err(|e| LpmError::Internal(format!("link_v2_prepare task failed: {e}")))??;
        // If per-package event-driven linking will write into this project's own
        // `<project>/node_modules/.lpm/`, begin the workspace project state
        // transaction first so a sibling failure rolls back the created directory.
        if !plan.is_shared_workspace_store {
            super::workspace_project_state::enter(project_dir).map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to snapshot project state before workspace install at {}: {error}",
                        project_dir.display()
                    ),
                ))
            })?;
        }
        Some(std::sync::Arc::new(plan))
    } else {
        None
    };
    let v2_target_by_instance = match v2_plan.as_ref() {
        Some(plan) => event_link_targets_by_instance(&packages, &plan.augmented_targets)?,
        None => HashMap::new(),
    };

    // Per-package v2 link handles populated by both the cache-hit
    // short-circuits below and the fetch tasks further down. Drained
    // at the link stage and folded into the LinkResult.
    let v2_link_task_semaphore = workspace_coordinator.as_ref().map_or_else(
        || {
            Arc::new(Semaphore::new(v2_link_task_concurrency(
                v2_target_by_instance.len(),
            )))
        },
        |coordinator| coordinator.v2_link_task_semaphore(),
    );
    let mut v2_event_link_handles: Vec<V2LinkHandle> = Vec::new();
    fetch_stage_timings.plan_ms = fetch_plan_start.elapsed().as_millis();
    let v2_prevalidate_start = Instant::now();
    // Invert warm lookup order: check `links/<graph-key>/` via WarmLinkIndex
    // FIRST before touching `objects/<sri>/`. Every hit is already materialized
    // and verified in the virtual store, skipping both object prevalidation and
    // per-package blocking link tasks.
    let mut warm_link_hits: HashMap<lpm_common::PackageInstanceId, V2LinkTaskResult> =
        HashMap::new();
    let mut warm_index_hit_count = 0usize;
    if !force
        && v2_mode
        && v2_event_driven
        && let (Some(store_v2), Some(plan)) = (store_v2_handle.as_ref(), v2_plan.as_ref())
    {
        // Fast O(1) claim of link entries already fused by workspace replay
        // prefetch during this install session (zero disk stats or link tasks).
        if !fetch_coord.fused_v2_links.is_empty() {
            for p in &packages {
                if let Some(instance_id) = p.instance_id
                    && let Some(target) = v2_target_by_instance.get(&instance_id)
                    && let Ok(graph_key) = plan.graph_key_for(target)
                    && let Some(ready) = fetch_coord.get_fused_v2_link(store_v2, &graph_key, target)
                {
                    warm_link_hits.insert(instance_id, ready);
                }
            }
        }
        let probe_targets: Vec<(Arc<lpm_linker::v2::V2Target>, bool)> =
            if !plan.trust_existing_local_store || store_v2.security_analysis_policy().is_enabled()
            {
                Vec::new()
            } else {
                packages
                .iter()
                .filter(|p| {
                    p.instance_id
                        .is_none_or(|id| !warm_link_hits.contains_key(&id))
                        && !matches!(
                            p.source_kind(),
                            Ok(lpm_lockfile::Source::Directory { .. })
                                | Ok(lpm_lockfile::Source::Link { .. })
                        )
                        && !matches!(
                            p.source_kind(),
                            Ok(lpm_lockfile::Source::Tarball { url }) if url.starts_with("file:")
                        )
                })
                .filter_map(|p| {
                    let is_registry = install_package_is_registry_source(p);
                    p.instance_id
                        .and_then(|id| v2_target_by_instance.get(&id).cloned())
                        .map(|target| (target, is_registry))
                })
                .collect()
            };
        if !probe_targets.is_empty() {
            let store_v2_bg = std::sync::Arc::clone(store_v2);
            let plan_bg = std::sync::Arc::clone(plan);
            let warm_identity_batch = store_v2
                .reusable_object_validation_batch_with_expected_lookups(probe_targets.len());
            let meta_parent_verified = store_v2.verify_object_meta_parent();
            let probe_one = move |plan_ref: &lpm_linker::v2::LinkPlanV2,
                                  store_ref: &lpm_store::v2::Store,
                                  batch_ref: &lpm_store::v2::ReusableObjectValidationBatch,
                                  hints_batch: &mut lpm_linker::v2::WarmHitHintsBatch,
                                  target: &Arc<lpm_linker::v2::V2Target>,
                                  is_registry: bool|
                  -> Result<
                Option<(lpm_common::PackageInstanceId, V2LinkTaskResult)>,
                LpmError,
            > {
                // Targets that may require detaching previously hardlinked
                // writes-beside files must go through the tracked link path so
                // an aborted workspace member can never leave an untracked
                // `spawn_blocking` probe mutating `.lpm/` during rollback.
                if plan_ref.requires_reuse_detach(target) {
                    return Ok(None);
                }
                match lpm_linker::v2::link_v2_try_warm_hit_with_meta(plan_ref, target, store_ref)? {
                    Some((materialized, timings, meta)) => {
                        let manifest_identity = if is_registry || !target.source_sri.is_empty() {
                            let (identity, hints) = store_ref
                                .read_warm_manifest_identity_and_hints_in_batch(
                                    &target.source_sri,
                                    &materialized.destination,
                                    meta_parent_verified,
                                    Some((
                                        target.target.name.as_str(),
                                        target.target.version.as_str(),
                                    )),
                                    batch_ref,
                                );
                            if let Some(ref hints) = hints {
                                plan_ref.collect_warm_hit_hints(
                                    target,
                                    &materialized.destination,
                                    meta,
                                    hints,
                                    hints_batch,
                                );
                            }
                            identity
                        } else {
                            lpm_store::v2::WarmManifestIdentity::default()
                        };
                        Ok(Some((
                            target.instance_id,
                            V2LinkTaskResult {
                                materialized,
                                freshly_populated: false,
                                ms: timings.total_ms,
                                timings,
                                waits: LinkTaskWaits::default(),
                                joined: false,
                                manifest_identity,
                            },
                        )))
                    }
                    None => Ok(None),
                }
            };
            // Avoid waking the global Rayon thread pool on warm installs:
            // fan out large probe batches across Tokio's existing blocking pool.
            let worker_count = if probe_targets.len() >= 128 {
                let cpus = std::thread::available_parallelism().map_or(2, usize::from);
                let wanted = if cpus <= 4 {
                    cpus.clamp(1, 4)
                } else {
                    cpus.clamp(1, 8)
                };
                lpm_common::resources::blocking_pool_batch_workers(wanted)
            } else {
                1
            };
            let probed: Vec<(lpm_common::PackageInstanceId, V2LinkTaskResult)> =
                if worker_count <= 1 {
                    tokio::task::spawn_blocking(move || -> Result<Vec<_>, LpmError> {
                        let mut hits = Vec::with_capacity(probe_targets.len());
                        let mut hints_batch = lpm_linker::v2::WarmHitHintsBatch::default();
                        for (target, is_registry) in &probe_targets {
                            if let Some(hit) = probe_one(
                                &plan_bg,
                                &store_v2_bg,
                                &warm_identity_batch,
                                &mut hints_batch,
                                target,
                                *is_registry,
                            )? {
                                hits.push(hit);
                            }
                        }
                        plan_bg.apply_warm_hit_hints_batch(hints_batch, &store_v2_bg);
                        Ok(hits)
                    })
                    .await
                    .map_err(|e| LpmError::Store(format!("warm link probe task failed: {e}")))??
                } else {
                    let probe_targets = Arc::new(probe_targets);
                    let total = probe_targets.len();
                    let chunk_size = total.div_ceil(worker_count);
                    let mut join_set = tokio::task::JoinSet::new();
                    for start_idx in (0..total).step_by(chunk_size) {
                        let end_idx = (start_idx + chunk_size).min(total);
                        let targets_chunk = Arc::clone(&probe_targets);
                        let plan_chunk = Arc::clone(&plan_bg);
                        let store_chunk = Arc::clone(&store_v2_bg);
                        let batch_chunk = warm_identity_batch.clone();
                        join_set.spawn_blocking(move || -> Result<Vec<_>, LpmError> {
                            let mut hits = Vec::with_capacity(end_idx - start_idx);
                            let mut hints_batch = lpm_linker::v2::WarmHitHintsBatch::default();
                            for (target, is_registry) in &targets_chunk[start_idx..end_idx] {
                                if let Some(hit) = probe_one(
                                    &plan_chunk,
                                    &store_chunk,
                                    &batch_chunk,
                                    &mut hints_batch,
                                    target,
                                    *is_registry,
                                )? {
                                    hits.push(hit);
                                }
                            }
                            plan_chunk.apply_warm_hit_hints_batch(hints_batch, &store_chunk);
                            Ok(hits)
                        });
                    }
                    let mut all_hits = Vec::with_capacity(total);
                    while let Some(joined) = join_set.join_next().await {
                        let chunk_hits = joined.map_err(|e| {
                            LpmError::Store(format!("warm link probe task failed: {e}"))
                        })??;
                        all_hits.extend(chunk_hits);
                    }
                    all_hits
                };
            warm_index_hit_count = probed.len();
            for (id, result) in probed {
                warm_link_hits.insert(id, result);
            }
        }
    }

    let packages_needing_object_check: Vec<InstallPackage> = if warm_link_hits.is_empty() {
        Vec::new()
    } else {
        packages
            .iter()
            .filter(|p| {
                p.instance_id
                    .is_none_or(|id| !warm_link_hits.contains_key(&id))
            })
            .cloned()
            .collect()
    };
    let prevalidate_slice: &[InstallPackage] = if warm_link_hits.is_empty() {
        &packages
    } else {
        &packages_needing_object_check
    };

    let mut checked_pins = match store_v2_handle.as_deref() {
        Some(store_v2) if !force && v2_mode && !prevalidate_slice.is_empty() => {
            checked_pins_in_store(prevalidate_slice, store_v2)
        }
        _ => HashMap::new(),
    };
    if !force && v2_mode {
        for p in prevalidate_slice {
            let key = install_pkg_key(p);
            if !checked_pins.contains_key(&key)
                && let Some(prefetched_sri) =
                    fetch_coord.prefetched_sri_for_pin(&key, p.integrity.as_deref())
            {
                checked_pins.insert(key, prefetched_sri);
            }
        }
    }
    // What the store holds for the packages found through `checked_pins`,
    // by package key. Normally no bytes were checked against their pins by this
    // install so they stay apart from `integrity_map`, except when
    // `also_verify_integrities` upgrades a proven warm checked-pin hit and
    // records its stored `sha512` into `integrity_map` for lockfile writeback.
    let mut stored_integrities: HashMap<String, String> = HashMap::new();
    let v2_reusable_prevalidation = if !force && v2_mode && !prevalidate_slice.is_empty() {
        match store_v2_handle.as_ref() {
            Some(store_v2) => {
                if warm_index_hit_count == 0
                    && let Some(coordinator) = workspace_coordinator.as_ref()
                {
                    coordinator.start_union_object_validation(Arc::clone(store_v2));
                }
                prevalidate_v2_reusable_objects_with_fresh(
                    prevalidate_slice,
                    &checked_pins,
                    std::sync::Arc::clone(store_v2),
                    Some(&fetch_coord),
                )
                .await?
            }
            None => V2ReusablePrevalidation::empty(),
        }
    } else {
        V2ReusablePrevalidation::empty()
    };
    fetch_stage_timings.v2_reusable_prevalidate_ms = v2_prevalidate_start.elapsed().as_millis();
    fetch_stage_timings.v2_reusable_candidate_count =
        v2_reusable_prevalidation.candidate_count as u64;
    fetch_stage_timings.v2_reusable_concurrency = v2_reusable_prevalidation.concurrency as u64;
    fetch_stage_timings.v2_reusable_hit_count = v2_reusable_prevalidation.hit_count as u64;
    fetch_stage_timings.v2_reusable_validation = v2_reusable_prevalidation.validation_timings;

    // The v1 event-driven path mutates project-local wrappers, so recursive
    // resolve-ahead disables it until the deterministic commit turn.
    if event_driven_link {
        let v1_targets: Vec<LinkTarget> = link_targets.iter().map(|t| (**t).clone()).collect();
        lpm_linker::cleanup_stale_entries(project_dir, &v1_targets)?;
    }

    let mut to_download = Vec::new();
    let mut cached = 0usize;
    let mut cached_blocked_prefetch: Vec<(String, bool, String, PathBuf)> = Vec::new();
    let mut structured_warnings: Vec<serde_json::Value> = Vec::new();
    let mut seen_name_mismatches: HashSet<(String, String, String)> = HashSet::new();
    let mut cached_link_jobs = CachedLinkJobs::new(v2_reusable_prevalidation.hit_count);
    let cache_classify_start = Instant::now();
    let fetch_detail_timing_enabled = timing_detail_mode.enabled();

    for p in &packages {
        // --force: re-download everything to verify integrity against registry,
        // even if the store already has it. The store's extract-to-temp + atomic
        // rename handles the case where the existing entry is valid.
        //
        // Use a source-aware existence check. For Source::Tarball, this consults the
        // integrity-keyed CAS layout — a coincidentally-named
        // registry copy in the legacy `(name, version)` slot does
        // NOT satisfy the tarball dependency. Trust-on-first-use Source::Tarball
        // (no recorded integrity) returns false → fetch runs.
        //
        // — under v2 mode, a hit in v1's
        // `<HOME>/.lpm/store/v1/` does NOT mean v2's
        // `objects/<sri>/` is populated. Force a fetch so the v2
        // path repopulates the object. (follow-up:
        // detect-and-translate v1 → v2 to skip re-download for
        // already-extracted bytes.)
        //
        // Per-source carve-out: local sources (`Source::Directory`
        // / `Source::Link`) still skip the fetch loop, but under v2
        // they now flow through pre-populated synthetic objects
        // instead of a project-root-only post-link step.
        let is_local_source = matches!(
            p.source_kind(),
            Ok(lpm_lockfile::Source::Directory { .. }) | Ok(lpm_lockfile::Source::Link { .. })
        );
        let is_local_archive = matches!(
            p.source_kind(),
            Ok(lpm_lockfile::Source::Tarball { url }) if url.starts_with("file:")
        );
        if is_local_source && !v2_mode {
            fetch_stage_timings.local_source_count += 1;
        }

        // Local archives are materialized before this loop on fresh and locked
        // installs, including --force; they have no remote URL to fetch.
        if v2_mode && (is_local_source || is_local_archive) {
            let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
            fetch_stage_timings.link_dispatch_count += spawn_cached_v2_link_tasks(
                &mut cached_link_jobs,
                &mut v2_event_link_handles,
                v2_plan.as_ref(),
                store_v2_handle.as_ref(),
                &v2_link_task_semaphore,
                &workspace_coordinator,
            )?;
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
                link_dispatch_start,
            );
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            cached += 1;
            if v2_event_driven
                && let Some(plan) = v2_plan.as_ref()
                && let Some(target) = p
                    .instance_id
                    .and_then(|instance_id| v2_target_by_instance.get(&instance_id))
                    .cloned()
            {
                let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
                let plan_arc = std::sync::Arc::clone(plan);
                let store_arc = std::sync::Arc::clone(
                    store_v2_handle
                        .as_ref()
                        .expect("v2_event_driven implies virtual-store store"),
                );
                let handle = spawn_v2_link_task(
                    plan_arc,
                    target,
                    store_arc,
                    Arc::clone(&v2_link_task_semaphore),
                    workspace_coordinator.clone(),
                )?;
                fetch_stage_timings.link_dispatch_count += u64::from(handle.dispatched());
                v2_event_link_handles.push(handle);
                record_timing_detail_ms(
                    &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
                    link_dispatch_start,
                );
            }
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_local_source_ms,
                classification_start,
            );
            continue;
        }

        // When v2 mode is active AND the v2 object dir for this
        // package's SRI already exists (populated by a prior install
        // OR by the speculative pre-fetcher earlier in this install),
        // skip the fetch entirely. The v2 link dispatch reads
        // `objects/<sri>/` directly, so no per-package linker hint
        // is needed here — same shape as the v1 cache-hit gate
        // below.
        //
        // The v2 fetch path is idempotent (`extract_object_from_bytes`
        // short-circuits on object hits), so a duplicate fetch is safe but
        // wastes network on every package. Mock-registry workflow tests also
        // expect one tarball request per package.
        let package_key = install_pkg_key(p);
        let is_unified_provider = p
            .instance_id
            .is_some_and(|id| unified_optional_peer_ids.contains(&id));
        let pin = p.integrity.as_deref();
        let prefetched_sri = (!force && v2_mode)
            .then(|| fetch_coord.prefetched_sri_for_pin(&package_key, pin))
            .flatten();
        let stored_sri = prefetched_sri
            .as_deref()
            .or_else(|| pin.map(|pin| checked_pins.get(&package_key).map_or(pin, String::as_str)));
        let extra_verify_pins = also_verify_integrities.get(&package_key);
        let extra_verify_satisfied_in_store = extra_verify_pins.is_none_or(|pins| {
            v2_mode
                && stored_sri.is_some_and(|sri| {
                    store_v2_handle.as_deref().is_some_and(|store_v2| {
                        pins.iter().all(|extra_pin| {
                            store_v2
                                .checked_pin(&p.name, &p.version, extra_pin)
                                .as_deref()
                                == Some(sri)
                        })
                    })
                })
        });
        if extra_verify_satisfied_in_store
            && !warm_link_hits.is_empty()
            && let Some(instance_id) = p.instance_id
            && let Some(ready) = warm_link_hits.remove(&instance_id)
            && (is_local_source
                || stored_sri.is_none()
                || ready
                    .manifest_identity
                    .matches_requested_identity(&p.name, &p.version))
        {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            if install_package_is_registry_source(p) {
                let manifest_name_fallback;
                let manifest_name = match ready.manifest_identity.manifest_name.as_deref() {
                    Some(name) => Some(name),
                    None => {
                        manifest_name_fallback =
                            read_manifest_name_from_dir(&ready.materialized.destination);
                        manifest_name_fallback.as_deref()
                    }
                };
                check_registry_tarball_name_mismatch(
                    &p.name,
                    &p.version,
                    manifest_name,
                    &mut seen_name_mismatches,
                    &mut structured_warnings,
                    json_output,
                );
            }
            if !is_unified_provider {
                cached += 1;
                if blocked_set_prefetch.is_some()
                    && !store_v2_handle.as_deref().is_some_and(|s| {
                        s.is_verified_scriptless_pkg_dir(&ready.materialized.destination)
                    })
                    && install_package_is_registry_source(p)
                {
                    cached_blocked_prefetch.push((
                        p.name.clone(),
                        p.is_lpm,
                        p.version.clone(),
                        ready.materialized.destination.clone(),
                    ));
                }
            }
            if let (Some(coordinator), Some(plan), Some(target)) = (
                workspace_coordinator.as_deref(),
                v2_plan.as_deref(),
                v2_target_by_instance.get(&instance_id),
            ) && plan.is_shared_workspace_store
                && let Ok(graph_key) = plan.graph_key_for(target)
            {
                coordinator.record_shared_fallback_entry(graph_key.dir_name(), target);
            }
            if prefetched_sri.is_none() {
                warm_authoritative_keys.insert(package_key.clone());
            }
            if (extra_verify_pins.is_some() || prefetched_sri.is_some())
                && let Some(sri) = stored_sri
            {
                integrity_map
                    .entry(package_key.clone())
                    .or_insert_with(|| sri.to_owned());
            }
            spec_tracker.mark_consumed_if_completed(&package_key);
            fetch_stage_timings.link_dispatch_count += 1;
            v2_event_link_handles.push(V2LinkHandle::Ready(Box::new(ready)));
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_v2_reusable_hit_ms,
                classification_start,
            );
            continue;
        }
        let freshly_pre_resolved = fresh_non_registry_materialized.contains(&package_key);
        if extra_verify_satisfied_in_store
            && !force
            && v2_mode
            && !is_local_source
            && let Some(reusable_object) = stored_sri
                .and_then(|source_sri| v2_reusable_prevalidation.reusable(source_sri))
                .filter(|obj| obj.matches_requested_identity(&p.name, &p.version))
        {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            if install_package_is_registry_source(p) {
                let manifest_name_fallback;
                let manifest_name = match reusable_object.manifest_name.as_deref() {
                    Some(name) => Some(name),
                    None => {
                        let pkg_dir = if reusable_object.path.is_dir() {
                            reusable_object.path.clone()
                        } else if let (Some(store_v2), Some(sri)) =
                            (store_v2_handle.as_deref(), stored_sri)
                        {
                            store_v2
                                .resolved_object_dir(sri)
                                .unwrap_or_else(|_| reusable_object.path.clone())
                        } else {
                            reusable_object.path.clone()
                        };
                        manifest_name_fallback = read_manifest_name_from_dir(&pkg_dir);
                        manifest_name_fallback.as_deref()
                    }
                };
                check_registry_tarball_name_mismatch(
                    &p.name,
                    &p.version,
                    manifest_name,
                    &mut seen_name_mismatches,
                    &mut structured_warnings,
                    json_output,
                );
            }
            if !is_unified_provider {
                cached += 1;
                if blocked_set_prefetch.is_some()
                    && !reusable_object.no_lifecycle_scripts
                    && install_package_is_registry_source(p)
                {
                    let prefetch_dir = if reusable_object.path.is_dir() {
                        reusable_object.path.clone()
                    } else if let (Some(store_v2), Some(sri)) =
                        (store_v2_handle.as_deref(), stored_sri)
                    {
                        store_v2
                            .resolved_object_dir(sri)
                            .unwrap_or_else(|_| reusable_object.path.clone())
                    } else {
                        reusable_object.path.clone()
                    };
                    cached_blocked_prefetch.push((
                        p.name.clone(),
                        p.is_lpm,
                        p.version.clone(),
                        prefetch_dir,
                    ));
                }
            }
            if prefetched_sri.is_none() {
                warm_authoritative_keys.insert(package_key.clone());
            }
            if (extra_verify_pins.is_some() || prefetched_sri.is_some())
                && let Some(sri) = stored_sri
            {
                integrity_map
                    .entry(package_key.clone())
                    .or_insert_with(|| sri.to_owned());
            }
            spec_tracker.mark_consumed_if_completed(&package_key);
            if let Some(stored_sri) = stored_sri
                && pin != Some(stored_sri)
            {
                stored_integrities.insert(package_key.clone(), stored_sri.to_owned());
            }
            if v2_event_driven
                && let Some(target) = p
                    .instance_id
                    .and_then(|instance_id| v2_target_by_instance.get(&instance_id))
            {
                if let (Some(plan), Some(store_v2)) = (v2_plan.as_ref(), store_v2_handle.as_deref())
                    && let Ok(graph_key) = plan.graph_key_for(target)
                    && let Some(ready) = fetch_coord.get_fused_v2_link(store_v2, &graph_key, target)
                {
                    fetch_stage_timings.link_dispatch_count += 1;
                    v2_event_link_handles.push(V2LinkHandle::Ready(Box::new(ready)));
                } else {
                    let mut target = (**target).clone();
                    target.verified_object_integrity =
                        Some(reusable_object.object_integrity.clone());
                    target.warm_object_hints = Some(lpm_linker::v2::WarmObjectHints {
                        readonly_files: reusable_object.readonly_files,
                        clean_package_root: reusable_object.clean_package_root,
                        no_optional_peers: reusable_object.no_optional_peers,
                        no_lifecycle_scripts: reusable_object.no_lifecycle_scripts,
                        source_dir: Some(reusable_object.path.clone()),
                        published_record_identity: reusable_object.published_record_identity,
                        expected_file_count: reusable_object.expected_file_count,
                        expected_total_bytes: reusable_object.expected_total_bytes,
                    });
                    cached_link_jobs.push(p.unpacked_size, Arc::new(target));
                }
            }
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_v2_reusable_hit_ms,
                classification_start,
            );
            continue;
        }

        // Pre-resolve already downloaded, verified, and extracted remote
        // tarball and GitHub sources into the virtual store during this exact
        // install run; reuse them even under `--force` rather than downloading
        // the same archive twice.
        if freshly_pre_resolved
            && v2_mode
            && !is_local_source
            && let Some(v2_store) = store_v2_handle.as_deref()
            && let Some(source_sri) = p.integrity.as_deref()
            && let Ok(Some(reusable_object)) = v2_store.reusable_object(source_sri)
        {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            if prefetched_sri.is_none() {
                warm_authoritative_keys.insert(package_key.clone());
            }
            cached += 1;
            if v2_event_driven
                && let Some(target) = p
                    .instance_id
                    .and_then(|instance_id| v2_target_by_instance.get(&instance_id))
            {
                let mut target = (**target).clone();
                target.verified_object_integrity = Some(reusable_object.object_integrity);
                target.warm_object_hints = Some(lpm_linker::v2::WarmObjectHints {
                    readonly_files: reusable_object.readonly_files,
                    clean_package_root: reusable_object.clean_package_root,
                    no_optional_peers: reusable_object.no_optional_peers,
                    no_lifecycle_scripts: reusable_object.no_lifecycle_scripts,
                    source_dir: Some(reusable_object.path.clone()),
                    published_record_identity: reusable_object.published_record_identity,
                    expected_file_count: reusable_object.expected_file_count,
                    expected_total_bytes: reusable_object.expected_total_bytes,
                });
                cached_link_jobs.push(p.unpacked_size, Arc::new(target));
            }
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_v2_reusable_hit_ms,
                classification_start,
            );
            continue;
        }

        // — v1 → v2 cache-hit translation.
        //
        // When we're under v2 mode AND v1 already has the extracted
        // bytes for this package AND we know the SRI (lockfile-fast-
        // path or prior install populated `p.integrity`), copy the
        // bytes from `~/.lpm/store/v1/<name>/<version>/` into
        // `~/.lpm/store/v2/objects/<sri>/` instead of forcing a fresh
        // tarball download. The translation is bounded by a single
        // `copy_dir_recursively` (kernel CoW reflink on supporting
        // filesystems, plain copy elsewhere) — cheaper than the
        // network + extract round-trip.
        //
        // After translation, this package falls into the same
        // `cached += 1; continue;` slot as the v1 cache-hit gate
        // below, because the v2 link dispatch (around L5325) reads
        // `~/.lpm/store/v2/objects/<sri>/` directly and the object
        // is now populated.
        //
        // Falls through to the regular fetch path on any error — the
        // re-download is the correct fallback and matches pre- // behavior under v2 mode.
        if extra_verify_pins.is_none()
            && !force
            && v2_mode
            && !is_local_source
            && let Some(v2_store) = store_v2_handle.as_deref()
            && let Some(sri) = p.integrity.as_deref()
            && p.store_has_source_aware(&store, project_dir)
            && let Ok(v1_pkg_dir) = p.store_path_or_err(&store, project_dir, None)
        {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
            fetch_stage_timings.link_dispatch_count += spawn_cached_v2_link_tasks(
                &mut cached_link_jobs,
                &mut v2_event_link_handles,
                v2_plan.as_ref(),
                store_v2_handle.as_ref(),
                &v2_link_task_semaphore,
                &workspace_coordinator,
            )?;
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
                link_dispatch_start,
            );
            match v2_store.populate_object_from_v1(&v1_pkg_dir, sri) {
                Ok(_) => {
                    if install_package_is_registry_source(p) {
                        let v1_manifest_name =
                            lpm_store::v2::read_manifest_name_from_dir(&v1_pkg_dir);
                        check_registry_tarball_name_mismatch(
                            &p.name,
                            &p.version,
                            v1_manifest_name.as_deref(),
                            &mut seen_name_mismatches,
                            &mut structured_warnings,
                            json_output,
                        );
                    }
                    fetch_stage_timings.v1_to_v2_translate_count += 1;
                    if prefetched_sri.is_none() {
                        warm_authoritative_keys.insert(package_key.clone());
                    }
                    if !is_unified_provider {
                        cached += 1;
                    }
                    // Translation populated `objects/<sri>/`, so dispatch the
                    // v2 link entry immediately.
                    if v2_event_driven
                        && let Some(plan) = v2_plan.as_ref()
                        && let Some(target) = p
                            .instance_id
                            .and_then(|instance_id| v2_target_by_instance.get(&instance_id))
                            .cloned()
                    {
                        let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
                        let plan_arc = std::sync::Arc::clone(plan);
                        let store_arc = std::sync::Arc::clone(
                            store_v2_handle
                                .as_ref()
                                .expect("v2_event_driven implies virtual-store store"),
                        );
                        let handle = spawn_v2_link_task(
                            plan_arc,
                            target,
                            store_arc,
                            Arc::clone(&v2_link_task_semaphore),
                            workspace_coordinator.clone(),
                        )?;
                        fetch_stage_timings.link_dispatch_count += u64::from(handle.dispatched());
                        v2_event_link_handles.push(handle);
                        record_timing_detail_ms(
                            &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
                            link_dispatch_start,
                        );
                    }
                    record_timing_detail_ms(
                        &mut fetch_stage_timings.cache_classify_v1_to_v2_translate_ms,
                        classification_start,
                    );
                    continue;
                }
                Err(e) => {
                    fetch_stage_timings.v1_to_v2_translate_failure_count += 1;
                    record_timing_detail_ms(
                        &mut fetch_stage_timings.cache_classify_v1_to_v2_translate_ms,
                        classification_start,
                    );
                    tracing::debug!(
                        "v1→virtual-store translation for {}@{} failed: {e} (falling back to fetch)",
                        p.name,
                        p.version
                    );
                }
            }
        }

        if extra_verify_satisfied_in_store
            && (!force || is_local_archive || freshly_pre_resolved)
            && !v2_mode
            && p.store_has_source_aware(&store, project_dir)
        {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            if install_package_is_registry_source(p)
                && let Ok(v1_dir) = p.store_path_or_err(&store, project_dir, None)
            {
                let v1_manifest_name = lpm_store::v2::read_manifest_name_from_dir(&v1_dir);
                check_registry_tarball_name_mismatch(
                    &p.name,
                    &p.version,
                    v1_manifest_name.as_deref(),
                    &mut seen_name_mismatches,
                    &mut structured_warnings,
                    json_output,
                );
            }
            cached += 1;
            let downloaded_by_overlap = !force
                && fetch_coord
                    .prefetched_sri_for_pin(&package_key, pin)
                    .is_some();
            if !downloaded_by_overlap {
                warm_authoritative_keys.insert(package_key.clone());
            }
            fetch_stage_timings.v1_cache_hit_count += 1;
            spec_tracker.mark_consumed_if_completed(&package_key);
            // Spawn per-package link task immediately. This package is already
            // materialized in the store, so linking can run in parallel with
            // the fetch loop below.
            if event_driven_link {
                // Source-aware store path keeps the linker pointed at
                // the correct slot (tarball CAS for remote tarballs,
                // tarball-local CAS for file: tarballs, source
                // realpath for directory/link deps, registry CAS for
                // Registry). `store_has_source_aware()` returned true
                // above, so the SRI / source-path invariant holds —
                // `store_path_or_err` can't fail.
                let store_path = p.store_path_or_err(&store, project_dir, None)?;
                let target = LinkTarget {
                    name: p.name.clone(),
                    version: p.version.clone(),
                    store_path,
                    dependencies: link_dependencies_for_package(p, &source_index)?,
                    aliases: p.aliases.clone(),
                    is_direct: p.is_direct,
                    root_link_names: p.root_link_names.clone(),
                    wrapper_id: p.wrapper_id_for_source(),
                    materialization: p.materialization_for_source(),
                    peers: p.peers.clone(),
                    patch_fingerprint: patch_fingerprints
                        .get(&(p.name.clone(), p.version.clone()))
                        .cloned(),
                };
                let pd = project_dir.to_path_buf();
                let force_flag = force;
                let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
                fetch_stage_timings.link_dispatch_count += 1;
                event_link_handles.push(tokio::task::spawn_blocking(move || {
                    lpm_linker::link_one_package(&pd, &target, force_flag)
                }));
                record_timing_detail_ms(
                    &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
                    link_dispatch_start,
                );
            }
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_v1_cache_hit_ms,
                classification_start,
            );
        } else {
            let classification_start = timing_detail_start(fetch_detail_timing_enabled);
            to_download.push(p.clone());
            record_timing_detail_ms(
                &mut fetch_stage_timings.cache_classify_download_candidate_ms,
                classification_start,
            );
        }
    }
    if let Some(prefetch) = blocked_set_prefetch.as_ref()
        && !cached_blocked_prefetch.is_empty()
    {
        prefetch.check_cached_dirs_and_trigger(cached_blocked_prefetch);
    }
    // Bound metadata contention only when every job is a cached registry entry.
    let cached_link_semaphore = if !packages.is_empty()
        && cached_link_jobs.len() == packages.len()
        && workspace_coordinator.is_none()
    {
        Arc::new(Semaphore::new(v2_cached_link_task_concurrency(
            packages.len(),
        )))
    } else {
        Arc::clone(&v2_link_task_semaphore)
    };
    let link_dispatch_start = timing_detail_start(fetch_detail_timing_enabled);
    fetch_stage_timings.link_dispatch_count += spawn_cached_v2_link_tasks(
        &mut cached_link_jobs,
        &mut v2_event_link_handles,
        v2_plan.as_ref(),
        store_v2_handle.as_ref(),
        &cached_link_semaphore,
        &workspace_coordinator,
    )?;
    record_timing_detail_ms(
        &mut fetch_stage_timings.cache_classify_link_dispatch_ms,
        link_dispatch_start,
    );
    fetch_stage_timings.cache_classify_ms = cache_classify_start.elapsed().as_millis();

    let policy_gate_start = Instant::now();
    let drift_ignore_packages: Vec<String> = match &drift_ignore_policy {
        crate::provenance_fetch::DriftIgnorePolicy::IgnoreNames(names) => {
            let mut values: Vec<_> = names.iter().cloned().collect();
            values.sort();
            values
        }
        _ => Vec::new(),
    };
    let drift_ignore_unlock_authorized = if !matches!(
        drift_ignore_policy,
        crate::provenance_fetch::DriftIgnorePolicy::EnforceAll
    ) {
        crate::security_approval::ensure_project_unlock(
            crate::security_approval::ApprovalScope::ProvenanceIgnoreDrift,
            policy_project_dir,
            json_output,
            crate::security_approval::ApprovalSource::CliFlag,
            "This install waives provenance drift checks for this project.",
            None,
            &drift_ignore_packages,
        )?;
        true
    } else {
        false
    };
    if force_security_floor
        && !matches!(
            drift_ignore_policy,
            crate::provenance_fetch::DriftIgnorePolicy::EnforceAll
        )
        && !drift_ignore_unlock_authorized
    {
        let requested = match &drift_ignore_policy {
            crate::provenance_fetch::DriftIgnorePolicy::EnforceAll => "enforce-all".to_string(),
            crate::provenance_fetch::DriftIgnorePolicy::IgnoreAll => "ignore-all".to_string(),
            crate::provenance_fetch::DriftIgnorePolicy::IgnoreNames(names) => {
                let mut values: Vec<_> = names.iter().cloned().collect();
                values.sort();
                values.join(",")
            }
        };
        crate::security_floor::record_suppression(
            crate::security_floor::SuppressionRecord::new(
                crate::security_floor::GuardedControl::ProvenanceDriftWaiver,
                crate::security_floor::SuppressionSource::Cli,
                requested,
                "enforce-all",
            ),
            json_output,
        );
        drift_ignore_policy = crate::provenance_fetch::DriftIgnorePolicy::EnforceAll;
    }
    let (_resolved_runtime_sigstore, runtime_sigstore_source) =
        crate::provenance_fetch::EnforceMode::resolve_from_chain(
            std::env::var("LPM_PROVENANCE_ENFORCE").ok().as_deref(),
            || global_config.get_sigstore_verify(),
        );
    crate::security_approval::ensure_runtime_sigstore_posture(
        policy_project_dir,
        json_output,
        verify_policy.enforce,
        runtime_sigstore_source,
    )?;
    let unverified_provenance_packages: Vec<String> = match &verify_policy.skip {
        crate::provenance_fetch::SkipPolicy::Names(names) => {
            let mut values: Vec<_> = names.iter().cloned().collect();
            values.sort();
            values
        }
        _ => Vec::new(),
    };
    let unverified_provenance_unlock_authorized = if !matches!(
        verify_policy.skip,
        crate::provenance_fetch::SkipPolicy::None
    ) && !matches!(
        verify_policy.enforce,
        crate::provenance_fetch::EnforceMode::Off
    ) {
        crate::security_approval::ensure_runtime_sigstore_skip_authorized(
            policy_project_dir,
            json_output,
            &unverified_provenance_packages,
        )?;
        true
    } else {
        false
    };
    if force_security_floor
        && !matches!(
            verify_policy.skip,
            crate::provenance_fetch::SkipPolicy::None
        )
        && !matches!(
            verify_policy.enforce,
            crate::provenance_fetch::EnforceMode::Off
        )
        && !unverified_provenance_unlock_authorized
    {
        let requested = match &verify_policy.skip {
            crate::provenance_fetch::SkipPolicy::None => "none".to_string(),
            crate::provenance_fetch::SkipPolicy::All => "all".to_string(),
            crate::provenance_fetch::SkipPolicy::Names(names) => {
                let mut values: Vec<_> = names.iter().cloned().collect();
                values.sort();
                values.join(",")
            }
        };
        crate::security_floor::record_suppression(
            crate::security_floor::SuppressionRecord::new(
                crate::security_floor::GuardedControl::UnverifiedProvenance,
                crate::security_floor::SuppressionSource::Cli,
                requested,
                "none",
            ),
            json_output,
        );
        verify_policy.skip = crate::provenance_fetch::SkipPolicy::None;
    }
    let mut cooldown_policy = (*super::linking::cached_security_policy(policy_project_dir)).clone();
    cooldown_policy.minimum_release_age_secs = effective_min_age_secs;

    let publish_ages: HashMap<(String, String), u64> = if cooldown_policy.minimum_release_age_secs
        > 0
        && (!used_lockfile || release_age_checks_locked_versions)
    {
        publish_ages_from_resolved_metadata(&packages)
    } else {
        HashMap::new()
    };

    // Enforce minimumReleaseAge: block recently published packages unless --allow-new.
    // The default policy checks direct packages on fresh resolution only; LPM's strict
    // policy also revalidates lockfile replay from stored registry-published-at timestamps.
    if !allow_new
        && release_age_strict
        && cooldown_policy.minimum_release_age_secs > 0
        && (!used_lockfile || release_age_checks_locked_versions)
    {
        let mut names_needing_hydration: std::collections::BTreeMap<String, Option<String>> =
            std::collections::BTreeMap::new();
        for p in &packages {
            if p.instance_id
                .is_some_and(|id| unified_optional_peer_ids.contains(&id))
            {
                continue;
            }
            if p.is_lpm
                || !release_age_policy_applies_to_install_package(release_age_policy, p)
                || !install_package_is_registry_source(p)
            {
                continue;
            }
            let canonical = lpm_resolver::CanonicalKey::from_dep_name(&p.name);
            let parsed_version = lpm_resolver::NpmVersion::parse(&p.version).ok();
            let is_kept = parsed_version
                .as_ref()
                .is_some_and(|version| trust_policy.release_age_keeps(&canonical, version));
            if is_kept
                || minimum_release_age_exclude
                    .iter()
                    .any(|exclude| exclude.matches(&canonical, parsed_version.as_ref()))
            {
                continue;
            }
            if matches!(
                p.publish_time_evidence(),
                lpm_resolver::PublishTimeEvidence::MissingTimestamp
            ) {
                let entry = names_needing_hydration
                    .entry(p.name.clone())
                    .or_insert_with(|| p.packument_modified.clone());
                if entry.is_none() && p.packument_modified.is_some() {
                    *entry = p.packument_modified.clone();
                }
            }
        }
        let hydrated_release_times = crate::release_age_config::hydrate_missing_publish_times(
            &arc_client,
            &route_table,
            &names_needing_hydration,
        )
        .await?;

        let mut too_new = Vec::new();
        let mut hydrated_timestamps: HashMap<(String, String), String> = HashMap::new();
        let mut unverifiable_by_host: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<String>,
        > = std::collections::BTreeMap::new();
        for p in &mut packages {
            if p.instance_id
                .is_some_and(|id| unified_optional_peer_ids.contains(&id))
            {
                continue;
            }
            if !release_age_policy_applies_to_install_package(release_age_policy, p) {
                continue;
            }
            let canonical = lpm_resolver::CanonicalKey::from_dep_name(&p.name);
            let parsed_version = lpm_resolver::NpmVersion::parse(&p.version).ok();
            let is_kept = parsed_version
                .as_ref()
                .is_some_and(|version| trust_policy.release_age_keeps(&canonical, version));
            if is_kept
                || minimum_release_age_exclude
                    .iter()
                    .any(|exclude| exclude.matches(&canonical, parsed_version.as_ref()))
            {
                continue;
            }
            let key = (p.name.clone(), p.version.clone());
            let mut age_secs = publish_ages.get(&key).copied();
            if age_secs.is_none() {
                if p.is_lpm || !install_package_is_registry_source(p) {
                    continue;
                }
                let evidence = match p.publish_time_evidence() {
                    lpm_resolver::PublishTimeEvidence::OldEnoughByModified => {
                        lpm_resolver::PublishTimeEvidence::OldEnoughByModified
                    }
                    lpm_resolver::PublishTimeEvidence::Timestamp(ts) => {
                        lpm_resolver::PublishTimeEvidence::Timestamp(ts)
                    }
                    lpm_resolver::PublishTimeEvidence::MissingTimestamp => {
                        let hydrated = hydrated_release_times.get(&p.name).map_or(
                            lpm_resolver::PublishTimeEvidence::MissingTimestamp,
                            |rt| {
                                trust_policy.publish_time_evidence_from_release_times(
                                    rt,
                                    &p.version,
                                    p.packument_modified.as_deref(),
                                )
                            },
                        );
                        if let lpm_resolver::PublishTimeEvidence::Timestamp(ref ts) = hydrated {
                            p.registry_published_at = Some(ts.clone());
                            hydrated_timestamps.insert(key.clone(), ts.clone());
                        }
                        hydrated
                    }
                };
                match evidence {
                    lpm_resolver::PublishTimeEvidence::OldEnoughByModified => continue,
                    lpm_resolver::PublishTimeEvidence::Timestamp(ts) => {
                        age_secs = lpm_security::publish_age_secs(Some(&ts));
                    }
                    lpm_resolver::PublishTimeEvidence::MissingTimestamp => {
                        let registry_url =
                            registry_source_url_for(&p.name, &route_table, arc_client.as_ref());
                        if let crate::release_age_config::UnverifiableReleaseAgeAction::Warn {
                            registry_host,
                        } = crate::release_age_config::evaluate_unverifiable_release_age(
                            &p.name,
                            &p.version,
                            &registry_url,
                            release_age_policy,
                            release_age_managed_cooldown_active,
                            release_age_allow_unverifiable_registries,
                            true,
                        )? {
                            unverifiable_by_host
                                .entry(registry_host)
                                .or_default()
                                .insert(format!("{}@{}", p.name, p.version));
                        }
                        continue;
                    }
                }
            }
            let Some(age) = age_secs else {
                continue;
            };
            if age < cooldown_policy.minimum_release_age_secs {
                let remaining = cooldown_policy.minimum_release_age_secs.saturating_sub(age);
                let hours = remaining / 3600;
                let minutes = (remaining % 3600) / 60;
                too_new.push((p.name.clone(), p.version.clone(), hours, minutes));
            }
        }

        if !hydrated_timestamps.is_empty()
            && let Some(lockfile_packages) = packages_for_lockfile.as_deref_mut()
        {
            for lp in lockfile_packages {
                if let Some(ts) = hydrated_timestamps.get(&(lp.name.clone(), lp.version.clone())) {
                    lp.registry_published_at = Some(ts.clone());
                }
            }
        }

        if !too_new.is_empty() {
            if !json_output {
                output::warn(&format!(
                    "{} package(s) blocked by {} ({}s):",
                    too_new.len(),
                    release_age_setting.unwrap_or("minimumReleaseAge"),
                    cooldown_policy.minimum_release_age_secs,
                ));
                for (name, version, hours, minutes) in &too_new {
                    let name = lpm_common::sanitize_terminal_inline(name);
                    let version = lpm_common::sanitize_terminal_inline(version);
                    eprintln!(
                        "    {}@{} — {}h {}m remaining",
                        name, version, hours, minutes
                    );
                }
                //: three override paths, ordered narrowest
                // to broadest persistence:
                // (1) --min-release-age=0 per-install, numeric
                // (2) --allow-new per-install, blanket bypass
                // (3) package.json persistent, repo-wide
                eprintln!(
                    "  To override: {} for one package, {} or {} (this install), or set {} in package.json.",
                    "--min-release-age-exclude <pkg>".bold(),
                    "--min-release-age=0".bold(),
                    "--allow-new".bold(),
                    "\"lpm\": { \"minimumReleaseAge\": 0 }".dimmed(),
                );
            }
            return Err(LpmError::InstallPolicy(format!(
                "{} package(s) published too recently (minimumReleaseAge={}s). Use --min-release-age-exclude <pkg>, --allow-new, or --min-release-age=<dur> to override.",
                too_new.len(),
                cooldown_policy.minimum_release_age_secs,
            )));
        }
        if !unverifiable_by_host.is_empty() {
            let (_age_warnings, age_details) =
                crate::release_age_config::emit_unverifiable_release_age_warnings(
                    &unverifiable_by_host,
                    json_output,
                );
            structured_warnings.extend(age_details);
        }
    }

    // provenance-drift gate.
    //
    // For every resolved package with a prior approval that captured
    // `provenance_at_approval`, fetch the candidate version's
    // Sigstore attestation and compare identities. Block on
    // "provenance dropped" (axios signal) or "identity changed"
    // (publisher rotation without explicit re-approval).
    //
    // **Gating:** fresh resolution fetches and verifies candidate
    // attestations; lockfile replay validates and reuses artifact-bound
    // evidence without network access. `--allow-new` does NOT bypass
    // this gate because provenance and cooldown are orthogonal signals,
    // and the cooldown override doesn't imply acknowledgement of
    // publisher drift. The caller wires the
    // `--ignore-provenance-drift[-all]` override below.
    //
    // **Performance:** sequential fetches per package. The fetcher's
    // 7-day cache under `cache/metadata/attestations/` makes repeat
    // installs O(1) per package. Revisit concurrency if sequential
    // round-trips on first install prove too costly in practice.
    //
    // **Override short-circuit:** `--ignore-provenance-drift-all`
    // skips the entire gate (no trusted-dependencies read, no
    // per-package fetch), and `--ignore-provenance-drift <pkg>` skips
    // the per-package fetch for the named entries, unless strict
    // availability still needs each package's evidence. Both paths emit a
    // concise advisory to stderr so the waived drift is auditable
    // (users explicitly asked for the opt-out; silent skip would
    // hide that they're accepting a non-zero-risk identity).
    if !used_lockfile && drift_ignore_policy.ignores_all() && !json_output {
        output::warn(
            "provenance-drift check waived for this install by --ignore-provenance-drift-all",
        );
    }
    // Per-package `ProvenanceStatus` map for the install --json
    // envelope. Declared at this scope (rather than inside the
    // `if has_rich_approvals` block) so the JSON emission below at
    // the `blocked_packages` enumeration can consume it. Sparse —
    // only packages the drift gate fetched for are present; the
    // `blocked_to_json_with_provenance` helper omits the
    // `provenance` block when the key is absent.
    let mut install_provenance_status_map: HashMap<(String, String), lpm_common::ProvenanceStatus> =
        HashMap::new();
    let mut verified_provenance_for_lockfile = std::collections::BTreeMap::new();
    if !lockfile_provenance.is_empty() {
        for package in &packages {
            if package
                .instance_id
                .is_some_and(|id| unified_optional_peer_ids.contains(&id))
            {
                continue;
            }
            let lockfile_id = provenance_lockfile_id(package)?;
            let Some(evidence) = lockfile_provenance.get(&lockfile_id) else {
                continue;
            };
            crate::provenance_bundle::validate_locked_provenance(
                &package.name,
                &package.version,
                package.integrity.as_deref(),
                evidence,
            )?;
            verified_provenance_for_lockfile.insert(lockfile_id, evidence.clone());
        }
    }
    let verification_scope = crate::provenance_fetch::VerificationScope::from_config(
        global_config.get_sigstore_scope().as_deref(),
    )?;
    let availability_mode = crate::provenance_fetch::AvailabilityMode::from_config(
        global_config.get_sigstore_availability().as_deref(),
    )?;
    let trust_no_downgrade = trust_policy.trust_policy().is_no_downgrade();
    let pkg_subject_to_trust_policy: Option<Vec<bool>> = if trust_no_downgrade
        && (trust_policy.has_trust_policy_excludes()
            || trust_policy
                .trust_policy_ignore_after_cutoff_unix()
                .is_some())
    {
        Some(
            packages
                .iter()
                .map(|pkg| {
                    pkg.instance_id
                        .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
                        && trust_downgrade_applies_to_package(pkg, trust_policy)
                })
                .collect(),
        )
    } else {
        None
    };
    let any_package_subject_to_trust_policy = match &pkg_subject_to_trust_policy {
        Some(flags) => flags.iter().any(|&applies| applies),
        None => {
            trust_no_downgrade
                && packages.iter().any(|pkg| {
                    pkg.instance_id
                        .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
                })
        }
    };
    // Waiving drift waives the comparison with an approval's provenance,
    // not strict availability, which still needs each package's evidence.
    if !drift_ignore_policy.ignores_all()
        || verification_scope.verifies_all()
        || any_package_subject_to_trust_policy
        || availability_mode.is_strict()
    {
        let cached_policy = super::linking::cached_security_policy(policy_project_dir);
        let trusted = trusted_dependencies_override.unwrap_or(&cached_policy.trusted_dependencies);

        // Short-circuit the whole gate when there's no rich-form
        // approval to compare against. Projects with only legacy approvals
        // (or no `trustedDependencies` at all) skip the gate entirely: zero
        // network cost.
        let has_rich_approvals = matches!(
            trusted,
            lpm_workspace::TrustedDependencies::Rich(map) if !map.is_empty()
        );

        if has_rich_approvals
            || verification_scope.verifies_all()
            || any_package_subject_to_trust_policy
        {
            let cache_root = lpm_root.cache_metadata_attestations();
            let http = (!used_lockfile)
                .then(crate::provenance_bundle::ProvenanceHttpClient::build)
                .transpose()
                .map_err(|error| {
                    LpmError::Network(format!("failed to build provenance HTTP client: {error}"))
                })?;

            let mut drifted: Vec<DriftedPackage> = Vec::new();
            let prior_verified_names = if any_package_subject_to_trust_policy {
                locked_provenance_names(lockfile_provenance)
            } else {
                HashSet::new()
            };

            // On fresh resolution, pre-fetch and verify unique eligible
            // provenance bundles concurrently so network latency and Sigstore
            // verification run in parallel across packages while keeping
            // warnings, map inserts, drift reports, and error precedence
            // strictly in `packages` order.
            enum FreshProvenanceOutcome {
                Skipped(lpm_common::ProvenanceStatus),
                Verified(lpm_lockfile::LockedProvenance),
                Absent,
                TransportDegraded,
                VerificationRejected(String),
                OtherError(Option<LpmError>),
            }

            #[derive(Hash, PartialEq, Eq)]
            struct FreshProvenanceJobKey {
                is_lpm: bool,
                registry_url: String,
                name: String,
                version: String,
                integrity: Option<String>,
                skip_verify: bool,
            }

            let mut fresh_job_indices: Vec<Option<usize>> = Vec::new();
            let mut fresh_outcomes: Vec<FreshProvenanceOutcome> = Vec::new();
            if !used_lockfile {
                use futures::StreamExt as _;

                let http = http.as_ref().ok_or_else(|| {
                    LpmError::Network(
                        "provenance HTTP client unavailable during fresh resolution".to_string(),
                    )
                })?;
                let mut job_lookup: HashMap<FreshProvenanceJobKey, usize> =
                    HashMap::with_capacity(packages.len());
                let mut jobs: Vec<(usize, FreshProvenanceJobKey)> =
                    Vec::with_capacity(packages.len());
                fresh_job_indices.resize(packages.len(), None);

                for (pkg_idx, p) in packages.iter().enumerate() {
                    if p.instance_id
                        .is_some_and(|id| unified_optional_peer_ids.contains(&id))
                    {
                        continue;
                    }
                    if !install_package_is_registry_source(p) {
                        continue;
                    }
                    let pkg_trust_no_downgrade = match &pkg_subject_to_trust_policy {
                        Some(flags) => flags[pkg_idx],
                        None => trust_no_downgrade,
                    };
                    let provenance_reference = trusted.provenance_reference_for_candidate(
                        &p.name,
                        &p.version,
                        p.integrity.as_deref(),
                        None,
                    );
                    if provenance_reference.is_none()
                        && !verification_scope.verifies_all()
                        && !pkg_trust_no_downgrade
                        && !(availability_mode.is_strict()
                            && trusted
                                .binding_for_artifact(
                                    &p.name,
                                    &p.version,
                                    p.integrity.as_deref(),
                                    None,
                                )
                                .is_some())
                    {
                        continue;
                    }
                    let drift_waived = provenance_reference
                        .as_ref()
                        .is_some_and(|_| drift_ignore_policy.ignores_name(&p.name));
                    if drift_waived
                        && !verification_scope.verifies_all()
                        && !pkg_trust_no_downgrade
                        && !availability_mode.is_strict()
                    {
                        continue;
                    }
                    let skip_verify = verify_policy.should_skip_verification_for(&p.name);
                    if skip_verify
                        && pkg_trust_no_downgrade
                        && prior_verified_names.contains(p.name.as_str())
                    {
                        continue;
                    }
                    let registry_url =
                        registry_source_url_for(&p.name, &route_table, arc_client.as_ref());
                    let key = FreshProvenanceJobKey {
                        is_lpm: p.is_lpm,
                        registry_url,
                        name: p.name.clone(),
                        version: p.version.clone(),
                        integrity: p.integrity.clone(),
                        skip_verify,
                    };
                    let job_idx = match job_lookup.entry(key) {
                        std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            let idx = jobs.len();
                            let job = FreshProvenanceJobKey {
                                is_lpm: p.is_lpm,
                                registry_url: entry.key().registry_url.clone(),
                                name: p.name.clone(),
                                version: p.version.clone(),
                                integrity: p.integrity.clone(),
                                skip_verify,
                            };
                            entry.insert(idx);
                            jobs.push((idx, job));
                            idx
                        }
                    };
                    fresh_job_indices[pkg_idx] = Some(job_idx);
                }
                drop(job_lookup);

                if !jobs.is_empty() {
                    const INSTALL_PROVENANCE_CONCURRENCY: usize = 16;
                    let cache_root_ref = &cache_root;
                    let route_table_ref = &route_table;
                    let arc_client_ref = &arc_client;
                    let timings_ref = provenance_timings.as_ref();
                    let enforce_mode = verify_policy.enforce;
                    let total_jobs = jobs.len();
                    let fresh_drift_client = arc_client_ref.prefer_offline().then(|| {
                        arc_client_ref
                            .clone_with_config()
                            .with_prefer_offline(false)
                    });
                    let drift_client = fresh_drift_client.as_ref().unwrap_or(arc_client_ref);
                    let mut indexed_results: Vec<(usize, FreshProvenanceOutcome)> =
                        futures::stream::iter(jobs.into_iter().map(|(job_idx, job)| async move {
                            // Provenance drift verification must always read fresh metadata
                            // (never stale `--prefer-offline` cache entries).
                            let attestation_ref = if job.is_lpm {
                                match lpm_common::PackageName::parse(&job.name) {
                                    Ok(pkg_name) => lpm_registry::timing::with_metadata_purpose(
                                        lpm_registry::timing::MetadataPurpose::ProvenanceDrift,
                                        drift_client.get_package_metadata(&pkg_name),
                                    )
                                    .await
                                    .ok()
                                    .and_then(|meta| {
                                        meta.versions
                                            .get(&job.version)
                                            .and_then(|v| v.dist.as_ref())
                                            .and_then(|d| d.attestations.clone())
                                    }),
                                    Err(_) => None,
                                }
                            } else {
                                let route = route_table_ref.route_for_package(&job.name);
                                lpm_registry::timing::with_metadata_purpose(
                                    lpm_registry::timing::MetadataPurpose::ProvenanceDrift,
                                    drift_client.get_npm_metadata_routed(&job.name, route),
                                )
                                .await
                                .ok()
                                .and_then(|meta| {
                                    meta.versions
                                        .get(&job.version)
                                        .and_then(|v| v.dist.as_ref())
                                        .and_then(|d| d.attestations.clone())
                                })
                            };

                            let outcome = if job.skip_verify {
                                let raw = crate::provenance_fetch::fetch_unverified_snapshot(
                                    http,
                                    &job.registry_url,
                                    &job.name,
                                    &job.version,
                                    attestation_ref.as_ref(),
                                )
                                .await;
                                let status =
                                    crate::provenance_fetch::relabel_skip_status_for_enforce_mode(
                                        raw,
                                        enforce_mode,
                                    );
                                FreshProvenanceOutcome::Skipped(status)
                            } else {
                                match crate::provenance_fetch::fetch_provenance_evidence(
                                    http,
                                    cache_root_ref,
                                    crate::provenance_fetch::ProvenanceFetchRequest::new(
                                        &job.registry_url,
                                        &job.name,
                                        &job.version,
                                        job.integrity.as_deref(),
                                        attestation_ref.as_ref(),
                                    ),
                                    timings_ref,
                                )
                                .await
                                {
                                    Ok(crate::provenance_fetch::ProvenanceFetch::Verified(
                                        evidence,
                                    )) => FreshProvenanceOutcome::Verified(evidence),
                                    Ok(crate::provenance_fetch::ProvenanceFetch::Absent) => {
                                        FreshProvenanceOutcome::Absent
                                    }
                                    Ok(
                                        crate::provenance_fetch::ProvenanceFetch::TransportDegraded,
                                    ) => FreshProvenanceOutcome::TransportDegraded,
                                    Err(lpm_common::LpmError::ProvenanceVerification(reason)) => {
                                        FreshProvenanceOutcome::VerificationRejected(reason)
                                    }
                                    Err(other) => FreshProvenanceOutcome::OtherError(Some(other)),
                                }
                            };
                            (job_idx, outcome)
                        }))
                        .buffer_unordered(INSTALL_PROVENANCE_CONCURRENCY)
                        .collect()
                        .await;
                    indexed_results.sort_unstable_by_key(|(idx, _)| *idx);
                    debug_assert_eq!(indexed_results.len(), total_jobs);
                    fresh_outcomes = indexed_results
                        .into_iter()
                        .map(|(_, outcome)| outcome)
                        .collect();
                }
            }

            for (pkg_idx, p) in packages.iter().enumerate() {
                if p.instance_id
                    .is_some_and(|id| unified_optional_peer_ids.contains(&id))
                {
                    continue;
                }
                let pkg_trust_no_downgrade = match &pkg_subject_to_trust_policy {
                    Some(flags) => flags[pkg_idx],
                    None => trust_no_downgrade,
                };
                let prior_verified = prior_verified_names.contains(p.name.as_str());
                if !install_package_is_registry_source(p) {
                    if pkg_trust_no_downgrade && prior_verified && !used_lockfile {
                        return Err(provenance_downgrade_error(
                            &p.name,
                            &p.version,
                            "the candidate is a registry-to-local source substitution",
                        ));
                    }
                    continue;
                }
                let provenance_reference = trusted.provenance_reference_for_candidate(
                    &p.name,
                    &p.version,
                    p.integrity.as_deref(),
                    None,
                );
                // Strict availability holds every approved artifact to its
                // provenance, including one approved while its attestation
                // couldn't be fetched, whose approval recorded none.
                if provenance_reference.is_none()
                    && !verification_scope.verifies_all()
                    && !pkg_trust_no_downgrade
                    && !(availability_mode.is_strict()
                        && trusted
                            .binding_for_artifact(&p.name, &p.version, p.integrity.as_deref(), None)
                            .is_some())
                {
                    continue;
                }

                // Per-package override: user explicitly waived this
                // name. Emit a one-line advisory so the opt-out is
                // visible in the install log, then skip the fetch +
                // compare.
                let drift_waived = if let Some((approved_version, _)) =
                    provenance_reference.as_ref()
                {
                    if !drift_ignore_policy.ignores_name(&p.name) {
                        false
                    } else {
                        if !json_output {
                            let name = lpm_common::sanitize_terminal_inline(&p.name);
                            let version = lpm_common::sanitize_terminal_inline(&p.version);
                            let approved_version =
                                lpm_common::sanitize_terminal_inline(approved_version);
                            output::warn(&format!(
                                "{name}@{version} — provenance-drift check waived by \
                                 --ignore-provenance-drift (approved reference: v{approved_version})",
                            ));
                        }
                        true
                    }
                } else {
                    false
                };
                if drift_waived
                    && !verification_scope.verifies_all()
                    && !pkg_trust_no_downgrade
                    && !availability_mode.is_strict()
                {
                    continue;
                }
                let now_snapshot: Option<lpm_workspace::ProvenanceSnapshot> = if used_lockfile {
                    let provenance_key = provenance_lockfile_id(p)?;
                    let Some(evidence) = lockfile_provenance.get(&provenance_key) else {
                        // Name-level provenance history cannot distinguish an upgrade from
                        // versions and sources that already coexisted in this lockfile. Only a
                        // fresh resolution may classify missing evidence as a downgrade.
                        if availability_mode.is_strict() {
                            return Err(
                                crate::provenance_fetch::AvailabilityMode::missing_lockfile_evidence(
                                    &p.name, &p.version,
                                ),
                            );
                        }
                        continue;
                    };
                    crate::provenance_bundle::validate_locked_provenance(
                        &p.name,
                        &p.version,
                        p.integrity.as_deref(),
                        evidence,
                    )?;
                    let snapshot = evidence.snapshot.clone();
                    install_provenance_status_map.insert(
                        (p.name.clone(), p.version.clone()),
                        lpm_common::ProvenanceStatus::Verified(snapshot.clone()),
                    );
                    Some(snapshot)
                } else if verify_policy.should_skip_verification_for(&p.name) {
                    if pkg_trust_no_downgrade && prior_verified {
                        return Err(provenance_downgrade_error(
                            &p.name,
                            &p.version,
                            "verification is disabled or explicitly skipped for this version",
                        ));
                    }
                    let job_idx = fresh_job_indices[pkg_idx]
                        .expect("eligible fresh provenance package has scheduled job");
                    let status = match &fresh_outcomes[job_idx] {
                        FreshProvenanceOutcome::Skipped(status) => status.clone(),
                        _ => unreachable!("skip job always produces skipped outcome"),
                    };
                    install_provenance_status_map
                        .insert((p.name.clone(), p.version.clone()), status.clone());
                    status.into_snapshot_for_binding(&p.name, &p.version)?
                } else {
                    let job_idx = fresh_job_indices[pkg_idx]
                        .expect("eligible fresh provenance package has scheduled job");
                    let (snapshot_for_drift, status_for_map) = match &mut fresh_outcomes[job_idx] {
                        FreshProvenanceOutcome::Verified(evidence) => {
                            verified_provenance_for_lockfile
                                .insert(provenance_lockfile_id(p)?, evidence.clone());
                            let snap = evidence.snapshot.clone();
                            let status = lpm_common::ProvenanceStatus::Verified(snap.clone());
                            (Some(snap), status)
                        }
                        FreshProvenanceOutcome::Absent => {
                            if pkg_trust_no_downgrade && prior_verified {
                                return Err(provenance_downgrade_error(
                                    &p.name,
                                    &p.version,
                                    "this version has no attestation",
                                ));
                            }
                            availability_mode.require(
                                &lpm_common::ProvenanceStatus::Absent,
                                &p.name,
                                &p.version,
                            )?;
                            (
                                Some(lpm_workspace::ProvenanceSnapshot {
                                    present: false,
                                    ..Default::default()
                                }),
                                lpm_common::ProvenanceStatus::Absent,
                            )
                        }
                        FreshProvenanceOutcome::TransportDegraded => {
                            if pkg_trust_no_downgrade && prior_verified {
                                return Err(provenance_downgrade_error(
                                    &p.name,
                                    &p.version,
                                    "this version's attestation could not be retrieved",
                                ));
                            }
                            availability_mode.require(
                                &lpm_common::ProvenanceStatus::TransportDegraded,
                                &p.name,
                                &p.version,
                            )?;
                            (None, lpm_common::ProvenanceStatus::TransportDegraded)
                        }
                        FreshProvenanceOutcome::VerificationRejected(reason) => {
                            if pkg_trust_no_downgrade && prior_verified {
                                return Err(provenance_downgrade_error(
                                    &p.name,
                                    &p.version,
                                    &format!(
                                        "this version's attestation failed verification: {reason}"
                                    ),
                                ));
                            }
                            let status = lpm_common::ProvenanceStatus::VerificationRejected {
                                reason: reason.clone(),
                            };
                            let snapshot = match verify_policy.enforce {
                                crate::provenance_fetch::EnforceMode::Warn => {
                                    if !json_output {
                                        let pkg = lpm_common::sanitize_terminal_inline(&p.name);
                                        let ver = lpm_common::sanitize_terminal_inline(&p.version);
                                        let reason = lpm_common::sanitize_terminal_inline(reason);
                                        crate::output::warn(&format!(
                                            "provenance verification FAILED for {pkg}@{ver}: {reason}\n  \
                                         LPM_PROVENANCE_ENFORCE=warn — install proceeds without \
                                         verified provenance for this package. Re-run with \
                                         LPM_PROVENANCE_ENFORCE=deny (default) to refuse, or pass \
                                         `--unverified-provenance {pkg}` to opt out explicitly.",
                                        ));
                                    }
                                    tracing::warn!(
                                        target = "lpm::provenance",
                                        pkg = %p.name,
                                        version = %p.version,
                                        reason = %reason,
                                        enforce_mode = "warn",
                                        "install drift gate: verifier rejected bundle \
                                         under warn enforce-mode — degrading to NoDrift",
                                    );
                                    None
                                }
                                crate::provenance_fetch::EnforceMode::Off => None,
                                crate::provenance_fetch::EnforceMode::Deny => {
                                    install_provenance_status_map
                                        .insert((p.name.clone(), p.version.clone()), status);
                                    return Err(LpmError::ProvenanceVerification(reason.clone()));
                                }
                            };
                            (snapshot, status)
                        }
                        FreshProvenanceOutcome::OtherError(slot) => {
                            return Err(slot.take().unwrap_or_else(|| {
                                LpmError::Internal(format!(
                                    "provenance fetch failed for {}@{}",
                                    p.name, p.version
                                ))
                            }));
                        }
                        FreshProvenanceOutcome::Skipped(_) => {
                            unreachable!("verify job cannot produce skipped outcome")
                        }
                    };
                    install_provenance_status_map
                        .insert((p.name.clone(), p.version.clone()), status_for_map);
                    snapshot_for_drift
                };

                let Some((approved_version, reference_binding)) = provenance_reference else {
                    continue;
                };
                if drift_waived {
                    continue;
                }
                let approved_snapshot = reference_binding.provenance_at_approval.as_ref();

                let verdict = lpm_security::provenance::check_provenance_drift(
                    approved_snapshot,
                    now_snapshot.as_ref(),
                );

                if !matches!(verdict, lpm_security::provenance::DriftVerdict::NoDrift) {
                    drifted.push((
                        p.name.clone(),
                        p.version.clone(),
                        verdict,
                        approved_version.to_string(),
                        reference_binding.provenance_at_approval.clone(),
                    ));
                }
            }

            if !drifted.is_empty() {
                return Err(provenance_drift_refusal(&drifted, json_output));
            }
        }
    }
    fetch_stage_timings.policy_gate_ms = policy_gate_start.elapsed().as_millis();

    let downloaded = to_download
        .iter()
        .filter(|p| {
            p.instance_id
                .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
        })
        .count();
    super::resolve::prioritize_fetch_schedule(&mut to_download);
    let reserved_candidates = if !to_download.is_empty()
        && streaming_fetch
        && !force
        && store_v2_handle
            .as_ref()
            .is_some_and(|store| store.supports_streamed_object_ingest())
    {
        super::resolve::reserve_v2_streaming_candidates(
            &to_download,
            &fetch_coord,
            v2_streaming_lane.capacity(),
        )
        .await
    } else {
        Vec::new()
    };
    for (candidate_key, _) in reserved_candidates.iter().rev() {
        super::resolve::promote_fetch_candidate(&mut to_download, candidate_key);
    }
    let mut v2_streaming_candidates: HashMap<String, tokio::sync::OwnedMutexGuard<()>> =
        reserved_candidates.into_iter().collect();
    let rolling_streaming_enabled = streaming_fetch
        && !force
        && store_v2_handle
            .as_ref()
            .is_some_and(|store| store.supports_streamed_object_ingest());
    //: accumulate per-task timings across the parallel pool so we
    // can emit a proper fetch-stage breakdown in `lpm install --json`. Empty
    // breakdown on the cached-everything path; filled in below when work runs.
    let mut fetch_breakdown = FetchBreakdown::default();
    spec_stats.completed_before_fetch = spec_tracker.completed_count();
    if !to_download.is_empty() {
        let download_wall_start = Instant::now();
        let overall = ProgressBar::new(to_download.len() as u64);
        overall.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.cyan} Downloading [{bar:30.cyan/dim}] {pos}/{len} {msg}")
                .unwrap()
                .progress_chars("━╸─"),
        );
        overall.enable_steady_tick(std::time::Duration::from_millis(80));

        //: share the hoisted `fetch_semaphore` so speculative
        // dispatches (pre-resolve) and real fetches (post-resolve) draw
        // from the same 24-permit pool.
        let semaphore = fetch_semaphore.clone();
        let task_limit = authoritative_fetch_task_limit(
            download_concurrency,
            fetch_extract_limiter
                .as_deref()
                .map(|capacity| capacity.permits),
        );
        // Reserved streaming candidates lead `to_download`, so they all start
        // in the first fill: no running task waits on a key that a task not
        // yet started holds.
        debug_assert!(v2_streaming_candidates.len() <= task_limit);
        type FetchedTaskPayload = (
            String,
            Option<String>,
            String,
            TaskTimings,
            Option<LinkHandle>,
            Option<V2LinkHandle>,
            Option<String>,
            Option<(String, String, String)>,
        );
        enum FetchTaskOutcome {
            Fetched(Box<FetchedTaskPayload>),
            SkippedOptional {
                key: String,
                name: String,
                version: String,
                reason: String,
            },
        }
        let artifact_selection = ArtifactSelection::from_lockfile_state(
            used_lockfile,
            super::workspace_lockfile::active_lockfile_path(project_dir).exists(),
        );
        let rolling_min_bytes = v2_streaming_lane.rolling_min_bytes();
        let fetch_tasks = to_download.into_iter().map(|p| {
            let pkg_key = install_pkg_key(&p);
            let reserved_key_guard = v2_streaming_candidates.remove(&pkg_key);
            let is_v2_streaming_candidate = reserved_key_guard.is_some()
                || (rolling_streaming_enabled
                    && super::resolve::is_streaming_candidate(&p)
                    && p.unpacked_size
                        .is_some_and(|size| size.get() >= rolling_min_bytes));
            let sem = semaphore.clone();
            let client = arc_client.clone();
            let store_ref = store.clone();
            // Clone the optional v2 handle into the per-package spawn.
            // `Option::clone` is a Some/None match and `Arc::clone` is a
            // refcount bump.
            let store_v2_ref = store_v2_handle.clone();
            let coord = fetch_coord.clone();
            let overall = overall.clone();
            let force_flag = force;
            // Per-task link scheduling captures.
            let event_link = event_driven_link;
            let project_dir_buf = project_dir.to_path_buf();
            // Shared gate/retry counters for the stale-URL recovery path
            // in `fetch_and_store_*`.
            let gate_stats_c = gate_stats.clone();
            // `.npmrc`-derived routing carried into the per-package fetch
            // task. Cheap clone: Arc ref-bump for the inner NpmrcConfig.
            let route_table_c = route_table.clone();
            // Per-task v2 event-driven link captures. `v2_plan_arc` is None
            // on the !v2_event_driven path; `v2_target_for_pkg` resolves here
            // once so the per-task closure doesn't carry the whole index map.
            let v2_plan_arc = v2_plan.as_ref().map(std::sync::Arc::clone);
            let v2_target_for_pkg = if v2_event_driven {
                p.instance_id
                    .and_then(|instance_id| v2_target_by_instance.get(&instance_id))
                    .cloned()
            } else {
                None
            };
            let v2_link_task_semaphore_c = Arc::clone(&v2_link_task_semaphore);
            let workspace_coordinator_c = workspace_coordinator.clone();
            let spec_tracker_c = spec_tracker.clone();
            // Resolve this package's patch fingerprint outside the move
            // closure so the closure doesn't carry the whole map. `None` for
            // the common case where the package has no
            // `lpm.patchedDependencies` entry.
            let patch_fingerprint_for_pkg = patch_fingerprints
                .get(&(p.name.clone(), p.version.clone()))
                .cloned();
            let source_index_for_pkg = Arc::clone(&source_index);
            let trace_slow_packages = timing_detail_mode.trace();
            let fetch_extract_limiter_c = fetch_extract_limiter.clone();
            let v2_streaming_lane_c = Arc::clone(&v2_streaming_lane);
            let is_unified_provider = p
                .instance_id
                .is_some_and(|id| unified_optional_peer_ids.contains(&id));
            let blocked_set_prefetch_c = (!is_unified_provider)
                .then(|| blocked_set_prefetch.clone())
                .flatten();
            let extra_verify_for_pkg: Vec<String> = also_verify_integrities
                .get(&install_pkg_key(&p))
                .cloned()
                .unwrap_or_default();

            let fetch_span =
                tracing::debug_span!(target: "lpm_install_timeline", "authoritative_fetch_task");
            async move {
                // v2-shaped link handle. Mutually exclusive with `LinkHandle`
                // at runtime: under v2_mode,
                // `event_link` is false (so `LinkHandle` is always None);
                // under !v2_mode, `v2_plan_arc` is None (so this is
                // always None).

                // timing: download phase start→key-lock→permit captures the
                // full time this task sat queued, including its wait for a
                // slot among the target's tasks. It also covers the
                // FetchCoordinator wait: if a speculation is mid-fetch for
                // the same `(name, ver)`, we wait on the per-key lock and
                // short-circuit via the store-hit check below.
                let queue_start = download_wall_start;
                let package_display =
                    trace_slow_packages.then(|| format!("{}@{}", p.name, p.version));
                let package_key = install_pkg_key(&p);

                //: per-key fetch coordination. Acquired BEFORE
                // the download permit — if a sibling (speculation) is
                // already fetching this key, we wait here without consuming
                // a permit. On wake, the store holds the package and we skip
                // the real fetch entirely (zero bandwidth, zero CPU).
                let mut key_guard = Some(match reserved_key_guard {
                    Some(guard) => guard,
                    None => coord.lock_for(package_key.clone()).await.lock_owned().await,
                });

                // Spawn the per-pkg link task once the tarball is in the
                // store. Used in both the sibling-skip path and the normal
                // fetch path — in either case the package is materialized
                // by the time we call `link_one_package`.
                //
                // The closure takes an optional sri_override so the post-fetch
                // path can pass the freshly-computed SRI before it
                // reaches `p.integrity`. Source-aware store_path
                // routes Source::Tarball to the integrity-keyed CAS,
                // never to the registry-keyed path.
                let spawn_link = |p: &InstallPackage,
                                  sri_override: Option<&str>|
                 -> Result<Option<LinkHandle>, LpmError> {
                    if !event_link {
                        return Ok(None);
                    }
                    // (reviewed): store_path_or_err
                    // surfaces the missing-SRI invariant violation
                    // as a typed error with full package context
                    // instead of panicking. Reachable only on a
                    // malformed lockfile that bypassed the
                    // writer guard — should never fire in practice.
                    let store_path =
                        p.store_path_or_err(&store_ref, &project_dir_buf, sri_override)?;
                    let target = LinkTarget {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        store_path,
                        dependencies: link_dependencies_for_package(p, &source_index_for_pkg)?,
                        aliases: p.aliases.clone(),
                        is_direct: p.is_direct,
                        root_link_names: p.root_link_names.clone(),
                        wrapper_id: p.wrapper_id_for_source(),
                        materialization: p.materialization_for_source(),
                        peers: p.peers.clone(),
                        patch_fingerprint: patch_fingerprint_for_pkg.clone(),
                    };
                    let pd = project_dir_buf.clone();
                    Ok(Some(tokio::task::spawn_blocking(move || {
                        lpm_linker::link_one_package(&pd, &target, force_flag)
                    })))
                };

                if p.optional
                    && let Some(failed_reason) = coord
                        .failed_optional_downloads
                        .get(&package_key)
                        .map(|entry| entry.value().clone())
                {
                    overall.inc(1);
                    return Ok::<FetchTaskOutcome, LpmError>(FetchTaskOutcome::SkippedOptional {
                        key: package_key,
                        name: p.name.clone(),
                        version: p.version.clone(),
                        reason: failed_reason,
                    });
                }

                if !force_flag
                    && extra_verify_for_pkg.is_empty()
                    && let (Some(store_v2), Some(expected_sri)) = (
                        store_v2_ref.as_ref(),
                        coord
                            .prefetched_sri_for_pin(&package_key, p.integrity.as_deref())
                            .or_else(|| p.integrity.clone()),
                    )
                {
                    let sri_for_result = expected_sri.clone();
                    let reusable_object =
                        if let Some(fresh) = coord.get_fresh_v2_object(store_v2, &expected_sri) {
                            Some(fresh)
                        } else {
                            let store_v2_check = std::sync::Arc::clone(store_v2);
                            tokio::task::spawn_blocking(move || {
                                store_v2_check.reusable_object(&expected_sri)
                            })
                            .await
                            .map_err(|e| {
                                LpmError::Internal(format!(
                                    "virtual-store cache check task panicked: {e}"
                                ))
                            })??
                        };
                    if let Some(reusable_object) = reusable_object
                        .filter(|obj| obj.matches_requested_identity(&p.name, &p.version))
                    {
                        let name_mismatch = install_package_is_registry_source(&p)
                            .then(|| reusable_object.manifest_name.clone())
                            .flatten()
                            .filter(|actual| !actual.is_empty() && actual != &p.name)
                            .map(|actual| (p.name.clone(), p.version.clone(), actual));
                        if let Some(prefetch) = blocked_set_prefetch_c.as_ref()
                            && !reusable_object.no_lifecycle_scripts
                            && install_package_is_registry_source(&p)
                        {
                            prefetch.check_dir_and_trigger(
                                p.name.clone(),
                                p.is_lpm,
                                p.version.clone(),
                                reusable_object.path.clone(),
                            );
                        }
                        let v2_link_h: Option<V2LinkHandle> = if let (
                            Some(plan),
                            Some(target),
                            Some(store_v2),
                        ) = (
                            v2_plan_arc.as_ref(),
                            v2_target_for_pkg.as_ref(),
                            store_v2_ref.as_ref(),
                        ) {
                            if let Ok(graph_key) = plan.graph_key_for(target)
                                && let Some(ready) =
                                    coord.get_fused_v2_link(store_v2, &graph_key, target)
                            {
                                Some(V2LinkHandle::Ready(Box::new(ready)))
                            } else {
                                let plan_c = std::sync::Arc::clone(plan);
                                let mut target_c = (**target).clone();
                                target_c.verified_object_integrity =
                                    Some(reusable_object.object_integrity);
                                target_c.warm_object_hints =
                                    Some(lpm_linker::v2::WarmObjectHints {
                                        readonly_files: reusable_object.readonly_files,
                                        clean_package_root: reusable_object.clean_package_root,
                                        no_optional_peers: reusable_object.no_optional_peers,
                                        no_lifecycle_scripts: reusable_object.no_lifecycle_scripts,
                                        source_dir: Some(reusable_object.path.clone()),
                                        published_record_identity: reusable_object
                                            .published_record_identity,
                                        expected_file_count: reusable_object.expected_file_count,
                                        expected_total_bytes: reusable_object.expected_total_bytes,
                                    });
                                let store_c = std::sync::Arc::clone(store_v2);
                                Some(spawn_v2_link_task(
                                    plan_c,
                                    Arc::new(target_c),
                                    store_c,
                                    Arc::clone(&v2_link_task_semaphore_c),
                                    workspace_coordinator_c.clone(),
                                )?)
                            }
                        } else {
                            None
                        };
                        overall.inc(1);
                        spec_tracker_c.mark_consumed_if_completed(&package_key);
                        return Ok::<FetchTaskOutcome, LpmError>(FetchTaskOutcome::Fetched(
                            Box::new((
                                package_key,
                                package_display,
                                sri_for_result,
                                TaskTimings {
                                    queue_wait_ms: queue_start.elapsed().as_millis(),
                                    ..Default::default()
                                },
                                None,
                                v2_link_h,
                                None,
                                name_mismatch,
                            )),
                        ));
                    }
                }

                // Only honour the store-hit short-circuit when not in
                // `--force` mode. `--force` is the "re-verify
                // integrity against registry" path: the user explicitly
                // wants every tarball re-downloaded and re-hashed, even if
                // the store already has a valid copy. Without this gate, a
                // sibling task (or a prior install) making the store hot
                // would neuter `--force`.
                //
                // Source-aware existence check: a registry-CAS hit must NOT
                // satisfy a Source::Tarball pkg with the same
                // (name, version).
                //
                // The virtual store skips this check: a v1 entry, perhaps
                // left by an older install, says nothing about
                // `objects/<sri>/`, and the reusable-object check above
                // already found any object a sibling extracted.
                let check_v1_store = !force_flag && store_v2_ref.is_none();
                let store_path_pre_fetch = check_v1_store
                    .then(|| p.store_path_source_aware(&store_ref, &project_dir_buf, None))
                    .flatten();
                if check_v1_store
                    && extra_verify_for_pkg.is_empty()
                    && p.store_has_source_aware(&store_ref, &project_dir_buf)
                    && let Some(existing_path) = store_path_pre_fetch
                {
                    // A sibling completed the fetch while we waited on the
                    // key lock. Use the stored SRI for lockfile output;
                    // task_timings stays at defaults (no download work done
                    // on THIS task's critical path — the sibling's timings
                    // covered it). `None` for `final_url` here
                    // because THIS task didn't hit the registry — the
                    // sibling's task already reported the URL it used
                    // (via its own return value) and will be folded into
                    // the writeback aggregator. Reporting `None` avoids
                    // double-counting a divergence or conflicting on the
                    // URL value.
                    let sri = lpm_store::read_stored_integrity(&existing_path).unwrap_or_default();
                    let sibling_mismatch = install_package_is_registry_source(&p)
                        .then(|| lpm_store::v2::read_manifest_name_from_dir(&existing_path))
                        .flatten()
                        .filter(|actual| actual != &p.name)
                        .map(|actual| (p.name.clone(), p.version.clone(), actual));
                    let link_h = spawn_link(&p, None)?;
                    overall.inc(1);
                    spec_tracker_c.mark_consumed_if_completed(&package_key);
                    return Ok::<FetchTaskOutcome, LpmError>(FetchTaskOutcome::Fetched(Box::new(
                        (
                            package_key,
                            package_display,
                            sri,
                            TaskTimings {
                                queue_wait_ms: queue_start.elapsed().as_millis(),
                                ..Default::default()
                            },
                            link_h,
                            None,
                            None,
                            sibling_mismatch,
                        ),
                    )));
                }

                // W6a — `acquire_owned` so the permit can be
                // *moved* into the fetch fn and dropped between
                // download and extract. The fn drops it as soon as
                // bytes are on the heap (streaming) or on temp disk
                // (legacy), letting the next download start while this
                // task continues with extract on the blocking pool.
                let permit = sem
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| LpmError::Internal("download semaphore closed".into()))?;
                let queue_wait_ms = queue_start.elapsed().as_millis();

                overall.set_message(
                    lpm_common::sanitize_terminal_inline(&format!("{}@{}", p.name, p.version))
                        .into_owned(),
                );

                // — Source::Tarball install packages
                // bypass the registry-routed legacy/streaming paths
                // entirely. The URL is the source identity; the
                // store path is content-addressable by integrity.
                let is_tarball_source = matches!(
                    p.source_kind(),
                    Ok(lpm_lockfile::Source::Tarball { .. }) | Ok(lpm_lockfile::Source::Git { .. })
                );
                let store_v2_arg = store_v2_ref.as_deref();
                let fused_spec = if !is_tarball_source
                    && !force_flag
                    && let (Some(plan), Some(target), Some(store_v2)) = (
                        v2_plan_arc.as_ref(),
                        v2_target_for_pkg.as_ref(),
                        store_v2_arg,
                    ) {
                    plan.fused_link_spec_for(target, store_v2).ok().flatten()
                } else {
                    None
                };
                let inline_project_link = if !is_tarball_source
                    && !force_flag
                    && fused_spec.is_none()
                    && let (Some(plan), Some(target)) =
                        (v2_plan_arc.as_ref(), v2_target_for_pkg.as_ref())
                    && target.target.patch_fingerprint.is_none()
                {
                    Some(InlineProjectLink {
                        plan: Arc::clone(plan),
                        target: Arc::clone(target),
                        coordinator: workspace_coordinator_c.clone(),
                    })
                } else {
                    None
                };
                let fetched = if is_tarball_source {
                    Box::pin(fetch_and_store_tarball_url_with_extra_pins(
                        &client,
                        &store_ref,
                        store_v2_arg,
                        &p,
                        queue_wait_ms,
                        permit,
                        &fetch_extract_limiter_c,
                        &extra_verify_for_pkg,
                    ))
                    .await
                    .map(|(sri, timings, url, obj)| (sri, timings, url, obj, None, None))
                } else {
                    fetch_and_store_registry_with_fused_spec(
                        streaming_fetch && extra_verify_for_pkg.is_empty(),
                        &client,
                        &route_table_c,
                        &store_ref,
                        store_v2_arg,
                        &p,
                        queue_wait_ms,
                        artifact_selection,
                        &gate_stats_c,
                        permit,
                        &fetch_extract_limiter_c,
                        install_accounting,
                        if is_v2_streaming_candidate {
                            V2StreamingEligibility::CriticalCandidate(v2_streaming_lane_c.as_ref())
                        } else {
                            V2StreamingEligibility::Disabled
                        },
                        key_guard.take(),
                        fused_spec.clone(),
                        inline_project_link,
                        &extra_verify_for_pkg,
                    )
                    .await
                };
                let (
                    computed_sri,
                    task_timings,
                    final_url,
                    mut fresh_object,
                    fused_link_entry,
                    inline_link_result,
                ) = match fetched {
                    Ok(values) => values,
                    Err(error) => {
                        if p.optional && is_skippable_optional_download_error(&error) {
                            overall.inc(1);
                            return Ok::<FetchTaskOutcome, LpmError>(
                                FetchTaskOutcome::SkippedOptional {
                                    key: package_key,
                                    name: p.name.clone(),
                                    version: p.version.clone(),
                                    reason: error.to_string(),
                                },
                            );
                        }
                        return Err(package_fetch_error(error, &p));
                    }
                };
                coord.record_prefetched_sri(
                    package_key.clone(),
                    computed_sri.clone(),
                    p.integrity.as_deref(),
                );
                if let Some(store_v2_arc) = store_v2_ref.as_ref() {
                    let already_listed = fresh_object
                        .as_ref()
                        .is_some_and(|obj| obj.has_verified_for(&p.name, &p.version));
                    if !already_listed {
                        let store_v2_bind = std::sync::Arc::clone(store_v2_arc);
                        let sri_bind = computed_sri.clone();
                        let name_bind = p.name.clone();
                        let version_bind = p.version.clone();
                        let (persisted, new_identity) = tokio::task::spawn_blocking(move || {
                            store_v2_bind.record_verified_for_with_identity(
                                &sri_bind,
                                &name_bind,
                                &version_bind,
                            )
                        })
                        .await
                        .unwrap_or((false, None));
                        if let Some(extracted) = fresh_object.as_mut() {
                            if persisted {
                                extracted.refresh_published_record_identity(new_identity);
                            }
                            extracted.record_verified_for_in_memory(&p.name, &p.version);
                        }
                    }
                }
                let fused_pkg_dir = if let (Some(store_v2), Some(spec), Some(entry)) = (
                    store_v2_ref.as_deref(),
                    fused_spec.as_ref(),
                    fused_link_entry.as_ref(),
                ) {
                    let fused_identity = fresh_object.as_ref().map_or_else(
                        lpm_store::v2::WarmManifestIdentity::default,
                        |extracted| lpm_store::v2::WarmManifestIdentity {
                            manifest_name: extracted.manifest_name().map(str::to_string),
                            manifest_version: extracted.manifest_version().map(str::to_string),
                            verified_for: extracted.verified_for().to_vec(),
                        },
                    );
                    coord.record_fused_v2_link(store_v2, &spec.graph_key, entry, fused_identity);
                    Some(store_v2.paths().link_package_dir(&spec.graph_key))
                } else {
                    None
                };
                if let (Some(store_v2), Some(extracted)) =
                    (store_v2_ref.as_deref(), fresh_object.as_ref())
                {
                    if let Some(workspace_coord) = workspace_coordinator_c.as_deref()
                        && !store_v2.uses_file_cas()
                        && store_v2.object_integrity_policy()
                            == lpm_store::v2::ObjectIntegrityPolicy::Source
                        && !store_v2.security_analysis_policy().is_enabled()
                    {
                        let (sri, mut reusable) = extracted.clone().into_reusable();
                        if let Some(ref resolved) = fused_pkg_dir {
                            reusable.path = resolved.clone();
                        }
                        workspace_coord.record_fresh_object(store_v2, sri, reusable);
                    }
                    if let Some(ref resolved) = fused_pkg_dir {
                        coord.record_fresh_v2_object_with_dir(
                            store_v2,
                            extracted.clone(),
                            resolved.clone(),
                        );
                    } else {
                        coord.record_fresh_v2_object(store_v2, extracted.clone());
                    }
                }
                let cold_manifest_name = if install_package_is_registry_source(&p) {
                    fresh_object
                        .as_ref()
                        .and_then(|obj| obj.manifest_name().map(str::to_string))
                        .or_else(|| {
                            if store_v2_ref.is_none() {
                                p.store_path_source_aware(
                                    &store_ref,
                                    &project_dir_buf,
                                    Some(&computed_sri),
                                )
                                .and_then(|dir| read_manifest_name_from_dir(&dir))
                            } else {
                                None
                            }
                        })
                } else {
                    None
                };
                let name_mismatch = cold_manifest_name
                    .filter(|actual| !actual.is_empty() && actual != &p.name)
                    .map(|actual| (p.name.clone(), p.version.clone(), actual));
                if let Some(prefetch) = blocked_set_prefetch_c.as_ref()
                    && !fresh_object
                        .as_ref()
                        .is_some_and(|obj| obj.no_lifecycle_scripts())
                    && install_package_is_registry_source(&p)
                {
                    let package_dir = fused_pkg_dir
                        .or_else(|| {
                            store_v2_ref.as_ref().and_then(|store_v2| {
                                store_v2.resolved_object_dir(&computed_sri).ok()
                            })
                        })
                        .or_else(|| {
                            p.store_path_source_aware(
                                &store_ref,
                                &project_dir_buf,
                                Some(&computed_sri),
                            )
                        });
                    if let Some(package_dir) = package_dir {
                        prefetch.check_dir_and_trigger(
                            p.name.clone(),
                            p.is_lpm,
                            p.version.clone(),
                            package_dir,
                        );
                    }
                }
                // Spawn per-pkg link immediately; the package is
                // now materialized. Runs on the blocking pool in parallel
                // with sibling fetch tasks still downloading.
                //
                // Pass the freshly-computed SRI as override so Source::Tarball
                // packages link from the integrity-keyed CAS path
                // (the freshly-stored content), not the legacy
                // registry slot. Registry sources ignore the override.
                let link_h = spawn_link(&p, Some(&computed_sri))?;

                // Dispatch v2 link entry materialization on the blocking pool now that the
                // tarball is extracted into `objects/<sri>/`, or emit the already-fused
                // `LinkEntry` directly with zero extra task dispatch.
                let v2_link_h: Option<V2LinkHandle> =
                    if let (Some(plan), Some(target), Some(store_v2)) = (
                        v2_plan_arc.as_ref(),
                        v2_target_for_pkg.as_ref(),
                        store_v2_ref.as_ref(),
                    ) {
                        if let Some(ready) = inline_link_result {
                            Some(V2LinkHandle::Ready(Box::new(ready)))
                        } else if let Some(ref spec) = fused_spec
                            && fused_link_entry.is_some()
                            && let Some(ready) =
                                coord.get_fused_v2_link(store_v2, &spec.graph_key, target)
                        {
                            Some(V2LinkHandle::Ready(Box::new(ready)))
                        } else {
                            let plan_c = std::sync::Arc::clone(plan);
                            let mut target_c = (**target).clone();
                            if let Some(object) = fresh_object {
                                target_c.source_sri = computed_sri.clone();
                                target_c.fresh_object = Some(object);
                            }
                            let store_c = std::sync::Arc::clone(store_v2);
                            Some(spawn_v2_link_task(
                                plan_c,
                                Arc::new(target_c),
                                store_c,
                                Arc::clone(&v2_link_task_semaphore_c),
                                workspace_coordinator_c,
                            )?)
                        }
                    } else {
                        None
                    };

                overall.inc(1);
                spec_tracker_c.mark_duplicated_if_failed(&package_key);
                Ok::<FetchTaskOutcome, LpmError>(FetchTaskOutcome::Fetched(Box::new((
                    package_key,
                    package_display,
                    computed_sri,
                    task_timings,
                    link_h,
                    v2_link_h,
                    Some(final_url),
                    name_mismatch,
                ))))
            }
            .instrument(fetch_span)
        });
        let fetched =
            super::bounded_tasks::run_bounded_in_order(fetch_tasks, task_limit, |error| {
                LpmError::Internal(format!("download task panicked: {error}"))
            })
            .await?;

        // Collect computed integrity hashes and fold per-task timings into
        // the aggregate breakdown. `fresh_urls` aggregates the URL that
        // served each package's bytes. The lockfile phase compares it with
        // the URL the package is locked with, which a replay may have set
        // aside, and writes back only one that differs.
        let mut skipped_optional_keys: HashSet<String> = HashSet::new();
        for outcome in fetched {
            match outcome {
                FetchTaskOutcome::SkippedOptional {
                    key,
                    name,
                    version,
                    reason,
                } => {
                    skipped_optional_keys.insert(key);
                    let req_name = lpm_common::sanitize_terminal_inline(&name);
                    let req_ver = lpm_common::sanitize_terminal_inline(&version);
                    let clean_reason = lpm_common::sanitize_terminal_inline(&reason);
                    let message = format!(
                        "skipped optional dependency {req_name}@{req_ver}: download failed ({clean_reason})"
                    );
                    if !json_output {
                        output::warn(&message);
                    }
                    structured_warnings.push(serde_json::json!({
                        "code": "optional_download_failed",
                        "package": name,
                        "version": version,
                        "message": message,
                    }));
                }
                FetchTaskOutcome::Fetched(boxed) => {
                    let (
                        pkg_key,
                        package_display,
                        sri,
                        timings,
                        link_h,
                        v2_link_h,
                        final_url,
                        name_mismatch,
                    ) = *boxed;
                    if let Some((pkg_name, pkg_version, actual_name)) = name_mismatch {
                        check_registry_tarball_name_mismatch(
                            &pkg_name,
                            &pkg_version,
                            Some(&actual_name),
                            &mut seen_name_mismatches,
                            &mut structured_warnings,
                            json_output,
                        );
                    }
                    integrity_map.insert(pkg_key.clone(), sri);
                    fetch_breakdown.record(timings);
                    if let Some(package_display) = package_display.as_deref() {
                        slow_package_timings.record_fetch(package_display, timings);
                    }
                    if let Some(lh) = link_h {
                        event_link_handles.push(lh);
                    }
                    // Funnel v2 link handles emitted by the fetch tasks into the same
                    // drain queue the cache-hit branches above feed.
                    if let Some(lh) = v2_link_h {
                        fetch_stage_timings.link_dispatch_count += u64::from(lh.dispatched());
                        v2_event_link_handles.push(lh);
                    }
                    if let Some(url) = final_url {
                        fresh_urls.insert(pkg_key, url);
                    }
                }
            }
        }
        if !skipped_optional_keys.is_empty() {
            skipped_optional_downloads = true;
            // Preserve the full resolved graph for lockfile persistence so a
            // transient download outage does not drop optional packages from
            // `lpm.lock`.
            if packages_for_lockfile.is_none() {
                packages_for_lockfile = Some(packages.clone());
            }
            let skipped_mask: Vec<bool> = packages
                .iter()
                .map(|pkg| skipped_optional_keys.contains(&install_pkg_key(pkg)))
                .collect();
            let pre_prune_coords: Vec<(String, String)> = packages
                .iter()
                .map(|pkg| (pkg.name.clone(), pkg.version.clone()))
                .collect();
            let kept = super::lockfile::prune_after_skipping_returning_kept(
                &mut packages,
                &skipped_mask,
                ambient_peer_installs,
            );
            for (index, ((name, version), &was_kept)) in
                pre_prune_coords.into_iter().zip(kept.iter()).enumerate()
            {
                if !was_kept && !skipped_mask[index] {
                    let req_name = lpm_common::sanitize_terminal_inline(&name);
                    let req_ver = lpm_common::sanitize_terminal_inline(&version);
                    let message = format!(
                        "skipped optional dependency {req_name}@{req_ver}: required optional dependency download failed"
                    );
                    if !json_output {
                        output::warn(&message);
                    }
                    structured_warnings.push(serde_json::json!({
                        "code": "optional_download_failed",
                        "package": name,
                        "version": version,
                        "message": message,
                    }));
                }
            }
            // Keep `link_targets` aligned 1-to-1 with surviving `packages`
            // and rebuild their dependency/peer lists and publicHoistPattern
            // root links against the pruned graph.
            let surviving_original_len = kept[..original_link_target_len.min(kept.len())]
                .iter()
                .filter(|&&keep| keep)
                .count();
            let mut keep_iter = kept.iter().copied();
            link_targets.retain(|_| keep_iter.next().unwrap_or(false));
            let pruned_source_index = source_dependency_index(&packages);
            for (target, pkg) in link_targets.iter_mut().zip(packages.iter()) {
                let updated_deps = link_dependencies_for_package(pkg, &pruned_source_index)?;
                let mut rebuilt = (**target).clone();
                rebuilt.dependencies = updated_deps;
                rebuilt.aliases = pkg.aliases.clone();
                rebuilt.root_link_names = pkg.root_link_names.clone();
                rebuilt.peers = pkg.peers.clone();
                *target = Arc::new(rebuilt);
            }
            if store_v2_handle.is_some() && linker_mode != lpm_linker::LinkerMode::Hoisted {
                let hoist_len = surviving_original_len.min(link_targets.len());
                super::linking::apply_pnpm_public_hoist_patterns_to_link_targets(
                    policy_project_dir,
                    &mut link_targets[..hoist_len],
                    self_package_name,
                );
            }
            // Await any already-spawned event-driven link tasks before falling
            // back to serial linking so no background task continues writing to
            // `node_modules` concurrently.
            for handle in v2_event_link_handles.drain(..) {
                let _ = handle.wait().await;
            }
            for handle in event_link_handles.drain(..) {
                let _ = handle.await;
            }
            v2_plan = None;
            v2_event_driven = false;
            event_driven_link = false;
        }

        overall.finish_and_clear();
        fetch_stage_timings.download_wall_ms = download_wall_start.elapsed().as_millis();
    }

    let overlap_drain = match preclassification_overlap_drain {
        Some(drain) => Some(drain),
        None => match fetch_overlap_join.take() {
            Some(join) => Some(join.drain().await?),
            None => None,
        },
    };
    if let Some(drain) = overlap_drain {
        fetch_stage_timings.overlap = drain.stats;
        let locked_sha512_pins: HashMap<String, &str> = packages
            .iter()
            .filter_map(|p| {
                let pin = p.integrity.as_deref().filter(|s| names_stored_object(s))?;
                Some((install_pkg_key(p), pin))
            })
            .collect();
        for outcome in drain.outcomes {
            let is_warm_hit = warm_authoritative_keys.contains(&outcome.key);
            let pin_matches = locked_sha512_pins.get(&outcome.key).is_none_or(|pin| {
                outcome
                    .computed_sri
                    .as_deref()
                    .is_some_and(|sri| *pin == sri)
            });
            if !is_warm_hit && pin_matches {
                if let Some(sri) = outcome.computed_sri {
                    integrity_map.entry(outcome.key.clone()).or_insert(sri);
                }
                if let Some(url) = outcome.final_url {
                    fresh_urls.entry(outcome.key).or_insert(url);
                }
            }
            if let Some(timings) = outcome.timings {
                slow_package_timings.record_fetch(&outcome.package_display, timings);
            }
        }
    }

    // A lockfile row keeps the integrity its registry signature covers,
    // when that names no stored object: the store finds the package by
    // its record of the pin.
    let apply_fetch_writebacks = |packages: &mut [InstallPackage], lockfile_rows: bool| {
        for p in packages {
            let key = install_pkg_key(p);
            let is_also_verify_pin = also_verify_integrities.get(&key).is_some_and(|pins| {
                p.integrity
                    .as_deref()
                    .is_some_and(|cur| pins.iter().any(|ep| ep == cur))
            });
            let keeps_signed_pin = lockfile_rows
                && !is_also_verify_pin
                && !p.registry_signatures.is_empty()
                && p.integrity
                    .as_deref()
                    .is_some_and(|pin| !names_stored_object(pin));
            if !keeps_signed_pin && let Some(sri) = integrity_map.get(&key) {
                p.integrity = Some(sri.clone());
            }
            if let Some(url) = fresh_urls.get(&key) {
                p.tarball_url = Some(url.clone());
            }
        }
    };
    let proven_pins = proven_weaker_pins(
        packages_for_lockfile.as_deref().unwrap_or(&packages),
        &integrity_map,
    );
    // The packages to install carry the integrities their fetches checked,
    // which for one held to a migrated lockfile's record is that record
    // and not the pin its lockfile row gets.
    if let Some(store_v2) = store_v2_handle.as_deref() {
        let mut checked = checked_weaker_pins(&packages, &integrity_map);
        for p in &packages {
            if checked.is_empty() {
                break;
            }
            if let Some(checked) = checked.remove(&install_pkg_key(p))
                && let Err(error) =
                    store_v2.record_checked_pin(&p.name, &p.version, &checked.pin, &checked.sha512)
            {
                tracing::debug!("the store didn't record a checked integrity: {error}");
            }
        }
    }
    if !used_lockfile
        && packages_for_lockfile.is_none()
        && (!stored_integrities.is_empty()
            || packages.iter().any(|p| {
                !p.registry_signatures.is_empty()
                    && p.integrity
                        .as_deref()
                        .is_some_and(|pin| !names_stored_object(pin))
                    && integrity_map.contains_key(&install_pkg_key(p))
            }))
    {
        packages_for_lockfile = Some(packages.clone());
    }
    apply_fetch_writebacks(&mut packages, false);
    if let Some(lockfile_packages) = packages_for_lockfile.as_deref_mut() {
        apply_fetch_writebacks(lockfile_packages, true);
    }
    // Linking finds an object by what it is stored under.
    for p in &mut packages {
        if stored_integrities.is_empty() {
            break;
        }
        if let Some(stored) = stored_integrities.get(&install_pkg_key(p)) {
            p.integrity = Some(stored.clone());
        }
    }

    // Replayed remote tarball rows whose unfiltered lockfile entry had empty
    // dependencies may come from an older lockfile that skipped archive
    // dependency extraction. Verify their extracted manifest before linking so
    // required unbundled dependencies are never silently omitted.
    let mut needs_fresh_resolution_for_tarball_deps = false;
    if used_lockfile && !unverified_empty_deps_remote_tarballs.is_empty() {
        for p in &packages {
            if !unverified_empty_deps_remote_tarballs.contains(&install_pkg_key(p)) {
                continue;
            }
            let package_dir = p.integrity.as_deref().and_then(|sri| {
                store_v2_handle
                    .as_deref()
                    .and_then(|v2| {
                        v2.reusable_object_dir_for_pin(&p.name, &p.version, sri)
                            .ok()
                    })
                    .flatten()
                    .filter(|dir| dir.join("package.json").is_file())
                    .or_else(|| {
                        store
                            .tarball_store_path(sri)
                            .ok()
                            .or_else(|| {
                                lpm_common::Sri::parse(sri)
                                    .ok()
                                    .and_then(|parsed| {
                                        parsed.single_canonical().map(|c| c.to_string())
                                    })
                                    .and_then(|single| store.tarball_store_path(&single).ok())
                            })
                            .filter(|dir| dir.join("package.json").is_file())
                    })
            });
            if let Some(dir) = package_dir
                && super::source_resolution::archive_has_unbundled_dependencies(
                    &dir,
                    Some(override_set),
                    auto_install_peers,
                )
            {
                if frozen_lockfile_active {
                    return Err(LpmError::Lockfile(format!(
                        "Frozen lockfile mismatch\n  package     {}@{}\n  reason      locked remote tarball declares unbundled dependencies missing from lpm.lock\n  hint        run `lpm install` locally and commit the updated lpm.lock",
                        p.name, p.version,
                    )));
                }
                needs_fresh_resolution_for_tarball_deps = true;
                break;
            }
        }
    }

    let fetch_ms = fetch_start.elapsed().as_millis();
    let wf_fetch_end_ms = start.elapsed().as_millis();

    // Drain any speculation tail after the authoritative fetch phase.
    // This preserves resolve/fetch overlap while making completed
    // speculation visible in the JSON counters.
    //
    // The walker summary is folded into
    // `timing.resolve.streaming_bfs` in the JSON-output block below.
    // `None` on warm lockfile-fast-path installs (walker never ran).
    if let Some(join) = speculation_join.take() {
        let summary = join.drain(&mut spec_stats).await;
        tracing::debug!(
            "walker summary: manifests_fetched={} cache_hits={} max_depth={} spec_tx_send_wait_ms={} walker_wall_ms={}",
            summary.manifests_fetched,
            summary.cache_hits,
            summary.max_depth,
            summary.spec_tx_send_wait_ms,
            summary.walker_wall_ms,
        );
        walker_summary_final = Some(summary);
    }
    // Release retained decode buffer slabs and trim glibc arenas once all
    // extraction work (main fetch + overlap + speculation) has drained. In
    // workspace installs, `recursive.rs` drains once after all members finish
    // so early-finishing members do not evict slabs out from under siblings.
    if workspace_coordinator.is_none() {
        lpm_extractor::drain_decode_buffer_pool();
        super::workspace_resolution::trim_allocator_now();
    }
    let final_graph_keys: HashSet<String> = packages
        .iter()
        .filter(|pkg| {
            pkg.instance_id
                .is_none_or(|id| !unified_optional_peer_ids.contains(&id))
        })
        .map(install_pkg_key)
        .collect();
    spec_stats.consumed_by_fetch = spec_tracker.consumed_count();
    spec_stats.duplicated_with_fetch = spec_tracker.duplicated_count();
    spec_stats.failed = spec_tracker.failed_count();
    spec_stats.wasted = spec_tracker.wasted_count(&final_graph_keys);
    spec_stats.work = spec_tracker.take_work();

    // Fetch / cache-hit counters are recorded into `fetch_ms` etc. and
    // surfaced via the verbose footer and JSON envelope. The default
    // human output is intentionally quiet here — the persistent
    // `› Installing N packages` line above already narrates this phase.

    if !unified_optional_peer_ids.is_empty() || !unified_optional_peer_edges.is_empty() {
        let mut reverted_edges_by_consumer: HashMap<
            lpm_common::PackageInstanceId,
            HashSet<String>,
        > = HashMap::new();
        for (consumer_id, local_name) in unified_optional_peer_edges {
            reverted_edges_by_consumer
                .entry(consumer_id)
                .or_default()
                .insert(local_name);
        }
        let mut kept_packages = Vec::with_capacity(packages.len());
        let mut kept_targets = Vec::with_capacity(link_targets.len());
        for (mut pkg, mut target) in packages.into_iter().zip(link_targets) {
            if pkg
                .instance_id
                .is_some_and(|id| unified_optional_peer_ids.contains(&id))
            {
                continue;
            }
            if let Some(removed_locals) = pkg
                .instance_id
                .and_then(|id| reverted_edges_by_consumer.get(&id))
            {
                pkg.peers
                    .retain(|peer| !removed_locals.contains(&peer.local_name));
                for local_name in removed_locals {
                    pkg.peer_targets.remove(local_name);
                }
                Arc::make_mut(&mut target)
                    .peers
                    .retain(|peer| !removed_locals.contains(&peer.local_name));
            }
            kept_packages.push(pkg);
            kept_targets.push(target);
        }
        packages = kept_packages;
        link_targets = kept_targets;
    }

    if let Some(store_v2) = store_v2_handle.as_ref()
        && store_v2.has_pending_object_meta_index_updates()
    {
        let store_bg = Arc::clone(store_v2);
        let _ = tokio::task::spawn_blocking(move || store_bg.flush_object_meta_index()).await;
    }

    Ok(OnlineFetchPhaseResult {
        packages,
        packages_for_lockfile,
        link_targets,
        unified_optional_peer_ids,
        event_driven_link,
        event_link_handles,
        v2_mode,
        v2_event_driven,
        v2_plan,
        v2_event_link_handles,
        v2_link_task_timings,
        fetch_ms,
        waterfall_start_ms: wf_fetch_start_ms,
        waterfall_end_ms: wf_fetch_end_ms,
        fetch_stage_timings,
        cached,
        downloaded,
        fetch_breakdown,
        walker_summary_final,
        spec_stats,
        install_provenance_status_map,
        verified_provenance_for_lockfile,
        fresh_urls,
        proven_pins,
        blocked_set_prefetch,
        structured_warnings,
        needs_fresh_resolution_for_tarball_deps,
        skipped_optional_downloads,
    })
}

fn verify_local_packages_match_resolution(
    project_dir: &Path,
    packages: &[InstallPackage],
) -> Result<(), LpmError> {
    let changed = |package: &InstallPackage| {
        LpmError::DependencySource(format!(
            "local source for {}@{} changed before materialization; rerun `lpm install`",
            package.name, package.version
        ))
    };
    for package in packages {
        // Nothing is materialized from a `link:` folder's files: the folder
        // is linked itself.
        let source_path = match package.source_kind() {
            Ok(lpm_lockfile::Source::Directory { path }) => path,
            Ok(_) | Err(_) => continue,
        };
        let expected = package.manifest_fingerprint.as_deref().ok_or_else(|| {
            LpmError::Lockfile(format!(
                "local package {}@{} has no resolution-time manifest fingerprint",
                package.name, package.version
            ))
        })?;
        let canonical = project_dir
            .join(source_path)
            .canonicalize()
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "local source for {}@{} could not be resolved before materialization: {error}",
                        package.name, package.version
                    ),
                ))
            })?;
        if !local_folder_manifest_matches(&canonical, &package.name, &package.version, expected)? {
            return Err(changed(package));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_streamed_speculative_extract_runs_while_the_blocking_pool_is_full() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let extracted = runtime.block_on(async {
            // The pool's only thread waits for the extraction to finish.
            let (holder_started_tx, holder_started_rx) = tokio::sync::oneshot::channel();
            let (extracted_tx, extracted_rx) = std::sync::mpsc::channel::<()>();
            let holder = tokio::task::spawn_blocking(move || {
                let _ = holder_started_tx.send(());
                extracted_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .is_ok()
            });
            holder_started_rx.await.unwrap();
            let key_guard = Arc::new(tokio::sync::Mutex::new(())).lock_owned().await;
            let extracted = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                run_streaming_speculative_extract(key_guard, None, move || {
                    let _ = extracted_tx.send(());
                    Ok::<_, LpmError>(5)
                }),
            )
            .await;
            assert!(holder.await.unwrap());
            extracted
        });
        runtime.shutdown_background();
        assert!(
            matches!(extracted, Ok(Ok(5))),
            "the streamed extraction waited for the full blocking pool"
        );
    }

    #[test]
    fn a_targets_fetch_tasks_cover_every_download_and_extraction_slot_and_each_reserved_stream() {
        assert_eq!(authoritative_fetch_task_limit(24, Some(4)), 52);
        assert_eq!(authoritative_fetch_task_limit(48, None), 96);
        assert_eq!(
            authoritative_fetch_task_limit(1, Some(4)),
            6,
            "one download slot still leaves every extraction slot a task"
        );
        for downloads in 1..=4 {
            assert!(
                authoritative_fetch_task_limit(downloads, None) >= DEFAULT_V2_STREAMING_CONCURRENCY
            );
        }
    }

    #[test]
    fn only_v1_fetches_and_ingestible_virtual_store_candidates_stream() {
        let root = tempfile::tempdir().unwrap();
        let store_v2 = lpm_store::v2::Store::at(root.path().join("v2"));
        assert!(
            store_v2.supports_streamed_object_ingest(),
            "a plain virtual store takes streams"
        );
        let lane = V2StreamingLane::default();

        assert!(matches!(
            stream_target(None, V2StreamingEligibility::Disabled),
            Some(StreamTarget::V1)
        ));
        assert!(stream_target(Some(&store_v2), V2StreamingEligibility::Disabled).is_none());
        assert!(matches!(
            stream_target(
                Some(&store_v2),
                V2StreamingEligibility::CriticalCandidate(&lane)
            ),
            Some(StreamTarget::Virtual { store, lane: picked })
                if std::ptr::eq(store, &store_v2) && std::ptr::eq(picked, &lane)
        ));
    }

    #[test]
    fn a_provenance_drift_block_is_an_install_policy_refusal() {
        let drifted = [
            (
                "axios".to_owned(),
                "1.14.1".to_owned(),
                lpm_security::provenance::DriftVerdict::IdentityChanged,
                "1.14.0".to_owned(),
                Some(lpm_workspace::ProvenanceSnapshot {
                    present: true,
                    publisher: Some("github".into()),
                    workflow_path: Some(".github/workflows/release.yml".into()),
                    ..Default::default()
                }),
            ),
            (
                "left-pad".to_owned(),
                "2.0.0".to_owned(),
                lpm_security::provenance::DriftVerdict::ProvenanceDropped,
                "1.3.0".to_owned(),
                None,
            ),
        ];

        let error = provenance_drift_refusal(&drifted, true);

        assert_eq!(error.error_code(), "install_policy", "{error}");
        assert!(
            error
                .to_string()
                .contains("2 package(s) blocked by provenance drift"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn workspace_importers_share_ready_file_capacity_after_a_waiter_is_cancelled() {
        let coordinator = {
            let _env = crate::test_env::ScopedEnv::update([
                ("LPM_FETCH_EXTRACT_PERMITS", Some("1".into())),
                ("LPM_INTERNAL_READY_FILE_ADMISSION", None),
            ]);
            workspace_materialization::WorkspaceMaterializationCoordinator::default()
        };
        let first_importer = coordinator.fetch_extract_limiter(true);
        let second_importer = coordinator.fetch_extract_limiter(true);
        let capacity = first_importer.as_ref().unwrap();
        assert!(Arc::ptr_eq(capacity, second_importer.as_ref().unwrap()));
        assert!(capacity.ready_files.is_some());

        let held = acquire_ready_file_extract_permit(&first_importer, None, true)
            .await
            .unwrap();
        let mut cancelled = Box::pin(acquire_ready_file_extract_permit(
            &first_importer,
            std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES),
            true,
        ));
        assert!(futures::poll!(cancelled.as_mut()).is_pending());
        let mut survivor = Box::pin(acquire_ready_file_extract_permit(
            &second_importer,
            None,
            true,
        ));
        assert!(futures::poll!(survivor.as_mut()).is_pending());
        drop(cancelled);
        assert_eq!(capacity.available_permits(), 0);
        drop(held);
        let survivor = tokio::time::timeout(std::time::Duration::from_secs(2), survivor)
            .await
            .expect("the other importer must progress after cancellation")
            .unwrap();
        assert_eq!(capacity.available_permits(), 0);
        drop(survivor);
        let recovered = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            acquire_ready_file_extract_permit(&first_importer, None, true),
        )
        .await
        .expect("shared capacity must be reusable")
        .unwrap();
        assert!(recovered.is_some());
    }

    #[tokio::test]
    async fn file_handoff_releases_download_capacity_and_uses_declared_size_for_admission() {
        use futures::poll;

        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let mut capacity = FetchExtractCapacity::with_semaphore(semaphore.clone(), 1);
        capacity.ready_files = Some(Arc::new(LptExtractAdmission::new(
            semaphore.clone(),
            Arc::clone(&capacity.contention),
        )));
        let limiter = Some(Arc::new(capacity));
        let downloads = Arc::new(Semaphore::new(2));
        let ordinary_download = downloads.clone().acquire_owned().await.unwrap();
        let large_download = downloads.clone().acquire_owned().await.unwrap();
        let ordinary = handoff_file_download_to_extract(ordinary_download, &limiter, None, true);
        tokio::pin!(ordinary);
        assert!(poll!(&mut ordinary).is_pending());
        assert_eq!(downloads.available_permits(), 1);
        let large = handoff_file_download_to_extract(
            large_download,
            &limiter,
            std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES),
            true,
        );
        tokio::pin!(large);
        assert!(poll!(&mut large).is_pending());
        assert_eq!(downloads.available_permits(), 2);
        drop(held);
        drop(
            tokio::time::timeout(std::time::Duration::from_secs(2), large)
                .await
                .unwrap()
                .unwrap(),
        );
        drop(
            tokio::time::timeout(std::time::Duration::from_secs(2), ordinary)
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn lpt_extract_queue_admits_largest_waiters_first_with_fifo_tie_breaking() {
        use futures::poll;

        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let mut capacity = FetchExtractCapacity::with_semaphore(semaphore.clone(), 1);
        capacity.ready_files = Some(Arc::new(LptExtractAdmission::new(
            semaphore.clone(),
            Arc::clone(&capacity.contention),
        )));
        let limiter = Some(Arc::new(capacity));

        let small =
            acquire_ready_file_extract_permit(&limiter, std::num::NonZeroU64::new(50 * 1024), true);
        let medium = acquire_ready_file_extract_permit(
            &limiter,
            std::num::NonZeroU64::new(4 * 1024 * 1024),
            true,
        );
        let large = acquire_ready_file_extract_permit(
            &limiter,
            std::num::NonZeroU64::new(12 * 1024 * 1024),
            true,
        );
        let medium_second = acquire_ready_file_extract_permit(
            &limiter,
            std::num::NonZeroU64::new(4 * 1024 * 1024),
            true,
        );
        tokio::pin!(small, medium, large, medium_second);
        assert!(poll!(&mut small).is_pending());
        assert!(poll!(&mut medium).is_pending());
        assert!(poll!(&mut large).is_pending());
        assert!(poll!(&mut medium_second).is_pending());

        // Release initial permit -> largest (12 MiB) must win first.
        drop(held);
        let p_large = tokio::time::timeout(std::time::Duration::from_secs(2), &mut large)
            .await
            .expect("largest queued package must be admitted first")
            .unwrap();
        assert!(poll!(&mut medium).is_pending());
        assert!(poll!(&mut small).is_pending());

        // Next -> first 4 MiB waiter (FIFO tie-break over second 4 MiB waiter).
        drop(p_large);
        let p_medium = tokio::time::timeout(std::time::Duration::from_secs(2), &mut medium)
            .await
            .expect("first 4 MiB package must be admitted second")
            .unwrap();
        assert!(poll!(&mut medium_second).is_pending());
        assert!(poll!(&mut small).is_pending());

        // Next -> second 4 MiB waiter.
        drop(p_medium);
        let p_medium_second =
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut medium_second)
                .await
                .expect("second 4 MiB package must be admitted third")
                .unwrap();
        assert!(poll!(&mut small).is_pending());

        // Finally -> 50 KiB waiter.
        drop(p_medium_second);
        let p_small = tokio::time::timeout(std::time::Duration::from_secs(2), &mut small)
            .await
            .expect("smallest package must be admitted last")
            .unwrap();
        drop(p_small);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[test]
    fn speculative_file_streaming_starts_at_configured_threshold() {
        let min_bytes = speculative_file_streaming_min_bytes();
        assert!(!speculative_file_needs_streaming(None));
        assert!(!speculative_file_needs_streaming(
            std::num::NonZeroU64::new(min_bytes - 1)
        ));
        assert!(speculative_file_needs_streaming(std::num::NonZeroU64::new(
            min_bytes
        )));
        assert!(speculative_file_needs_streaming(std::num::NonZeroU64::new(
            u64::MAX
        )));
    }

    #[tokio::test]
    async fn cancelled_speculative_waiter_retains_capacity_and_lock_until_extraction_ends() {
        let capacity = Arc::new(Semaphore::new(4));
        let permit = capacity.clone().acquire_many_owned(3).await.unwrap();
        let package_lock = Arc::new(AsyncMutex::new(()));
        let key_guard = package_lock.clone().lock_owned().await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_streaming_speculative_extract(
            key_guard,
            Some(permit),
            move || {
                started_tx.send(()).unwrap();
                let _ = resume_rx.recv();
                let _ = done_tx.send(());
                Ok(())
            },
        ));
        started_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let capacity_retained = capacity.available_permits() == 1;
        let lock_retained = package_lock.try_lock().is_err();
        resume_tx.send(()).unwrap();
        done_rx.await.unwrap();
        let _guard = tokio::time::timeout(std::time::Duration::from_secs(2), package_lock.lock())
            .await
            .unwrap();
        // The outer worker releases capacity after the inner closure releases the lock.
        let released_capacity =
            tokio::time::timeout(std::time::Duration::from_secs(2), capacity.acquire_many(4))
                .await
                .expect("blocking extraction must release all capacity after completion")
                .unwrap();
        drop(released_capacity);
        assert!(
            capacity_retained,
            "blocking extraction must retain its capacity after cancellation"
        );
        assert!(
            lock_retained,
            "blocking extraction must retain its package lock after cancellation"
        );
        assert_eq!(capacity.available_permits(), 4);
    }

    #[tokio::test]
    async fn cancelled_file_extraction_retains_capacity_until_worker_finishes() {
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone().acquire_owned().await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let task = tokio::spawn(run_blocking_extract(Some(permit), move || {
            started_tx.send(()).unwrap();
            let _ = resume_rx.recv();
            Ok(())
        }));
        started_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let retained = capacity.available_permits() == 0;
        resume_tx.send(()).unwrap();
        let _permit = tokio::time::timeout(std::time::Duration::from_secs(2), capacity.acquire())
            .await
            .unwrap()
            .unwrap();
        assert!(
            retained,
            "blocking file extraction must retain its capacity"
        );
    }

    #[tokio::test]
    async fn panicking_file_extraction_releases_capacity_and_preserves_error_context() {
        let capacity = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&capacity).acquire_owned().await.unwrap();
        let error = run_blocking_extract_with_span(
            tracing::Span::none(),
            Some(permit),
            "tarball extract task panicked",
            || -> Result<(), LpmError> { panic!("extraction failed") },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("tarball extract task panicked"));
        assert_eq!(error.error_code(), "internal", "{error}");
        assert_eq!(capacity.available_permits(), 1);
    }

    #[test]
    fn parse_fetch_extract_permits_accepts_only_positive_integers() {
        assert_eq!(parse_fetch_extract_permits("4"), Some(4));
        assert_eq!(parse_fetch_extract_permits(" 2 "), Some(2));
        assert_eq!(parse_fetch_extract_permits("0"), None);
        assert_eq!(parse_fetch_extract_permits(""), None);
        assert_eq!(parse_fetch_extract_permits("nope"), None);
    }

    #[test]
    fn fetch_extract_permits_stay_unbounded_when_unset_without_experimental_installer() {
        assert_eq!(configured_fetch_extract_permits(None, None, false), None);
    }

    #[test]
    fn fetch_extract_permits_default_to_platform_bound_for_experimental_installer() {
        assert_eq!(
            configured_fetch_extract_permits(None, Some("1"), false),
            Some(default_bounded_fetch_extract_permits())
        );
    }

    #[test]
    fn fetch_extract_permits_explicit_value_overrides_experimental_default() {
        assert_eq!(
            configured_fetch_extract_permits(Some("8"), Some("1"), true),
            Some(8)
        );
    }

    #[test]
    fn fetch_extract_permits_invalid_explicit_value_keeps_existing_unbounded_escape_hatch() {
        assert_eq!(
            configured_fetch_extract_permits(Some("0"), Some("1"), true),
            None
        );
    }

    #[test]
    fn fetch_extract_permits_default_to_platform_bound_for_v2_installs() {
        let permits = default_fetch_extract_permits(true).unwrap();
        assert_eq!(permits, default_bounded_fetch_extract_permits());
        let expected = lpm_common::resources::default_fetch_extract_permits(
            lpm_common::resources::effective_cpu_count(),
            lpm_common::resources::effective_memory_limit_bytes(),
        );
        assert_eq!(permits, expected);
        #[cfg(target_os = "macos")]
        assert!((1..=4).contains(&permits));
        #[cfg(not(target_os = "macos"))]
        assert!((1..=8).contains(&permits));
    }

    #[test]
    fn fetch_extract_permits_stay_unbounded_for_v1_installs() {
        assert_eq!(default_fetch_extract_permits(false), None);
    }

    #[test]
    fn v2_streaming_extract_weight_is_two_only_for_large_objects_by_default() {
        assert_eq!(configured_v2_streaming_extract_weight(None, None), 1);
        assert_eq!(
            configured_v2_streaming_extract_weight(
                None,
                std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES - 1)
            ),
            1
        );
        assert_eq!(
            configured_v2_streaming_extract_weight(
                None,
                std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES)
            ),
            2
        );
        assert_eq!(
            configured_v2_streaming_extract_weight(None, std::num::NonZeroU64::new(u64::MAX)),
            2
        );
    }

    #[test]
    fn explicit_v2_streaming_extract_weight_is_bounded() {
        let large = std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES);
        let max_permits = default_bounded_fetch_extract_permits();
        let max_permits_str = max_permits.to_string();
        let over_max_str = (max_permits + 1).to_string();
        assert_eq!(configured_v2_streaming_extract_weight(Some("1"), large), 1);
        assert_eq!(configured_v2_streaming_extract_weight(Some("3"), large), 3);
        assert_eq!(
            configured_v2_streaming_extract_weight(Some(&max_permits_str), large),
            max_permits
        );
        assert_eq!(configured_v2_streaming_extract_weight(Some("0"), large), 2);
        assert_eq!(
            configured_v2_streaming_extract_weight(Some(&over_max_str), large),
            2
        );
    }

    #[tokio::test]
    async fn weighted_extract_admission_reserves_requested_capacity() {
        let limiter = Some(fetch_extract_limiter_with_permits(4));
        let permit = acquire_fetch_extract_permits(&limiter, 2).await.unwrap();

        assert_eq!(limiter.as_ref().unwrap().semaphore.available_permits(), 2);
        drop(permit);
        assert_eq!(limiter.as_ref().unwrap().semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn weighted_extract_admission_clamps_to_single_permit_capacity() {
        let limiter = Some(fetch_extract_limiter_with_permits(1));
        let permit = acquire_fetch_extract_permits(&limiter, 2).await.unwrap();

        assert_eq!(limiter.as_ref().unwrap().semaphore.available_permits(), 0);
        drop(permit);
        assert_eq!(limiter.as_ref().unwrap().semaphore.available_permits(), 1);
    }

    /// Admit a stream of `weight` and keep its extraction running until the
    /// returned notify fires, with the lease and upgrade loop active.
    async fn pending_stream(
        limiter: &FetchExtractLimiter,
        weight: usize,
    ) -> (
        Arc<tokio::sync::Notify>,
        tokio::task::JoinHandle<(Result<usize, tokio::task::JoinError>, SupplementalLease)>,
    ) {
        let admission = acquire_v2_streaming_extract_admission(limiter, weight)
            .await
            .unwrap();
        let finish = Arc::new(tokio::sync::Notify::new());
        let finish_worker = Arc::clone(&finish);
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async move {
            let _base = base_permit;
            finish_worker.notified().await;
            1usize
        });
        let leased = tokio::spawn(await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_secs(30),
        ));
        (finish, leased)
    }

    #[tokio::test]
    async fn two_large_streams_leave_ready_file_extracts_admissible_on_a_four_permit_pool() {
        let limiter = Some(Arc::new(FetchExtractCapacity::with_ready_file_admission(4)));
        let (finish_first, first) = pending_stream(&limiter, 2).await;
        let (finish_second, second) = pending_stream(&limiter, 2).await;

        let small = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            acquire_ready_file_extract_permit(&limiter, None, true),
        )
        .await
        .expect("an ordinary extract must not wait for network-bound streams to finish")
        .unwrap();

        drop(small);
        finish_first.notify_one();
        finish_second.notify_one();
        first.await.unwrap().0.unwrap();
        second.await.unwrap().0.unwrap();
        assert_eq!(limiter.as_ref().unwrap().semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn buffered_extracts_are_not_starved_by_streams_holding_supplemental_permits() {
        let limiter = Some(fetch_extract_limiter_with_permits(4));
        let (finish_first, first) = pending_stream(&limiter, 2).await;
        let (finish_second, second) = pending_stream(&limiter, 2).await;

        let (buffered, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            handoff_buffered_download_to_extract((), &limiter),
        )
        .await
        .expect("a buffered extract must not wait for network-bound streams to finish")
        .unwrap();

        drop(buffered);
        finish_first.notify_one();
        finish_second.notify_one();
        first.await.unwrap().0.unwrap();
        second.await.unwrap().0.unwrap();
    }

    #[tokio::test]
    async fn stream_takes_no_supplemental_permit_while_an_ordinary_extract_waits() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let waiting_extract = limiter.as_ref().unwrap().contention.waiting();

        let admission = acquire_v2_streaming_extract_admission(&limiter, 2)
            .await
            .unwrap();

        assert_eq!(admission.acquired_weight, 1);
        assert_eq!(
            admission.missing_supplemental, 1,
            "the stream takes it once no ordinary extract waits"
        );
        drop(waiting_extract);
        drop(admission);
        assert_eq!(semaphore.available_permits(), 4);
    }

    /// Wait until `semaphore` has `permits` free.
    async fn until_available(semaphore: &tokio::sync::Semaphore, permits: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while semaphore.available_permits() != permits {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "expected {permits} free permits, found {}",
                semaphore.available_permits()
            )
        });
    }

    #[tokio::test]
    async fn an_ordinary_extract_takes_the_permit_a_stream_holds_while_still_upgrading() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let peers = Arc::clone(&semaphore).acquire_many_owned(2).await.unwrap();
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let (finish, stream) = pending_stream(&limiter, 3).await;
        until_available(&semaphore, 0).await;

        let ordinary = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            acquire_fetch_extract_permit(&limiter),
        )
        .await
        .expect("a stream that still wants permits must give back the one it holds")
        .unwrap();

        drop(ordinary);
        drop(peers);
        finish.notify_one();
        let (result, lease) = stream.await.unwrap();
        assert_eq!(result.unwrap(), 1);
        assert!(!lease.expired);
        assert_eq!(lease.yields, 1);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn a_stream_takes_its_permits_again_once_no_ordinary_extract_waits() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let peers = Arc::clone(&semaphore).acquire_many_owned(3).await.unwrap();
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let (finish, stream) = pending_stream(&limiter, 3).await;
        until_available(&semaphore, 0).await;

        let ordinary = tokio::spawn({
            let limiter = limiter.clone();
            async move { acquire_fetch_extract_permit(&limiter).await }
        });
        let contention = Arc::clone(&limiter.as_ref().unwrap().contention);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !contention.is_contended() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the ordinary extract waits on the full pool");
        drop(peers);
        let ordinary = tokio::time::timeout(std::time::Duration::from_secs(5), ordinary)
            .await
            .expect("the waiting extract gets a freed permit before the stream")
            .unwrap()
            .unwrap();
        drop(ordinary);
        // Base + 2 supplemental: the stream has its full weight again.
        until_available(&semaphore, 1).await;

        finish.notify_one();
        let (result, lease) = stream.await.unwrap();
        assert_eq!(result.unwrap(), 1);
        assert_eq!(lease.upgraded, 2);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn a_stream_waiting_for_its_base_permit_makes_other_streams_yield() {
        let limiter = Some(fetch_extract_limiter_with_permits(4));
        let semaphore = Arc::clone(&limiter.as_ref().unwrap().semaphore);
        let (finish_first, first) = pending_stream(&limiter, 4).await;
        until_available(&semaphore, 0).await;

        let second = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            acquire_v2_streaming_extract_admission(&limiter, 2),
        )
        .await
        .expect("a stream's admission must not wait behind another stream's supplemental permits")
        .unwrap();

        drop(second);
        finish_first.notify_one();
        assert!(first.await.unwrap().1.yields >= 1);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn a_cancelled_extract_stops_counting_as_waiting() {
        let limiter = Some(Arc::new(FetchExtractCapacity::with_ready_file_admission(1)));
        let capacity = limiter.as_ref().unwrap();
        let full = Arc::clone(&capacity.semaphore)
            .acquire_owned()
            .await
            .unwrap();
        let patience = std::time::Duration::from_millis(20);

        let ordinary = tokio::time::timeout(patience, acquire_fetch_extract_permit(&limiter)).await;
        assert!(ordinary.is_err(), "the pool is full, so the extract waits");
        assert!(
            !capacity.contention.is_contended(),
            "a cancelled extract must not keep streams yielding"
        );

        let ready_file = tokio::time::timeout(
            patience,
            acquire_ready_file_extract_permit(&limiter, None, true),
        )
        .await;
        assert!(
            ready_file.is_err(),
            "the pool is full, so the ready file waits"
        );
        assert!(
            !capacity.contention.is_contended(),
            "a cancelled ready file must not keep streams yielding"
        );
        drop(full);
    }

    #[tokio::test]
    async fn a_large_ready_file_makes_streams_yield_like_any_waiting_extract() {
        let limiter = Some(Arc::new(FetchExtractCapacity::with_ready_file_admission(4)));
        let semaphore = Arc::clone(&limiter.as_ref().unwrap().semaphore);
        let (finish_first, first) = pending_stream(&limiter, 2).await;
        let (finish_second, second) = pending_stream(&limiter, 2).await;
        until_available(&semaphore, 0).await;

        let large = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            acquire_ready_file_extract_permit(
                &limiter,
                std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES),
                true,
            ),
        )
        .await
        .expect("a large ready file must not wait for network-bound streams")
        .unwrap();

        drop(large);
        finish_first.notify_one();
        finish_second.notify_one();
        let yields = first.await.unwrap().1.yields + second.await.unwrap().1.yields;
        assert!(yields >= 1);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn streaming_admission_never_waits_for_supplemental_capacity() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let held = semaphore.clone().acquire_many_owned(2).await.unwrap();
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));

        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();

        assert_eq!(admission.requested_weight, 3);
        assert_eq!(admission.acquired_weight, 2);
        assert_eq!(semaphore.available_permits(), 0);
        drop(admission);
        assert_eq!(semaphore.available_permits(), 2);
        drop(held);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn streaming_admission_accounts_exact_capacity_at_one_two_and_four_permits() {
        for (capacity, expected_weight) in [(1, 1), (2, 2), (4, 3)] {
            let semaphore = Arc::new(tokio::sync::Semaphore::new(capacity));
            let limiter = Some(fetch_extract_limiter_with_semaphore(
                Arc::clone(&semaphore),
                capacity,
            ));

            let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
                .await
                .unwrap();

            assert_eq!(admission.requested_weight, 3);
            assert_eq!(admission.acquired_weight, expected_weight);
            assert_eq!(semaphore.available_permits(), capacity - expected_weight);
            drop(admission);
            assert_eq!(semaphore.available_permits(), capacity);
        }
    }

    #[tokio::test]
    async fn streaming_supplemental_permits_release_at_lease_deadline() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        let base_permit = admission.base_permit;
        let release_task = Arc::new(tokio::sync::Notify::new());
        let release_task_c = Arc::clone(&release_task);
        let task = tokio::spawn(async move { release_task_c.notified().await });
        let leased = tokio::spawn(await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_millis(20),
        ));

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert_eq!(semaphore.available_permits(), 3);
        release_task.notify_one();
        let (
            _,
            SupplementalLease {
                expired, hold_ms, ..
            },
        ) = leased.await.unwrap();
        assert!(expired);
        assert!(hold_ms >= 20);
        drop(base_permit);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[test]
    fn unpacked_size_above_buffered_decode_ceiling_bypasses_in_memory_tarball_buffer() {
        let ceiling = lpm_extractor::effective_routed_buffered_decode_size() as u64;
        assert!(unpacked_size_fits_buffered_decode(None));
        assert!(unpacked_size_fits_buffered_decode(
            std::num::NonZeroU64::new(ceiling)
        ));
        assert!(!unpacked_size_fits_buffered_decode(
            std::num::NonZeroU64::new(ceiling + 1)
        ));
        assert!(!unpacked_size_fits_buffered_decode(
            std::num::NonZeroU64::new(91 * 1024 * 1024)
        ));
    }

    #[tokio::test]
    async fn streaming_extract_delays_permit_acquisition_until_first_body_chunk() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let pkg_json = br#"{"name":"delayed-stream","version":"1.0.0"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(pkg_json.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &pkg_json[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        let tgz = gz.finish().unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let release_body = Arc::new(tokio::sync::Notify::new());
        let headers_sent = Arc::new(tokio::sync::Notify::new());
        let release_body_srv = Arc::clone(&release_body);
        let headers_sent_srv = Arc::clone(&headers_sent);
        let tgz_srv = tgz.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tgz_srv.len()
            );
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
            headers_sent_srv.notify_one();
            release_body_srv.notified().await;
            socket.write_all(&tgz_srv).await.unwrap();
            socket.flush().await.unwrap();
        });

        let url = format!("http://{addr}/delayed-stream.tgz");
        let response = reqwest::get(&url).await.unwrap();
        headers_sent.notified().await;

        let store_dir = tempfile::tempdir().unwrap();
        let store_v2 = lpm_store::v2::Store::at(store_dir.path().to_path_buf());
        let extract_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&extract_sem),
            2,
        ));
        let download_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let download_permit = download_sem.acquire_owned().await.unwrap();

        let extract_task = tokio::spawn({
            let extract_sem_check = Arc::clone(&extract_sem);
            let url_owned = url.clone();
            async move {
                let _ = extract_sem_check;
                extract_v2_registry_response(V2StreamInput {
                    response,
                    package_label: "delayed-stream@1.0.0".to_string(),
                    url: &url_owned,
                    store_v2: &store_v2,
                    expected_integrity: None,
                    unpacked_size: std::num::NonZeroU64::new(64 * 1024 * 1024),
                    permit: download_permit,
                    fetch_extract_limiter: &limiter,
                    key_guard: None,
                    queue_wait_ms: 0,
                    url_lookup_ms: 0,
                    download_headers_ms: 0,
                    inline_project_link: None,
                })
                .await
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert_eq!(
            extract_sem.available_permits(),
            2,
            "streaming extract must not acquire any extract permit before the first body chunk arrives"
        );

        release_body.notify_one();
        let outcome = extract_task
            .await
            .unwrap()
            .map_err(LpmError::from)
            .expect("streaming extract should succeed once body arrives");
        assert!(outcome.0.starts_with("sha512-"));
        assert!(
            outcome.1.total_ms() >= outcome.1.stream_body_wall_ms,
            "total_ms ({}) must include first-chunk wait accounted in stream_body_wall_ms ({})",
            outcome.1.total_ms(),
            outcome.1.stream_body_wall_ms
        );
        assert!(
            outcome.1.total_ms() >= 30,
            "total_ms ({}) must reflect the 40 ms first-chunk wait",
            outcome.1.total_ms()
        );
        assert_eq!(extract_sem.available_permits(), 2);
        server.await.unwrap();
    }

    #[test]
    fn fresh_v2_object_lookup_falls_back_when_package_json_is_removed_after_speculation() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = lpm_store::v2::Store::at_with_policies(
            store_dir.path(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
        );
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let pkg_json = br#"{"name":"spec-pkg","version":"1.0.0"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(pkg_json.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &pkg_json[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        let tgz = gz.finish().unwrap();
        let expected_sri = lpm_store::compute_sri_hash(&tgz);
        let (extracted, sri, _, _) = store
            .extract_object_from_owned_bytes_with_fresh_integrity_timed(tgz, &expected_sri, None)
            .unwrap();
        let obj_dir = extracted.path().to_path_buf();
        let coord = FetchCoordinator::default();
        coord.record_fresh_v2_object(&store, extracted);
        assert!(
            coord.get_fresh_v2_object(&store, &sri).is_some(),
            "complete freshly extracted object should hit fast path"
        );
        std::fs::remove_file(obj_dir.join("package.json")).unwrap();
        assert!(
            coord.get_fresh_v2_object(&store, &sri).is_none(),
            "fresh object fast path must fail closed once package.json is removed"
        );
    }

    #[tokio::test]
    async fn streaming_extract_handles_empty_body_without_repoll() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        });

        let url = format!("http://{addr}/empty.tgz");
        let response = reqwest::get(&url).await.unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let store_v2 = lpm_store::v2::Store::at(store_dir.path().to_path_buf());
        let extract_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&extract_sem),
            2,
        ));
        let download_sem = Arc::new(tokio::sync::Semaphore::new(1));
        let download_permit = download_sem.acquire_owned().await.unwrap();

        let result = extract_v2_registry_response(V2StreamInput {
            response,
            package_label: "empty-pkg@1.0.0".to_string(),
            url: &url,
            store_v2: &store_v2,
            expected_integrity: None,
            unpacked_size: std::num::NonZeroU64::new(64 * 1024 * 1024),
            permit: download_permit,
            fetch_extract_limiter: &limiter,
            key_guard: None,
            queue_wait_ms: 0,
            url_lookup_ms: 0,
            download_headers_ms: 0,
            inline_project_link: None,
        })
        .await;
        assert!(result.is_err(), "0-byte body must fail archive extraction");
        assert_eq!(extract_sem.available_permits(), 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fast_streaming_task_releases_supplemental_permits_immediately() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async { 7 });

        let (result, SupplementalLease { expired, .. }) = await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_secs(2),
        )
        .await;

        assert_eq!(result.unwrap(), 7);
        assert!(!expired);
        assert_eq!(semaphore.available_permits(), 3);
        drop(base_permit);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn panicking_streaming_task_releases_supplemental_capacity() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async { panic!("streaming task panic fixture") });

        let (result, SupplementalLease { expired, .. }) = await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_secs(2),
        )
        .await;

        assert!(result.unwrap_err().is_panic());
        assert!(!expired);
        assert_eq!(semaphore.available_permits(), 3);
        drop(base_permit);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn streaming_supplemental_lease_starts_when_capacity_is_acquired() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        let release_task = Arc::new(tokio::sync::Notify::new());
        let release_task_c = Arc::clone(&release_task);
        let task = tokio::spawn(async move { release_task_c.notified().await });
        let lease = std::time::Duration::from_millis(20);

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let leased = tokio::spawn(await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            lease,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(semaphore.available_permits(), 3);
        release_task.notify_one();
        let (
            _,
            SupplementalLease {
                expired, hold_ms, ..
            },
        ) = leased.await.unwrap();

        assert!(expired);
        assert!(hold_ms >= 40);
        drop(admission.base_permit);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn v2_streaming_extract_upgrades_supplemental_permits_as_peers_finish() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let peer_one = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let peer_two = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let peer_three = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));

        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        assert_eq!(admission.acquired_weight, 1);
        assert_eq!(admission.missing_supplemental, 2);
        assert_eq!(semaphore.available_permits(), 0);

        let finish_task = Arc::new(tokio::sync::Notify::new());
        let finish_task_worker = Arc::clone(&finish_task);
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async move {
            let _base = base_permit;
            finish_task_worker.notified().await;
            42usize
        });

        let semaphore_observer = Arc::clone(&semaphore);
        let release_peers = tokio::spawn(async move {
            tokio::task::yield_now().await;
            drop(peer_one);
            drop(peer_two);
            let observed_zero = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if semaphore_observer.available_permits() == 0 {
                        break 0usize;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap_or_else(|_| semaphore_observer.available_permits());
            finish_task.notify_one();
            drop(peer_three);
            observed_zero
        });

        let (
            result,
            SupplementalLease {
                expired: lease_expired,
                upgraded,
                ..
            },
        ) = await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_secs(2),
        )
        .await;
        let available_during_upgrade = release_peers.await.unwrap();

        assert_eq!(result.unwrap(), 42);
        assert!(!lease_expired);
        assert_eq!(upgraded, 2);
        assert_eq!(available_during_upgrade, 0);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn streaming_extract_timeout_during_upgrade_drops_waiter_and_reports_expiration_accurately()
     {
        // Case 1: 1 initial supplemental permit held + 1 missing; deadline expires while task runs.
        // Dropping the pending upgrade waiter before awaiting `task` guarantees a peer permit
        // released afterwards stays available instead of being stranded on the timed-out waiter.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let peer_one = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let peer_two = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&semaphore),
            4,
        ));
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        assert_eq!(admission.acquired_weight, 2);
        assert_eq!(admission.missing_supplemental, 1);

        let finish_task = Arc::new(tokio::sync::Notify::new());
        let finish_task_worker = Arc::clone(&finish_task);
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async move {
            let _base = base_permit;
            finish_task_worker.notified().await;
            7usize
        });

        let leased = tokio::spawn(await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_millis(20),
        ));

        // Wait for deadline to release the held supplemental permit (1 permit becomes free).
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while semaphore.available_permits() < 1 {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("timed-out upgrade loop must release held supplemental permit");

        // Now drop peer_one while task is still running; if the upgrade waiter was stranded,
        // it would swallow peer_one's permit and available_permits() would stay at 1.
        drop(peer_one);
        tokio::task::yield_now().await;
        assert_eq!(semaphore.available_permits(), 2);

        finish_task.notify_one();
        let (
            result,
            SupplementalLease {
                expired: lease_expired,
                upgraded,
                ..
            },
        ) = leased.await.unwrap();
        assert_eq!(result.unwrap(), 7);
        assert!(lease_expired);
        assert_eq!(upgraded, 0);
        drop(peer_two);
        assert_eq!(semaphore.available_permits(), 4);

        // Case 2: 0 supplemental permits held when deadline fires => lease_expired must be false.
        let p1 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let p2 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let p3 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let admission = acquire_v2_streaming_extract_admission(&limiter, 3)
            .await
            .unwrap();
        assert_eq!(admission.acquired_weight, 1);
        assert_eq!(admission.missing_supplemental, 2);

        let finish_task = Arc::new(tokio::sync::Notify::new());
        let finish_task_worker = Arc::clone(&finish_task);
        let base_permit = admission.base_permit;
        let task = tokio::spawn(async move {
            let _base = base_permit;
            finish_task_worker.notified().await;
            9usize
        });
        let leased = tokio::spawn(await_v2_streaming_extract_task(
            task,
            admission.supplemental_permit,
            limiter.clone(),
            admission.missing_supplemental,
            admission.lease_started_at,
            std::time::Duration::from_millis(20),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        drop(p1);
        tokio::task::yield_now().await;
        assert_eq!(semaphore.available_permits(), 1);
        finish_task.notify_one();
        let (
            result,
            SupplementalLease {
                expired: lease_expired,
                hold_ms,
                upgraded,
                ..
            },
        ) = leased.await.unwrap();
        assert_eq!(result.unwrap(), 9);
        assert!(!lease_expired);
        assert_eq!(hold_ms, 0);
        assert_eq!(upgraded, 0);
        drop(p2);
        drop(p3);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn cancelled_tarball_stream_keeps_returning_eof_after_its_error() {
        use futures::StreamExt;
        let cancellation = tokio_util::sync::CancellationToken::new();
        cancellation.cancel();
        let (stream, body_interrupted) = cancellable_tarball_stream(
            futures::stream::pending::<std::io::Result<Vec<u8>>>(),
            cancellation,
        );
        tokio::pin!(stream);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::Interrupted
        );
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
        assert!(
            !body_interrupted.load(std::sync::atomic::Ordering::Acquire),
            "cancellation is not a body failure"
        );
    }

    #[tokio::test]
    async fn tarball_stream_flags_body_failures() {
        use futures::StreamExt;
        let (stream, body_interrupted) = cancellable_tarball_stream(
            futures::stream::iter([
                Ok(vec![1_u8]),
                Err(std::io::Error::other("connection reset")),
            ]),
            tokio_util::sync::CancellationToken::new(),
        );
        tokio::pin!(stream);
        assert!(stream.next().await.unwrap().is_ok());
        assert!(!body_interrupted.load(std::sync::atomic::Ordering::Acquire));
        assert!(stream.next().await.unwrap().is_err());
        assert!(body_interrupted.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn early_tar_failure_cancels_pending_pipeline_input_and_releases_capacity() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        let path = b"package/../outside.txt";
        header.as_mut_bytes()[..path.len()].copy_from_slice(path);
        header.set_cksum();
        let mut decoded = vec![0_u8; 256 * 1024];
        decoded[..512].copy_from_slice(header.as_bytes());
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&decoded).unwrap();
        encoder.flush().unwrap();
        let prefix = encoder.get_ref().clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let resume = Arc::new(tokio::sync::Notify::new());
        let server_resume = Arc::clone(&resume);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request_byte = [0_u8; 1];
            socket.read_exact(&mut request_byte).await.unwrap();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        prefix.len() + 1024,
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&prefix).await.unwrap();
            server_resume.notified().await;
        });
        let response = reqwest::Client::new()
            .get(format!("http://{address}/archive.tgz"))
            .send()
            .await
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let store = lpm_store::v2::Store::at_with_policies(
            root.path(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
        );
        let downloads = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Arc::clone(&downloads).acquire_owned().await.unwrap();
        let extracts = Arc::new(tokio::sync::Semaphore::new(4));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::clone(&extracts),
            4,
        ));
        let key = Arc::new(tokio::sync::Mutex::new(()));
        let key_guard = Arc::clone(&key).lock_owned().await;
        let extraction = extract_v2_registry_response(V2StreamInput {
            response,
            package_label: "test-pkg@1.0.0".into(),
            url: "https://registry.npmjs.org/test-pkg/-/test-pkg-1.0.0.tgz",
            store_v2: &store,
            expected_integrity: None,
            unpacked_size: std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES),
            permit,
            fetch_extract_limiter: &limiter,
            key_guard: Some(key_guard),
            queue_wait_ms: 0,
            url_lookup_ms: 0,
            download_headers_ms: 0,
            inline_project_link: None,
        });
        tokio::pin!(extraction);
        let completed =
            tokio::time::timeout(std::time::Duration::from_secs(3), &mut extraction).await;
        resume.notify_one();
        server.await.unwrap();
        let result = match completed {
            Ok(result) => result,
            Err(_) => {
                let _ = extraction.await;
                panic!(
                    "tar rejection waited for the stalled server instead of cancelling its input"
                );
            }
        };
        assert!(
            LpmError::from(result.unwrap_err())
                .to_string()
                .contains("traversal")
        );
        assert_eq!(downloads.available_permits(), 1);
        assert_eq!(extracts.available_permits(), 4);
        assert!(key.try_lock().is_ok());
        assert!(
            std::fs::read_dir(store.paths().objects_root())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn stream_body_wall_includes_pauses_between_consumer_reads() {
        use std::io::Read as _;

        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let elapsed_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut reader = StreamBodyPermitReader::new(
            std::io::Cursor::new(vec![1_u8, 2]),
            permit,
            Arc::clone(&elapsed_ms),
        );
        let mut first = [0_u8; 1];
        reader.read_exact(&mut first).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();

        assert_eq!(first, [1]);
        assert_eq!(rest, [2]);
        assert!(elapsed_ms.load(std::sync::atomic::Ordering::Relaxed) >= 20);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[test]
    fn upgrade_command_uses_every_direct_root_manifest_key() {
        let names = vec!["canonical".to_string(), "local-alias".to_string()];

        assert_eq!(
            upgrade_command_for_root_links(true, Some(&names)),
            Some("lpm upgrade canonical local-alias".to_string())
        );
    }

    #[test]
    fn upgrade_command_is_omitted_for_non_direct_root_links() {
        let names = vec!["auto-installed-peer".to_string()];

        assert_eq!(upgrade_command_for_root_links(false, Some(&names)), None);
    }
}

/// Pick a concrete version for speculative fetching with the resolver's
/// satisfying-latest preference and highest-version fallback.
/// Named dist-tags resolve directly; invalid ranges return `None`.
#[cfg(test)]
pub(super) fn pick_speculative_version(
    meta: &SpeculativePackageMetadata,
    range_str: &str,
) -> Option<(String, String, Option<String>)> {
    pick_speculative_version_with_policy(
        "",
        meta,
        range_str,
        &lpm_resolver::ResolverPolicy::default(),
    )
}

#[cfg(test)]
pub(super) fn pick_speculative_version_with_policy(
    package_name: &str,
    meta: &SpeculativePackageMetadata,
    range_str: &str,
    policy: &lpm_resolver::ResolverPolicy,
) -> Option<(String, String, Option<String>)> {
    pick_speculative_version_with_policy_for_edge(package_name, meta, range_str, policy, false)
}

pub(super) fn pick_speculative_version_with_policy_for_edge(
    package_name: &str,
    meta: &SpeculativePackageMetadata,
    range_str: &str,
    policy: &lpm_resolver::ResolverPolicy,
    is_root: bool,
) -> Option<(String, String, Option<String>)> {
    let canonical = lpm_resolver::CanonicalKey::from_dep_name(package_name);
    if meta.info.needs_trust_metadata(&canonical, policy) {
        return None;
    }
    let check_release_age =
        !package_name.is_empty() && policy.time_cutoff_applies_to_package(&canonical);
    if check_release_age && meta.info.needs_release_time_metadata(&canonical, policy) {
        return None;
    }
    let modified_clears_release_age = check_release_age
        && policy.before_cutoff_nanos().is_none()
        && policy.metadata_modified_before_or_at_cutoff_for_package(
            &canonical,
            meta.info.modified.as_deref(),
            meta.info.modified_unix,
        );
    let package_release_age_applies =
        check_release_age && policy.release_age_applies_to_package(&canonical);
    let version_allowed_parsed = |parsed: &lpm_resolver::NpmVersion| -> bool {
        if !check_release_age {
            return true;
        }
        let (published_unix, published_raw) = meta.info.published_at_unix_and_raw_for(parsed);
        if published_unix.is_none() {
            if meta.info.undated_versions_postdate_release_times() {
                return false;
            }
            if modified_clears_release_age {
                return true;
            }
        }
        let release_age_applies =
            package_release_age_applies && !policy.release_age_version_excluded(&canonical, parsed);
        matches!(
            policy.release_time_status_with_cached_and_raw(
                published_unix,
                published_raw,
                release_age_applies,
            ),
            lpm_resolver::ReleaseTimeStatus::Allowed
        )
    };

    // dist-tag path (e.g. "latest", "next", "beta")
    if let Some(pinned) = meta.dist_tags.get(range_str)
        && (!check_release_age
            || lpm_resolver::NpmVersion::parse(pinned)
                .ok()
                .is_some_and(|parsed| version_allowed_parsed(&parsed)))
        && let Some(url) = meta.info.tarball_url(pinned)
    {
        return Some((
            pinned.clone(),
            url.to_owned(),
            meta.info.integrity(pinned).map(str::to_owned),
        ));
    }

    let range = lpm_resolver::NpmRange::parse(range_str).ok()?;
    let version = if is_root
        && policy.resolution_mode() == lpm_resolver::ResolutionMode::LowestDirect
        && range.dist_tag().is_none()
    {
        meta.info
            .versions
            .iter()
            .rev()
            .find(|version| range.satisfies(version) && version_allowed_parsed(version))
    } else {
        meta.info
            .latest_version
            .as_ref()
            .filter(|version| range.satisfies(version) && version_allowed_parsed(version))
            .or_else(|| {
                meta.info
                    .versions
                    .iter()
                    .find(|version| range.satisfies(version) && version_allowed_parsed(version))
            })
    }?;
    let v_str = version.to_string();
    let url = meta.info.tarball_url(&v_str)?.to_owned();
    let integrity = meta.info.integrity(&v_str).map(str::to_owned);
    Some((v_str, url, integrity))
}

pub(super) fn push_speculative_dependencies(
    meta: &SpeculativePackageMetadata,
    version: &str,
    next_depth: u32,
    work_queue: &mut Vec<(String, String, u32, bool)>,
) {
    let Some(dependencies) = meta.info.dependencies(version) else {
        return;
    };
    for dependency in dependencies {
        if dependency.bundled {
            continue;
        }
        let target_name = dependency.alias.unwrap_or(dependency.name);
        work_queue.push((
            target_name.to_owned(),
            dependency.range.to_owned(),
            next_depth,
            false,
        ));
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum SpeculativeFetchOutcome {
    Stored,
    AlreadyPresent,
    SkippedNoPermit,
}

pub(super) fn registry_install_pkg_key(
    name: &str,
    version: &str,
    route_table: &RouteTable,
    registry_client: &RegistryClient,
) -> String {
    let registry_url = registry_source_url_for(name, route_table, registry_client);
    let source = format!("registry+{registry_url}");
    let mut key = String::with_capacity(name.len() + 1 + version.len() + 1 + source.len());
    key.push_str(name);
    key.push('\x00');
    key.push_str(version);
    key.push('\x00');
    key.push_str(&source);
    key
}

/// Owns the metadata producer and speculative dispatcher until completion.
/// Dropping either this value or its drain future cancels both tasks.
pub(super) struct SpeculationJoin {
    pub(super) producer:
        Option<AbortOnDropHandle<Result<lpm_resolver::WalkerSummary, lpm_resolver::WalkerError>>>,
    pub(super) dispatcher: AbortOnDropHandle<()>,
    pub(super) dispatched: Arc<std::sync::atomic::AtomicU64>,
    pub(super) completed: Arc<std::sync::atomic::AtomicU64>,
    pub(super) task_ms_sum: Arc<std::sync::atomic::AtomicU64>,
    pub(super) transitive_dispatched: Arc<std::sync::atomic::AtomicU64>,
    pub(super) max_depth_reached: Arc<std::sync::atomic::AtomicU64>,
    pub(super) no_version_match: Arc<std::sync::atomic::AtomicU64>,
    pub(super) unresolved_parked: Arc<std::sync::atomic::AtomicU64>,
    pub(super) failed: Arc<std::sync::atomic::AtomicU64>,
    pub(super) skipped_no_permit: Arc<std::sync::atomic::AtomicU64>,
    pub(super) skipped_auth: Arc<std::sync::atomic::AtomicU64>,
}

impl SpeculationJoin {
    /// Wait for both tails and report the producer's own runtime separately
    /// from time spent waiting for completed work to be drained.
    pub(super) async fn drain(self, stats: &mut SpeculativeStats) -> lpm_resolver::WalkerSummary {
        use std::sync::atomic::Ordering::Relaxed;
        let producer_res = match self.producer {
            Some(producer) => Some(producer.await),
            None => None,
        };
        let _dispatcher_res = self.dispatcher.await;
        stats.dispatched = self.dispatched.load(Relaxed);
        stats.completed = self.completed.load(Relaxed);
        stats.task_ms_sum = self.task_ms_sum.load(Relaxed) as u128;
        stats.transitive_dispatched = self.transitive_dispatched.load(Relaxed);
        stats.max_depth_reached = self.max_depth_reached.load(Relaxed);
        stats.no_version_match = self.no_version_match.load(Relaxed);
        stats.unresolved_parked = self.unresolved_parked.load(Relaxed);
        stats.failed = self.failed.load(Relaxed);
        stats.skipped_no_permit = self.skipped_no_permit.load(Relaxed);
        stats.skipped_auth = self.skipped_auth.load(Relaxed);
        let summary = match producer_res {
            Some(Ok(Ok(summary))) => summary,
            Some(Ok(Err(e))) => {
                tracing::warn!("metadata producer finished with error: {e}");
                lpm_resolver::WalkerSummary::default()
            }
            Some(Err(join_err)) => {
                tracing::warn!("metadata producer task join failed: {join_err}");
                lpm_resolver::WalkerSummary::default()
            }
            None => lpm_resolver::WalkerSummary::default(),
        };
        stats.streaming_batch_ms = summary.walker_wall_ms;
        summary
    }
}

/// Bundle of dispatcher atomic counters. split-out: the walker
/// owns roots-ready signalling; the dispatcher owns speculation counters.
pub(super) struct DispatcherCounters {
    pub(super) dispatched: Arc<std::sync::atomic::AtomicU64>,
    pub(super) completed: Arc<std::sync::atomic::AtomicU64>,
    pub(super) task_ms_sum: Arc<std::sync::atomic::AtomicU64>,
    pub(super) transitive_dispatched: Arc<std::sync::atomic::AtomicU64>,
    pub(super) max_depth_reached: Arc<std::sync::atomic::AtomicU64>,
    pub(super) no_version_match: Arc<std::sync::atomic::AtomicU64>,
    pub(super) unresolved_parked: Arc<std::sync::atomic::AtomicU64>,
    pub(super) failed: Arc<std::sync::atomic::AtomicU64>,
    pub(super) skipped_no_permit: Arc<std::sync::atomic::AtomicU64>,
    pub(super) skipped_auth: Arc<std::sync::atomic::AtomicU64>,
}

/// Starts best-effort tarball fetches as resolver metadata becomes available.
#[allow(clippy::too_many_arguments)] // design-level: dispatcher takes the full per-install state
pub(super) fn spawn_speculation_dispatcher(
    rx: tokio::sync::mpsc::Receiver<(String, SpeculativePackageMetadata)>,
    client: Arc<RegistryClient>,
    route_table: RouteTable,
    store: PackageStore,
    semaphore: Arc<Semaphore>,
    speculation_semaphore: Option<Arc<Semaphore>>,
    coord: Arc<FetchCoordinator>,
    deps: HashMap<String, String>,
    overrides: lpm_resolver::OverrideSet,
    resolver_policy: lpm_resolver::ResolverPolicy,
    dependency_engine_policy: Arc<crate::engine_check::DependencyEnginePolicy>,
    v2_streaming_lane: Option<Arc<V2StreamingLane>>,
    spec_tracker: SpeculativeKeyTracker,
    // None selects the explicit V1 fallback.
    store_v2: Option<Arc<lpm_store::v2::Store>>,
    fetch_extract_limiter: FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
) -> (AbortOnDropHandle<()>, DispatcherCounters) {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    let deps_for_spec = deps;
    let client_spec = client;
    let route_table_spec = route_table;
    let store_spec = store;
    let sem_spec = semaphore;
    let speculation_sem_spec = speculation_semaphore;
    let coord_spec = coord;
    let spec_tracker_spec = spec_tracker;
    let store_v2_spec = store_v2;
    let fetch_extract_limiter_spec = fetch_extract_limiter;
    let install_accounting_spec = install_accounting;

    let dispatched = Arc::new(AtomicU64::new(0));
    let completed = Arc::new(AtomicU64::new(0));
    let task_ms_sum = Arc::new(AtomicU64::new(0));
    let transitive_dispatched = Arc::new(AtomicU64::new(0));
    let max_depth_reached = Arc::new(AtomicU64::new(0));
    let no_version_match = Arc::new(AtomicU64::new(0));
    let unresolved_parked = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let skipped_no_permit = Arc::new(AtomicU64::new(0));
    let skipped_auth = Arc::new(AtomicU64::new(0));

    let dispatched_c = dispatched.clone();
    let completed_c = completed.clone();
    let task_ms_c = task_ms_sum.clone();
    let transitive_c = transitive_dispatched.clone();
    let max_depth_c = max_depth_reached.clone();
    let no_match_c = no_version_match.clone();
    let parked_c = unresolved_parked.clone();
    let failed_c = failed.clone();
    let skipped_no_permit_c = skipped_no_permit.clone();
    let skipped_auth_c = skipped_auth.clone();

    let mut rx = rx;
    let dispatch_span =
        tracing::debug_span!(target: "lpm_install_timeline", "speculation_dispatch");
    let handle = tokio::spawn(async move {
        // Work queue items: (package_name, range_string, depth, is_root).
        // Depth is 1 for roots, N+1 for each transitive hop. Capped at
        // SPECULATION_MAX_DEPTH.
        let mut work_queue: Vec<(String, String, u32, bool)> = Vec::new();
        // Packages whose manifest has arrived.
        let mut metadata: HashMap<String, SpeculativePackageMetadata> = HashMap::new();
        // Ranges waiting on a specific package's manifest to arrive.
        // Keyed by package name; values are (range, depth, is_root).
        let mut parked: HashMap<String, Vec<(String, u32, bool)>> = HashMap::new();
        // Transitive ranges waiting on all declared non-exact root entries of
        // the same package name to pick their versions so speculation mirrors
        // greedy's root-version reuse instead of downloading a superseded
        // `latest`.
        let mut parked_for_root: HashMap<String, Vec<(String, u32)>> = HashMap::new();
        let mut declared_root_names: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(deps_for_spec.len());
        let mut pending_root_counts: HashMap<String, usize> =
            HashMap::with_capacity(deps_for_spec.len());
        let mut root_selected_versions: HashMap<String, Vec<lpm_resolver::NpmVersion>> =
            HashMap::with_capacity(deps_for_spec.len());
        // "name@version" that have already been dispatched; dedups
        // re-asks for the same pinned version from multiple parents.
        let mut already_dispatched: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut spec_tasks = tokio::task::JoinSet::new();
        let report_retained = |_retained: usize| {
            #[cfg(test)]
            if let Some(probe) = &coord_spec.speculation_task_probe {
                probe.send_modify(|snapshot| snapshot.retained = _retained);
            }
        };

        // Seed roots.
        for (name, range) in &deps_for_spec {
            let (name, range) = lpm_resolver::ranges::parse_npm_alias(range).map_or_else(
                || (name.clone(), range.clone()),
                |alias| (alias.target, alias.range),
            );
            declared_root_names.insert(name.clone());
            if let Ok(exact) = lpm_resolver::NpmVersion::parse(range.trim()) {
                let versions = root_selected_versions.entry(name.clone()).or_default();
                if !versions.contains(&exact) {
                    versions.push(exact);
                }
            } else {
                *pending_root_counts.entry(name.clone()).or_insert(0) += 1;
            }
            work_queue.push((name, range, 1, true));
        }

        // Process-one-item helper. Inlined so it can mutate the
        // dispatcher-local state without awkward borrow splits.
        let process_item =
            |name: String,
             range: String,
             depth: u32,
             is_root: bool,
             metadata: &HashMap<String, SpeculativePackageMetadata>,
             parked: &mut HashMap<String, Vec<(String, u32, bool)>>,
             parked_for_root: &mut HashMap<String, Vec<(String, u32)>>,
             pending_root_counts: &mut HashMap<String, usize>,
             root_selected_versions: &mut HashMap<String, Vec<lpm_resolver::NpmVersion>>,
             already_dispatched: &mut std::collections::HashSet<String>,
             work_queue: &mut Vec<(String, String, u32, bool)>,
             spec_tasks: &mut tokio::task::JoinSet<()>| {
                if !overrides.is_empty() && overrides.may_match_package(&name) {
                    return;
                }
                let mut selected_reused_root: Option<String> = None;
                if !is_root && declared_root_names.contains(&name) {
                    if pending_root_counts.get(&name).copied().unwrap_or(0) > 0 {
                        parked_for_root.entry(name).or_default().push((range, depth));
                        return;
                    }
                    if let Some(root_versions) = root_selected_versions.get(&name)
                        && let Ok(parsed_range) = lpm_resolver::NpmRange::parse(&range)
                        && let Some(reused) = root_versions
                            .iter()
                            .filter(|version| parsed_range.satisfies(version))
                            .max()
                    {
                        let reused_str = reused.to_string();
                        let reused_key = format!("{name}@{reused_str}");
                        if already_dispatched.contains(&reused_key) {
                            return;
                        }
                        selected_reused_root = Some(reused_str);
                    }
                }
                let Some(meta) = metadata.get(&name) else {
                    parked
                        .entry(name)
                        .or_default()
                        .push((range, depth, is_root));
                    return;
                };

                let effective_range = selected_reused_root.as_deref().unwrap_or(&range);
                if !meta.info.versions_complete
                    && lpm_resolver::NpmRange::parse_registry_spec(effective_range).map_or(
                        true,
                        |parsed| {
                            let prefer_lowest_needs_history = is_root
                                && resolver_policy.resolution_mode()
                                    == lpm_resolver::ResolutionMode::LowestDirect
                                && parsed.dist_tag().is_none()
                                && parsed.exact_version().is_none();
                            prefer_lowest_needs_history
                                || (meta.info.needs_metadata_for_range(&parsed)
                                    && !meta.info.preferred_latest_satisfies(&parsed))
                        },
                    )
                {
                    parked
                        .entry(name)
                        .or_default()
                        .push((range, depth, is_root));
                    return;
                }

                let canonical = lpm_resolver::CanonicalKey::from_dep_name(&name);
                if meta.info.needs_policy_metadata(&canonical, &resolver_policy) {
                    parked
                        .entry(name)
                        .or_default()
                        .push((range, depth, is_root));
                    return;
                }

                let complete_pending_root = |name: &str,
                                             range: &str,
                                             pending_root_counts: &mut HashMap<String, usize>,
                                             parked_for_root: &mut HashMap<
                    String,
                    Vec<(String, u32)>,
                >,
                                             work_queue: &mut Vec<(String, String, u32, bool)>| {
                    if lpm_resolver::NpmVersion::parse(range.trim()).is_err()
                        && let Some(remaining) = pending_root_counts.get_mut(name)
                    {
                        *remaining = remaining.saturating_sub(1);
                        if *remaining == 0 {
                            pending_root_counts.remove(name);
                            if let Some(waiting) = parked_for_root.remove(name) {
                                for (waiting_range, waiting_depth) in waiting {
                                    work_queue.push((
                                        name.to_string(),
                                        waiting_range,
                                        waiting_depth,
                                        false,
                                    ));
                                }
                            }
                        }
                    }
                };

                let Some((version, url, integrity)) = pick_speculative_version_with_policy_for_edge(
                    &name,
                    meta,
                    effective_range,
                    &resolver_policy,
                    is_root,
                ) else {
                    if is_root {
                        complete_pending_root(
                            &name,
                            &range,
                            pending_root_counts,
                            parked_for_root,
                            work_queue,
                        );
                    }
                    // Range didn't match any arrived version — count it so we
                    // can tell "dispatcher worked but range was too tight"
                    // apart from "dispatcher never saw this package".
                    no_match_c.fetch_add(1, Relaxed);
                    return;
                };

                if is_root {
                    if let Ok(parsed_version) = lpm_resolver::NpmVersion::parse(&version) {
                        let versions = root_selected_versions.entry(name.clone()).or_default();
                        if !versions.contains(&parsed_version) {
                            versions.push(parsed_version);
                        }
                    }
                    complete_pending_root(
                        &name,
                        &range,
                        pending_root_counts,
                        parked_for_root,
                        work_queue,
                    );
                }

                if meta.info.platform_is_compatible(&version) == Some(false) {
                    return;
                }
                if !dependency_engine_policy
                    .allows_dependency_materialization_on_runtime(meta.info.node_engine(&version))
                {
                    return;
                }
                if meta.info.needs_platform_metadata_for_version(&version) {
                    parked
                        .entry(name)
                        .or_default()
                        .push((range, depth, is_root));
                    return;
                }

                let key = format!("{name}@{version}");
                if !already_dispatched.insert(key) {
                    return;
                }
                let package_key = registry_install_pkg_key(
                    &name,
                    &version,
                    &route_table_spec,
                    client_spec.as_ref(),
                );

                let skip_private_registry_speculation = credentialed_private_registry(
                    &route_table_spec.route_for_package(&name),
                    &client_spec,
                );

                let already_present = if let (Some(store_v2), Some(sri)) =
                    (store_v2_spec.as_deref(), integrity.as_deref())
                {
                    store_v2
                        .reusable_object_dir_for_pin(&name, &version, sri)
                        .is_ok_and(|object_dir| object_dir.is_some())
                } else {
                    store_spec.has_package(&name, &version)
                };
                if already_present {
                    return;
                }

                // Record depth high-water mark + transitive flag.
                let current_max = max_depth_c.load(Relaxed);
                if depth as u64 > current_max {
                    max_depth_c.store(depth as u64, Relaxed);
                }
                dispatched_c.fetch_add(1, Relaxed);
                if !is_root {
                    transitive_c.fetch_add(1, Relaxed);
                }

                if depth < SPECULATION_MAX_DEPTH {
                    push_speculative_dependencies(meta, &version, depth + 1, work_queue);
                }

                // The real fetch loop already owns correctness and
                // user-facing failures for private registries.
                if skip_private_registry_speculation {
                    skipped_auth_c.fetch_add(1, Relaxed);
                    return;
                }

                // Package-lock waiters do not own network permits. Bound them without
                // blocking metadata ingestion or suppressing dependency discovery.
                if spec_tasks.len() >= MAX_RETAINED_SPECULATIVE_TASKS {
                    skipped_no_permit_c.fetch_add(1, Relaxed);
                    return;
                }

                let c = client_spec.clone();
                let rt = route_table_spec.clone();
                let s = store_spec.clone();
                let sem = sem_spec.clone();
                let spec_sem = speculation_sem_spec.clone();
                let coord = coord_spec.clone();
                let completed_task = completed_c.clone();
                let task_ms_task = task_ms_c.clone();
                let failed_task = failed_c.clone();
                let skipped_no_permit_task = skipped_no_permit_c.clone();
                let spec_tracker_task = spec_tracker_spec.clone();
                let dispatched_at_ms = spec_tracker_task.elapsed_ms();
                let store_v2_task = store_v2_spec.clone();
                let fetch_extract_limiter_task = fetch_extract_limiter_spec.clone();
                let install_accounting_task = install_accounting_spec;
                let unpacked_size = meta.info.unpacked_size(&version);
                let streaming_lane = v2_streaming_lane.clone();
                spec_tasks.spawn(async move {
                    let task_start = std::time::Instant::now();
                    match speculative_download_and_store(
                        &c,
                        &rt,
                        &s,
                        store_v2_task.as_deref(),
                        &sem,
                        spec_sem.as_ref(),
                        &coord,
                        &name,
                        &version,
                        &url,
                        integrity.as_deref(),
                        unpacked_size,
                        streaming_lane.as_deref(),
                        &fetch_extract_limiter_task,
                        install_accounting_task,
                    )
                    .await
                    {
                        Ok((SpeculativeFetchOutcome::Stored, timings)) => {
                            completed_task.fetch_add(1, Relaxed);
                            spec_tracker_task.record_stored(
                                package_key,
                                &name,
                                &version,
                                timings,
                                dispatched_at_ms,
                            );
                        }
                        Ok((SpeculativeFetchOutcome::AlreadyPresent, _)) => {
                            completed_task.fetch_add(1, Relaxed);
                            spec_tracker_task.record_completed(package_key);
                        }
                        Ok((SpeculativeFetchOutcome::SkippedNoPermit, _)) => {
                            skipped_no_permit_task.fetch_add(1, Relaxed);
                        }
                        Err(e) => {
                            failed_task.fetch_add(1, Relaxed);
                            spec_tracker_task.record_failed(package_key);
                            tracing::debug!(
                                "speculative download {name}@{version} failed (real fetch remains authoritative): {e}"
                            );
                        }
                    }
                    task_ms_task.fetch_add(task_start.elapsed().as_millis() as u64, Relaxed);
                }.in_current_span());
                #[cfg(test)]
                if let Some(probe) = &coord_spec.speculation_task_probe {
                    probe.send_modify(|snapshot| {
                        snapshot.spawned += 1;
                        snapshot.retained = spec_tasks.len();
                        snapshot.peak = snapshot.peak.max(snapshot.retained);
                    });
                }
            };

        // Main interleave loop: drain the work queue, then wait for the
        // next manifest, unpark any pending ranges that were keyed on
        // it, and repeat.
        loop {
            while let Some((name, range, depth, is_root)) = work_queue.pop() {
                while spec_tasks.try_join_next().is_some() {}
                report_retained(spec_tasks.len());
                process_item(
                    name,
                    range,
                    depth,
                    is_root,
                    &metadata,
                    &mut parked,
                    &mut parked_for_root,
                    &mut pending_root_counts,
                    &mut root_selected_versions,
                    &mut already_dispatched,
                    &mut work_queue,
                    &mut spec_tasks,
                );
            }

            let frame = tokio::select! {
                _ = spec_tasks.join_next(), if !spec_tasks.is_empty() => {
                    report_retained(spec_tasks.len());
                    continue;
                }
                frame = rx.recv() => frame,
            };
            match frame {
                Some((name, meta)) => {
                    #[cfg(test)]
                    if let Some(probe) = &coord_spec.speculation_task_probe {
                        probe.send_modify(|snapshot| snapshot.metadata_frames += 1);
                    }
                    match metadata.entry(name.clone()) {
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            entry.get_mut().merge_snapshot(meta);
                        }
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(meta);
                        }
                    }
                    // the roots-ready signal is owned by
                    // the walker now — the dispatcher is a pure
                    // consumer of `(name, SpeculativePackageMetadata)` frames.
                    if let Some(pending) = parked.remove(&name) {
                        for (range, depth, is_root) in pending {
                            work_queue.push((name.clone(), range, depth, is_root));
                        }
                    }
                }
                None => break, // sender dropped → walker complete
            }
        }

        // Packages still parked here were expected by some parent but
        // their manifest never arrived in the batch — the worker's
        // deep-walk didn't reach them. Report so we can tune the
        // server-side cap if this becomes common.
        let orphan_count: u64 = parked.values().map(|v| v.len() as u64).sum();
        parked_c.fetch_add(orphan_count, Relaxed);
        drop((
            metadata,
            parked,
            parked_for_root,
            pending_root_counts,
            root_selected_versions,
            already_dispatched,
            work_queue,
        ));

        // Wait for all dispatched speculations to either complete or
        // drop — ensures store visibility for the real fetch loop's
        // cache check. Losing a race to the real loop is fine:
        // the store's atomic-rename protects against corruption.
        while spec_tasks.join_next().await.is_some() {
            report_retained(spec_tasks.len());
        }
    }.instrument(dispatch_span));

    (
        AbortOnDropHandle::new(handle),
        DispatcherCounters {
            dispatched,
            completed,
            task_ms_sum,
            transitive_dispatched,
            max_depth_reached,
            no_version_match,
            unresolved_parked,
            failed,
            skipped_no_permit,
            skipped_auth,
        },
    )
}

/// One speculative download into the active store,
/// identical to `fetch_and_store_streaming` but without the
/// `InstallPackage`-shaped plumbing. Errors
/// are swallowed by the dispatcher (best-effort speculation); the real
/// fetch loop remains the authority.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "speculative_tarball",
    skip_all
)]
pub(super) async fn speculative_download_and_store(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    // When `Some`, route the downloaded file through v2's idempotent object
    // extraction instead of v1's `stream_and_store_package`. Each spec task
    // gets its own clone of the `Arc<Store>`.
    store_v2: Option<&lpm_store::v2::Store>,
    semaphore: &Arc<Semaphore>,
    speculation_semaphore: Option<&Arc<Semaphore>>,
    coord: &Arc<FetchCoordinator>,
    name: &str,
    version: &str,
    url: &str,
    integrity: Option<&str>,
    unpacked_size: Option<std::num::NonZeroU64>,
    streaming_lane: Option<&V2StreamingLane>,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
) -> Result<(SpeculativeFetchOutcome, TaskTimings), LpmError> {
    use tokio_util::io::{StreamReader, SyncIoBridge};

    // + ( completion) — per-key
    // fetch lock keyed by `(name, version, source_id)`. Speculation
    // only fires for registry-source packages, so we derive the
    // registry URL through the same route table the install
    // pipeline uses (`registry_source_url_for`). That keeps the
    // speculation lock and the real fetch loop's lock for the SAME
    // registry package matching even when `.npmrc` redirects the
    // package to a private mirror. Tarball-URL packages have a
    // different source_id and naturally don't share locks with
    // speculation — that's correct (speculation never targets them).
    let queue_start = std::time::Instant::now();
    let speculation_key = registry_install_pkg_key(name, version, route_table, client.as_ref());
    let key_lock = coord.lock_for(speculation_key.clone()).await;
    let key_guard = key_lock.lock_owned().await;

    // — store-hit short-circuit, layout-aware. Under v2
    // mode the SRI determines the object dir; if the SRI is
    // unavailable (TOFU resolution path) we fall back to v1's
    // `(name, version)` check, which is harmless under v2 (it just
    // misses an opportunity to skip).
    let already_present = coord
        .prefetched_sri_for_pin(&speculation_key, integrity)
        .is_some()
        || if let Some(v2) = store_v2 {
            match integrity {
                Some(sri) => v2
                    .reusable_object_dir_for_pin(name, version, sri)
                    .is_ok_and(|object_dir| object_dir.is_some()),
                None => store.has_package(name, version),
            }
        } else {
            store.has_package(name, version)
        };
    if already_present {
        return Ok((
            SpeculativeFetchOutcome::AlreadyPresent,
            TaskTimings::default(),
        ));
    }

    let _speculation_permit = match speculation_semaphore {
        Some(limiter) => match limiter.try_acquire() {
            Ok(permit) => Some(permit),
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                return Ok((
                    SpeculativeFetchOutcome::SkippedNoPermit,
                    TaskTimings::default(),
                ));
            }
            Err(tokio::sync::TryAcquireError::Closed) => {
                return Err(LpmError::Internal(
                    "speculation limiter semaphore closed".into(),
                ));
            }
        },
        None => None,
    };

    // Speculation must never queue ahead of the authoritative fetch loop.
    // If all shared download permits are busy, skip this best-effort
    // prefetch and let the real fetch path own the network slot.
    let permit = match semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            return Ok((
                SpeculativeFetchOutcome::SkippedNoPermit,
                TaskTimings::default(),
            ));
        }
        Err(tokio::sync::TryAcquireError::Closed) => {
            return Err(LpmError::Internal("spec semaphore closed".into()));
        }
    };

    let queue_wait_ms = queue_start.elapsed().as_millis();
    let download_start = std::time::Instant::now();
    let seeded_v2 = store_v2.map(|v2| v2.with_verified_coordinate(name, version));
    let store_v2 = seeded_v2.as_ref();
    if let Some(v2) = store_v2 {
        let streaming_lane = streaming_lane.filter(|lane| {
            v2.supports_streamed_object_ingest()
                && integrity.is_some()
                && unpacked_size.is_some_and(|size| size.get() >= lane.rolling_min_bytes())
        });
        let downloaded = if let Some(lane) = streaming_lane {
            let response = client
                .download_tarball_streaming_routed_managed(
                    route_table,
                    name,
                    url,
                    install_accounting,
                )
                .await?;
            if let Some(_streaming_slot) = lane.try_claim() {
                tracing::debug!(package = name, version, "streaming speculative tarball");
                let (computed_sri, timings, mut extracted_obj, _, _key_guard) =
                    extract_v2_registry_response(V2StreamInput {
                        response,
                        package_label: format!("{name}@{version}"),
                        url,
                        store_v2: v2,
                        expected_integrity: integrity,
                        unpacked_size,
                        permit,
                        fetch_extract_limiter,
                        key_guard: Some(key_guard),
                        queue_wait_ms,
                        url_lookup_ms: 0,
                        download_headers_ms: download_start.elapsed().as_millis(),
                        inline_project_link: None,
                    })
                    .await?;
                if let Some(pin) = integrity.filter(|pin| *pin != computed_sri) {
                    let v2_pin = v2.clone();
                    let name_pin = name.to_string();
                    let version_pin = version.to_string();
                    let pin_owned = pin.to_string();
                    let sri_owned = computed_sri.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        v2_pin.record_checked_pin(&name_pin, &version_pin, &pin_owned, &sri_owned)
                    })
                    .await;
                }
                if !extracted_obj.has_verified_for(name, version) {
                    let v2_bind = v2.clone();
                    let name_bind = name.to_string();
                    let version_bind = version.to_string();
                    let sri_bind = computed_sri.clone();
                    let (persisted, new_identity) = tokio::task::spawn_blocking(move || {
                        v2_bind.record_verified_for_with_identity(
                            &sri_bind,
                            &name_bind,
                            &version_bind,
                        )
                    })
                    .await
                    .unwrap_or((false, None));
                    if persisted {
                        extracted_obj.refresh_published_record_identity(new_identity);
                    }
                    extracted_obj.record_verified_for_in_memory(name, version);
                }
                coord.record_fresh_v2_object(v2, extracted_obj);
                coord.record_prefetched_sri(speculation_key, computed_sri, integrity);
                return Ok((SpeculativeFetchOutcome::Stored, timings));
            }
            client
                .spool_tarball_response_adaptive_for_unpacked_size(
                    response,
                    unpacked_size.map(std::num::NonZeroU64::get),
                    lpm_extractor::effective_routed_buffered_decode_size(),
                )
                .await?
        } else if unpacked_size_fits_buffered_decode(unpacked_size) {
            client
                .download_tarball_routed_managed_adaptive(
                    route_table,
                    name,
                    url,
                    install_accounting,
                )
                .await?
        } else {
            client
                .download_tarball_routed_managed(route_table, name, url, install_accounting)
                .await
                .map(lpm_registry::AdaptiveDownloadedTarball::File)?
        };
        let download_ms = download_start.elapsed().as_millis();
        let (extract_permit, extract_permit_wait_ms) =
            handoff_file_download_to_extract(permit, fetch_extract_limiter, unpacked_size, true)
                .await?;
        let v2_clone = v2.clone();
        let coord_clone = Arc::clone(coord);
        let pkg_name = name.to_string();
        let pkg_version = version.to_string();
        let expected_integrity = integrity.map(str::to_string);
        let stream_file =
            v2.supports_streamed_object_ingest() && speculative_file_needs_streaming(unpacked_size);
        let (stage, integrity_ms) = run_blocking_extract(extract_permit, move || {
            let _key_guard = key_guard;
            let (mut object, sri, stage, integrity_ms) = match downloaded {
                lpm_registry::AdaptiveDownloadedTarball::InMemory(mut buffered) => {
                    let bytes = std::mem::take(&mut buffered.bytes);
                    v2_clone.extract_object_from_owned_bytes_with_fresh_integrity_timed(
                        bytes,
                        &buffered.sha512_sri,
                        expected_integrity.as_deref(),
                    )?
                }
                lpm_registry::AdaptiveDownloadedTarball::File(downloaded) => {
                    if stream_file {
                        let file = downloaded.file.reopen()?;
                        let (object, sri, stage) = v2_clone
                            .extract_object_from_file_with_known_sha512(
                                file,
                                &downloaded.sha512_sri,
                                expected_integrity.as_deref(),
                                lpm_registry::MAX_COMPRESSED_TARBALL_SIZE,
                            )?;
                        (object, sri, stage, 0)
                    } else {
                        v2_clone.extract_object_from_file_with_fresh_integrity_timed(
                            downloaded.file.path(),
                            &downloaded.sha512_sri,
                            expected_integrity.as_deref(),
                        )?
                    }
                }
            };
            if let Some(pin) = expected_integrity.as_deref().filter(|pin| *pin != sri) {
                let _ = v2_clone.record_checked_pin(&pkg_name, &pkg_version, pin, &sri);
            }
            if !object.has_verified_for(&pkg_name, &pkg_version) {
                let (persisted, new_identity) =
                    v2_clone.record_verified_for_with_identity(&sri, &pkg_name, &pkg_version);
                if persisted {
                    object.refresh_published_record_identity(new_identity);
                }
                object.record_verified_for_in_memory(&pkg_name, &pkg_version);
            }
            coord_clone.record_fresh_v2_object(&v2_clone, object);
            coord_clone.record_prefetched_sri(speculation_key, sri, expected_integrity.as_deref());
            Ok((stage, integrity_ms))
        })
        .await?;
        return Ok((
            SpeculativeFetchOutcome::Stored,
            TaskTimings::from_stage(
                queue_wait_ms,
                0,
                download_ms,
                integrity_ms,
                extract_permit_wait_ms,
                stage,
            ),
        ));
    }

    // Keep speculative downloads on the auth-aware route so custom registries
    // use the same credentials and origin checks as authoritative fetches.
    let response = client
        .download_tarball_streaming_routed_managed(route_table, name, url, install_accounting)
        .await?;
    let download_headers_ms = download_start.elapsed().as_millis();

    let cancellation = tokio_util::sync::CancellationToken::new();
    let cancellation_guard = cancellation.clone().drop_guard();
    let (byte_stream, _) =
        cancellable_tarball_stream(body_stream_without_url(response), cancellation);
    let async_reader = StreamReader::new(Box::pin(byte_stream));
    let download_elapsed_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let download_elapsed_for_reader = Arc::clone(&download_elapsed_ms);
    let name_c = name.to_string();
    let version_c = version.to_string();
    let integrity_c = integrity.map(|s| s.to_string());
    let store_owned = store.clone();

    let extract_wait_start = std::time::Instant::now();
    let extract_permit = acquire_fetch_extract_permit(fetch_extract_limiter).await?;
    let extract_permit_wait_ms = extract_wait_start.elapsed().as_millis();
    let pipeline_start = std::time::Instant::now();
    #[cfg(test)]
    let worker_gate = coord.v1_stream_gate.clone();
    let stage = run_streaming_speculative_extract(key_guard, extract_permit, move || {
        let sync_reader = SyncIoBridge::new(async_reader);
        let reader = StreamBodyPermitReader::new(sync_reader, permit, download_elapsed_for_reader);
        #[cfg(test)]
        let _worker_gate = worker_gate.map(|gate| gate.enter());
        store_owned
            .stream_and_store_package(
                &name_c,
                &version_c,
                reader,
                integrity_c.as_deref(),
                lpm_registry::MAX_COMPRESSED_TARBALL_SIZE,
            )
            .map(|(_, _, stage)| stage)
    })
    .await?;
    let _ = cancellation_guard.disarm();
    let stream_body_wall_ms =
        u128::from(download_elapsed_ms.load(std::sync::atomic::Ordering::Relaxed));
    Ok((
        SpeculativeFetchOutcome::Stored,
        TaskTimings::from_stage(queue_wait_ms, 0, 0, 0, extract_permit_wait_ms, stage)
            .with_streaming_pipeline(
                download_headers_ms,
                stream_body_wall_ms,
                pipeline_start.elapsed().as_millis(),
            ),
    ))
}

fn speculative_file_needs_streaming(unpacked_size: Option<std::num::NonZeroU64>) -> bool {
    unpacked_size.is_some_and(|size| size.get() >= speculative_file_streaming_min_bytes())
}

/// Runs a speculative extraction that reads its download as the bytes
/// arrive. It waits on the network, so it gets a thread of its own: on the
/// capped blocking pool, streams waiting for a thread would hold their
/// responses open unread and stall the connection the reading ones share.
async fn run_streaming_speculative_extract<T, F>(
    key_guard: tokio::sync::OwnedMutexGuard<()>,
    extract_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    extract: F,
) -> Result<T, LpmError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, LpmError> + Send + 'static,
{
    let span = tracing::debug_span!(target: "lpm_install_timeline", "file_extract");
    tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
    let worker_span = span.clone();
    let result = lpm_common::own_thread::run_on_own_thread(
        "lpm-stream-extract",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let _extract_permit = extract_permit;
            let _key_guard = key_guard;
            let result = extract();
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
            result
        },
    )
    .await;
    tracing::event!(name: "await_resume", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = result.is_ok());
    result.map_err(|error| LpmError::Internal(format!("file extraction task: {error}")))?
}

async fn run_blocking_extract<T, F>(
    extract_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    extract: F,
) -> Result<T, LpmError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, LpmError> + Send + 'static,
{
    let span = tracing::debug_span!(target: "lpm_install_timeline", "file_extract");
    run_blocking_extract_with_span(span, extract_permit, "file extraction task", extract).await
}

async fn run_blocking_extract_with_span<T, F>(
    span: tracing::Span,
    extract_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    panic_context: &'static str,
    extract: F,
) -> Result<T, LpmError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, LpmError> + Send + 'static,
{
    tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
    let worker_span = span.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _entered = worker_span.enter();
        tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        let _extract_permit = extract_permit;
        let result = extract();
        tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
        result
    })
    .await;
    tracing::event!(name: "await_resume", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = result.is_ok());
    result.map_err(|error| LpmError::Internal(format!("{panic_context}: {error}")))?
}

pub struct ResolvedRegistryTarballUrl {
    pub url: String,
}

fn tarball_file_prefix(name: &str) -> Option<&str> {
    name.rsplit('/')
        .next()
        .filter(|segment| !segment.is_empty())
}

fn npm_compatible_canonical_tarball_url(
    registry_base_url: &str,
    name: &str,
    version: &str,
) -> Option<String> {
    let file_prefix = tarball_file_prefix(name)?;
    let registry_base_url = registry_base_url.trim_end_matches('/');
    let mut url = String::with_capacity(
        registry_base_url.len() + 1 + name.len() + 3 + file_prefix.len() + 1 + version.len() + 4,
    );
    url.push_str(registry_base_url);
    url.push('/');
    url.push_str(name);
    url.push_str("/-/");
    url.push_str(file_prefix);
    url.push('-');
    url.push_str(version);
    url.push_str(".tgz");
    Some(url)
}

fn lpm_canonical_tarball_url(base_url: &str, name: &str, version: &str) -> Option<String> {
    let package = lpm_common::PackageName::parse(name).ok()?;
    let base_url = base_url.trim_end_matches('/');
    let api_prefix = "/api/registry/";
    let lpm_scope = "@lpm.dev/";
    let mut url = String::with_capacity(
        base_url.len()
            + api_prefix.len()
            + lpm_scope.len()
            + package.owner.len()
            + 1
            + package.name.len()
            + 3
            + package.name.len()
            + 1
            + version.len()
            + 4,
    );
    url.push_str(base_url);
    url.push_str(api_prefix);
    url.push_str(lpm_scope);
    url.push_str(&package.owner);
    url.push('.');
    url.push_str(&package.name);
    url.push_str("/-/");
    url.push_str(&package.name);
    url.push('-');
    url.push_str(version);
    url.push_str(".tgz");
    Some(url)
}

pub(super) fn canonical_cached_registry_tarball_url(
    client: &RegistryClient,
    route_table: &RouteTable,
    name: &str,
    version: &str,
    is_lpm: bool,
) -> Option<String> {
    if is_lpm {
        return lpm_canonical_tarball_url(client.base_url(), name, version);
    }

    match route_table.route_for_package(name) {
        UpstreamRoute::Custom { target, .. } => {
            npm_compatible_canonical_tarball_url(&target.base_url, name, version)
        }
        UpstreamRoute::NpmDirect | UpstreamRoute::LpmWorker => {
            npm_compatible_canonical_tarball_url(client.npm_registry_url(), name, version)
        }
    }
}

pub fn metadata_tarball_url_for_package<'fut>(
    client: &'fut Arc<RegistryClient>,
    route_table: &'fut RouteTable,
    name: &'fut str,
    version: &'fut str,
    is_lpm: bool,
) -> lpm_common::BoxFuture<'fut, Result<(String, lpm_registry::PackageMetadata), LpmError>> {
    Box::pin(async move {
        let mut metadata = if is_lpm {
            let pkg = lpm_common::PackageName::parse(name)?;
            client.get_package_metadata(&pkg).await?
        } else {
            let route = route_table.route_for_package(name);
            client.get_npm_metadata_routed(name, route).await?
        };
        if client.prefer_offline() && metadata.version(version).is_none() {
            metadata = if is_lpm {
                let pkg = lpm_common::PackageName::parse(name)?;
                client
                    .revalidate_package_metadata_with_timings(&pkg)
                    .await?
                    .metadata
            } else {
                let route = route_table.route_for_package(name);
                client.revalidate_npm_metadata_routed(name, route).await?
            };
        }
        let ver_meta = metadata
            .version(version)
            .ok_or_else(|| LpmError::NotFound(format!("{name}@{version} not found in metadata")))?;
        let url = ver_meta
            .tarball_url()
            .ok_or_else(|| LpmError::NotFound(format!("no tarball URL for {name}@{version}")))?
            .to_string();
        Ok((url, metadata))
    })
}

/// Resolve the tarball URL for a registry package. Lockfile-provided
/// registry tarball hints are cache hints: use the route's canonical tarball
/// URL without a metadata round trip when it matches, otherwise bind the hint
/// back to the package version's current registry metadata.
///
/// Non-LPM metadata lookups route through `route_table`, so custom registry
/// hints are validated against the same registry that resolved them.
pub fn resolve_tarball_url<'fut>(
    client: &'fut Arc<RegistryClient>,
    route_table: &'fut RouteTable,
    name: &'fut str,
    version: &'fut str,
    is_lpm: bool,
    cached_url: Option<&'fut str>,
    metadata_checked_for_tarball: bool,
) -> lpm_common::BoxFuture<'fut, Result<ResolvedRegistryTarballUrl, LpmError>> {
    Box::pin(async move {
        if let Some(url) = cached_url {
            if metadata_checked_for_tarball {
                return Ok(ResolvedRegistryTarballUrl {
                    url: url.to_string(),
                });
            }
            if canonical_cached_registry_tarball_url(client, route_table, name, version, is_lpm)
                .as_deref()
                == Some(url)
            {
                return Ok(ResolvedRegistryTarballUrl {
                    url: url.to_string(),
                });
            }
            let (metadata_url, _metadata) = lpm_registry::timing::with_metadata_purpose(
                lpm_registry::timing::MetadataPurpose::TarballUrlLookup,
                metadata_tarball_url_for_package(client, route_table, name, version, is_lpm),
            )
            .await?;
            if url != metadata_url {
                return Err(LpmError::Lockfile(format!(
                    "registry lockfile tarball for {name}@{version} does not match registry metadata \
                 dist.tarball; refusing lockfile hint (refresh lpm.lock with `lpm install`)"
                )));
            }
            return Ok(ResolvedRegistryTarballUrl {
                url: url.to_string(),
            });
        }
        if metadata_checked_for_tarball {
            return Err(LpmError::NotFound(format!(
                "no tarball URL for {name}@{version}"
            )));
        }
        let (url, _metadata) = lpm_registry::timing::with_metadata_purpose(
            lpm_registry::timing::MetadataPurpose::TarballUrlLookup,
            metadata_tarball_url_for_package(client, route_table, name, version, is_lpm),
        )
        .await?;
        Ok(ResolvedRegistryTarballUrl { url })
    })
}

/// Whether `route` carries a credential to a registry other than the public
/// npm registry. Speculative and early tarball requests to such a private
/// mirror would only duplicate authenticated traffic, so installs leave those
/// downloads to the authoritative fetch.
pub(super) fn credentialed_private_registry(
    route: &UpstreamRoute,
    client: &RegistryClient,
) -> bool {
    matches!(route, UpstreamRoute::Custom { auth: Some(_), .. })
        && client.public_npm_access(route).is_none()
}

/// Invalidate metadata through the package's configured route so custom
/// registries use their own cache namespace and authentication context.
pub(super) fn invalidate_metadata_routed(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    name: &str,
    version: &str,
) {
    client.invalidate_routed_metadata_cache(
        &route_table.route_for_package(name),
        name,
        Some(version),
    );
}

fn sanitized_source_identity(package: &InstallPackage) -> String {
    lpm_lockfile::safe_source_identity(&package.source)
}

fn upgrade_command_for_root_links(
    is_direct: bool,
    root_link_names: Option<&[String]>,
) -> Option<String> {
    if !is_direct {
        return None;
    }
    let root_link_names = root_link_names?;
    let first = root_link_names.first()?;
    let mut command = String::with_capacity(
        "lpm upgrade ".len()
            + root_link_names.iter().map(String::len).sum::<usize>()
            + root_link_names.len().saturating_sub(1),
    );
    command.push_str("lpm upgrade ");
    command.push_str(first);
    for name in &root_link_names[1..] {
        command.push(' ');
        command.push_str(name);
    }
    Some(command)
}

/// A tarball fetch's failure, naming the package and version it was for:
/// in an install of hundreds of packages, the registry's refusal alone
/// doesn't say which one.
fn tarball_fetch_error(error: LpmError, package: &InstallPackage) -> LpmError {
    error.with_registry_subject(format!("{}@{}", package.name, package.version))
}

fn is_decode_archive_error(reason: &str) -> bool {
    reason.starts_with("gzip stream too short")
        || reason.starts_with("not a gzip stream")
        || reason.starts_with("gzip decompression failed")
        || reason.starts_with("invalid tar metadata: truncated ")
        || reason.starts_with("PAX record has invalid framing")
        || reason.starts_with("PAX record length exceeds metadata payload")
        || reason.starts_with("PAX record is missing its length separator")
        || reason.starts_with("PAX record is missing `=`")
        || reason.contains(" is not decimal")
        || (reason.starts_with("package body for ") && reason.contains(" is not a gzip stream ("))
}

fn is_limit_io_message(message: &str) -> bool {
    message.starts_with("gzip decompression exceeded ")
        || message.starts_with("tar stream exceeded ")
        || message.starts_with("tarball exceeds maximum compressed size")
        || (message.starts_with("file is ") && message.contains("exceeds local-tarball ceiling"))
}

fn is_tar_or_gzip_decode_io_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.starts_with("invalid gzip")
        || lower.starts_with("corrupt gzip")
        || lower.starts_with("corrupt deflate")
        || lower.starts_with("invalid tar")
        || lower.starts_with("tar header")
        || lower.starts_with("archive header checksum mismatch")
        || lower.starts_with("size overflow")
        || lower.starts_with("malformed pax extension")
        || lower.starts_with("invalid sparse")
        || lower.starts_with("failed to read entire block")
        || lower.starts_with("failed to iterate over archive")
        || lower.starts_with("numeric field did not have utf-8 text")
        || lower.starts_with("numeric field was not a number")
        || lower.starts_with("unexpected eof")
        || lower.starts_with("unexpected end of file")
}

fn is_decode_io_error(io_err: &std::io::Error) -> bool {
    use std::error::Error as _;

    if io_err.raw_os_error().is_some() {
        return false;
    }
    let top_msg = io_err.to_string();
    if is_limit_io_message(&top_msg) {
        return false;
    }

    // Walk the full source chain so OS errors (e.g. ENOSPC/EIO) or limit
    // rejections wrapped in `ErrorKind::Other` (such as `tar::TarError`) are
    // never misclassified as corrupt tarballs or HTML pages.
    let mut deepest_io = io_err;
    let mut current = io_err.source();
    while let Some(err) = current {
        if let Some(nested_io) = err.downcast_ref::<std::io::Error>() {
            if nested_io.raw_os_error().is_some() {
                return false;
            }
            if is_limit_io_message(&nested_io.to_string()) {
                return false;
            }
            deepest_io = nested_io;
        } else if is_limit_io_message(&err.to_string()) {
            return false;
        }
        current = err.source();
    }

    let deepest_msg = deepest_io.to_string();
    if deepest_msg.starts_with("failed to open tarball file ") {
        return false;
    }

    match deepest_io.kind() {
        std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::UnexpectedEof => true,
        std::io::ErrorKind::Other => is_tar_or_gzip_decode_io_message(&deepest_msg),
        _ => false,
    }
}

/// Enrich tarball/archive decode errors with the package coordinate and safe
/// server origin (stripping credentials and query params) while leaving real
/// OS filesystem errors (`ENOSPC`, `EACCES`, etc.) and archive security/limit
/// rejections untouched.
pub(super) fn annotate_tarball_extraction_error(
    error: LpmError,
    package_label: &str,
    url: &str,
    html_content_type: bool,
) -> LpmError {
    let safe_pkg = lpm_common::sanitize_terminal_inline(package_label);
    match error {
        LpmError::IntegrityMismatch { .. } => error.with_integrity_subject(safe_pkg.into_owned()),
        LpmError::Archive(reason) if is_decode_archive_error(&reason) => {
            let origin = lpm_common::safe_url_origin(url);
            let message = if html_content_type {
                format!(
                    "{origin} returned an HTML page instead of a tarball for {safe_pkg} ({reason}); \
                     a proxy, firewall, login page or CDN may have answered instead of the registry"
                )
            } else {
                format!(
                    "damaged or invalid tarball for {safe_pkg} from {origin}: {reason} \
                     (if the server returned an HTML page instead of a gzip archive, \
                     a proxy, firewall, login page or mirror may have answered)"
                )
            };
            LpmError::Archive(message)
        }
        LpmError::Io(io_err) if is_decode_io_error(&io_err) => {
            let origin = lpm_common::safe_url_origin(url);
            let message = if html_content_type {
                format!(
                    "{origin} returned an HTML page instead of a tarball for {safe_pkg} ({io_err}); \
                     a proxy, firewall, login page or CDN may have answered instead of the registry"
                )
            } else {
                format!(
                    "damaged or invalid tarball for {safe_pkg} from {origin}: {io_err} \
                     (if the server returned an HTML page instead of a gzip archive, \
                     a proxy, firewall, login page or mirror may have answered)"
                )
            };
            LpmError::Archive(message)
        }
        other => other,
    }
}

fn response_is_html(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml")
        })
}

#[cfg(test)]
mod extraction_error_annotation_tests {
    use super::annotate_tarball_extraction_error;
    use lpm_common::LpmError;

    #[test]
    fn annotate_tarball_extraction_error_names_package_and_origin_and_preserves_os_io() {
        let url = "https://registry.example.com/pkg/-/pkg-1.0.0.tgz?token=topsecret";
        let gzip_err = LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid gzip header",
        ));
        let annotated = annotate_tarball_extraction_error(gzip_err, "pkg@1.0.0", url, true);
        let msg = annotated.to_string();
        assert!(matches!(annotated, LpmError::Archive(_)));
        assert!(msg.contains("pkg@1.0.0"), "{msg}");
        assert!(msg.contains("https://registry.example.com"), "{msg}");
        assert!(msg.contains("HTML page"), "{msg}");
        assert!(!msg.contains("topsecret"), "{msg}");

        #[cfg(unix)]
        let raw_os_err = libc::EACCES;
        #[cfg(windows)]
        let raw_os_err = 5;
        let os_err = LpmError::Io(std::io::Error::from_raw_os_error(raw_os_err));
        let preserved = annotate_tarball_extraction_error(os_err, "pkg@1.0.0", url, false);
        assert!(
            matches!(preserved, LpmError::Io(_)),
            "OS I/O error must remain LpmError::Io: {preserved}"
        );

        let traversal_err = LpmError::Archive("path traversal detected in archive entry".into());
        let preserved_security =
            annotate_tarball_extraction_error(traversal_err, "pkg@1.0.0", url, false);
        assert_eq!(
            preserved_security.to_string(),
            "archive error: path traversal detected in archive entry"
        );
    }

    #[test]
    fn annotate_tarball_extraction_error_preserves_security_and_limit_errors_even_with_decode_substrings_or_html_header()
     {
        let url = "https://registry.example.com/pkg/-/pkg-1.0.0.tgz";

        // Path traversal whose entry path contains "gzip" or "corrupt" must not be rewritten.
        for reason in [
            "path traversal detected in tarball: ../gzip-size/index.js",
            "path traversal detected in tarball: ../corrupt/payload.js",
            "case-fold path collision in tarball: package/gzip conflicts with package/GZIP",
            "gzip decompressed output exceeds 50331648-byte buffered-decode limit",
            "tar archive exceeds the 10000-entry limit (too many files)",
            "invalid tar metadata: PAX size override does not match the tar header",
        ] {
            for html_content_type in [false, true] {
                let err = LpmError::Archive(reason.to_string());
                let out =
                    annotate_tarball_extraction_error(err, "pkg@1.0.0", url, html_content_type);
                assert_eq!(
                    out.to_string(),
                    format!("archive error: {reason}"),
                    "security/limit error must stay verbatim (html_content_type={html_content_type})"
                );
            }
        }

        // Decompression and compressed-size limit I/O rejections must stay LpmError::Io.
        for limit_msg in [
            "gzip decompression exceeded 5368709120-byte limit",
            "tar stream exceeded 5368709120-byte limit",
            "tarball exceeds maximum compressed size (104857600 bytes limit)",
            "file is 200000000 bytes; exceeds local-tarball ceiling of 104857600 bytes",
        ] {
            for html_content_type in [false, true] {
                let io_err = LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    limit_msg,
                ));
                let out =
                    annotate_tarball_extraction_error(io_err, "pkg@1.0.0", url, html_content_type);
                assert!(
                    matches!(out, LpmError::Io(_)),
                    "limit rejection `{limit_msg}` must stay LpmError::Io, got {out:?}"
                );
                assert!(out.to_string().contains(limit_msg), "{out}");
            }
        }
    }

    #[test]
    fn annotate_tarball_extraction_error_preserves_internal_other_and_wrapped_os_io_errors() {
        let url = "https://registry.example.com/pkg/-/pkg-1.0.0.tgz";

        // Worker panics, thread-spawn failures, and store CAS errors use ErrorKind::Other.
        for internal_msg in [
            "gzip worker panicked",
            "tar worker panicked",
            "decode buffer pool disconnected",
            "injected decoder thread exhaustion",
            "store CAS staging rename failed",
        ] {
            for html_content_type in [false, true] {
                let err = LpmError::Io(std::io::Error::other(internal_msg));
                let out =
                    annotate_tarball_extraction_error(err, "pkg@1.0.0", url, html_content_type);
                assert!(
                    matches!(out, LpmError::Io(_)),
                    "internal ErrorKind::Other `{internal_msg}` must stay LpmError::Io, got {out:?}"
                );
                assert!(out.to_string().contains(internal_msg), "{out}");
            }
        }

        // A `tar::TarError` (ErrorKind::Other) wrapping an underlying OS error (e.g. ENOSPC/EIO)
        // must remain LpmError::Io and never be rewritten as a corrupt tarball or HTML page.
        struct FailingReader(i32);
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(self.0))
            }
        }
        #[cfg(unix)]
        let raw_os_err = libc::ENOSPC;
        #[cfg(windows)]
        let raw_os_err = 112; // ERROR_DISK_FULL
        let mut archive = tar::Archive::new(FailingReader(raw_os_err));
        let wrapped_os_err = archive
            .entries()
            .unwrap()
            .next()
            .expect("reader failure must surface as an entry error")
            .err()
            .expect("reader failure must be Err");

        let preserved =
            annotate_tarball_extraction_error(LpmError::Io(wrapped_os_err), "pkg@1.0.0", url, true);
        assert!(
            matches!(preserved, LpmError::Io(_)),
            "tar-wrapped OS error must remain LpmError::Io, got {preserved:?}"
        );

        // Even when an ErrorKind::Other wrapper formats with a decode-like message,
        // an underlying OS error in its Error::source() chain must prevent re-labeling.
        #[derive(Debug)]
        struct OtherWrappedOsError(std::io::Error);
        impl std::fmt::Display for OtherWrappedOsError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("failed to iterate over archive")
            }
        }
        impl std::error::Error for OtherWrappedOsError {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let other_wrapped = std::io::Error::other(OtherWrappedOsError(
            std::io::Error::from_raw_os_error(raw_os_err),
        ));
        assert_eq!(other_wrapped.kind(), std::io::ErrorKind::Other);
        assert!(other_wrapped.raw_os_error().is_none());
        let preserved_other =
            annotate_tarball_extraction_error(LpmError::Io(other_wrapped), "pkg@1.0.0", url, true);
        assert!(
            matches!(preserved_other, LpmError::Io(_)),
            "ErrorKind::Other wrapping an OS error via source() must remain LpmError::Io, got {preserved_other:?}"
        );

        // A `tar::TarError` wrapping a decompression limit rejection must also stay LpmError::Io.
        struct LimitFailingReader;
        impl std::io::Read for LimitFailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "gzip decompression exceeded 5368709120-byte limit",
                ))
            }
        }
        let mut limit_archive = tar::Archive::new(LimitFailingReader);
        let wrapped_limit_err = limit_archive
            .entries()
            .unwrap()
            .next()
            .expect("limit failure must surface as an entry error")
            .err()
            .expect("limit failure must be Err");
        let preserved_limit = annotate_tarball_extraction_error(
            LpmError::Io(wrapped_limit_err),
            "pkg@1.0.0",
            url,
            true,
        );
        assert!(
            matches!(preserved_limit, LpmError::Io(_)),
            "tar-wrapped limit rejection must remain LpmError::Io, got {preserved_limit:?}"
        );

        // A `tar::TarError` wrapping a real gzip decode failure must still be annotated.
        struct DecodeFailingReader;
        impl std::io::Read for DecodeFailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid gzip header",
                ))
            }
        }
        let mut decode_archive = tar::Archive::new(DecodeFailingReader);
        let wrapped_decode_err = decode_archive
            .entries()
            .unwrap()
            .next()
            .expect("decode failure must surface as an entry error")
            .err()
            .expect("decode failure must be Err");
        let annotated_decode = annotate_tarball_extraction_error(
            LpmError::Io(wrapped_decode_err),
            "pkg@1.0.0",
            url,
            true,
        );
        assert!(
            matches!(annotated_decode, LpmError::Archive(ref msg) if msg.contains("returned an HTML page")),
            "tar-wrapped gzip decode error should be annotated, got {annotated_decode:?}"
        );

        // Actual archive decode errors with text/html still get the HTML page explanation.
        let non_gzip = LpmError::Archive(
            "package body for pkg@1.0.0 is not a gzip stream (first bytes: 3c 21); refusing to extract"
                .into(),
        );
        let annotated_html = annotate_tarball_extraction_error(non_gzip, "pkg@1.0.0", url, true);
        assert!(
            matches!(annotated_html, LpmError::Archive(ref msg) if msg.contains("returned an HTML page")),
            "{annotated_html:?}"
        );
    }
}

/// A failed fetch of `package`, naming it in an integrity mismatch: the
/// two hashes alone don't say which of an install's packages they were for.
pub(super) fn package_fetch_error(error: LpmError, package: &InstallPackage) -> LpmError {
    error.with_integrity_subject(format!("{}@{}", package.name, package.version))
}

pub(super) fn artifact_unavailable_error(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    package: &InstallPackage,
    selection: ArtifactSelection,
) -> LpmError {
    invalidate_metadata_routed(client, route_table, &package.name, &package.version);
    let (kind, lockfiles_preserved, suggested_command) = match selection {
        ArtifactSelection::LockfileReplay => (
            lpm_common::ArtifactUnavailableKind::Pinned,
            true,
            upgrade_command_for_root_links(package.is_direct, package.root_link_names.as_deref()),
        ),
        ArtifactSelection::FreshResolution {
            lockfiles_preserved,
        } => (
            lpm_common::ArtifactUnavailableKind::Selected,
            lockfiles_preserved,
            None,
        ),
    };
    LpmError::ArtifactUnavailable(Box::new(lpm_common::ArtifactUnavailableErrorContext {
        package: package.name.clone(),
        version: package.version.clone(),
        source: sanitized_source_identity(package),
        kind,
        lockfiles_preserved,
        suggested_command,
    }))
}

type RegistryFetchOutcome = (
    String,
    TaskTimings,
    String,
    Option<lpm_store::v2::ExtractedObject>,
    Option<lpm_store::v2::LinkEntry>,
    Option<V2LinkTaskResult>,
);

pub(super) struct InlineProjectLink {
    plan: Arc<lpm_linker::v2::LinkPlanV2>,
    target: Arc<lpm_linker::v2::V2Target>,
    coordinator: Option<Arc<workspace_materialization::WorkspaceMaterializationCoordinator>>,
}

fn run_inline_project_link(
    link: InlineProjectLink,
    sri: &str,
    object: &lpm_store::v2::ExtractedObject,
    store_v2: &lpm_store::v2::Store,
) -> Result<Option<V2LinkTaskResult>, LpmError> {
    let mut target_with_fresh = (*link.target).clone();
    target_with_fresh.source_sri = sri.to_owned();
    target_with_fresh.fresh_object = Some(object.clone());
    // Claim single-flight ownership *after* extraction succeeds (with
    // `fresh_object` populated so `no_optional_peers` is accurate), so fetch
    // failures never poison sibling workspace members and cancelled workspace
    // rollbacks never race with inline link materialization.
    let workspace_claim = match link.coordinator.as_deref() {
        Some(coordinator) => {
            let Some(claim) =
                coordinator.try_claim_inline_link(&link.plan, &target_with_fresh, store_v2)
            else {
                return Ok(None);
            };
            Some(claim)
        }
        None => None,
    };
    let link_start = std::time::Instant::now();
    let result = lpm_linker::v2::link_v2_one_with_timings(&link.plan, &target_with_fresh, store_v2);
    match result {
        Ok((materialized, freshly_populated, link_timings)) => {
            let ms = link_start.elapsed().as_millis();
            if let Some(claim) = workspace_claim {
                let (materialized_import_method, copy_verified, full_detach_verified) =
                    workspace_materialization::effective_materialized_import_method(
                        &link.plan,
                        &target_with_fresh,
                        freshly_populated,
                    );
                claim.complete(Ok(workspace_materialization::LinkMaterialization {
                    materialized: materialized.clone(),
                    freshly_populated,
                    materialized_import_method,
                    copy_verified,
                    full_detach_verified,
                    ms,
                    timings: link_timings,
                    waits: super::timing::LinkTaskWaits::default(),
                }));
            }
            Ok(Some(V2LinkTaskResult {
                materialized,
                freshly_populated,
                ms,
                timings: link_timings,
                waits: super::timing::LinkTaskWaits::default(),
                joined: false,
                manifest_identity: lpm_store::v2::WarmManifestIdentity::default(),
            }))
        }
        Err(err) => {
            let err = match workspace_claim {
                Some(claim) => claim.complete_err(err),
                None => err,
            };
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn store_downloaded_registry_tarball(
    downloaded: lpm_registry::AdaptiveDownloadedTarball,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    url_lookup_ms: u128,
    download_headers_ms: u128,
    download_ms: u128,
    permit: impl Send,
    fetch_extract_limiter: &FetchExtractLimiter,
    final_url: String,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    inline_project_link: Option<InlineProjectLink>,
    also_verify_pins: &[String],
) -> Result<RegistryFetchOutcome, LpmError> {
    // For ordinary in-memory tarballs, bound how many downloaded archives queue
    // ahead of extractors BEFORE dropping `download_permit` so concurrent
    // downloads never overflow the 16 MiB in-memory tarball budget and spill
    // hundreds of archives to `TMPDIR`. `ReadyClass::Large` bypasses this FIFO
    // queue (it is already bounded by `large_in_memory_tarball_slot` and must
    // preserve largest-first priority overtaking in `LptExtractAdmission`).
    let queue_slot_wait_start = std::time::Instant::now();
    let is_large_ready = ReadyClass::for_unpacked_size(p.unpacked_size) == ReadyClass::Large;
    let in_memory_queue_slot = if !is_large_ready
        && matches!(
            downloaded,
            lpm_registry::AdaptiveDownloadedTarball::InMemory(_)
        ) {
        if let Some(limiter) = fetch_extract_limiter.as_ref() {
            match limiter
                .ready_in_memory_extract_slots
                .clone()
                .try_acquire_owned()
            {
                Ok(permit) => Some(permit),
                Err(_) => {
                    let _waiting = limiter.contention.waiting();
                    Some(
                        limiter
                            .ready_in_memory_extract_slots
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| {
                                LpmError::Internal("in-memory extract queue closed".into())
                            })?,
                    )
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    let in_memory_queue_wait_ms = if in_memory_queue_slot.is_some() {
        queue_slot_wait_start.elapsed().as_millis()
    } else {
        0
    };
    let (extract_permit, handoff_wait_ms) = handoff_file_download_to_extract(
        permit,
        fetch_extract_limiter,
        p.unpacked_size,
        store_v2.is_some(),
    )
    .await?;
    let extract_permit_wait_ms = handoff_wait_ms.saturating_add(in_memory_queue_wait_ms);
    drop(in_memory_queue_slot);
    let inline_link_slots = fetch_extract_limiter
        .as_ref()
        .map(|limiter| Arc::clone(&limiter.inline_link_slots));
    let integrity = p.integrity.clone();
    let name = p.name.clone();
    let version = p.version.clone();
    let store = store.clone();
    let store_v2 = store_v2.map(|v2| v2.with_verified_coordinate(&p.name, &p.version));
    let extra_pins = also_verify_pins.to_vec();
    // Pass `extract_permit` into the closure rather than holding it across
    // `run_inline_project_link`: releasing the extract slot right after object
    // publish eliminates head-of-line blocking behind APFS/Btrfs
    // `VolumePopulatePermit` while keeping the freshly extracted tree hot on
    // the same blocking thread. Bound concurrent inline links via non-blocking
    // `inline_link_slots.try_acquire_owned()` so saturated volume writers never
    // pile up blocking threads (falling back to async `spawn_v2_link_task`).
    let ((stage, fresh_object, fused_link, inline_link_result, result_sri), integrity_ms) =
        run_blocking_extract(None, move || {
            let mut extract_permit = extract_permit;
            if !extra_pins.is_empty() {
                let subject = format!("{name}@{version}");
                for pin in &extra_pins {
                    let parsed = lpm_common::Sri::parse(pin)?;
                    let check = match &downloaded {
                        lpm_registry::AdaptiveDownloadedTarball::InMemory(buffered) => {
                            parsed.verify(&buffered.bytes)
                        }
                        lpm_registry::AdaptiveDownloadedTarball::File(downloaded) => {
                            parsed.verify_file(downloaded.file.path())
                        }
                    };
                    check.map_err(|err| err.with_integrity_subject(subject.as_str()))?;
                }
            }
            if let Some(store_v2) = store_v2 {
                if let Some(spec) = fused_spec {
                    let res = match downloaded {
                        lpm_registry::AdaptiveDownloadedTarball::InMemory(mut buffered) => {
                            let bytes = std::mem::take(&mut buffered.bytes);
                            store_v2.extract_and_populate_link_from_owned_bytes_timed(
                                bytes,
                                &buffered.sha512_sri,
                                integrity.as_deref(),
                                &spec,
                            )?
                        }
                        lpm_registry::AdaptiveDownloadedTarball::File(downloaded) => store_v2
                            .extract_and_populate_link_from_file_timed(
                                downloaded.file.path(),
                                &downloaded.sha512_sri,
                                integrity.as_deref(),
                                &spec,
                            )?,
                    };
                    if let Some(pin) = integrity.as_deref().filter(|pin| *pin != res.source_sri) {
                        let _ = store_v2.record_checked_pin(&name, &version, pin, &res.source_sri);
                    }
                    for pin in &extra_pins {
                        let _ = store_v2.record_checked_pin(&name, &version, pin, &res.source_sri);
                    }
                    drop(extract_permit.take());
                    return Ok((
                        (
                            res.stage_timings,
                            Some(res.object),
                            res.link_entry,
                            None,
                            res.source_sri,
                        ),
                        res.integrity_ms,
                    ));
                }
                let (object, sri, timings, integrity_ms) = match downloaded {
                    lpm_registry::AdaptiveDownloadedTarball::InMemory(mut buffered) => {
                        let bytes = std::mem::take(&mut buffered.bytes);
                        let res = store_v2
                            .extract_object_from_owned_bytes_with_fresh_integrity_timed(
                                bytes,
                                &buffered.sha512_sri,
                                integrity.as_deref(),
                            )?;
                        drop(buffered);
                        res
                    }
                    lpm_registry::AdaptiveDownloadedTarball::File(downloaded) => store_v2
                        .extract_object_from_file_with_fresh_integrity_timed(
                            downloaded.file.path(),
                            &downloaded.sha512_sri,
                            integrity.as_deref(),
                        )?,
                };
                if let Some(pin) = integrity.as_deref().filter(|pin| *pin != sri) {
                    let _ = store_v2.record_checked_pin(&name, &version, pin, &sri);
                }
                for pin in &extra_pins {
                    let _ = store_v2.record_checked_pin(&name, &version, pin, &sri);
                }
                // Release extract permit before inline link materialization so
                // waiting extractions start immediately instead of blocking
                // behind `VolumePopulatePermit`.
                drop(extract_permit.take());
                // Fuse project-local link materialization onto the same
                // blocking thread immediately after object publish only when an
                // inline-link slot is immediately available; otherwise exit the
                // blocking thread immediately so `spawn_v2_link_task` queues it
                // asynchronously without saturating Tokio's blocking pool.
                let inline_link_result = inline_project_link.and_then(|link| {
                    let _inline_permit = match inline_link_slots.as_ref() {
                        Some(sem) => Some(sem.clone().try_acquire_owned().ok()?),
                        None => None,
                    };
                    Some(run_inline_project_link(link, &sri, &object, &store_v2))
                });
                return Ok((
                    (timings, Some(object), None, inline_link_result, sri),
                    integrity_ms,
                ));
            }
            let _extract_permit = extract_permit;

            let lpm_registry::AdaptiveDownloadedTarball::File(downloaded) = downloaded else {
                return Err(LpmError::Internal(
                    "in-memory tarball download requires virtual store v2".into(),
                ));
            };
            let computed_sri = downloaded.sri.clone();
            let integrity_start = std::time::Instant::now();
            if let Some(ref integrity) = integrity {
                if computed_sri != *integrity {
                    lpm_extractor::verify_integrity_file(downloaded.file.path(), integrity)
                        .map_err(|error| {
                            error.with_integrity_subject(format!("{name}@{version}"))
                        })?;
                }
            } else {
                tracing::warn!("no integrity hash for {name}@{version} — skipping verification");
            }
            let integrity_ms = integrity_start.elapsed().as_millis();
            // The entry is recorded under sha512 whatever the lockfile pins,
            // so a later pin in a stronger algorithm finds it.
            let (_, stage) = store.store_package_from_file_timed(
                &name,
                &version,
                downloaded.file.path(),
                &downloaded.sha512_sri,
                integrity.as_deref(),
            )?;
            Ok::<_, LpmError>(((stage, None, None, None, computed_sri), integrity_ms))
        })
        .await
        .map_err(|error| {
            annotate_tarball_extraction_error(
                error,
                &format!("{}@{}", p.name, p.version),
                &final_url,
                false,
            )
        })?;
    let inline_link = inline_link_result.transpose()?.flatten();

    let mut timings = TaskTimings::from_stage(
        queue_wait_ms,
        url_lookup_ms,
        download_ms,
        integrity_ms,
        extract_permit_wait_ms,
        stage,
    );
    timings.download_headers_ms = download_headers_ms;
    Ok((
        result_sri,
        timings,
        final_url,
        fresh_object,
        fused_link,
        inline_link,
    ))
}

/// A registry tarball request that can be sent again after its response body
/// fails mid-stream.
struct RegistryTarballRequest<'a> {
    client: &'a Arc<RegistryClient>,
    route_table: &'a RouteTable,
    package: &'a InstallPackage,
    url: &'a str,
    install_accounting: ManagedInstallAccounting,
    artifact_selection: ArtifactSelection,
}

impl RegistryTarballRequest<'_> {
    async fn send(&self) -> Result<reqwest::Response, LpmError> {
        match self
            .client
            .download_tarball_streaming_routed_managed(
                self.route_table,
                &self.package.name,
                self.url,
                self.install_accounting,
            )
            .await
        {
            Err(error) if error.is_not_found() => Err(artifact_unavailable_error(
                self.client,
                self.route_table,
                self.package,
                self.artifact_selection,
            )),
            response => response,
        }
    }

    async fn read_buffered_body(
        &self,
        mut response: reqwest::Response,
    ) -> Result<Vec<u8>, LpmError> {
        let mut body_retry = TarballBodyRetry::default();
        loop {
            match read_buffered_tarball_body(response, lpm_registry::MAX_COMPRESSED_TARBALL_SIZE)
                .await
            {
                Ok(body) => return Ok(body),
                Err(error) => body_retry.before_retry(error).await?,
            }
            response = self.send().await?;
        }
    }

    async fn spool_body(
        &self,
        mut response: reqwest::Response,
        mut body_retry: TarballBodyRetry,
        allow_in_memory: bool,
    ) -> Result<lpm_registry::AdaptiveDownloadedTarball, LpmError> {
        loop {
            let outcome = if allow_in_memory {
                self.client.spool_tarball_response_adaptive(response).await
            } else {
                self.client
                    .spool_tarball_response(response)
                    .await
                    .map(lpm_registry::AdaptiveDownloadedTarball::File)
            };
            match outcome {
                Ok(downloaded) => return Ok(downloaded),
                Err(error) => body_retry.before_retry(error).await?,
            }
            response = self.send().await?;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn spool_open_registry_response_and_store(
    request: &RegistryTarballRequest<'_>,
    response: reqwest::Response,
    body_retry: TarballBodyRetry,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    queue_wait_ms: u128,
    url_lookup_ms: u128,
    download_headers_ms: u128,
    permit: impl Send,
    fetch_extract_limiter: &FetchExtractLimiter,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    inline_project_link: Option<InlineProjectLink>,
) -> Result<RegistryFetchOutcome, LpmError> {
    let download_start = std::time::Instant::now();
    let allow_in_memory =
        store_v2.is_some() && unpacked_size_fits_buffered_decode(request.package.unpacked_size);
    let downloaded = request
        .spool_body(response, body_retry, allow_in_memory)
        .await?;
    let download_ms = download_start.elapsed().as_millis();
    store_downloaded_registry_tarball(
        downloaded,
        store,
        store_v2,
        request.package,
        queue_wait_ms,
        url_lookup_ms,
        download_headers_ms,
        download_ms,
        permit,
        fetch_extract_limiter,
        request.url.to_string(),
        fused_spec,
        inline_project_link,
        &[],
    )
    .await
}

/// Legacy fetch path — download to temp file, reopen, extract. Returns
/// `(computed_sri, TaskTimings)`. Called from the per-task closure under
/// a held download semaphore permit. Kept as the default while the
/// streaming path is validated.
///
/// `artifact_selection` keeps unavailable-artifact errors distinct between
/// lockfile replay and fresh resolution. `gate_stats` records the one-time
/// stale-URL retry outcome.
// See the docs on `fetch_and_store_streaming` for why the permit drop
// happens between download and extract. Same shape applies on the legacy
// spool path.
#[cfg(test)]
#[allow(clippy::too_many_arguments)] // design-level: install-fetch orchestration takes the full surface
pub(super) async fn fetch_and_store_legacy(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
) -> Result<
    (
        String,
        TaskTimings,
        String,
        Option<lpm_store::v2::ExtractedObject>,
    ),
    LpmError,
> {
    fetch_and_store_legacy_inner(
        client,
        route_table,
        store,
        store_v2,
        p,
        queue_wait_ms,
        artifact_selection,
        gate_stats,
        permit,
        fetch_extract_limiter,
        install_accounting,
        None,
        None,
        &[],
    )
    .await
    .map(|(sri, timings, url, obj, _, _)| (sri, timings, url, obj))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_store_legacy_inner(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    // — see [`fetch_and_store_streaming`] for the
    // contract. None → the explicitly selected v1 rollback path.
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    inline_project_link: Option<InlineProjectLink>,
    also_verify_pins: &[String],
) -> Result<RegistryFetchOutcome, LpmError> {
    use std::sync::atomic::Ordering;

    // — explicit URL resolution + download so we can
    // distinguish a metadata 404 (truly unpublished, no retry) from
    // a download 404 on a stored URL (stale cached URL, try
    // recovery). Return tuple's final `String` is the URL that
    // served bytes (equal to `initial_url` on the happy path, the
    // retry's `fresh_url` on stale-URL recovery). Driver post-
    // aggregates any divergence from `p.tarball_url` into the
    // writeback `fresh_urls` map.
    let url_lookup_start = std::time::Instant::now();
    let initial_resolution = match resolve_tarball_url(
        client,
        route_table,
        &p.name,
        &p.version,
        p.is_lpm,
        p.tarball_url.as_deref(),
        p.metadata_checked_for_tarball,
    )
    .await
    {
        Ok(u) => u,
        Err(error) if error.is_not_found() => {
            return Err(artifact_unavailable_error(
                client,
                route_table,
                p,
                artifact_selection,
            ));
        }
        Err(e) => return Err(tarball_fetch_error(e, p)),
    };
    let mut url_lookup_ms = url_lookup_start.elapsed().as_millis();
    let initial_url = initial_resolution.url.clone();
    let mut final_url = initial_url.clone();

    let download_start = std::time::Instant::now();
    let allow_in_memory = store_v2.is_some() && unpacked_size_fits_buffered_decode(p.unpacked_size);
    let initial_download = if allow_in_memory {
        client
            .download_tarball_routed_managed_adaptive(
                route_table,
                &p.name,
                &initial_url,
                install_accounting,
            )
            .await
    } else {
        client
            .download_tarball_routed_managed(route_table, &p.name, &initial_url, install_accounting)
            .await
            .map(lpm_registry::AdaptiveDownloadedTarball::File)
    };
    let downloaded = match initial_download {
        Ok(r) => r,
        Err(error) if error.is_not_found() && p.tarball_url.is_some() && p.integrity.is_some() => {
            // Stored URL went stale — package was republished, or
            // upstream migrated paths. Invalidate metadata + retry
            // ONCE with a freshly-resolved URL.
            invalidate_metadata_routed(client, route_table, &p.name, &p.version);
            let retry_lookup_start = std::time::Instant::now();
            let fresh_resolution = match resolve_tarball_url(
                client,
                route_table,
                &p.name,
                &p.version,
                p.is_lpm,
                None,
                false,
            )
            .await
            {
                Ok(u) => u,
                Err(error) if error.is_not_found() => {
                    gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                    return Err(artifact_unavailable_error(
                        client,
                        route_table,
                        p,
                        artifact_selection,
                    ));
                }
                Err(e) => return Err(tarball_fetch_error(e, p)),
            };
            url_lookup_ms += retry_lookup_start.elapsed().as_millis();
            let fresh_url = fresh_resolution.url.clone();
            if fresh_url == initial_url {
                // Loop guard — metadata still points at the same
                // stale URL. Tarball is really gone, not just moved.
                gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                return Err(artifact_unavailable_error(
                    client,
                    route_table,
                    p,
                    artifact_selection,
                ));
            }
            let retry_download = if allow_in_memory {
                client
                    .download_tarball_routed_managed_adaptive(
                        route_table,
                        &p.name,
                        &fresh_url,
                        install_accounting,
                    )
                    .await
            } else {
                client
                    .download_tarball_routed_managed(
                        route_table,
                        &p.name,
                        &fresh_url,
                        install_accounting,
                    )
                    .await
                    .map(lpm_registry::AdaptiveDownloadedTarball::File)
            };
            match retry_download {
                Ok(r) => {
                    gate_stats.stale_recovery.fetch_add(1, Ordering::Relaxed);
                    final_url = fresh_url;
                    r
                }
                Err(error) if error.is_not_found() => {
                    gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                    return Err(artifact_unavailable_error(
                        client,
                        route_table,
                        p,
                        artifact_selection,
                    ));
                }
                Err(e) => return Err(tarball_fetch_error(e, p)),
            }
        }
        Err(error) if error.is_not_found() => {
            return Err(artifact_unavailable_error(
                client,
                route_table,
                p,
                artifact_selection,
            ));
        }
        Err(e) => return Err(tarball_fetch_error(e, p)),
    };
    // — `download_ms` measures just the GET + temp-file
    // write. URL-lookup costs (initial + optional retry) are
    // accumulated into `url_lookup_ms` above.
    let download_ms = download_start.elapsed().as_millis();

    store_downloaded_registry_tarball(
        downloaded,
        store,
        store_v2,
        p,
        queue_wait_ms,
        url_lookup_ms,
        0,
        download_ms,
        permit,
        fetch_extract_limiter,
        final_url,
        fused_spec,
        inline_project_link,
        also_verify_pins,
    )
    .await
}

/// fetch + store path for
/// `Source::Tarball` packages.
///
/// Distinct from [`fetch_and_store_legacy`] / [`fetch_and_store_streaming`]
/// in three structural ways:
/// 1. **No URL resolution.** The tarball URL is the dep specifier;
///    it's already in `p.tarball_url`. No registry metadata
///    round-trip, no `route_table` lookup, no `resolve_tarball_url`.
/// 2. **No registry-routed download.** Fetches the arbitrary URL into a
///    bounded-memory temp file and verifies an optional pre-declared SRI.
///    Trust-on-first-use applies when `p.integrity` is `None`; a mismatch is
///    a hard error when it is `Some`.
/// 3. **Content-addressable store path.** Extraction lands at
///    [`PackageStore::store_tarball_at_cas_path`] (keyed by the
///    computed SRI), NOT the `(name, version)`-keyed
///    [`PackageStore::package_dir`]. identity: the URL +
///    integrity is the source identity, distinct from any registry
///    package that happens to share the same `name@version`.
///
/// Returns `(computed_sri, task_timings, final_url)` matching the
/// other fetch paths' shape so the install loop can aggregate the
/// three uniformly.
#[cfg(test)]
pub(super) async fn fetch_and_store_tarball_url(
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
) -> Result<
    (
        String,
        TaskTimings,
        String,
        Option<lpm_store::v2::ExtractedObject>,
    ),
    LpmError,
> {
    fetch_and_store_tarball_url_with_extra_pins(
        client,
        store,
        store_v2,
        p,
        queue_wait_ms,
        permit,
        fetch_extract_limiter,
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "url_tarball",
    skip_all
)]
pub(super) async fn fetch_and_store_tarball_url_with_extra_pins(
    client: &Arc<RegistryClient>,
    store: &PackageStore,
    // — see [`fetch_and_store_streaming`] for the
    // contract. None → the explicitly selected v1 rollback path.
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    also_verify_pins: &[String],
) -> Result<
    (
        String,
        TaskTimings,
        String,
        Option<lpm_store::v2::ExtractedObject>,
    ),
    LpmError,
> {
    // The dispatch site only routes here when source_kind() returned
    // Source::Tarball, so this unwrap is contract-protected. A
    // missing URL at this point is a programmer error in the
    // resolver's InstallPackage construction, not a runtime input
    // bug.
    let url = p.tarball_url.as_deref().ok_or_else(|| {
        LpmError::Internal(format!(
            "install-source internal error: Source::Tarball install package {:?}@{} has no tarball_url",
            p.name, p.version,
        ))
    })?;

    let download_start = std::time::Instant::now();
    let downloaded = if matches!(p.source_kind(), Ok(lpm_lockfile::Source::Git { .. })) {
        download_github_archive_to_file(url, p.integrity.as_deref()).await?
    } else if let Some(expected_integrity) = p.integrity.as_deref() {
        client
            .download_tarball_to_file_with_auth_and_integrity(url, None, expected_integrity)
            .await?
    } else {
        client.download_tarball_to_file_with_auth(url, None).await?
    };
    let download_ms = download_start.elapsed().as_millis();

    // The file download already verified a declared SRI. On trust-on-first-use
    // it computed the SRI that must be recorded. Verification is included in
    // download_ms because it completes before the downloader returns.
    let integrity_ms = 0;

    let (extract_permit, extract_permit_wait_ms) = handoff_file_download_to_extract(
        permit,
        fetch_extract_limiter,
        p.unpacked_size,
        store_v2.is_some(),
    )
    .await?;

    let store = store.clone();
    let store_v2 = store_v2.map(|v2| v2.with_verified_coordinate(&p.name, &p.version));
    let expected_integrity = p.integrity.clone();
    let extra_pins = also_verify_pins.to_vec();
    let pkg_name = p.name.clone();
    let pkg_version = p.version.clone();
    let span = tracing::debug_span!(target: "lpm_install_timeline", "url_extract");
    #[cfg(test)]
    let worker_gate = fetch_extract_limiter
        .as_ref()
        .and_then(|limiter| limiter.worker_gate.clone());
    let (stage, fresh_object, result_sri) = run_blocking_extract_with_span(
        span,
        extract_permit,
        "tarball extract task panicked",
        move || -> Result<_, LpmError> {
            #[cfg(test)]
            let _worker_gate = worker_gate.map(|gate| gate.enter());
            if !extra_pins.is_empty() {
                let subject = format!("{pkg_name}@{pkg_version}");
                for pin in &extra_pins {
                    lpm_common::Sri::parse(pin)?
                        .verify_file(downloaded.file.path())
                        .map_err(|err| err.with_integrity_subject(subject.as_str()))?;
                }
            }
            if let Some(store_v2) = store_v2 {
                let (object, sri, stage) = store_v2.extract_object_from_file_with_fresh_integrity(
                    downloaded.file.path(),
                    &downloaded.sha512_sri,
                    expected_integrity.as_deref(),
                )?;
                if let Some(pin) = expected_integrity.as_deref().filter(|pin| *pin != sri) {
                    let _ = store_v2.record_checked_pin(&pkg_name, &pkg_version, pin, &sri);
                }
                for pin in &extra_pins {
                    let _ = store_v2.record_checked_pin(&pkg_name, &pkg_version, pin, &sri);
                }
                Ok((stage, Some(object), sri))
            } else {
                let extract_start = std::time::Instant::now();
                store
                    .store_tarball_at_cas_path_from_file(&downloaded.sri, downloaded.file.path())?;
                Ok((
                    lpm_store::StageTimings {
                        extract_ms: extract_start.elapsed().as_millis(),
                        ..Default::default()
                    },
                    None,
                    downloaded.sri.clone(),
                ))
            }
        },
    )
    .await
    .map_err(|error| {
        annotate_tarball_extraction_error(error, &format!("{}@{}", p.name, p.version), url, false)
    })?;

    let timings = TaskTimings::from_stage(
        queue_wait_ms,
        0, // No registry metadata round-trip.
        download_ms,
        integrity_ms,
        extract_permit_wait_ms,
        stage,
    );

    Ok((result_sri, timings, url.to_string(), fresh_object))
}

struct V2StreamInput<'a> {
    response: reqwest::Response,
    package_label: String,
    url: &'a str,
    store_v2: &'a lpm_store::v2::Store,
    expected_integrity: Option<&'a str>,
    unpacked_size: Option<std::num::NonZeroU64>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &'a FetchExtractLimiter,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    queue_wait_ms: u128,
    url_lookup_ms: u128,
    download_headers_ms: u128,
    inline_project_link: Option<InlineProjectLink>,
}

/// Adapts a response body for a blocking reader. The returned flag is set
/// when the body itself fails, as opposed to the consumer cancelling it, so
/// the caller can tell an interrupted download from an extraction failure.
fn cancellable_tarball_stream<T, E>(
    stream: impl futures::Stream<Item = Result<T, E>>,
    cancellation: tokio_util::sync::CancellationToken,
) -> (
    impl futures::Stream<Item = std::io::Result<T>>,
    Arc<std::sync::atomic::AtomicBool>,
)
where
    E: std::error::Error + Send + Sync + 'static,
{
    use futures::StreamExt;
    let body_interrupted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let response_stream = Box::pin(stream);
    let stream = futures::stream::unfold(
        (
            response_stream,
            cancellation,
            Arc::clone(&body_interrupted),
            false,
        ),
        |(mut stream, cancellation, body_interrupted, finished)| async move {
            if finished {
                return None;
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "streamed tarball download cancelled",
                    )),
                    (stream, cancellation, body_interrupted, true),
                )),
                chunk = stream.next() => chunk.map(|chunk| {
                    let chunk = chunk.map_err(|error| {
                        body_interrupted.store(true, std::sync::atomic::Ordering::Release);
                        std::io::Error::other(error)
                    });
                    (chunk, (stream, cancellation, body_interrupted, false))
                }),
            }
        },
    )
    .fuse();
    (stream, body_interrupted)
}

/// A failed streamed extraction. The per-key fetch guard comes back with the
/// failure so a retry keeps other fetchers of the same package waiting.
struct V2StreamFailure {
    error: TarballBodyError,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    inline_project_link: Option<InlineProjectLink>,
}

impl From<Box<V2StreamFailure>> for LpmError {
    fn from(failure: Box<V2StreamFailure>) -> Self {
        failure.error.into()
    }
}

type V2StreamSuccess = (
    String,
    TaskTimings,
    lpm_store::v2::ExtractedObject,
    Option<V2LinkTaskResult>,
    Option<tokio::sync::OwnedMutexGuard<()>>,
);

#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "stream_extract",
    skip_all
)]
async fn extract_v2_registry_response(
    input: V2StreamInput<'_>,
) -> Result<V2StreamSuccess, Box<V2StreamFailure>> {
    use tokio_util::io::{StreamReader, SyncIoBridge};

    let V2StreamInput {
        response,
        package_label,
        url,
        store_v2,
        expected_integrity,
        unpacked_size,
        permit,
        fetch_extract_limiter,
        key_guard,
        queue_wait_ms,
        url_lookup_ms,
        download_headers_ms,
        inline_project_link,
    } = input;
    let html_content_type = response_is_html(&response);
    let body_stream_started = std::time::Instant::now();
    // Fuse the stream so an empty (0-byte) body never re-polls `raw_stream`
    // after it has already returned `None`.
    let mut raw_stream = Box::pin(futures::StreamExt::fuse(body_stream_without_url(response)));
    // Wait for the first non-empty body chunk before acquiring extract permits
    // so slow TTFB / body-start stalls never pin an extraction slot.
    let first_chunk = loop {
        match futures::StreamExt::next(&mut raw_stream).await {
            Some(Ok(bytes)) if bytes.is_empty() => continue,
            Some(Ok(bytes)) => break Some(bytes),
            Some(Err(error)) => {
                return Err(Box::new(V2StreamFailure {
                    error: tarball_stream_error(error),
                    key_guard,
                    inline_project_link,
                }));
            }
            None => break None,
        }
    };
    let prefixed_stream =
        futures::StreamExt::chain(futures::stream::iter(first_chunk.map(Ok)), raw_stream);

    tracing::event!(name: "admission_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
    let admission = acquire_v2_streaming_extract_admission(
        fetch_extract_limiter,
        v2_streaming_extract_weight(unpacked_size),
    )
    .await
    .map_err(|error| {
        Box::new(V2StreamFailure {
            error: TarballBodyError::Fatal(error),
            key_guard: None,
            inline_project_link: None,
        })
    })?;
    let V2StreamingExtractAdmission {
        base_permit,
        mut supplemental_permit,
        requested_weight,
        acquired_weight,
        missing_supplemental,
        lease_started_at,
        wait_ms: extract_permit_wait_ms,
    } = admission;

    tracing::event!(name: "admission_end", target: "lpm_install_timeline", tracing::Level::DEBUG, weight = acquired_weight as u64);
    let download_elapsed_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let cancellation = tokio_util::sync::CancellationToken::new();
    let cancellation_guard = cancellation.clone().drop_guard();
    let cancel_decoder_input = cancellation.clone();
    let (cancellable_stream, body_interrupted) =
        cancellable_tarball_stream(prefixed_stream, cancellation);
    let async_reader = StreamReader::new(Box::pin(cancellable_stream));
    let store_v2 = store_v2.clone();
    let expected_integrity = expected_integrity.map(str::to_owned);
    let download_elapsed_for_reader = Arc::clone(&download_elapsed_ms);
    let worker_span = tracing::Span::current();
    let (extract_done_tx, extract_done_rx) = tokio::sync::oneshot::channel::<()>();
    let inline_link_slots = fetch_extract_limiter
        .as_ref()
        .map(|limiter| Arc::clone(&limiter.inline_link_slots));
    tracing::event!(name: "enqueue", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
    // The reader waits on the network as the bytes arrive, so it gets a
    // thread of its own rather than a capped blocking-pool thread.
    let joined = lpm_common::own_thread::run_on_own_thread(
        "lpm-stream-extract",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let mut extract_permit = Some(base_permit);
            let sync_reader = SyncIoBridge::new(async_reader);
            let reader = StreamBodyPermitReader::with_started(
                sync_reader,
                permit,
                Some(body_stream_started),
                download_elapsed_for_reader,
            );
            // The streamed package is the install's largest, so it gets the
            // parallel file writers whatever its size.
            let result = store_v2.extract_object_from_pipelined_stream(
                reader,
                expected_integrity.as_deref(),
                lpm_registry::MAX_COMPRESSED_TARBALL_SIZE,
                || cancel_decoder_input.cancel(),
            );
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result.is_ok());
            drop(extract_permit.take());
            let _ = extract_done_tx.send(());
            match result {
                Ok((object, computed_sri, stage)) => {
                    let inline_link_result = inline_project_link.and_then(|link| {
                        let _inline_permit = match inline_link_slots.as_ref() {
                            Some(sem) => Some(sem.clone().try_acquire_owned().ok()?),
                            None => None,
                        };
                        Some(run_inline_project_link(
                            link,
                            &computed_sri,
                            &object,
                            &store_v2,
                        ))
                    });
                    (
                        Ok((object, computed_sri, stage, inline_link_result)),
                        key_guard,
                        None,
                    )
                }
                Err(error) => (Err(error), key_guard, inline_project_link),
            }
        },
    );
    let (joined, supplemental) = await_v2_streaming_extract_task_with_done(
        joined,
        supplemental_permit.take(),
        fetch_extract_limiter.clone(),
        missing_supplemental,
        lease_started_at,
        V2_STREAMING_SUPPLEMENTAL_PERMIT_LEASE,
        Some(extract_done_rx),
    )
    .await;
    let final_acquired_weight = acquired_weight.saturating_add(supplemental.upgraded);
    tracing::event!(name: "await_resume", target: "lpm_install_timeline", tracing::Level::DEBUG, success = joined.is_ok());
    let joined = joined.map_err(|error| {
        Box::new(V2StreamFailure {
            error: TarballBodyError::Fatal(LpmError::Internal(format!(
                "streaming object extract task: {error}"
            ))),
            key_guard: None,
            inline_project_link: None,
        })
    });
    let _ = cancellation_guard.disarm();
    let (result, key_guard, returned_inline_link) = joined?;
    let (object, computed_sri, stage, inline_link_result) = match result {
        Ok(ok) => ok,
        Err(error) => {
            return Err(
                if body_interrupted.load(std::sync::atomic::Ordering::Acquire) {
                    Box::new(V2StreamFailure {
                        error: TarballBodyError::Transport(error),
                        key_guard,
                        inline_project_link: returned_inline_link,
                    })
                } else {
                    let annotated = annotate_tarball_extraction_error(
                        error,
                        &package_label,
                        url,
                        html_content_type,
                    );
                    Box::new(V2StreamFailure {
                        error: TarballBodyError::Fatal(annotated),
                        key_guard,
                        inline_project_link: None,
                    })
                },
            );
        }
    };
    let inline_link = inline_link_result
        .transpose()
        .map_err(|error| {
            Box::new(V2StreamFailure {
                error: TarballBodyError::Fatal(error),
                key_guard: None,
                inline_project_link: None,
            })
        })?
        .flatten();
    let pipeline_wall_ms = body_stream_started
        .elapsed()
        .as_millis()
        .saturating_sub(extract_permit_wait_ms);
    let stream_body_wall_ms =
        u128::from(download_elapsed_ms.load(std::sync::atomic::Ordering::Relaxed));
    let timings = TaskTimings::from_stage(
        queue_wait_ms,
        url_lookup_ms,
        0,
        0,
        extract_permit_wait_ms,
        stage,
    )
    .with_streaming_pipeline(download_headers_ms, stream_body_wall_ms, pipeline_wall_ms)
    .with_streaming_admission(
        u64::try_from(requested_weight).unwrap_or(u64::MAX),
        u64::try_from(final_acquired_weight).unwrap_or(u64::MAX),
        unpacked_size,
        supplemental.hold_ms,
        supplemental.expired,
        supplemental.yields,
    );
    Ok((computed_sri, timings, object, inline_link, key_guard))
}

/// Fetches a registry package along the path that suits it: streamed when
/// [`stream_target`] finds a target, downloaded whole otherwise. Each path is
/// boxed, so a task that is still waiting for its turn to fetch doesn't
/// carry a fetch's whole state. `key_guard` is held until the fetch is done.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_and_store_registry(
    streaming_fetch: bool,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    v2_streaming_eligibility: V2StreamingEligibility<'_>,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<
    (
        String,
        TaskTimings,
        String,
        Option<lpm_store::v2::ExtractedObject>,
    ),
    LpmError,
> {
    fetch_and_store_registry_with_fused_spec(
        streaming_fetch,
        client,
        route_table,
        store,
        store_v2,
        p,
        queue_wait_ms,
        artifact_selection,
        gate_stats,
        permit,
        fetch_extract_limiter,
        install_accounting,
        v2_streaming_eligibility,
        key_guard,
        None,
        None,
        &[],
    )
    .await
    .map(|(sri, timings, url, obj, _, _)| (sri, timings, url, obj))
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "tarball_fetch",
    skip_all
)]
pub(super) async fn fetch_and_store_registry_with_fused_spec(
    streaming_fetch: bool,
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    store_v2: Option<&lpm_store::v2::Store>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    v2_streaming_eligibility: V2StreamingEligibility<'_>,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    inline_project_link: Option<InlineProjectLink>,
    also_verify_pins: &[String],
) -> Result<RegistryFetchOutcome, LpmError> {
    let seeded_v2 = store_v2.map(|v2| v2.with_verified_coordinate(&p.name, &p.version));
    let store_v2 = seeded_v2.as_ref();
    if streaming_fetch
        && also_verify_pins.is_empty()
        && let Some(target) = stream_target(store_v2, v2_streaming_eligibility)
    {
        return Box::pin(fetch_and_store_streaming_inner(
            client,
            route_table,
            store,
            target,
            p,
            queue_wait_ms,
            artifact_selection,
            gate_stats,
            permit,
            fetch_extract_limiter,
            install_accounting,
            key_guard,
            fused_spec,
            inline_project_link,
        ))
        .await;
    }
    let fetched = Box::pin(fetch_and_store_legacy_inner(
        client,
        route_table,
        store,
        store_v2,
        p,
        queue_wait_ms,
        artifact_selection,
        gate_stats,
        permit,
        fetch_extract_limiter,
        install_accounting,
        fused_spec,
        inline_project_link,
        also_verify_pins,
    ))
    .await;
    drop(key_guard);
    fetched
}

/// Streaming fetch path. V1 can consume a buffered response body; one bounded
/// V2 critical candidate flows directly from reqwest into the object extractor
/// through `StreamReader` + `SyncIoBridge`. Other V2 fetches use the file spool.
///
/// Download, decode, extraction, and hashing overlap in this path. Timings
/// expose the whole pipeline and response-body consumption wall times without
/// adding either overlapping measurement to the per-task stage sum.
#[cfg(test)]
#[allow(clippy::too_many_arguments)] // design-level: install-fetch orchestration takes the full surface
pub(super) async fn fetch_and_store_streaming(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    target: StreamTarget<'_>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<
    (
        String,
        TaskTimings,
        String,
        Option<lpm_store::v2::ExtractedObject>,
    ),
    LpmError,
> {
    fetch_and_store_streaming_inner(
        client,
        route_table,
        store,
        target,
        p,
        queue_wait_ms,
        artifact_selection,
        gate_stats,
        permit,
        fetch_extract_limiter,
        install_accounting,
        key_guard,
        None,
        None,
    )
    .await
    .map(|(sri, timings, url, obj, _, _)| (sri, timings, url, obj))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_store_streaming_inner(
    client: &Arc<RegistryClient>,
    route_table: &RouteTable,
    store: &PackageStore,
    target: StreamTarget<'_>,
    p: &InstallPackage,
    queue_wait_ms: u128,
    artifact_selection: ArtifactSelection,
    gate_stats: &Arc<GateStats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    fetch_extract_limiter: &FetchExtractLimiter,
    install_accounting: ManagedInstallAccounting,
    key_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    fused_spec: Option<lpm_store::v2::FusedLinkSpec>,
    inline_project_link: Option<InlineProjectLink>,
) -> Result<RegistryFetchOutcome, LpmError> {
    use std::sync::atomic::Ordering;

    // URL resolution — times this into `url_lookup_ms` and
    // distinguishes metadata 404 (truly unpublished, no retry) from
    // a download 404 on a stored URL (stale cache, try recovery).
    let url_lookup_start = std::time::Instant::now();
    let initial_resolution = match resolve_tarball_url(
        client,
        route_table,
        &p.name,
        &p.version,
        p.is_lpm,
        p.tarball_url.as_deref(),
        p.metadata_checked_for_tarball,
    )
    .await
    {
        Ok(u) => u,
        Err(error) if error.is_not_found() => {
            return Err(artifact_unavailable_error(
                client,
                route_table,
                p,
                artifact_selection,
            ));
        }
        Err(e) => return Err(tarball_fetch_error(e, p)),
    };
    let mut url_lookup_ms = url_lookup_start.elapsed().as_millis();
    let initial_url = initial_resolution.url.clone();
    let mut final_url = initial_url.clone();

    let mut download_headers_ms = 0;
    let initial_headers_start = std::time::Instant::now();
    let initial_response = client
        .download_tarball_streaming_routed_managed(
            route_table,
            &p.name,
            &initial_url,
            install_accounting,
        )
        .await;
    download_headers_ms += initial_headers_start.elapsed().as_millis();
    let response = match initial_response {
        Ok(r) => r,
        Err(error) if error.is_not_found() && p.tarball_url.is_some() && p.integrity.is_some() => {
            // Stored URL stale — retry ONCE with fresh metadata.
            // See `fetch_and_store_legacy` for the full semantics;
            // this branch mirrors that retry logic byte-for-byte
            // (minus the streaming-specific response handling).
            invalidate_metadata_routed(client, route_table, &p.name, &p.version);
            let retry_lookup_start = std::time::Instant::now();
            let fresh_resolution = match resolve_tarball_url(
                client,
                route_table,
                &p.name,
                &p.version,
                p.is_lpm,
                None,
                false,
            )
            .await
            {
                Ok(u) => u,
                Err(error) if error.is_not_found() => {
                    gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                    return Err(artifact_unavailable_error(
                        client,
                        route_table,
                        p,
                        artifact_selection,
                    ));
                }
                Err(e) => return Err(tarball_fetch_error(e, p)),
            };
            url_lookup_ms += retry_lookup_start.elapsed().as_millis();
            let fresh_url = fresh_resolution.url.clone();
            if fresh_url == initial_url {
                gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                return Err(artifact_unavailable_error(
                    client,
                    route_table,
                    p,
                    artifact_selection,
                ));
            }
            let retry_headers_start = std::time::Instant::now();
            let retry_response = client
                .download_tarball_streaming_routed_managed(
                    route_table,
                    &p.name,
                    &fresh_url,
                    install_accounting,
                )
                .await;
            download_headers_ms += retry_headers_start.elapsed().as_millis();
            match retry_response {
                Ok(r) => {
                    gate_stats.stale_recovery.fetch_add(1, Ordering::Relaxed);
                    final_url = fresh_url;
                    r
                }
                Err(error) if error.is_not_found() => {
                    gate_stats.stale_hard_fail.fetch_add(1, Ordering::Relaxed);
                    return Err(artifact_unavailable_error(
                        client,
                        route_table,
                        p,
                        artifact_selection,
                    ));
                }
                Err(e) => return Err(tarball_fetch_error(e, p)),
            }
        }
        Err(error) if error.is_not_found() => {
            return Err(artifact_unavailable_error(
                client,
                route_table,
                p,
                artifact_selection,
            ));
        }
        Err(e) => return Err(tarball_fetch_error(e, p)),
    };

    let request = RegistryTarballRequest {
        client,
        route_table,
        package: p,
        url: &final_url,
        install_accounting,
        artifact_selection,
    };

    if let StreamTarget::Virtual {
        store: store_v2,
        lane,
    } = target
    {
        let Some(streaming_slot) = lane.try_claim() else {
            return spool_open_registry_response_and_store(
                &request,
                response,
                TarballBodyRetry::default(),
                store,
                Some(store_v2),
                queue_wait_ms,
                url_lookup_ms,
                download_headers_ms,
                permit,
                fetch_extract_limiter,
                fused_spec,
                inline_project_link,
            )
            .await;
        };
        let outcome = extract_v2_registry_response(V2StreamInput {
            response,
            package_label: format!("{}@{}", p.name, p.version),
            url: &final_url,
            store_v2,
            expected_integrity: p.integrity.as_deref(),
            unpacked_size: p.unpacked_size,
            permit,
            fetch_extract_limiter,
            key_guard,
            queue_wait_ms,
            url_lookup_ms,
            download_headers_ms,
            inline_project_link,
        })
        .await;
        drop(streaming_slot);
        let failure = match outcome {
            Ok((computed_sri, timings, object, inline_link, _key_guard)) => {
                return Ok((
                    computed_sri,
                    timings,
                    final_url,
                    Some(object),
                    None,
                    inline_link,
                ));
            }
            Err(failure) => failure,
        };
        // The stream consumed the download permit, so the retry goes through
        // the file spool outside the download pool; the single streaming lane
        // bounds that to one extra connection.
        let V2StreamFailure {
            error,
            key_guard,
            inline_project_link,
        } = *failure;
        let _key_guard = key_guard;
        let mut body_retry = TarballBodyRetry::default();
        body_retry.before_retry(error).await?;
        let retry_headers_start = std::time::Instant::now();
        let response = request.send().await?;
        download_headers_ms += retry_headers_start.elapsed().as_millis();
        return spool_open_registry_response_and_store(
            &request,
            response,
            body_retry,
            store,
            Some(store_v2),
            queue_wait_ms,
            url_lookup_ms,
            download_headers_ms,
            (),
            fetch_extract_limiter,
            fused_spec,
            inline_project_link,
        )
        .await;
    }

    // Collect the compressed body, then acquire an extraction slot before
    // handing the download slot to the next request. This keeps downloaded
    // bodies waiting for extraction bounded by the download pool instead of
    // allowing the entire install graph to queue compressed tarballs.
    let html_content_type = response_is_html(&response);
    let download_start = std::time::Instant::now();
    let body = request.read_buffered_body(response).await?;
    let download_ms = download_start.elapsed().as_millis();

    let name = p.name.clone();
    let version = p.version.clone();
    let expected_integrity = p.integrity.clone();
    let store_owned = store.clone();

    let (extract_permit, extract_permit_wait_ms) =
        handoff_buffered_download_to_extract(permit, fetch_extract_limiter).await?;

    // Everything below runs on the blocking pool — frees the tokio async
    // workers to keep driving network reads. No download permit is held.
    let extract_start = std::time::Instant::now();
    let span = tracing::debug_span!(target: "lpm_install_timeline", "v1_extract");
    #[cfg(test)]
    let worker_gate = fetch_extract_limiter
        .as_ref()
        .and_then(|limiter| limiter.worker_gate.clone());
    let (computed_sri, stage) = run_blocking_extract_with_span(
        span,
        extract_permit,
        "streaming extract task panicked",
        move || {
            #[cfg(test)]
            let _worker_gate = worker_gate.map(|gate| gate.enter());
            let cursor = std::io::Cursor::new(body);
            store_owned
                .stream_and_store_package(
                    &name,
                    &version,
                    cursor,
                    expected_integrity.as_deref(),
                    lpm_registry::MAX_COMPRESSED_TARBALL_SIZE,
                )
                .map(|(_path, sri, timings)| (sri, timings))
        },
    )
    .await
    .map_err(|error| {
        annotate_tarball_extraction_error(
            error,
            &format!("{}@{}", p.name, p.version),
            &final_url,
            html_content_type,
        )
    })?;
    let pipeline_ms = extract_start.elapsed().as_millis();

    // `pipeline_ms` is the spawn_blocking wall-clock; we prefer the
    // store's inner `stage.extract_ms` for the breakdown because it
    // excludes join overhead.
    let _ = pipeline_ms;

    let mut timings = TaskTimings::from_stage(
        queue_wait_ms,
        url_lookup_ms,
        download_ms,
        0,
        extract_permit_wait_ms,
        stage,
    );
    timings.download_headers_ms = download_headers_ms;
    Ok((computed_sri, timings, final_url, None, None, None))
}

/// A package the provenance-drift gate blocked: its name and version, the
/// verdict, the version last approved and the provenance captured then.
type DriftedPackage = (
    String,
    String,
    lpm_security::provenance::DriftVerdict,
    String,
    Option<lpm_workspace::ProvenanceSnapshot>,
);

/// The refusal for the packages the provenance-drift gate blocked, after
/// describing each identity change on stderr unless `--json` is on.
fn provenance_drift_refusal(drifted: &[DriftedPackage], json_output: bool) -> LpmError {
    if !json_output {
        output::warn(&format!(
            "{} package(s) blocked by provenance drift:",
            drifted.len(),
        ));
        for (name, version, verdict, approved_version, approved_snap) in drifted {
            let kind = match verdict {
                lpm_security::provenance::DriftVerdict::ProvenanceDropped => "provenance dropped",
                lpm_security::provenance::DriftVerdict::IdentityChanged => {
                    "publisher identity changed"
                }
                lpm_security::provenance::DriftVerdict::NoDrift => {
                    unreachable!("the gate blocks only packages that drifted")
                }
            };
            // Registry- and lockfile-supplied identifiers
            // pass through `sanitize_for_terminal` before
            // hitting the TTY so a crafted name like
            // `\x1b]8;;file:///etc/passwd\x07evil\x1b]8;;\x07`
            // can't render as a clickable hyperlink or
            // mutate the clipboard via OSC 52.
            let name_safe = lpm_common::sanitize_for_terminal(name);
            let version_safe = lpm_common::sanitize_for_terminal(version);
            let approved_version_safe = lpm_common::sanitize_for_terminal(approved_version);
            eprintln!("    {}@{} — {}", name_safe, version_safe, kind);
            let identity = approved_snap.as_ref().and_then(|s| {
                match (s.publisher.as_deref(), s.workflow_path.as_deref()) {
                    (Some(pub_), Some(path)) => Some(format!(
                        "{} / {}",
                        lpm_common::sanitize_for_terminal(pub_),
                        lpm_common::sanitize_for_terminal(path),
                    )),
                    (Some(pub_), None) => Some(lpm_common::sanitize_for_terminal(pub_)),
                    _ => None,
                }
            });
            let ref_hint = approved_snap
                .as_ref()
                .and_then(|s| s.workflow_ref.as_deref())
                .map(|r| format!(" (ref: {})", lpm_common::sanitize_for_terminal(r)))
                .unwrap_or_default();
            match identity {
                Some(ident) => {
                    eprintln!("      last approved: v{approved_version_safe} via {ident}{ref_hint}",)
                }
                None => eprintln!(
                    "      last approved: v{approved_version_safe} with attestation{ref_hint}",
                ),
            }
            if matches!(
                verdict,
                lpm_security::provenance::DriftVerdict::ProvenanceDropped
            ) {
                eprintln!("      this version: (no provenance attestation)");
            }
        }
        eprintln!();
        eprintln!("  This pattern was seen in the axios 1.14.1 compromise (March 2026).",);
        // narrowest-to-broadest
        // recovery paths. Prefer re-approval (captures
        // the new identity and tightens the subsequent
        // gate). Per-package override for single-case
        // acknowledged migrations. Blanket override for
        // users consciously suspending the entire check
        // — listed last on purpose.
        eprintln!(
            "  Recovery: re-approve via {}; or opt out with {} / {}.",
            "lpm approve-scripts".bold(),
            "--ignore-provenance-drift <pkg>".bold(),
            "--ignore-provenance-drift-all".bold(),
        );
    }
    LpmError::InstallPolicy(format!(
        "{} package(s) blocked by provenance drift. Review the identity change and re-approve via `lpm approve-scripts`, or opt out per-package via `--ignore-provenance-drift <pkg>` / blanket via `--ignore-provenance-drift-all`.",
        drifted.len(),
    ))
}

/// `error` from reading a download's body, without the request URL its text
/// can show: a tarball or archive URL can carry a signed download's token.
fn without_request_url(error: reqwest::Error) -> reqwest::Error {
    error.without_url()
}

/// `response`'s body as a stream whose errors leave the request URL out.
pub(super) fn body_stream_without_url(
    response: reqwest::Response,
) -> impl futures::Stream<Item = Result<tokio_util::bytes::Bytes, reqwest::Error>> {
    futures::TryStreamExt::map_err(response.bytes_stream(), without_request_url)
}

/// The next piece of `response`'s body, `None` once it has all arrived. An
/// error leaves the request URL out.
pub(super) async fn next_body_chunk(
    response: &mut reqwest::Response,
) -> Result<Option<tokio_util::bytes::Bytes>, reqwest::Error> {
    response.chunk().await.map_err(without_request_url)
}

/// A dropped connection while a tarball streamed in, which a new request can
/// get past. The tarball URL stays out: it can carry a signed download's
/// token.
pub(super) fn tarball_stream_error(error: reqwest::Error) -> TarballBodyError {
    TarballBodyError::Transport(LpmError::Network(format!(
        "tarball stream failed: {}",
        without_request_url(error)
    )))
}

pub(super) async fn read_buffered_tarball_body(
    response: reqwest::Response,
    max_compressed_size: u64,
) -> Result<Vec<u8>, TarballBodyError> {
    use futures::StreamExt;

    if let Some(content_length) = response.content_length()
        && content_length > max_compressed_size
    {
        return Err(LpmError::Archive(format!(
            "tarball Content-Length exceeds maximum compressed size ({content_length} bytes > {max_compressed_size} bytes limit)"
        ))
        .into());
    }
    const MAX_PREALLOC_CAPACITY: u64 = 8 * 1024 * 1024;
    let initial_capacity = usize::try_from(
        response
            .content_length()
            .unwrap_or(64 * 1024)
            .min(max_compressed_size)
            .min(MAX_PREALLOC_CAPACITY),
    )
    .unwrap_or(64 * 1024);
    let mut body = Vec::with_capacity(initial_capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(tarball_stream_error)?;
        let new_len = body.len().checked_add(chunk.len()).ok_or_else(|| {
            LpmError::Archive("tarball compressed size overflowed platform limits".to_string())
        })?;
        if u64::try_from(new_len).unwrap_or(u64::MAX) > max_compressed_size {
            return Err(LpmError::Archive(format!(
                "tarball exceeds maximum compressed size of {max_compressed_size} bytes"
            ))
            .into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
