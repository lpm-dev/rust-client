use crate::output::{CompletedFile, Identity, NewFile, PendingFile};
use lpm_common::LpmError;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, mpsc};
use std::thread::JoinHandle;

pub(super) const MAX_ENTRY_BYTES: usize = 512 * 1024;
pub(super) const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PENDING_ENTRIES: usize = 64;
pub(crate) const DEFAULT_WRITER_ACTIVATION_MIN_FILES: usize = 256;
const JOB_BATCH_MAX_FILES: usize = 24;
const JOB_BATCH_MAX_BYTES: usize = 256 * 1024;
const IDLE_FLUSH_MIN_FILES: usize = 4;
const IDLE_FLUSH_MIN_BYTES: usize = 32 * 1024;
const MAX_WRITER_POOLS: usize = 4;
static ACTIVE_WRITER_POOLS: AtomicUsize = AtomicUsize::new(0);

struct GlobalBatch {
    jobs: Vec<Job>,
    results: mpsc::Sender<Vec<Completion>>,
    in_flight: Arc<AtomicUsize>,
    in_flight_done: Arc<(Mutex<()>, Condvar)>,
    failure: Option<Arc<FailureSignal>>,
    cancelled: Arc<AtomicBool>,
}

struct GlobalWriterPool {
    queue: Mutex<VecDeque<GlobalBatch>>,
    available: Condvar,
    worker_count: AtomicUsize,
    idle_workers: AtomicUsize,
}

impl GlobalWriterPool {
    fn try_global() -> Option<Arc<Self>> {
        static POOL: OnceLock<Mutex<Option<Arc<GlobalWriterPool>>>> = OnceLock::new();
        let slot = POOL.get_or_init(|| Mutex::new(None));
        let mut guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Some(Arc::clone(existing));
        }
        let cpus = lpm_common::resources::effective_cpu_count();
        let max_writers = if cfg!(target_os = "macos") || cpus <= 4 {
            4
        } else {
            8
        };
        let default_count = cpus.clamp(2, max_writers);
        let count = std::env::var("LPM_INTERNAL_EXTRACT_WRITERS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(default_count)
            .clamp(1, 8);
        let pool = Arc::new(GlobalWriterPool {
            queue: Mutex::new(VecDeque::new()),
            available: Condvar::new(),
            worker_count: AtomicUsize::new(0),
            idle_workers: AtomicUsize::new(0),
        });
        let mut spawned = 0usize;
        for index in 0..count {
            let shared = Arc::clone(&pool);
            if std::thread::Builder::new()
                .name(format!("lpm-file-pool-{index}"))
                .spawn(move || {
                    loop {
                        let batch = {
                            let mut guard = shared
                                .queue
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let mut marked_idle = false;
                            let item = loop {
                                if let Some(item) = guard.pop_front() {
                                    break item;
                                }
                                if !marked_idle {
                                    shared.idle_workers.fetch_add(1, Ordering::AcqRel);
                                    marked_idle = true;
                                }
                                guard = shared
                                    .available
                                    .wait(guard)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            };
                            if marked_idle {
                                shared.idle_workers.fetch_sub(1, Ordering::AcqRel);
                            }
                            item
                        };
                        let _in_flight_guard = GlobalInFlightGuard {
                            count: Arc::clone(&batch.in_flight),
                            done: Arc::clone(&batch.in_flight_done),
                        };
                        let panic_results = batch.results.clone();
                        let panic_failure = batch.failure.clone();
                        let panic_cancelled = Arc::clone(&batch.cancelled);
                        let mut panic_sequences = [0usize; JOB_BATCH_MAX_FILES];
                        let panic_len = batch.jobs.len().min(JOB_BATCH_MAX_FILES);
                        for (slot, job) in panic_sequences.iter_mut().zip(batch.jobs.iter()) {
                            *slot = job.sequence;
                        }
                        let batch_res =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                if batch.cancelled.load(Ordering::Acquire) {
                                    return;
                                }
                                let mut completions = Vec::with_capacity(batch.jobs.len());
                                for job in batch.jobs {
                                    if batch.cancelled.load(Ordering::Acquire) {
                                        return;
                                    }
                                    let sequence = job.sequence;
                                    let result = std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(|| {
                                            let job = job.open()?;
                                            write(job)
                                        }),
                                    )
                                    .unwrap_or_else(|_| {
                                        Err(io::Error::other("tarball file writer panicked").into())
                                    });
                                    if result.is_err()
                                        && let Some(failure) = &batch.failure
                                    {
                                        failure.failed.store(true, Ordering::Release);
                                    }
                                    completions.push(Completion { sequence, result });
                                }
                                let _ = batch.results.send(completions);
                            }));
                        if batch_res.is_err() && !panic_cancelled.load(Ordering::Acquire) {
                            if let Some(failure) = &panic_failure {
                                failure.failed.store(true, Ordering::Release);
                            }
                            let fallback: Vec<Completion> = panic_sequences[..panic_len]
                                .iter()
                                .copied()
                                .map(|sequence| Completion {
                                    sequence,
                                    result: Err(
                                        io::Error::other("tarball file writer panicked").into()
                                    ),
                                })
                                .collect();
                            let _ = panic_results.send(fallback);
                        }
                    }
                })
                .is_ok()
            {
                spawned += 1;
            }
        }
        if spawned == 0 {
            return None;
        }
        pool.worker_count.store(spawned, Ordering::Release);
        *guard = Some(Arc::clone(&pool));
        Some(pool)
    }

    fn dispatch(&self, batch: GlobalBatch) {
        let mut guard = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push_back(batch);
        self.available.notify_one();
    }

    fn has_idle_worker(&self) -> bool {
        self.idle_workers.load(Ordering::Acquire) > 0
    }
}

struct GlobalInFlightGuard {
    count: Arc<AtomicUsize>,
    done: Arc<(Mutex<()>, Condvar)>,
}

impl Drop for GlobalInFlightGuard {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _guard = self
                .done
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.done.1.notify_all();
        }
    }
}

enum BatchSink {
    Dedicated(mpsc::Sender<Vec<Job>>),
    Global {
        pool: Arc<GlobalWriterPool>,
        results: mpsc::Sender<Vec<Completion>>,
        in_flight_done: Arc<(Mutex<()>, Condvar)>,
        failure: Option<Arc<FailureSignal>>,
        cancelled: Arc<AtomicBool>,
    },
}

struct PendingBatch {
    jobs: Vec<Job>,
    bytes: usize,
    sender: Option<BatchSink>,
    in_flight_batches: Arc<AtomicUsize>,
}

impl PendingBatch {
    fn flush(&mut self) -> Result<(), LpmError> {
        if self.jobs.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.jobs);
        self.bytes = 0;
        let sink = self
            .sender
            .as_ref()
            .ok_or_else(|| io::Error::other("tarball file writers already stopped"))?;
        self.in_flight_batches.fetch_add(1, Ordering::AcqRel);
        match sink {
            BatchSink::Dedicated(sender) => {
                if sender.send(batch).is_err() {
                    self.in_flight_batches.fetch_sub(1, Ordering::AcqRel);
                    return Err(io::Error::other("tarball file writers disconnected").into());
                }
            }
            BatchSink::Global {
                pool,
                results,
                in_flight_done,
                failure,
                cancelled,
            } => {
                pool.dispatch(GlobalBatch {
                    jobs: batch,
                    results: results.clone(),
                    in_flight: Arc::clone(&self.in_flight_batches),
                    in_flight_done: Arc::clone(in_flight_done),
                    failure: failure.clone(),
                    cancelled: Arc::clone(cancelled),
                });
            }
        }
        Ok(())
    }
}

struct InFlightBatchGuard(Arc<AtomicUsize>);

impl Drop for InFlightBatchGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
pub(super) struct FailureSignal {
    active: AtomicBool,
    failed: AtomicBool,
    pending_batch: Mutex<Option<Weak<Mutex<PendingBatch>>>>,
}

impl FailureSignal {
    pub(super) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(super) fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn attach_pending_batch(&self, batch: Weak<Mutex<PendingBatch>>) {
        *self
            .pending_batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(batch);
    }

    pub(super) fn flush_pending_batch(&self) {
        let batch = self
            .pending_batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade);
        if let Some(batch) = batch {
            let mut guard = batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.flush();
        }
    }
}

struct WriterAdmission(&'static AtomicUsize);

impl WriterAdmission {
    fn acquire(active: &'static AtomicUsize, capacity: usize) -> Option<Arc<Self>> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < capacity).then_some(count + 1)
            })
            .ok()
            .map(|_| Arc::new(Self(active)))
    }
}

impl Drop for WriterAdmission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn pool_capacity_for_descriptor_limit(limit: u64) -> usize {
    // Each queued file can retain a distinct parent; leave half for other I/O.
    let descriptors_per_pool = (2 * MAX_PENDING_ENTRIES + 8) as u64;
    (limit / 2 / descriptors_per_pool).min(MAX_WRITER_POOLS as u64) as usize
}

pub(super) fn writer_pool_capacity() -> usize {
    #[cfg(unix)]
    {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit initializes this valid out pointer on success.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return 0;
        }
        // SAFETY: getrlimit succeeded.
        let limit = unsafe { limit.assume_init() };
        pool_capacity_for_descriptor_limit(limit.rlim_cur)
    }
    #[cfg(not(unix))]
    {
        MAX_WRITER_POOLS
    }
}

pub(super) enum WriterSetup {
    Disabled,
    AfterFiles {
        count: usize,
        minimum: usize,
        failure: Option<Arc<FailureSignal>>,
        #[cfg(test)]
        hooks: TestHooks,
    },
    #[cfg(test)]
    Ready(WriterPool),
}

impl WriterSetup {
    pub(super) fn configured() -> Self {
        let max_writers = if cfg!(target_os = "macos") { 4 } else { 6 };
        let default_count = lpm_common::resources::effective_cpu_count().clamp(1, max_writers);
        let count = std::env::var("LPM_INTERNAL_EXTRACT_WRITERS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(default_count)
            .min(8);
        if count == 0 {
            Self::Disabled
        } else {
            Self::AfterFiles {
                count,
                minimum: DEFAULT_WRITER_ACTIVATION_MIN_FILES,
                failure: None,
                #[cfg(test)]
                hooks: TestHooks::default(),
            }
        }
    }

    pub(super) fn with_minimum_files(mut self, min_files: usize) -> Self {
        if let Self::AfterFiles { minimum, .. } = &mut self {
            *minimum = min_files;
        }
        self
    }

    pub(super) fn with_failure_signal(mut self, signal: Arc<FailureSignal>) -> Self {
        if let Self::AfterFiles { failure, .. } = &mut self {
            *failure = Some(signal);
        }
        self
    }

    pub(super) fn start_if_ready(&mut self, extracted: usize) -> Option<WriterPool> {
        match self {
            Self::Disabled => None,
            Self::AfterFiles {
                count,
                minimum,
                failure,
                #[cfg(test)]
                hooks,
            } if extracted >= *minimum => {
                let capacity = writer_pool_capacity();
                if capacity == 0 {
                    *self = Self::Disabled;
                    return None;
                }
                let Some(admission) = WriterAdmission::acquire(&ACTIVE_WRITER_POOLS, capacity)
                else {
                    // Retry after another 64 files instead of permanently
                    // latching serial mode when a burst of small packages
                    // temporarily saturates the pool limit.
                    *minimum = extracted.saturating_add(64);
                    return None;
                };
                let pool = WriterPool::new_with_hooks(
                    *count,
                    #[cfg(test)]
                    hooks.clone(),
                    failure.clone(),
                );
                *self = Self::Disabled;
                let Ok(mut pool) = pool else {
                    return None;
                };
                pool.admission = Some(admission);
                Some(pool)
            }
            Self::AfterFiles { .. } => None,
            #[cfg(test)]
            Self::Ready(_) => match std::mem::replace(self, Self::Disabled) {
                Self::Ready(pool) => Some(pool),
                _ => unreachable!(),
            },
        }
    }
}

pub(super) enum JobBytes {
    Owned(Vec<u8>),
    SharedSlice {
        buf: Arc<crate::DecodedBuffer>,
        start: usize,
        end: usize,
    },
}

impl JobBytes {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes.as_slice(),
            Self::SharedSlice { buf, start, end } => &buf.as_ref()[*start..*end],
        }
    }

    pub(super) fn len(&self) -> usize {
        self.as_slice().len()
    }
}

impl std::ops::Deref for JobBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

pub(super) struct Job {
    pub sequence: usize,
    pub target: NewFile,
    pub bytes: JobBytes,
    pub base_mode: u32,
    pub exec_bits: u32,
    pub compute_blake3: bool,
}

/// A job whose output file the worker has created.
pub(super) struct OpenedJob {
    #[cfg(test)]
    pub sequence: usize,
    pub output: PendingFile,
    pub bytes: JobBytes,
    pub base_mode: u32,
    pub exec_bits: u32,
    pub compute_blake3: bool,
}

impl Job {
    fn open(self) -> Result<OpenedJob, LpmError> {
        let mode = self.base_mode | self.exec_bits;
        Ok(OpenedJob {
            #[cfg(test)]
            sequence: self.sequence,
            output: self.target.create_with_mode(mode)?,
            bytes: self.bytes,
            base_mode: self.base_mode,
            exec_bits: self.exec_bits,
            compute_blake3: self.compute_blake3,
        })
    }
}

pub(super) struct Written {
    pub output: CompletedFile,
    pub size: u64,
    pub exec_bits: u8,
    pub digest: Option<[u8; 32]>,
}

pub(super) struct Completion {
    pub sequence: usize,
    pub result: Result<Written, LpmError>,
}

struct Slot {
    path: PathBuf,
    bytes: usize,
    result: Option<Result<Written, LpmError>>,
}

/// Files submitted to the writers, accepted in archive order as they complete.
pub(super) struct PendingEntries {
    slots: VecDeque<Slot>,
    /// Sequence number of the front slot.
    front_sequence: usize,
    bytes: usize,
    #[cfg(test)]
    observer: Option<TestObserver>,
    _admission: Option<Arc<WriterAdmission>>,
}

impl PendingEntries {
    pub(super) fn new(_pool: &WriterPool) -> Self {
        Self {
            slots: VecDeque::with_capacity(MAX_PENDING_ENTRIES),
            front_sequence: 0,
            bytes: 0,
            #[cfg(test)]
            observer: _pool.hooks.observer.clone(),
            _admission: _pool.admission.clone(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn path(&self, index: usize) -> Option<&Path> {
        self.slots.get(index).map(|slot| slot.path.as_path())
    }

    pub(super) fn next_sequence(&self) -> usize {
        self.front_sequence + self.slots.len()
    }

    pub(super) fn has_capacity(&self, bytes: usize) -> bool {
        self.slots.len() < MAX_PENDING_ENTRIES
            && bytes <= MAX_PENDING_BYTES.saturating_sub(self.bytes)
    }

    pub(super) fn push(&mut self, path: PathBuf, capacity: usize) {
        self.push_slot(Slot {
            path,
            bytes: capacity,
            result: None,
        });
    }

    /// Queue a file this thread already wrote, so it is accepted in archive
    /// order behind the files the writers are still writing.
    pub(super) fn push_written(&mut self, path: PathBuf, written: Written) {
        self.push_slot(Slot {
            path,
            bytes: 0,
            result: Some(Ok(written)),
        });
    }

    fn push_slot(&mut self, slot: Slot) {
        self.bytes += slot.bytes;
        self.slots.push_back(slot);
        #[cfg(test)]
        self.observe(TestEvent::Admitted {
            entries: self.slots.len(),
            bytes: self.bytes,
        });
    }

    /// Accept the completed entries at the front without waiting.
    pub(super) fn accept_ready<E: crate::ExtractionRecord>(
        &mut self,
        pool: &mut WriterPool,
        records: &mut Vec<E>,
        identities: &mut Vec<Option<Identity>>,
    ) -> Result<(), LpmError> {
        while let Some(completion) = pool.try_receive()? {
            self.store(completion)?;
        }
        self.accept_front(records, identities)
    }

    /// Wait until `bytes` more fit, accepting the oldest entries as they complete.
    pub(super) fn make_room<E: crate::ExtractionRecord>(
        &mut self,
        pool: &mut WriterPool,
        bytes: usize,
        records: &mut Vec<E>,
        identities: &mut Vec<Option<Identity>>,
    ) -> Result<(), LpmError> {
        self.accept_ready(pool, records, identities)?;
        if self.has_capacity(bytes) {
            return Ok(());
        }
        pool.flush()?;
        #[cfg(test)]
        self.observe(TestEvent::DrainStarted);
        while !self.has_capacity(bytes) && !self.slots.is_empty() {
            self.store(pool.receive()?)?;
            self.accept_front(records, identities)?;
        }
        Ok(())
    }

    /// Wait for every entry and accept them in archive order.
    pub(super) fn drain<E: crate::ExtractionRecord>(
        &mut self,
        pool: &mut WriterPool,
        records: &mut Vec<E>,
        identities: &mut Vec<Option<Identity>>,
    ) -> Result<(), LpmError> {
        pool.flush()?;
        #[cfg(test)]
        self.observe(TestEvent::DrainStarted);
        while self.slots.iter().any(|slot| slot.result.is_none()) {
            self.store(pool.receive()?)?;
        }
        self.accept_front(records, identities)
    }

    fn store(&mut self, completion: Completion) -> Result<(), LpmError> {
        let slot = completion
            .sequence
            .checked_sub(self.front_sequence)
            .and_then(|index| self.slots.get_mut(index))
            .ok_or_else(|| io::Error::other("invalid file writer sequence"))?;
        if slot.result.is_some() {
            return Err(io::Error::other("duplicate file writer result").into());
        }
        slot.result = Some(completion.result);
        Ok(())
    }

    /// Accept front entries while their results are ready. The first failure
    /// stops acceptance; later completed files roll back when their slots drop.
    fn accept_front<E: crate::ExtractionRecord>(
        &mut self,
        records: &mut Vec<E>,
        identities: &mut Vec<Option<Identity>>,
    ) -> Result<(), LpmError> {
        while let Some(Slot {
            path,
            bytes,
            result: Some(result),
        }) = self.slots.pop_front_if(|slot| slot.result.is_some())
        {
            self.front_sequence += 1;
            self.bytes -= bytes;
            let written = result?;
            let stamp = written.output.verify_for_commit()?;
            let record = E::from_extracted_file(
                path,
                written.size,
                written.exec_bits,
                written.digest,
                stamp,
            )?;
            let identity = written.output.finish_commit();
            records.push(record);
            identities.push(identity);
        }
        Ok(())
    }

    #[cfg(test)]
    fn observe(&self, event: TestEvent) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }
}

pub(super) struct WriterPool {
    pending_batch: Arc<Mutex<PendingBatch>>,
    in_flight_batches: Arc<AtomicUsize>,
    in_flight_done: Option<Arc<(Mutex<()>, Condvar)>>,
    global_pool: Option<Arc<GlobalWriterPool>>,
    cancelled: Option<Arc<AtomicBool>>,
    worker_count: usize,
    ready: mpsc::Receiver<Vec<Completion>>,
    buffered_completions: VecDeque<Completion>,
    workers: Vec<JoinHandle<()>>,
    #[cfg(test)]
    hooks: TestHooks,
    admission: Option<Arc<WriterAdmission>>,
}

impl WriterPool {
    #[cfg(test)]
    pub(super) fn new(count: usize) -> Result<Self, LpmError> {
        Self::new_with_hooks(
            count,
            #[cfg(test)]
            TestHooks::default(),
            None,
        )
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "tar_entry_writer_pool",
        skip_all,
        fields(writer_count = count)
    )]
    pub(super) fn new_with_hooks(
        count: usize,
        #[cfg(test)] hooks: TestHooks,
        failure: Option<Arc<FailureSignal>>,
    ) -> Result<Self, LpmError> {
        #[cfg(test)]
        let use_global = !hooks.has_any();
        #[cfg(not(test))]
        let use_global = true;

        let (completed, ready) = mpsc::channel::<Vec<Completion>>();
        let in_flight_batches = Arc::new(AtomicUsize::new(0));

        if use_global {
            let Some(global_pool) = GlobalWriterPool::try_global() else {
                return Err(io::Error::other("failed to spawn global file writer threads").into());
            };
            let in_flight_done = Arc::new((Mutex::new(()), Condvar::new()));
            let cancelled = Arc::new(AtomicBool::new(false));
            let pending_batch = Arc::new(Mutex::new(PendingBatch {
                jobs: Vec::new(),
                bytes: 0,
                sender: Some(BatchSink::Global {
                    pool: Arc::clone(&global_pool),
                    results: completed,
                    in_flight_done: Arc::clone(&in_flight_done),
                    failure: failure.clone(),
                    cancelled: Arc::clone(&cancelled),
                }),
                in_flight_batches: Arc::clone(&in_flight_batches),
            }));
            if let Some(failure) = failure {
                failure.attach_pending_batch(Arc::downgrade(&pending_batch));
                failure.active.store(true, Ordering::Release);
            }
            let effective_workers = global_pool.worker_count.load(Ordering::Acquire).min(count);
            return Ok(Self {
                pending_batch,
                in_flight_batches,
                in_flight_done: Some(in_flight_done),
                global_pool: Some(global_pool),
                cancelled: Some(cancelled),
                worker_count: effective_workers,
                ready,
                buffered_completions: VecDeque::with_capacity(JOB_BATCH_MAX_FILES),
                workers: Vec::new(),
                #[cfg(test)]
                hooks,
                admission: None,
            });
        }

        let (sender, receiver) = mpsc::channel::<Vec<Job>>();
        let receiver = Arc::new(Mutex::new(receiver));
        let pending_batch = Arc::new(Mutex::new(PendingBatch {
            jobs: Vec::new(),
            bytes: 0,
            sender: Some(BatchSink::Dedicated(sender)),
            in_flight_batches: Arc::clone(&in_flight_batches),
        }));
        let mut pool = Self {
            pending_batch: Arc::clone(&pending_batch),
            in_flight_batches: Arc::clone(&in_flight_batches),
            in_flight_done: None,
            global_pool: None,
            cancelled: None,
            worker_count: count,
            ready,
            buffered_completions: VecDeque::with_capacity(JOB_BATCH_MAX_FILES),
            workers: Vec::with_capacity(count),
            #[cfg(test)]
            hooks,
            admission: None,
        };
        for index in 0..count {
            #[cfg(test)]
            if let Some(before_spawn) = &pool.hooks.before_spawn {
                before_spawn(index)?;
            }
            let jobs = Arc::clone(&receiver);
            let results = completed.clone();
            let failure = failure.clone();
            let in_flight = Arc::clone(&in_flight_batches);
            #[cfg(test)]
            let hooks = pool.hooks.clone();
            pool.workers.push(
                std::thread::Builder::new()
                    .name(format!("lpm-file-{index}"))
                    .spawn(move || {
                        #[cfg(test)]
                        let _exit = TestExit(hooks.on_exit.clone());
                        loop {
                            let batch = match jobs.lock() {
                                Ok(receiver) => receiver.recv(),
                                Err(_) => return,
                            };
                            let Ok(batch) = batch else { return };
                            let _in_flight_guard = InFlightBatchGuard(Arc::clone(&in_flight));
                            let mut completions = Vec::with_capacity(batch.len());
                            for job in batch {
                                let sequence = job.sequence;
                                let result =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        #[cfg(test)]
                                        if let Some(before_open) = &hooks.before_open {
                                            before_open(&job)?;
                                        }
                                        let job = job.open()?;
                                        #[cfg(test)]
                                        let job = {
                                            let mut job = job;
                                            if let Some(before_write) = &hooks.before_write {
                                                before_write(&mut job)?;
                                            }
                                            job
                                        };
                                        let written = write(job)?;
                                        #[cfg(test)]
                                        if let Some(after_write) = &hooks.after_write {
                                            after_write(&written)?;
                                        }
                                        Ok(written)
                                    }))
                                    .unwrap_or_else(|_| {
                                        Err(io::Error::other("tarball file writer panicked").into())
                                    });
                                if result.is_err()
                                    && let Some(failure) = &failure
                                {
                                    failure.failed.store(true, Ordering::Release);
                                }
                                completions.push(Completion { sequence, result });
                                #[cfg(test)]
                                if let Some(observer) = &hooks.observer {
                                    observer(TestEvent::Completed { sequence });
                                }
                            }
                            if results.send(completions).is_err() {
                                return;
                            }
                        }
                    })?,
            );
        }
        if let Some(failure) = failure {
            failure.attach_pending_batch(Arc::downgrade(&pending_batch));
            failure.active.store(true, Ordering::Release);
        }
        Ok(pool)
    }

    #[cfg(test)]
    pub(super) fn in_flight_batches(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.in_flight_batches)
    }

    pub(super) fn submit(&mut self, job: Job) -> Result<(), LpmError> {
        let job_bytes = job.bytes.len();
        let mut batch = self
            .pending_batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !batch.jobs.is_empty() && batch.bytes.saturating_add(job_bytes) > JOB_BATCH_MAX_BYTES {
            batch.flush()?;
        }
        batch.jobs.push(job);
        batch.bytes = batch.bytes.saturating_add(job_bytes);
        // For the shared global writer pool, require at least a small batch
        // before waking an idle worker so tiny files don't trigger one condvar
        // wakeup and context switch per file. Dedicated pools (used by hook
        // tests) still dispatch immediately when idle.
        let idle_flush = match &self.global_pool {
            Some(global) => {
                global.has_idle_worker()
                    && (batch.jobs.len() >= IDLE_FLUSH_MIN_FILES
                        || batch.bytes >= IDLE_FLUSH_MIN_BYTES)
            }
            None => self.in_flight_batches.load(Ordering::Acquire) < self.worker_count,
        };
        if idle_flush
            || batch.jobs.len() >= JOB_BATCH_MAX_FILES
            || batch.bytes >= JOB_BATCH_MAX_BYTES
        {
            batch.flush()?;
        }
        Ok(())
    }

    pub(super) fn flush(&mut self) -> Result<(), LpmError> {
        let mut batch = self
            .pending_batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        batch.flush()
    }

    pub(super) fn receive(&mut self) -> Result<Completion, LpmError> {
        if let Some(completion) = self.buffered_completions.pop_front() {
            return Ok(completion);
        }
        self.flush()?;
        loop {
            let batch = self
                .ready
                .recv()
                .map_err(|_| io::Error::other("tarball file writers stopped before completion"))?;
            self.buffered_completions.extend(batch);
            if let Some(completion) = self.buffered_completions.pop_front() {
                return Ok(completion);
            }
        }
    }

    fn try_receive(&mut self) -> Result<Option<Completion>, LpmError> {
        if let Some(completion) = self.buffered_completions.pop_front() {
            return Ok(Some(completion));
        }
        loop {
            match self.ready.try_recv() {
                Ok(batch) => {
                    self.buffered_completions.extend(batch);
                    if let Some(completion) = self.buffered_completions.pop_front() {
                        return Ok(Some(completion));
                    }
                }
                Err(mpsc::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(
                        io::Error::other("tarball file writers stopped before completion").into(),
                    );
                }
            }
        }
    }

    pub(super) fn finish(mut self) -> Result<(), LpmError> {
        self.join(true)
    }

    fn join(&mut self, flush_pending: bool) -> Result<(), LpmError> {
        {
            let mut batch = self
                .pending_batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if flush_pending {
                let _ = batch.flush();
            } else {
                if let Some(cancelled) = &self.cancelled {
                    cancelled.store(true, Ordering::Release);
                }
                batch.jobs.clear();
                batch.bytes = 0;
            }
            batch.sender.take();
        }
        if let Some(done) = &self.in_flight_done {
            let mut guard = done
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while self.in_flight_batches.load(Ordering::Acquire) > 0 {
                guard = done
                    .1
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
        let mut failed = false;
        for worker in self.workers.drain(..) {
            failed |= worker.join().is_err();
        }
        if failed {
            Err(io::Error::other("tarball file writer panicked").into())
        } else {
            Ok(())
        }
    }
}

impl Drop for WriterPool {
    fn drop(&mut self) {
        let _ = self.join(false);
    }
}

fn write(mut job: OpenedJob) -> Result<Written, LpmError> {
    job.output.file.write_all(&job.bytes)?;
    let digest = job
        .compute_blake3
        .then(|| *blake3::hash(&job.bytes).as_bytes());
    let desired_mode =
        (job.exec_bits != 0 || job.base_mode != 0o644).then_some(job.base_mode | job.exec_bits);
    let size = job.bytes.len() as u64;
    let exec_bits = (job.exec_bits & 0o111) as u8;
    Ok(Written {
        output: job.output.complete_with_mode(desired_mode)?,
        size,
        exec_bits,
        digest,
    })
}

#[cfg(test)]
pub(super) type TestObserver = Arc<dyn Fn(TestEvent) + Send + Sync>;
#[cfg(test)]
type BeforeOpen = Arc<dyn Fn(&Job) -> Result<(), LpmError> + Send + Sync>;
#[cfg(test)]
type BeforeWrite = Arc<dyn Fn(&mut OpenedJob) -> Result<(), LpmError> + Send + Sync>;
#[cfg(test)]
type AfterWrite = Arc<dyn Fn(&Written) -> Result<(), LpmError> + Send + Sync>;

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) enum TestEvent {
    Admitted { entries: usize, bytes: usize },
    DrainStarted,
    Completed { sequence: usize },
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(super) struct TestHooks {
    pub before_spawn: Option<Arc<dyn Fn(usize) -> io::Result<()> + Send + Sync>>,
    pub before_open: Option<BeforeOpen>,
    pub before_write: Option<BeforeWrite>,
    pub after_write: Option<AfterWrite>,
    pub on_exit: Option<Arc<dyn Fn() + Send + Sync>>,
    pub observer: Option<TestObserver>,
}

#[cfg(test)]
impl TestHooks {
    fn has_any(&self) -> bool {
        self.before_spawn.is_some()
            || self.before_open.is_some()
            || self.before_write.is_some()
            || self.after_write.is_some()
            || self.on_exit.is_some()
            || self.observer.is_some()
    }
}

#[cfg(test)]
struct TestExit(Option<Arc<dyn Fn() + Send + Sync>>);

#[cfg(test)]
impl Drop for TestExit {
    fn drop(&mut self) {
        if let Some(exit) = &self.0 {
            exit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_admission_is_bounded_and_retained_by_pending_results() {
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        assert!(WriterAdmission::acquire(&ACTIVE, 0).is_none());
        let mut pool = WriterPool::new(1).unwrap();
        pool.admission = Some(WriterAdmission::acquire(&ACTIVE, 1).unwrap());
        let pending = PendingEntries::new(&pool);
        assert!(WriterAdmission::acquire(&ACTIVE, 1).is_none());
        drop(pool);
        assert!(WriterAdmission::acquire(&ACTIVE, 1).is_none());
        drop(pending);
        assert!(WriterAdmission::acquire(&ACTIVE, 1).is_some());
        assert_eq!(ACTIVE.load(Ordering::Acquire), 0);
    }

    #[cfg(unix)]
    #[test]
    fn writer_capacity_preserves_descriptor_headroom() {
        for (limit, expected) in [
            (96, 0),
            (256, 0),
            (512, 1),
            (1024, 3),
            (1088, 4),
            (u64::MAX, 4),
        ] {
            assert_eq!(pool_capacity_for_descriptor_limit(limit), expected);
        }
    }

    #[test]
    fn writer_pool_batches_when_busy_and_flushes_via_failure_signal() {
        let root = tempfile::tempdir().unwrap();
        let canonical = root.path().canonicalize().unwrap();
        let mut tree =
            crate::output::OutputTree::new(canonical, root.path().to_path_buf()).unwrap();
        let mut budget = crate::PathLedgerBudget::new(usize::MAX);

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hooks = TestHooks {
            before_open: Some(Arc::new(move |job| {
                if job.sequence == 0 {
                    let _ = entered_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
                Ok(())
            })),
            ..TestHooks::default()
        };
        let failure = Arc::new(FailureSignal::default());
        let mut pool = WriterPool::new_with_hooks(1, hooks, Some(Arc::clone(&failure))).unwrap();

        let make_job = |tree: &mut crate::output::OutputTree,
                        budget: &mut crate::PathLedgerBudget,
                        seq: usize,
                        name: &str| {
            let rel = Path::new(name);
            tree.prepare_parent(rel, budget).unwrap();
            Job {
                sequence: seq,
                target: tree.new_file(rel).unwrap(),
                bytes: JobBytes::Owned(b"ok".to_vec()),
                base_mode: 0o644,
                exec_bits: 0,
                compute_blake3: false,
            }
        };

        // Job 0 dispatches immediately because the single worker is idle.
        pool.submit(make_job(&mut tree, &mut budget, 0, "a.js"))
            .unwrap();
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("idle worker must receive job 0 immediately");

        // While the worker is busy on job 0, jobs 1 and 2 accumulate in pending_batch.
        pool.submit(make_job(&mut tree, &mut budget, 1, "b.js"))
            .unwrap();
        pool.submit(make_job(&mut tree, &mut budget, 2, "c.js"))
            .unwrap();
        assert_eq!(
            pool.pending_batch.lock().unwrap().jobs.len(),
            2,
            "jobs submitted while all writers are busy must accumulate into a batch"
        );

        // FailureSignal::flush_pending_batch drains the partial batch without waiting for threshold.
        failure.flush_pending_batch();
        assert_eq!(
            pool.pending_batch.lock().unwrap().jobs.len(),
            0,
            "FailureSignal::flush_pending_batch must dispatch queued sub-threshold jobs"
        );

        release_tx.send(()).unwrap();
        for expected_seq in 0..3 {
            let completion = pool.receive().unwrap();
            assert_eq!(completion.sequence, expected_seq);
            completion.result.unwrap().output.commit().unwrap();
        }
        pool.finish().unwrap();
    }
}
