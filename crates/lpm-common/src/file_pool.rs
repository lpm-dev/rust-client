//! Threads for work on many files.
//!
//! A few threads read files from a fast disk quickest: more of them mostly
//! wait for each other in the kernel, above all on macOS. On a slow or
//! networked disk each thread mostly waits for the disk, so there the work
//! starts with a few and more join once it turns out slow.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

const FIRST_THREADS: usize = if cfg!(target_os = "macos") { 6 } else { 8 };
/// Waiting threads need no processor, so a slow disk gets this many on a
/// machine with few.
const SLOW_DISK_THREADS: usize = 16;
/// How much opening a file costs, in bytes read.
const OPEN_COST: u64 = 4096;
const FILE_TIME: Duration = Duration::from_micros(200);
const NANOS_PER_BYTE: u64 = 4;
const FOLDER_TIME: Duration = Duration::from_millis(1);
const FOLDER_ENTRY_TIME: Duration = Duration::from_micros(20);

/// The threads of every pool in the process, without the ones that called for
/// the work. Pools that run at once, or one inside another, share the limits.
static THREADS: AtomicUsize = AtomicUsize::new(0);

struct CountedThread;

impl CountedThread {
    /// One more thread, unless with the caller's there are `most`.
    fn below(most: usize) -> Option<Self> {
        let counted = Self;
        let others = THREADS.fetch_add(1, Ordering::Relaxed);
        (others + 1 < most).then_some(counted)
    }
}

impl Drop for CountedThread {
    fn drop(&mut self) {
        THREADS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What `work` makes of each file, in the files' order. `size_of` gives a
/// file's bytes, and `state` what a thread keeps between files.
pub fn map_files<T: Send, S, R: Send, E: Send>(
    files: Vec<T>,
    size_of: impl Fn(&T) -> u64 + Sync,
    state: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, T) -> Result<R, E> + Sync,
) -> Result<Vec<R>, E> {
    Pool::new(files, size_of, state, work, |files, bytes, _: &[R]| {
        time_to_read(files, bytes)
    })
    .run()
}

/// What `work` makes of each folder, in the folders' order. `usual_time`
/// gives how long a fast disk takes for a result.
pub fn map_folders<T: Send, R: Send, E: Send>(
    folders: Vec<T>,
    work: impl Fn(T) -> Result<R, E> + Sync,
    usual_time: impl Fn(&R) -> Duration + Sync,
) -> Result<Vec<R>, E> {
    Pool::new(
        folders,
        |_| 0,
        || (),
        |(), folder| work(folder),
        |_, _, results| results.iter().map(&usual_time).sum(),
    )
    .run()
}

/// How long a fast disk takes at most to open `files` files and read `bytes`
/// from them.
pub fn time_to_read(files: usize, bytes: u64) -> Duration {
    FILE_TIME * u32::try_from(files).unwrap_or(u32::MAX)
        + Duration::from_nanos(bytes.saturating_mul(NANOS_PER_BYTE))
}

/// How long a fast disk takes at most to list a folder with `entries` files
/// and folders below it.
pub fn time_to_list(entries: usize) -> Duration {
    FOLDER_TIME + FOLDER_ENTRY_TIME * u32::try_from(entries).unwrap_or(u32::MAX)
}

struct Queue<T> {
    items: std::vec::IntoIter<T>,
    next: usize,
}

/// A run of neighbouring items, whose files are likely in one folder.
struct Batch<T> {
    start: usize,
    items: Vec<T>,
    bytes: u64,
}

struct Pool<T, R, E, Size, State, Work, Usual> {
    queue: Mutex<Queue<T>>,
    results: Mutex<Vec<(usize, Vec<R>)>>,
    error: Mutex<Option<(usize, E)>>,
    failed: AtomicBool,
    batch_cost: u64,
    size_of: Size,
    state: State,
    work: Work,
    /// The time a batch takes on a fast disk, by its items, their bytes and
    /// what came of them.
    usual_time: Usual,
}

impl<T, S, R, E, Size, State, Work, Usual> Pool<T, R, E, Size, State, Work, Usual>
where
    T: Send,
    R: Send,
    E: Send,
    Size: Fn(&T) -> u64 + Sync,
    State: Fn() -> S + Sync,
    Work: Fn(&mut S, T) -> Result<R, E> + Sync,
    Usual: Fn(usize, u64, &[R]) -> Duration + Sync,
{
    fn new(items: Vec<T>, size_of: Size, state: State, work: Work, usual_time: Usual) -> Self {
        let cost: u64 = items
            .iter()
            .map(|item| OPEN_COST.saturating_add(size_of(item)))
            .fold(0, u64::saturating_add);
        Self {
            queue: Mutex::new(Queue {
                items: items.into_iter(),
                next: 0,
            }),
            results: Mutex::new(Vec::new()),
            error: Mutex::new(None),
            failed: AtomicBool::new(false),
            batch_cost: cost / (FIRST_THREADS as u64 * 8),
            size_of,
            state,
            work,
            usual_time,
        }
    }

    fn run(self) -> Result<Vec<R>, E> {
        let count = lock(&self.queue).items.len();
        let most = crate::resources::effective_cpu_count().min(FIRST_THREADS);
        std::thread::scope(|scope| {
            for _ in 1..most.min(count) {
                self.add_thread(scope, most);
            }
            self.work_through(scope);
        });
        if let Some((_, error)) = self
            .error
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return Err(error);
        }
        let mut results = self
            .results
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        results.sort_unstable_by_key(|(start, _)| *start);
        Ok(results
            .into_iter()
            .flat_map(|(_, results)| results)
            .collect())
    }

    fn add_thread<'scope>(&'scope self, scope: &'scope Scope<'scope, '_>, most: usize) {
        let Some(counted) = CountedThread::below(most) else {
            return;
        };
        // The threads there are do the work when the system gives no more.
        let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
            let _counted = counted;
            self.work_through(scope);
        });
    }

    fn work_through<'scope>(&'scope self, scope: &'scope Scope<'scope, '_>) {
        let most = crate::resources::effective_cpu_count().max(SLOW_DISK_THREADS);
        let mut state = (self.state)();
        let mut is_first = true;
        while !self.failed.load(Ordering::Relaxed)
            && let Some(batch) = self.take(is_first)
        {
            is_first = false;
            let started = Instant::now();
            let count = batch.items.len();
            let mut results = Vec::with_capacity(count);
            for item in batch.items {
                match (self.work)(&mut state, item) {
                    Ok(result) => results.push(result),
                    Err(error) => {
                        self.failed.store(true, Ordering::Relaxed);
                        let at = batch.start + results.len();
                        let mut first = lock(&self.error);
                        if first.as_ref().is_none_or(|(other, _)| at < *other) {
                            *first = Some((at, error));
                        }
                        return;
                    }
                }
            }
            let is_slow = started.elapsed() > (self.usual_time)(count, batch.bytes, &results);
            lock(&self.results).push((batch.start, results));
            if is_slow && lock(&self.queue).items.len() > 0 {
                self.add_thread(scope, most);
            }
        }
    }

    /// The next items, few for a thread's first batch so that a slow disk
    /// shows soon.
    fn take(&self, is_first: bool) -> Option<Batch<T>> {
        let enough = if is_first {
            self.batch_cost.min(4 * OPEN_COST)
        } else {
            self.batch_cost
        };
        let mut queue = lock(&self.queue);
        let start = queue.next;
        let mut items = Vec::new();
        let (mut cost, mut bytes) = (0u64, 0u64);
        for item in queue.items.by_ref() {
            let size = (self.size_of)(&item);
            bytes = bytes.saturating_add(size);
            cost = cost.saturating_add(OPEN_COST.saturating_add(size));
            items.push(item);
            if cost >= enough {
                break;
            }
        }
        queue.next += items.len();
        (!items.is_empty()).then_some(Batch {
            start,
            items,
            bytes,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::convert::Infallible;

    fn threads_used(count: usize, wait: Duration) -> usize {
        let threads = Mutex::new(HashSet::new());
        let files: Vec<usize> = (0..count).collect();
        let doubled = map_files(
            files,
            |_| 100,
            || (),
            |(), file| {
                std::thread::sleep(wait);
                lock(&threads).insert(std::thread::current().id());
                Ok::<_, Infallible>(file * 2)
            },
        )
        .unwrap();
        assert_eq!(doubled, (0..count).map(|file| file * 2).collect::<Vec<_>>());
        threads.into_inner().unwrap().len()
    }

    #[test]
    fn more_threads_than_the_first_ones_work_on_slow_files() {
        assert!(threads_used(600, Duration::from_millis(2)) > FIRST_THREADS);
        assert!(threads_used(1, Duration::from_millis(2)) == 1);
    }

    #[test]
    fn pools_inside_a_pool_share_its_threads() {
        let most = Mutex::new(0);
        map_files(
            vec![(); 64],
            |()| 0,
            || (),
            |(), ()| {
                map_files(
                    vec![(); 64],
                    |()| 0,
                    || (),
                    |(), ()| {
                        let threads = THREADS.load(Ordering::Relaxed);
                        let mut most = lock(&most);
                        *most = threads.max(*most);
                        Ok::<_, Infallible>(())
                    },
                )
            },
        )
        .unwrap();
        let limit = crate::resources::effective_cpu_count().max(SLOW_DISK_THREADS);
        // Each thread that asks for one too many counts for an instant.
        assert!(*lock(&most) < 2 * limit, "{}", lock(&most));
    }

    #[test]
    fn results_keep_the_files_order_whatever_their_sizes() {
        for sizes in [
            vec![],
            vec![1],
            vec![0; 500],
            (0..300).map(|n| n * n * n).collect(),
        ] {
            let sizes: Vec<u64> = sizes;
            let same = map_files(
                sizes.clone(),
                |size| *size,
                || (),
                |(), size| Ok::<_, Infallible>(size),
            );
            assert_eq!(same.unwrap(), sizes);
        }
    }

    #[test]
    fn a_failure_ends_the_work_with_its_error() {
        let done = AtomicUsize::new(0);
        let failed = map_folders(
            (0..100_000).collect(),
            |folder: usize| {
                done.fetch_add(1, Ordering::Relaxed);
                if folder == 10 { Err("ten") } else { Ok(folder) }
            },
            |_| Duration::ZERO,
        );
        assert_eq!(failed.unwrap_err(), "ten");
        assert!(done.into_inner() < 100_000);
    }

    #[test]
    #[should_panic]
    fn a_panic_reaches_the_caller() {
        let _ = map_folders(
            (0..100).collect(),
            |folder: usize| {
                assert!(folder != 50);
                Ok::<_, Infallible>(folder)
            },
            |_| Duration::ZERO,
        );
    }
}
