//! Work that blocks for an unbounded time, run on a thread of its own rather
//! than on tokio's blocking pool.
//!
//! The blocking pool is capped and shared by short blocking work everywhere:
//! file reads, DNS lookups, extraction. A task that keeps a pool thread while
//! it waits on a child process, on a file lock another process holds, or on
//! async work that needs the pool itself can leave no thread for the work it
//! is waiting on.

use std::future::Future;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// The stack each thread of lpm's tokio runtime gets, blocking-pool threads
/// included, and so the stack for work moved off that pool. Installs poll
/// large futures and the security scanner's parser recurses deeply: debug
/// frames are unoptimized and need 64 MiB, while 32 MiB keeps release builds'
/// deep-workspace recursion headroom over the 16 MiB baseline.
#[cfg(debug_assertions)]
pub const RUNTIME_THREAD_STACK_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(debug_assertions))]
pub const RUNTIME_THREAD_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Why work given its own thread produced no result.
#[derive(Debug)]
pub enum OwnThreadError {
    /// The system wouldn't start another thread.
    Spawn(std::io::Error),
    /// The work panicked, with the panic's message when it had one.
    Panicked(String),
}

impl std::fmt::Display for OwnThreadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(error) => write!(f, "couldn't start a thread: {error}"),
            Self::Panicked(message) => write!(f, "the thread panicked: {message}"),
        }
    }
}

impl std::error::Error for OwnThreadError {}

static RUNNING_WORK: Mutex<usize> = Mutex::new(0);
static RUNNING_WORK_FINISHED: Condvar = Condvar::new();

/// Counts one piece of work as running for as long as it lives.
struct Running;

impl Running {
    fn start() -> Self {
        *running_work() += 1;
        Self
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut running = running_work();
        *running -= 1;
        if *running == 0 {
            RUNNING_WORK_FINISHED.notify_all();
        }
    }
}

fn running_work() -> MutexGuard<'static, usize> {
    RUNNING_WORK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Blocks until all work started by [`run_on_own_thread`] has finished,
/// including work whose future was dropped.
///
/// Dropping a tokio runtime waits for its blocking-pool tasks in the same
/// way. Call this after the runtime is gone, so work such as stopping a
/// cancelled child process finishes before the process exits.
pub fn wait_for_running_work() {
    let mut running = running_work();
    while *running > 0 {
        running = RUNNING_WORK_FINISHED
            .wait(running)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Starts `work` at once on a new thread named `name`, with `stack_size`
/// bytes of stack when given, and returns a future of its result.
///
/// The thread enters the caller's tokio runtime, when there is one, so the
/// work can use `Handle::current()` and block on async work. Dropping the
/// future leaves the work running to completion, and
/// [`wait_for_running_work`] waits for it.
pub fn run_on_own_thread<T, W>(
    name: &str,
    stack_size: Option<usize>,
    work: W,
) -> impl Future<Output = Result<T, OwnThreadError>> + Send + use<T, W>
where
    T: Send + 'static,
    W: FnOnce() -> T + Send + 'static,
{
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    let runtime = tokio::runtime::Handle::try_current().ok();
    let mut builder = std::thread::Builder::new().name(name.to_owned());
    if let Some(stack_size) = stack_size {
        builder = builder.stack_size(stack_size);
    }
    let running = Running::start();
    let spawned = builder.spawn(move || {
        let _running = running;
        let _entered = runtime.as_ref().map(tokio::runtime::Handle::enter);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
            .map_err(|payload| panic_message(payload.as_ref()));
        let _ = result_tx.send(outcome);
    });
    async move {
        spawned.map_err(OwnThreadError::Spawn)?;
        match result_rx.await {
            Ok(outcome) => outcome.map_err(OwnThreadError::Panicked),
            Err(_) => Err(OwnThreadError::Panicked(
                "the thread ended without a result".to_owned(),
            )),
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a non-string payload".to_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn work_runs_off_the_blocking_pool_while_the_pool_is_full() {
        // A runtime whose blocking pool has one thread, taken by a task that
        // waits for the work below: on the pool the work could never start.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            let (holding_tx, holding_rx) = tokio::sync::oneshot::channel();
            let pool_holder = tokio::task::spawn_blocking(move || {
                let _ = holding_tx.send(());
                done_rx.recv_timeout(Duration::from_secs(10)).is_ok()
            });
            holding_rx.await.unwrap();
            let work = run_on_own_thread("own-thread-test", None, move || {
                let _ = done_tx.send(());
                7
            });
            let value = tokio::time::timeout(Duration::from_secs(10), work)
                .await
                .expect("the work waited for the full blocking pool")
                .unwrap();
            (value, pool_holder.await.unwrap())
        });
        runtime.shutdown_background();
        assert_eq!(outcome, (7, true));
    }

    #[tokio::test]
    async fn the_work_can_block_on_the_callers_runtime() {
        let value = run_on_own_thread("own-thread-test", None, || {
            let handle = tokio::runtime::Handle::current();
            handle.block_on(async { tokio::task::spawn(async { 41 + 1 }).await.unwrap() })
        })
        .await
        .unwrap();
        assert_eq!(value, 42);
    }

    #[tokio::test]
    async fn a_panic_becomes_an_error_with_its_message() {
        let error = run_on_own_thread("own-thread-test", None, || -> u8 {
            panic!("the work broke");
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&error, OwnThreadError::Panicked(message) if message == "the work broke"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_dropped_future_leaves_the_work_running() {
        let finished = Arc::new(AtomicBool::new(false));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel::<()>();
        drop(run_on_own_thread("own-thread-test", None, {
            let finished = Arc::clone(&finished);
            move || {
                let _ = release_rx.recv();
                finished.store(true, Ordering::SeqCst);
                let _ = finished_tx.send(());
            }
        }));
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), finished_rx)
            .await
            .expect("the work stopped when its future was dropped")
            .unwrap();
        assert!(finished.load(Ordering::SeqCst));
    }

    #[test]
    fn waiting_for_running_work_outlasts_work_whose_future_was_dropped() {
        let finished = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        drop(run_on_own_thread("own-thread-test", None, {
            let finished = Arc::clone(&finished);
            move || {
                let _ = started_tx.send(());
                std::thread::sleep(Duration::from_millis(200));
                finished.store(true, Ordering::SeqCst);
            }
        }));
        started_rx.recv().unwrap();

        wait_for_running_work();

        assert!(finished.load(Ordering::SeqCst));
    }
}
