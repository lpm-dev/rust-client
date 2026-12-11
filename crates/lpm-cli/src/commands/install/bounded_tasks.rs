use std::collections::HashMap;
use std::future::Future;

use lpm_common::LpmError;

/// Runs `tasks` with at most `limit` of them alive at once and returns their
/// outputs in the order the tasks came.
///
/// Tasks start in order, each as soon as any running one finishes, so a slow
/// task never holds up the ones after it, and a task is built only when it
/// starts. When a task fails, or panics, no further task starts; the ones
/// already running finish, since a fetch may be writing to the store under
/// its package's lock, and the failure of the earliest task in order is
/// returned, with `on_panic` making a panic's error. If the run itself is
/// dropped, its running tasks are left to finish on their own.
pub(super) async fn run_bounded_in_order<T, F>(
    tasks: impl IntoIterator<Item = F>,
    limit: usize,
    on_panic: impl Fn(tokio::task::JoinError) -> LpmError,
) -> Result<Vec<T>, LpmError>
where
    F: Future<Output = Result<T, LpmError>> + Send + 'static,
    T: Send + 'static,
{
    let mut tasks = tasks.into_iter();
    let limit = limit.max(1);
    let mut outputs: Vec<Option<T>> = Vec::with_capacity(tasks.size_hint().0);
    let mut running = DetachOnDrop(tokio::task::JoinSet::new());
    let mut indexes: HashMap<tokio::task::Id, usize> = HashMap::with_capacity(limit);
    let mut earliest_failure: Option<(usize, LpmError)> = None;
    loop {
        if earliest_failure.is_none() {
            while running.0.len() < limit {
                let Some(task) = tasks.next() else {
                    break;
                };
                indexes.insert(running.0.spawn(task).id(), outputs.len());
                outputs.push(None);
            }
        }
        let Some(joined) = running.0.join_next_with_id().await else {
            break;
        };
        let (id, output) = match joined {
            Ok((id, output)) => (id, output),
            Err(error) => (error.id(), Err(on_panic(error))),
        };
        let index = indexes
            .remove(&id)
            .expect("every spawned task has an index");
        match output {
            Ok(value) => outputs[index] = Some(value),
            Err(error) => {
                if earliest_failure
                    .as_ref()
                    .is_none_or(|(earliest, _)| index < *earliest)
                {
                    earliest_failure = Some((index, error));
                }
            }
        }
    }
    if let Some((_, error)) = earliest_failure {
        return Err(error);
    }
    Ok(outputs
        .into_iter()
        .map(|output| output.expect("every started task ran to completion"))
        .collect())
}

/// A `JoinSet` that lets its tasks run on when dropped instead of aborting
/// them.
struct DetachOnDrop<T: 'static>(tokio::task::JoinSet<T>);

impl<T: 'static> Drop for DetachOnDrop<T> {
    fn drop(&mut self) {
        self.0.detach_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::{Barrier, Notify};

    use super::*;

    fn panicked(error: tokio::task::JoinError) -> LpmError {
        LpmError::Internal(format!("task panicked: {error}"))
    }

    async fn within_ten_seconds<O>(run: impl Future<Output = O>) -> O {
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("the run never finished")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bounded_tasks_keep_exactly_the_limit_alive() {
        const LIMIT: usize = 4;
        let alive = Arc::new(AtomicUsize::new(0));
        let most_alive = Arc::new(AtomicUsize::new(0));
        // The first LIMIT tasks pass the barrier only once all of them are
        // alive together, so a run that kept fewer alive would hang.
        let first_window = Arc::new(Barrier::new(LIMIT));
        let tasks = (0..40).map(|index| {
            let alive = Arc::clone(&alive);
            let most_alive = Arc::clone(&most_alive);
            let first_window = Arc::clone(&first_window);
            async move {
                let now = alive.fetch_add(1, Ordering::SeqCst) + 1;
                most_alive.fetch_max(now, Ordering::SeqCst);
                if index < LIMIT {
                    first_window.wait().await;
                }
                tokio::task::yield_now().await;
                alive.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, LpmError>(index)
            }
        });

        let outputs = within_ten_seconds(run_bounded_in_order(tasks, LIMIT, panicked))
            .await
            .unwrap();

        assert_eq!(outputs, (0..40).collect::<Vec<_>>());
        assert_eq!(most_alive.load(Ordering::SeqCst), LIMIT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn outputs_follow_task_order_when_tasks_finish_in_reverse() {
        const TASKS: usize = 8;
        // Task i finishes only after task i + 1 has, so they finish last to
        // first.
        let finished: Arc<Vec<Notify>> = Arc::new((0..TASKS).map(|_| Notify::new()).collect());
        let tasks = (0..TASKS).map(|index| {
            let finished = Arc::clone(&finished);
            async move {
                if index + 1 < TASKS {
                    finished[index + 1].notified().await;
                }
                finished[index].notify_one();
                Ok::<_, LpmError>(index)
            }
        });

        let outputs = within_ten_seconds(run_bounded_in_order(tasks, TASKS, panicked))
            .await
            .unwrap();

        assert_eq!(outputs, (0..TASKS).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_first_task_does_not_hold_up_the_ones_after_it() {
        let finished = Arc::new(AtomicUsize::new(0));
        let all_others_finished = Arc::new(Notify::new());
        let tasks = (0..10).map(|index| {
            let finished = Arc::clone(&finished);
            let all_others_finished = Arc::clone(&all_others_finished);
            async move {
                if index == 0 {
                    let wait = all_others_finished.notified();
                    if finished.load(Ordering::SeqCst) < 9 {
                        wait.await;
                    }
                } else if finished.fetch_add(1, Ordering::SeqCst) + 1 == 9 {
                    all_others_finished.notify_one();
                }
                Ok::<_, LpmError>(index)
            }
        });

        let outputs = within_ten_seconds(run_bounded_in_order(tasks, 2, panicked))
            .await
            .unwrap();

        assert_eq!(outputs, (0..10).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_earliest_failure_in_order_is_returned_whichever_fails_first() {
        let later_failed = Arc::new(Notify::new());
        let tasks = (0..3).map(|index| {
            let later_failed = Arc::clone(&later_failed);
            async move {
                match index {
                    0 => {
                        later_failed.notified().await;
                        Err(LpmError::Internal("task 0 failed".into()))
                    }
                    2 => {
                        later_failed.notify_one();
                        Err(LpmError::Internal("task 2 failed".into()))
                    }
                    _ => Ok(index),
                }
            }
        });

        let error = within_ten_seconds(run_bounded_in_order(tasks, 3, panicked))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("task 0 failed"), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_task_starts_after_a_failure() {
        let built = Arc::new(AtomicUsize::new(0));
        let tasks = (0..20).map(|index| {
            built.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 3 {
                    return Err(LpmError::Internal("task 3 failed".into()));
                }
                Ok(index)
            }
        });

        let error = within_ten_seconds(run_bounded_in_order(tasks, 1, panicked))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("task 3 failed"), "{error}");
        assert_eq!(built.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failure_waits_for_the_running_tasks_to_finish() {
        let failed = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let running_task_finished = Arc::new(AtomicBool::new(false));
        let tasks = (0..2).map(|index| {
            let failed = Arc::clone(&failed);
            let release = Arc::clone(&release);
            let running_task_finished = Arc::clone(&running_task_finished);
            async move {
                if index == 1 {
                    failed.notify_one();
                    return Err(LpmError::Internal("task 1 failed".into()));
                }
                failed.notified().await;
                release.notified().await;
                running_task_finished.store(true, Ordering::SeqCst);
                Ok(())
            }
        });

        let run = run_bounded_in_order(tasks, 2, panicked);
        tokio::pin!(run);
        let returned_early = tokio::time::timeout(Duration::from_millis(300), &mut run).await;
        assert!(
            returned_early.is_err(),
            "the failure was returned while a started task was still running"
        );
        release.notify_one();
        within_ten_seconds(run).await.unwrap_err();

        assert!(running_task_finished.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_run_leaves_its_running_tasks_to_finish() {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let mut finished_tx = Some(finished_tx);
        let tasks = (0..1).map({
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            move |_| {
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                let finished_tx = finished_tx.take();
                async move {
                    started.notify_one();
                    release.notified().await;
                    if let Some(finished_tx) = finished_tx {
                        let _ = finished_tx.send(());
                    }
                    Ok::<_, LpmError>(())
                }
            }
        });

        let run = run_bounded_in_order(tasks, 1, panicked);
        tokio::select! {
            _ = run => panic!("the run finished before its task was released"),
            () = started.notified() => {}
        }
        release.notify_one();

        within_ten_seconds(finished_rx)
            .await
            .expect("dropping the run aborted its running task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panicking_task_ends_the_run_with_an_error() {
        let tasks = (0..3).map(|index| async move {
            assert_ne!(index, 1, "task 1 panics");
            Ok::<_, LpmError>(index)
        });

        let error = within_ten_seconds(run_bounded_in_order(tasks, 3, panicked))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("task panicked"), "{error}");
    }

    #[tokio::test]
    async fn no_tasks_and_a_zero_limit_still_finish() {
        let none = run_bounded_in_order(
            std::iter::empty::<std::future::Ready<Result<(), LpmError>>>(),
            4,
            panicked,
        )
        .await
        .unwrap();
        assert!(none.is_empty());

        let tasks = (0..3).map(|index| async move { Ok::<_, LpmError>(index) });
        let outputs = within_ten_seconds(run_bounded_in_order(tasks, 0, panicked))
            .await
            .unwrap();
        assert_eq!(outputs, vec![0, 1, 2]);
    }
}
