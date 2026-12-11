use std::future::Future;

use lpm_common::LpmError;

/// Runs `tasks` with at most `limit` of them alive at once and returns their
/// outputs in the order the tasks came.
///
/// Tasks start in order, each as soon as any running one finishes, so a slow
/// task never holds up the ones after it. A task is built only when it
/// starts, so whatever it captures waits in `tasks` rather than in a spawned
/// future. The first task to fail ends the run with its error: no further
/// task starts and the ones still running are aborted. A task that panics
/// ends it the same way, with the error `on_panic` makes.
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
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < limit {
            let Some(task) = tasks.next() else {
                break;
            };
            let index = outputs.len();
            outputs.push(None);
            running.spawn(async move { (index, task.await) });
        }
        let Some(joined) = running.join_next().await else {
            break;
        };
        let (index, output) = joined.map_err(&on_panic)?;
        outputs[index] = Some(output?);
    }
    Ok(outputs
        .into_iter()
        .map(|output| output.expect("every started task ran to completion"))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    fn panicked(error: tokio::task::JoinError) -> LpmError {
        LpmError::Internal(format!("task panicked: {error}"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bounded_tasks_never_keep_more_than_the_limit_alive() {
        let alive = Arc::new(AtomicUsize::new(0));
        let most_alive = Arc::new(AtomicUsize::new(0));
        let built = Arc::new(AtomicUsize::new(0));
        let tasks = (0..40).map(|index| {
            built.fetch_add(1, Ordering::SeqCst);
            let alive = Arc::clone(&alive);
            let most_alive = Arc::clone(&most_alive);
            async move {
                let now = alive.fetch_add(1, Ordering::SeqCst) + 1;
                most_alive.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
                alive.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, LpmError>(index)
            }
        });

        let outputs = run_bounded_in_order(tasks, 4, panicked).await.unwrap();

        assert_eq!(outputs, (0..40).collect::<Vec<_>>());
        assert_eq!(built.load(Ordering::SeqCst), 40);
        assert_eq!(most_alive.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn outputs_follow_task_order_when_tasks_finish_out_of_order() {
        let tasks = (0..12_u64).map(|index| async move {
            tokio::time::sleep(Duration::from_millis(12 - index)).await;
            Ok::<_, LpmError>(index)
        });

        let outputs = run_bounded_in_order(tasks, 5, panicked).await.unwrap();

        assert_eq!(outputs, (0..12).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_first_task_does_not_hold_up_the_ones_after_it() {
        let finished = Arc::new(AtomicUsize::new(0));
        let all_others_finished = Arc::new(tokio::sync::Notify::new());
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

        let outputs = tokio::time::timeout(
            Duration::from_secs(10),
            run_bounded_in_order(tasks, 2, panicked),
        )
        .await
        .expect("the first task's slot blocked every later task")
        .unwrap();

        assert_eq!(outputs, (0..10).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_first_failure_is_returned_and_stops_later_tasks() {
        let built = Arc::new(AtomicUsize::new(0));
        let tasks = (0..50).map(|index| {
            built.fetch_add(1, Ordering::SeqCst);
            async move {
                if index == 3 {
                    return Err(LpmError::Internal("task 3 failed".into()));
                }
                tokio::time::sleep(Duration::from_millis(if index < 3 { 1 } else { 50 })).await;
                Ok(index)
            }
        });

        let error = run_bounded_in_order(tasks, 2, panicked).await.unwrap_err();

        assert!(error.to_string().contains("task 3 failed"), "{error}");
        assert!(
            built.load(Ordering::SeqCst) <= 5,
            "{} tasks started although task 3 failed",
            built.load(Ordering::SeqCst)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failure_aborts_the_tasks_still_running() {
        let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
        let mut held_tx = Some(held_tx);
        let tasks = (0..2).map(move |index| {
            let held = held_tx.take();
            async move {
                if index == 1 {
                    return Err(LpmError::Internal("failed".into()));
                }
                let _held = held;
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(())
            }
        });

        run_bounded_in_order(tasks, 2, panicked).await.unwrap_err();

        let released = tokio::time::timeout(Duration::from_secs(5), held_rx).await;
        assert!(
            matches!(released, Ok(Err(_))),
            "the running task kept going after the failure"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panicking_task_ends_the_run_with_an_error() {
        let tasks = (0..3).map(|index| async move {
            assert_ne!(index, 1, "task 1 panics");
            Ok::<_, LpmError>(index)
        });

        let error = run_bounded_in_order(tasks, 3, panicked).await.unwrap_err();

        assert!(error.to_string().contains("task panicked"), "{error}");
    }
}
