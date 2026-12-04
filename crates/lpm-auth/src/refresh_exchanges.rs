//! Silent refreshes between asking the Registry for a new session and
//! storing it, so that the process can wait for them before it exits.
//!
//! The Registry spends the stored refresh token once it answers, so a
//! process that exits while the answer is on its way, or before it stores
//! it, logs the user out.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use lpm_common::LpmError;

/// How long a silent refresh's exchange with the Registry may take.
pub(crate) const REFRESH_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`finish_session_refreshes_before_exit`] waits: the exchange's
/// own limit, and time to store what it got.
pub const SESSION_REFRESH_EXIT_WAIT: Duration =
    REFRESH_EXCHANGE_TIMEOUT.saturating_add(Duration::from_secs(5));

/// What became of the silent refreshes in flight as the process exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRefreshesAtExit {
    /// None was in flight.
    Idle,
    /// Each one in flight stored the session the Registry rotated to.
    Finished,
    /// One ended without storing a new session, as when the Registry
    /// refused it, its answer never came, or storing it failed: the stored
    /// login may no longer work.
    NotStored,
    /// One was still in flight when the wait ran out.
    StillRunning,
}

pub(crate) struct RefreshExchanges {
    state: Mutex<ExchangesState>,
    finished: Condvar,
}

struct ExchangesState {
    in_flight: usize,
    /// The process is exiting, so no new exchange may start.
    closed: bool,
    /// An exchange ended without storing its session while the process
    /// was exiting, when no caller may be left to report it.
    not_stored_while_closed: bool,
}

/// One exchange in flight, until it is dropped: [`Self::stored`] once the
/// session it got is stored, or as it is, when it ends any other way.
#[must_use = "the exchange counts as in flight only while this is held"]
pub(crate) struct ExchangeInFlight<'a> {
    exchanges: &'a RefreshExchanges,
    stored: bool,
}

impl ExchangeInFlight<'_> {
    /// The exchange stored the session the Registry rotated to.
    pub(crate) fn stored(mut self) {
        self.stored = true;
    }
}

impl RefreshExchanges {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(ExchangesState {
                in_flight: 0,
                closed: false,
                not_stored_while_closed: false,
            }),
            finished: Condvar::new(),
        }
    }

    /// Counts an exchange as in flight, or refuses it once the process is
    /// exiting: it could be cut short after the Registry spent the token.
    pub(crate) fn begin(&self) -> Result<ExchangeInFlight<'_>, LpmError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(LpmError::Network(
                "LPM is exiting, so it didn't refresh the login session".into(),
            ));
        }
        state.in_flight += 1;
        Ok(ExchangeInFlight {
            exchanges: self,
            stored: false,
        })
    }

    /// Stops new exchanges and waits, for at most `limit` from the call,
    /// until those in flight finish, calling `on_wait` first when there are
    /// any.
    pub(crate) fn finish_before_exit(
        &self,
        limit: Duration,
        on_wait: impl FnOnce(),
    ) -> SessionRefreshesAtExit {
        let deadline = Instant::now().checked_add(limit);
        let in_flight = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.in_flight
        };
        if in_flight == 0 {
            return SessionRefreshesAtExit::Idle;
        }
        on_wait();
        outside_the_runtime_workers(|| self.wait_until_finished(deadline))
    }

    fn wait_until_finished(&self, deadline: Option<Instant>) -> SessionRefreshesAtExit {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.in_flight > 0 {
            state = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return SessionRefreshesAtExit::StillRunning;
                    }
                    self.finished
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .finished
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
        if state.not_stored_while_closed {
            SessionRefreshesAtExit::NotStored
        } else {
            SessionRefreshesAtExit::Finished
        }
    }
}

/// Runs `wait` so that it doesn't hold up the tasks of the multi-thread
/// runtime it may be called on: the refreshes it waits for run there.
fn outside_the_runtime_workers<T>(wait: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

impl Drop for ExchangeInFlight<'_> {
    fn drop(&mut self) {
        let mut state = self
            .exchanges
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight -= 1;
        if state.closed && !self.stored {
            state.not_stored_while_closed = true;
        }
        if state.in_flight == 0 {
            self.exchanges.finished.notify_all();
        }
    }
}

pub(crate) static SESSION_REFRESHES: RefreshExchanges = RefreshExchanges::new();

/// Stops new silent refreshes and waits, for at most `limit`, until those
/// already talking to the Registry have stored the session it rotated to.
/// `on_wait` runs first when there are any, to say why the process hasn't
/// exited yet; its own time counts toward `limit`.
///
/// Call it as the process exits, while the runtime that started the
/// refreshes still runs them. On a multi-thread runtime's worker it steps
/// aside for the runtime's other tasks while it waits. A refresh on a
/// runtime nothing drives meanwhile, such as a current-thread runtime whose
/// `block_on` has returned but which hasn't been dropped, can't finish, and
/// the wait runs to `limit`.
pub fn finish_session_refreshes_before_exit(
    limit: Duration,
    on_wait: impl FnOnce(),
) -> SessionRefreshesAtExit {
    SESSION_REFRESHES.finish_before_exit(limit, on_wait)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn exiting_without_a_refresh_in_flight_neither_waits_nor_says_so() {
        let exchanges = RefreshExchanges::new();
        drop(exchanges.begin().expect("an exchange starts"));
        let said = AtomicBool::new(false);
        assert_eq!(
            exchanges.finish_before_exit(Duration::from_secs(5), || said
                .store(true, Ordering::SeqCst)),
            SessionRefreshesAtExit::Idle
        );
        assert!(!said.load(Ordering::SeqCst));
    }

    #[test]
    fn exiting_waits_until_the_refresh_in_flight_finishes() {
        let exchanges = Arc::new(RefreshExchanges::new());
        let finished = Arc::new(AtomicBool::new(false));
        let (started, wait_for_start) = std::sync::mpsc::channel();
        let refresh = {
            let exchanges = Arc::clone(&exchanges);
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                let exchange = exchanges.begin().expect("an exchange starts");
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                finished.store(true, Ordering::SeqCst);
                exchange.stored();
            })
        };
        wait_for_start.recv().unwrap();

        let said = AtomicBool::new(false);
        assert_eq!(
            exchanges.finish_before_exit(Duration::from_secs(5), || said
                .store(true, Ordering::SeqCst)),
            SessionRefreshesAtExit::Finished
        );
        assert!(said.load(Ordering::SeqCst));
        assert!(finished.load(Ordering::SeqCst));
        refresh.join().unwrap();
    }

    #[test]
    fn exiting_stops_waiting_for_a_refresh_that_outlasts_the_limit() {
        let exchanges = RefreshExchanges::new();
        let exchange = exchanges.begin().expect("an exchange starts");
        let started = Instant::now();
        assert_eq!(
            exchanges.finish_before_exit(Duration::from_millis(100), || {}),
            SessionRefreshesAtExit::StillRunning
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        drop(exchange);
    }

    #[test]
    fn exiting_reports_a_refresh_that_ended_without_storing_its_session() {
        let exchanges = Arc::new(RefreshExchanges::new());
        drop(exchanges.begin().expect("an exchange ends before the exit"));
        let (started, wait_for_start) = std::sync::mpsc::channel();
        let refresh = {
            let exchanges = Arc::clone(&exchanges);
            std::thread::spawn(move || {
                let exchange = exchanges.begin().expect("an exchange starts");
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                drop(exchange);
            })
        };
        wait_for_start.recv().unwrap();

        assert_eq!(
            exchanges.finish_before_exit(Duration::from_secs(5), || {}),
            SessionRefreshesAtExit::NotStored
        );
        refresh.join().unwrap();
    }

    #[test]
    fn the_exit_wait_counts_the_time_its_notice_takes() {
        let exchanges = RefreshExchanges::new();
        let exchange = exchanges.begin().expect("an exchange starts");
        let started = Instant::now();
        assert_eq!(
            exchanges.finish_before_exit(Duration::from_millis(200), || {
                std::thread::sleep(Duration::from_millis(300));
            }),
            SessionRefreshesAtExit::StillRunning
        );
        assert!(
            started.elapsed() < Duration::from_millis(480),
            "{:?}",
            started.elapsed()
        );
        drop(exchange);
    }

    #[test]
    fn an_exit_wait_without_a_limit_waits_until_the_refresh_finishes() {
        let exchanges = Arc::new(RefreshExchanges::new());
        let exchange_started = {
            let exchanges = Arc::clone(&exchanges);
            let (started, wait_for_start) = std::sync::mpsc::channel();
            let refresh = std::thread::spawn(move || {
                let exchange = exchanges.begin().expect("an exchange starts");
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(100));
                exchange.stored();
            });
            wait_for_start.recv().unwrap();
            refresh
        };
        assert_eq!(
            exchanges.finish_before_exit(Duration::MAX, || {}),
            SessionRefreshesAtExit::Finished
        );
        exchange_started.join().unwrap();
    }

    #[test]
    fn no_refresh_starts_once_the_process_is_exiting() {
        let exchanges = RefreshExchanges::new();
        exchanges.finish_before_exit(Duration::ZERO, || {});
        assert!(matches!(exchanges.begin(), Err(LpmError::Network(_))));
    }
}
