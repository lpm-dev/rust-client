use std::future::Future;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, Ordering};

tokio::task_local! {
    static CANCELLED: Arc<AtomicBool>;
}

pub fn cancellation_flag() -> Arc<AtomicBool> {
    CANCELLED.try_with(Arc::clone).unwrap_or_default()
}

pub(super) fn capture_flag() -> Option<Arc<AtomicBool>> {
    CANCELLED.try_with(Arc::clone).ok()
}

pub(super) async fn with_flag<F: Future>(flag: Arc<AtomicBool>, future: F) -> F::Output {
    CANCELLED.scope(flag, future).await
}

pub(super) struct SignalCancellation {
    flag: Arc<AtomicBool>,
    #[cfg(unix)]
    exit_code: Arc<AtomicI32>,
    #[cfg(unix)]
    registrations: Vec<signal_hook::SigId>,
    #[cfg(not(unix))]
    listener: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
pub(super) fn hangup_is_ignored() -> bool {
    let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: a null new action reads the current SIGHUP disposition without modifying it.
    let read = unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), current.as_mut_ptr()) };
    // SAFETY: `current` was zero-initialized and populated by `sigaction` on success.
    read == 0 && unsafe { current.assume_init() }.sa_sigaction == libc::SIG_IGN
}

#[cfg(unix)]
fn record_signal_cancellation(flag: &AtomicBool, exit_code: &AtomicI32, signal: libc::c_int) {
    // Store the signal's exit code BEFORE setting `flag` (both Release) so any
    // reader observing `flag == true` with Acquire is guaranteed to observe the
    // exact triggering signal exit code instead of falling back to 130.
    let _ = exit_code.compare_exchange(0, 128 + signal, Ordering::Release, Ordering::Acquire);
    flag.store(true, Ordering::Release);
}

#[cfg(unix)]
fn register_signal_callback(
    signal: libc::c_int,
    flag: &Arc<AtomicBool>,
    exit_code: &Arc<AtomicI32>,
) -> std::io::Result<signal_hook::SigId> {
    let flag = Arc::clone(flag);
    let exit_code = Arc::clone(exit_code);
    // SAFETY: the callback performs only async-signal-safe atomic operations.
    unsafe {
        signal_hook::low_level::register(signal, move || {
            record_signal_cancellation(&flag, &exit_code, signal);
        })
    }
}

impl SignalCancellation {
    #[cfg_attr(
        not(unix),
        expect(
            clippy::unnecessary_wraps,
            reason = "Unix registers the signal handlers, which can fail"
        )
    )]
    pub(super) fn new() -> std::io::Result<Self> {
        let flag = Arc::new(AtomicBool::new(false));
        #[cfg(unix)]
        {
            let exit_code = Arc::new(AtomicI32::new(0));
            let mut guard = Self {
                flag,
                exit_code,
                registrations: Vec::with_capacity(3),
            };
            guard.registrations.push(register_signal_callback(
                signal_hook::consts::SIGINT,
                &guard.flag,
                &guard.exit_code,
            )?);
            guard.registrations.push(register_signal_callback(
                signal_hook::consts::SIGTERM,
                &guard.flag,
                &guard.exit_code,
            )?);
            if !hangup_is_ignored() {
                guard.registrations.push(register_signal_callback(
                    signal_hook::consts::SIGHUP,
                    &guard.flag,
                    &guard.exit_code,
                )?);
            }
            Ok(guard)
        }
        #[cfg(not(unix))]
        {
            let listener_flag = Arc::clone(&flag);
            let listener = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    listener_flag.store(true, Ordering::Release);
                }
            });
            Ok(Self { flag, listener })
        }
    }

    pub(super) fn cancelled_exit_code(&self) -> Option<i32> {
        #[cfg(unix)]
        {
            let flagged = self.flag.load(Ordering::Acquire);
            let code = self.exit_code.load(Ordering::Acquire);
            if code > 0 {
                return Some(code);
            }
            flagged.then_some(130)
        }
        #[cfg(not(unix))]
        {
            self.flag.load(Ordering::Acquire).then_some(130)
        }
    }

    pub(super) async fn scope<F: Future>(&self, future: F) -> F::Output {
        CANCELLED.scope(Arc::clone(&self.flag), future).await
    }
}

impl Drop for SignalCancellation {
    fn drop(&mut self) {
        #[cfg(unix)]
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
        #[cfg(not(unix))]
        self.listener.abort();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn single_callback_records_exit_code_before_setting_flag_and_preserves_first_signal() {
        let flag = AtomicBool::new(false);
        let exit_code = AtomicI32::new(0);

        record_signal_cancellation(&flag, &exit_code, libc::SIGTERM);
        assert!(flag.load(Ordering::Acquire));
        assert_eq!(exit_code.load(Ordering::Acquire), 128 + libc::SIGTERM);

        // A later SIGINT must not overwrite the triggering SIGTERM exit code.
        record_signal_cancellation(&flag, &exit_code, libc::SIGINT);
        assert_eq!(exit_code.load(Ordering::Acquire), 128 + libc::SIGTERM);
    }
}
