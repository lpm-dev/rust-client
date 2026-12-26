use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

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
            let mut guard = Self {
                flag,
                registrations: Vec::with_capacity(3),
            };
            for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
                guard.registrations.push(signal_hook::flag::register(
                    signal,
                    Arc::clone(&guard.flag),
                )?);
            }
            if !hangup_is_ignored() {
                guard.registrations.push(signal_hook::flag::register(
                    signal_hook::consts::SIGHUP,
                    Arc::clone(&guard.flag),
                )?);
            }
            Ok(guard)
        }
        #[cfg(not(unix))]
        {
            let listener_flag = Arc::clone(&flag);
            let listener = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    listener_flag.store(true, std::sync::atomic::Ordering::Release);
                }
            });
            Ok(Self { flag, listener })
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
