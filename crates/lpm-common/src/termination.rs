//! Who acts on Ctrl+C and the other signals that end a process.
//!
//! signal-hook and tokio never give a signal its default action back once
//! they handle it. Without this module, once the first part of LPM that
//! handled Ctrl+C was done with it, such as an install or a script run,
//! Ctrl+C would do nothing for the rest of the process.
//!
//! [`install`] puts one handler on each of these signals at startup. It runs
//! the default action whenever no part of LPM handles the signal itself, as
//! a [`HandledSignals`] says, and postpones it while a [`DeferredTermination`]
//! is held: a change that must not be cut short, such as storing a login
//! the server has just rotated. A second signal while one waits ends the
//! process at once.

/// A signal that ends a process by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// SIGINT: Ctrl+C.
    Interrupt,
    /// SIGTERM.
    Terminate,
    /// SIGHUP: the terminal closed.
    HangUp,
    /// SIGQUIT: `Ctrl+\`.
    Quit,
}

impl Signal {
    const fn slot(self) -> usize {
        self as usize
    }
}

#[cfg(unix)]
mod unix {
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    pub(super) const SIGNALS: [libc::c_int; 4] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT];

    /// How many parts of LPM handle each of [`SIGNALS`] at the moment.
    pub(super) static HANDLED: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
    /// How many changes that must not be cut short are under way.
    pub(super) static DEFERRING: AtomicUsize = AtomicUsize::new(0);
    /// The signal that arrived while one was, or 0.
    pub(super) static PENDING: AtomicI32 = AtomicI32::new(0);
    /// Which of [`SIGNALS`] LPM's handler took over at startup.
    static OWNED: [AtomicBool; 4] = [const { AtomicBool::new(false) }; 4];
    static INSTALLED: Once = Once::new();

    fn index(signal: libc::c_int) -> Option<usize> {
        SIGNALS.iter().position(|&known| known == signal)
    }

    pub(super) fn install() {
        INSTALLED.call_once(|| {
            for (slot, signal) in SIGNALS.into_iter().enumerate() {
                // A signal LPM started out ignoring, as under `nohup`, stays
                // ignored.
                if starts_ignored(signal) {
                    continue;
                }
                // SAFETY: the action only reads and writes atomics and runs
                // signal-hook's default-action emulation, which is
                // async-signal-safe.
                let registered = unsafe {
                    signal_hook::low_level::register(signal, move || on_signal(signal, slot))
                };
                match registered {
                    Ok(_) => OWNED[slot].store(true, Ordering::SeqCst),
                    Err(error) => tracing::debug!("couldn't take over signal {signal}: {error}"),
                }
            }
        });
    }

    fn starts_ignored(signal: libc::c_int) -> bool {
        let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: a null new action only reads the current one into
        // `current`, which `sigaction` fills when it returns 0.
        let read = unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) };
        // SAFETY: zero-initialised, and filled on success.
        read == 0 && unsafe { current.assume_init() }.sa_sigaction == libc::SIG_IGN
    }

    /// Runs in the signal handler: atomics and the default action only.
    fn on_signal(signal: libc::c_int, slot: usize) {
        if HANDLED[slot].load(Ordering::SeqCst) > 0 {
            return;
        }
        if DEFERRING.load(Ordering::SeqCst) > 0
            && PENDING
                .compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return;
        }
        let _ = signal_hook::low_level::emulate_default_handler(signal);
    }

    static SHUTDOWN_HELD: AtomicBool = AtomicBool::new(false);

    /// Atomics only, so a signal handler may call it.
    pub(super) fn hold_for_shutdown() {
        if !SHUTDOWN_HELD.swap(true, Ordering::SeqCst) {
            for handled in &HANDLED {
                handled.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    pub(super) fn runs_default_action(signal: libc::c_int) -> bool {
        index(signal).is_some_and(|slot| {
            OWNED[slot].load(Ordering::SeqCst) && HANDLED[slot].load(Ordering::SeqCst) == 0
        })
    }

    /// Delivers a signal that waited for the last deferred change, unless a
    /// part of LPM handles it by now.
    pub(super) fn deliver_pending() {
        let signal = PENDING.swap(0, Ordering::SeqCst);
        if signal == 0 {
            return;
        }
        let handled = index(signal).is_some_and(|slot| HANDLED[slot].load(Ordering::SeqCst) > 0);
        if !handled {
            let _ = signal_hook::low_level::emulate_default_handler(signal);
        }
    }
}

/// Takes over the signals that end a process (SIGINT, SIGTERM, SIGHUP and
/// SIGQUIT on Unix) for the rest of the process, once. Call it at startup,
/// before anything installs a handler of its own.
pub fn install() {
    #[cfg(unix)]
    unix::install();
}

/// Whether LPM's handler runs `signal`'s default action now: LPM took the
/// signal over at startup and no part of it handles the signal. Code that
/// gives a signal its own handler only while its action is the default one,
/// as a prompt that puts the terminal back first does, may take it then too.
#[cfg(unix)]
pub fn runs_default_action(signal: libc::c_int) -> bool {
    unix::runs_default_action(signal)
}

/// A shutdown that must finish is under way, as when `lpm dev` releases what
/// its session holds after its first stop signal: from now on every one of
/// these signals counts as handled for the rest of the process, so a later
/// one doesn't cut that shutdown short, as on Windows. It makes only
/// async-signal-safe calls, so a signal handler may call it.
pub fn hold_for_shutdown() {
    #[cfg(unix)]
    unix::hold_for_shutdown();
}

/// A part of LPM that handles some of the signals itself while this lives,
/// so their default action doesn't run. Take it before installing the
/// handler and drop it after removing it.
#[must_use = "the signals count as handled only while this is held"]
pub struct HandledSignals {
    #[cfg(unix)]
    slots: Vec<usize>,
}

impl HandledSignals {
    /// On platforms without these signals it does nothing.
    pub fn enter(signals: &[Signal]) -> Self {
        #[cfg(unix)]
        {
            let slots: Vec<usize> = signals.iter().map(|signal| signal.slot()).collect();
            for &slot in &slots {
                unix::HANDLED[slot].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Self { slots }
        }
        #[cfg(not(unix))]
        {
            let _ = signals;
            Self {}
        }
    }
}

impl Drop for HandledSignals {
    fn drop(&mut self) {
        #[cfg(unix)]
        for &slot in &self.slots {
            unix::HANDLED[slot].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// A change that must not be cut short while this lives: a signal whose
/// default action would end the process waits until the last one is
/// dropped, and a second one ends it at once.
#[must_use = "the change is protected only while this is held"]
pub struct DeferredTermination {
    _private: (),
}

impl DeferredTermination {
    pub fn begin() -> Self {
        #[cfg(unix)]
        unix::DEFERRING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self { _private: () }
    }
}

impl Drop for DeferredTermination {
    fn drop(&mut self) {
        #[cfg(unix)]
        if unix::DEFERRING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            unix::deliver_pending();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::atomic::Ordering;

    const SCENARIO: &str = "LPM_TERMINATION_TEST_SCENARIO";
    const TEST: &str =
        "termination::tests::signals_reach_the_default_action_only_when_nothing_holds_them";
    const WAITED: &str = "the signal waited for the deferral";

    /// Runs `scenario` of this test in a process of its own: it takes the
    /// signals over and raises them, which would change this one for good.
    fn run_scenario(scenario: &str) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(SCENARIO, scenario)
            .output()
            .unwrap()
    }

    #[test]
    fn signals_reach_the_default_action_only_when_nothing_holds_them() {
        let interrupt = signal_hook::consts::SIGINT;
        match std::env::var(SCENARIO).as_deref() {
            Err(_) => {
                let deferred = run_scenario("deferred");
                assert!(
                    String::from_utf8_lossy(&deferred.stdout).contains(WAITED),
                    "the signals ended the process before the deferral did: {deferred:?}"
                );
                assert_eq!(deferred.status.signal(), Some(interrupt), "{deferred:?}");
                let shutdown = run_scenario("shutdown");
                assert!(shutdown.status.success(), "{shutdown:?}");
            }
            Ok("deferred") => {
                install();
                {
                    let _handled = HandledSignals::enter(&[Signal::Interrupt]);
                    assert!(!runs_default_action(interrupt));
                    signal_hook::low_level::raise(interrupt).unwrap();
                }
                assert!(runs_default_action(interrupt));
                let deferred = DeferredTermination::begin();
                signal_hook::low_level::raise(interrupt).unwrap();
                assert_eq!(unix::PENDING.load(Ordering::SeqCst), interrupt);
                {
                    use std::io::Write as _;
                    let mut stdout = std::io::stdout();
                    writeln!(stdout, "{WAITED}").unwrap();
                    stdout.flush().unwrap();
                }
                // Ends this process with the signal that waited.
                drop(deferred);
                unreachable!("the deferred signal ends the process");
            }
            Ok("shutdown") => {
                install();
                hold_for_shutdown();
                for signal in unix::SIGNALS {
                    assert!(!runs_default_action(signal));
                    signal_hook::low_level::raise(signal).unwrap();
                }
            }
            Ok(other) => panic!("unknown scenario {other}"),
        }
    }

    #[test]
    fn each_signal_has_its_own_slot() {
        let signals = [
            Signal::Interrupt,
            Signal::Terminate,
            Signal::HangUp,
            Signal::Quit,
        ];
        let numbers: Vec<_> = signals
            .iter()
            .map(|signal| unix::SIGNALS[signal.slot()])
            .collect();
        assert_eq!(
            numbers,
            [
                signal_hook::consts::SIGINT,
                signal_hook::consts::SIGTERM,
                signal_hook::consts::SIGHUP,
                signal_hook::consts::SIGQUIT
            ]
        );
    }
}
