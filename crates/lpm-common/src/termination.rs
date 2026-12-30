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
    #[cfg(unix)]
    const fn slot(self) -> usize {
        self as usize
    }
}

#[cfg(unix)]
mod unix {
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    pub(super) const SIGNALS: [libc::c_int; 4] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT];

    /// How many parts of LPM handle each of [`SIGNALS`] at the moment.
    pub(super) static HANDLED: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
    /// The deferrals in one word, so that a signal handler and the last
    /// deferral to end never decide on stale halves of it: the low 32 bits
    /// count the changes that must not be cut short, the next 31 hold a
    /// signal that waits for them, and the top bit says it is being
    /// delivered.
    pub(super) static DEFERRAL: AtomicU64 = AtomicU64::new(0);
    const COUNT: u64 = 0xFFFF_FFFF;
    const PENDING_SHIFT: u32 = 32;
    const PENDING: u64 = 0x7FFF_FFFF << PENDING_SHIFT;
    const DELIVERING: u64 = 1 << 63;

    pub(super) const fn deferrals(state: u64) -> u64 {
        state & COUNT
    }

    pub(super) const fn pending(state: u64) -> libc::c_int {
        ((state & PENDING) >> PENDING_SHIFT) as libc::c_int
    }

    /// The state that records `signal` to wait for the deferrals, or `None`
    /// when the handler runs the default action: nothing defers, or a
    /// signal already waits, so this second one ends the process at once.
    pub(super) const fn recorded(state: u64, signal: libc::c_int) -> Option<u64> {
        if deferrals(state) == 0 || pending(state) != 0 {
            None
        } else {
            Some(state | ((signal as u64) << PENDING_SHIFT))
        }
    }

    /// The state once a deferral begins, or `None` while a signal that
    /// waited is being delivered: the process is ending.
    pub(super) const fn begun(state: u64) -> Option<u64> {
        if state & DELIVERING != 0 {
            None
        } else {
            Some(state + 1)
        }
    }

    /// The state once a deferral ends, with the signal that waited for the
    /// last one to deliver.
    pub(super) const fn released(state: u64) -> (u64, Option<libc::c_int>) {
        let signal = pending(state);
        if deferrals(state) == 1 && signal != 0 {
            (DELIVERING | (state & PENDING), Some(signal))
        } else {
            (state - 1, None)
        }
    }
    /// The handler LPM gave each of [`SIGNALS`] at startup, or 0 where it
    /// took none.
    static INSTALLED: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
    /// A shutdown that must finish is under way: every signal counts as
    /// handled for the rest of the process.
    static SHUTDOWN_HELD: AtomicBool = AtomicBool::new(false);
    static INSTALL: Once = Once::new();

    fn index(signal: libc::c_int) -> Option<usize> {
        SIGNALS.iter().position(|&known| known == signal)
    }

    pub(super) fn install() {
        INSTALL.call_once(|| {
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
                    Ok(_) => {
                        if let Some(handler) = current_handler(signal) {
                            INSTALLED[slot].store(handler, Ordering::SeqCst);
                        }
                    }
                    Err(error) => tracing::debug!("couldn't take over signal {signal}: {error}"),
                }
            }
        });
    }

    fn starts_ignored(signal: libc::c_int) -> bool {
        current_handler(signal) == Some(libc::SIG_IGN)
    }

    pub(super) fn current_handler(signal: libc::c_int) -> Option<libc::sighandler_t> {
        let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: a null new action only reads the current one into
        // `current`, which `sigaction` fills when it returns 0.
        let read = unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) };
        // SAFETY: zero-initialised, and filled on success.
        (read == 0).then(|| unsafe { current.assume_init() }.sa_sigaction)
    }

    fn handled(slot: usize) -> bool {
        SHUTDOWN_HELD.load(Ordering::SeqCst) || HANDLED[slot].load(Ordering::SeqCst) > 0
    }

    /// Runs in the signal handler: atomics and the default action only.
    fn on_signal(signal: libc::c_int, slot: usize) {
        if handled(slot) {
            return;
        }
        let mut state = DEFERRAL.load(Ordering::SeqCst);
        while let Some(waiting) = recorded(state, signal) {
            match DEFERRAL.compare_exchange_weak(state, waiting, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return,
                Err(now) => state = now,
            }
        }
        let _ = signal_hook::low_level::emulate_default_handler(signal);
    }

    pub(super) fn begin_deferral() {
        let mut state = DEFERRAL.load(Ordering::SeqCst);
        loop {
            match begun(state) {
                Some(next) => match DEFERRAL.compare_exchange_weak(
                    state,
                    next,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return,
                    Err(now) => state = now,
                },
                // A signal that waited is ending the process: no new change
                // starts, to be cut short.
                None => {
                    std::thread::yield_now();
                    state = DEFERRAL.load(Ordering::SeqCst);
                }
            }
        }
    }

    pub(super) fn end_deferral() {
        let mut state = DEFERRAL.load(Ordering::SeqCst);
        loop {
            let (next, deliver) = released(state);
            match DEFERRAL.compare_exchange_weak(state, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => {
                    if let Some(signal) = deliver {
                        deliver_waiting(signal);
                    }
                    return;
                }
                Err(now) => state = now,
            }
        }
    }

    /// An atomic store only, so a signal handler may call it.
    pub(super) fn hold_for_shutdown() {
        SHUTDOWN_HELD.store(true, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn shutdown_held() -> bool {
        SHUTDOWN_HELD.load(Ordering::SeqCst)
    }

    pub(super) fn runs_default_action(signal: libc::c_int, current: libc::sighandler_t) -> bool {
        index(signal).is_some_and(|slot| {
            let installed = INSTALLED[slot].load(Ordering::SeqCst);
            installed != 0 && installed == current && !handled(slot)
        })
    }

    /// Delivers a signal that waited for the last deferred change, unless a
    /// part of LPM handles it by now; new deferrals wait meanwhile.
    fn deliver_waiting(signal: libc::c_int) {
        if !index(signal).is_some_and(handled) {
            let _ = signal_hook::low_level::emulate_default_handler(signal);
        }
        // Still running: a part of LPM handles the signal by now.
        DEFERRAL.store(0, Ordering::SeqCst);
    }
}

/// Takes over the signals that end a process (SIGINT, SIGTERM, SIGHUP and
/// SIGQUIT on Unix) for the rest of the process, once. Call it at startup,
/// before anything installs a handler of its own.
pub fn install() {
    #[cfg(unix)]
    unix::install();
}

/// Whether `current`, the handler `signal` has now, is the one LPM gave it
/// at startup, and runs the default action: no part of LPM handles the
/// signal. Code that gives a signal its own handler only while its action is
/// the default one, as a prompt that puts the terminal back first does, may
/// take it then too. It makes only async-signal-safe calls.
#[cfg(unix)]
pub fn runs_default_action(signal: libc::c_int, current: libc::sighandler_t) -> bool {
    unix::runs_default_action(signal, current)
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

/// A Ctrl+C listener registered now, resolving on the first Ctrl+C from now
/// on, for a part of LPM that waits for one after it entered
/// [`HandledSignals`]: registered at once, it leaves no gap for a Ctrl+C
/// that neither it nor LPM's handler acts on, as tokio's `ctrl_c()` does
/// until it is first polled.
#[cfg(unix)]
pub fn interrupt_listener() -> impl std::future::Future<Output = std::io::Result<()>> {
    let interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt());
    async move {
        if let Ok(mut interrupt) = interrupt {
            interrupt.recv().await;
            return Ok(());
        }
        tokio::signal::ctrl_c().await
    }
}

/// On Windows, Ctrl+C keeps its own handling, so tokio's listener does.
#[cfg(not(unix))]
pub async fn interrupt_listener() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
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

/// Captures SIGINT and SIGTERM into an [`std::sync::atomic::AtomicBool`] while
/// held so synchronous transactions (such as `lpm version`) can roll back
/// cleanly and exit 130 instead of leaving an unfinished journal on disk.
pub struct InterruptCancelGuard {
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    registrations: Vec<signal_hook::SigId>,
    _handled: HandledSignals,
}

impl InterruptCancelGuard {
    pub fn enter() -> std::io::Result<Self> {
        let handled = HandledSignals::enter(&[Signal::Interrupt, Signal::Terminate]);
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(unix)]
        {
            let mut registrations = Vec::with_capacity(2);
            for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
                registrations.push(signal_hook::flag::register(
                    sig,
                    std::sync::Arc::clone(&flag),
                )?);
            }
            Ok(Self {
                flag,
                registrations,
                _handled: handled,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                flag,
                _handled: handled,
            })
        }
    }

    pub fn flag(&self) -> &std::sync::atomic::AtomicBool {
        &self.flag
    }
}

impl Drop for InterruptCancelGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

/// Whether a shutdown that must finish holds every signal, for tests.
#[cfg(any(test, feature = "test-support"))]
pub fn shutdown_held() -> bool {
    #[cfg(unix)]
    {
        unix::shutdown_held()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Whether a change that must not be cut short is under way, for tests.
#[cfg(any(test, feature = "test-support"))]
pub fn deferring() -> bool {
    #[cfg(unix)]
    {
        unix::deferrals(unix::DEFERRAL.load(std::sync::atomic::Ordering::SeqCst)) > 0
    }
    #[cfg(not(unix))]
    {
        false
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
        unix::begin_deferral();
        Self { _private: () }
    }
}

impl Drop for DeferredTermination {
    fn drop(&mut self) {
        #[cfg(unix)]
        unix::end_deferral();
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
                let ours = unix::current_handler(interrupt).unwrap();
                assert!(runs_default_action(interrupt, ours));
                assert!(
                    !runs_default_action(interrupt, libc::SIG_IGN),
                    "a handler set since isn't LPM's"
                );
                {
                    let _handled = HandledSignals::enter(&[Signal::Interrupt]);
                    assert!(!runs_default_action(interrupt, ours));
                    signal_hook::low_level::raise(interrupt).unwrap();
                }
                assert!(runs_default_action(interrupt, ours));
                let deferred = DeferredTermination::begin();
                signal_hook::low_level::raise(interrupt).unwrap();
                assert_eq!(
                    unix::pending(unix::DEFERRAL.load(Ordering::SeqCst)),
                    interrupt
                );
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
                    let ours = unix::current_handler(signal).unwrap();
                    assert!(!runs_default_action(signal, ours));
                    signal_hook::low_level::raise(signal).unwrap();
                }
            }
            Ok(other) => panic!("unknown scenario {other}"),
        }
    }

    #[test]
    fn a_signal_waits_only_while_a_deferral_is_under_way_and_no_other_waits() {
        let interrupt = signal_hook::consts::SIGINT;
        assert_eq!(unix::recorded(0, interrupt), None, "nothing defers");
        let deferring = unix::begun(0).unwrap();
        let waiting = unix::recorded(deferring, interrupt).unwrap();
        assert_eq!(unix::pending(waiting), interrupt);
        assert_eq!(
            unix::recorded(waiting, signal_hook::consts::SIGTERM),
            None,
            "a second signal ends the process at once"
        );
    }

    #[test]
    fn the_last_deferral_to_end_delivers_the_signal_and_holds_off_new_ones() {
        let interrupt = signal_hook::consts::SIGINT;
        let two = unix::begun(unix::begun(0).unwrap()).unwrap();
        let waiting = unix::recorded(two, interrupt).unwrap();

        let (one, deliver) = unix::released(waiting);
        assert_eq!((unix::deferrals(one), deliver), (1, None));
        let (delivering, deliver) = unix::released(one);
        assert_eq!(deliver, Some(interrupt));
        assert_eq!(unix::deferrals(delivering), 0);
        assert_eq!(
            unix::begun(delivering),
            None,
            "no change starts while the process ends"
        );
        assert_eq!(
            unix::recorded(delivering, interrupt),
            None,
            "a signal now ends the process"
        );

        let (idle, deliver) = unix::released(unix::begun(0).unwrap());
        assert_eq!((idle, deliver), (0, None), "without a waiting signal");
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
