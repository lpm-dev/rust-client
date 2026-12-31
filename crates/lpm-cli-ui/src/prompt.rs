//! Shared prompt helpers for interactive CLI commands.
//!
//! Lifted from `commands::add` so both the add command
//! and `upgrade.rs` (and any future interactive command) share the same
//! Ctrl+C / cancellation handling.

use lpm_common::LpmError;

/// Sanitizes externally controlled text before handing it to an interactive TUI.
pub fn untrusted(text: impl std::fmt::Display) -> String {
    lpm_common::sanitize_terminal_inline(&text.to_string()).into_owned()
}

/// Bounded visible row count for interactive `cliclack` select/multiselect menus.
///
/// Reserves headroom for the prompt header/footer so menus stay inside the
/// current terminal viewport without overflowing off-screen.
pub fn menu_max_rows() -> usize {
    menu_max_rows_for_height(console::Term::stderr().size().0)
}

fn menu_max_rows_for_height(rows: u16) -> usize {
    usize::from(rows).saturating_sub(6).clamp(5, 25)
}

/// Run an interactive prompt closure while guarding terminal mode restoration
/// across panics and terminating Unix signals (`SIGTERM`, `SIGHUP`, `SIGINT`).
///
/// Short-circuits with `io::ErrorKind::Interrupted` if a guarded signal
/// arrived while arming the guard or during prompt execution before returning.
pub fn run_guarded<T>(f: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    let guard = PromptTerminalGuard::enter();
    if guard.was_interrupted() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "prompt interrupted by signal",
        ));
    }
    let result = f();
    if guard.was_interrupted() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "prompt interrupted by signal",
        ));
    }
    result
}

/// RAII guard that snapshots terminal attributes on entry and restores cooked
/// mode and cursor visibility on drop or terminating Unix signals.
///
/// Intentionally `!Send` so the guard can never be moved off the thread whose
/// `pthread_t` was registered for signal forwarding.
pub struct PromptTerminalGuard {
    #[cfg(unix)]
    _inner: Option<unix_guard::ArmedPromptGuard>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl PromptTerminalGuard {
    /// Snapshot stdin terminal settings and arm signal-safe restoration on Unix.
    pub fn enter() -> Self {
        #[cfg(unix)]
        {
            Self {
                _inner: unix_guard::ArmedPromptGuard::enter(),
                _not_send: std::marker::PhantomData,
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                _not_send: std::marker::PhantomData,
            }
        }
    }

    /// Returns `true` if a guarded signal already fired since this guard armed
    /// (for example, between arming and entering interactive raw mode).
    pub fn was_interrupted(&self) -> bool {
        #[cfg(unix)]
        {
            self._inner.is_some() && unix_guard::is_interrupted()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

#[cfg(unix)]
mod unix_guard {
    use std::cell::UnsafeCell;
    use std::io::IsTerminal;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};

    const CURSOR_SHOW_NEWLINE: &[u8] = b"\x1b[?25h\n";
    const GUARD_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT];
    const WRITE_BUDGET_MS: i64 = 200;

    const IDLE: u8 = 0;
    const SAVING: u8 = 1;
    const ARMED: u8 = 2;
    const ENDING: u8 = 3;

    static GUARD_STATE: AtomicU8 = AtomicU8::new(IDLE);
    static ACTIVE_HANDLERS: AtomicUsize = AtomicUsize::new(0);
    static TERMINAL_RESTORED: AtomicBool = AtomicBool::new(false);
    static RESTORE_OUTPUT_FD: AtomicI32 = AtomicI32::new(-1);
    static RESTORE_OUTPUT_NONBLOCKING: AtomicBool = AtomicBool::new(false);
    static PROMPT_THREAD_VALID: AtomicBool = AtomicBool::new(false);
    static LAST_SIGNAL_EXIT_CODE: AtomicI32 = AtomicI32::new(0);
    static CHAIN_PREVIOUS: [AtomicBool; GUARD_SIGNALS.len()] =
        [const { AtomicBool::new(false) }; GUARD_SIGNALS.len()];
    static CHAIN_DISPATCHED: [AtomicBool; GUARD_SIGNALS.len()] =
        [const { AtomicBool::new(false) }; GUARD_SIGNALS.len()];
    static FORWARDED_SIGNAL: [AtomicBool; GUARD_SIGNALS.len()] =
        [const { AtomicBool::new(false) }; GUARD_SIGNALS.len()];

    struct SavedTermios(UnsafeCell<MaybeUninit<libc::termios>>);

    // SAFETY: `GUARD_STATE` + `ACTIVE_HANDLERS` synchronize writes during
    // `SAVING` strictly before handlers are installed and before teardown
    // transitions back to `IDLE`.
    unsafe impl Sync for SavedTermios {}

    struct SavedActions(UnsafeCell<[MaybeUninit<libc::sigaction>; GUARD_SIGNALS.len()]>);

    // SAFETY: written while `GUARD_STATE == SAVING` before handlers are
    // installed and read only while `ACTIVE_HANDLERS > 0` before `Drop`
    // transitions back to `IDLE`.
    unsafe impl Sync for SavedActions {}

    struct SavedThread(UnsafeCell<MaybeUninit<libc::pthread_t>>);

    // SAFETY: written while `GUARD_STATE == SAVING` before handlers are
    // installed and read only while `ACTIVE_HANDLERS > 0` before `Drop`
    // transitions back to `IDLE`.
    unsafe impl Sync for SavedThread {}

    static SAVED_TERMIOS: SavedTermios = SavedTermios(UnsafeCell::new(MaybeUninit::uninit()));
    static SAVED_ACTIONS: SavedActions = SavedActions(UnsafeCell::new([
        MaybeUninit::uninit(),
        MaybeUninit::uninit(),
        MaybeUninit::uninit(),
    ]));
    static PROMPT_THREAD: SavedThread = SavedThread(UnsafeCell::new(MaybeUninit::uninit()));
    static HANDLER: extern "C" fn(libc::c_int) = restore_terminal_and_reraise;

    struct ActiveHandlerGuard;

    impl Drop for ActiveHandlerGuard {
        fn drop(&mut self) {
            ACTIVE_HANDLERS.fetch_sub(1, Ordering::Release);
        }
    }

    pub(super) fn take_interrupted_signal_exit_code() -> Option<i32> {
        let code = LAST_SIGNAL_EXIT_CODE.swap(0, Ordering::AcqRel);
        (code > 0).then_some(code)
    }

    pub(super) fn is_interrupted() -> bool {
        LAST_SIGNAL_EXIT_CODE.load(Ordering::Acquire) > 0
            || GUARD_STATE.load(Ordering::Acquire) == ENDING
            || TERMINAL_RESTORED.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn set_last_signal_exit_code_for_test(code: i32) {
        LAST_SIGNAL_EXIT_CODE.store(code, Ordering::Release);
    }

    pub(super) fn resolve_restore_output_fd(
        stderr_is_tty: bool,
        stdout_is_tty: bool,
    ) -> libc::c_int {
        if stderr_is_tty {
            libc::STDERR_FILENO
        } else if stdout_is_tty {
            libc::STDOUT_FILENO
        } else {
            -1
        }
    }

    fn nonblocking_twin(output: libc::c_int) -> Option<OwnedFd> {
        if output < 0 {
            return None;
        }
        let mut path = [0 as libc::c_char; 256];
        // SAFETY: `path` is valid for writes of its full length.
        if unsafe { libc::ttyname_r(output, path.as_mut_ptr(), path.len()) } != 0 {
            return None;
        }
        // SAFETY: `ttyname_r` NUL-terminated `path` on zero return.
        let twin = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        // SAFETY: newly opened owned file descriptor on non-negative return.
        (twin >= 0).then(|| unsafe { OwnedFd::from_raw_fd(twin) })
    }

    struct BlockedSignals(libc::sigset_t);

    impl BlockedSignals {
        fn block() -> Self {
            let handled = guarded_signal_set();
            // SAFETY: an all-zero sigset_t is overwritten by `pthread_sigmask`.
            let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: both sets are valid pointers for `pthread_sigmask`.
            unsafe {
                libc::pthread_sigmask(libc::SIG_BLOCK, &raw const handled, &raw mut previous)
            };
            Self(previous)
        }
    }

    impl Drop for BlockedSignals {
        fn drop(&mut self) {
            // SAFETY: restores the thread's prior signal mask.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &raw const self.0, std::ptr::null_mut())
            };
        }
    }

    pub(super) struct ArmedPromptGuard {
        original: libc::termios,
        replaced: [Option<libc::sigaction>; GUARD_SIGNALS.len()],
        _twin: Option<OwnedFd>,
    }

    impl ArmedPromptGuard {
        pub(super) fn enter() -> Option<Self> {
            let mut original = MaybeUninit::<libc::termios>::uninit();
            // SAFETY: `STDIN_FILENO` is an open descriptor when attached to a TTY,
            // and `tcgetattr` initializes `original` on zero return.
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: `tcgetattr` returned 0, so `original` is initialized.
            let original = unsafe { original.assume_init() };

            if GUARD_STATE
                .compare_exchange(IDLE, SAVING, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return None;
            }

            let _blocked = BlockedSignals::block();
            // Wait for any delayed handler dispatched before a previous guard's
            // teardown to finish before overwriting the shared `UnsafeCell`s.
            while ACTIVE_HANDLERS.load(Ordering::SeqCst) != 0 {
                std::hint::spin_loop();
            }
            // SAFETY: only the thread holding `SAVING` with `ACTIVE_HANDLERS == 0`
            // writes these statics before any handler is installed.
            unsafe {
                (*SAVED_TERMIOS.0.get()).write(original);
                (*PROMPT_THREAD.0.get()).write(libc::pthread_self());
            }
            PROMPT_THREAD_VALID.store(true, Ordering::SeqCst);
            TERMINAL_RESTORED.store(false, Ordering::SeqCst);
            LAST_SIGNAL_EXIT_CODE.store(0, Ordering::SeqCst);

            let output_fd = resolve_restore_output_fd(
                std::io::stderr().is_terminal(),
                std::io::stdout().is_terminal(),
            );
            let twin = nonblocking_twin(output_fd);
            let (handler_fd, handler_nonblocking) = match &twin {
                Some(fd) => (fd.as_raw_fd(), true),
                None if output_fd >= 0 => (output_fd, false),
                None => (-1, false),
            };
            RESTORE_OUTPUT_FD.store(handler_fd, Ordering::SeqCst);
            RESTORE_OUTPUT_NONBLOCKING.store(handler_nonblocking, Ordering::SeqCst);

            let mut to_install = [None; GUARD_SIGNALS.len()];
            for (slot, (install_slot, signal)) in
                to_install.iter_mut().zip(GUARD_SIGNALS).enumerate()
            {
                CHAIN_PREVIOUS[slot].store(false, Ordering::SeqCst);
                CHAIN_DISPATCHED[slot].store(false, Ordering::SeqCst);
                FORWARDED_SIGNAL[slot].store(false, Ordering::SeqCst);
                let Some(previous) = current_action(signal) else {
                    continue;
                };
                if previous.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let runs_default = previous.sa_sigaction == libc::SIG_DFL
                    || lpm_common::termination::runs_default_action(signal, previous.sa_sigaction);
                // SAFETY: `GUARD_STATE == SAVING` and `HANDLER` is not installed yet.
                unsafe {
                    (*SAVED_ACTIONS.0.get())[slot].write(previous);
                }
                CHAIN_PREVIOUS[slot].store(!runs_default, Ordering::SeqCst);
                *install_slot = Some(previous);
            }

            // Transition to `ARMED` BEFORE installing handlers so no signal
            // delivered on another thread can ever observe `SAVING` or
            // partially initialized statics.
            GUARD_STATE.store(ARMED, Ordering::SeqCst);

            // Install without `SA_RESTART` so blocking prompt reads return
            // `EINTR` immediately when a chained cancellation handler fires.
            // SAFETY: an all-zero `sigaction` is valid for setting fields.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = HANDLER as libc::sighandler_t;
            action.sa_flags = 0;
            action.sa_mask = guarded_signal_set();

            let mut replaced = [None; GUARD_SIGNALS.len()];
            for ((replaced_slot, previous), signal) in
                replaced.iter_mut().zip(to_install).zip(GUARD_SIGNALS)
            {
                let Some(previous) = previous else {
                    continue;
                };
                // SAFETY: `action` installs an async-signal-safe handler.
                if unsafe { libc::sigaction(signal, &raw const action, std::ptr::null_mut()) } == 0
                {
                    *replaced_slot = Some(previous);
                }
            }

            Some(Self {
                original,
                replaced,
                _twin: twin,
            })
        }
    }

    impl Drop for ArmedPromptGuard {
        fn drop(&mut self) {
            let _blocked = BlockedSignals::block();
            // Restore termios (and cursor on panic) BEFORE releasing signal
            // ownership so a signal arriving mid-teardown cannot observe raw mode.
            let current_state = GUARD_STATE.load(Ordering::SeqCst);
            if (current_state == ARMED
                || (current_state == ENDING && TERMINAL_RESTORED.load(Ordering::SeqCst)))
                && terminal_is_ours()
            {
                // SAFETY: `STDIN_FILENO` was snapshotted into `self.original`.
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const self.original);
                }
                if std::thread::panicking() {
                    write_all_nonblocking(
                        RESTORE_OUTPUT_FD.load(Ordering::SeqCst),
                        RESTORE_OUTPUT_NONBLOCKING.load(Ordering::SeqCst),
                        CURSOR_SHOW_NEWLINE,
                    );
                }
            }

            // Step 1: restore saved signal dispositions FIRST (while signals
            // are blocked on this thread) so no new thread can enter `HANDLER`.
            for (previous, signal) in self.replaced.iter().zip(GUARD_SIGNALS) {
                give_back(signal, previous.as_ref(), HANDLER);
            }

            // Step 2: wait for all in-flight signal handlers to finish before
            // clearing shared statics or transitioning `GUARD_STATE` back to
            // `IDLE`, guaranteeing zero `UnsafeCell` races and keeping this
            // `pthread_t` valid while a handler might call `pthread_kill`.
            while ACTIVE_HANDLERS.load(Ordering::Acquire) != 0 {
                std::hint::spin_loop();
                std::thread::yield_now();
            }

            // Step 3: with zero handlers running, restore exact original
            // `sa_flags` (e.g. `SA_RESTART`) for any chained handler we
            // temporarily modified, and perform an idempotent termios restore.
            for (slot, (previous, signal)) in self.replaced.iter().zip(GUARD_SIGNALS).enumerate() {
                if CHAIN_DISPATCHED[slot].swap(false, Ordering::SeqCst)
                    && let Some(previous) = previous
                {
                    // SAFETY: `previous` was captured via `sigaction`.
                    unsafe {
                        libc::sigaction(signal, previous, std::ptr::null_mut());
                    }
                }
            }
            if terminal_is_ours() {
                // SAFETY: `STDIN_FILENO` was snapshotted into `self.original`.
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const self.original);
                }
            }

            PROMPT_THREAD_VALID.store(false, Ordering::SeqCst);
            RESTORE_OUTPUT_FD.store(-1, Ordering::SeqCst);
            RESTORE_OUTPUT_NONBLOCKING.store(false, Ordering::SeqCst);
            TERMINAL_RESTORED.store(false, Ordering::SeqCst);
            GUARD_STATE.store(IDLE, Ordering::SeqCst);
        }
    }

    fn signal_slot(signal: libc::c_int) -> Option<usize> {
        GUARD_SIGNALS.iter().position(|&s| s == signal)
    }

    fn guarded_signal_set() -> libc::sigset_t {
        // SAFETY: `sigemptyset` and `sigaddset` initialize and mutate `set`.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            for signal in GUARD_SIGNALS {
                libc::sigaddset(&raw mut set, signal);
            }
            set
        }
    }

    fn terminal_is_ours() -> bool {
        // SAFETY: async-signal-safe POSIX functions taking no pointers.
        let foreground = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
        // SAFETY: as above.
        foreground < 0 || foreground == unsafe { libc::getpgrp() }
    }

    fn current_action(signal: libc::c_int) -> Option<libc::sigaction> {
        let mut current = MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: passing null new action reads the current disposition.
        (unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) } == 0)
            // SAFETY: initialized on 0 return.
            .then(|| unsafe { current.assume_init() })
    }

    fn give_back(
        signal: libc::c_int,
        previous: Option<&libc::sigaction>,
        handler: extern "C" fn(libc::c_int),
    ) {
        if let Some(previous) = previous
            && current_action(signal)
                .is_some_and(|current| current.sa_sigaction == handler as libc::sighandler_t)
        {
            // SAFETY: `previous` was previously returned by `sigaction`.
            unsafe { libc::sigaction(signal, previous, std::ptr::null_mut()) };
        }
    }

    #[allow(
        clippy::useless_conversion,
        reason = "timespec fields are i64 on 64-bit targets and narrower on others"
    )]
    fn now_ms() -> i64 {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_gettime` is async-signal-safe.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
        i64::from(now.tv_sec) * 1000 + i64::from(now.tv_nsec) / 1_000_000
    }

    pub(super) fn write_all_nonblocking(fd: libc::c_int, nonblocking: bool, mut bytes: &[u8]) {
        if fd < 0 || bytes.is_empty() {
            return;
        }
        if !nonblocking {
            // Inherited TTY fallback when reopening by `ttyname_r` failed:
            // guard with a non-blocking `poll(POLLOUT, 0)` so a full output
            // queue never blocks the signal handler.
            let mut writable = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: `poll` is async-signal-safe and `writable` is valid.
            let ready = unsafe { libc::poll(&raw mut writable, 1, 0) };
            if ready > 0
                && (writable.revents & libc::POLLOUT) != 0
                && (writable.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0
            {
                // SAFETY: `libc::write` is async-signal-safe and `bytes` is valid.
                let _ = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            }
            return;
        }

        let deadline = now_ms() + WRITE_BUDGET_MS;
        while !bytes.is_empty() {
            // Attempt non-blocking `write` BEFORE `poll` for macOS `/dev/tty`
            // compatibility (where `poll()` can report `POLLNVAL`).
            // SAFETY: `fd` was opened with `O_NONBLOCK` and `libc::write` is async-signal-safe.
            let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if written > 0 {
                bytes = &bytes[written as usize..];
                continue;
            }
            if written == 0 {
                break;
            }
            let err = errno::errno().0;
            if err == libc::EINTR {
                continue;
            }
            if err != libc::EAGAIN && err != libc::EWOULDBLOCK {
                break;
            }
            let left = deadline - now_ms();
            if left <= 0 {
                break;
            }
            let mut writable = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let timeout = libc::c_int::try_from(left).unwrap_or(libc::c_int::MAX);
            // SAFETY: `poll` is async-signal-safe and `writable` is valid.
            match unsafe { libc::poll(&raw mut writable, 1, timeout) } {
                0 => break,
                rc if rc < 0 => {
                    if errno::errno().0 == libc::EINTR {
                        continue;
                    }
                    break;
                }
                _ => {}
            }
            if (writable.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                break;
            }
            if (writable.revents & libc::POLLNVAL) != 0 {
                let step = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                // SAFETY: `nanosleep` is async-signal-safe.
                unsafe { libc::nanosleep(&raw const step, std::ptr::null_mut()) };
            }
        }
    }

    extern "C" fn restore_terminal_and_reraise(signal: libc::c_int) {
        let saved_errno = errno::errno();
        ACTIVE_HANDLERS.fetch_add(1, Ordering::SeqCst);
        let _active_guard = ActiveHandlerGuard;

        let Some(current) = current_action(signal) else {
            errno::set_errno(saved_errno);
            return;
        };
        if current.sa_sigaction != HANDLER as libc::sighandler_t
            && current.sa_sigaction != libc::SIG_DFL
        {
            // Teardown (`give_back`) may have already restored either LPM's
            // default-action handler or the saved previous handled disposition:
            // re-raise so the restored handler observes the signal. Still
            // refuse to re-raise into an unknown outer handler that replaced
            // `HANDLER` while armed, which would otherwise loop indefinitely.
            let should_reraise = if current.sa_sigaction == libc::SIG_IGN {
                false
            } else if lpm_common::termination::runs_default_action(signal, current.sa_sigaction) {
                true
            } else {
                signal_slot(signal).is_some_and(|idx| {
                    matches!(GUARD_STATE.load(Ordering::SeqCst), ARMED | ENDING)
                        && CHAIN_PREVIOUS[idx].load(Ordering::SeqCst)
                        && {
                            // SAFETY: `SAVED_ACTIONS[idx]` was written before `ARMED`,
                            // and `ACTIVE_HANDLERS > 0` blocks teardown from leaving
                            // the guarded state or the next `enter()` from overwriting it.
                            let saved = unsafe { (*SAVED_ACTIONS.0.get())[idx].assume_init_ref() };
                            saved.sa_sigaction == current.sa_sigaction
                                && !CHAIN_DISPATCHED[idx].swap(true, Ordering::SeqCst)
                        }
                })
            };
            if should_reraise {
                // SAFETY: `raise` is async-signal-safe.
                unsafe { libc::raise(signal) };
            }
            errno::set_errno(saved_errno);
            return;
        }
        let slot = signal_slot(signal);
        let chain = slot.is_some_and(|idx| CHAIN_PREVIOUS[idx].load(Ordering::SeqCst));
        match GUARD_STATE.swap(ENDING, Ordering::SeqCst) {
            ARMED => {
                if terminal_is_ours() {
                    // SAFETY: `ARMED` guarantees `SAVED_TERMIOS` was initialized
                    // and `ACTIVE_HANDLERS > 0` blocks teardown until we exit.
                    let original = unsafe { (*SAVED_TERMIOS.0.get()).assume_init_ref() };
                    // SAFETY: `tcsetattr` is async-signal-safe.
                    unsafe {
                        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original);
                    }
                    write_all_nonblocking(
                        RESTORE_OUTPUT_FD.load(Ordering::SeqCst),
                        RESTORE_OUTPUT_NONBLOCKING.load(Ordering::SeqCst),
                        CURSOR_SHOW_NEWLINE,
                    );
                }
                TERMINAL_RESTORED.store(true, Ordering::SeqCst);
            }
            ENDING => {
                let step = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                for _ in 0..500 {
                    if TERMINAL_RESTORED.load(Ordering::SeqCst) {
                        break;
                    }
                    // SAFETY: `nanosleep` is async-signal-safe.
                    unsafe { libc::nanosleep(&raw const step, std::ptr::null_mut()) };
                }
            }
            _ => {
                TERMINAL_RESTORED.store(true, Ordering::SeqCst);
            }
        }
        if chain && let Some(idx) = slot {
            let _ = LAST_SIGNAL_EXIT_CODE.compare_exchange(
                0,
                128 + signal,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            // Reinstall the previously registered handler (such as
            // `install_recovery`'s `signal_hook` / `tokio::signal` handler)
            // without `SA_RESTART` so blocking prompt reads wake up with
            // `EINTR` while the outer cancellation scope receives the signal.
            // SAFETY: `SAVED_ACTIONS[idx]` was written before `ARMED` and
            // `ACTIVE_HANDLERS > 0` prevents teardown from mutating it.
            let mut prev = unsafe { (*SAVED_ACTIONS.0.get())[idx].assume_init() };
            prev.sa_flags &= !libc::SA_RESTART;
            CHAIN_DISPATCHED[idx].store(true, Ordering::SeqCst);
            // SAFETY: `sigaction` is async-signal-safe.
            unsafe {
                libc::sigaction(signal, &raw const prev, std::ptr::null_mut());
            }
            // If this signal landed on a thread other than the blocked prompt
            // thread (for example, main while `lpm-async-main` is blocked in
            // `read()`), forward it ONCE via `pthread_kill` instead of calling
            // `raise()` so the previous handler runs once and directly wakes
            // the prompt thread's blocking `read()` with `EINTR`. Fall back to
            // `raise()` when already on the prompt thread or forwarding is
            // unavailable.
            let mut forwarded = false;
            if PROMPT_THREAD_VALID.load(Ordering::Acquire) {
                // SAFETY: `PROMPT_THREAD` was initialized before `ARMED` and
                // `ACTIVE_HANDLERS > 0` keeps the prompt thread alive in `Drop`.
                let prompt_thread = unsafe { (*PROMPT_THREAD.0.get()).assume_init() };
                // SAFETY: `pthread_self`, `pthread_equal`, and `pthread_kill`
                // are async-signal-safe POSIX functions.
                if unsafe { libc::pthread_equal(libc::pthread_self(), prompt_thread) } == 0
                    && !FORWARDED_SIGNAL[idx].swap(true, Ordering::AcqRel)
                    && unsafe { libc::pthread_kill(prompt_thread, signal) } == 0
                {
                    forwarded = true;
                }
            }
            if !forwarded {
                // SAFETY: `raise` is async-signal-safe.
                unsafe {
                    libc::raise(signal);
                }
            }
            errno::set_errno(saved_errno);
            return;
        }
        // SAFETY: restore default disposition and re-raise `signal` using only
        // async-signal-safe calls.
        unsafe {
            let mut default: libc::sigaction = std::mem::zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(signal, &raw const default, std::ptr::null_mut());
            libc::raise(signal);
        }
        errno::set_errno(saved_errno);
    }
}

/// Consume the `128 + signal` exit code if a guarded interactive prompt was
/// interrupted by a chained Unix signal (`SIGTERM` -> 143, `SIGHUP` -> 129,
/// `SIGINT` -> 130).
pub fn take_interrupted_signal_exit_code() -> Option<i32> {
    #[cfg(unix)]
    {
        unix_guard::take_interrupted_signal_exit_code()
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Exit status for a command the user ended at an interactive prompt.
pub const PROMPT_CANCELLED_EXIT_CODE: i32 = 130;

/// Cancellation-aware error mapping for cliclack prompt results.
pub trait PromptResultExt<T> {
    /// Map a prompt failure to an [`LpmError`], treating a cancelled prompt as
    /// the user ending the command.
    ///
    /// cliclack reports Esc and Ctrl-C alike as
    /// [`std::io::ErrorKind::Interrupted`] after rendering its own
    /// `Operation cancelled.` footer. A cancellation becomes
    /// [`LpmError::ExitCode`] with the SIGINT status, which unwinds through the
    /// caller's cleanup and exits without an error report. Any other failure is
    /// converted by `other`.
    fn map_prompt_err(self, other: impl FnOnce(std::io::Error) -> LpmError) -> Result<T, LpmError>;
}

impl<T> PromptResultExt<T> for std::io::Result<T> {
    #[inline]
    fn map_prompt_err(self, other: impl FnOnce(std::io::Error) -> LpmError) -> Result<T, LpmError> {
        if let Some(exit_code) = take_interrupted_signal_exit_code() {
            return Err(LpmError::ExitCode(exit_code));
        }
        self.map_err(|error| {
            if error.kind() == std::io::ErrorKind::Interrupted {
                LpmError::ExitCode(PROMPT_CANCELLED_EXIT_CODE)
            } else {
                other(error)
            }
        })
    }
}

/// Convert a failed prompt to an [`LpmError`], as
/// [`PromptResultExt::map_prompt_err`] does: a cancelled prompt becomes
/// [`LpmError::ExitCode`] with the triggering signal status (defaulting to
/// SIGINT / 130), which unwinds through the caller's cleanup, and any other
/// failure is an I/O error.
pub fn prompt_err(error: std::io::Error) -> LpmError {
    if let Some(exit_code) = take_interrupted_signal_exit_code() {
        return LpmError::ExitCode(exit_code);
    }
    if error.kind() == std::io::ErrorKind::Interrupted {
        LpmError::ExitCode(PROMPT_CANCELLED_EXIT_CODE)
    } else {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("prompt failed: {error}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SIGNAL_CODE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_signal_code_tests() -> std::sync::MutexGuard<'static, ()> {
        let guard = SIGNAL_CODE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = take_interrupted_signal_exit_code();
        guard
    }

    #[test]
    fn cancelled_prompt_becomes_the_interrupt_exit_status() {
        let _lock = lock_signal_code_tests();
        let result: std::io::Result<()> = Err(std::io::ErrorKind::Interrupted.into());

        let error = result
            .map_prompt_err(|_| unreachable!("a cancellation must not reach the caller's mapping"))
            .unwrap_err();

        assert!(matches!(
            error,
            LpmError::ExitCode(PROMPT_CANCELLED_EXIT_CODE)
        ));
    }

    #[test]
    fn a_cancelled_prompt_unwinds_with_the_interrupt_status_instead_of_exiting() {
        let _lock = lock_signal_code_tests();
        let error = prompt_err(std::io::ErrorKind::Interrupted.into());

        assert!(matches!(
            error,
            LpmError::ExitCode(PROMPT_CANCELLED_EXIT_CODE)
        ));
    }

    #[test]
    fn a_prompt_that_fails_otherwise_is_an_io_error_naming_the_prompt() {
        let _lock = lock_signal_code_tests();
        let error = prompt_err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "terminal closed",
        ));

        assert_eq!(error.error_code(), "io");
        assert!(error.to_string().contains("prompt failed: terminal closed"));
    }

    #[test]
    fn other_prompt_failures_use_the_caller_mapping() {
        let _lock = lock_signal_code_tests();
        let result: std::io::Result<()> = Err(std::io::Error::other("terminal closed"));

        let error = result
            .map_prompt_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("prompt failed: {error}"),
                ))
            })
            .unwrap_err();

        assert!(
            matches!(&error, LpmError::Io(inner) if inner.to_string() == "prompt failed: terminal closed"),
            "{error:?}"
        );
    }

    #[test]
    fn answered_prompts_pass_through_unchanged() {
        let _lock = lock_signal_code_tests();
        let result: std::io::Result<&str> = Ok("answer");

        assert_eq!(
            result
                .map_prompt_err(|_| unreachable!("an answer has no failure to map"))
                .unwrap(),
            "answer"
        );
    }

    #[test]
    fn menu_max_rows_clamps_terminal_heights_between_5_and_25() {
        assert_eq!(menu_max_rows_for_height(0), 5);
        assert_eq!(menu_max_rows_for_height(8), 5);
        assert_eq!(menu_max_rows_for_height(11), 5);
        assert_eq!(menu_max_rows_for_height(24), 18);
        assert_eq!(menu_max_rows_for_height(31), 25);
        assert_eq!(menu_max_rows_for_height(120), 25);
    }

    #[test]
    fn run_guarded_returns_value_and_recovers_after_unwind() {
        let _lock = lock_signal_code_tests();
        assert_eq!(run_guarded(|| Ok(42)).unwrap(), 42);
        let panicked = std::panic::catch_unwind(|| {
            let _ = run_guarded(|| -> std::io::Result<()> {
                panic!("simulated prompt panic");
            });
        });
        assert!(panicked.is_err());
        assert_eq!(run_guarded(|| Ok("ok")).unwrap(), "ok");
    }

    #[cfg(unix)]
    #[test]
    fn restore_output_fd_is_disabled_when_neither_stderr_nor_stdout_is_a_tty() {
        assert_eq!(unix_guard::resolve_restore_output_fd(false, false), -1);
        assert_eq!(
            unix_guard::resolve_restore_output_fd(true, false),
            libc::STDERR_FILENO
        );
        assert_eq!(
            unix_guard::resolve_restore_output_fd(true, true),
            libc::STDERR_FILENO
        );
        assert_eq!(
            unix_guard::resolve_restore_output_fd(false, true),
            libc::STDOUT_FILENO
        );
    }

    #[cfg(unix)]
    #[test]
    fn signal_exit_code_wins_over_ok_and_generic_interrupt_prompt_result() {
        let _lock = lock_signal_code_tests();
        unix_guard::set_last_signal_exit_code_for_test(143);
        let ok_result: std::io::Result<&str> = Ok("ignored");
        let err = ok_result
            .map_prompt_err(|_| unreachable!("signal cancellation must win over Ok"))
            .unwrap_err();
        assert!(matches!(err, LpmError::ExitCode(143)), "{err:?}");

        unix_guard::set_last_signal_exit_code_for_test(129);
        let err = prompt_err(std::io::ErrorKind::Interrupted.into());
        assert!(matches!(err, LpmError::ExitCode(129)), "{err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn write_all_nonblocking_writes_via_nonblocking_and_poll_guarded_fallback_paths() {
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        for nonblocking in [true, false] {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `pipe` writes two valid file descriptors on zero return.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            if nonblocking {
                // SAFETY: `fds[1]` is a valid open write end.
                let flags = unsafe { libc::fcntl(fds[1], libc::F_GETFL) };
                assert!(flags >= 0);
                // SAFETY: setting `O_NONBLOCK` on write end.
                assert_eq!(
                    unsafe { libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK) },
                    0
                );
            }
            // SAFETY: owned descriptors created by `pipe`.
            let mut reader = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fds[0]) });
            // SAFETY: owned descriptor created by `pipe`.
            let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };

            unix_guard::write_all_nonblocking(writer.as_raw_fd(), nonblocking, b"\x1b[?25h\n");
            drop(writer);
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"\x1b[?25h\n", "nonblocking={nonblocking}");
        }
    }

    #[test]
    fn prompt_terminal_guard_is_not_send() {
        trait NotSendFallback {
            const IS_SEND: bool = false;
        }
        impl<T: ?Sized> NotSendFallback for T {}
        struct SendProbe<T: ?Sized>(std::marker::PhantomData<T>);
        impl<T: Send + ?Sized> SendProbe<T> {
            const IS_SEND: bool = true;
        }
        const {
            assert!(SendProbe::<String>::IS_SEND);
            assert!(
                !SendProbe::<PromptTerminalGuard>::IS_SEND,
                "PromptTerminalGuard must be !Send so it cannot move off its armed thread"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn chained_signal_forwarded_from_non_prompt_thread_invokes_previous_handler_once() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        static PREV_HANDLER_CALLS: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn counting_sigterm_handler(_sig: libc::c_int) {
            PREV_HANDLER_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        if std::env::var_os("LPM_PROMPT_SINGLE_CHAIN_CHILD").is_some() {
            // Install a custom SIGTERM handler (mimicking signal-hook / recovery scope).
            // SAFETY: installing an async-signal-safe counting handler in an isolated child.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = counting_sigterm_handler as *const () as libc::sighandler_t;
                act.sa_flags = libc::SA_RESTART;
                assert_eq!(
                    libc::sigaction(libc::SIGTERM, &raw const act, std::ptr::null_mut()),
                    0
                );
            }

            // Deliver SIGTERM directly to the main thread so forwarding to the worker is exercised.
            let main_thread = unsafe { libc::pthread_self() };
            let (armed_tx, armed_rx) = std::sync::mpsc::channel::<()>();
            let worker = std::thread::Builder::new()
                .name("prompt-worker".into())
                .spawn(move || {
                    // Block SIGTERM on the worker until `pselect` atomically unblocks it,
                    // eliminating any timing window between signaling readiness and blocking.
                    let mut sigterm_set: libc::sigset_t = unsafe { std::mem::zeroed() };
                    let mut unblocked_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
                    // SAFETY: initializing sigsets and updating this thread's signal mask.
                    unsafe {
                        libc::sigemptyset(&raw mut sigterm_set);
                        libc::sigaddset(&raw mut sigterm_set, libc::SIGTERM);
                        assert_eq!(
                            libc::pthread_sigmask(
                                libc::SIG_BLOCK,
                                &raw const sigterm_set,
                                &raw mut unblocked_mask,
                            ),
                            0
                        );
                    }
                    let _guard = PromptTerminalGuard::enter();
                    armed_tx.send(()).unwrap();
                    let mut readfds: libc::fd_set = unsafe { std::mem::zeroed() };
                    // SAFETY: `STDIN_FILENO` is `< FD_SETSIZE` and `pselect` atomically
                    // unblocks `SIGTERM` while waiting on stdin.
                    let rc = unsafe {
                        libc::FD_ZERO(&raw mut readfds);
                        libc::FD_SET(libc::STDIN_FILENO, &raw mut readfds);
                        libc::pselect(
                            libc::STDIN_FILENO + 1,
                            &raw mut readfds,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            std::ptr::null(),
                            &raw const unblocked_mask,
                        )
                    };
                    let err_kind = std::io::Error::last_os_error().kind();
                    // SAFETY: restore worker's original signal mask before returning.
                    unsafe {
                        libc::pthread_sigmask(
                            libc::SIG_SETMASK,
                            &raw const unblocked_mask,
                            std::ptr::null_mut(),
                        );
                    }
                    (rc, err_kind)
                })
                .expect("spawn prompt worker");

            armed_rx.recv().unwrap();
            // Deliver SIGTERM specifically to `main_thread` (a non-prompt thread).
            // SAFETY: `main_thread` is the current live thread.
            assert_eq!(unsafe { libc::pthread_kill(main_thread, libc::SIGTERM) }, 0);

            let (rc, kind) = worker.join().expect("worker should not panic");
            assert_eq!(
                rc, -1,
                "prompt read should be interrupted by forwarded SIGTERM"
            );
            assert_eq!(kind, std::io::ErrorKind::Interrupted);
            let calls = PREV_HANDLER_CALLS.load(Ordering::SeqCst);
            let _ = writeln!(std::io::stderr(), "PREV_HANDLER_CALLS={calls}");
            assert_eq!(
                calls, 1,
                "previous SIGTERM handler must be invoked exactly once when forwarded from a non-prompt thread"
            );
            std::process::exit(0);
        }

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` writes valid descriptors on zero return.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &raw mut master,
                    &raw mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        for fd in [master, slave] {
            // SAFETY: valid descriptors from `openpty`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0);
            // SAFETY: setting `FD_CLOEXEC`.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) },
                0
            );
        }
        // SAFETY: owned descriptors created by `openpty`.
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        // SAFETY: owned descriptor created by `openpty`.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        let slave_stdout = slave.try_clone().expect("clone slave for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "prompt::tests::chained_signal_forwarded_from_non_prompt_thread_invokes_previous_handler_once",
                "--nocapture",
            ])
            .env("LPM_PROMPT_SINGLE_CHAIN_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn child");

        let mut master_file = std::fs::File::from(master);
        let started = Instant::now();
        let status = loop {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 10) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 256];
                let _ = master_file.read(&mut buf);
            }
            if let Some(status) = child.try_wait().expect("poll child") {
                break status;
            }
            if started.elapsed() >= Duration::from_secs(3) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child timed out waiting for forwarded SIGTERM");
            }
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        assert!(status.success(), "child failed ({status}):\n{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn prompt_guard_detects_early_signal_and_chained_outer_handler_does_not_loop() {
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        static CHAINED_PREV_CALLS: AtomicUsize = AtomicUsize::new(0);
        static OUTER_WRAPPER_CALLS: AtomicUsize = AtomicUsize::new(0);
        static SAVED_INNER_HANDLER: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn base_sigterm_handler(_sig: libc::c_int) {
            CHAINED_PREV_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        extern "C" fn outer_chaining_handler(sig: libc::c_int) {
            let count = OUTER_WRAPPER_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
            if count > 2 {
                // Guard against stack overflow if a regression causes re-raise looping.
                return;
            }
            let inner = SAVED_INNER_HANDLER.load(Ordering::Acquire);
            if inner != 0 && inner != libc::SIG_DFL && inner != libc::SIG_IGN {
                // SAFETY: `inner` was captured directly from `sigaction` for `SIGTERM`.
                let f: extern "C" fn(libc::c_int) = unsafe { std::mem::transmute(inner) };
                f(sig);
            }
        }

        if std::env::var_os("LPM_PROMPT_EARLY_AND_OUTER_CHILD").is_some() {
            // Case 1: Early SIGTERM arriving right after arming sets `was_interrupted()`
            // and records exit code 143 so callers do not block in raw mode.
            // SAFETY: installing async-signal-safe test handler in isolated child.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = base_sigterm_handler as *const () as libc::sighandler_t;
                assert_eq!(
                    libc::sigaction(libc::SIGTERM, &raw const act, std::ptr::null_mut()),
                    0
                );
            }
            {
                let guard = PromptTerminalGuard::enter();
                assert!(!guard.was_interrupted());
                // SAFETY: raising SIGTERM in isolated test child.
                assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
                assert!(
                    guard.was_interrupted(),
                    "guard must report early signal before prompt enters raw mode"
                );
                assert_eq!(take_interrupted_signal_exit_code(), Some(143));
                assert_eq!(CHAINED_PREV_CALLS.load(Ordering::SeqCst), 1);
            }

            // Case 2: An outer handler taking over SIGTERM after the guard armed
            // and chaining into the guard's handler must NOT trigger an infinite
            // re-raise loop.
            {
                let _guard = PromptTerminalGuard::enter();
                let mut prev = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
                // SAFETY: reading and replacing SIGTERM handler in isolated child.
                unsafe {
                    let mut outer: libc::sigaction = std::mem::zeroed();
                    outer.sa_sigaction = outer_chaining_handler as *const () as libc::sighandler_t;
                    assert_eq!(
                        libc::sigaction(libc::SIGTERM, &raw const outer, prev.as_mut_ptr()),
                        0
                    );
                    let prev_act = prev.assume_init();
                    SAVED_INNER_HANDLER.store(prev_act.sa_sigaction, Ordering::Release);
                    assert_eq!(libc::raise(libc::SIGTERM), 0);
                }
                assert_eq!(
                    OUTER_WRAPPER_CALLS.load(Ordering::SeqCst),
                    1,
                    "chained outer handler must not re-raise in a loop"
                );
            }

            // Case 3: A signal arriving during `run_guarded`'s closure must
            // convert an `Ok(true)` answer into `ErrorKind::Interrupted` so
            // callers never treat a cancelled prompt as confirmed.
            {
                // Restore `base_sigterm_handler` before arming `run_guarded`.
                // SAFETY: installing async-signal-safe test handler in isolated child.
                unsafe {
                    let mut act: libc::sigaction = std::mem::zeroed();
                    act.sa_sigaction = base_sigterm_handler as *const () as libc::sighandler_t;
                    assert_eq!(
                        libc::sigaction(libc::SIGTERM, &raw const act, std::ptr::null_mut()),
                        0
                    );
                }
                let result = run_guarded(|| {
                    // SAFETY: raising SIGTERM in isolated test child.
                    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
                    Ok(true)
                });
                let err =
                    result.expect_err("signal during run_guarded closure must not return Ok(true)");
                assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
                assert!(matches!(prompt_err(err), LpmError::ExitCode(143)));
            }

            // Case 4: Mid-teardown signal landing right after `give_back`
            // restored the saved handled disposition must still be delivered
            // once (0 lost, 0 duplicate) without looping on outer handlers.
            {
                let before_calls = CHAINED_PREV_CALLS.load(Ordering::SeqCst);
                let mut base_act: libc::sigaction = unsafe { std::mem::zeroed() };
                base_act.sa_sigaction = base_sigterm_handler as *const () as libc::sighandler_t;
                // SAFETY: installing async-signal-safe test handler in isolated child.
                unsafe {
                    assert_eq!(
                        libc::sigaction(libc::SIGTERM, &raw const base_act, std::ptr::null_mut()),
                        0
                    );
                }
                let _guard = PromptTerminalGuard::enter();
                let mut armed_act = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
                // SAFETY: reading armed handler and simulating `give_back` restoring `base_act`.
                unsafe {
                    assert_eq!(
                        libc::sigaction(libc::SIGTERM, std::ptr::null(), armed_act.as_mut_ptr()),
                        0
                    );
                    let armed_handler = armed_act.assume_init().sa_sigaction;
                    assert_eq!(
                        libc::sigaction(libc::SIGTERM, &raw const base_act, std::ptr::null_mut()),
                        0
                    );
                    let f: extern "C" fn(libc::c_int) = std::mem::transmute(armed_handler);
                    f(libc::SIGTERM);
                }
                assert_eq!(
                    CHAINED_PREV_CALLS.load(Ordering::SeqCst) - before_calls,
                    1,
                    "signal arriving right after give_back restored previous handler must be delivered once"
                );
            }
            std::process::exit(0);
        }

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` initializes both descriptors on zero return.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &raw mut master,
                    &raw mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        for fd in [master, slave] {
            // SAFETY: valid descriptors from `openpty`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0);
            // SAFETY: setting `FD_CLOEXEC`.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) },
                0
            );
        }
        // SAFETY: owned descriptors created by `openpty`.
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        // SAFETY: owned descriptor created by `openpty`.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        let slave_stdout = slave.try_clone().expect("clone slave for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "prompt::tests::prompt_guard_detects_early_signal_and_chained_outer_handler_does_not_loop",
                "--nocapture",
            ])
            .env("LPM_PROMPT_EARLY_AND_OUTER_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn child");

        let mut master_file = std::fs::File::from(master);
        let started = Instant::now();
        let status = loop {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 10) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 256];
                let _ = master_file.read(&mut buf);
            }
            if let Some(status) = child.try_wait().expect("poll child") {
                break status;
            }
            if started.elapsed() >= Duration::from_secs(3) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child timed out");
            }
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        assert!(status.success(), "child failed ({status}):\n{stderr}");
    }
}
