//! Foreground command execution with a signal lifetime owned by the caller.

use lpm_common::LpmError;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The exit status of a process that Ctrl+C's or Ctrl+Break's default
/// handler ended.
#[cfg(windows)]
pub(crate) const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;

/// Whether a child that exited did so in a stop lpm has recorded, as
/// `recorded` reports. On Windows the child shares lpm's console, and lpm's
/// handler runs on a thread Windows starts for the event, so a child the
/// same Ctrl+C or Ctrl+Break ended, with [`STATUS_CONTROL_C_EXIT`], can exit
/// before lpm has recorded the stop; for such a child this waits briefly
/// for the record.
#[cfg_attr(
    not(windows),
    expect(
        unused_variables,
        reason = "only a Windows child can exit from lpm's own console event"
    )
)]
pub(crate) fn exit_follows_stop(status: ExitStatus, recorded: impl Fn() -> bool) -> bool {
    #[cfg(test)]
    if let Some(hook) = ON_STOP_CHECK.take() {
        hook();
    }
    #[cfg(windows)]
    if status.code() == Some(STATUS_CONTROL_C_EXIT as i32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while !recorded() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    recorded()
}

#[cfg(test)]
thread_local! {
    static ON_STOP_CHECK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// Runs `hook` once this thread next checks, in [`exit_follows_stop`], for a
/// stop behind a child's exit, so a test can record the stop exactly then,
/// as when Windows runs lpm's handler after the child the same event ended
/// has exited.
#[cfg(test)]
pub(crate) fn on_next_stop_check(hook: impl FnOnce() + 'static) {
    ON_STOP_CHECK.set(Some(Box::new(hook)));
}

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_TREE_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Makes the next stop of a stopped command's tree on this thread fail,
/// after stopping it.
#[cfg(test)]
pub(crate) fn fail_next_tree_stop() {
    FAIL_NEXT_TREE_STOP.set(true);
}

/// Keep stop handlers active for a command or an entire file-watch session.
pub struct ExecutionSignals {
    signal: Arc<AtomicUsize>,
    #[cfg(unix)]
    registrations: Vec<signal_hook::SigId>,
    /// Console interrupts seen while this lived.
    #[cfg(windows)]
    presses: Arc<AtomicUsize>,
    #[cfg(windows)]
    listener: u64,
    /// Last, so it outlives the handlers `Drop` removes.
    _handled: lpm_common::termination::HandledSignals,
}

impl ExecutionSignals {
    pub fn new() -> Result<Self, LpmError> {
        Self::new_for_detached(false)
    }

    /// Like [`Self::new`], and when `detached` is `true` (a child was detached
    /// into its own session via `setsid()`), also intercepts `SIGHUP` and
    /// `SIGQUIT` so closing the terminal or pressing `^\` terminates the
    /// detached child tree instead of orphaning it.
    #[cfg_attr(
        not(unix),
        expect(
            clippy::unnecessary_wraps,
            reason = "Unix signal registration is fallible"
        )
    )]
    pub(crate) fn new_for_detached(detached: bool) -> Result<Self, LpmError> {
        #[cfg(unix)]
        let (handle_hup, handle_quit) = if detached {
            (
                !crate::child_io::signal_is_ignored(signal_hook::consts::SIGHUP),
                !crate::child_io::signal_is_ignored(signal_hook::consts::SIGQUIT),
            )
        } else {
            (false, false)
        };
        #[cfg(not(unix))]
        let (handle_hup, handle_quit) = (detached, detached);

        let mut handled_list = Vec::with_capacity(4);
        handled_list.push(lpm_common::termination::Signal::Interrupt);
        handled_list.push(lpm_common::termination::Signal::Terminate);
        if handle_hup {
            handled_list.push(lpm_common::termination::Signal::HangUp);
        }
        if handle_quit {
            handled_list.push(lpm_common::termination::Signal::Quit);
        }
        let handled = lpm_common::termination::HandledSignals::enter(&handled_list);

        let signals = Self {
            signal: Arc::new(AtomicUsize::new(0)),
            #[cfg(unix)]
            registrations: Vec::with_capacity(4),
            #[cfg(windows)]
            presses: Arc::new(AtomicUsize::new(0)),
            #[cfg(windows)]
            listener: 0,
            _handled: handled,
        };
        #[cfg(unix)]
        let signals = {
            let mut signals = signals;
            let mut list = Vec::with_capacity(4);
            list.push(signal_hook::consts::SIGINT);
            list.push(signal_hook::consts::SIGTERM);
            if handle_hup {
                list.push(signal_hook::consts::SIGHUP);
            }
            if handle_quit {
                list.push(signal_hook::consts::SIGQUIT);
            }
            for signal in list {
                signals
                    .registrations
                    .push(signal_hook::flag::register_usize(
                        signal,
                        Arc::clone(&signals.signal),
                        signal as usize,
                    )?);
            }
            signals
        };
        #[cfg(windows)]
        let signals = {
            let mut signals = signals;
            signals.listener = console_interrupts::listen(console_interrupts::Reaction::Record {
                signal: Arc::clone(&signals.signal),
                presses: Arc::clone(&signals.presses),
            });
            signals
        };
        Ok(signals)
    }

    /// Whether the console was interrupted more than once: the child, which
    /// got the first interrupt itself, is then stopped.
    #[cfg(windows)]
    fn pressed_again(&self) -> bool {
        self.presses.load(Ordering::Acquire) > 1
    }

    /// Waits for the interrupt behind a child's `STATUS_CONTROL_C_EXIT`, so
    /// lpm reports which interrupt it was rather than the child's status.
    #[cfg(windows)]
    fn await_the_interrupt_behind(&self, status: ExitStatus) {
        exit_follows_stop(status, || self.is_stopped());
    }

    pub fn is_stopped(&self) -> bool {
        self.signal.load(Ordering::Acquire) != 0
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn stop_signal(&self) -> Option<libc::c_int> {
        let signal = self.signal.load(Ordering::Acquire);
        (signal != 0).then_some(signal as libc::c_int)
    }

    pub fn check(&self) -> Result<(), LpmError> {
        let signal = self.signal.load(Ordering::Acquire);
        if signal == 0 {
            Ok(())
        } else {
            Err(LpmError::ExitCode(128 + signal as i32))
        }
    }

    pub fn capture(&self, command: &mut Command) -> Result<crate::shell::CapturedOutput, LpmError> {
        self.capture_in_session(
            command,
            &mut lpm_common::process_output::CaptureSession::default(),
        )
    }

    pub fn capture_in_session(
        &self,
        command: &mut Command,
        session: &mut lpm_common::process_output::CaptureSession,
    ) -> Result<crate::shell::CapturedOutput, LpmError> {
        struct ClearEnvContractOnExit;
        impl Drop for ClearEnvContractOnExit {
            fn drop(&mut self) {
                crate::lpm_json::clear_workspace_env_contract_cache();
            }
        }
        let _clear_cache = ClearEnvContractOnExit;
        self.check()?;
        let _directory = crate::shell::reach_directory_through_drive(command)?;
        #[cfg(unix)]
        let mut stopped_descendants = None;
        // When secret masking is active with a controlling terminal,
        // `CaptureSession` detaches the child via `setsid()`, so register
        // `SIGHUP` and `SIGQUIT` here too so closing the terminal or `^\`
        // terminates the detached child instead of orphaning it.
        #[cfg(unix)]
        let detached_extra_signals = if lpm_common::secret_mask::has_active_patterns()
            && lpm_common::process_output::has_controlling_tty()
        {
            Some(DetachedExtraSignals::enter(Arc::clone(&self.signal))?)
        } else {
            None
        };

        let result = session.capture_output_with_spawn(
            command,
            lpm_common::TASK_OUTPUT_CAPTURE_BYTES + 1,
            |_pid| {
                let signal = self.signal.load(Ordering::Acquire) as i32;
                if signal == 0 {
                    return None;
                }
                #[cfg(windows)]
                if !self.pressed_again() {
                    return None;
                }
                #[cfg(unix)]
                if stopped_descendants.is_none() {
                    let snapshot = crate::ports::descendant_process_snapshot(_pid);
                    snapshot.signal_surviving_descendants(_pid, signal);
                    stopped_descendants = Some((_pid, snapshot));
                }
                Some(signal)
            },
            crate::env_access::spawn,
        );
        #[cfg(unix)]
        drop(detached_extra_signals);
        #[cfg(unix)]
        if let Some((pid, snapshot)) = stopped_descendants {
            snapshot.signal_surviving_descendants(pid, libc::SIGKILL);
        }
        let output = result?;
        let bounded_text = |bytes: &[u8]| {
            let masked = lpm_common::secret_mask::mask_active_bytes(bytes);
            let limit = lpm_common::TASK_OUTPUT_CAPTURE_BYTES;
            let mut text = String::from_utf8_lossy(&masked).into_owned();
            if text.len() > limit {
                let mut end = limit;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                text.truncate(end);
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!(
                    "[output truncated at {} MiB]\n",
                    limit / (1024 * 1024)
                ));
            }
            text
        };
        let status = output.status;
        #[cfg(unix)]
        let status = if self.is_stopped() {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw(self.signal.load(Ordering::Acquire) as i32)
        } else {
            status
        };
        // The child got the interrupt too and may have ended well; the run
        // was interrupted all the same, and lpm exits with 128 + signal.
        #[cfg(windows)]
        self.await_the_interrupt_behind(status);
        #[cfg(windows)]
        let status = if self.is_stopped() {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(128 + self.signal.load(Ordering::Acquire) as u32)
        } else {
            status
        };
        Ok(crate::shell::CapturedOutput {
            status,
            stdout: bounded_text(&output.stdout),
            stderr: bounded_text(&output.stderr),
        })
    }

    /// Preserve the foreground group so interactive children can read stdin.
    /// Routes through [`crate::child_io`] so active secret-masking runs mirror
    /// PTY and pipe stdio while unprotected runs take the zero-overhead fast path.
    pub fn run(&self, command: &mut Command) -> Result<ExitStatus, LpmError> {
        self.run_with_arg0(command, None)
    }

    /// Like [`Self::run`], preserving an explicit `argv[0]` when the PTY
    /// interposer forks via `execve`.
    pub fn run_with_arg0(
        &self,
        command: &mut Command,
        arg0: Option<&std::ffi::OsStr>,
    ) -> Result<ExitStatus, LpmError> {
        let res = crate::child_io::run_with_signals(command, self, arg0);
        crate::lpm_json::clear_workspace_env_contract_cache();
        res
    }

    pub(crate) fn run_with_arg0_observed(
        &self,
        command: &mut Command,
        arg0: Option<&std::ffi::OsStr>,
        on_spawn: Option<&mut dyn FnMut(u32, bool)>,
    ) -> Result<ExitStatus, LpmError> {
        let res = crate::child_io::run_with_signals_observed(command, self, arg0, on_spawn);
        crate::lpm_json::clear_workspace_env_contract_cache();
        res
    }

    /// Prepares to wait on a child that the caller spawns next. Created
    /// before the spawn, so an exit that happens first still wakes the wait.
    pub fn prepare_wait(&self) -> Result<ChildWait<'_>, LpmError> {
        self.prepare_wait_detached(false)
    }

    /// Like [`Self::prepare_wait`], forwarding `SIGHUP`, `SIGQUIT`, and
    /// `SIGTSTP` (`SIGSTOP`/`SIGCONT`) when `detached` is `true`.
    pub(crate) fn prepare_wait_detached(&self, detached: bool) -> Result<ChildWait<'_>, LpmError> {
        #[cfg(not(unix))]
        let _ = detached;
        self.check()?;
        Ok(ChildWait {
            signals: self,
            #[cfg(unix)]
            detached,
            #[cfg(unix)]
            wake: ChildOrStopWake::new(detached)?,
        })
    }
}

/// A wait on one child that forwards stop signals to it and its descendants,
/// then reports the interruption as exit code 128 + signal.
pub struct ChildWait<'a> {
    signals: &'a ExecutionSignals,
    #[cfg(unix)]
    detached: bool,
    #[cfg(unix)]
    wake: ChildOrStopWake,
}

impl Drop for ChildWait<'_> {
    fn drop(&mut self) {
        crate::lpm_json::clear_workspace_env_contract_cache();
    }
}

impl ChildWait<'_> {
    /// Stops the child's tree on the stop lpm received. The interruption is
    /// what lpm reports, so what it couldn't stop is only said.
    fn stop_tree(&self, child: &mut std::process::Child) {
        #[cfg(unix)]
        let stopped = {
            let sig = self.signals.signal.load(Ordering::Acquire) as i32;
            if self.detached
                && let Ok(pgid) = libc::pid_t::try_from(child.id())
            {
                // Signal the detached `setsid` process group directly (and
                // resume if stopped) so grandchildren in the session also die,
                // without sending a duplicate stop signal afterward.
                // SAFETY: Valid process group id of our direct `setsid` child.
                unsafe {
                    libc::kill(-pgid, sig);
                    if sig != libc::SIGKILL {
                        libc::kill(-pgid, libc::SIGCONT);
                    }
                }
                crate::ports::stop_signaled_child_process_tree(child, sig)
            } else {
                crate::ports::stop_child_process_tree(child, sig)
            }
        };
        #[cfg(not(unix))]
        let stopped = crate::ports::terminate_child_process_tree(child).map(drop);
        #[cfg(test)]
        let stopped = if FAIL_NEXT_TREE_STOP.replace(false) {
            stopped.and(Err(std::io::Error::other("injected tree stop failure")))
        } else {
            stopped
        };
        if let Err(error) = stopped {
            tracing::warn!("the stopped command's processes didn't all stop: {error}");
        }
    }

    pub fn wait(self, child: &mut std::process::Child) -> Result<ExitStatus, LpmError> {
        self.wait_inner(child, None)
    }

    /// Waits for `child` like [`Self::wait`], invoking `on_long_lived(pid)`
    /// once if `child` is still running after `delay`. Short-lived children
    /// exit before `delay` without invoking the hook.
    pub(crate) fn wait_with_long_lived_hook(
        self,
        child: &mut std::process::Child,
        delay: std::time::Duration,
        on_long_lived: &mut dyn FnMut(u32),
    ) -> Result<ExitStatus, LpmError> {
        self.wait_inner(child, Some((delay, on_long_lived)))
    }

    fn wait_inner(
        self,
        child: &mut std::process::Child,
        mut long_lived: Option<(std::time::Duration, &mut dyn FnMut(u32))>,
    ) -> Result<ExitStatus, LpmError> {
        let started = std::time::Instant::now();

        loop {
            #[cfg(unix)]
            self.wake.clear();
            #[cfg(unix)]
            if self.signals.is_stopped() {
                self.stop_tree(child);
                self.signals.check()?;
            }
            #[cfg(unix)]
            if self.detached && self.wake.take_tstp() {
                self.wake.suspend_detached_child(child.id());
                continue;
            }
            // The child shares the console, so it got the interrupt too and
            // ends as it sees fit; a second one stops it.
            #[cfg(windows)]
            if self.signals.is_stopped() && self.signals.pressed_again() {
                self.stop_tree(child);
                self.signals.check()?;
            }
            #[cfg(not(any(unix, windows)))]
            if self.signals.is_stopped() {
                self.stop_tree(child);
                self.signals.check()?;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    #[cfg(windows)]
                    self.signals.await_the_interrupt_behind(status);
                    self.signals.check()?;
                    return Ok(status);
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = crate::ports::terminate_child_process_tree(child);
                    return Err(error.into());
                }
            }
            let wait_limit = if let Some((delay, _)) = &long_lived {
                let elapsed = started.elapsed();
                if elapsed >= *delay {
                    if let Some((_, callback)) = long_lived.take() {
                        callback(child.id());
                    }
                    None
                } else {
                    Some(delay.saturating_sub(elapsed))
                }
            } else {
                None
            };
            #[cfg(unix)]
            {
                let timeout_ms = wait_limit.map_or(WAKE_BACKSTOP_MS, |remaining| {
                    let ms = remaining.as_millis().min(WAKE_BACKSTOP_MS as u128) as libc::c_int;
                    ms.max(1)
                });
                self.wake.wait_up_to(timeout_ms);
            }
            #[cfg(not(unix))]
            {
                let step = std::time::Duration::from_millis(
                    if started.elapsed() < std::time::Duration::from_millis(100) {
                        1
                    } else {
                        10
                    },
                );
                std::thread::sleep(wait_limit.map_or(step, |remaining| step.min(remaining)));
            }
        }
    }
}

#[cfg(unix)]
const WAKE_BACKSTOP_MS: libc::c_int = 1_000;

/// Temporary `SIGHUP` + `SIGQUIT` registrations for `capture_in_session` when
/// secret masking detaches the child via `setsid()`.
#[cfg(unix)]
struct DetachedExtraSignals {
    registrations: Vec<signal_hook::SigId>,
    _handled: lpm_common::termination::HandledSignals,
}

#[cfg(unix)]
impl DetachedExtraSignals {
    fn enter(signal_slot: Arc<AtomicUsize>) -> std::io::Result<Self> {
        let handle_hup = !crate::child_io::signal_is_ignored(signal_hook::consts::SIGHUP);
        let handle_quit = !crate::child_io::signal_is_ignored(signal_hook::consts::SIGQUIT);
        let mut handled_list = Vec::with_capacity(2);
        let mut sigs = Vec::with_capacity(2);
        if handle_hup {
            handled_list.push(lpm_common::termination::Signal::HangUp);
            sigs.push(signal_hook::consts::SIGHUP);
        }
        if handle_quit {
            handled_list.push(lpm_common::termination::Signal::Quit);
            sigs.push(signal_hook::consts::SIGQUIT);
        }
        let handled = lpm_common::termination::HandledSignals::enter(&handled_list);
        let mut registrations = Vec::with_capacity(sigs.len());
        for sig in sigs {
            registrations.push(signal_hook::flag::register_usize(
                sig,
                Arc::clone(&signal_slot),
                sig as usize,
            )?);
        }
        Ok(Self {
            registrations,
            _handled: handled,
        })
    }
}

#[cfg(unix)]
impl Drop for DetachedExtraSignals {
    fn drop(&mut self) {
        for reg in self.registrations.drain(..) {
            signal_hook::low_level::unregister(reg);
        }
    }
}

/// Wakes a waiting thread when any child process exits or a stop signal
/// arrives, through a self-pipe the signal handlers write to.
#[cfg(unix)]
struct ChildOrStopWake {
    read: std::os::unix::net::UnixStream,
    /// Dropped before `_write_keepalive` so raw `SIGTSTP` handlers stop
    /// writing to the wake pipe before it closes.
    job_stop: Option<crate::child_io::DetachedJobStopGuard>,
    registrations: Vec<signal_hook::SigId>,
    _write_keepalive: std::os::unix::net::UnixStream,
    /// Last, so it outlives the handlers `Drop` removes.
    _handled: lpm_common::termination::HandledSignals,
}

#[cfg(unix)]
impl ChildOrStopWake {
    fn new(detached: bool) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;

        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        let write_fd = write.as_raw_fd();
        let handle_hup =
            detached && !crate::child_io::signal_is_ignored(signal_hook::consts::SIGHUP);
        let handle_quit =
            detached && !crate::child_io::signal_is_ignored(signal_hook::consts::SIGQUIT);
        let mut handled_list = Vec::with_capacity(4);
        handled_list.push(lpm_common::termination::Signal::Interrupt);
        handled_list.push(lpm_common::termination::Signal::Terminate);
        if handle_hup {
            handled_list.push(lpm_common::termination::Signal::HangUp);
        }
        if handle_quit {
            handled_list.push(lpm_common::termination::Signal::Quit);
        }
        let handled = lpm_common::termination::HandledSignals::enter(&handled_list);

        let mut list = Vec::with_capacity(5);
        list.push(signal_hook::consts::SIGCHLD);
        list.push(signal_hook::consts::SIGINT);
        list.push(signal_hook::consts::SIGTERM);
        if handle_hup {
            list.push(signal_hook::consts::SIGHUP);
        }
        if handle_quit {
            list.push(signal_hook::consts::SIGQUIT);
        }
        let mut registrations = Vec::with_capacity(list.len());
        for signal in list {
            registrations.push(signal_hook::low_level::pipe::register(
                signal,
                write.try_clone()?,
            )?);
        }
        let job_stop = if detached {
            crate::child_io::DetachedJobStopGuard::try_install(write_fd)
        } else {
            None
        };
        Ok(Self {
            read,
            job_stop,
            registrations,
            _write_keepalive: write,
            _handled: handled,
        })
    }

    #[inline]
    fn take_tstp(&self) -> bool {
        self.job_stop
            .as_ref()
            .is_some_and(crate::child_io::DetachedJobStopGuard::take_tstp)
    }

    fn suspend_detached_child(&self, child_pid: u32) {
        if let Some(guard) = &self.job_stop {
            guard.suspend_detached_child(child_pid);
        }
    }

    /// Consume pending wakeups. Callers clear before checking state, so a
    /// signal that arrives during the check wakes the next wait.
    fn clear(&self) {
        let mut buffer = [0_u8; 64];
        while matches!(std::io::Read::read(&mut &self.read, &mut buffer), Ok(read) if read > 0) {}
    }

    fn wait_up_to(&self, timeout_ms: libc::c_int) {
        use std::os::fd::AsRawFd;

        let mut descriptor = libc::pollfd {
            fd: self.read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // The timeout is a backstop for a process that inherited a signal
        // mask blocking these signals on every thread.
        // SAFETY: `descriptor` is a valid pollfd for the duration of the call.
        // An interrupted or failed poll only makes the caller check again.
        unsafe {
            libc::poll(&mut descriptor, 1, timeout_ms);
        }
    }
}

#[cfg(unix)]
impl Drop for ChildOrStopWake {
    fn drop(&mut self) {
        self.job_stop = None;
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

#[cfg(windows)]
impl Drop for ExecutionSignals {
    fn drop(&mut self) {
        console_interrupts::stop_listening(self.listener);
    }
}

/// Whether a console Ctrl+C or Ctrl+Break began the shutdown under way,
/// through a [`ConsoleStop`], and the window hasn't closed since. The
/// processes that share lpm's console got the interrupt too, and get time to
/// stop themselves. A closing window leaves them none: Windows ends every
/// process on the console within about five seconds of it, and lpm needs
/// that time to release what its session holds. It holds for the rest of
/// the process, which a shutdown ends.
#[cfg(windows)]
pub(crate) fn console_interrupted() -> bool {
    console_interrupts::interrupted()
}

/// Whether a console interrupt reached lpm's children as well as lpm: only
/// Windows children share lpm's console event.
#[cfg(not(windows))]
pub(crate) const fn console_interrupted() -> bool {
    false
}

/// Whether the console window's closing began the shutdown under way, or
/// came during it, through a [`ConsoleStop`]: Windows then ends lpm within
/// about five seconds.
#[cfg(windows)]
pub fn console_closing() -> bool {
    console_interrupts::closing()
}

/// Whether a closing console window gives lpm only seconds to stop: only on
/// Windows.
#[cfg(not(windows))]
#[must_use]
pub const fn console_closing() -> bool {
    false
}

/// What made a [`ConsoleStop`] call its stop.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleStopEvent {
    /// Ctrl+C or Ctrl+Break.
    Interrupt,
    /// The console window is closing; writing to it may fail.
    Close,
}

/// While it lives, the console's Ctrl+C and Ctrl+Break, and the closing of
/// its window, call a stop instead of ending lpm, as SIGINT, SIGTERM and
/// SIGHUP stop `lpm dev` on Unix. Closing the window still ends lpm, about
/// five seconds after the call at most, so the stop starts the shutdown and
/// lpm finishes it in that time.
#[cfg(windows)]
pub(crate) struct ConsoleStop {
    listener: u64,
}

#[cfg(windows)]
impl ConsoleStop {
    pub(crate) fn new(on_stop: impl Fn(ConsoleStopEvent) + Send + Sync + 'static) -> Self {
        Self {
            listener: console_interrupts::listen(console_interrupts::Reaction::Stop(Arc::new(
                on_stop,
            ))),
        }
    }

    /// Calls this stop alone, as the console handler would, without raising
    /// an event that every test in the process would get.
    #[cfg(test)]
    pub(crate) fn fire_for_test(&self, event: ConsoleStopEvent) {
        if let Some(stop) = console_interrupts::stop_of(self.listener) {
            stop(event);
        }
    }
}

#[cfg(windows)]
impl Drop for ConsoleStop {
    fn drop(&mut self) {
        console_interrupts::stop_listening(self.listener);
    }
}

/// Ctrl+C and Ctrl+Break at the console, while a listener lives, without
/// ending lpm; the window's closing, only for a [`ConsoleStop`] or once the
/// shutdown one began is under way.
///
/// An [`ExecutionSignals`] records Ctrl+C and Ctrl+Break as SIGINT or
/// SIGBREAK. The foreground child shares the console, so it gets the event
/// too and decides for itself, as under cmd.exe; ending lpm at once left a
/// batch file it ran asking "Terminate batch job (Y/N)?" while the shell
/// read the keyboard too. A second press stops the child. The window's
/// closing still ends `lpm run`, with its child.
///
/// A [`ConsoleStop`] is called for each, and for the window's closing.
#[cfg(windows)]
mod console_interrupts {
    use super::ConsoleStopEvent;
    use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, Once, PoisonError};
    use windows_sys::Win32::Foundation::{FALSE, TRUE};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::core::BOOL;

    pub(super) const SIGINT: usize = 2;
    const SIGBREAK: usize = 21;

    /// How long the handler keeps lpm alive for its shutdown once the window
    /// closes. Windows ends the process sooner, five seconds after the event
    /// by default, and lpm ends itself as soon as its shutdown is done.
    const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

    pub(super) type Stop = Arc<dyn Fn(ConsoleStopEvent) + Send + Sync>;

    /// What a listener does with an event.
    pub(super) enum Reaction {
        /// A live `ExecutionSignals`: records Ctrl+C and Ctrl+Break as the
        /// signal they stand for, and counts the presses.
        Record {
            signal: Arc<AtomicUsize>,
            presses: Arc<AtomicUsize>,
        },
        /// A live `ConsoleStop`: called for Ctrl+C, Ctrl+Break and the
        /// window's closing.
        Stop(Stop),
    }

    struct Listener {
        id: u64,
        reaction: Reaction,
    }

    /// A listener's reaction, copied out of the lock for one event.
    pub(super) enum ReactionHandle {
        Record {
            signal: Arc<AtomicUsize>,
            presses: Arc<AtomicUsize>,
        },
        Stop(Stop),
    }

    impl Listener {
        fn reaction_handle(&self) -> ReactionHandle {
            match &self.reaction {
                Reaction::Record { signal, presses } => ReactionHandle::Record {
                    signal: Arc::clone(signal),
                    presses: Arc::clone(presses),
                },
                Reaction::Stop(stop) => ReactionHandle::Stop(Arc::clone(stop)),
            }
        }
    }

    static LISTENERS: Mutex<Vec<Listener>> = Mutex::new(Vec::new());
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static HANDLER: Once = Once::new();

    pub(super) fn signal_for(event: u32) -> Option<usize> {
        match event {
            CTRL_C_EVENT => Some(SIGINT),
            CTRL_BREAK_EVENT => Some(SIGBREAK),
            _ => None,
        }
    }

    /// Records one interrupt, `signal`, in a listener.
    pub(super) fn notify(signal: &AtomicUsize, presses: &AtomicUsize, value: usize) {
        signal.store(value, Ordering::Release);
        presses.fetch_add(1, Ordering::AcqRel);
    }

    /// Set, for the rest of the process, once a `ConsoleStop` has been
    /// called: lpm has a shutdown under way, which outlives the listeners, as
    /// `lpm dev` releases its tunnel, proxy routes and hosts-file entries
    /// after its services stop. Later events then leave lpm running, as a
    /// signal does on Unix once its handler's actions are gone. It records
    /// which event began the shutdown, and a closing window outranks an
    /// interrupt before it.
    static STOPPING: AtomicU8 = AtomicU8::new(NOT_STOPPING);
    pub(super) const NOT_STOPPING: u8 = 0;
    pub(super) const INTERRUPTED: u8 = 1;
    pub(super) const CLOSING: u8 = 2;

    /// Runs on a thread of its own that Windows starts for the event.
    unsafe extern "system" fn on_console_event(event: u32) -> BOOL {
        // Copied out under the lock: a stop may take time, and the shutdown
        // it starts drops listeners.
        let listeners = LISTENERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(Listener::reaction_handle)
            .collect::<Vec<_>>();
        if dispatch(event, &listeners, &STOPPING, CLOSE_GRACE) {
            TRUE
        } else {
            FALSE
        }
    }

    /// What lpm does with console `event` for `listeners`; whether it
    /// handled the event rather than leaving Windows to end lpm. On the
    /// window's closing it waits `close_grace` before returning, as Windows
    /// ends lpm when it returns.
    pub(super) fn dispatch(
        event: u32,
        listeners: &[ReactionHandle],
        stopping: &AtomicU8,
        close_grace: std::time::Duration,
    ) -> bool {
        let signal = signal_for(event);
        let closing = event == CTRL_CLOSE_EVENT;
        if signal.is_none() && !closing {
            return false;
        }
        if let Some(signal) = signal {
            for listener in listeners {
                if let ReactionHandle::Record {
                    signal: record,
                    presses,
                } = listener
                {
                    notify(record, presses, signal);
                }
            }
        }
        let stops: Vec<&Stop> = listeners
            .iter()
            .filter_map(|listener| match listener {
                ReactionHandle::Stop(stop) => Some(stop),
                ReactionHandle::Record { .. } => None,
            })
            .collect();
        let (stop_event, stopped_by) = if closing {
            (ConsoleStopEvent::Close, CLOSING)
        } else {
            (ConsoleStopEvent::Interrupt, INTERRUPTED)
        };
        if !stops.is_empty() {
            stopping.fetch_max(stopped_by, Ordering::AcqRel);
        }
        for stop in &stops {
            // A panic can't unwind out of the console handler, so one here
            // would abort lpm before its cleanup.
            let stop = std::panic::AssertUnwindSafe(|| stop(stop_event));
            if std::panic::catch_unwind(stop).is_err() {
                tracing::debug!("a console stop panicked");
            }
        }
        let shutting_down = stopping.load(Ordering::Acquire) != NOT_STOPPING;
        if closing {
            // Only a shutdown has anything to finish; otherwise the closing
            // window ends lpm, as before.
            if !shutting_down {
                return false;
            }
            stopping.fetch_max(CLOSING, Ordering::AcqRel);
            std::thread::sleep(close_grace);
            return true;
        }
        // Without a listener or a shutdown, nothing runs in the foreground:
        // end lpm, as before.
        !listeners.is_empty() || shutting_down
    }

    pub(super) fn listen(reaction: Reaction) -> u64 {
        HANDLER.call_once(|| {
            // SAFETY: the handler is a plain function that lives for the
            // whole process.
            if unsafe { SetConsoleCtrlHandler(Some(on_console_event), TRUE) } == 0 {
                tracing::debug!(
                    "Windows refused lpm's console handler, so Ctrl+C ends lpm at once: {}",
                    std::io::Error::last_os_error()
                );
            }
        });
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        LISTENERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Listener { id, reaction });
        id
    }

    pub(super) fn interrupted() -> bool {
        STOPPING.load(Ordering::Acquire) == INTERRUPTED
    }

    pub(super) fn closing() -> bool {
        STOPPING.load(Ordering::Acquire) == CLOSING
    }

    #[cfg(test)]
    pub(super) fn stop_of(id: u64) -> Option<Stop> {
        LISTENERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|listener| listener.id == id)
            .and_then(|listener| match &listener.reaction {
                Reaction::Stop(stop) => Some(Arc::clone(stop)),
                Reaction::Record { .. } => None,
            })
    }

    pub(super) fn stop_listening(id: u64) {
        LISTENERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|listener| listener.id != id);
    }
}

#[cfg(unix)]
impl Drop for ExecutionSignals {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script);
        command
    }

    #[test]
    fn run_returns_the_child_exit_status() {
        let signals = ExecutionSignals::new().unwrap();

        let status = signals.run(&mut shell("exit 7")).unwrap();

        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn run_returns_a_child_that_exits_before_the_wait_starts() {
        let signals = ExecutionSignals::new().unwrap();
        let mut command = shell("kill -KILL $$");

        let status = signals.run(&mut command).unwrap();

        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    /// lpm reports the interruption of a command whose processes didn't all
    /// stop, such as one stuck exiting, and says what it couldn't stop.
    #[test]
    fn a_stopped_command_whose_processes_did_not_all_stop_reports_the_stop() {
        let signals = ExecutionSignals::new().unwrap();
        let flag = Arc::clone(&signals.signal);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            flag.store(libc::SIGTERM as usize, Ordering::Release);
            signal_hook::low_level::raise(signal_hook::consts::SIGCHLD).unwrap();
        });
        fail_next_tree_stop();

        let result = signals.run(&mut shell("sleep 30"));
        stopper.join().unwrap();

        assert!(matches!(result, Err(LpmError::ExitCode(143))), "{result:?}");
    }

    #[test]
    fn run_stops_the_child_when_a_stop_signal_arrives() {
        let signals = ExecutionSignals::new().unwrap();
        let flag = Arc::clone(&signals.signal);
        // Records the stop the way the SIGTERM handler does, then wakes the
        // wait with SIGCHLD. Raising SIGTERM itself would stop every other
        // test sharing this process.
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            flag.store(libc::SIGTERM as usize, Ordering::Release);
            signal_hook::low_level::raise(signal_hook::consts::SIGCHLD).unwrap();
        });
        let started = std::time::Instant::now();

        let result = signals.run(&mut shell("sleep 30"));
        stopper.join().unwrap();

        assert!(matches!(result, Err(LpmError::ExitCode(143))), "{result:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1_300),
            "the stop must wake the wait rather than its backstop timeout"
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::sync::atomic::AtomicU8;

    fn ping(seconds: u32) -> Command {
        let mut command = Command::new("ping");
        command
            .args(["-n", &(seconds + 1).to_string(), "127.0.0.1"])
            .stdout(std::process::Stdio::null());
        command
    }

    /// Ctrl+C reaches the foreground child too, as it shares the console, so
    /// lpm waits for it to end as cmd.exe does, rather than end first and
    /// leave a batch file asking "Terminate batch job (Y/N)?".
    #[test]
    fn a_console_interrupt_waits_for_the_child_to_end() {
        let signals = ExecutionSignals::new().unwrap();
        let (flag, presses) = (Arc::clone(&signals.signal), Arc::clone(&signals.presses));
        // Records the interrupt the way the console handler does, without
        // raising one that every test in this process would get.
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
        });
        let started = std::time::Instant::now();

        let result = signals.run(&mut ping(2));
        interrupter.join().unwrap();

        assert!(matches!(result, Err(LpmError::ExitCode(130))), "{result:?}");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(1_500),
            "the child was stopped instead of left to end"
        );
    }

    /// A second Ctrl+C stops the child, which the first didn't: one that
    /// ignores it, or doesn't share the console.
    #[test]
    fn a_second_console_interrupt_stops_the_child() {
        let signals = ExecutionSignals::new().unwrap();
        let (flag, presses) = (Arc::clone(&signals.signal), Arc::clone(&signals.presses));
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
            std::thread::sleep(std::time::Duration::from_millis(300));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
        });
        let started = std::time::Instant::now();

        let result = signals.run(&mut ping(30));
        interrupter.join().unwrap();

        assert!(matches!(result, Err(LpmError::ExitCode(130))), "{result:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// lpm reports the interruption of a command whose processes didn't all
    /// stop on the second Ctrl+C, such as one stuck exiting.
    #[test]
    fn a_command_whose_processes_did_not_all_stop_on_a_second_interrupt_reports_it() {
        let signals = ExecutionSignals::new().unwrap();
        let (flag, presses) = (Arc::clone(&signals.signal), Arc::clone(&signals.presses));
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
            std::thread::sleep(std::time::Duration::from_millis(300));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
        });
        fail_next_tree_stop();

        let result = signals.run(&mut ping(30));
        interrupter.join().unwrap();

        assert!(matches!(result, Err(LpmError::ExitCode(130))), "{result:?}");
    }

    /// A captured child that ends well on Ctrl+C still reports the
    /// interruption, as lpm exits with it, so a `--json` envelope built
    /// from the status doesn't say the run succeeded.
    #[test]
    fn a_captured_child_that_ends_well_on_an_interrupt_reports_it() {
        let signals = ExecutionSignals::new().unwrap();
        let (flag, presses) = (Arc::clone(&signals.signal), Arc::clone(&signals.presses));
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
        });

        let output = signals.capture(&mut ping(1)).unwrap();
        interrupter.join().unwrap();

        assert_eq!(output.status.code(), Some(130));
    }

    /// A child that exits as Ctrl+C's default handler ends a process.
    fn ended_by_the_console() -> Command {
        let mut command = Command::new("cmd");
        command.args([
            "/D",
            "/C",
            "exit",
            &(STATUS_CONTROL_C_EXIT as i32).to_string(),
        ]);
        command
    }

    /// Windows runs lpm's handler on a thread it starts for the interrupt,
    /// which can come after the child the same interrupt ended has exited:
    /// lpm still reports the interruption, not the child's status.
    /// Records Ctrl+C only once lpm has seen the child's exit and waits for
    /// the interrupt behind it, as when Windows runs lpm's handler late.
    fn interrupt_once_lpm_waits_for_it(signals: &ExecutionSignals) {
        let (flag, presses) = (Arc::clone(&signals.signal), Arc::clone(&signals.presses));
        on_next_stop_check(move || {
            console_interrupts::notify(&flag, &presses, console_interrupts::SIGINT);
        });
    }

    #[test]
    fn a_child_the_console_interrupt_ended_first_reports_the_interruption() {
        let signals = ExecutionSignals::new().unwrap();
        interrupt_once_lpm_waits_for_it(&signals);

        let result = signals.run(&mut ended_by_the_console());

        assert!(matches!(result, Err(LpmError::ExitCode(130))), "{result:?}");
    }

    #[test]
    fn a_captured_child_the_console_interrupt_ended_first_reports_the_interruption() {
        let signals = ExecutionSignals::new().unwrap();
        interrupt_once_lpm_waits_for_it(&signals);

        let output = signals.capture(&mut ended_by_the_console()).unwrap();

        assert_eq!(output.status.code(), Some(130));
    }

    /// With no interrupt behind it, such a status is the child's own.
    #[test]
    fn a_child_that_exits_as_interrupted_without_an_interrupt_keeps_its_status() {
        let signals = ExecutionSignals::new().unwrap();

        let status = signals.run(&mut ended_by_the_console()).unwrap();

        assert_eq!(status.code(), Some(STATUS_CONTROL_C_EXIT as i32));
    }

    #[test]
    fn a_console_stop_is_called_while_it_lives_and_released_when_dropped() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&calls);
        let stop = ConsoleStop::new(move |event| recorded.lock().unwrap().push(event));
        let listener = stop.listener;

        stop.fire_for_test(ConsoleStopEvent::Interrupt);
        stop.fire_for_test(ConsoleStopEvent::Close);
        drop(stop);

        assert_eq!(
            *calls.lock().unwrap(),
            [ConsoleStopEvent::Interrupt, ConsoleStopEvent::Close]
        );
        assert!(console_interrupts::stop_of(listener).is_none());
    }

    fn stop_recording(
        calls: &Arc<std::sync::Mutex<Vec<ConsoleStopEvent>>>,
    ) -> console_interrupts::ReactionHandle {
        let calls = Arc::clone(calls);
        console_interrupts::ReactionHandle::Stop(Arc::new(move |event| {
            calls.lock().unwrap().push(event);
        }))
    }

    #[test]
    fn a_console_event_reaches_each_listener_as_its_kind_takes_it() {
        use windows_sys::Win32::System::Console::CTRL_C_EVENT;
        let (signal, presses) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listeners = [
            console_interrupts::ReactionHandle::Record {
                signal: Arc::clone(&signal),
                presses: Arc::clone(&presses),
            },
            stop_recording(&calls),
        ];
        let stopping = AtomicU8::new(console_interrupts::NOT_STOPPING);

        let handled = console_interrupts::dispatch(
            CTRL_C_EVENT,
            &listeners,
            &stopping,
            std::time::Duration::ZERO,
        );

        assert!(handled, "lpm keeps running");
        assert_eq!(signal.load(Ordering::Acquire), console_interrupts::SIGINT);
        assert_eq!(presses.load(Ordering::Acquire), 1);
        assert_eq!(*calls.lock().unwrap(), [ConsoleStopEvent::Interrupt]);
        assert_eq!(
            stopping.load(Ordering::Acquire),
            console_interrupts::INTERRUPTED,
            "a shutdown is under way"
        );
    }

    #[test]
    fn a_closing_window_is_a_stop_s_to_handle_and_ends_lpm_run_as_before() {
        use windows_sys::Win32::System::Console::CTRL_CLOSE_EVENT;
        let record = console_interrupts::ReactionHandle::Record {
            signal: Arc::new(AtomicUsize::new(0)),
            presses: Arc::new(AtomicUsize::new(0)),
        };
        let stopping = AtomicU8::new(console_interrupts::NOT_STOPPING);
        assert!(
            !console_interrupts::dispatch(
                CTRL_CLOSE_EVENT,
                &[record],
                &stopping,
                std::time::Duration::ZERO
            ),
            "`lpm run` lets the closing window end it"
        );

        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        assert!(console_interrupts::dispatch(
            CTRL_CLOSE_EVENT,
            &[stop_recording(&calls)],
            &stopping,
            std::time::Duration::ZERO
        ));
        assert_eq!(*calls.lock().unwrap(), [ConsoleStopEvent::Close]);
    }

    /// Once a stop has run, lpm finishes its shutdown after the listeners
    /// are gone, rather than letting a later press or the window's closing
    /// end it with its cleanup half done.
    #[test]
    fn a_shutdown_under_way_keeps_lpm_running_with_no_listener_left() {
        use windows_sys::Win32::System::Console::{CTRL_C_EVENT, CTRL_CLOSE_EVENT};
        let idle = AtomicU8::new(console_interrupts::NOT_STOPPING);
        assert!(!console_interrupts::dispatch(
            CTRL_C_EVENT,
            &[],
            &idle,
            std::time::Duration::ZERO
        ));

        let stopping = AtomicU8::new(console_interrupts::INTERRUPTED);
        assert!(console_interrupts::dispatch(
            CTRL_C_EVENT,
            &[],
            &stopping,
            std::time::Duration::ZERO
        ));
        assert!(console_interrupts::dispatch(
            CTRL_CLOSE_EVENT,
            &[],
            &stopping,
            std::time::Duration::ZERO
        ));
    }

    #[test]
    fn a_stop_that_panics_leaves_the_others_and_lpm_running() {
        use windows_sys::Win32::System::Console::CTRL_C_EVENT;
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listeners = [
            console_interrupts::ReactionHandle::Stop(Arc::new(|_| panic!("a stop that panics"))),
            stop_recording(&calls),
        ];
        let stopping = AtomicU8::new(console_interrupts::NOT_STOPPING);

        assert!(console_interrupts::dispatch(
            CTRL_C_EVENT,
            &listeners,
            &stopping,
            std::time::Duration::ZERO
        ));
        assert_eq!(*calls.lock().unwrap(), [ConsoleStopEvent::Interrupt]);
    }

    /// The window closing during a shutdown an interrupt began leaves the
    /// processes on the console no time to stop themselves, whether or not
    /// a listener is left; a later interrupt doesn't give it back.
    #[test]
    fn a_closing_window_outranks_the_interrupt_that_began_the_shutdown() {
        use windows_sys::Win32::System::Console::{CTRL_C_EVENT, CTRL_CLOSE_EVENT};
        let stopping = AtomicU8::new(console_interrupts::INTERRUPTED);

        assert!(console_interrupts::dispatch(
            CTRL_CLOSE_EVENT,
            &[],
            &stopping,
            std::time::Duration::ZERO
        ));
        assert_eq!(
            stopping.load(Ordering::Acquire),
            console_interrupts::CLOSING
        );

        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        assert!(console_interrupts::dispatch(
            CTRL_C_EVENT,
            &[stop_recording(&calls)],
            &stopping,
            std::time::Duration::ZERO
        ));
        assert_eq!(
            stopping.load(Ordering::Acquire),
            console_interrupts::CLOSING
        );
    }

    #[test]
    fn console_events_map_to_the_signals_they_stand_for() {
        use windows_sys::Win32::System::Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT,
        };
        assert_eq!(console_interrupts::signal_for(CTRL_C_EVENT), Some(2));
        assert_eq!(console_interrupts::signal_for(CTRL_BREAK_EVENT), Some(21));
        assert_eq!(console_interrupts::signal_for(CTRL_CLOSE_EVENT), None);
    }
}
