//! Unix PTY and pipe masking interposer (`poll`-driven, single-threaded).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use lpm_common::LpmError;
use lpm_common::secret_mask::{ActiveStreamMasker, MIN_PATTERN_BYTES, PatternSet, Release};
use zeroize::{Zeroize, Zeroizing};

use super::shim::{
    CMD_BACKGROUND, CMD_FOREGROUND, CMD_SIGNAL_FG, CMD_SIGNAL_GROUP, CMD_TERMINATE_TREE, ExecSpec,
    ShimEvent, ShimHandle, ShimStdio, raw_errno, set_raw_errno,
};
use super::terminal::{
    ForegroundState, OuterTerminalGuard, SignalClaim, collect_inherited_extra_fds,
    cooked_termios_from, foreground_state, has_controlling_tty, is_fd_writable, is_fifo,
    is_regular_file_or_dev_null, is_tty, may_share_open_file, open_dev_null_readonly,
    open_pipe_cloexec, open_pty_pair, panic_stopped_stdin, push_back_typeahead, same_open_file,
    set_nonblocking, set_termios_now, signal_is_ignored, sync_winsize,
};
use super::{
    ChildIoOptions, InterposerTimers, MASKER_INITIAL_CAPACITY, READ_BUF_BYTES, StopControl,
    stream_idle_deadline,
};

const MAX_POLL_TIMEOUT_MS: libc::c_int = 1_000;
const CANCELLABLE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLITE_RETRY_DELAY: Duration = Duration::from_millis(200);
const POST_STOP_WRITE_STALL_TIMEOUT: Duration = Duration::from_millis(150);
const STDIN_BUF_BYTES: usize = 4096;
const MAX_PRE_STOP_DRAIN_READS: usize = 16;
const MAX_OUT_BUF_RETAINED_CAP: usize = 64 * 1024;
const EXTERNAL_TSTP_WAIT: Duration = Duration::from_millis(100);
const STALE_STOP_SUPPRESS_WINDOW: Duration = Duration::from_millis(500);

/// Global lock-free wakeup state for raw `SIGTSTP`/`SIGCONT`/`SIGWINCH`
/// handlers (installed via raw `sigaction` and restored to their exact prior
/// dispositions on drop, avoiding `signal-hook`'s permanent handler retention).
static PTY_SIG_WAKE_FD: AtomicI32 = AtomicI32::new(-1);
static PTY_SIGWINCH: AtomicBool = AtomicBool::new(false);
static PTY_SIGCONT: AtomicBool = AtomicBool::new(false);
static PTY_SIGTSTP: AtomicBool = AtomicBool::new(false);

extern "C" fn pty_job_signal_handler(sig: libc::c_int) {
    let saved = raw_errno();
    match sig {
        libc::SIGWINCH => PTY_SIGWINCH.store(true, Ordering::Release),
        libc::SIGCONT => PTY_SIGCONT.store(true, Ordering::Release),
        libc::SIGTSTP => PTY_SIGTSTP.store(true, Ordering::Release),
        _ => {}
    }
    let fd = PTY_SIG_WAKE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte: u8 = 1;
        // SAFETY: `write` to a non-blocking pipe is async-signal-safe.
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
    set_raw_errno(saved);
}

/// Restores the exact prior `sigaction` for `SIGWINCH`, `SIGCONT`, and
/// `SIGTSTP` when the relay exits, so subsequent commands in the same process
/// keep default `^Z` job control.
struct PtyJobSignals {
    prev_winch: Option<libc::sigaction>,
    prev_cont: Option<libc::sigaction>,
    prev_tstp: Option<libc::sigaction>,
}

impl PtyJobSignals {
    fn install(wake_write_fd: RawFd) -> Self {
        PTY_SIGWINCH.store(false, Ordering::Release);
        PTY_SIGCONT.store(false, Ordering::Release);
        PTY_SIGTSTP.store(false, Ordering::Release);
        PTY_SIG_WAKE_FD.store(wake_write_fd, Ordering::Release);

        let prev_winch = install_raw_handler(libc::SIGWINCH);
        let prev_cont = install_raw_handler(libc::SIGCONT);
        let prev_tstp = install_raw_handler(libc::SIGTSTP);

        Self {
            prev_winch,
            prev_cont,
            prev_tstp,
        }
    }

    #[inline]
    fn take_winch(&self) -> bool {
        PTY_SIGWINCH.swap(false, Ordering::AcqRel)
    }

    #[inline]
    fn take_cont(&self) -> bool {
        PTY_SIGCONT.swap(false, Ordering::AcqRel)
    }

    #[inline]
    fn take_tstp(&self) -> bool {
        PTY_SIGTSTP.swap(false, Ordering::AcqRel)
    }

    #[inline]
    fn clear_stop_cont(&self) {
        PTY_SIGTSTP.store(false, Ordering::Release);
        PTY_SIGCONT.store(false, Ordering::Release);
    }
}

impl Drop for PtyJobSignals {
    fn drop(&mut self) {
        PTY_SIG_WAKE_FD.store(-1, Ordering::Release);
        if let Some(prev) = self.prev_tstp.take() {
            restore_raw_handler(libc::SIGTSTP, &prev);
        }
        if let Some(prev) = self.prev_cont.take() {
            restore_raw_handler(libc::SIGCONT, &prev);
        }
        if let Some(prev) = self.prev_winch.take() {
            restore_raw_handler(libc::SIGWINCH, &prev);
        }
        PTY_SIGWINCH.store(false, Ordering::Release);
        PTY_SIGCONT.store(false, Ordering::Release);
        PTY_SIGTSTP.store(false, Ordering::Release);
    }
}

fn install_raw_handler(sig: libc::c_int) -> Option<libc::sigaction> {
    let mut prev = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    let mut act = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: `pty_job_signal_handler` is async-signal-safe and preserves errno.
    unsafe {
        (*act.as_mut_ptr()).sa_sigaction =
            pty_job_signal_handler as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut (*act.as_mut_ptr()).sa_mask);
        (*act.as_mut_ptr()).sa_flags = libc::SA_RESTART;
        if libc::sigaction(sig, act.as_ptr(), prev.as_mut_ptr()) == 0 {
            Some(prev.assume_init())
        } else {
            None
        }
    }
}

fn restore_raw_handler(sig: libc::c_int, prev: &libc::sigaction) {
    // SAFETY: Restores the exact `sigaction` saved by `install_raw_handler`.
    unsafe {
        libc::sigaction(sig, prev, std::ptr::null_mut());
    }
}

/// Exclusive `SIGTSTP` guard shared with detached (`setsid`) non-`child_io`
/// launchers (`spawn_shell_tee`, `spawn_shell_prefixed`, `spawn_command_capture`)
/// so `^Z` pauses the detached child tree with `SIGSTOP` and resumes it with
/// `SIGCONT` while coordinating with `TERMINAL_CLAIMED`.
pub(crate) struct DetachedJobStopGuard {
    // Drop `signals` BEFORE `_claim` so prior dispositions are restored before
    // releasing `TERMINAL_CLAIMED`.
    signals: PtyJobSignals,
    _claim: SignalClaim,
}

impl DetachedJobStopGuard {
    pub(crate) fn try_install(wake_write_fd: RawFd) -> Option<Self> {
        let claim = SignalClaim::try_claim()?;
        let signals = PtyJobSignals::install(wake_write_fd);
        Some(Self {
            signals,
            _claim: claim,
        })
    }

    #[inline]
    pub(crate) fn take_tstp(&self) -> bool {
        self.signals.take_tstp()
    }

    /// Suspends a detached `setsid` child process tree with `SIGSTOP`, stops
    /// LPM with `SIGTSTP`, and resumes the child tree with `SIGCONT` on `fg`/`bg`.
    pub(crate) fn suspend_detached_child(&self, child_pid: u32) {
        let snapshot = crate::ports::descendant_process_snapshot(child_pid);
        signal_pipe_child_tree(child_pid, &snapshot, libc::SIGSTOP, true);
        stop_self_with_signal(libc::SIGTSTP);
        self.signals.clear_stop_cont();
        signal_pipe_child_tree(child_pid, &snapshot, libc::SIGCONT, true);
    }
}

/// Hardens piped launchers outside `child_io` (such as cached tee and prefixed
/// runners) when secret masking is active so children cannot bypass stdout/stderr
/// pipes via `>&0`, `>/dev/tty`, `>$(tty)`, or inherited extra descriptors.
///
/// Returns `true` when the child will be detached into its own session via
/// `setsid()` so the caller can forward `SIGHUP`/`SIGQUIT`/`SIGTSTP`.
pub(crate) fn configure_piped_child_hardening(command: &mut Command) -> bool {
    if !lpm_common::secret_mask::has_active_patterns() {
        command.stdin(Stdio::inherit());
        return false;
    }

    if is_tty(libc::STDIN_FILENO)
        || may_share_open_file(libc::STDIN_FILENO, libc::STDOUT_FILENO)
        || may_share_open_file(libc::STDIN_FILENO, libc::STDERR_FILENO)
    {
        command.stdin(Stdio::null());
    } else {
        command.stdin(Stdio::inherit());
    }

    lpm_common::process_output::harden_piped_command_for_masking(command, false)
}

/// Hardens null-stdin piped launchers (capture, dev-endpoint, orchestrator
/// services) when secret masking is active by detaching `/dev/tty` via
/// `setsid()` and closing inherited extra descriptors `>= 3`.
///
/// Returns `true` when the child will be detached into its own session via
/// `setsid()`.
pub(crate) fn configure_null_stdin_child_hardening(
    command: &mut Command,
    own_process_group: bool,
) -> bool {
    command.stdin(Stdio::null());
    lpm_common::process_output::harden_piped_command_for_masking(command, own_process_group)
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct TestOuterFds {
    pub(crate) stdin: RawFd,
    pub(crate) stdout: RawFd,
    pub(crate) stderr: RawFd,
}

#[derive(Clone, Copy)]
struct OuterFds {
    stdin: RawFd,
    stdout: RawFd,
    stderr: RawFd,
    is_real_stdio: bool,
}

impl Default for OuterFds {
    fn default() -> Self {
        Self {
            stdin: libc::STDIN_FILENO,
            stdout: libc::STDOUT_FILENO,
            stderr: libc::STDERR_FILENO,
            is_real_stdio: true,
        }
    }
}

pub(super) fn run(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    #[cfg(test)] test_fds: Option<TestOuterFds>,
    #[cfg(not(test))] _test_fds: Option<()>,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    if stop.is_stopped() {
        return stop.pre_spawn_stopped_result();
    }

    #[cfg(test)]
    let outer = test_fds.map_or_else(OuterFds::default, |fds| OuterFds {
        stdin: fds.stdin,
        stdout: fds.stdout,
        stderr: fds.stderr,
        is_real_stdio: false,
    });
    #[cfg(not(test))]
    let outer = OuterFds::default();

    let stdin_tty = is_tty(outer.stdin);
    let stdout_tty = is_tty(outer.stdout);
    let stderr_tty = is_tty(outer.stderr);
    let allow_raw_stdin = allows_raw_stdin(outer, stdin_tty, stdout_tty, stderr_tty);

    // When neither stdout nor stderr is a terminal, use PTY mode ONLY when raw
    // stdin forwarding is enabled (e.g. `> out.log 2>&1` with TTY stdin). When
    // both outputs are pipes (e.g. `2>&1 | cat`), pipe mode with `/dev/null`
    // stdin and `setsid()` avoids an unused PTY, fails fast on `/dev/tty`
    // reads (`ENXIO`), blocks `$(tty)` / `>&0`, and prevents background `&`
    // jobs from stealing shell input.
    if options.null_stdin || (!stdout_tty && !stderr_tty && !allow_raw_stdin) {
        return run_pipe_mode(command, patterns, stop, options, outer, stdin_tty, on_spawn);
    }

    // Attempt exclusive claim over the outer controlling terminal whenever any
    // stdio stream is a TTY (including `stdin_tty` with piped stdout/stderr,
    // which keeps job control, `/dev/tty`, and `$(tty)` inside the masked
    // inner PTY). A concurrent second relay falls back to pipe mode rather than
    // racing on `tcsetattr`.
    let primary_tty_fd = if stdout_tty {
        outer.stdout
    } else if stderr_tty {
        outer.stderr
    } else {
        outer.stdin
    };
    let Some(outer_guard) = OuterTerminalGuard::try_claim(primary_tty_fd) else {
        return run_pipe_mode(command, patterns, stop, options, outer, stdin_tty, on_spawn);
    };

    run_pty_mode(
        command,
        patterns,
        stop,
        options,
        outer,
        stdin_tty,
        stdout_tty,
        stderr_tty,
        outer_guard,
        on_spawn,
    )
}

#[cfg(test)]
pub(crate) fn run_with_test_fds(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    signals: &crate::execution::ExecutionSignals,
    options: ChildIoOptions<'_>,
    fds: TestOuterFds,
) -> Result<ExitStatus, LpmError> {
    run(
        command,
        PatternSet::merge(patterns),
        StopControl::Signals(signals),
        options,
        Some(fds),
        None,
    )
}

#[cfg(test)]
pub(crate) fn run_cancellable_with_test_fds(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    stop_requested: &AtomicBool,
    options: ChildIoOptions<'_>,
    fds: TestOuterFds,
) -> Result<ExitStatus, LpmError> {
    run(
        command,
        PatternSet::merge(patterns),
        StopControl::Flag(stop_requested),
        options,
        Some(fds),
        None,
    )
}

enum ReadOutcome {
    Data,
    NoData,
    Eof,
    OutBroken,
}

enum FlushOutcome {
    Flushed,
    WouldBlock,
    Broken,
}

/// Shared reusable read scratch buffer owned by the single-threaded relay loop.
struct ReadScratch {
    read_buf: Vec<u8>,
}

impl ReadScratch {
    fn new() -> Self {
        Self {
            read_buf: vec![0u8; READ_BUF_BYTES],
        }
    }
}

impl Drop for ReadScratch {
    fn drop(&mut self) {
        self.read_buf.zeroize();
    }
}

/// One mirrored output stream with a non-blocking outward backlog driven by
/// `POLLOUT` in the main relay `poll()` loop.
///
/// While `pending_out` is non-empty, the main loop pauses `POLLIN` on `reader`
/// (propagating natural backpressure to the child with bounded RAM) and polls
/// `out_fd` for `POLLOUT` alongside `wake_fd` and `shim.event_fd()`. That
/// ensures `SIGINT`, `SIGTERM`, `SIGTSTP`, and `SIGHUP` are never delayed
/// behind a full outer pipe or XOFF'd terminal, with zero CPU busy-spinning.
struct RelayStream {
    reader: Option<OwnedFd>,
    out_fd: Option<RawFd>,
    is_terminal: bool,
    is_regular_or_null: bool,
    is_pipe: bool,
    masker: ActiveStreamMasker,
    last_data_at: Option<Instant>,
    pending_out: Vec<u8>,
    pending_out_off: usize,
    stalled_since: Option<Instant>,
}

impl RelayStream {
    fn new(
        reader: OwnedFd,
        out_fd: Option<RawFd>,
        is_terminal: bool,
        patterns: Arc<PatternSet>,
    ) -> io::Result<Self> {
        set_nonblocking(reader.as_raw_fd(), true)?;
        let is_regular_or_null = out_fd.is_some_and(is_regular_file_or_dev_null);
        let is_pipe = !is_regular_or_null && !is_terminal && out_fd.is_some_and(is_fifo);
        Ok(Self {
            reader: Some(reader),
            out_fd,
            is_terminal,
            is_regular_or_null,
            is_pipe,
            masker: ActiveStreamMasker::from_pattern_set_with_capacity(
                patterns,
                MASKER_INITIAL_CAPACITY,
            ),
            last_data_at: None,
            pending_out: Vec::with_capacity(READ_BUF_BYTES + 1024),
            pending_out_off: 0,
            stalled_since: None,
        })
    }

    #[inline]
    fn reader_fd(&self) -> Option<RawFd> {
        self.reader.as_ref().map(AsRawFd::as_raw_fd)
    }

    #[inline]
    fn out_fd(&self) -> Option<RawFd> {
        self.out_fd
    }

    #[inline]
    fn has_pending_out(&self) -> bool {
        self.pending_out_off < self.pending_out.len()
    }

    fn close_reader(&mut self) {
        self.reader = None;
    }

    fn clear_pending(&mut self) {
        self.pending_out.zeroize();
        self.pending_out.clear();
        self.pending_out_off = 0;
        self.stalled_since = None;
        if self.pending_out.capacity() > MAX_OUT_BUF_RETAINED_CAP {
            self.pending_out.shrink_to(READ_BUF_BYTES + 1024);
        }
    }

    fn abort_broken_output(&mut self) {
        self.clear_pending();
        self.close_reader();
        self.out_fd = None;
    }

    fn try_flush_pending(&mut self, now: Instant, pollout_confirmed: bool) -> FlushOutcome {
        if !self.has_pending_out() {
            self.clear_pending();
            return FlushOutcome::Flushed;
        }
        let Some(fd) = self.out_fd else {
            self.clear_pending();
            return FlushOutcome::Flushed;
        };

        if self.is_regular_or_null {
            while self.pending_out_off < self.pending_out.len() {
                let slice = &self.pending_out[self.pending_out_off..];
                // SAFETY: `fd` is a regular file or `/dev/null` and `slice` is valid.
                let n = unsafe { libc::write(fd, slice.as_ptr().cast(), slice.len()) };
                if n > 0 {
                    self.pending_out_off += n as usize;
                    self.stalled_since = None;
                    continue;
                }
                if n == 0 {
                    self.abort_broken_output();
                    return FlushOutcome::Broken;
                }
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.abort_broken_output();
                return FlushOutcome::Broken;
            }
            self.clear_pending();
            return FlushOutcome::Flushed;
        }

        // Pipes, sockets, and TTYs: never set `O_NONBLOCK` on an inherited fd
        // (which is shared across open file descriptions). Instead, probe
        // writability with `poll(POLLOUT, 0)` and write `<= PIPE_BUF` chunks
        // (512 on macOS, 4096 on Linux), which POSIX guarantees will not block
        // right after `POLLOUT`. Cap total bytes per tick at `READ_BUF_BYTES`
        // so one busy stream never starves signal handling or sibling streams.
        let mut written_this_tick = 0usize;
        let mut confirmed = pollout_confirmed;
        while self.pending_out_off < self.pending_out.len() && written_this_tick < READ_BUF_BYTES {
            if !confirmed {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: Valid single-element `pollfd`.
                let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    self.abort_broken_output();
                    return FlushOutcome::Broken;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    self.abort_broken_output();
                    return FlushOutcome::Broken;
                }
                if rc == 0 || (pfd.revents & libc::POLLOUT) == 0 {
                    self.stalled_since.get_or_insert(now);
                    self.compact_pending_if_needed();
                    return FlushOutcome::WouldBlock;
                }
            }
            confirmed = false;

            let remaining = &self.pending_out[self.pending_out_off..];
            let chunk_len = max_nonblocking_write_len(
                fd,
                remaining.len().min(READ_BUF_BYTES - written_this_tick),
                self.is_pipe,
                self.is_terminal,
            );
            // SAFETY: `fd` is an open output descriptor and `remaining[..chunk_len]` is valid.
            let n = unsafe { libc::write(fd, remaining.as_ptr().cast(), chunk_len) };
            if n > 0 {
                let n = n as usize;
                self.pending_out_off += n;
                written_this_tick += n;
                self.stalled_since = None;
                continue;
            }
            if n == 0 {
                self.abort_broken_output();
                return FlushOutcome::Broken;
            }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    self.stalled_since.get_or_insert(now);
                    self.compact_pending_if_needed();
                    return FlushOutcome::WouldBlock;
                }
                _ => {
                    self.abort_broken_output();
                    return FlushOutcome::Broken;
                }
            }
        }

        if self.pending_out_off >= self.pending_out.len() {
            self.clear_pending();
            FlushOutcome::Flushed
        } else {
            self.compact_pending_if_needed();
            FlushOutcome::WouldBlock
        }
    }

    fn compact_pending_if_needed(&mut self) {
        if self.pending_out_off >= 4096 && self.pending_out_off < self.pending_out.len() {
            let remaining = self.pending_out.len() - self.pending_out_off;
            self.pending_out.copy_within(self.pending_out_off.., 0);
            self.pending_out[remaining..].zeroize();
            self.pending_out.truncate(remaining);
            self.pending_out_off = 0;
        }
    }

    fn read_and_mask(
        &mut self,
        scratch: &mut ReadScratch,
        typing_active: bool,
        now: Instant,
    ) -> ReadOutcome {
        if self.has_pending_out() {
            return ReadOutcome::NoData;
        }
        let Some(fd) = self.reader_fd() else {
            return ReadOutcome::Eof;
        };
        // SAFETY: `fd` is owned by `self.reader` and `read_buf` is initialized.
        let n = unsafe {
            libc::read(
                fd,
                scratch.read_buf.as_mut_ptr().cast(),
                scratch.read_buf.len(),
            )
        };
        if n == 0 {
            self.close_reader();
            return ReadOutcome::Eof;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted || err.kind() == io::ErrorKind::WouldBlock {
                return ReadOutcome::NoData;
            }
            // PTY master yields `EIO` once every slave descriptor closes.
            self.close_reader();
            return ReadOutcome::Eof;
        }
        let n = n as usize;
        self.last_data_at = Some(now);
        if self.is_terminal {
            self.masker
                .set_min_hold(if typing_active { MIN_PATTERN_BYTES } else { 0 });
        }
        if self.out_fd.is_some() {
            self.masker
                .feed(&scratch.read_buf[..n], &mut self.pending_out);
            if matches!(self.try_flush_pending(now, false), FlushOutcome::Broken) {
                return ReadOutcome::OutBroken;
            }
        }
        ReadOutcome::Data
    }

    fn next_release_deadline(
        &self,
        last_stdin_at: Option<Instant>,
        now: Instant,
        timers: InterposerTimers,
    ) -> Option<(Instant, Release)> {
        if self.has_pending_out() {
            return None;
        }
        stream_idle_deadline(
            &self.masker,
            self.is_terminal,
            self.last_data_at,
            last_stdin_at,
            now,
            timers,
        )
    }

    fn release_if_due(
        &mut self,
        last_stdin_at: Option<Instant>,
        now: Instant,
        timers: InterposerTimers,
    ) -> FlushOutcome {
        let Some((deadline, how)) = self.next_release_deadline(last_stdin_at, now, timers) else {
            return FlushOutcome::Flushed;
        };
        if now < deadline {
            return FlushOutcome::Flushed;
        }
        self.last_data_at = Some(now);
        if self.out_fd.is_some() {
            self.masker.release(how, &mut self.pending_out);
            self.try_flush_pending(now, false)
        } else {
            FlushOutcome::Flushed
        }
    }

    fn release_now(&mut self, how: Release, now: Instant) -> FlushOutcome {
        if self.masker.pending() == 0 {
            return self.try_flush_pending(now, false);
        }
        if self.out_fd.is_some() {
            self.masker.release(how, &mut self.pending_out);
            self.try_flush_pending(now, false)
        } else {
            FlushOutcome::Flushed
        }
    }

    fn finish_into_pending(&mut self) {
        self.close_reader();
        if self.out_fd.is_some() {
            self.masker.finish(&mut self.pending_out);
        } else {
            self.clear_pending();
        }
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        self.pending_out.zeroize();
    }
}

fn allows_raw_stdin(outer: OuterFds, stdin_tty: bool, stdout_tty: bool, stderr_tty: bool) -> bool {
    let out_is_same_tty_or_file = |fd: RawFd, fd_is_tty: bool| -> bool {
        if fd_is_tty {
            same_open_file(outer.stdin, fd)
        } else {
            is_regular_file_or_dev_null(fd)
        }
    };
    stdin_tty
        && out_is_same_tty_or_file(outer.stdout, stdout_tty)
        && out_is_same_tty_or_file(outer.stderr, stderr_tty)
}

/// Computes a non-blocking write size for `fd` right after `POLLOUT` confirmed
/// writability, without mutating `O_NONBLOCK` on an inherited descriptor.
#[inline]
fn max_nonblocking_write_len(
    fd: RawFd,
    max_remaining: usize,
    is_pipe: bool,
    is_terminal: bool,
) -> usize {
    #[cfg(target_os = "macos")]
    if is_pipe {
        // XNU `fstat` on an *anonymous* pipe (`st_dev == 0 && st_nlink == 0`)
        // reports the live buffer capacity in `st_blksize` (4 KiB under KVA
        // pressure, 16 KiB default, 64 KiB expanded) and exact unread bytes in
        // `st_size`. Named FIFOs (`mkfifo`) have a filesystem `st_dev != 0`,
        // `st_nlink >= 1`, an 8 KiB socket buffer, and always report
        // `st_size == 0`, so they must fall back to `PIPE_BUF`.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: `stat` is valid writable storage for `fstat`.
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0 {
            // SAFETY: `fstat` succeeded.
            let stat = unsafe { stat.assume_init() };
            if stat.st_dev == 0 && stat.st_nlink == 0 {
                let cap = usize::try_from(stat.st_blksize).unwrap_or(0).min(65_536);
                let used = usize::try_from(stat.st_size).unwrap_or(0);
                let free = cap.saturating_sub(used);
                if cap >= libc::PIPE_BUF && free >= libc::PIPE_BUF {
                    return max_remaining.min(free);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if is_terminal {
        // Linux `n_tty` wakes `POLLOUT` at `WAKEUP_CHARS` (256 bytes) free.
        let _ = (fd, is_pipe);
        return max_remaining.min(256);
    }
    let _ = (fd, is_pipe, is_terminal);
    max_remaining.min(libc::PIPE_BUF)
}

/// Suspends LPM with `SIGTSTP` after the child has already exited while
/// flushing a stalled downstream pipe (e.g. `lpm run build | less` + `^Z`).
fn stop_self_post_exit(wake: &SignalWake, pty_ctx: Option<(&mut OuterTerminalGuard, RawFd, bool)>) {
    if let Some((outer_guard, primary_tty_fd, allow_raw_stdin)) = pty_ctx {
        outer_guard.restore();
        stop_self_with_signal(libc::SIGTSTP);
        wake.drain();
        if let Some(ps) = &wake.pty_signals {
            ps.clear_stop_cont();
        }
        outer_guard.refresh_saved();
        if allow_raw_stdin && foreground_state(primary_tty_fd).runs_in_foreground() {
            let _ = outer_guard.enter_raw();
        }
    } else {
        stop_self_with_signal(libc::SIGTSTP);
        wake.drain();
        if let Some(ps) = &wake.pty_signals {
            ps.clear_stop_cont();
        }
    }
}

/// Flushes any remaining masked bytes queued in `streams` after the main relay
/// loop terminates. On normal exit, waits patiently for a slow downstream
/// reader (e.g. `less`) so trailing output is never dropped, while still
/// waking immediately on `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT`/`SIGTSTP` or
/// `stop_requested` so a stalled outer pipe never traps LPM uninterruptibly.
fn drain_remaining_pending(
    streams: &mut [RelayStream],
    stop_was_sent: bool,
    stop: &StopControl<'_>,
    wake: &SignalWake,
    mut pty_ctx: Option<(&mut OuterTerminalGuard, RawFd, bool)>,
) {
    let stop_signaled = |wake: &SignalWake| -> bool {
        stop.is_stopped()
            || wake.sighup.load(Ordering::Acquire)
            || wake.sigquit.load(Ordering::Acquire)
    };
    let mut deadline = if stop_was_sent || stop_signaled(wake) {
        Some(Instant::now() + POST_STOP_WRITE_STALL_TIMEOUT)
    } else {
        None
    };

    loop {
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_tstp)
        {
            stop_self_post_exit(
                wake,
                pty_ctx.as_mut().map(|(g, fd, raw)| (&mut **g, *fd, *raw)),
            );
        }
        let now = Instant::now();
        if deadline.is_none() && stop_signaled(wake) {
            deadline = Some(now + POST_STOP_WRITE_STALL_TIMEOUT);
        }
        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 4];
        let mut indices = [usize::MAX; 4];
        let mut nfds: usize = 0;

        for (idx, stream) in streams.iter_mut().enumerate() {
            if !stream.has_pending_out() {
                continue;
            }
            if matches!(
                stream.try_flush_pending(now, false),
                FlushOutcome::WouldBlock
            ) && let Some(ofd) = stream.out_fd()
            {
                pfds[nfds] = libc::pollfd {
                    fd: ofd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                indices[nfds] = idx;
                nfds += 1;
            }
        }
        if nfds == 0 {
            return;
        }
        let wake_slot = nfds;
        pfds[nfds] = libc::pollfd {
            fd: wake.fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;

        let timeout_ms = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return;
                }
                rem.as_millis().clamp(1, 25) as libc::c_int
            }
            None => {
                if matches!(stop, StopControl::Flag(_)) {
                    25
                } else {
                    250
                }
            }
        };
        // SAFETY: `pfds` has `nfds` valid entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if pfds[wake_slot].revents != 0 {
            wake.drain();
        }
        let after = Instant::now();
        if deadline.is_none() && stop_signaled(wake) {
            deadline = Some(after + POST_STOP_WRITE_STALL_TIMEOUT);
        }
        for slot in 0..wake_slot {
            let revents = pfds[slot].revents;
            if revents == 0 {
                continue;
            }
            let sidx = indices[slot];
            if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                streams[sidx].abort_broken_output();
            } else if (revents & libc::POLLOUT) != 0 {
                let _ = streams[sidx].try_flush_pending(after, true);
            }
        }
    }
}

struct SignalWake {
    read: UnixStream,
    write_fd: RawFd,
    sighup: Arc<AtomicBool>,
    sigquit: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
    pty_signals: Option<PtyJobSignals>,
    _write_keepalive: UnixStream,
    _handled: lpm_common::termination::HandledSignals,
}

impl SignalWake {
    fn new(install_job_signals: bool) -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        let write_fd = write.as_raw_fd();
        let sighup = Arc::new(AtomicBool::new(false));
        let sigquit = Arc::new(AtomicBool::new(false));

        // Preserve `SIG_IGN` on `SIGHUP`/`SIGQUIT` (e.g. `nohup lpm run ... &`)
        // so neither LPM nor spawned children lose an inherited ignore.
        let handle_hup = !signal_is_ignored(signal_hook::consts::SIGHUP);
        let handle_quit = !signal_is_ignored(signal_hook::consts::SIGQUIT);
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

        let mut registrations = Vec::with_capacity(8);
        if handle_hup {
            registrations.push(signal_hook::flag::register(
                signal_hook::consts::SIGHUP,
                Arc::clone(&sighup),
            )?);
            registrations.push(signal_hook::low_level::pipe::register(
                signal_hook::consts::SIGHUP,
                write.try_clone()?,
            )?);
        }
        if handle_quit {
            registrations.push(signal_hook::flag::register(
                signal_hook::consts::SIGQUIT,
                Arc::clone(&sigquit),
            )?);
            registrations.push(signal_hook::low_level::pipe::register(
                signal_hook::consts::SIGQUIT,
                write.try_clone()?,
            )?);
        }
        for sig in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGCHLD,
        ] {
            registrations.push(signal_hook::low_level::pipe::register(
                sig,
                write.try_clone()?,
            )?);
        }

        // Keep `write` alive in `_write_keepalive` for `PtyJobSignals` (which
        // writes to `write_fd` from raw `sigaction` handlers); `Drop` removes
        // `pty_signals` before `_write_keepalive` is closed.
        let pty_signals = if install_job_signals {
            Some(PtyJobSignals::install(write_fd))
        } else {
            None
        };

        Ok(Self {
            read,
            write_fd,
            sighup,
            sigquit,
            registrations,
            pty_signals,
            _write_keepalive: write,
            _handled: handled,
        })
    }

    #[inline]
    fn fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    #[inline]
    fn write_fd(&self) -> RawFd {
        self.write_fd
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        while matches!(io::Read::read(&mut &self.read, &mut buf), Ok(n) if n > 0) {}
    }
}

impl Drop for SignalWake {
    fn drop(&mut self) {
        // Drop raw `SIGTSTP`/`SIGCONT`/`SIGWINCH` handlers first while
        // `write_fd` is still valid, then unregister `signal_hook` pipes.
        self.pty_signals = None;
        for reg in self.registrations.drain(..) {
            signal_hook::low_level::unregister(reg);
        }
    }
}

/// Pipe-only interposer mode (all stdio streams are non-terminals, or another
/// relay already holds exclusive ownership of the outer controlling terminal).
fn run_pipe_mode(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    outer: OuterFds,
    stdin_tty: bool,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    let detach_ctty = outer.is_real_stdio && has_controlling_tty();
    // Only install process-wide `PtyJobSignals` in `setsid` pipe mode when we
    // hold the exclusive terminal/signal claim so concurrent relays never
    // overwrite each other's saved `SIGTSTP` disposition. `signal_claim` is
    // declared BEFORE `wake` so Rust drops `wake` first, restoring handlers
    // before releasing the claim.
    let signal_claim = if detach_ctty {
        SignalClaim::try_claim()
    } else {
        None
    };
    let wake = SignalWake::new(signal_claim.is_some())?;
    let shared_out_err = same_open_file(outer.stdout, outer.stderr);

    let (out_r, out_w) = open_pipe_cloexec()?;
    let (err_r, err_w) = if shared_out_err {
        (None, None)
    } else {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    };

    if options.null_stdin
        || stdin_tty
        || may_share_open_file(outer.stdin, outer.stdout)
        || may_share_open_file(outer.stdin, outer.stderr)
    {
        // Piped outputs with TTY stdin (e.g. `2>&1 | cat`), fallback relays
        // when another relay owns the terminal, and shared writable
        // sockets/files across stdin and stdout/stderr must receive `/dev/null`
        // so `>&0`, `>$(tty)`, and background `&` reads cannot bypass masking
        // or steal shell input.
        command.stdin(Stdio::null());
    } else if outer.stdin == libc::STDIN_FILENO {
        command.stdin(Stdio::inherit());
    } else {
        // SAFETY: Test-only custom stdin fd duplicated for the child.
        let dup_in = unsafe { libc::fcntl(outer.stdin, libc::F_DUPFD_CLOEXEC, 3) };
        if dup_in < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: `dup_in` is a fresh owned fd.
        command.stdin(Stdio::from(unsafe { OwnedFd::from_raw_fd(dup_in) }));
    }

    if shared_out_err {
        let dup_err = dup_owned_cloexec(&out_w)?;
        command.stdout(Stdio::from(out_w));
        command.stderr(Stdio::from(dup_err));
    } else {
        command.stdout(Stdio::from(out_w));
        command.stderr(Stdio::from(err_w.expect("separate stderr pipe write end")));
    }

    let extra_fds = if outer.is_real_stdio {
        collect_inherited_extra_fds(&[])
    } else {
        Vec::new()
    };
    if detach_ctty || !extra_fds.is_empty() {
        // SAFETY: Only async-signal-safe `setsid` and `close` calls run in `pre_exec`.
        unsafe {
            command.pre_exec(move || {
                if detach_ctty && libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                for &fd in &extra_fds {
                    if fd >= 3 {
                        libc::close(fd);
                    }
                }
                Ok(())
            });
        }
    }

    let _directory = crate::shell::reach_directory_through_drive(command)?;
    let spawn_result = crate::env_access::spawn(command);
    // Drop the write ends owned by `command` immediately so the parent holds
    // ZERO pipe write fds and sees immediate EOF when the child exits.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = spawn_result?;
    if let Some(notify) = on_spawn {
        notify(child.id(), false);
    }

    let mut scratch = ReadScratch::new();
    let mut streams = Vec::with_capacity(2);
    streams.push(RelayStream::new(
        out_r,
        Some(outer.stdout),
        false,
        Arc::clone(&patterns),
    )?);
    if let Some(err_r) = err_r {
        streams.push(RelayStream::new(
            err_r,
            Some(outer.stderr),
            false,
            patterns,
        )?);
    }

    let mut exit_status: Option<ExitStatus> = None;
    let mut child_exited_at: Option<Instant> = None;
    let mut post_exit_silence = Duration::ZERO;
    let mut post_exit_reader_wait = Duration::ZERO;

    let mut stop_sent_at: Option<Instant> = None;
    let mut stop_sig_sent: libc::c_int = 0;
    let mut stop_retried = false;
    let mut stop_escalated = false;
    let mut stop_snapshot: Option<crate::ports::DescendantProcessSnapshot> = None;
    let mut hup_forwarded = false;
    let mut quit_forwarded = false;

    wake.drain();
    let mut check_child = true;

    loop {
        let now = Instant::now();

        if exit_status.is_none() {
            // Non-blocking stop state machine: signal child & descendants while
            // keeping the `poll()` loop pumping so large shutdown output never
            // deadlocks on a full pipe.
            let active_stop_sig = stop.stop_signal().or_else(|| {
                if quit_forwarded {
                    Some(libc::SIGQUIT)
                } else if wake.sigquit.swap(false, Ordering::AcqRel) {
                    quit_forwarded = true;
                    Some(libc::SIGQUIT)
                } else {
                    None
                }
            });
            if let Some(sig) = active_stop_sig {
                if stop_sent_at.is_none() {
                    let pid = child.id();
                    let snapshot = crate::ports::descendant_process_snapshot(pid);
                    signal_pipe_child_tree(pid, &snapshot, sig, detach_ctty);
                    if sig == libc::SIGQUIT {
                        signal_pipe_child_tree(pid, &snapshot, libc::SIGCONT, detach_ctty);
                    }
                    stop_snapshot = Some(snapshot);
                    stop_sent_at = Some(now);
                    stop_sig_sent = sig;
                    check_child = true;
                } else if !stop_retried
                    && stop_sig_sent != libc::SIGKILL
                    && stop_sent_at.is_some_and(|at| {
                        now.saturating_duration_since(at) >= STOP_POLITE_RETRY_DELAY
                    })
                {
                    if let Some(snapshot) = &stop_snapshot {
                        signal_pipe_child_tree(child.id(), snapshot, stop_sig_sent, detach_ctty);
                    }
                    stop_retried = true;
                    check_child = true;
                } else if !stop_escalated
                    && stop_sent_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT)
                {
                    if let Some(snapshot) = &stop_snapshot {
                        signal_pipe_child_tree(child.id(), snapshot, libc::SIGKILL, detach_ctty);
                    }
                    let _ = child.kill();
                    stop_escalated = true;
                    check_child = true;
                }
            } else if !hup_forwarded && wake.sighup.swap(false, Ordering::AcqRel) {
                hup_forwarded = true;
                let pid = child.id();
                let snapshot = crate::ports::descendant_process_snapshot(pid);
                signal_pipe_child_tree(pid, &snapshot, libc::SIGHUP, detach_ctty);
                signal_pipe_child_tree(pid, &snapshot, libc::SIGCONT, detach_ctty);
                stop_snapshot = Some(snapshot);
                check_child = true;
            } else if detach_ctty
                && wake
                    .pty_signals
                    .as_ref()
                    .is_some_and(PtyJobSignals::take_tstp)
            {
                // Flush held output non-blockingly before suspending. Because a
                // `setsid` child is an orphaned process group from the kernel's
                // perspective, the kernel silently drops `SIGTSTP` on default
                // disposition — send `SIGSTOP` to actually pause it, then
                // `SIGCONT` on resume.
                for stream in &mut streams {
                    if !stream.has_pending_out() {
                        let _ = stream.release_now(Release::Raw, now);
                    }
                }
                let pid = child.id();
                let snapshot = crate::ports::descendant_process_snapshot(pid);
                signal_pipe_child_tree(pid, &snapshot, libc::SIGSTOP, detach_ctty);
                stop_self_with_signal(libc::SIGTSTP);
                wake.drain();
                if let Some(ps) = &wake.pty_signals {
                    ps.clear_stop_cont();
                }
                signal_pipe_child_tree(pid, &snapshot, libc::SIGCONT, detach_ctty);
                check_child = true;
            }

            if check_child {
                check_child = false;
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if let Some(snapshot) = stop_snapshot.take() {
                            snapshot.signal_surviving_descendants(child.id(), libc::SIGKILL);
                        }
                        exit_status = Some(status);
                        child_exited_at = Some(now);
                        post_exit_silence = Duration::ZERO;
                        post_exit_reader_wait = Duration::ZERO;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let _ = crate::ports::terminate_child_process_tree(&mut child);
                        for stream in &mut streams {
                            stream.finish_into_pending();
                        }
                        drain_remaining_pending(&mut streams, true, &stop, &wake, None);
                        return Err(error.into());
                    }
                }
            }
        } else {
            if stop_sent_at.is_none()
                && (stop.is_stopped()
                    || hup_forwarded
                    || quit_forwarded
                    || wake.sighup.load(Ordering::Acquire)
                    || wake.sigquit.load(Ordering::Acquire))
            {
                // Stop signal arrived before or after child exit while flushing
                // a stalled outer backlog: arm the post-stop stall abort budget.
                stop_sent_at = Some(now);
                stop_sig_sent = stop.stop_signal().unwrap_or_else(|| {
                    if quit_forwarded || wake.sigquit.load(Ordering::Acquire) {
                        libc::SIGQUIT
                    } else {
                        libc::SIGHUP
                    }
                });
            }
            if wake
                .pty_signals
                .as_ref()
                .is_some_and(PtyJobSignals::take_tstp)
            {
                stop_self_post_exit(&wake, None);
            }
        }

        // If stopping and an outer pipe has stayed unwritable past the stall
        // budget, drop that broken/unread stream so shutdown finishes promptly.
        if stop_sent_at.is_some() {
            for stream in &mut streams {
                if stream.stalled_since.is_some_and(|at| {
                    now.saturating_duration_since(at) >= POST_STOP_WRITE_STALL_TIMEOUT
                }) {
                    stream.abort_broken_output();
                    check_child = true;
                }
            }
        }

        // Flush any due idle timers on streams that are not backed up.
        for stream in &mut streams {
            let _ = stream.release_if_due(None, now, options.timers);
        }

        let any_pending_out = streams.iter().any(RelayStream::has_pending_out);
        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if child_exited_at.is_some() && !any_pending_out {
            if !any_reader_open
                || post_exit_silence >= options.timers.post_exit_drain
                || post_exit_reader_wait >= options.timers.post_exit_max_drain
            {
                break;
            }
        } else if stop_escalated
            && stop_sent_at.is_some_and(|at| {
                now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT + Duration::from_millis(500)
            })
        {
            break;
        }

        let timeout_ms = compute_poll_timeout_ms(
            &streams,
            None,
            child_exited_at.is_some() && !any_pending_out,
            post_exit_silence,
            post_exit_reader_wait,
            matches!(stop, StopControl::Flag(_)) || stop_sent_at.is_some(),
            now,
            options.timers,
        );

        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 5];
        let mut nfds: usize = 0;

        let wake_slot = nfds;
        pfds[nfds] = libc::pollfd {
            fd: wake.fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;

        let mut read_slots = [None; 2];
        let mut write_slots = [None; 2];
        for (idx, stream) in streams.iter().enumerate() {
            if stream.has_pending_out() {
                if let Some(ofd) = stream.out_fd() {
                    write_slots[idx] = Some(nfds);
                    pfds[nfds] = libc::pollfd {
                        fd: ofd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    nfds += 1;
                }
            } else if let Some(rfd) = stream.reader_fd() {
                read_slots[idx] = Some(nfds);
                pfds[nfds] = libc::pollfd {
                    fd: rfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }
        }

        let poll_start = Instant::now();
        // SAFETY: `pfds` has `nfds` initialized entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        let after_poll = Instant::now();
        let poll_elapsed = after_poll.saturating_duration_since(poll_start);

        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                check_child = true;
                continue;
            }
            let _ = crate::ports::terminate_child_process_tree(&mut child);
            for stream in &mut streams {
                stream.finish_into_pending();
            }
            drain_remaining_pending(&mut streams, true, &stop, &wake, None);
            return Err(err.into());
        }

        if pfds[wake_slot].revents != 0 {
            wake.drain();
            check_child = true;
        }
        if rc == 0 || stop_sent_at.is_some() {
            check_child = true;
        }

        let mut read_any_data = false;
        for (idx, stream) in streams.iter_mut().enumerate() {
            if let Some(slot) = write_slots[idx] {
                let revents = pfds[slot].revents;
                if revents != 0 {
                    if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        stream.abort_broken_output();
                        check_child = true;
                    } else if (revents & libc::POLLOUT) != 0
                        && matches!(
                            stream.try_flush_pending(after_poll, true),
                            FlushOutcome::Broken
                        )
                    {
                        check_child = true;
                    }
                } else {
                    // `poll` returned while this fd was not writable: arm
                    // `stalled_since` even if the prior flush exited on the
                    // `READ_BUF_BYTES` per-tick cap without hitting `WouldBlock`.
                    stream.stalled_since.get_or_insert(after_poll);
                }
            }
            if let Some(slot) = read_slots[idx] {
                let revents = pfds[slot].revents;
                if revents != 0 {
                    match stream.read_and_mask(&mut scratch, false, after_poll) {
                        ReadOutcome::Data => read_any_data = true,
                        ReadOutcome::Eof | ReadOutcome::OutBroken => check_child = true,
                        ReadOutcome::NoData => {}
                    }
                }
            }
        }

        // Advance post-exit drain budgets ONLY when we were waiting on child
        // pipes (not when backpressured on a slow downstream reader like `less`).
        if child_exited_at.is_some() && !any_pending_out {
            post_exit_reader_wait = post_exit_reader_wait.saturating_add(poll_elapsed);
            if read_any_data {
                post_exit_silence = Duration::ZERO;
            } else {
                post_exit_silence = post_exit_silence.saturating_add(poll_elapsed);
            }
        }
    }

    for stream in &mut streams {
        stream.finish_into_pending();
    }
    drain_remaining_pending(
        &mut streams,
        stop_sent_at.is_some() || hup_forwarded || quit_forwarded,
        &stop,
        &wake,
        None,
    );
    drop(streams);

    let status = match exit_status {
        Some(status) => status,
        None => {
            let _ = child.kill();
            child
                .try_wait()
                .ok()
                .flatten()
                .unwrap_or_else(|| ExitStatus::from_raw(stop_sig_sent.max(1)))
        }
    };
    let result = stop.check_result(status)?;
    if quit_forwarded || wake.sigquit.load(Ordering::Acquire) {
        return Err(LpmError::ExitCode(128 + libc::SIGQUIT));
    }
    Ok(result)
}

fn signal_pipe_child_tree(
    child_pid: u32,
    snapshot: &crate::ports::DescendantProcessSnapshot,
    sig: libc::c_int,
    child_is_session_leader: bool,
) {
    if let Ok(pid) = libc::pid_t::try_from(child_pid) {
        // SAFETY: Signaling our direct child (or its own pgrp when `setsid` ran).
        unsafe {
            if child_is_session_leader {
                libc::kill(-pid, sig);
            }
            libc::kill(pid, sig);
        }
    }
    snapshot.signal_surviving_descendants(child_pid, sig);
}

/// Full PTY + optional mixed-pipe interposer mode backed by the session-leader
/// shim.
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries the resolved terminal probe state and exclusive terminal guard"
)]
fn run_pty_mode(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    outer: OuterFds,
    stdin_tty: bool,
    stdout_tty: bool,
    stderr_tty: bool,
    mut outer_guard: OuterTerminalGuard,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    crate::env_access::check_spawn_allowed()?;

    let primary_tty_fd = if stdout_tty {
        outer.stdout
    } else if stderr_tty {
        outer.stderr
    } else {
        outer.stdin
    };
    // Raw stdin forwarding is enabled when LPM owns the terminal without a
    // downstream pipe/pager competing for `/dev/tty` in the same foreground
    // process group: every TTY output must match `outer.stdin` and every
    // non-TTY output must be a regular file or `/dev/null` (covers `lpm run dev`,
    // `> out.log`, `2> err.log`, `> log 2>&1`, and `>/dev/null`). When stdout or
    // stderr is a pipe (e.g. `| less` or `| tee log`), keep the outer terminal
    // cooked, give the child `/dev/null` on stdin, and omit `TIOCSCTTY` so
    // `read` / `read </dev/tty` fail fast without hanging, echoing passwords,
    // leaking `$(tty)`, or stealing shell input in background `&` jobs.
    let allow_raw_stdin = allows_raw_stdin(outer, stdin_tty, stdout_tty, stderr_tty);
    let attach_ctty = !(stdin_tty && !allow_raw_stdin);

    let same_tty_out_err = stdout_tty && stderr_tty && same_open_file(outer.stdout, outer.stderr);
    let initial_fg_state = foreground_state(primary_tty_fd);
    let started_foreground = initial_fg_state.runs_in_foreground();

    let spec = ExecSpec::from_command(command, options.arg0)?;
    let (master_fd, slave_fd) = open_pty_pair()?;

    // Initialize inner PTY termios and window size before starting the child:
    // - Foreground with raw stdin: mirror outer terminal's exact termios.
    // - Started in background (`&`): standard cooked modes so we never copy
    //   the shell line-editor's raw `-icanon -echo` flags.
    // - Non-raw mode: outer terminal stays cooked with `OPOST`, so clear
    //   `OPOST` on the inner PTY to avoid `\n` -> `\r\r\n` double translation.
    if let Ok(slave_default) = super::terminal::get_termios(slave_fd.as_raw_fd()) {
        let mut inner_termios = if allow_raw_stdin {
            if started_foreground {
                *outer_guard.saved_termios()
            } else {
                cooked_termios_from(&slave_default)
            }
        } else {
            let mut cooked = cooked_termios_from(&slave_default);
            if (outer_guard.saved_termios().c_oflag & libc::OPOST) != 0 {
                cooked.c_oflag &= !libc::OPOST;
            }
            cooked
        };
        if !allow_raw_stdin {
            inner_termios.c_lflag &= !libc::ECHO;
        }
        let _ = set_termios_now(slave_fd.as_raw_fd(), &inner_termios);
    }
    sync_winsize(primary_tty_fd, master_fd.as_raw_fd());

    // Wire child stdin to the inner PTY slave ONLY when `allow_raw_stdin` is
    // enabled (so keystrokes are actually forwarded to `master_fd`, background
    // `&` jobs get `SIGTTIN`, and `>&0`/`>/dev/tty`/`>$(tty)` are all masked).
    // When outer stdin is a TTY but stdout/stderr is piped (`| less`, `| tee`),
    // give the child `/dev/null` on stdin and skip `TIOCSCTTY` so interactive
    // reads and `/dev/tty` prompts fail fast instead of hanging or echoing
    // passwords, `$(tty)` cannot leak the outer TTY, and background `&` jobs
    // never steal shell keystrokes.
    // When outer stdin is NOT a TTY, inherit it unless it shares an open file
    // with stdout/stderr (writable socket/file `>&0` bypass).
    let stdin_to_slave = allow_raw_stdin;
    let stdin_override = if (stdin_tty && !allow_raw_stdin)
        || (!stdin_tty
            && (may_share_open_file(outer.stdin, outer.stdout)
                || may_share_open_file(outer.stdin, outer.stderr)))
    {
        Some(open_dev_null_readonly()?)
    } else {
        None
    };

    // Set up side pipes for non-TTY stdout/stderr streams (and for distinct TTYs).
    let stdout_to_slave = stdout_tty;
    let stderr_to_slave = same_tty_out_err || (!stdout_tty && stderr_tty);
    let shared_pipe_out_err =
        !stdout_to_slave && !stderr_to_slave && same_open_file(outer.stdout, outer.stderr);

    let (stdout_pipe_r, stdout_pipe_w) = if !stdout_to_slave {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    } else {
        (None, None)
    };
    let (stderr_pipe_r, stderr_pipe_w) = if stderr_to_slave {
        (None, None)
    } else if shared_pipe_out_err {
        let dup_w = dup_owned_cloexec(stdout_pipe_w.as_ref().expect("stdout pipe write end"))?;
        (None, Some(dup_w))
    } else {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    };

    let wake = SignalWake::new(true)?;

    let mut extra_close = Vec::with_capacity(6);
    extra_close.push(wake.fd());
    extra_close.push(wake.write_fd());
    if let Some(r) = &stdout_pipe_r {
        extra_close.push(r.as_raw_fd());
    }
    if let Some(r) = &stderr_pipe_r {
        extra_close.push(r.as_raw_fd());
    }

    let inherited_extra_fds = if outer.is_real_stdio {
        collect_inherited_extra_fds(&[])
    } else {
        Vec::new()
    };

    let shim_stdio = ShimStdio {
        stdin_to_slave,
        stdin_fd_override: stdin_override.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        stdout_to_slave,
        stderr_to_slave,
        stdout_pipe_w: stdout_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        stderr_pipe_w: stderr_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        start_foreground: !stdin_to_slave || started_foreground,
        attach_ctty,
    };

    let master_raw = master_fd.as_raw_fd();
    let mut shim = ShimHandle::spawn(
        &spec,
        master_raw,
        slave_fd,
        shim_stdio,
        &extra_close,
        &inherited_extra_fds,
    )?;

    // Drop `spec` immediately after `EVT_STARTED` to zeroize and release the
    // duplicate plaintext environment buffer instead of holding it for the
    // child's entire lifetime, alongside child-only pipe/override ends.
    drop(spec);
    drop(stdin_override);
    drop(stdout_pipe_w);
    drop(stderr_pipe_w);

    if let Some(notify) = on_spawn
        && let Ok(pid) = u32::try_from(shim.child_pid())
        && pid > 0
    {
        notify(pid, false);
    }

    // Enter raw mode on the outer terminal only when `allow_raw_stdin` is set
    // AND we are not backgrounded.
    if allow_raw_stdin && started_foreground {
        let _ = outer_guard.enter_raw();
    }

    let master_out_fd = if stdout_tty {
        Some(outer.stdout)
    } else if stderr_tty {
        Some(outer.stderr)
    } else if is_fd_writable(outer.stdin) {
        Some(outer.stdin)
    } else {
        None
    };

    let mut scratch = ReadScratch::new();
    let mut streams = Vec::with_capacity(3);
    streams.push(RelayStream::new(
        master_fd,
        master_out_fd,
        true,
        Arc::clone(&patterns),
    )?);
    if let Some(r) = stdout_pipe_r {
        streams.push(RelayStream::new(
            r,
            Some(outer.stdout),
            false,
            Arc::clone(&patterns),
        )?);
    }
    if let Some(r) = stderr_pipe_r {
        streams.push(RelayStream::new(
            r,
            Some(outer.stderr),
            false,
            Arc::clone(&patterns),
        )?);
    }

    let mut pty_state = PtyLoopState {
        stdin_pending: Zeroizing::new([0u8; STDIN_BUF_BYTES]),
        stdin_off: 0,
        stdin_len: 0,
        stdin_eof: false,
        last_stdin_at: None,
        exit_raw_status: None,
        shim_failed: false,
        child_exited_at: None,
        post_exit_silence: Duration::ZERO,
        post_exit_reader_wait: Duration::ZERO,
        typeahead: Zeroizing::new(Vec::new()),
        stop_sent_at: None,
        stop_sig_sent: 0,
        stop_retried: false,
        stop_escalated: false,
        stop_snapshot: None,
        hup_forwarded: false,
        quit_forwarded: false,
        was_foreground: started_foreground,
        suppress_stale_stop_until: None,
    };

    wake.drain();

    loop {
        let now = Instant::now();

        // 1. Handle outer cancellation (`ExecutionSignals`, `stop_requested`, or `SIGQUIT`).
        if pty_state.exit_raw_status.is_none() && !pty_state.shim_failed {
            let active_stop_sig = stop.stop_signal().or_else(|| {
                if pty_state.quit_forwarded {
                    Some(libc::SIGQUIT)
                } else if wake.sigquit.swap(false, Ordering::AcqRel) {
                    pty_state.quit_forwarded = true;
                    Some(libc::SIGQUIT)
                } else {
                    None
                }
            });
            if let Some(sig) = active_stop_sig {
                if pty_state.stop_sent_at.is_none() {
                    if let Ok(cpid) = u32::try_from(shim.child_pid()) {
                        let snapshot = crate::ports::descendant_process_snapshot(cpid);
                        shim.send_cmd(CMD_TERMINATE_TREE, sig);
                        snapshot.signal_surviving_descendants(cpid, sig);
                        pty_state.stop_snapshot = Some(snapshot);
                    } else {
                        shim.send_cmd(CMD_TERMINATE_TREE, sig);
                    }
                    pty_state.stop_sent_at = Some(now);
                    pty_state.stop_sig_sent = sig;
                } else if !pty_state.stop_retried
                    && pty_state.stop_sig_sent != libc::SIGKILL
                    && pty_state.stop_sent_at.is_some_and(|at| {
                        now.saturating_duration_since(at) >= STOP_POLITE_RETRY_DELAY
                    })
                {
                    shim.send_cmd(CMD_TERMINATE_TREE, pty_state.stop_sig_sent);
                    if let (Some(snapshot), Ok(cpid)) =
                        (&pty_state.stop_snapshot, u32::try_from(shim.child_pid()))
                    {
                        snapshot.signal_surviving_descendants(cpid, pty_state.stop_sig_sent);
                    }
                    pty_state.stop_retried = true;
                } else if !pty_state.stop_escalated
                    && pty_state
                        .stop_sent_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT)
                {
                    shim.send_cmd(CMD_TERMINATE_TREE, libc::SIGKILL);
                    if let (Some(snapshot), Ok(cpid)) =
                        (&pty_state.stop_snapshot, u32::try_from(shim.child_pid()))
                    {
                        snapshot.signal_surviving_descendants(cpid, libc::SIGKILL);
                    }
                    pty_state.stop_escalated = true;
                }
            }
        } else if pty_state.stop_sent_at.is_none()
            && (stop.is_stopped()
                || pty_state.hup_forwarded
                || pty_state.quit_forwarded
                || wake.sighup.load(Ordering::Acquire)
                || wake.sigquit.load(Ordering::Acquire))
        {
            // Stop signal arrived before or after child exit while flushing a
            // stalled outer backlog: arm the post-stop stall abort budget.
            pty_state.stop_sent_at = Some(now);
            pty_state.stop_sig_sent = stop.stop_signal().unwrap_or_else(|| {
                if pty_state.quit_forwarded || wake.sigquit.load(Ordering::Acquire) {
                    libc::SIGQUIT
                } else {
                    libc::SIGHUP
                }
            });
        }

        // 2. Handle `SIGHUP`: forward `SIGHUP + SIGCONT` to the child's group
        //    only while the child is still running (preserve flag for post-exit
        //    stall abort otherwise).
        if pty_state.exit_raw_status.is_none()
            && !pty_state.shim_failed
            && !pty_state.hup_forwarded
            && wake.sighup.swap(false, Ordering::AcqRel)
        {
            pty_state.hup_forwarded = true;
            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
        }

        // 3. Handle `SIGWINCH`: propagate outer window size to inner PTY.
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_winch)
            && let Some(mfd) = streams[0].reader_fd()
        {
            sync_winsize(primary_tty_fd, mfd);
            if !attach_ctty && pty_state.exit_raw_status.is_none() && !pty_state.shim_failed {
                shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGWINCH);
            }
        }

        // 4. Handle external `SIGTSTP` (e.g. `lpm run x | less` + `^Z` or
        //    `kill -TSTP <lpm>`). While the child is running, forward `SIGTSTP`
        //    to the child and wait briefly for its `EVT_STOPPED` frame without
        //    dropping any other shim event. After child exit, still mirror
        //    `SIGTSTP` so a stalled pipeline (`lpm run build | less`) suspends
        //    cleanly instead of freezing the shell.
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_tstp)
        {
            if pty_state.exit_raw_status.is_none() && !pty_state.shim_failed {
                shim.send_cmd(CMD_SIGNAL_FG, libc::SIGTSTP);
                match wait_briefly_for_shim_stop(&shim, EXTERNAL_TSTP_WAIT, &mut pty_state) {
                    ExternalStopWait::Stopped => {
                        mirror_stop_and_resume(
                            libc::SIGTSTP,
                            &mut streams,
                            &mut scratch,
                            &mut outer_guard,
                            primary_tty_fd,
                            allow_raw_stdin,
                            &shim,
                            &wake,
                            &mut pty_state.was_foreground,
                        );
                    }
                    ExternalStopWait::TimedOut => {
                        mirror_stop_and_resume(
                            libc::SIGTSTP,
                            &mut streams,
                            &mut scratch,
                            &mut outer_guard,
                            primary_tty_fd,
                            allow_raw_stdin,
                            &shim,
                            &wake,
                            &mut pty_state.was_foreground,
                        );
                        pty_state.suppress_stale_stop_until =
                            Some(Instant::now() + STALE_STOP_SUPPRESS_WINDOW);
                    }
                    ExternalStopWait::ExitedOrFailed => {
                        // `Exited` or `ShimError` was already dispatched into
                        // `pty_state`; do not suspend after child exit.
                    }
                }
            } else {
                stop_self_post_exit(
                    &wake,
                    Some((&mut outer_guard, primary_tty_fd, allow_raw_stdin)),
                );
            }
        }

        // 5. Handle `SIGCONT` (e.g., started in background and later `fg`'d).
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_cont)
            && pty_state.exit_raw_status.is_none()
            && !pty_state.shim_failed
        {
            let fg_now = foreground_state(primary_tty_fd).runs_in_foreground();
            if fg_now && !pty_state.was_foreground {
                outer_guard.refresh_saved();
                if let Some(mfd) = streams[0].reader_fd() {
                    sync_winsize(primary_tty_fd, mfd);
                }
                if allow_raw_stdin {
                    let _ = outer_guard.enter_raw();
                }
                shim.send_cmd(CMD_FOREGROUND, 0);
            } else if !fg_now && pty_state.was_foreground {
                outer_guard.restore();
                shim.send_cmd(CMD_BACKGROUND, 0);
            }
            pty_state.was_foreground = fg_now;
        }

        // 6. Abort stalled outer streams once cancellation is in flight.
        if pty_state.stop_sent_at.is_some() {
            for stream in &mut streams {
                if stream.stalled_since.is_some_and(|at| {
                    now.saturating_duration_since(at) >= POST_STOP_WRITE_STALL_TIMEOUT
                }) {
                    stream.abort_broken_output();
                }
            }
        }

        // 7. Flush due idle timers on streams that are not backed up.
        for stream in &mut streams {
            let _ = stream.release_if_due(pty_state.last_stdin_at, now, options.timers);
        }

        // 8. Check drain completion after child exit (or shim failure).
        let any_pending_out = streams.iter().any(RelayStream::has_pending_out);
        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if pty_state.child_exited_at.is_some() && !any_pending_out {
            if !any_reader_open
                || pty_state.post_exit_silence >= options.timers.post_exit_drain
                || pty_state.post_exit_reader_wait >= options.timers.post_exit_max_drain
            {
                break;
            }
        } else if pty_state.stop_escalated
            && pty_state.stop_sent_at.is_some_and(|at| {
                now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT + Duration::from_millis(500)
            })
        {
            break;
        }

        let timeout_ms = compute_poll_timeout_ms(
            &streams,
            pty_state.last_stdin_at,
            pty_state.child_exited_at.is_some() && !any_pending_out,
            pty_state.post_exit_silence,
            pty_state.post_exit_reader_wait,
            matches!(stop, StopControl::Flag(_)) || pty_state.stop_sent_at.is_some(),
            now,
            options.timers,
        );

        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 10];
        let mut nfds: usize = 0;

        let wake_slot = nfds;
        pfds[nfds] = libc::pollfd {
            fd: wake.fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;

        let shim_slot = if pty_state.exit_raw_status.is_none() && !pty_state.shim_failed {
            let slot = nfds;
            pfds[nfds] = libc::pollfd {
                fd: shim.event_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
            Some(slot)
        } else {
            None
        };

        let mut read_slots = [None; 3];
        let mut write_slots = [None; 3];
        for (idx, stream) in streams.iter().enumerate() {
            if stream.has_pending_out()
                && let Some(ofd) = stream.out_fd()
            {
                write_slots[idx] = Some(nfds);
                pfds[nfds] = libc::pollfd {
                    fd: ofd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                nfds += 1;
            }
            if let Some(rfd) = stream.reader_fd() {
                let mut events = 0;
                if !stream.has_pending_out() {
                    events |= libc::POLLIN;
                }
                if idx == 0
                    && pty_state.stdin_off < pty_state.stdin_len
                    && pty_state.exit_raw_status.is_none()
                    && !pty_state.shim_failed
                {
                    events |= libc::POLLOUT;
                }
                if events != 0 {
                    read_slots[idx] = Some(nfds);
                    pfds[nfds] = libc::pollfd {
                        fd: rfd,
                        events,
                        revents: 0,
                    };
                    nfds += 1;
                }
            }
        }

        let can_read_stdin = allow_raw_stdin
            && outer_guard.is_raw()
            && pty_state.exit_raw_status.is_none()
            && !pty_state.shim_failed
            && !pty_state.stdin_eof
            && !panic_stopped_stdin()
            && pty_state.stdin_off >= pty_state.stdin_len
            && streams[0].reader_fd().is_some();

        let stdin_slot = if can_read_stdin {
            let slot = nfds;
            pfds[nfds] = libc::pollfd {
                fd: outer.stdin,
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
            Some(slot)
        } else {
            None
        };

        let hup_slot = if stdin_slot.is_none()
            && pty_state.exit_raw_status.is_none()
            && !pty_state.shim_failed
            && !pty_state.hup_forwarded
        {
            let slot = nfds;
            // macOS `poll(2)` on a PTY slave omits `POLLHUP` when `events == 0`;
            // requesting `POLLHUP` wakes on hang-up without spinning while open.
            pfds[nfds] = libc::pollfd {
                fd: primary_tty_fd,
                events: libc::POLLHUP,
                revents: 0,
            };
            nfds += 1;
            Some(slot)
        } else {
            None
        };

        let poll_start = Instant::now();
        // SAFETY: `pfds` has `nfds` valid entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        let after_poll = Instant::now();
        let poll_elapsed = after_poll.saturating_duration_since(poll_start);

        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            shim.send_cmd(CMD_TERMINATE_TREE, libc::SIGTERM);
            for stream in &mut streams {
                stream.finish_into_pending();
            }
            drain_remaining_pending(
                &mut streams,
                true,
                &stop,
                &wake,
                Some((&mut outer_guard, primary_tty_fd, allow_raw_stdin)),
            );
            drop(streams);
            outer_guard.restore();
            shim.reap();
            return Err(err.into());
        }

        if pfds[wake_slot].revents != 0 {
            wake.drain();
        }

        // Flush pending outward backlogs first on `POLLOUT`.
        for (idx, stream) in streams.iter_mut().enumerate() {
            if let Some(slot) = write_slots[idx] {
                let revents = pfds[slot].revents;
                if revents != 0 {
                    if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        stream.abort_broken_output();
                    } else if (revents & libc::POLLOUT) != 0 {
                        let _ = stream.try_flush_pending(after_poll, true);
                    }
                } else {
                    stream.stalled_since.get_or_insert(after_poll);
                }
            }
        }

        // Flush any buffered raw stdin bytes to the inner PTY master when writable.
        if let Some(slot) = read_slots[0]
            && pty_state.stdin_off < pty_state.stdin_len
        {
            let revents = pfds[slot].revents;
            if (revents & libc::POLLOUT) != 0
                && let Some(mfd) = streams[0].reader_fd()
            {
                flush_stdin_to_master(
                    mfd,
                    &pty_state.stdin_pending[..],
                    &mut pty_state.stdin_off,
                    &mut pty_state.stdin_len,
                );
            } else if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                // Inner slave closed while outer output is backed up: stop
                // polling `POLLOUT` on `master_fd` to prevent a tight spin.
                pty_state.stdin_off = 0;
                pty_state.stdin_len = 0;
                pty_state.stdin_eof = true;
            }
        }

        // Read masked output from inner PTY master and any side pipes.
        let typing_active = pty_state.last_stdin_at.is_some_and(|typed| {
            after_poll.saturating_duration_since(typed) < options.timers.typing_window
        });
        let mut read_any_data = false;
        for (idx, stream) in streams.iter_mut().enumerate() {
            let Some(slot) = read_slots[idx] else {
                continue;
            };
            let revents = pfds[slot].revents;
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                && matches!(
                    stream.read_and_mask(&mut scratch, typing_active, after_poll),
                    ReadOutcome::Data
                )
            {
                read_any_data = true;
            }
        }

        // Advance post-exit drain budgets only when waiting on child streams.
        if pty_state.child_exited_at.is_some() && !any_pending_out {
            pty_state.post_exit_reader_wait =
                pty_state.post_exit_reader_wait.saturating_add(poll_elapsed);
            if read_any_data {
                pty_state.post_exit_silence = Duration::ZERO;
            } else {
                pty_state.post_exit_silence =
                    pty_state.post_exit_silence.saturating_add(poll_elapsed);
            }
        }

        // Forward raw keystrokes from outer stdin to inner PTY master.
        if let Some(slot) = stdin_slot {
            let revents = pfds[slot].revents;
            if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                && (revents & libc::POLLIN) == 0
            {
                if !pty_state.hup_forwarded {
                    pty_state.hup_forwarded = true;
                    shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                }
                pty_state.stdin_eof = true;
            } else if (revents & libc::POLLIN) != 0 {
                // SAFETY: `outer.stdin` is open and `stdin_pending` is writable.
                let n = unsafe {
                    libc::read(
                        outer.stdin,
                        pty_state.stdin_pending.as_mut_ptr().cast(),
                        pty_state.stdin_pending.len(),
                    )
                };
                if n > 0 {
                    pty_state.last_stdin_at = Some(after_poll);
                    pty_state.stdin_off = 0;
                    pty_state.stdin_len = n as usize;
                    if let Some(mfd) = streams[0].reader_fd() {
                        flush_stdin_to_master(
                            mfd,
                            &pty_state.stdin_pending[..],
                            &mut pty_state.stdin_off,
                            &mut pty_state.stdin_len,
                        );
                    }
                } else if n == 0 {
                    // In raw mode `^D` is literal 0x04; 0-byte read indicates hang-up.
                    if !pty_state.hup_forwarded {
                        pty_state.hup_forwarded = true;
                        shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                    }
                    pty_state.stdin_eof = true;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted
                        && err.kind() != io::ErrorKind::WouldBlock
                    {
                        if !pty_state.hup_forwarded {
                            pty_state.hup_forwarded = true;
                            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                        }
                        pty_state.stdin_eof = true;
                    }
                }
            }
        }

        // Outer terminal hang-up while not reading stdin.
        if let Some(slot) = hup_slot
            && (pfds[slot].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && !pty_state.hup_forwarded
        {
            pty_state.hup_forwarded = true;
            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
        }

        // Process shim events (stops, continues, typeahead, child exit, shim errors).
        if let Some(slot) = shim_slot
            && (pfds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
            match shim.read_event() {
                Ok(Some(event)) => handle_shim_event(
                    event,
                    after_poll,
                    &mut pty_state,
                    &mut streams,
                    &mut scratch,
                    &mut outer_guard,
                    primary_tty_fd,
                    allow_raw_stdin,
                    &shim,
                    &wake,
                ),
                Ok(None) | Err(_) => mark_shim_failed(after_poll, &mut pty_state, &shim),
            }
        }
    }

    // Flush all remaining masked output BEFORE restoring terminal & pushing typeahead.
    for stream in &mut streams {
        stream.finish_into_pending();
    }
    drain_remaining_pending(
        &mut streams,
        pty_state.stop_sent_at.is_some() || pty_state.hup_forwarded || pty_state.quit_forwarded,
        &stop,
        &wake,
        Some((&mut outer_guard, primary_tty_fd, allow_raw_stdin)),
    );
    // Close inner PTY master and pipe read ends before `shim.reap()` so an
    // exiting session-leader shim cannot stall in macOS `ttywait()` if unread
    // output remains after `post_exit_max_drain` or cancellation.
    drop(streams);

    outer_guard.restore();

    // Push unconsumed typeahead captured by the shim back into the outer
    // controlling terminal so the user's shell receives it next.
    if allow_raw_stdin
        && !pty_state.typeahead.is_empty()
        && foreground_state(primary_tty_fd) == ForegroundState::Foreground
    {
        push_back_typeahead(primary_tty_fd, &pty_state.typeahead, &patterns);
    }

    shim.reap();

    if pty_state.shim_failed {
        return Err(LpmError::Script(
            "child_io session-leader shim exited unexpectedly".into(),
        ));
    }
    let status = match pty_state.exit_raw_status {
        Some(raw) => ExitStatus::from_raw(raw),
        None => ExitStatus::from_raw(pty_state.stop_sig_sent.max(1)),
    };
    let result = stop.check_result(status)?;
    if pty_state.quit_forwarded || wake.sigquit.load(Ordering::Acquire) {
        return Err(LpmError::ExitCode(128 + libc::SIGQUIT));
    }
    Ok(result)
}

struct PtyLoopState {
    stdin_pending: Zeroizing<[u8; STDIN_BUF_BYTES]>,
    stdin_off: usize,
    stdin_len: usize,
    stdin_eof: bool,
    last_stdin_at: Option<Instant>,
    exit_raw_status: Option<libc::c_int>,
    shim_failed: bool,
    child_exited_at: Option<Instant>,
    post_exit_silence: Duration,
    post_exit_reader_wait: Duration,
    typeahead: Zeroizing<Vec<u8>>,
    stop_sent_at: Option<Instant>,
    stop_sig_sent: libc::c_int,
    stop_retried: bool,
    stop_escalated: bool,
    stop_snapshot: Option<crate::ports::DescendantProcessSnapshot>,
    hup_forwarded: bool,
    quit_forwarded: bool,
    was_foreground: bool,
    suppress_stale_stop_until: Option<Instant>,
}

fn mark_shim_failed(now: Instant, state: &mut PtyLoopState, shim: &ShimHandle) {
    state.shim_failed = true;
    state.child_exited_at = Some(now);
    state.post_exit_silence = Duration::ZERO;
    state.post_exit_reader_wait = Duration::ZERO;
    state.stdin_eof = true;
    state.stdin_off = 0;
    state.stdin_len = 0;
    let cpid = shim.child_pid();
    if cpid > 0 {
        // SAFETY: Signaling the orphaned child process group.
        unsafe {
            libc::kill(-cpid, libc::SIGHUP);
            libc::kill(-cpid, libc::SIGCONT);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared shim-event dispatcher called from both main poll loop and external-stop wait"
)]
fn handle_shim_event(
    event: ShimEvent,
    now: Instant,
    state: &mut PtyLoopState,
    streams: &mut [RelayStream],
    scratch: &mut ReadScratch,
    outer_guard: &mut OuterTerminalGuard,
    primary_tty_fd: RawFd,
    allow_raw_stdin: bool,
    shim: &ShimHandle,
    wake: &SignalWake,
) {
    match event {
        ShimEvent::Stopped(stop_sig) => {
            if state
                .suppress_stale_stop_until
                .take()
                .is_some_and(|until| now < until)
            {
                // A late `EVT_STOPPED` arrived after we already mirrored an
                // external `SIGTSTP` and resumed via `fg`/`bg`: re-send
                // `SIGCONT` to the child so it cannot remain stopped forever.
                let fg_now = foreground_state(primary_tty_fd).runs_in_foreground();
                state.was_foreground = fg_now;
                if fg_now {
                    shim.send_cmd(CMD_FOREGROUND, 0);
                } else {
                    shim.send_cmd(CMD_BACKGROUND, 1);
                }
            } else {
                mirror_stop_and_resume(
                    stop_sig,
                    streams,
                    scratch,
                    outer_guard,
                    primary_tty_fd,
                    allow_raw_stdin,
                    shim,
                    wake,
                    &mut state.was_foreground,
                );
            }
        }
        ShimEvent::Continued => {
            state.suppress_stale_stop_until = None;
        }
        ShimEvent::Typeahead(bytes) => {
            // Stop reading outer stdin immediately; preserve any unsent
            // `stdin_pending` tail after the shim's drained inner bytes.
            state.stdin_eof = true;
            state.typeahead.extend_from_slice(&bytes);
            if state.stdin_off < state.stdin_len {
                state
                    .typeahead
                    .extend_from_slice(&state.stdin_pending[state.stdin_off..state.stdin_len]);
                state.stdin_off = 0;
                state.stdin_len = 0;
            }
        }
        ShimEvent::Exited(raw_status) => {
            if let (Some(snapshot), Ok(cpid)) =
                (state.stop_snapshot.take(), u32::try_from(shim.child_pid()))
            {
                snapshot.signal_surviving_descendants(cpid, libc::SIGKILL);
            }
            state.exit_raw_status = Some(raw_status);
            state.child_exited_at = Some(now);
            state.post_exit_silence = Duration::ZERO;
            state.post_exit_reader_wait = Duration::ZERO;
            state.stdin_eof = true;
            if state.stdin_off < state.stdin_len {
                state
                    .typeahead
                    .extend_from_slice(&state.stdin_pending[state.stdin_off..state.stdin_len]);
                state.stdin_off = 0;
                state.stdin_len = 0;
            }
        }
        ShimEvent::ShimError => {
            mark_shim_failed(now, state, shim);
        }
    }
}

enum ExternalStopWait {
    Stopped,
    TimedOut,
    ExitedOrFailed,
}

/// Polls `shim.event_fd()` for up to `budget` waiting for an `EVT_STOPPED`
/// produced by an external `SIGTSTP`, without dropping `Typeahead`, `Exited`,
/// or `ShimError` events that arrive during the window.
fn wait_briefly_for_shim_stop(
    shim: &ShimHandle,
    budget: Duration,
    state: &mut PtyLoopState,
) -> ExternalStopWait {
    let deadline = Instant::now() + budget;
    loop {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return ExternalStopWait::TimedOut;
        }
        let mut pfd = libc::pollfd {
            fd: shim.event_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = remaining.as_millis().clamp(1, 100) as libc::c_int;
        // SAFETY: Valid single `pollfd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return ExternalStopWait::TimedOut;
        }
        if rc == 0 {
            return ExternalStopWait::TimedOut;
        }
        let after = Instant::now();
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            match shim.read_event() {
                Ok(Some(ShimEvent::Stopped(_))) => return ExternalStopWait::Stopped,
                Ok(Some(ShimEvent::Continued)) => continue,
                Ok(Some(ShimEvent::Typeahead(bytes))) => {
                    state.stdin_eof = true;
                    state.typeahead.extend_from_slice(&bytes);
                    if state.stdin_off < state.stdin_len {
                        state.typeahead.extend_from_slice(
                            &state.stdin_pending[state.stdin_off..state.stdin_len],
                        );
                        state.stdin_off = 0;
                        state.stdin_len = 0;
                    }
                    continue;
                }
                Ok(Some(ShimEvent::Exited(raw_status))) => {
                    if let (Some(snapshot), Ok(cpid)) =
                        (state.stop_snapshot.take(), u32::try_from(shim.child_pid()))
                    {
                        snapshot.signal_surviving_descendants(cpid, libc::SIGKILL);
                    }
                    state.exit_raw_status = Some(raw_status);
                    state.child_exited_at = Some(after);
                    state.post_exit_silence = Duration::ZERO;
                    state.post_exit_reader_wait = Duration::ZERO;
                    state.stdin_eof = true;
                    if state.stdin_off < state.stdin_len {
                        state.typeahead.extend_from_slice(
                            &state.stdin_pending[state.stdin_off..state.stdin_len],
                        );
                        state.stdin_off = 0;
                        state.stdin_len = 0;
                    }
                    return ExternalStopWait::ExitedOrFailed;
                }
                Ok(Some(ShimEvent::ShimError)) | Ok(None) | Err(_) => {
                    mark_shim_failed(after, state, shim);
                    return ExternalStopWait::ExitedOrFailed;
                }
            }
        }
        return ExternalStopWait::TimedOut;
    }
}

fn flush_stdin_to_master(master_fd: RawFd, buf: &[u8], off: &mut usize, len: &mut usize) {
    while *off < *len {
        // SAFETY: `master_fd` is non-blocking and `buf[*off..*len]` is readable.
        let n = unsafe { libc::write(master_fd, buf[*off..*len].as_ptr().cast(), *len - *off) };
        if n > 0 {
            *off += n as usize;
            continue;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return;
            }
        }
        *off = *len;
        return;
    }
    *off = 0;
    *len = 0;
}

/// Releases held output (non-blocking — never stalls on a full outer pipe),
/// restores the outer terminal, mirrors `stop_sig` (`SIGTSTP`, `SIGTTIN`, or
/// `SIGTTOU`) to ourselves using the default action, and upon `SIGCONT`
/// re-reads outer terminal modes and synchronizes foreground/background
/// ownership with the shim.
#[expect(
    clippy::too_many_arguments,
    reason = "stop/resume mirrors job-control transitions across terminal, streams, shim, and signal wake"
)]
fn mirror_stop_and_resume(
    stop_sig: libc::c_int,
    streams: &mut [RelayStream],
    scratch: &mut ReadScratch,
    outer_guard: &mut OuterTerminalGuard,
    primary_tty_fd: RawFd,
    allow_raw_stdin: bool,
    shim: &ShimHandle,
    wake: &SignalWake,
    was_foreground: &mut bool,
) {
    // 1. Non-blocking bounded drain + flush of held partials BEFORE stopping
    //    so nothing prints after the shell's "Stopped" notice, while a full
    //    downstream pipe (e.g. `lpm run build | less`) keeps its unsent bytes
    //    in `pending_out` and never blocks `^Z`.
    let now = Instant::now();
    for stream in streams.iter_mut() {
        if matches!(
            stream.try_flush_pending(now, false),
            FlushOutcome::WouldBlock
        ) {
            continue;
        }
        for _ in 0..MAX_PRE_STOP_DRAIN_READS {
            if stream.has_pending_out() {
                break;
            }
            if !matches!(stream.read_and_mask(scratch, false, now), ReadOutcome::Data) {
                break;
            }
        }
        if !stream.has_pending_out() {
            let _ = stream.release_now(Release::Raw, now);
        }
    }

    // 2. Restore outer terminal modes with `TCSANOW` before stopping.
    outer_guard.restore();

    // 3. Stop ourselves with `stop_sig` via `SIG_DFL` and unblocked.
    stop_self_with_signal(stop_sig);

    // 4. Resumed via `SIGCONT`: clear stale flags and re-read outer terminal
    //    attributes in case the user ran `stty` while stopped.
    wake.drain();
    if let Some(pty_signals) = &wake.pty_signals {
        pty_signals.clear_stop_cont();
    }
    outer_guard.refresh_saved();

    let fg_now = foreground_state(primary_tty_fd).runs_in_foreground();
    *was_foreground = fg_now;
    if fg_now {
        if let Some(mfd) = streams[0].reader_fd() {
            sync_winsize(primary_tty_fd, mfd);
        }
        if allow_raw_stdin {
            let _ = outer_guard.enter_raw();
        }
        shim.send_cmd(CMD_FOREGROUND, 0);
    } else {
        shim.send_cmd(CMD_BACKGROUND, 1);
    }
}

fn stop_self_with_signal(sig: libc::c_int) {
    let valid_stop = matches!(
        sig,
        libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU | libc::SIGSTOP
    );
    let target_sig = if valid_stop { sig } else { libc::SIGTSTP };

    let mut prev = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    let mut dfl = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    let mut unblock = std::mem::MaybeUninit::<libc::sigset_t>::zeroed();

    // SAFETY: Temporarily resets `target_sig` to `SIG_DFL`, unblocks it, sends
    // it to ourselves so the parent shell observes `WIFSTOPPED(target_sig)`,
    // and restores the previous action immediately upon `SIGCONT`.
    unsafe {
        (*dfl.as_mut_ptr()).sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut (*dfl.as_mut_ptr()).sa_mask);
        (*dfl.as_mut_ptr()).sa_flags = 0;

        let swapped = if target_sig != libc::SIGSTOP {
            libc::sigaction(target_sig, dfl.as_ptr(), prev.as_mut_ptr()) == 0
        } else {
            false
        };
        libc::sigemptyset(unblock.as_mut_ptr());
        libc::sigaddset(unblock.as_mut_ptr(), target_sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, unblock.as_ptr(), std::ptr::null_mut());

        // `raise` targets the calling thread (`tgkill` on Linux), so the kernel
        // stops the process before `raise` returns and before `sigaction`
        // restores the prior handler. `kill(getpid(), ..)` can deliver to
        // another thread on multi-threaded Linux and race with handler restore.
        libc::raise(target_sig);

        if swapped {
            libc::sigaction(target_sig, prev.as_ptr(), std::ptr::null_mut());
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "computes nearest poll deadline from active idle timers, post-exit drain caps, and stop polling"
)]
fn compute_poll_timeout_ms(
    streams: &[RelayStream],
    last_stdin_at: Option<Instant>,
    draining_post_exit_readers: bool,
    post_exit_silence: Duration,
    post_exit_reader_wait: Duration,
    poll_flag_frequently: bool,
    now: Instant,
    timers: InterposerTimers,
) -> libc::c_int {
    let mut earliest: Option<Instant> = None;
    let mut consider = |deadline: Instant| {
        earliest = Some(match earliest {
            Some(cur) => cur.min(deadline),
            None => deadline,
        });
    };

    for stream in streams {
        if let Some((deadline, _)) = stream.next_release_deadline(last_stdin_at, now, timers) {
            consider(deadline);
        }
    }

    if draining_post_exit_readers {
        let rem_silence = timers.post_exit_drain.saturating_sub(post_exit_silence);
        let rem_max = timers
            .post_exit_max_drain
            .saturating_sub(post_exit_reader_wait);
        consider(now + rem_silence.min(rem_max));
    }

    if poll_flag_frequently {
        consider(now + CANCELLABLE_POLL_INTERVAL);
    }

    match earliest {
        Some(deadline) => {
            if deadline <= now {
                0
            } else {
                let ms = deadline.saturating_duration_since(now).as_millis();
                let clamped = ms.max(1).min(MAX_POLL_TIMEOUT_MS as u128);
                clamped as libc::c_int
            }
        }
        None => MAX_POLL_TIMEOUT_MS,
    }
}

fn dup_owned_cloexec(fd: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open fd atomically with `FD_CLOEXEC`.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created unique descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
