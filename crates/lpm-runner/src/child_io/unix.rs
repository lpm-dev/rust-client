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
    ForegroundState, OuterTerminalGuard, collect_inherited_extra_fds, cooked_termios_from,
    foreground_state, has_controlling_tty, is_tty, open_pipe_cloexec, open_pty_pair,
    open_readonly_tty_or_null, panic_stopped_stdin, push_back_typeahead, same_open_file,
    set_nonblocking, set_termios_now, sync_winsize,
};
use super::{
    ChildIoOptions, InterposerTimers, MASKER_INITIAL_CAPACITY, READ_BUF_BYTES, StopControl,
    stream_idle_deadline,
};

const MAX_POLL_TIMEOUT_MS: libc::c_int = 1_000;
const CANCELLABLE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLITE_RETRY_DELAY: Duration = Duration::from_millis(200);
const STDIN_BUF_BYTES: usize = 4096;
const MAX_PRE_STOP_DRAIN_READS: usize = 16;
const MAX_OUT_BUF_RETAINED_CAP: usize = 64 * 1024;
const EXTERNAL_TSTP_WAIT: Duration = Duration::from_millis(100);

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
/// `SIGTSTP` when the PTY relay exits, so subsequent commands in the same
/// process keep default `^Z` job control.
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

    if !stdout_tty && !stderr_tty {
        return run_pipe_mode(command, patterns, stop, options, outer, stdin_tty);
    }

    // Attempt exclusive claim over the outer controlling terminal when a TTY is
    // present; a concurrent second relay in the same process falls back to pipe
    // mode rather than racing on `tcsetattr`.
    let primary_tty_fd = if stdout_tty {
        outer.stdout
    } else {
        outer.stderr
    };
    let Some(outer_guard) = OuterTerminalGuard::try_claim(primary_tty_fd) else {
        return run_pipe_mode(command, patterns, stop, options, outer, stdin_tty);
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
    )
}

enum ReadOutcome {
    Data,
    NoData,
    Eof,
    OutBroken,
    Cancelled,
}

enum WriteOutcome {
    Ok,
    Broken,
    Cancelled,
}

/// Shared reusable read and masked-output buffers owned by the single-threaded
/// relay loop (avoids per-stream buffer duplication and zeroizes on drop).
struct SharedIoBuffers {
    read_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

impl SharedIoBuffers {
    fn new() -> Self {
        Self {
            read_buf: vec![0u8; READ_BUF_BYTES],
            out_buf: Vec::with_capacity(READ_BUF_BYTES + 4096),
        }
    }

    fn shrink_out_if_oversized(&mut self) {
        if self.out_buf.capacity() > MAX_OUT_BUF_RETAINED_CAP {
            self.out_buf.zeroize();
            self.out_buf.clear();
            self.out_buf.shrink_to(READ_BUF_BYTES + 4096);
        }
    }
}

impl Drop for SharedIoBuffers {
    fn drop(&mut self) {
        self.read_buf.zeroize();
        self.out_buf.zeroize();
    }
}

struct RelayStream {
    reader: Option<OwnedFd>,
    out_fd: RawFd,
    is_terminal: bool,
    masker: ActiveStreamMasker,
    last_data_at: Option<Instant>,
}

impl RelayStream {
    fn new(
        reader: OwnedFd,
        out_fd: RawFd,
        is_terminal: bool,
        patterns: Arc<PatternSet>,
    ) -> io::Result<Self> {
        set_nonblocking(reader.as_raw_fd(), true)?;
        Ok(Self {
            reader: Some(reader),
            out_fd,
            is_terminal,
            masker: ActiveStreamMasker::from_pattern_set_with_capacity(
                patterns,
                MASKER_INITIAL_CAPACITY,
            ),
            last_data_at: None,
        })
    }

    #[inline]
    fn reader_fd(&self) -> Option<RawFd> {
        self.reader.as_ref().map(AsRawFd::as_raw_fd)
    }

    fn close_reader(&mut self) {
        self.reader = None;
    }

    fn read_and_mask(
        &mut self,
        bufs: &mut SharedIoBuffers,
        typing_active: bool,
        now: Instant,
        cancel: Option<WriteCancel<'_>>,
    ) -> ReadOutcome {
        let Some(fd) = self.reader_fd() else {
            return ReadOutcome::Eof;
        };
        // SAFETY: `fd` is owned by `self.reader` and `read_buf` is initialized.
        let n = unsafe { libc::read(fd, bufs.read_buf.as_mut_ptr().cast(), bufs.read_buf.len()) };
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
        bufs.out_buf.clear();
        self.masker.feed(&bufs.read_buf[..n], &mut bufs.out_buf);
        let outcome = if !bufs.out_buf.is_empty() {
            write_outward(self.out_fd, &bufs.out_buf, cancel)
        } else {
            WriteOutcome::Ok
        };
        bufs.shrink_out_if_oversized();
        match outcome {
            WriteOutcome::Ok => ReadOutcome::Data,
            WriteOutcome::Broken => {
                self.close_reader();
                ReadOutcome::OutBroken
            }
            WriteOutcome::Cancelled => ReadOutcome::Cancelled,
        }
    }

    fn next_release_deadline(
        &self,
        last_stdin_at: Option<Instant>,
        now: Instant,
        timers: InterposerTimers,
    ) -> Option<(Instant, Release)> {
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
        bufs: &mut SharedIoBuffers,
        last_stdin_at: Option<Instant>,
        now: Instant,
        timers: InterposerTimers,
        cancel: Option<WriteCancel<'_>>,
    ) -> WriteOutcome {
        let Some((deadline, how)) = self.next_release_deadline(last_stdin_at, now, timers) else {
            return WriteOutcome::Ok;
        };
        if now < deadline {
            return WriteOutcome::Ok;
        }
        self.last_data_at = Some(now);
        bufs.out_buf.clear();
        self.masker.release(how, &mut bufs.out_buf);
        let outcome = if !bufs.out_buf.is_empty() {
            write_outward(self.out_fd, &bufs.out_buf, cancel)
        } else {
            WriteOutcome::Ok
        };
        bufs.shrink_out_if_oversized();
        if matches!(outcome, WriteOutcome::Broken) {
            self.close_reader();
        }
        outcome
    }

    fn release_now(&mut self, bufs: &mut SharedIoBuffers, how: Release) {
        if self.masker.pending() == 0 {
            return;
        }
        bufs.out_buf.clear();
        self.masker.release(how, &mut bufs.out_buf);
        if !bufs.out_buf.is_empty()
            && matches!(
                write_outward(self.out_fd, &bufs.out_buf, None),
                WriteOutcome::Broken
            )
        {
            self.close_reader();
        }
        bufs.shrink_out_if_oversized();
    }

    fn finish_and_flush(&mut self, bufs: &mut SharedIoBuffers, cancel: Option<WriteCancel<'_>>) {
        self.close_reader();
        bufs.out_buf.clear();
        self.masker.finish(&mut bufs.out_buf);
        if !bufs.out_buf.is_empty() {
            let _ = write_outward(self.out_fd, &bufs.out_buf, cancel);
        }
        bufs.out_buf.zeroize();
        bufs.out_buf.clear();
    }
}

#[derive(Clone, Copy)]
enum WriteCancel<'a> {
    /// Before stop is initiated: abort immediately if `stop` or `SIGHUP` fires.
    Active {
        stop: &'a StopControl<'a>,
        wake_fd: RawFd,
        sighup: &'a AtomicBool,
    },
    /// After stop is initiated (or during final stop flush): cap blocking on a
    /// stalled outer fd at `deadline` so an unread outer pipe cannot wedge
    /// shutdown, while an active reader still drains at full speed.
    Deadline(Instant),
}

/// Writes `bytes` to `fd` while remaining responsive to `stop`/`SIGHUP` behind
/// a stalled outer pipe or XOFF'd terminal.
///
/// Maps `EPIPE`/`EIO`/`EBADF` (and an expired post-stop `Deadline`) to
/// `WriteOutcome::Broken` so the relay closes the child's side immediately
/// instead of stalling shutdown on an unread pipe.
fn write_outward(fd: RawFd, mut bytes: &[u8], cancel: Option<WriteCancel<'_>>) -> WriteOutcome {
    while !bytes.is_empty() {
        if let Some(c) = cancel {
            match c {
                WriteCancel::Active {
                    stop,
                    wake_fd,
                    sighup,
                } => {
                    if stop.is_stopped() || sighup.load(Ordering::Acquire) {
                        return WriteOutcome::Cancelled;
                    }
                    let mut pfds = [
                        libc::pollfd {
                            fd,
                            events: libc::POLLOUT,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let timeout = if matches!(stop, StopControl::Flag(_)) {
                        25
                    } else {
                        250
                    };
                    // SAFETY: Valid 2-element `pollfd` slice.
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout) };
                    if rc < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return WriteOutcome::Broken;
                    }
                    if stop.is_stopped() || sighup.load(Ordering::Acquire) {
                        return WriteOutcome::Cancelled;
                    }
                    if rc == 0 {
                        continue;
                    }
                    if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        return WriteOutcome::Broken;
                    }
                    if (pfds[0].revents & libc::POLLOUT) == 0 {
                        continue;
                    }
                }
                WriteCancel::Deadline(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return WriteOutcome::Broken;
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let timeout = remaining.as_millis().clamp(1, 50) as libc::c_int;
                    // SAFETY: Valid single-element `pollfd`.
                    let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
                    if rc < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return WriteOutcome::Broken;
                    }
                    if rc == 0 {
                        if Instant::now() >= deadline {
                            return WriteOutcome::Broken;
                        }
                        continue;
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        return WriteOutcome::Broken;
                    }
                    if (pfd.revents & libc::POLLOUT) == 0 {
                        continue;
                    }
                }
            }
        }

        // POSIX guarantees a write of `<= PIPE_BUF` bytes does not block right
        // after `poll(POLLOUT)` reports a pipe writable (`PIPE_BUF` is 512 on
        // macOS and 4096 on Linux).
        let chunk = if cancel.is_some() {
            &bytes[..bytes.len().min(libc::PIPE_BUF)]
        } else {
            bytes
        };
        // SAFETY: `fd` is an open output descriptor and `chunk` is readable.
        let n = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
        if n > 0 {
            bytes = &bytes[n as usize..];
            continue;
        }
        if n == 0 {
            return WriteOutcome::Broken;
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: Valid single-element `pollfd`.
                let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
                if rc < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return WriteOutcome::Broken;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return WriteOutcome::Broken;
                }
            }
            _ => return WriteOutcome::Broken,
        }
    }
    WriteOutcome::Ok
}

struct SignalWake {
    read: UnixStream,
    write_fd: RawFd,
    sighup: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
    pty_signals: Option<PtyJobSignals>,
    _write_keepalive: UnixStream,
    _handled: lpm_common::termination::HandledSignals,
}

impl SignalWake {
    fn new(pty_mode: bool) -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        let write_fd = write.as_raw_fd();
        let sighup = Arc::new(AtomicBool::new(false));

        let handled = lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
            lpm_common::termination::Signal::HangUp,
        ]);

        let mut registrations = Vec::with_capacity(6);
        registrations.push(signal_hook::flag::register(
            signal_hook::consts::SIGHUP,
            Arc::clone(&sighup),
        )?);
        for sig in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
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
        let pty_signals = if pty_mode {
            Some(PtyJobSignals::install(write_fd))
        } else {
            None
        };

        Ok(Self {
            read,
            write_fd,
            sighup,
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

/// Pipe-only interposer mode (stdout and stderr are both non-terminals, or
/// another relay already owns raw mode on the outer terminal).
fn run_pipe_mode(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    outer: OuterFds,
    stdin_tty: bool,
) -> Result<ExitStatus, LpmError> {
    let wake = SignalWake::new(false)?;
    let shared_out_err = same_open_file(outer.stdout, outer.stderr);

    let (out_r, out_w) = open_pipe_cloexec()?;
    let (err_r, err_w) = if shared_out_err {
        (None, None)
    } else {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    };

    // If outer stdin is a TTY (e.g. `lpm run x 2>&1 | cat` in a human terminal),
    // reopen it read-only so `echo $SECRET >&0` fails with `EBADF` instead of
    // writing raw secrets to the outer terminal.
    if stdin_tty {
        let ro_in = open_readonly_tty_or_null(outer.stdin)?;
        command.stdin(Stdio::from(ro_in));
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

    // When running under a real controlling terminal in pipe mode (such as
    // `lpm run x 2>&1 | cat`), detach `/dev/tty` via `setsid()` so the child
    // cannot bypass pipe masking by writing to `/dev/tty`. Also close any
    // non-CLOEXEC inherited descriptors `>= 3` (such as `3>&1`).
    let detach_ctty = outer.is_real_stdio && has_controlling_tty();
    let extra_fds = if outer.is_real_stdio {
        collect_inherited_extra_fds(&[])
    } else {
        Vec::new()
    };
    if detach_ctty || !extra_fds.is_empty() {
        // SAFETY: Only async-signal-safe `setsid` and `close` calls run in `pre_exec`.
        unsafe {
            command.pre_exec(move || {
                if detach_ctty {
                    let _ = libc::setsid();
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

    let mut bufs = SharedIoBuffers::new();
    let mut streams = Vec::with_capacity(2);
    streams.push(RelayStream::new(
        out_r,
        outer.stdout,
        false,
        Arc::clone(&patterns),
    )?);
    if let Some(err_r) = err_r {
        streams.push(RelayStream::new(err_r, outer.stderr, false, patterns)?);
    }

    let mut exit_status: Option<ExitStatus> = None;
    let mut child_exited_at: Option<Instant> = None;
    let mut last_output_at: Option<Instant> = None;

    let mut stop_sent_at: Option<Instant> = None;
    let mut stop_sig_sent: libc::c_int = 0;
    let mut stop_retried = false;
    let mut stop_escalated = false;
    let mut stop_snapshot: Option<crate::ports::DescendantProcessSnapshot> = None;
    let mut hup_forwarded = false;

    wake.drain();
    let mut check_child = true;

    loop {
        let now = Instant::now();

        if exit_status.is_none() {
            // Non-blocking stop state machine: signal child & descendants while
            // keeping the `poll()` loop pumping so large shutdown output never
            // deadlocks on a full pipe.
            if let Some(sig) = stop.stop_signal() {
                if stop_sent_at.is_none() {
                    let pid = child.id();
                    let snapshot = crate::ports::descendant_process_snapshot(pid);
                    signal_pipe_child_tree(pid, &snapshot, sig, detach_ctty);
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
            } else if wake.sighup.swap(false, Ordering::AcqRel) && !hup_forwarded {
                hup_forwarded = true;
                let pid = child.id();
                let snapshot = crate::ports::descendant_process_snapshot(pid);
                signal_pipe_child_tree(pid, &snapshot, libc::SIGHUP, detach_ctty);
                signal_pipe_child_tree(pid, &snapshot, libc::SIGCONT, detach_ctty);
                stop_snapshot = Some(snapshot);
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
                        last_output_at = Some(now);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let _ = crate::ports::terminate_child_process_tree(&mut child);
                        for stream in &mut streams {
                            stream.finish_and_flush(&mut bufs, None);
                        }
                        return Err(error.into());
                    }
                }
            }
        }

        let write_cancel = if stop_sent_at.is_none() {
            Some(WriteCancel::Active {
                stop: &stop,
                wake_fd: wake.fd(),
                sighup: &wake.sighup,
            })
        } else {
            Some(WriteCancel::Deadline(now + Duration::from_millis(50)))
        };

        // Flush any due idle timers on all active streams.
        for stream in &mut streams {
            let _ = stream.release_if_due(&mut bufs, None, now, options.timers, write_cancel);
        }

        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if let Some(exited_at) = child_exited_at {
            if !any_reader_open {
                break;
            }
            let silence_since = last_output_at.unwrap_or(exited_at);
            if now.saturating_duration_since(silence_since) >= options.timers.post_exit_drain
                || now.saturating_duration_since(exited_at) >= options.timers.post_exit_max_drain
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
            child_exited_at,
            last_output_at,
            matches!(stop, StopControl::Flag(_)) || stop_sent_at.is_some(),
            now,
            options.timers,
        );

        let mut pfds: [libc::pollfd; 3] = [
            libc::pollfd {
                fd: wake.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        ];
        let mut nfds: libc::nfds_t = 1;
        let mut stream_indices = [usize::MAX; 2];
        for (idx, stream) in streams.iter().enumerate() {
            if let Some(fd) = stream.reader_fd() {
                let slot = nfds as usize;
                pfds[slot] = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                stream_indices[slot - 1] = idx;
                nfds += 1;
            }
        }

        // SAFETY: `pfds` has `nfds` initialized entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                check_child = true;
                continue;
            }
            let _ = crate::ports::terminate_child_process_tree(&mut child);
            for stream in &mut streams {
                stream.finish_and_flush(&mut bufs, None);
            }
            return Err(err.into());
        }

        if pfds[0].revents != 0 {
            wake.drain();
            check_child = true;
        }
        if rc == 0 || stop_sent_at.is_some() {
            check_child = true;
        }

        let after_poll = Instant::now();
        for slot in 1..(nfds as usize) {
            let revents = pfds[slot].revents;
            if revents != 0 {
                let sidx = stream_indices[slot - 1];
                match streams[sidx].read_and_mask(&mut bufs, false, after_poll, write_cancel) {
                    ReadOutcome::Data => last_output_at = Some(after_poll),
                    ReadOutcome::Eof | ReadOutcome::OutBroken => check_child = true,
                    ReadOutcome::Cancelled => check_child = true,
                    ReadOutcome::NoData => {}
                }
            }
        }
    }

    let final_cancel =
        stop_sent_at.map(|_| WriteCancel::Deadline(Instant::now() + Duration::from_millis(50)));
    for stream in &mut streams {
        stream.finish_and_flush(&mut bufs, final_cancel);
    }
    let status = match exit_status {
        Some(status) => status,
        None => child
            .try_wait()
            .ok()
            .flatten()
            .unwrap_or_else(|| ExitStatus::from_raw(stop_sig_sent.max(1))),
    };
    stop.check_result(status)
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
) -> Result<ExitStatus, LpmError> {
    crate::env_access::check_spawn_allowed()?;

    // Raw stdin forwarding is enabled ONLY when stdin and stdout are BOTH
    // terminals pointing to the same underlying TTY (never in `lpm run x | less`,
    // `echo x | lpm run y`, or when stdout is redirected to a different TTY).
    let allow_raw_stdin = stdin_tty && stdout_tty && same_open_file(outer.stdin, outer.stdout);
    let primary_tty_fd = if stdout_tty {
        outer.stdout
    } else {
        outer.stderr
    };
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

    // When outer stdin is a TTY but NOT raw-forwarded (e.g. `lpm run x | cat`
    // where stdout is piped and stderr is a TTY), give the child a read-only
    // reopen so `echo $SECRET >&0` fails with `EBADF` instead of leaking raw.
    let ro_stdin_override = if stdin_tty && !allow_raw_stdin {
        Some(open_readonly_tty_or_null(outer.stdin)?)
    } else {
        None
    };

    // Set up optional side pipes for mixed TTY + pipe streams (or distinct TTYs).
    let stdout_to_slave = stdout_tty;
    let stderr_to_slave = same_tty_out_err || (!stdout_tty && stderr_tty);

    let (stdout_pipe_r, stdout_pipe_w) = if !stdout_to_slave {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    } else {
        (None, None)
    };
    let (stderr_pipe_r, stderr_pipe_w) = if !stderr_to_slave {
        let (r, w) = open_pipe_cloexec()?;
        (Some(r), Some(w))
    } else {
        (None, None)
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
        stdin_to_slave: allow_raw_stdin,
        stdin_fd_override: ro_stdin_override.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        stdout_to_slave,
        stderr_to_slave,
        stdout_pipe_w: stdout_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        stderr_pipe_w: stderr_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        start_foreground: !allow_raw_stdin || started_foreground,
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

    // Parent drops child-only pipe/override ends immediately.
    drop(ro_stdin_override);
    drop(stdout_pipe_w);
    drop(stderr_pipe_w);

    // Enter raw mode on the outer terminal only when stdin & stdout share the
    // same TTY AND we are not backgrounded.
    if allow_raw_stdin && started_foreground {
        let _ = outer_guard.enter_raw();
    }

    let mut bufs = SharedIoBuffers::new();
    let mut streams = Vec::with_capacity(3);
    streams.push(RelayStream::new(
        master_fd,
        primary_tty_fd,
        true,
        Arc::clone(&patterns),
    )?);
    if let Some(r) = stdout_pipe_r {
        streams.push(RelayStream::new(
            r,
            outer.stdout,
            false,
            Arc::clone(&patterns),
        )?);
    }
    if let Some(r) = stderr_pipe_r {
        streams.push(RelayStream::new(
            r,
            outer.stderr,
            false,
            Arc::clone(&patterns),
        )?);
    }

    let mut stdin_pending = Zeroizing::new([0u8; STDIN_BUF_BYTES]);
    let mut stdin_off = 0usize;
    let mut stdin_len = 0usize;
    let mut stdin_eof = false;
    let mut last_stdin_at: Option<Instant> = None;

    let mut exit_raw_status: Option<libc::c_int> = None;
    let mut shim_failed = false;
    let mut child_exited_at: Option<Instant> = None;
    let mut last_output_at: Option<Instant> = None;
    let mut typeahead: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut stop_sent_at: Option<Instant> = None;
    let mut stop_sig_sent: libc::c_int = 0;
    let mut stop_retried = false;
    let mut stop_escalated = false;
    let mut stop_snapshot: Option<crate::ports::DescendantProcessSnapshot> = None;
    let mut hup_forwarded = false;
    let mut was_foreground = started_foreground;
    let mut suppress_stale_stop_until_cont = false;

    wake.drain();

    loop {
        let now = Instant::now();

        // 1. Handle outer cancellation (`ExecutionSignals` or `stop_requested`).
        if exit_raw_status.is_none()
            && !shim_failed
            && let Some(sig) = stop.stop_signal()
        {
            if stop_sent_at.is_none() {
                if let Ok(cpid) = u32::try_from(shim.child_pid()) {
                    let snapshot = crate::ports::descendant_process_snapshot(cpid);
                    shim.send_cmd(CMD_TERMINATE_TREE, sig);
                    snapshot.signal_surviving_descendants(cpid, sig);
                    stop_snapshot = Some(snapshot);
                } else {
                    shim.send_cmd(CMD_TERMINATE_TREE, sig);
                }
                stop_sent_at = Some(now);
                stop_sig_sent = sig;
            } else if !stop_retried
                && stop_sig_sent != libc::SIGKILL
                && stop_sent_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= STOP_POLITE_RETRY_DELAY)
            {
                shim.send_cmd(CMD_TERMINATE_TREE, stop_sig_sent);
                if let (Some(snapshot), Ok(cpid)) =
                    (&stop_snapshot, u32::try_from(shim.child_pid()))
                {
                    snapshot.signal_surviving_descendants(cpid, stop_sig_sent);
                }
                stop_retried = true;
            } else if !stop_escalated
                && stop_sent_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT)
            {
                shim.send_cmd(CMD_TERMINATE_TREE, libc::SIGKILL);
                if let (Some(snapshot), Ok(cpid)) =
                    (&stop_snapshot, u32::try_from(shim.child_pid()))
                {
                    snapshot.signal_surviving_descendants(cpid, libc::SIGKILL);
                }
                stop_escalated = true;
            }
        }

        // 2. Handle `SIGHUP`: forward `SIGHUP + SIGCONT` to the child's group.
        if wake.sighup.swap(false, Ordering::AcqRel)
            && !hup_forwarded
            && exit_raw_status.is_none()
            && !shim_failed
        {
            hup_forwarded = true;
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
        }

        // 4. Handle external `SIGTSTP` (e.g. `echo x | lpm run y` + `^Z`).
        //    Forward `SIGTSTP` to the child and wait briefly for its
        //    `EVT_STOPPED` frame so normal children mirror once via `EVT_STOPPED`
        //    (preventing a double-stop on `fg`). If the child ignores `SIGTSTP`,
        //    fall back to stopping ourselves and suppress any late stale stop.
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_tstp)
            && exit_raw_status.is_none()
            && !shim_failed
        {
            shim.send_cmd(CMD_SIGNAL_FG, libc::SIGTSTP);
            let saw_stop = wait_briefly_for_shim_stop(&shim, EXTERNAL_TSTP_WAIT);
            if !saw_stop {
                suppress_stale_stop_until_cont = true;
            }
            mirror_stop_and_resume(
                libc::SIGTSTP,
                &mut streams,
                &mut bufs,
                &mut outer_guard,
                primary_tty_fd,
                allow_raw_stdin,
                &shim,
                &wake,
                &mut was_foreground,
            );
            continue;
        }

        // 5. Handle `SIGCONT` (e.g. `fg` on a job running in background with `&`).
        if wake
            .pty_signals
            .as_ref()
            .is_some_and(PtyJobSignals::take_cont)
            && exit_raw_status.is_none()
            && !shim_failed
        {
            let fg_now = foreground_state(primary_tty_fd).runs_in_foreground();
            if fg_now && !was_foreground {
                outer_guard.refresh_saved();
                if let Some(mfd) = streams[0].reader_fd() {
                    sync_winsize(primary_tty_fd, mfd);
                }
                if allow_raw_stdin {
                    let _ = outer_guard.enter_raw();
                }
                shim.send_cmd(CMD_FOREGROUND, 0);
            } else if !fg_now && was_foreground {
                outer_guard.restore();
                shim.send_cmd(CMD_BACKGROUND, 0);
            }
            was_foreground = fg_now;
        }

        let write_cancel = if stop_sent_at.is_none() {
            Some(WriteCancel::Active {
                stop: &stop,
                wake_fd: wake.fd(),
                sighup: &wake.sighup,
            })
        } else {
            Some(WriteCancel::Deadline(now + Duration::from_millis(50)))
        };

        // 6. Flush due idle timers on all active streams.
        for stream in &mut streams {
            let _ =
                stream.release_if_due(&mut bufs, last_stdin_at, now, options.timers, write_cancel);
        }

        // 7. Check drain completion after child exit (or shim failure).
        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if let Some(exited_at) = child_exited_at {
            if !any_reader_open {
                break;
            }
            let silence_since = last_output_at.unwrap_or(exited_at);
            if now.saturating_duration_since(silence_since) >= options.timers.post_exit_drain
                || now.saturating_duration_since(exited_at) >= options.timers.post_exit_max_drain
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
            last_stdin_at,
            child_exited_at,
            last_output_at,
            matches!(stop, StopControl::Flag(_)) || stop_sent_at.is_some(),
            now,
            options.timers,
        );

        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 7];
        let mut nfds: usize = 0;

        let wake_slot = nfds;
        pfds[nfds] = libc::pollfd {
            fd: wake.fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;

        let shim_slot = if exit_raw_status.is_none() && !shim_failed {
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

        let mut stream_slots = [None; 3];
        for (idx, stream) in streams.iter().enumerate() {
            if let Some(fd) = stream.reader_fd() {
                let mut events = libc::POLLIN;
                if idx == 0 && stdin_off < stdin_len && exit_raw_status.is_none() && !shim_failed {
                    events |= libc::POLLOUT;
                }
                stream_slots[idx] = Some(nfds);
                pfds[nfds] = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                nfds += 1;
            }
        }

        let can_read_stdin = allow_raw_stdin
            && outer_guard.is_raw()
            && exit_raw_status.is_none()
            && !shim_failed
            && !stdin_eof
            && !panic_stopped_stdin()
            && stdin_off >= stdin_len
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
            && exit_raw_status.is_none()
            && !shim_failed
            && !hup_forwarded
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

        // SAFETY: `pfds[..nfds]` are initialized valid `pollfd` entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            outer_guard.restore();
            for stream in &mut streams {
                stream.finish_and_flush(&mut bufs, None);
            }
            return Err(err.into());
        }

        if pfds[wake_slot].revents != 0 {
            wake.drain();
        }

        let after_poll = Instant::now();
        let typing_active = last_stdin_at.is_some_and(|typed| {
            after_poll.saturating_duration_since(typed) < options.timers.typing_window
        });

        // Drain PTY master & pipe stream reads first (prevents PTY full-duplex deadlock).
        for (idx, maybe_slot) in stream_slots.iter().enumerate() {
            let Some(slot) = *maybe_slot else {
                continue;
            };
            let revents = pfds[slot].revents;
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                && matches!(
                    streams[idx].read_and_mask(&mut bufs, typing_active, after_poll, write_cancel),
                    ReadOutcome::Data
                )
            {
                last_output_at = Some(after_poll);
            }
            if idx == 0
                && (revents & libc::POLLOUT) != 0
                && stdin_off < stdin_len
                && exit_raw_status.is_none()
                && !shim_failed
                && let Some(mfd) = streams[0].reader_fd()
            {
                flush_stdin_to_master(mfd, &stdin_pending[..], &mut stdin_off, &mut stdin_len);
            }
        }

        // Read raw stdin and forward to inner PTY master.
        if let Some(slot) = stdin_slot {
            let revents = pfds[slot].revents;
            if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                if !hup_forwarded {
                    hup_forwarded = true;
                    shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                }
                stdin_eof = true;
            } else if (revents & libc::POLLIN) != 0 {
                // SAFETY: `outer.stdin` is open and `stdin_pending` is writable.
                let n = unsafe {
                    libc::read(
                        outer.stdin,
                        stdin_pending.as_mut_ptr().cast(),
                        stdin_pending.len(),
                    )
                };
                if n > 0 {
                    last_stdin_at = Some(after_poll);
                    stdin_off = 0;
                    stdin_len = n as usize;
                    if let Some(mfd) = streams[0].reader_fd() {
                        flush_stdin_to_master(
                            mfd,
                            &stdin_pending[..],
                            &mut stdin_off,
                            &mut stdin_len,
                        );
                    }
                } else if n == 0 {
                    // In raw mode `^D` is literal 0x04; 0-byte read indicates hang-up.
                    if !hup_forwarded {
                        hup_forwarded = true;
                        shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                    }
                    stdin_eof = true;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted
                        && err.kind() != io::ErrorKind::WouldBlock
                    {
                        if !hup_forwarded {
                            hup_forwarded = true;
                            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
                        }
                        stdin_eof = true;
                    }
                }
            }
        }

        // Outer terminal hang-up while not reading stdin.
        if let Some(slot) = hup_slot
            && (pfds[slot].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && !hup_forwarded
        {
            hup_forwarded = true;
            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
        }

        // Process shim events (stops, continues, typeahead, child exit, shim errors).
        if let Some(slot) = shim_slot
            && (pfds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
            match shim.read_event() {
                Ok(Some(ShimEvent::Stopped(stop_sig))) => {
                    if suppress_stale_stop_until_cont {
                        suppress_stale_stop_until_cont = false;
                    } else {
                        mirror_stop_and_resume(
                            stop_sig,
                            &mut streams,
                            &mut bufs,
                            &mut outer_guard,
                            primary_tty_fd,
                            allow_raw_stdin,
                            &shim,
                            &wake,
                            &mut was_foreground,
                        );
                    }
                }
                Ok(Some(ShimEvent::Continued)) => {
                    suppress_stale_stop_until_cont = false;
                }
                Ok(Some(ShimEvent::Typeahead(bytes))) => {
                    // Stop reading outer stdin immediately; preserve any unsent
                    // `stdin_pending` tail alongside the shim's drained bytes.
                    stdin_eof = true;
                    typeahead.extend_from_slice(&bytes);
                    if stdin_off < stdin_len {
                        typeahead.extend_from_slice(&stdin_pending[stdin_off..stdin_len]);
                        stdin_off = 0;
                        stdin_len = 0;
                    }
                }
                Ok(Some(ShimEvent::Exited(raw_status))) => {
                    if let (Some(snapshot), Ok(cpid)) =
                        (stop_snapshot.take(), u32::try_from(shim.child_pid()))
                    {
                        snapshot.signal_surviving_descendants(cpid, libc::SIGKILL);
                    }
                    exit_raw_status = Some(raw_status);
                    child_exited_at = Some(after_poll);
                    last_output_at = Some(after_poll);
                    stdin_eof = true;
                    if stdin_off < stdin_len {
                        typeahead.extend_from_slice(&stdin_pending[stdin_off..stdin_len]);
                        stdin_off = 0;
                        stdin_len = 0;
                    }
                }
                Ok(Some(ShimEvent::ShimError)) | Ok(None) | Err(_) => {
                    // Shim died unexpectedly (e.g. SIGKILL/OOM): signal child
                    // group and fail closed rather than reporting exit 0.
                    shim_failed = true;
                    child_exited_at = Some(after_poll);
                    last_output_at = Some(after_poll);
                    stdin_eof = true;
                    stdin_off = 0;
                    stdin_len = 0;
                    let cpid = shim.child_pid();
                    if cpid > 0 {
                        // SAFETY: Signaling the orphaned child process group.
                        unsafe {
                            libc::kill(-cpid, libc::SIGHUP);
                            libc::kill(-cpid, libc::SIGCONT);
                        }
                    }
                }
            }
        }
    }

    // Flush all remaining masked output BEFORE restoring terminal & pushing typeahead.
    let final_cancel =
        stop_sent_at.map(|_| WriteCancel::Deadline(Instant::now() + Duration::from_millis(50)));
    for stream in &mut streams {
        stream.finish_and_flush(&mut bufs, final_cancel);
    }
    // Close inner PTY master and pipe read ends before `shim.reap()` so an
    // exiting session-leader shim cannot stall in macOS `ttywait()` if unread
    // output remains after `post_exit_max_drain` or cancellation.
    drop(streams);

    outer_guard.restore();

    // Push unconsumed typeahead captured by the shim back into the outer
    // controlling terminal so the user's shell receives it next.
    if allow_raw_stdin
        && !typeahead.is_empty()
        && foreground_state(primary_tty_fd) == ForegroundState::Foreground
    {
        push_back_typeahead(primary_tty_fd, &typeahead, &patterns);
    }

    shim.reap();

    if shim_failed {
        return Err(LpmError::Script(
            "child_io session-leader shim exited unexpectedly".into(),
        ));
    }
    let status = match exit_raw_status {
        Some(raw) => ExitStatus::from_raw(raw),
        None => ExitStatus::from_raw(stop_sig_sent.max(1)),
    };
    stop.check_result(status)
}

/// Polls `shim.event_fd()` for up to `budget` waiting for an `EVT_STOPPED`
/// produced by an external `SIGTSTP`, consuming it so `fg` does not double-stop.
fn wait_briefly_for_shim_stop(shim: &ShimHandle, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let mut pfd = libc::pollfd {
            fd: shim.event_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = remaining.as_millis().clamp(1, 100) as libc::c_int;
        // SAFETY: Valid single `pollfd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc <= 0 {
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            match shim.read_event() {
                Ok(Some(ShimEvent::Stopped(_))) => return true,
                Ok(Some(ShimEvent::Continued)) => continue,
                _ => return false,
            }
        }
        return false;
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

/// Releases held output, restores the outer terminal, mirrors `stop_sig`
/// (`SIGTSTP`, `SIGTTIN`, or `SIGTTOU`) to ourselves using the default action,
/// and upon `SIGCONT` re-reads outer terminal modes and synchronizes
/// foreground/background ownership with the shim.
#[expect(
    clippy::too_many_arguments,
    reason = "stop/resume mirrors job-control transitions across terminal, streams, shim, and signal wake"
)]
fn mirror_stop_and_resume(
    stop_sig: libc::c_int,
    streams: &mut [RelayStream],
    bufs: &mut SharedIoBuffers,
    outer_guard: &mut OuterTerminalGuard,
    primary_tty_fd: RawFd,
    allow_raw_stdin: bool,
    shim: &ShimHandle,
    wake: &SignalWake,
    was_foreground: &mut bool,
) {
    // 1. Bounded drain of already-buffered bytes + flush held partials BEFORE
    //    stopping so nothing prints after the shell's "Stopped" notice.
    let now = Instant::now();
    for stream in streams.iter_mut() {
        for _ in 0..MAX_PRE_STOP_DRAIN_READS {
            if !matches!(
                stream.read_and_mask(bufs, false, now, None),
                ReadOutcome::Data
            ) {
                break;
            }
        }
        stream.release_now(bufs, Release::Raw);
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
        libc::sigprocmask(libc::SIG_UNBLOCK, unblock.as_ptr(), std::ptr::null_mut());

        libc::kill(libc::getpid(), target_sig);

        if swapped {
            libc::sigaction(target_sig, prev.as_ptr(), std::ptr::null_mut());
        }
    }
}

fn compute_poll_timeout_ms(
    streams: &[RelayStream],
    last_stdin_at: Option<Instant>,
    child_exited_at: Option<Instant>,
    last_output_at: Option<Instant>,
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

    if let Some(exited_at) = child_exited_at {
        let silence_since = last_output_at.unwrap_or(exited_at);
        consider(silence_since + timers.post_exit_drain);
        consider(exited_at + timers.post_exit_max_drain);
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
