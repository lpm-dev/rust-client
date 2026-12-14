//! Unix PTY and pipe masking interposer (`poll`-driven, single-threaded).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use lpm_common::LpmError;
use lpm_common::secret_mask::{ActiveStreamMasker, PatternSet, Release};
use zeroize::Zeroize;

use super::shim::{
    CMD_BACKGROUND, CMD_FOREGROUND, CMD_SIGNAL_FG, CMD_SIGNAL_GROUP, CMD_TERMINATE_TREE, ExecSpec,
    ShimEvent, ShimHandle, ShimStdio,
};
use super::terminal::{
    OuterTerminalGuard, cooked_termios_from, is_foreground, is_tty, open_pipe_cloexec,
    open_pty_pair, panic_stopped_stdin, push_back_typeahead, same_open_file, set_nonblocking,
    set_termios_now, sync_winsize,
};
use super::{ChildIoOptions, InterposerTimers, READ_BUF_BYTES, StopControl, stream_idle_deadline};

const MAX_POLL_TIMEOUT_MS: libc::c_int = 1_000;
const CANCELLABLE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(2);
const STDIN_BUF_BYTES: usize = 4096;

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
}

impl Default for OuterFds {
    fn default() -> Self {
        Self {
            stdin: libc::STDIN_FILENO,
            stdout: libc::STDOUT_FILENO,
            stderr: libc::STDERR_FILENO,
        }
    }
}

pub(super) fn run(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    #[cfg(test)] test_fds: Option<TestOuterFds>,
    #[cfg(not(test))] _test_fds: Option<()>,
) -> Result<ExitStatus, LpmError> {
    if stop.is_stopped() {
        return stop.check_result(ExitStatus::from_raw(0));
    }

    #[cfg(test)]
    let outer = test_fds.map_or_else(OuterFds::default, |fds| OuterFds {
        stdin: fds.stdin,
        stdout: fds.stdout,
        stderr: fds.stderr,
    });
    #[cfg(not(test))]
    let outer = OuterFds::default();

    let stdin_tty = is_tty(outer.stdin);
    let stdout_tty = is_tty(outer.stdout);
    let stderr_tty = is_tty(outer.stderr);

    if !stdout_tty && !stderr_tty {
        return run_pipe_mode(command, patterns, stop, options, outer);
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
        return run_pipe_mode(command, patterns, stop, options, outer);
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
        patterns,
        StopControl::Signals(signals),
        options,
        Some(fds),
    )
}

enum ReadOutcome {
    Data,
    NoData,
    Eof,
    OutBroken,
}

enum WriteOutcome {
    Ok,
    Broken,
}

struct RelayStream {
    reader: Option<OwnedFd>,
    out_fd: RawFd,
    is_terminal: bool,
    masker: ActiveStreamMasker,
    last_data_at: Option<Instant>,
    read_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

impl RelayStream {
    fn new(
        reader: OwnedFd,
        out_fd: RawFd,
        is_terminal: bool,
        patterns: &[Arc<PatternSet>],
    ) -> io::Result<Self> {
        set_nonblocking(reader.as_raw_fd(), true)?;
        Ok(Self {
            reader: Some(reader),
            out_fd,
            is_terminal,
            masker: ActiveStreamMasker::from_snapshot_with_capacity(patterns, READ_BUF_BYTES),
            last_data_at: None,
            read_buf: vec![0u8; READ_BUF_BYTES],
            out_buf: Vec::with_capacity(READ_BUF_BYTES + 4096),
        })
    }

    #[inline]
    fn reader_fd(&self) -> Option<RawFd> {
        self.reader.as_ref().map(AsRawFd::as_raw_fd)
    }

    fn close_reader(&mut self) {
        self.reader = None;
    }

    fn read_and_mask(&mut self, typing_active: bool, now: Instant) -> ReadOutcome {
        let Some(fd) = self.reader_fd() else {
            return ReadOutcome::Eof;
        };
        // SAFETY: `fd` is owned by `self.reader` and `read_buf` is initialized.
        let n = unsafe { libc::read(fd, self.read_buf.as_mut_ptr().cast(), self.read_buf.len()) };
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
            self.masker.set_min_hold(if typing_active {
                lpm_common::secret_mask::MIN_PATTERN_BYTES
            } else {
                0
            });
        }
        self.out_buf.clear();
        self.masker.feed(&self.read_buf[..n], &mut self.out_buf);
        if !self.out_buf.is_empty()
            && matches!(
                write_outward(self.out_fd, &self.out_buf),
                WriteOutcome::Broken
            )
        {
            self.close_reader();
            return ReadOutcome::OutBroken;
        }
        ReadOutcome::Data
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
        last_stdin_at: Option<Instant>,
        now: Instant,
        timers: InterposerTimers,
    ) -> WriteOutcome {
        let Some((deadline, how)) = self.next_release_deadline(last_stdin_at, now, timers) else {
            return WriteOutcome::Ok;
        };
        if now < deadline {
            return WriteOutcome::Ok;
        }
        self.last_data_at = Some(now);
        self.out_buf.clear();
        self.masker.release(how, &mut self.out_buf);
        if !self.out_buf.is_empty()
            && matches!(
                write_outward(self.out_fd, &self.out_buf),
                WriteOutcome::Broken
            )
        {
            self.close_reader();
            return WriteOutcome::Broken;
        }
        WriteOutcome::Ok
    }

    fn release_now(&mut self, how: Release) {
        if self.masker.pending() == 0 {
            return;
        }
        self.out_buf.clear();
        self.masker.release(how, &mut self.out_buf);
        if !self.out_buf.is_empty()
            && matches!(
                write_outward(self.out_fd, &self.out_buf),
                WriteOutcome::Broken
            )
        {
            self.close_reader();
        }
    }

    fn finish_and_flush(&mut self) {
        self.close_reader();
        self.out_buf.clear();
        self.masker.finish(&mut self.out_buf);
        if !self.out_buf.is_empty() {
            let _ = write_outward(self.out_fd, &self.out_buf);
        }
        self.out_buf.zeroize();
        self.out_buf.clear();
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        self.read_buf.zeroize();
        self.out_buf.zeroize();
    }
}

/// Writes `bytes` completely to `fd`, yielding on `EAGAIN` (for callers whose
/// stdout/stderr was left non-blocking) and mapping `EPIPE`/`EIO` to
/// `WriteOutcome::Broken` so the relay immediately closes the child's side.
fn write_outward(fd: RawFd, mut bytes: &[u8]) -> WriteOutcome {
    while !bytes.is_empty() {
        // SAFETY: `fd` is an open output descriptor and `bytes` is readable.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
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
                    let poll_err = io::Error::last_os_error();
                    if poll_err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return WriteOutcome::Broken;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return WriteOutcome::Broken;
                }
            }
            io::ErrorKind::BrokenPipe => return WriteOutcome::Broken,
            _ => {
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EPIPE | libc::EIO | libc::EBADF)
                ) {
                    return WriteOutcome::Broken;
                }
                return WriteOutcome::Broken;
            }
        }
    }
    WriteOutcome::Ok
}

struct SignalWake {
    read: UnixStream,
    sighup: Arc<AtomicBool>,
    sigwinch: Arc<AtomicBool>,
    sigcont: Arc<AtomicBool>,
    sigtstp: Arc<AtomicBool>,
    registrations: Vec<signal_hook::SigId>,
    _handled: lpm_common::termination::HandledSignals,
}

impl SignalWake {
    fn new(pty_mode: bool) -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        let sighup = Arc::new(AtomicBool::new(false));
        let sigwinch = Arc::new(AtomicBool::new(false));
        let sigcont = Arc::new(AtomicBool::new(false));
        let sigtstp = Arc::new(AtomicBool::new(false));

        let handled = lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
            lpm_common::termination::Signal::HangUp,
        ]);

        let mut registrations = Vec::with_capacity(14);
        let mut reg_flag_and_pipe =
            |sig: libc::c_int, flag: Option<&Arc<AtomicBool>>| -> io::Result<()> {
                if let Some(flag) = flag {
                    registrations.push(signal_hook::flag::register(sig, Arc::clone(flag))?);
                }
                registrations.push(signal_hook::low_level::pipe::register(
                    sig,
                    write.try_clone()?,
                )?);
                Ok(())
            };

        reg_flag_and_pipe(signal_hook::consts::SIGINT, None)?;
        reg_flag_and_pipe(signal_hook::consts::SIGTERM, None)?;
        reg_flag_and_pipe(signal_hook::consts::SIGHUP, Some(&sighup))?;
        reg_flag_and_pipe(signal_hook::consts::SIGCHLD, None)?;
        if pty_mode {
            reg_flag_and_pipe(signal_hook::consts::SIGWINCH, Some(&sigwinch))?;
            reg_flag_and_pipe(signal_hook::consts::SIGCONT, Some(&sigcont))?;
            reg_flag_and_pipe(signal_hook::consts::SIGTSTP, Some(&sigtstp))?;
        }

        Ok(Self {
            read,
            sighup,
            sigwinch,
            sigcont,
            sigtstp,
            registrations,
            _handled: handled,
        })
    }

    #[inline]
    fn fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        while matches!(io::Read::read(&mut &self.read, &mut buf), Ok(n) if n > 0) {}
    }
}

impl Drop for SignalWake {
    fn drop(&mut self) {
        for reg in self.registrations.drain(..) {
            signal_hook::low_level::unregister(reg);
        }
    }
}

/// Pipe-only interposer mode (stdout and stderr are both non-terminals, or
/// another relay already owns raw mode on the outer terminal).
fn run_pipe_mode(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    outer: OuterFds,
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

    // Keep child stdin inherited so pipelines like `echo x | lpm run y | cat`
    // work identically to the fast path.
    if outer.stdin == libc::STDIN_FILENO {
        command.stdin(Stdio::inherit());
    } else {
        // SAFETY: Test-only custom stdin fd duplicated for the child.
        let dup_in = unsafe { libc::fcntl(outer.stdin, libc::F_DUPFD_CLOEXEC, 3) };
        if dup_in < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: `dup_in` is a fresh owned fd.
        command.stdin(Stdio::from(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(dup_in)
        }));
    }

    if shared_out_err {
        let dup_err = dup_owned_cloexec(&out_w)?;
        command.stdout(Stdio::from(out_w));
        command.stderr(Stdio::from(dup_err));
    } else {
        command.stdout(Stdio::from(out_w));
        command.stderr(Stdio::from(err_w.expect("separate stderr pipe write end")));
    }

    let _directory = crate::shell::reach_directory_through_drive(command)?;
    let mut child = crate::env_access::spawn(command)?;

    let mut streams = Vec::with_capacity(2);
    streams.push(RelayStream::new(out_r, outer.stdout, false, patterns)?);
    if let Some(err_r) = err_r {
        streams.push(RelayStream::new(err_r, outer.stderr, false, patterns)?);
    }

    let mut exit_status: Option<ExitStatus> = None;
    let mut child_exited_at: Option<Instant> = None;
    let mut last_output_at: Option<Instant> = None;
    let mut hup_forwarded = false;

    loop {
        wake.drain();
        let now = Instant::now();

        if exit_status.is_none() {
            if let Some(sig) = stop.stop_signal() {
                let _ = crate::ports::stop_child_process_tree(&mut child, sig);
                // Drain briefly after stop so any already-buffered output masks cleanly.
                drain_pipe_streams_after_exit(&mut streams, options.timers.post_exit_drain);
                return stop.check_result(ExitStatus::from_raw(sig));
            }
            if wake.sighup.swap(false, Ordering::AcqRel) && !hup_forwarded {
                hup_forwarded = true;
                let _ = crate::ports::stop_child_process_tree(&mut child, libc::SIGHUP);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_status = Some(status);
                    child_exited_at = Some(now);
                    last_output_at = Some(now);
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = crate::ports::terminate_child_process_tree(&mut child);
                    for stream in &mut streams {
                        stream.finish_and_flush();
                    }
                    return Err(error.into());
                }
            }
        }

        // Flush any due idle timers on all active streams.
        for stream in &mut streams {
            let _ = stream.release_if_due(None, now, options.timers);
        }

        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if exit_status.is_some() {
            if !any_reader_open {
                break;
            }
            let silence_since = last_output_at.or(child_exited_at).unwrap_or(now);
            if now.saturating_duration_since(silence_since) >= options.timers.post_exit_drain {
                break;
            }
        }

        let timeout_ms = compute_poll_timeout_ms(
            &streams,
            None,
            exit_status.is_some(),
            last_output_at.or(child_exited_at),
            matches!(stop, StopControl::Flag(_)),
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
                continue;
            }
            let _ = crate::ports::terminate_child_process_tree(&mut child);
            for stream in &mut streams {
                stream.finish_and_flush();
            }
            return Err(err.into());
        }

        let after_poll = Instant::now();
        for slot in 1..(nfds as usize) {
            let revents = pfds[slot].revents;
            if revents != 0 {
                let sidx = stream_indices[slot - 1];
                if matches!(
                    streams[sidx].read_and_mask(false, after_poll),
                    ReadOutcome::Data
                ) {
                    last_output_at = Some(after_poll);
                }
            }
        }
    }

    for stream in &mut streams {
        stream.finish_and_flush();
    }
    let status = exit_status.unwrap_or_else(|| ExitStatus::from_raw(0));
    stop.check_result(status)
}

fn drain_pipe_streams_after_exit(streams: &mut [RelayStream], max_silence: Duration) {
    let mut last_activity = Instant::now();
    loop {
        let mut pfds = [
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
        let mut nfds: libc::nfds_t = 0;
        let mut map = [0usize; 2];
        for (idx, stream) in streams.iter().enumerate() {
            if let Some(fd) = stream.reader_fd() {
                pfds[nfds as usize] = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                map[nfds as usize] = idx;
                nfds += 1;
            }
        }
        if nfds == 0 {
            break;
        }
        let elapsed = last_activity.elapsed();
        if elapsed >= max_silence {
            break;
        }
        let remaining_ms = max_silence
            .saturating_sub(elapsed)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;
        // SAFETY: `pfds` has `nfds` initialized descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, remaining_ms) };
        if rc <= 0 {
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let now = Instant::now();
        for slot in 0..(nfds as usize) {
            if pfds[slot].revents != 0
                && matches!(
                    streams[map[slot]].read_and_mask(false, now),
                    ReadOutcome::Data
                )
            {
                last_activity = now;
            }
        }
    }
    for stream in streams {
        stream.finish_and_flush();
    }
}

/// Full PTY + optional mixed-pipe interposer mode backed by the session-leader
/// shim.
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries the resolved terminal probe state and exclusive terminal guard"
)]
fn run_pty_mode(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    outer: OuterFds,
    stdin_tty: bool,
    stdout_tty: bool,
    stderr_tty: bool,
    mut outer_guard: OuterTerminalGuard,
) -> Result<ExitStatus, LpmError> {
    crate::env_access::check_spawn_allowed()?;

    // Raw stdin forwarding is enabled ONLY when BOTH stdin and stdout are
    // terminals (never in `lpm run x | less` or `echo x | lpm run y`).
    let allow_raw_stdin = stdin_tty && stdout_tty;
    let primary_tty_fd = if stdout_tty {
        outer.stdout
    } else {
        outer.stderr
    };
    let same_tty_out_err = stdout_tty && stderr_tty && same_open_file(outer.stdout, outer.stderr);
    let started_foreground = is_foreground(primary_tty_fd);

    let spec = ExecSpec::from_command(command, options.arg0)?;
    let (master_fd, slave_fd) = open_pty_pair()?;

    // Initialize the inner PTY's termios and window size before starting the
    // child:
    // - Foreground with raw stdin: mirror the outer terminal's exact termios.
    // - Started in background (`&`): standard cooked modes so we never inherit
    //   the shell line-editor's raw `-icanon -echo` flags.
    // - Non-raw mode (e.g. `echo x | lpm run y` or `lpm run x | less`): outer
    //   terminal stays cooked with `OPOST`, so clear `OPOST` on the inner PTY
    //   to avoid double `\n` -> `\r\r\n` translation.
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
            // Ensure inner line discipline does not echo phantom stdin when
            // stdin is not attached to the inner PTY.
            inner_termios.c_lflag &= !libc::ECHO;
        }
        let _ = set_termios_now(slave_fd.as_raw_fd(), &inner_termios);
    }
    sync_winsize(primary_tty_fd, master_fd.as_raw_fd());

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

    let mut extra_close = Vec::with_capacity(4);
    extra_close.push(wake.fd());
    if let Some(r) = &stdout_pipe_r {
        extra_close.push(r.as_raw_fd());
    }
    if let Some(r) = &stderr_pipe_r {
        extra_close.push(r.as_raw_fd());
    }

    let shim_stdio = ShimStdio {
        stdin_to_slave: allow_raw_stdin,
        stdout_to_slave,
        stderr_to_slave,
        stdout_pipe_w: stdout_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        stderr_pipe_w: stderr_pipe_w.as_ref().map_or(-1, AsRawFd::as_raw_fd),
        start_foreground: !allow_raw_stdin || started_foreground,
    };

    let master_raw = master_fd.as_raw_fd();
    let mut shim = ShimHandle::spawn(&spec, master_raw, slave_fd, shim_stdio, &extra_close)?;

    // Parent drops pipe write ends immediately so EOF is observed on child exit.
    drop(stdout_pipe_w);
    drop(stderr_pipe_w);

    // Enter raw mode on the outer terminal only when both stdin & stdout are
    // terminals AND we currently own the foreground process group.
    if allow_raw_stdin && started_foreground {
        let _ = outer_guard.enter_raw();
    }

    // Build mirrored stream slots: index 0 is always the inner PTY master.
    let mut streams = Vec::with_capacity(3);
    streams.push(RelayStream::new(master_fd, primary_tty_fd, true, patterns)?);
    if let Some(r) = stdout_pipe_r {
        streams.push(RelayStream::new(r, outer.stdout, false, patterns)?);
    }
    if let Some(r) = stderr_pipe_r {
        streams.push(RelayStream::new(r, outer.stderr, false, patterns)?);
    }

    let mut stdin_pending = [0u8; STDIN_BUF_BYTES];
    let mut stdin_off = 0usize;
    let mut stdin_len = 0usize;
    let mut stdin_eof = false;
    let mut last_stdin_at: Option<Instant> = None;

    let mut exit_raw_status: Option<libc::c_int> = None;
    let mut child_exited_at: Option<Instant> = None;
    let mut last_output_at: Option<Instant> = None;
    let mut typeahead: Vec<u8> = Vec::new();
    let mut stop_sent_at: Option<Instant> = None;
    let mut stop_escalated = false;
    let mut hup_forwarded = false;
    let mut was_foreground = started_foreground;

    loop {
        wake.drain();
        let now = Instant::now();

        // 1. Handle outer cancellation (`ExecutionSignals` or `stop_requested`).
        if exit_raw_status.is_none()
            && let Some(sig) = stop.stop_signal()
        {
            if stop_sent_at.is_none() {
                shim.send_cmd(CMD_TERMINATE_TREE, sig);
                stop_sent_at = Some(now);
            } else if !stop_escalated
                && stop_sent_at
                    .is_some_and(|at| now.saturating_duration_since(at) >= STOP_GRACE_TIMEOUT)
            {
                shim.send_cmd(CMD_TERMINATE_TREE, libc::SIGKILL);
                stop_escalated = true;
            }
        }

        // 2. Handle `SIGHUP`: forward `SIGHUP + SIGCONT` to the child's group.
        if wake.sighup.swap(false, Ordering::AcqRel) && !hup_forwarded && exit_raw_status.is_none()
        {
            hup_forwarded = true;
            shim.send_cmd(CMD_SIGNAL_GROUP, libc::SIGHUP);
        }

        // 3. Handle `SIGWINCH`: propagate outer window size to inner PTY.
        if wake.sigwinch.swap(false, Ordering::AcqRel)
            && let Some(mfd) = streams[0].reader_fd()
        {
            sync_winsize(primary_tty_fd, mfd);
        }

        // 4. Handle external `SIGTSTP` (e.g. `echo x | lpm run y` + `^Z`).
        if wake.sigtstp.swap(false, Ordering::AcqRel) && exit_raw_status.is_none() {
            shim.send_cmd(CMD_SIGNAL_FG, libc::SIGTSTP);
            mirror_stop_and_resume(
                libc::SIGTSTP,
                &mut streams,
                &mut outer_guard,
                primary_tty_fd,
                allow_raw_stdin,
                &shim,
                &wake,
                &mut was_foreground,
            );
            continue;
        }

        // 5. Handle `SIGCONT` (e.g. `fg` on a job that was running in background
        //    with `&`, or resumed externally).
        if wake.sigcont.swap(false, Ordering::AcqRel) && exit_raw_status.is_none() {
            let fg_now = is_foreground(primary_tty_fd);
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

        // 6. Flush due idle timers on all active streams.
        for stream in &mut streams {
            let _ = stream.release_if_due(last_stdin_at, now, options.timers);
        }

        // 7. Check drain completion after child exit.
        let any_reader_open = streams.iter().any(|s| s.reader_fd().is_some());
        if exit_raw_status.is_some() {
            if !any_reader_open {
                break;
            }
            let silence_since = last_output_at.or(child_exited_at).unwrap_or(now);
            if now.saturating_duration_since(silence_since) >= options.timers.post_exit_drain {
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
            exit_raw_status.is_some(),
            last_output_at.or(child_exited_at),
            matches!(stop, StopControl::Flag(_)) || stop_sent_at.is_some(),
            now,
            options.timers,
        );

        // Build `pollfd` table:
        // [0] signal wake pipe
        // [1] shim event pipe (while child not exited)
        // [..] open stream readers (slot 0 = PTY master, with optional POLLOUT if stdin_pending)
        // [..] outer stdin (when raw mode active, !child_exited, !stdin_eof, stdin_pending empty)
        // [..] outer tty HUP watcher (when not already polling outer stdin)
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

        let shim_slot = if exit_raw_status.is_none() {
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
                if idx == 0 && stdin_off < stdin_len && exit_raw_status.is_none() {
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

        let hup_slot = if stdin_slot.is_none() && exit_raw_status.is_none() && !hup_forwarded {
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

        let _ = wake_slot;
        // SAFETY: `pfds[..nfds]` are initialized valid `pollfd` entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            outer_guard.restore();
            for stream in &mut streams {
                stream.finish_and_flush();
            }
            return Err(err.into());
        }

        let after_poll = Instant::now();
        let typing_active = last_stdin_at.is_some_and(|typed| {
            after_poll.saturating_duration_since(typed) < options.timers.typing_window
        });

        // Drain PTY master & pipe stream reads first (also prevents PTY full-duplex deadlock).
        for (idx, maybe_slot) in stream_slots.iter().enumerate() {
            let Some(slot) = *maybe_slot else {
                continue;
            };
            let revents = pfds[slot].revents;
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                && matches!(
                    streams[idx].read_and_mask(typing_active, after_poll),
                    ReadOutcome::Data
                )
            {
                last_output_at = Some(after_poll);
            }
            // Flush pending stdin bytes to the PTY master when writable.
            if idx == 0
                && (revents & libc::POLLOUT) != 0
                && stdin_off < stdin_len
                && exit_raw_status.is_none()
                && let Some(mfd) = streams[0].reader_fd()
            {
                flush_stdin_to_master(mfd, &stdin_pending, &mut stdin_off, &mut stdin_len);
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
                        flush_stdin_to_master(mfd, &stdin_pending, &mut stdin_off, &mut stdin_len);
                    }
                } else if n == 0 {
                    // In raw mode `^D` is literal 0x04; EOF (0 bytes) on a raw
                    // TTY only occurs when the controlling terminal hangs up
                    // (macOS often reports `POLLIN` + 0-byte read instead of
                    // `POLLHUP` when the outer master closes).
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

        // Process shim events (stops, continues, typeahead, child exit).
        if let Some(slot) = shim_slot
            && (pfds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
            match shim.read_event() {
                Ok(Some(ShimEvent::Stopped(stop_sig))) => {
                    mirror_stop_and_resume(
                        stop_sig,
                        &mut streams,
                        &mut outer_guard,
                        primary_tty_fd,
                        allow_raw_stdin,
                        &shim,
                        &wake,
                        &mut was_foreground,
                    );
                }
                Ok(Some(ShimEvent::Continued)) => {}
                Ok(Some(ShimEvent::Typeahead(bytes))) => {
                    typeahead.extend_from_slice(&bytes);
                }
                Ok(Some(ShimEvent::Exited(raw_status))) => {
                    exit_raw_status = Some(raw_status);
                    child_exited_at = Some(after_poll);
                    last_output_at = Some(after_poll);
                    // Stop forwarding stdin immediately on child exit.
                    stdin_off = 0;
                    stdin_len = 0;
                    stdin_eof = true;
                }
                Ok(None) => {
                    if exit_raw_status.is_none() {
                        exit_raw_status = Some(0);
                        child_exited_at = Some(after_poll);
                        last_output_at = Some(after_poll);
                        stdin_eof = true;
                    }
                }
                Err(_) => {
                    if exit_raw_status.is_none() {
                        exit_raw_status = Some(0);
                        child_exited_at = Some(after_poll);
                        last_output_at = Some(after_poll);
                        stdin_eof = true;
                    }
                }
            }
        }
    }

    // Flush all remaining masked output BEFORE restoring terminal & pushing typeahead.
    for stream in &mut streams {
        stream.finish_and_flush();
    }
    stdin_pending.zeroize();

    outer_guard.restore();

    // Push any unconsumed typeahead captured by the shim back into the outer
    // controlling terminal so the user's shell receives it next.
    if allow_raw_stdin && !typeahead.is_empty() && is_foreground(primary_tty_fd) {
        push_back_typeahead(primary_tty_fd, &typeahead);
    }
    typeahead.zeroize();

    let _child_pid = shim.child_pid();
    shim.reap();

    let status = ExitStatus::from_raw(exit_raw_status.unwrap_or(0));
    stop.check_result(status)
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
        // Master closed or errored: drop remaining pending bytes.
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
    outer_guard: &mut OuterTerminalGuard,
    primary_tty_fd: RawFd,
    allow_raw_stdin: bool,
    shim: &ShimHandle,
    wake: &SignalWake,
    was_foreground: &mut bool,
) {
    // 1. Drain any ready bytes and flush held partials BEFORE stopping so
    //    nothing prints after the shell's "Stopped" notice.
    let now = Instant::now();
    for stream in streams.iter_mut() {
        while matches!(stream.read_and_mask(false, now), ReadOutcome::Data) {}
        stream.release_now(Release::Raw);
    }

    // 2. Restore outer terminal modes with `TCSANOW` before stopping.
    outer_guard.restore();

    // 3. Stop ourselves with `stop_sig` via `SIG_DFL` and unblocked.
    stop_self_with_signal(stop_sig);

    // 4. Resumed via `SIGCONT`: clear stale flags and re-read outer terminal
    //    attributes in case the user ran `stty` while stopped.
    wake.drain();
    wake.sigtstp.store(false, Ordering::Release);
    wake.sigcont.store(false, Ordering::Release);
    outer_guard.refresh_saved();

    let fg_now = is_foreground(primary_tty_fd);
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
        // Resumed in background (`bg`): tell the shim to take inner PTY
        // foreground and send `SIGCONT` to the child so any terminal read
        // triggers `SIGTTIN`.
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
    child_exited: bool,
    silence_since: Option<Instant>,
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

    if child_exited && let Some(since) = silence_since {
        consider(since + timers.post_exit_drain);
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
                // Round up sub-millisecond remainders to at least 1 ms to avoid busy spinning.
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
