//! Bounded output from short, non-interactive subprocess probes.

use std::io::{self, Read};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Capture stdout with a deadline and byte limit. Discard stderr and close stdin.
///
/// The probe runs in an owned process group or Windows Job so cleanup also
/// reaches descendants that retain stdout after their parent exits.
pub fn output_capped(
    command: &mut Command,
    timeout: Duration,
    stdout_limit: usize,
) -> io::Result<Output> {
    capture_probe(command, None, timeout, stdout_limit)
}

/// [`output_capped`], with `input`, a few bytes the probe reads before it
/// answers, written to its stdin, which is then closed.
pub fn output_capped_with_input(
    command: &mut Command,
    input: &[u8],
    timeout: Duration,
    stdout_limit: usize,
) -> io::Result<Output> {
    capture_probe(command, Some(input), timeout, stdout_limit)
}

fn capture_probe(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
    stdout_limit: usize,
) -> io::Result<Output> {
    let started = Instant::now();
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut probe = Probe::spawn(command)?;
    if let Some(input) = input {
        use std::io::Write as _;
        let mut stdin = probe
            .child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("probe stdin is unavailable"))?;
        stdin.write_all(input)?;
    }
    let mut reader = probe
        .child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("probe stdout is unavailable"))?;
    prepare_reader(&reader)?;
    let mut stdout = Vec::with_capacity(stdout_limit.min(4096));
    let mut buffer = [0_u8; 4096];
    let mut eof = false;
    let mut exit_poll = Duration::from_micros(50);
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "probe timed out"));
        }
        if !eof {
            match read_available(&mut reader, &mut buffer) {
                Ok(Some(0)) => eof = true,
                Ok(Some(count)) => {
                    if count > stdout_limit.saturating_sub(stdout.len()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "probe stdout exceeds its byte limit",
                        ));
                    }
                    stdout.extend_from_slice(&buffer[..count]);
                    continue;
                }
                Ok(None) => {
                    probe.wait_for_output(&reader, remaining)?;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if probe.exited()? {
            probe.terminate_tree();
            let status = probe.child.wait()?;
            probe.reaped = true;
            return Ok(Output {
                status,
                stdout,
                stderr: Vec::new(),
            });
        }
        // Stdout closes during process exit, just before the status is ready.
        #[cfg(windows)]
        probe.wait_for_exit(exit_poll.min(remaining))?;
        #[cfg(not(windows))]
        std::thread::sleep(exit_poll.min(remaining));
        exit_poll = (exit_poll * 2).min(Duration::from_millis(2));
    }
}

/// Own captured subprocess groups across a sequence of commands, such as script hooks.
/// Groups remain alive until the session ends. Root processes stay unreaped so a
/// recycled process identifier cannot redirect final cleanup.
#[derive(Default)]
pub struct CaptureSession {
    processes: Vec<Probe>,
}

impl CaptureSession {
    /// Capture bounded stdout and stderr. The callback can request a stop signal.
    /// Allow 500 ms for cancellation cleanup, and 250 ms to drain inherited pipes.
    pub fn capture_output(
        &mut self,
        command: &mut Command,
        stream_limit: usize,
        cancellation_signal: impl FnMut(u32) -> Option<i32>,
    ) -> io::Result<Output> {
        self.capture_output_with_spawn(command, stream_limit, cancellation_signal, Command::spawn)
    }

    /// Capture output while allowing the caller to authorize only process creation.
    pub fn capture_output_with_spawn(
        &mut self,
        command: &mut Command,
        stream_limit: usize,
        cancellation_signal: impl FnMut(u32) -> Option<i32>,
        spawn: impl FnOnce(&mut Command) -> io::Result<Child>,
    ) -> io::Result<Output> {
        self.capture_output_with_spawn_and_grace(
            command,
            stream_limit,
            cancellation_signal,
            spawn,
            Duration::from_millis(500),
        )
    }

    /// [`Self::capture_output_with_spawn`], giving the process `grace`
    /// between the cancellation signal and the kill, for a command that
    /// stops processes of its own when it is signalled.
    pub fn capture_output_with_spawn_and_grace(
        &mut self,
        command: &mut Command,
        stream_limit: usize,
        mut cancellation_signal: impl FnMut(u32) -> Option<i32>,
        spawn: impl FnOnce(&mut Command) -> io::Result<Child>,
        grace: Duration,
    ) -> io::Result<Output> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut process = Probe::spawn_with(command, spawn)?;
        let mut stdout_pipe = process
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("stdout unavailable"))?;
        let mut stderr_pipe = process
            .child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("stderr unavailable"))?;
        prepare_reader(&stdout_pipe)?;
        prepare_reader(&stderr_pipe)?;
        let mut stdout = Vec::with_capacity(stream_limit.min(4096));
        let mut stderr = Vec::with_capacity(stream_limit.min(4096));
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let mut exited = None;
        let mut cancelled_at = None;
        let mut buffer = [0_u8; 16384];
        #[cfg(unix)]
        let mut readable = Vec::with_capacity(2 * (self.processes.len() + 1));
        loop {
            if cancelled_at.is_none()
                && let Some(signal) = cancellation_signal(process.child.id())
            {
                process.signal_tree(signal);
                for previous in &mut self.processes {
                    previous.signal_tree(signal);
                }
                cancelled_at = Some(Instant::now());
            }
            if cancelled_at.is_some_and(|at| at.elapsed() >= grace) {
                process.terminate_tree();
                for previous in &mut self.processes {
                    previous.terminate_tree();
                }
            }
            if exited.is_none()
                && let Some(status) = process.status()?
            {
                exited = Some((status, Instant::now()));
            }
            let mut progressed = false;
            if !stdout_eof {
                match read_available(&mut stdout_pipe, &mut buffer) {
                    Ok(Some(0)) => stdout_eof = true,
                    Ok(Some(count)) => {
                        progressed = true;
                        stdout.extend_from_slice(
                            &buffer[..count.min(stream_limit.saturating_sub(stdout.len()))],
                        );
                    }
                    Ok(None) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            if !stderr_eof {
                match read_available(&mut stderr_pipe, &mut buffer) {
                    Ok(Some(0)) => stderr_eof = true,
                    Ok(Some(count)) => {
                        progressed = true;
                        stderr.extend_from_slice(
                            &buffer[..count.min(stream_limit.saturating_sub(stderr.len()))],
                        );
                    }
                    Ok(None) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            for previous in &mut self.processes {
                if let Some(pipe) = previous.child.stdout.as_mut() {
                    match read_available(pipe, &mut buffer) {
                        Ok(Some(0)) => previous.child.stdout = None,
                        Ok(Some(count)) => {
                            progressed = true;
                            stdout.extend_from_slice(
                                &buffer[..count.min(stream_limit.saturating_sub(stdout.len()))],
                            );
                        }
                        Ok(None) => {}
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
                if let Some(pipe) = previous.child.stderr.as_mut() {
                    match read_available(pipe, &mut buffer) {
                        Ok(Some(0)) => previous.child.stderr = None,
                        Ok(Some(count)) => {
                            progressed = true;
                            stderr.extend_from_slice(
                                &buffer[..count.min(stream_limit.saturating_sub(stderr.len()))],
                            );
                        }
                        Ok(None) => {}
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            if let Some((status, at)) = exited
                && ((stdout_eof && stderr_eof && !progressed)
                    || at.elapsed() >= Duration::from_millis(250))
                && cancelled_at.is_none_or(|at| at.elapsed() >= grace)
            {
                process.child.stdout = Some(stdout_pipe);
                process.child.stderr = Some(stderr_pipe);
                self.processes.push(process);
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            if !progressed {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    readable.clear();
                    let mut observe = |fd| {
                        readable.push(libc::pollfd {
                            fd,
                            events: libc::POLLIN,
                            revents: 0,
                        });
                    };
                    if !stdout_eof {
                        observe(stdout_pipe.as_raw_fd());
                    }
                    if !stderr_eof {
                        observe(stderr_pipe.as_raw_fd());
                    }
                    for previous in &self.processes {
                        if let Some(pipe) = &previous.child.stdout {
                            observe(pipe.as_raw_fd());
                        }
                        if let Some(pipe) = &previous.child.stderr {
                            observe(pipe.as_raw_fd());
                        }
                    }
                    // SAFETY: the owned pipes remain open, and poll only updates
                    // initialized entries. The timeout also bounds signal checks.
                    let result = unsafe {
                        libc::poll(readable.as_mut_ptr(), readable.len() as libc::nfds_t, 2)
                    };
                    if result < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                }
                #[cfg(not(unix))]
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Returns `true` when the current process is attached to a controlling terminal.
#[cfg(unix)]
pub fn has_controlling_tty() -> bool {
    // SAFETY: Opening and immediately closing `/dev/tty` with `O_NOCTTY`.
    let fd = unsafe {
        libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: Valid fd just opened.
        unsafe {
            libc::close(fd);
        }
        true
    } else {
        false
    }
}

/// Lists all open non-`CLOEXEC` file descriptors `>= 3` not in `keep_open`.
///
/// Uses `/dev/fd` only on Apple platforms (where `devfs` always mirrors the
/// live descriptor table) and `/proc/self/fd` on Linux/Android, falling back
/// to an `fcntl(F_GETFD)` scan on FreeBSD/OpenBSD/NetBSD/DragonFly so static
/// devfs `/dev/fd` mounts without `fdescfs` cannot silently hide inherited fds.
#[cfg(unix)]
pub fn collect_inherited_extra_fds(keep_open: &[std::os::fd::RawFd]) -> Vec<std::os::fd::RawFd> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let fd_dir: Option<&str> = Some("/dev/fd");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let fd_dir: Option<&str> = Some("/proc/self/fd");
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    )))]
    let fd_dir: Option<&str> = None;

    let mut extras = Vec::new();
    if let Some(dir) = fd_dir
        && let Ok(entries) = std::fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let Some(fd) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<std::os::fd::RawFd>().ok())
            else {
                continue;
            };
            if fd < 3 || keep_open.contains(&fd) {
                continue;
            }
            // SAFETY: `F_GETFD` is safe on any integer fd.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                extras.push(fd);
            }
        }
        return extras;
    }

    // SAFETY: `sysconf(_SC_OPEN_MAX)` is always safe.
    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = if open_max > 3 {
        (open_max as std::os::fd::RawFd).min(1024)
    } else {
        1024
    };
    for fd in 3..limit {
        if keep_open.contains(&fd) {
            continue;
        }
        // SAFETY: `F_GETFD` is safe on any integer fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            extras.push(fd);
        }
    }
    extras
}

/// Detaches `/dev/tty` via `setsid()` (when attached to a controlling terminal)
/// and closes inherited non-`CLOEXEC` descriptors `>= 3` in `pre_exec` when
/// secret masking is active.
///
/// Returns `true` if `setsid()` will detach the child into a new session.
/// When `own_process_group` is `true` and `setsid()` is not used, configures
/// `CommandExt::process_group(0)` instead so `setsid()` never conflicts with
/// stdlib's pre-`pre_exec` `setpgid(0, 0)`.
#[cfg(unix)]
pub fn harden_piped_command_for_masking(command: &mut Command, own_process_group: bool) -> bool {
    use std::os::unix::process::CommandExt;

    if !crate::secret_mask::has_active_patterns() {
        if own_process_group {
            command.process_group(0);
        }
        return false;
    }

    let detach_ctty = has_controlling_tty();
    let extra_fds = collect_inherited_extra_fds(&[]);
    if !detach_ctty && own_process_group {
        command.process_group(0);
    }
    if detach_ctty || !extra_fds.is_empty() {
        // SAFETY: Only async-signal-safe `setsid` and `close` run in `pre_exec`.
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
    detach_ctty
}

struct Probe {
    child: Child,
    reaped: bool,
    #[cfg(windows)]
    job: Option<crate::process_job::ProcessJob>,
}

impl Probe {
    fn spawn(command: &mut Command) -> io::Result<Self> {
        Self::spawn_with(command, Command::spawn)
    }

    fn spawn_with(
        command: &mut Command,
        spawn: impl FnOnce(&mut Command) -> io::Result<Child>,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let _ = harden_piped_command_for_masking(command, true);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(crate::process_job::SUSPENDED);
        }
        let probe = Self {
            child: spawn(command)?,
            reaped: false,
            #[cfg(windows)]
            job: None,
        };
        #[cfg(windows)]
        let probe = {
            let mut probe = probe;
            let job = crate::process_job::ProcessJob::new()?;
            job.assign(&probe.child)?;
            probe.job = Some(job);
            crate::process_job::resume(&probe.child)?;
            probe
        };
        Ok(probe)
    }

    fn exited(&mut self) -> io::Result<bool> {
        Ok(self.status()?.is_some())
    }

    /// Block until `reader` has bytes or end of file, or `timeout` passes.
    #[cfg(unix)]
    fn wait_for_output(
        &self,
        reader: &impl std::os::fd::AsRawFd,
        timeout: Duration,
    ) -> io::Result<()> {
        let mut descriptor = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let milliseconds = i32::try_from(timeout.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
        // SAFETY: the owned pipe stays open for the call, and poll writes only `revents`.
        if unsafe { libc::poll(&mut descriptor, 1, milliseconds) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Anonymous pipes have no readiness wait on Windows, so wake on process
    /// exit and otherwise re-check the pipe after a short interval.
    #[cfg(windows)]
    fn wait_for_output<T>(&self, _reader: &T, timeout: Duration) -> io::Result<()> {
        self.wait_for_exit(timeout.min(Duration::from_millis(2)))
    }

    #[cfg(not(any(unix, windows)))]
    fn wait_for_output<T>(&self, _reader: &T, _timeout: Duration) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bounded probes are unavailable",
        ))
    }

    #[cfg(windows)]
    fn wait_for_exit(&self, timeout: Duration) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::WAIT_FAILED;
        use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
        let milliseconds = u32::try_from(timeout.as_micros().div_ceil(1000))
            .unwrap_or(INFINITE - 1)
            .min(INFINITE - 1);
        // SAFETY: Child owns the process handle for the duration of the wait.
        if unsafe { WaitForSingleObject(self.child.as_raw_handle(), milliseconds) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(unix)]
    fn status(&self) -> io::Result<Option<std::process::ExitStatus>> {
        use std::os::unix::process::ExitStatusExt;
        // SAFETY: waitid observes our owned child without reaping it, preserving
        // the process-group identifier until the session drops its Probe.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                libc::P_PID,
                self.child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            if info.si_pid() == 0 {
                return Ok(None);
            }
            let raw = if info.si_code == libc::CLD_EXITED {
                info.si_status() << 8
            } else {
                info.si_status()
            };
            Ok(Some(std::process::ExitStatus::from_raw(raw)))
        }
    }

    #[cfg(windows)]
    fn status(&self) -> io::Result<Option<std::process::ExitStatus>> {
        use std::os::windows::{io::AsRawHandle, process::ExitStatusExt};
        use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        // SAFETY: Child owns the process handle, and code points to valid storage.
        unsafe {
            let result = WaitForSingleObject(self.child.as_raw_handle(), 0);
            if result == WAIT_FAILED {
                return Err(io::Error::last_os_error());
            }
            if result != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0;
            if GetExitCodeProcess(self.child.as_raw_handle(), &mut code) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(std::process::ExitStatus::from_raw(code)))
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn status(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    fn signal_tree(&mut self, signal: i32) {
        #[cfg(unix)]
        // SAFETY: the unreaped child reserves this dedicated process-group ID.
        unsafe {
            libc::kill(-(self.child.id() as i32), signal);
        }
        #[cfg(not(unix))]
        {
            let _ = signal;
            self.terminate_tree();
        }
    }

    fn terminate_tree(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: our unreaped child owns this dedicated process-group ID.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        }
        #[cfg(windows)]
        drop(self.job.take());
        let _ = self.child.kill();
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if !self.reaped {
            self.terminate_tree();
            let _ = self.child.wait();
        }
    }
}

#[cfg(unix)]
/// Prepare an owned subprocess pipe for reads that do not block.
pub fn prepare_reader(reader: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let fd = reader.as_raw_fd();
    // SAFETY: the pipe descriptor remains owned by reader; only its flags change.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags == -1 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
/// Prepare an owned subprocess pipe for reads that do not block.
pub fn prepare_reader<T>(_reader: &T) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
/// Read available pipe bytes; return `None` when more bytes are not ready.
/// Call `prepare_reader` before the first read.
pub fn read_available(
    reader: &mut (impl Read + std::os::fd::AsRawFd),
    buffer: &mut [u8],
) -> io::Result<Option<usize>> {
    match reader.read(buffer) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        result => result.map(Some),
    }
}

#[cfg(windows)]
/// Read available pipe bytes; return `None` when more bytes are not ready.
/// Call `prepare_reader` before the first read.
pub fn read_available(
    reader: &mut (impl Read + std::os::windows::io::AsRawHandle),
    buffer: &mut [u8],
) -> io::Result<Option<usize>> {
    use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    let mut available = 0;
    // SAFETY: reader owns the pipe handle and available is writable u32 storage.
    let ok = unsafe {
        PeekNamedPipe(
            reader.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            Ok(Some(0))
        } else {
            Err(error)
        };
    }
    if available == 0 {
        return Ok(None);
    }
    let count = buffer.len().min(available as usize);
    reader.read(&mut buffer[..count]).map(Some)
}

#[cfg(not(any(unix, windows)))]
/// Read available pipe bytes; return `None` when more bytes are not ready.
/// Call `prepare_reader` before the first read.
pub fn read_available<T>(_reader: &mut T, _buffer: &mut [u8]) -> io::Result<Option<usize>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bounded probes are unavailable",
    ))
}

#[cfg(unix)]
/// Wait until `reader` has bytes or end of file, or `timeout` elapses.
pub fn wait_readable(reader: &impl std::os::fd::AsRawFd, timeout: Duration) -> io::Result<()> {
    let mut descriptor = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let milliseconds = i32::try_from(timeout.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
    // SAFETY: the pipe descriptor remains owned by `reader`; poll updates only `revents`.
    if unsafe { libc::poll(&mut descriptor, 1, milliseconds) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
/// Wait briefly before polling `reader` again on platforms without pipe poll.
pub fn wait_readable<T>(_reader: &T, timeout: Duration) -> io::Result<()> {
    std::thread::sleep(timeout.min(Duration::from_millis(2)));
    Ok(())
}
