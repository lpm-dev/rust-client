use super::{Captured, StdioMode, ToolOutcome, apply_stdio, runner_error};
use lpm_common::LpmError;
use lpm_runner::execution::ExecutionSignals;
use std::process::Command;
use std::sync::Arc;

pub(in crate::commands) fn run_sync(
    mut command: Command,
    stdio: StdioMode,
    signals: &ExecutionSignals,
) -> ToolOutcome {
    apply_stdio(&mut command, stdio);
    let result = match stdio {
        StdioMode::Inherit => signals.run(&mut command).map(|status| ToolOutcome {
            exit_code: Some(lpm_runner::shell::exit_code(&status)),
            ..Default::default()
        }),
        StdioMode::Capture => signals.capture(&mut command).map(|output| ToolOutcome {
            exit_code: Some(lpm_runner::shell::exit_code(&output.status)),
            captured: Captured {
                stdout: output.stdout,
                stderr: output.stderr,
            },
            ..Default::default()
        }),
    };
    result.unwrap_or_else(runner_error)
}

pub(in crate::commands) async fn run(
    command: Command,
    stdio: StdioMode,
    signals: Arc<ExecutionSignals>,
) -> ToolOutcome {
    lpm_common::own_thread::run_on_own_thread(
        "lpm-tool",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || run_sync(command, stdio, &signals),
    )
    .await
    .unwrap_or_else(|error| runner_error(LpmError::Internal(format!("tool task: {error}"))))
}

struct StreamDrainProgress {
    origin: std::time::Instant,
    active_writes: std::sync::atomic::AtomicUsize,
    last_activity_ms: std::sync::atomic::AtomicU64,
}

impl StreamDrainProgress {
    fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
            active_writes: std::sync::atomic::AtomicUsize::new(0),
            last_activity_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_activity_ms
            .store(self.elapsed_ms(), std::sync::atomic::Ordering::Release);
    }

    fn begin_write(&self) {
        self.active_writes
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.touch();
    }

    fn end_write(&self) {
        self.touch();
        self.active_writes
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }

    fn is_idle_for(&self, idle: std::time::Duration) -> bool {
        if self
            .active_writes
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
        {
            return false;
        }
        let now = self.elapsed_ms();
        let last = self
            .last_activity_ms
            .load(std::sync::atomic::Ordering::Acquire);
        now.saturating_sub(last) >= u64::try_from(idle.as_millis()).unwrap_or(u64::MAX)
    }
}

fn stream_pipe_and_observe<R, W, F>(
    mut reader: R,
    mut writer: W,
    mut masker: lpm_common::secret_mask::ActiveStreamMasker,
    progress: Arc<StreamDrainProgress>,
    mut on_line: F,
) where
    R: std::io::Read,
    W: std::io::Write,
    F: FnMut(&str),
{
    const MAX_LINE_SCAN_BYTES: usize = 8 * 1024;
    let mut chunk = [0_u8; 8192];
    let mut masked = Vec::with_capacity(8192);
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut emit_bytes = |bytes: &[u8], writer: &mut W, line_buf: &mut Vec<u8>| {
        if bytes.is_empty() {
            return;
        }
        progress.begin_write();
        let _ = writer.write_all(bytes);
        let _ = writer.flush();
        progress.end_write();
        for &b in bytes {
            if b == b'\n' {
                let line = String::from_utf8_lossy(line_buf);
                on_line(&line);
                line_buf.clear();
            } else if line_buf.len() < MAX_LINE_SCAN_BYTES {
                line_buf.push(b);
            }
        }
    };
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                masked.clear();
                masker.finish(&mut masked);
                emit_bytes(&masked, &mut writer, &mut line_buf);
                break;
            }
            Ok(n) => {
                progress.touch();
                masked.clear();
                masker.feed(&chunk[..n], &mut masked);
                emit_bytes(&masked, &mut writer, &mut line_buf);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                masked.clear();
                masker.finish(&mut masked);
                emit_bytes(&masked, &mut writer, &mut line_buf);
                break;
            }
        }
    }
    if !line_buf.is_empty() {
        let line = String::from_utf8_lossy(&line_buf);
        on_line(&line);
    }
}

/// Run a tool subprocess streaming stdout/stderr live to the terminal while
/// feeding each complete output line to `on_line` (for lightweight summary
/// scanning without buffering unbounded output or truncating at 10 MiB).
pub(in crate::commands) fn run_streaming_tee_sync<F>(
    mut command: Command,
    signals: &ExecutionSignals,
    on_line: F,
) -> ToolOutcome
where
    F: Fn(&str) + Send + Sync + 'static,
{
    use std::process::Stdio;
    use std::time::Duration;

    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let wait = match signals.prepare_wait() {
        Ok(wait) => wait,
        Err(err) => return runner_error(err),
    };
    // Capture the active masker snapshot on the caller thread before spawning
    // worker threads so guards cannot be dropped before capture runs.
    let stdout_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stderr_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let _directory = match lpm_runner::shell::reach_directory_through_drive(&mut command) {
        Ok(dir) => dir,
        Err(err) => return runner_error(err),
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => return runner_error(LpmError::Io(err)),
    };
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let on_line = Arc::new(on_line);
    let progress = Arc::new(StreamDrainProgress::new());
    let mut done_receivers = Vec::with_capacity(2);
    if let Some(stdout) = child_stdout {
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let cb = Arc::clone(&on_line);
        let prog = Arc::clone(&progress);
        match std::thread::Builder::new()
            .name("lpm-tool-stdout".to_string())
            .spawn(move || {
                stream_pipe_and_observe(stdout, std::io::stdout(), stdout_masker, prog, |line| {
                    cb(line)
                });
                let _ = tx.send(());
            }) {
            Ok(_) => done_receivers.push(rx),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return runner_error(LpmError::Io(err));
            }
        }
    }
    if let Some(stderr) = child_stderr {
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let cb = Arc::clone(&on_line);
        let prog = Arc::clone(&progress);
        match std::thread::Builder::new()
            .name("lpm-tool-stderr".to_string())
            .spawn(move || {
                stream_pipe_and_observe(stderr, std::io::stderr(), stderr_masker, prog, |line| {
                    cb(line)
                });
                let _ = tx.send(());
            }) {
            Ok(_) => done_receivers.push(rx),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return runner_error(LpmError::Io(err));
            }
        }
    }
    let status_result = wait.wait(&mut child);
    // Keep draining without a fixed wall-clock cap while either reader is
    // actively reading or blocked writing to a slow consumer (`lpm lint | less`).
    // Only stop early after 200 ms of complete post-exit silence (e.g. a
    // detached grandchild holding the pipe FD open).
    progress.touch();
    let idle_limit = Duration::from_millis(200);
    let stop_stall_limit = Duration::from_millis(150);
    let mut stopped_at: Option<std::time::Instant> =
        signals.is_stopped().then(std::time::Instant::now);
    while !done_receivers.is_empty() {
        done_receivers.retain(|rx| {
            matches!(
                rx.recv_timeout(Duration::from_millis(10)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            )
        });
        if done_receivers.is_empty() || progress.is_idle_for(idle_limit) {
            break;
        }
        if signals.is_stopped() {
            let since = *stopped_at.get_or_insert_with(std::time::Instant::now);
            if since.elapsed() >= stop_stall_limit {
                break;
            }
        }
    }
    match status_result {
        Ok(status) => {
            if let Err(err) = signals.check() {
                return runner_error(err);
            }
            ToolOutcome {
                exit_code: Some(lpm_runner::shell::exit_code(&status)),
                ..Default::default()
            }
        }
        Err(err) => runner_error(err),
    }
}

pub(in crate::commands) async fn run_streaming_tee<F>(
    command: Command,
    signals: Arc<ExecutionSignals>,
    on_line: F,
) -> ToolOutcome
where
    F: Fn(&str) + Send + Sync + 'static,
{
    lpm_common::own_thread::run_on_own_thread(
        "lpm-tool",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || run_streaming_tee_sync(command, &signals, on_line),
    )
    .await
    .unwrap_or_else(|error| runner_error(LpmError::Internal(format!("tool task: {error}"))))
}

pub(in crate::commands) fn write_json(
    value: &serde_json::Value,
    signals: &ExecutionSignals,
) -> Result<(), LpmError> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let reporting_cancelled_run = signals.is_stopped();
        let started = std::time::Instant::now();
        let stdout = std::io::stdout().lock();
        let fd = stdout.as_raw_fd();
        // SAFETY: stdout owns this descriptor for the complete write and restore scope.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: fd remains owned by the stdout lock.
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(std::io::Error::last_os_error().into());
        }
        struct RestoreFlags(i32, i32);
        impl Drop for RestoreFlags {
            fn drop(&mut self) {
                // SAFETY: the stdout lock outlives this guard.
                unsafe {
                    libc::fcntl(self.0, libc::F_SETFL, self.1);
                }
            }
        }
        let _restore = RestoreFlags(fd, flags);
        let mut bytes = text.as_bytes();
        while !bytes.is_empty() {
            // Give a cancelled child a bounded chance to report its captured diagnostics.
            if !reporting_cancelled_run
                || started.elapsed() >= std::time::Duration::from_millis(500)
            {
                signals.check()?;
            }
            // SAFETY: bytes is a valid readable slice and fd remains open.
            let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            if written > 0 {
                bytes = &bytes[written as usize..];
                continue;
            }
            if written == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
            }
            let error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    let mut ready = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: ready points to one initialized poll descriptor.
                    if unsafe { libc::poll(&mut ready, 1, 10) } == -1 {
                        let error = std::io::Error::last_os_error();
                        if error.kind() != std::io::ErrorKind::Interrupted {
                            return Err(error.into());
                        }
                    }
                }
                std::io::ErrorKind::BrokenPipe => return Err(LpmError::ExitCode(1)),
                _ => return Err(error.into()),
            }
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        std::io::stdout().lock().write_all(text.as_bytes())?;
    }
    signals.check()
}
