//! Non-Unix (Windows) pipe-based masking interposer fallback.
//!
//! Secret hiding is scoped to macOS with LPM Vault, so production Windows runs
//! take the zero-overhead fast path. When masking patterns are registered (for
//! example in cross-platform unit tests), this fallback pipes stdout and stderr
//! through [`ActiveStreamMasker`] with bounded buffers and flushes cleanly.

use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use lpm_common::LpmError;
use lpm_common::secret_mask::{ActiveStreamMasker, PatternSet};
use zeroize::Zeroize;

use super::{ChildIoOptions, MASKER_INITIAL_CAPACITY, READ_BUF_BYTES, StopControl};

struct JoinOnDrop(Option<JoinHandle<()>>);

impl Drop for JoinOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

pub(super) fn run(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    if stop.is_stopped() {
        return stop.pre_spawn_stopped_result();
    }

    // Prepare signal wait BEFORE spawning so a stop or early exit is never lost.
    let prepared_wait = match &stop {
        StopControl::Signals(signals) => Some(signals.prepare_wait()?),
        StopControl::Flag(_) => None,
    };

    let stdin = if options.null_stdin {
        Stdio::null()
    } else {
        Stdio::inherit()
    };
    command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let _directory = crate::shell::reach_directory_through_drive(command)?;
    let mut child = crate::env_access::spawn(command)?;
    if let Some(notify) = on_spawn {
        notify(child.id(), false);
    }

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let out_patterns = Arc::clone(&patterns);
    let _stdout_handle = JoinOnDrop(Some(std::thread::spawn(move || {
        if let Some(reader) = child_stdout {
            pump_stream(reader, false, out_patterns);
        }
    })));

    let err_patterns = patterns;
    let _stderr_handle = JoinOnDrop(Some(std::thread::spawn(move || {
        if let Some(reader) = child_stderr {
            pump_stream(reader, true, err_patterns);
        }
    })));

    match (prepared_wait, stop) {
        (Some(wait), _) => wait.wait(&mut child),
        (None, StopControl::Flag(flag)) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(error) => {
                    let _ = crate::ports::terminate_child_process_tree(&mut child);
                    break Err(LpmError::Io(error));
                }
            }
            if flag.load(std::sync::atomic::Ordering::Acquire) {
                break crate::ports::terminate_child_process_tree(&mut child).map_err(LpmError::Io);
            }
            std::thread::sleep(Duration::from_millis(25));
        },
        (None, StopControl::Signals(_)) => {
            let _ = crate::ports::terminate_child_process_tree(&mut child);
            Err(LpmError::Internal("missing prepared signal wait".into()))
        }
    }
}

fn pump_stream(mut reader: impl Read, is_stderr: bool, patterns: Arc<PatternSet>) {
    let mut masker =
        ActiveStreamMasker::from_pattern_set_with_capacity(patterns, MASKER_INITIAL_CAPACITY);
    let mut read_buf = vec![0u8; READ_BUF_BYTES];
    let mut out_buf = Vec::with_capacity(READ_BUF_BYTES + 4096);

    loop {
        match reader.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => {
                out_buf.clear();
                masker.feed(&read_buf[..n], &mut out_buf);
                if !out_buf.is_empty() && write_console(is_stderr, &out_buf).is_err() {
                    break;
                }
                if out_buf.capacity() > 64 * 1024 {
                    out_buf.zeroize();
                    out_buf.clear();
                    out_buf.shrink_to(READ_BUF_BYTES + 4096);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    out_buf.clear();
    masker.finish(&mut out_buf);
    if !out_buf.is_empty() {
        let _ = write_console(is_stderr, &out_buf);
    }
    read_buf.zeroize();
    out_buf.zeroize();
}

fn write_console(is_stderr: bool, bytes: &[u8]) -> io::Result<()> {
    if is_stderr {
        let mut handle = io::stderr().lock();
        handle.write_all(bytes)?;
        handle.flush()
    } else {
        let mut handle = io::stdout().lock();
        handle.write_all(bytes)?;
        handle.flush()
    }
}
