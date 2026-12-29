//! Cross-platform shell abstraction for spawning commands.
//!
//! Handles `sh -c` on Unix and `cmd /C` on Windows, with proper
//! PATH injection, `.env` variable injection, and environment inheritance.
//!
//! ## Signal handling
//!
//! On Unix, terminal Ctrl+C reaches the foreground process group. A targeted
//! signal to the LPM PID does not, so endpoint-aware dev execution also maps
//! SIGINT and SIGTERM to its scoped process-tree shutdown flag.
//!
//! However, if the child process is killed by a signal (e.g., SIGINT),
//! `ExitStatus::code()` returns `None` on Unix. We handle this by extracting
//! the signal number and translating it to a conventional exit code (128 + signal).

use lpm_common::{LpmError, sanitize_terminal_inline};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use crate::dev_endpoint::DevEndpoint;

use lpm_common::child_env::ChildEnvPolicy;
use std::sync::atomic::{AtomicBool, Ordering};

// Default to strict scrubbing so non-project-command spawns (such as root
// install/migrate lifecycle hooks and internal probes) never silently inherit
// relaxed project-command env rules; project commands (`run`, `exec`, `test`,
// `dev`, external shortcuts) opt into `ProjectCommand` explicitly at dispatch.
static STRICT_SCRUB_ENV: AtomicBool = AtomicBool::new(true);
static EXPLICIT_SCRUB_ENV_FLAG: AtomicBool = AtomicBool::new(false);
static PROJECT_COMMAND_ENV_CONFIGURED: AtomicBool = AtomicBool::new(false);

/// Returns the active inherited-env policy for child spawns.
pub fn active_child_env_policy() -> ChildEnvPolicy {
    if STRICT_SCRUB_ENV.load(Ordering::Relaxed) {
        ChildEnvPolicy::StrictScrub
    } else {
        ChildEnvPolicy::ProjectCommand
    }
}

/// True when the current invocation explicitly passed `--scrub-env`.
pub fn explicit_strict_scrub_requested() -> bool {
    EXPLICIT_SCRUB_ENV_FLAG.load(Ordering::Relaxed)
}

/// True when the current invocation configured the project-command env policy
/// (`run`, `exec`, `test`, `dev`, or external script shortcut).
pub fn project_command_env_configured() -> bool {
    PROJECT_COMMAND_ENV_CONFIGURED.load(Ordering::Relaxed)
}

/// Enable or disable strict inherited-env scrubbing (`--scrub-env`) for
/// project commands in this process.
pub fn set_strict_scrub_env(strict: bool) {
    STRICT_SCRUB_ENV.store(strict, Ordering::Relaxed);
    EXPLICIT_SCRUB_ENV_FLAG.store(strict, Ordering::Relaxed);
    PROJECT_COMMAND_ENV_CONFIGURED.store(true, Ordering::Relaxed);
}

pub(crate) fn inherited_env_is_stripped(name: &str) -> bool {
    lpm_common::child_env::inherited_env_is_stripped_with_policy(name, active_child_env_policy())
}

pub(crate) fn strip_inherited_env_hooks(cmd: &mut Command) {
    lpm_common::child_env::strip_inherited_env_with_policy(cmd, active_child_env_policy());
}

/// Return inherited environment variables that a script child can observe
/// under `policy`.
pub fn inherited_child_env_with_policy(
    policy: ChildEnvPolicy,
) -> HashMap<std::ffi::OsString, std::ffi::OsString> {
    std::env::vars_os()
        .filter_map(|(key, value)| {
            if lpm_common::child_env::inherited_env_key_is_stripped_with_policy(&key, policy) {
                return None;
            }
            if policy == ChildEnvPolicy::ProjectCommand
                && key.as_encoded_bytes().eq_ignore_ascii_case(b"NODE_OPTIONS")
            {
                return match lpm_common::child_env::sanitize_inherited_node_options(&value) {
                    lpm_common::child_env::SanitizedNodeOptions::Unchanged => Some((key, value)),
                    lpm_common::child_env::SanitizedNodeOptions::Remove => None,
                    lpm_common::child_env::SanitizedNodeOptions::Replace(cleaned) => {
                        Some((key, std::ffi::OsString::from(cleaned)))
                    }
                };
            }
            Some((key, value))
        })
        .collect()
}

/// Return inherited environment variables that a script child can observe.
///
/// Explicit project env values are handled separately because they override
/// inherited values after the scrub. Entries keep their exact bytes, which
/// need not be valid UTF-8.
pub fn inherited_child_env() -> HashMap<std::ffi::OsString, std::ffi::OsString> {
    inherited_child_env_with_policy(active_child_env_policy())
}

/// Max bytes accumulated per captured stream (stdout OR stderr).
///
/// Mirrors the post-execution truncation cap in `commands::run` so the
/// in-memory buffer never grows past it. Without this cap, a chatty task can
/// fill the process with output before later truncation. Accumulation halts at
/// 10 MiB while the reader keeps draining the pipe so the child
/// doesn't block — the truncation marker is appended once.
const MAX_CAPTURED_STREAM_BYTES: usize = lpm_common::TASK_OUTPUT_CAPTURE_BYTES;
const OUTPUT_READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_ENDPOINT_OUTPUT_LINE_BYTES: usize = 64 * 1024;
const MAX_PENDING_ENDPOINT_CANDIDATES: usize = 64;
/// How long lpm waits for processes it ended to be gone, and for the threads
/// forwarding their output to reach its end.
pub(crate) const SERVICE_TREE_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const ROLLING_TAIL_MAX_LINES: usize = 30;
const ROLLING_TAIL_MAX_BYTES: usize = 4096;
const TRUNCATION_MARKER_RESERVE_BYTES: usize = 64;
const MAX_CAPTURED_HEAD_BYTES: usize =
    MAX_CAPTURED_STREAM_BYTES - ROLLING_TAIL_MAX_BYTES - TRUNCATION_MARKER_RESERVE_BYTES;

#[derive(Default)]
struct RollingTail {
    lines: std::collections::VecDeque<String>,
    total_bytes: usize,
}

impl RollingTail {
    fn push(&mut self, line: &str) {
        let mut stored = if line.len() > ROLLING_TAIL_MAX_BYTES {
            let mut cut = line.len() - ROLLING_TAIL_MAX_BYTES;
            while cut < line.len() && !line.is_char_boundary(cut) {
                cut += 1;
            }
            line[cut..].to_string()
        } else {
            line.to_string()
        };
        stored.push('\n');
        self.total_bytes += stored.len();
        self.lines.push_back(stored);
        while self.lines.len() > ROLLING_TAIL_MAX_LINES
            || (self.total_bytes > ROLLING_TAIL_MAX_BYTES && self.lines.len() > 1)
        {
            if let Some(removed) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
    }

    fn append_to(self, buf: &mut String) {
        for line in self.lines {
            buf.push_str(&line);
        }
    }
}

/// Append a line into `buf` up to [`MAX_CAPTURED_HEAD_BYTES`], writing a
/// truncation marker once the head budget is exceeded. Callers keep reading
/// from the child pipe (feeding a [`RollingTail`] so the final error lines
/// remain preserved inside [`MAX_CAPTURED_STREAM_BYTES`]).
fn push_capped_line(buf: &mut String, line: &str) {
    if buf.len() >= MAX_CAPTURED_HEAD_BYTES {
        return;
    }
    let remaining = MAX_CAPTURED_HEAD_BYTES - buf.len();
    if line.len() < remaining {
        buf.push_str(line);
        buf.push('\n');
        return;
    }
    if remaining > 0 {
        let mut cut = remaining.saturating_sub(1);
        // Land on a UTF-8 boundary so we don't truncate mid-codepoint.
        while cut > 0 && !line.is_char_boundary(cut) {
            cut -= 1;
        }
        buf.push_str(&line[..cut]);
        buf.push('\n');
    }
    buf.push_str(&format!(
        "[output truncated at {} MiB]\n",
        MAX_CAPTURED_STREAM_BYTES / (1024 * 1024),
    ));
}

pub(crate) fn append_capped_output(buffer: &mut String, captured: &str) {
    if captured.is_empty() {
        return;
    }
    if buffer.is_empty() && captured.len() <= MAX_CAPTURED_STREAM_BYTES {
        buffer.push_str(captured);
        return;
    }
    let mut rolling_tail = RollingTail::default();
    let mut truncated = buffer.len() >= MAX_CAPTURED_HEAD_BYTES;
    for line in captured.split_terminator('\n') {
        if truncated {
            rolling_tail.push(line);
        } else {
            push_capped_line(buffer, line);
            if buffer.len() >= MAX_CAPTURED_HEAD_BYTES {
                truncated = true;
            }
        }
    }
    if truncated && !rolling_tail.lines.is_empty() {
        let marker = format!(
            "[output truncated at {} MiB]\n",
            MAX_CAPTURED_STREAM_BYTES / (1024 * 1024),
        );
        if let Some(pos) = buffer.rfind(&marker) {
            buffer.truncate(pos + marker.len());
        }
        rolling_tail.append_to(buffer);
    }
}

#[cfg(test)]
fn drain_captured_stream<R: std::io::Read>(reader: R, render: impl FnMut(&str)) -> String {
    drain_captured_stream_with_masker(
        reader,
        lpm_common::secret_mask::ActiveStreamMasker::capture_active(),
        render,
    )
}

struct DrainedStream {
    output: String,
    stopped_early: bool,
}

fn drain_captured_stream_with_masker<R: std::io::Read>(
    reader: R,
    masker: lpm_common::secret_mask::ActiveStreamMasker,
    mut render: impl FnMut(&str),
) -> String {
    drain_captured_stream_with_masker_until(reader, masker, |line| {
        render(line);
        std::ops::ControlFlow::Continue(())
    })
    .output
}

fn drain_captured_stream_with_masker_until<R: std::io::Read>(
    mut reader: R,
    mut masker: lpm_common::secret_mask::ActiveStreamMasker,
    mut render: impl FnMut(&str) -> std::ops::ControlFlow<()>,
) -> DrainedStream {
    let mut captured = String::with_capacity(OUTPUT_READ_CHUNK_BYTES);
    let mut rolling_tail = RollingTail::default();
    let mut pending = Vec::with_capacity(OUTPUT_READ_CHUNK_BYTES);
    let mut chunk = [0u8; OUTPUT_READ_CHUNK_BYTES];
    let mut masked_chunk = Vec::new();
    let masking = masker.is_active();
    let emit_masked_bytes = |bytes: &[u8],
                             pending: &mut Vec<u8>,
                             captured: &mut String,
                             rolling_tail: &mut RollingTail,
                             render: &mut dyn FnMut(&str) -> std::ops::ControlFlow<()>|
     -> std::ops::ControlFlow<()> {
        let mut remaining = bytes;
        while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
            pending.extend_from_slice(&remaining[..newline]);
            let line = String::from_utf8_lossy(pending);
            let flow = render(&line);
            if captured.len() >= MAX_CAPTURED_HEAD_BYTES {
                rolling_tail.push(&line);
            } else {
                push_capped_line(captured, &line);
            }
            pending.clear();
            if flow.is_break() {
                return std::ops::ControlFlow::Break(());
            }
            remaining = &remaining[newline + 1..];
        }
        if !remaining.is_empty() && pending.len() < MAX_CAPTURED_STREAM_BYTES {
            let keep = remaining
                .len()
                .min(MAX_CAPTURED_STREAM_BYTES - pending.len());
            pending.extend_from_slice(&remaining[..keep]);
        }
        std::ops::ControlFlow::Continue(())
    };
    let mut stopped_early = false;
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if masking {
            masked_chunk.clear();
            masker.feed(&chunk[..read], &mut masked_chunk);
            if !masked_chunk.is_empty()
                && emit_masked_bytes(
                    &masked_chunk,
                    &mut pending,
                    &mut captured,
                    &mut rolling_tail,
                    &mut render,
                )
                .is_break()
            {
                stopped_early = true;
                break;
            }
        } else if emit_masked_bytes(
            &chunk[..read],
            &mut pending,
            &mut captured,
            &mut rolling_tail,
            &mut render,
        )
        .is_break()
        {
            stopped_early = true;
            break;
        }
    }
    if stopped_early {
        // Drop the reader immediately so a child writing to stdout receives
        // SIGPIPE/EPIPE instead of keeping the pipeline alive.
        drop(reader);
        rolling_tail.append_to(&mut captured);
        return DrainedStream {
            output: captured,
            stopped_early: true,
        };
    }
    if masking {
        masked_chunk.clear();
        masker.finish(&mut masked_chunk);
        if !masked_chunk.is_empty()
            && emit_masked_bytes(
                &masked_chunk,
                &mut pending,
                &mut captured,
                &mut rolling_tail,
                &mut render,
            )
            .is_break()
        {
            rolling_tail.append_to(&mut captured);
            return DrainedStream {
                output: captured,
                stopped_early: true,
            };
        }
    }
    if !pending.is_empty() {
        let line = String::from_utf8_lossy(&pending);
        let flow = render(&line);
        if captured.len() >= MAX_CAPTURED_HEAD_BYTES {
            rolling_tail.push(&line);
        } else {
            push_capped_line(&mut captured, &line);
        }
        if flow.is_break() {
            rolling_tail.append_to(&mut captured);
            return DrainedStream {
                output: captured,
                stopped_early: true,
            };
        }
    }
    rolling_tail.append_to(&mut captured);
    DrainedStream {
        output: captured,
        stopped_early: false,
    }
}

#[cfg(test)]
fn drain_bounded_lines<R: std::io::Read>(
    reader: R,
    max_line_bytes: usize,
    on_line: impl FnMut(&str),
) {
    drain_bounded_lines_with_masker(
        reader,
        max_line_bytes,
        lpm_common::secret_mask::ActiveStreamMasker::capture_active(),
        on_line,
    );
}

#[cfg(test)]
fn drain_bounded_lines_with_masker<R: std::io::Read>(
    reader: R,
    max_line_bytes: usize,
    masker: lpm_common::secret_mask::ActiveStreamMasker,
    mut on_line: impl FnMut(&str),
) {
    drain_bounded_lines_with_masker_until(reader, max_line_bytes, masker, |line| {
        on_line(line);
        std::ops::ControlFlow::Continue(())
    });
}

fn drain_bounded_lines_with_masker_until<R: std::io::Read>(
    mut reader: R,
    max_line_bytes: usize,
    mut masker: lpm_common::secret_mask::ActiveStreamMasker,
    mut on_line: impl FnMut(&str) -> std::ops::ControlFlow<()>,
) {
    let mut line = Vec::with_capacity(OUTPUT_READ_CHUNK_BYTES.min(max_line_bytes));
    let mut chunk = [0u8; OUTPUT_READ_CHUNK_BYTES];
    let mut masked_chunk = Vec::new();
    let mut truncated = false;
    let masking = masker.is_active();
    let emit_bytes = |bytes: &[u8],
                      line: &mut Vec<u8>,
                      truncated: &mut bool,
                      on_line: &mut dyn FnMut(&str) -> std::ops::ControlFlow<()>|
     -> std::ops::ControlFlow<()> {
        let mut remaining = bytes;
        while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
            if !*truncated {
                let keep = newline.min(max_line_bytes.saturating_sub(line.len()));
                line.extend_from_slice(&remaining[..keep]);
            }
            let rendered = String::from_utf8_lossy(line);
            let flow = on_line(&rendered);
            line.clear();
            *truncated = false;
            if flow.is_break() {
                return std::ops::ControlFlow::Break(());
            }
            remaining = &remaining[newline + 1..];
        }
        if !remaining.is_empty() && !*truncated {
            let keep = remaining
                .len()
                .min(max_line_bytes.saturating_sub(line.len()));
            line.extend_from_slice(&remaining[..keep]);
            *truncated = keep < remaining.len() || line.len() == max_line_bytes;
        }
        std::ops::ControlFlow::Continue(())
    };
    let mut stopped_early = false;
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if masking {
            masked_chunk.clear();
            masker.feed(&chunk[..read], &mut masked_chunk);
            if !masked_chunk.is_empty()
                && emit_bytes(&masked_chunk, &mut line, &mut truncated, &mut on_line).is_break()
            {
                stopped_early = true;
                break;
            }
        } else if emit_bytes(&chunk[..read], &mut line, &mut truncated, &mut on_line).is_break() {
            stopped_early = true;
            break;
        }
    }
    if stopped_early {
        // Drop the reader immediately so a child writing to stdout receives
        // SIGPIPE/EPIPE instead of keeping the pipeline alive.
        drop(reader);
        return;
    }
    if masking {
        masked_chunk.clear();
        masker.finish(&mut masked_chunk);
        if !masked_chunk.is_empty()
            && emit_bytes(&masked_chunk, &mut line, &mut truncated, &mut on_line).is_break()
        {
            return;
        }
    }
    if !line.is_empty() {
        let rendered = String::from_utf8_lossy(&line);
        let _ = on_line(&rendered);
    }
}

/// Configuration for spawning a shell command.
pub struct ShellCommand<'a> {
    /// The command string to execute (passed to `sh -c` / `cmd /C`).
    pub command: &'a str,
    /// Working directory for the command.
    pub cwd: &'a Path,
    /// The PATH environment variable to use (with .bin dirs prepended).
    pub path: &'a str,
    /// Additional environment variables to inject (e.g., from `.env` files).
    /// These are added to the inherited environment. PATH is set separately.
    pub envs: &'a HashMap<String, String>,
    /// Environment variable keys excluded by `tasks.<name>.vaultEnv` that must
    /// also be removed from the inherited parent process environment.
    pub remove_envs: &'a [String],
}

/// Removes `keys` from `command`'s inherited environment (case-insensitively on
/// Windows so inherited mixed-case duplicates cannot bypass `vaultEnv`).
pub(crate) fn strip_command_env_keys(command: &mut Command, keys: &[String]) {
    if keys.is_empty() {
        return;
    }
    #[cfg(windows)]
    {
        for (inherited_key, _) in std::env::vars_os() {
            if let Some(inherited_str) = inherited_key.to_str()
                && keys
                    .iter()
                    .any(|stripped| inherited_str.eq_ignore_ascii_case(stripped))
            {
                command.env_remove(&inherited_key);
            }
        }
    }
    for key in keys {
        command.env_remove(key);
    }
}

pub type EndpointResultCallback =
    Box<dyn FnOnce(Result<Option<DevEndpoint>, String>) + Send + 'static>;

#[cfg(unix)]
pub(crate) struct StopSignalRegistrations {
    registrations: Vec<signal_hook::SigId>,
    /// Last, so it outlives the handlers `Drop` removes.
    _handled: lpm_common::termination::HandledSignals,
}

#[cfg(unix)]
impl Drop for StopSignalRegistrations {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

#[cfg(unix)]
pub(crate) fn register_stop_signals(
    stop_requested: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<StopSignalRegistrations, LpmError> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    // The server runs in its own process group, so a closed terminal's SIGHUP
    // reaches only LPM CLI, which must stop the server rather than exit.
    let mut registrations = StopSignalRegistrations {
        registrations: Vec::with_capacity(4),
        _handled: lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
            lpm_common::termination::Signal::HangUp,
            lpm_common::termination::Signal::Quit,
        ]),
    };
    for signal in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
        let stop_requested = std::sync::Arc::clone(stop_requested);
        // The server stops, and lpm then releases what the session holds: a
        // later signal mustn't cut that short once these handlers are gone.
        // SAFETY: the action only stores to atomics.
        let registration = unsafe {
            signal_hook::low_level::register(signal, move || {
                lpm_common::termination::hold_for_shutdown();
                stop_requested.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        }
        .map_err(|error| {
            LpmError::Dev(format!("failed to install dev signal handlers: {error}"))
        })?;
        registrations.registrations.push(registration);
    }
    Ok(registrations)
}

/// Ctrl+C, Ctrl+Break and the console window's closing set `stop_requested`
/// while the result lives, as SIGINT, SIGTERM and SIGHUP do on Unix, rather
/// than ending lpm before it stops the dev server and releases what the
/// session holds.
#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix registration, which can fail"
)]
pub(crate) fn register_stop_signals(
    stop_requested: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<crate::execution::ConsoleStop, LpmError> {
    let stop_requested = std::sync::Arc::clone(stop_requested);
    Ok(crate::execution::ConsoleStop::new(move |_| {
        stop_requested.store(true, std::sync::atomic::Ordering::Release);
    }))
}

/// How long the dev server's processes have to stop themselves after a
/// console Ctrl+C or Ctrl+Break, before lpm ends what still runs.
#[cfg(windows)]
const DEV_SERVER_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Waits, while `interrupted` holds, up to [`DEV_SERVER_STOP_GRACE`] for the
/// dev server's processes to stop themselves. They share lpm's console, so
/// the Ctrl+C or Ctrl+Break that began the stop reached each of them, and
/// what the server started, such as the server behind `npm run dev`, may
/// still be cleaning up after the server itself has exited. A closing window
/// ends the wait, as Windows allows lpm only a few seconds after it, and a
/// stop lpm began itself, which reached none of them, doesn't wait at all.
#[cfg(windows)]
fn await_dev_server_stop(
    child: &mut std::process::Child,
    job: Option<&lpm_common::process_job::ProcessJob>,
    interrupted: &dyn Fn() -> bool,
) {
    let deadline = std::time::Instant::now() + DEV_SERVER_STOP_GRACE;
    while interrupted() && std::time::Instant::now() < deadline {
        let running = match job.map(lpm_common::process_job::ProcessJob::active_processes) {
            Some(Ok(count)) => count > 0,
            Some(Err(_)) | None => matches!(child.try_wait(), Ok(None)),
        };
        if !running {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Spawn a shell command and wait for it to complete.
///
/// Returns the exit status. Unprotected runs inherit stdio directly for zero
/// overhead; runs with active secret masking route through `child_io`.
pub fn spawn_shell(cmd: &ShellCommand) -> Result<ExitStatus, LpmError> {
    spawn_shell_observed(cmd, None)
}

pub(crate) struct PreparedCommand {
    pub(crate) command: Command,
    pub(crate) arg0: Option<std::borrow::Cow<'static, std::ffi::OsStr>>,
}

pub(crate) fn spawn_shell_observed(
    cmd: &ShellCommand,
    passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<ExitStatus, LpmError> {
    spawn_shell_observed_with_extra_args(cmd, cmd.command, &[], passive_session)
}

pub(crate) fn spawn_shell_observed_with_extra_args(
    cmd: &ShellCommand,
    raw_command: &str,
    extra_args: &[String],
    mut passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<ExitStatus, LpmError> {
    let mut prepared = prepare_shell_command_with_extra_args(cmd, raw_command, extra_args)?;

    // Forwarding stop signals matters most here: as a container's PID 1, or
    // under an IDE's stop button, LPM is the only process that receives them.
    let signals = crate::execution::ExecutionSignals::new()?;
    let mut passive_guard = None;
    let status = if passive_session.is_some() {
        let started_at_ms = crate::dev_session::unix_time_ms();
        let mut on_spawn = |pid: u32, already_delayed: bool| {
            if let Some(config) = passive_session.take() {
                passive_guard = if already_delayed {
                    crate::passive_session::PassiveSessionGuard::start_immediate(
                        pid,
                        started_at_ms,
                        config,
                    )
                } else {
                    crate::passive_session::PassiveSessionGuard::start_delayed(pid, config)
                };
            }
        };
        signals.run_with_arg0_observed(
            &mut prepared.command,
            prepared.arg0.as_deref(),
            Some(&mut on_spawn),
        )
    } else {
        signals.run_with_arg0(&mut prepared.command, prepared.arg0.as_deref())
    };
    if let Some(guard) = passive_guard {
        guard.finish(status.as_ref().ok().map(exit_code));
    }
    status.map_err(|error| match error {
        LpmError::Io(e) => LpmError::Script(format!("failed to execute '{}': {e}", cmd.command)),
        other => other,
    })
}

pub(crate) fn spawn_shell_cancellable(
    cmd: &ShellCommand,
    stop_requested: &std::sync::atomic::AtomicBool,
) -> Result<ExitStatus, LpmError> {
    let mut prepared = prepare_shell_command(cmd)?;
    crate::child_io::run_cancellable(
        &mut prepared.command,
        stop_requested,
        prepared.arg0.as_deref(),
    )
    .map_err(|error| match error {
        LpmError::Io(e) => LpmError::Script(format!("failed to execute '{}': {e}", cmd.command)),
        other => other,
    })
}

/// How long a launched dev server has to open its endpoint, and what happens
/// when it doesn't.
#[derive(Clone, Copy, Debug)]
pub struct EndpointDiscovery {
    pub timeout: std::time::Duration,
    /// Whether the session needs the endpoint, for HTTPS, network access, a
    /// tunnel, or a proxy route. A server that opens none in time is then
    /// stopped. Otherwise discovery just stops looking, and a server that
    /// never listens, such as `tsc --watch`, keeps running.
    pub required: bool,
}

impl EndpointDiscovery {
    pub const DEFAULT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    pub const fn required(required: bool) -> Self {
        Self {
            timeout: Self::DEFAULT_TIMEOUT,
            required,
        }
    }
}

pub fn spawn_shell_with_endpoint(
    cmd: &ShellCommand,
    requested_port: Option<u16>,
    discovery: EndpointDiscovery,
    stop_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_endpoint: EndpointResultCallback,
    on_shutdown_started: Option<crate::ShutdownStartedCallback>,
) -> Result<ExitStatus, LpmError> {
    spawn_shell_with_endpoint_using(
        cmd,
        requested_port,
        discovery,
        stop_requested,
        on_endpoint,
        on_shutdown_started,
        DevServerStopping {
            terminate: crate::ports::terminate_child_process_tree,
            #[cfg(windows)]
            end_job: lpm_common::process_job::ProcessJob::end,
            #[cfg(windows)]
            console_interrupted: Box::new(crate::execution::console_interrupted),
        },
    )
}

/// How lpm stops the dev server's processes, which tests replace.
struct DevServerStopping<T> {
    /// Ends the server's whole process tree by walking it: on Windows, only
    /// for a server outside a Job, or one whose Job couldn't be ended.
    terminate: T,
    /// Ends the server's Job, waiting up to the timeout for its processes to
    /// be gone: whether they were.
    #[cfg(windows)]
    end_job: fn(&lpm_common::process_job::ProcessJob, std::time::Duration) -> std::io::Result<bool>,
    /// Whether the console interrupt that began the stop reached the
    /// server's processes, which then get a grace period to stop themselves,
    /// until the window closes.
    #[cfg(windows)]
    console_interrupted: Box<dyn Fn() -> bool>,
}

fn spawn_shell_with_endpoint_using<T>(
    cmd: &ShellCommand,
    requested_port: Option<u16>,
    discovery: EndpointDiscovery,
    stop_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_endpoint: EndpointResultCallback,
    mut on_shutdown_started: Option<crate::ShutdownStartedCallback>,
    mut stopping: DevServerStopping<T>,
) -> Result<ExitStatus, LpmError>
where
    T: FnMut(&mut std::process::Child) -> std::io::Result<ExitStatus>,
{
    #[cfg(any(unix, windows))]
    let _stop_signal_registrations = register_stop_signals(&stop_requested)?;
    let mut command = prepare_shell_command(cmd)?.command;
    // The server runs in its own process group, outside the terminal's
    // foreground group, where switching the terminal to raw mode for key
    // shortcuts would stop it with `SIGTTOU`. It gets no terminal input.
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.env(crate::passive_session::LPM_NO_SESSION_ENV, "1");

    let _ = crate::child_io::configure_null_stdin_child_hardening(&mut command, true);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(lpm_common::process_job::SUSPENDED);
    }

    let _directory = reach_directory_through_drive(&mut command)?;
    let mut child = crate::env_access::spawn(&mut command).map_err(|error| {
        LpmError::Script(format!("failed to execute '{}': {error}", cmd.command))
    })?;
    // The Windows counterpart of the process group: what the server starts
    // stays in the Job, which ends once the server has.
    #[cfg(windows)]
    let job = lpm_common::process_job::ProcessJob::new()
        .and_then(|job| job.assign(&child).map(|()| job))
        .map_err(|error| {
            tracing::warn!(
                "the dev server runs outside a Job, so what it starts may outlive it: {error}"
            );
        })
        .ok();
    #[cfg(windows)]
    if let Err(error) = lpm_common::process_job::resume(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(LpmError::Script(format!(
            "failed to start '{}': {error}",
            cmd.command
        )));
    }
    let root_pid = child.id();
    let child_exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (candidate_tx, candidate_rx) =
        std::sync::mpsc::sync_channel(MAX_PENDING_ENDPOINT_CANDIDATES);
    let stdout_handle =
        spawn_endpoint_output_reader(child.stdout.take(), false, candidate_tx.clone());
    let stderr_handle = spawn_endpoint_output_reader(child.stderr.take(), true, candidate_tx);

    let resolver_project_dir = cmd.cwd.to_path_buf();
    let resolver_child_exited = std::sync::Arc::clone(&child_exited);
    let resolver_stop_requested = std::sync::Arc::clone(&stop_requested);
    let resolution_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let resolver_failed = std::sync::Arc::clone(&resolution_failed);
    // Script runners can reparent the listener process after discovery, so
    // cancellation retains the verified PID and port instead of relying only
    // on a fresh descendant walk from the original shell.
    let resolved_owner = std::sync::Arc::new(std::sync::Mutex::new(None::<DevEndpoint>));
    let resolver_owner = std::sync::Arc::clone(&resolved_owner);
    let deadline = std::time::Instant::now() + discovery.timeout;
    let resolver_handle = std::thread::spawn(move || {
        let result = crate::dev_endpoint::resolve_spawned_endpoint_until(
            &resolver_project_dir,
            root_pid,
            None,
            requested_port,
            &candidate_rx,
            deadline,
            || {
                resolver_child_exited.load(std::sync::atomic::Ordering::Acquire)
                    || resolver_stop_requested.load(std::sync::atomic::Ordering::Acquire)
            },
        );
        let result = match result {
            Err(error) if error == crate::dev_endpoint::ENDPOINT_DISCOVERY_CANCELLED => Ok(None),
            Err(error) if !discovery.required && std::time::Instant::now() >= deadline => {
                tracing::debug!("dev server endpoint discovery stopped: {error}");
                Ok(None)
            }
            result => result,
        };
        if result.is_err() {
            resolver_failed.store(true, std::sync::atomic::Ordering::Release);
        }
        if let Ok(Some(endpoint)) = &result
            && let Ok(mut owner) = resolver_owner.lock()
        {
            *owner = Some(endpoint.clone());
        }
        on_endpoint(result);
    });

    let mut shutdown_result = Ok(());
    // Whether the server's exit followed a stop, decided as lpm gets its
    // status: a stop that arrives during the cleanup after a server failed
    // on its own didn't end it.
    let mut stopped = false;
    #[cfg(windows)]
    let mut job_ended = false;
    let status_result = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                stopped = crate::execution::exit_follows_stop(status, || {
                    stop_requested.load(std::sync::atomic::Ordering::Acquire)
                });
                // The tunnel acknowledges a stop before lpm ends what the
                // server left running, as it does when lpm stops the server.
                if stopped {
                    shutdown_result = crate::invoke_shutdown_started(&mut on_shutdown_started);
                    #[cfg(windows)]
                    await_dev_server_stop(&mut child, job.as_ref(), &*stopping.console_interrupted);
                }
                break Ok(status);
            }
            Ok(None) => {}
            Err(error) => {
                break Err(LpmError::Script(format!(
                    "failed to wait for '{}': {error}",
                    cmd.command
                )));
            }
        }
        let resolution_failed = resolution_failed.load(std::sync::atomic::Ordering::Acquire);
        stopped = stop_requested.load(std::sync::atomic::Ordering::Acquire);
        if resolution_failed || stopped {
            if stopped {
                shutdown_result = crate::invoke_shutdown_started(&mut on_shutdown_started);
                #[cfg(windows)]
                await_dev_server_stop(&mut child, job.as_ref(), &*stopping.console_interrupted);
            }
            // The Job holds the server's whole tree, so ending it needs no
            // walk of the tree, which fails once it meets a process it can't
            // verify, as on a runner without a console. Once the Job is ended,
            // a walk could end nothing more, even where processes are still
            // exiting; only a Job that couldn't be ended leaves it to try.
            #[cfg(windows)]
            if let Some(job) = &job {
                job_ended = true;
                let deadline = std::time::Instant::now() + SERVICE_TREE_EXIT_TIMEOUT;
                match (stopping.end_job)(job, SERVICE_TREE_EXIT_TIMEOUT) {
                    Ok(gone) => {
                        if !gone {
                            tracing::warn!("processes the dev server started are still exiting");
                        }
                        break crate::ports::wait_for_ended_child(&mut child, deadline).map_err(
                            |error| {
                                LpmError::Script(format!(
                                    "failed to stop '{}': {error}",
                                    cmd.command
                                ))
                            },
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            "could not end the processes the dev server started: {error}"
                        );
                    }
                }
            }
            break (stopping.terminate)(&mut child).map_err(|error| {
                LpmError::Script(format!("failed to stop '{}': {error}", cmd.command))
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    child_exited.store(true, std::sync::atomic::Ordering::Release);
    #[cfg(unix)]
    cleanup_endpoint_process_group(root_pid);
    #[cfg(windows)]
    if let Some(job) = job.as_ref().filter(|_| !job_ended) {
        match (stopping.end_job)(job, SERVICE_TREE_EXIT_TIMEOUT) {
            Ok(true) => {}
            Ok(false) => tracing::warn!("processes the dev server started are still exiting"),
            Err(error) => {
                tracing::warn!("could not end the processes the dev server started: {error}");
            }
        }
    }
    let _ = resolver_handle.join();
    let owner = resolved_owner.lock().ok().and_then(|owner| owner.clone());
    #[cfg(not(windows))]
    let owner_cleanup_result = cleanup_verified_endpoint_owner_with(
        owner.as_ref(),
        root_pid,
        |owner_pid, owner_identity, port| {
            crate::ports::kill_pid_if_identity_owns_ports(owner_pid, owner_identity, &[port])
                .map(|_| ())
        },
    );
    #[cfg(windows)]
    let owner_cleanup_result = cleanup_verified_endpoint_owner_with(
        owner.as_ref(),
        root_pid,
        |owner_pid, owner_identity, port| {
            crate::ports::kill_pid_if_identity_owns_ports(owner_pid, owner_identity, &[port])
                .map(|_| ())
        },
    );
    #[cfg(test)]
    let owner_cleanup_result = match ON_OWNER_CLEANUP.take() {
        Some(cleanup) => cleanup(),
        None => owner_cleanup_result,
    };
    if !join_output_readers(
        [stdout_handle, stderr_handle],
        std::time::Instant::now() + SERVICE_TREE_EXIT_TIMEOUT,
    ) {
        tracing::warn!(
            "a process the dev server started still holds its output open, so lpm stopped waiting for it"
        );
    }
    compose_shell_and_shutdown_result(
        status_result,
        stopped,
        shutdown_result,
        owner_cleanup_result,
    )
}

/// Joins the threads forwarding the dev server's output once they reach its
/// end, waiting no longer than `deadline`: whether they all did. A process
/// the server started that lpm couldn't end, such as one that left its
/// process group, holds the output open for as long as it runs, so a reader
/// still waiting for it then is left to finish on its own.
fn join_output_readers<const N: usize>(
    readers: [std::thread::JoinHandle<()>; N],
    deadline: std::time::Instant,
) -> bool {
    while readers.iter().any(|reader| !reader.is_finished()) && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut all_finished = true;
    for reader in readers {
        if reader.is_finished() {
            let _ = reader.join();
        } else {
            all_finished = false;
        }
    }
    all_finished
}

#[cfg(test)]
type OwnerCleanup = Box<dyn FnOnce() -> Result<(), LpmError>>;

#[cfg(test)]
thread_local! {
    static ON_OWNER_CLEANUP: std::cell::Cell<Option<OwnerCleanup>> =
        const { std::cell::Cell::new(None) };
}

/// Replaces the result of this thread's next cleanup of a verified endpoint
/// owner with what `cleanup` returns, run once lpm has the dev server's exit
/// status, so a test can fail the cleanup or stop the session during it.
#[cfg(test)]
fn on_next_owner_cleanup(cleanup: impl FnOnce() -> Result<(), LpmError> + 'static) {
    ON_OWNER_CLEANUP.set(Some(Box::new(cleanup)));
}

fn cleanup_verified_endpoint_owner_with(
    owner: Option<&DevEndpoint>,
    root_pid: u32,
    mut cleanup: impl FnMut(u32, &crate::ports::ProcessIdentity, u16) -> Result<(), String>,
) -> Result<(), LpmError> {
    let Some(owner) = owner else {
        return Ok(());
    };
    let Some(owner_pid) = owner.owner_pid else {
        return Ok(());
    };
    if owner_pid == root_pid {
        return Ok(());
    }
    let owner_identity = owner.owner_identity.as_ref().ok_or_else(|| {
        LpmError::Dev(format!(
            "failed to stop verified endpoint owner PID {owner_pid}: process identity is unavailable"
        ))
    })?;
    cleanup(owner_pid, owner_identity, owner.target.port).map_err(|error| {
        LpmError::Dev(format!(
            "failed to stop verified endpoint owner PID {owner_pid}: {error}"
        ))
    })
}

/// The dev server's result once lpm has stopped what it left running: the
/// first failure keeps its code, with any later one in its message. A server
/// that failed on its own, not because lpm stopped it (`stopped`), failed
/// first, so its exit status is what lpm exits with.
fn compose_shell_and_shutdown_result(
    status_result: Result<ExitStatus, LpmError>,
    stopped: bool,
    shutdown_result: Result<(), LpmError>,
    owner_cleanup_result: Result<(), LpmError>,
) -> Result<ExitStatus, LpmError> {
    let compose = |status_result: Result<ExitStatus, LpmError>,
                   follow_up: Result<(), LpmError>,
                   what: &str| {
        let follow_up = match follow_up {
            Ok(()) => return status_result,
            Err(follow_up) => follow_up,
        };
        let primary = match status_result {
            Ok(status) if status.success() || stopped => return Err(follow_up),
            Ok(status) => LpmError::ExitCode(exit_code(&status)),
            Err(primary) => primary,
        };
        Err(crate::orchestrator::with_follow_up_failure(
            primary,
            format_args!("{what} also failed: {follow_up}"),
        ))
    };
    let status_result = compose(status_result, shutdown_result, "shutdown boundary");
    compose(
        status_result,
        owner_cleanup_result,
        "verified endpoint owner cleanup",
    )
}

#[cfg(unix)]
fn cleanup_endpoint_process_group(root_pid: u32) {
    let Ok(process_group) = libc::pid_t::try_from(root_pid) else {
        return;
    };
    if process_group <= 1 {
        return;
    }
    // SAFETY: the negative PID addresses only the process group created for
    // this endpoint-aware child; SIGKILL does not dereference memory.
    unsafe {
        libc::kill(-process_group, libc::SIGKILL);
    }
}

fn spawn_endpoint_output_reader<R>(
    stream: Option<R>,
    is_stderr: bool,
    candidate_tx: std::sync::mpsc::SyncSender<lpm_common::LocalTarget>,
) -> std::thread::JoinHandle<()>
where
    R: std::io::Read + Send + 'static,
{
    let masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    std::thread::spawn(move || {
        let Some(stream) = stream else {
            return;
        };
        drain_bounded_lines_with_masker_until(
            stream,
            MAX_ENDPOINT_OUTPUT_LINE_BYTES,
            masker,
            |line| {
                publish_endpoint_candidates(line, &candidate_tx);
                let safe = sanitize_terminal_inline(line);
                use std::io::Write as _;
                if is_stderr {
                    let _ = writeln!(std::io::stderr().lock(), "{safe}");
                    std::ops::ControlFlow::Continue(())
                } else {
                    match writeln!(std::io::stdout().lock(), "{safe}") {
                        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                            std::ops::ControlFlow::Break(())
                        }
                        _ => std::ops::ControlFlow::Continue(()),
                    }
                }
            },
        );
    })
}

fn publish_endpoint_candidates(
    line: &str,
    candidate_tx: &std::sync::mpsc::SyncSender<lpm_common::LocalTarget>,
) {
    for target in crate::dev_endpoint::parse_local_targets(line) {
        let _ = candidate_tx.try_send(target);
    }
}

/// Extract the exit code from an ExitStatus.
///
/// On Unix, if the process was killed by a signal, the exit code is
/// `128 + signal_number` (convention used by bash/sh).
/// On Windows, just returns the exit code directly.
pub fn exit_code(status: &ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    // On Unix, a None code means the process was killed by a signal
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    1 // fallback
}

/// Result of a tee-captured shell execution.
pub struct CapturedOutput {
    /// Exit status.
    pub status: ExitStatus,
    /// Captured stdout (also streamed to terminal).
    pub stdout: String,
    /// Captured stderr (also streamed to terminal).
    pub stderr: String,
    /// True when live stdout forwarding stopped early (such as on `BrokenPipe`),
    /// leaving `stdout` incomplete and unsuitable for task-cache storage.
    pub stdout_truncated: bool,
}

/// Spawn a shell command with tee-captured stdout/stderr.
///
/// Output is sanitized line-by-line for the live terminal and captured verbatim
/// into strings so stored data keeps its original semantics. Cache replay must
/// sanitize the captured strings again at its terminal boundary.
pub fn spawn_shell_tee(cmd: &ShellCommand) -> Result<CapturedOutput, LpmError> {
    spawn_shell_tee_with_reserved_stdout(cmd, false, None)
}

/// Capture both streams, with optional live stdout routing to stderr.
pub fn spawn_shell_tee_with_reserved_stdout(
    cmd: &ShellCommand,
    reserve_stdout: bool,
    mut passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<CapturedOutput, LpmError> {
    let mut command = prepare_shell_command(cmd)?.command;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let detached = if reserve_stdout {
        crate::child_io::configure_null_stdin_child_hardening(&mut command, false)
    } else {
        crate::child_io::configure_piped_child_hardening(&mut command)
    };

    let signals = crate::execution::ExecutionSignals::new_for_detached(detached)?;
    let wait = signals.prepare_wait_detached(detached)?;
    let _directory = reach_directory_through_drive(&mut command)?;
    let mut child = crate::env_access::spawn(&mut command)
        .map_err(|e| LpmError::Script(format!("failed to execute '{}': {e}", cmd.command)))?;

    // Take piped streams
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    // Tee stdout: read from pipe, write to terminal + capped buffer.
    // Stop reading and close the child pipe immediately if stdout breaks so
    // pipelines like `lpm run <long-script> | head -2` terminate promptly.
    let stdout_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stdout_handle = std::thread::spawn(move || -> DrainedStream {
        child_stdout.map_or_else(
            || DrainedStream {
                output: String::new(),
                stopped_early: false,
            },
            |stdout| {
                drain_captured_stream_with_masker_until(stdout, stdout_masker, |line| {
                    let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
                    if reserve_stdout {
                        let _ = std::io::Write::write_fmt(
                            &mut std::io::stderr().lock(),
                            format_args!("{sanitized}\n"),
                        );
                        std::ops::ControlFlow::Continue(())
                    } else {
                        match std::io::Write::write_fmt(
                            &mut std::io::stdout().lock(),
                            format_args!("{sanitized}\n"),
                        ) {
                            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                                std::ops::ControlFlow::Break(())
                            }
                            _ => std::ops::ControlFlow::Continue(()),
                        }
                    }
                })
            },
        )
    });

    // Tee stderr: read from pipe, write to terminal + capped buffer
    let stderr_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stderr_handle = std::thread::spawn(move || -> String {
        child_stderr.map_or_else(String::new, |stderr| {
            drain_captured_stream_with_masker(stderr, stderr_masker, |line| {
                let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr().lock(),
                    format_args!("{sanitized}\n"),
                );
            })
        })
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;

    let DrainedStream {
        output: stdout,
        stopped_early: stdout_truncated,
    } = stdout_handle.join().unwrap_or_else(|_| {
        tracing::warn!("stdout reader thread panicked");
        DrainedStream {
            output: String::new(),
            stopped_early: true,
        }
    });
    let stderr = stderr_handle.join().unwrap_or_else(|_| {
        tracing::warn!("stderr reader thread panicked");
        String::new()
    });

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

/// Spawn a shell command with fully captured stdout/stderr (no terminal echo).
///
/// Unlike `spawn_shell_tee`, output is NOT displayed to the terminal.
/// Used by buffered parallel mode where output should only appear after
/// the task completes.
pub fn spawn_shell_capture(cmd: &ShellCommand) -> Result<CapturedOutput, LpmError> {
    spawn_shell_capture_observed(cmd, None)
}

pub(crate) fn spawn_shell_capture_observed(
    cmd: &ShellCommand,
    passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<CapturedOutput, LpmError> {
    let mut command = prepare_shell_command(cmd)?.command;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    spawn_command_capture(command, cmd.command, passive_session)
}

/// Spawn a configured direct command with null stdin and bounded captured
/// stdout/stderr.
pub fn spawn_command_capture(
    mut command: Command,
    display_name: &str,
    mut passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<CapturedOutput, LpmError> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let detached = crate::child_io::configure_null_stdin_child_hardening(&mut command, false);

    let signals = crate::execution::ExecutionSignals::new_for_detached(detached)?;
    let wait = signals.prepare_wait_detached(detached)?;
    let _directory = reach_directory_through_drive(&mut command)?;
    let mut child = crate::env_access::spawn(&mut command)
        .map_err(|e| LpmError::Script(format!("failed to execute '{display_name}': {e}")))?;

    // Manual piped reads (rather than `Command::output()`) so the
    // accumulator can apply MAX_CAPTURED_STREAM_BYTES during read —
    // `output()` would buffer the entire stream into a `Vec<u8>`
    // regardless of size.
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let stdout_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stdout_handle = std::thread::spawn(move || -> String {
        child_stdout.map_or_else(String::new, |stdout| {
            drain_captured_stream_with_masker(stdout, stdout_masker, |_| {})
        })
    });

    let stderr_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stderr_handle = std::thread::spawn(move || -> String {
        child_stderr.map_or_else(String::new, |stderr| {
            drain_captured_stream_with_masker(stderr, stderr_masker, |_| {})
        })
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated: false,
    })
}

fn wait_with_passive_session(
    wait: crate::execution::ChildWait<'_>,
    child: &mut std::process::Child,
    passive_session: &mut Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<ExitStatus, LpmError> {
    let mut passive_guard = None;
    let status = if passive_session.is_some() {
        let started_at_ms = crate::dev_session::unix_time_ms();
        let mut on_long_lived = |pid: u32| {
            if let Some(config) = passive_session.take() {
                passive_guard = crate::passive_session::PassiveSessionGuard::start_immediate(
                    pid,
                    started_at_ms,
                    config,
                );
            }
        };
        wait.wait_with_long_lived_hook(
            child,
            crate::passive_session::INITIAL_DELAY,
            &mut on_long_lived,
        )
    } else {
        wait.wait(child)
    };
    if let Some(guard) = passive_guard {
        guard.finish(status.as_ref().ok().map(exit_code));
    }
    status
}

fn sanitize_live_task_line(line: &str, preserve_sgr: bool) -> std::borrow::Cow<'_, str> {
    lpm_common::sanitize_task_output_line(line, preserve_sgr)
}

fn sanitize_prefixed_task_line(line: &str, preserve_sgr: bool) -> std::borrow::Cow<'_, str> {
    lpm_common::sanitize_prefixed_task_output_line(line, preserve_sgr)
}

fn styled_output_prefix(prefix: &str, color: &str) -> String {
    if lpm_common::color::enabled() {
        format!("\x1b[{color}m[{}]\x1b[0m", sanitize_terminal_inline(prefix))
    } else {
        format!("[{}]", sanitize_terminal_inline(prefix))
    }
}

/// Replay captured output with the same prefixes as live task output.
pub fn print_prefixed_output(output: &str, prefix: &str, color: &str) {
    use std::io::Write as _;
    let prefix = styled_output_prefix(prefix, color);
    let masked = lpm_common::secret_mask::mask_active_str(output);
    let mut stderr = std::io::stderr().lock();
    let preserve_sgr = lpm_common::color::enabled();
    for line in masked.lines() {
        if writeln!(
            stderr,
            "{prefix} {}",
            sanitize_prefixed_task_line(line, preserve_sgr)
        )
        .is_err()
        {
            break;
        }
    }
}

/// Spawn a shell command with prefixed output — each line gets a `[prefix]` tag.
///
/// Prefixes and child lines are sanitized before LPM-owned styling is added.
/// Captured strings remain verbatim and must be sanitized by any later renderer.
pub fn spawn_shell_prefixed(
    cmd: &ShellCommand,
    prefix: &str,
    color: &str,
    mut passive_session: Option<crate::passive_session::PassiveSessionConfig>,
) -> Result<CapturedOutput, LpmError> {
    let mut command = prepare_shell_command(cmd)?.command;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let detached = crate::child_io::configure_piped_child_hardening(&mut command);

    let signals = crate::execution::ExecutionSignals::new_for_detached(detached)?;
    let wait = signals.prepare_wait_detached(detached)?;
    let _directory = reach_directory_through_drive(&mut command)?;
    let mut child = crate::env_access::spawn(&mut command)
        .map_err(|e| LpmError::Script(format!("failed to execute '{}': {e}", cmd.command)))?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let prefix_out = styled_output_prefix(prefix, color);
    let prefix_err = prefix_out.clone();

    // Prefixed stdout reader
    let stdout_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stdout_handle = std::thread::spawn(move || -> String {
        child_stdout.map_or_else(String::new, |stdout| {
            drain_captured_stream_with_masker(stdout, stdout_masker, |line| {
                use std::io::Write as _;
                let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
                let _ = writeln!(std::io::stderr().lock(), "{prefix_out} {safe_line}");
            })
        })
    });

    // Prefixed stderr reader
    let stderr_masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    let stderr_handle = std::thread::spawn(move || -> String {
        child_stderr.map_or_else(String::new, |stderr| {
            drain_captured_stream_with_masker(stderr, stderr_masker, |line| {
                use std::io::Write as _;
                let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
                let _ = writeln!(std::io::stderr().lock(), "{prefix_err} {safe_line}");
            })
        })
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;

    let stdout = stdout_handle.join().unwrap_or_else(|_| String::new());
    let stderr = stderr_handle.join().unwrap_or_else(|_| String::new());

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated: false,
    })
}

/// [`ScriptDirectory::reach_for`](lpm_common::script_directory::ScriptDirectory::reach_for):
/// on Windows, a command that runs in cmd.exe starts in a network folder
/// through a drive letter, which what this returns keeps until the process
/// has exited.
pub fn reach_directory_through_drive(
    command: &mut Command,
) -> Result<Option<lpm_common::script_directory::ScriptDirectory>, LpmError> {
    Ok(lpm_common::script_directory::ScriptDirectory::reach_for(
        command,
    )?)
}

/// Finds the shell the user chose for the scripts of a directory.
/// Whether a setting has the values of the variables it refers to, which can
/// be secrets.
#[derive(Clone, Copy)]
pub enum Expansion {
    Expanded,
    AsWritten,
}

type ScriptShellLookup = fn(&Path, Expansion) -> Option<String>;

static SCRIPT_SHELL_LOOKUP: std::sync::OnceLock<ScriptShellLookup> = std::sync::OnceLock::new();

/// Sets how scripts find the shell npm's `script-shell` names. Without one,
/// they run in the platform's.
pub fn set_script_shell_lookup(lookup: ScriptShellLookup) {
    let _ = SCRIPT_SHELL_LOOKUP.set(lookup);
}

/// The shell chosen for scripts in `directory`, or `None` for the platform's.
/// A bare name is found on LPM's own `PATH`, never among the project's tools.
pub fn script_shell(directory: &Path) -> Result<Option<PathBuf>, LpmError> {
    let Some(chosen) = SCRIPT_SHELL_LOOKUP
        .get()
        .and_then(|lookup| lookup(directory, Expansion::Expanded))
    else {
        return Ok(None);
    };
    #[cfg(windows)]
    {
        let name = Path::new(&chosen).file_name().unwrap_or_default();
        if name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe") {
            return Ok(None);
        }
    }
    let shell = Path::new(&chosen);
    let found = if shell.components().count() > 1 {
        let shell = directory.join(shell);
        can_run(&shell).then_some(shell)
    } else {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|directory| directory.is_absolute())
                .flat_map(|directory| {
                    let name = directory.join(shell);
                    let with_extension = name.with_extension("exe");
                    [Some(name), cfg!(windows).then_some(with_extension)]
                })
                .flatten()
                .find(|candidate| can_run(candidate))
        })
    };
    found.map(Some).ok_or_else(|| {
        let written = SCRIPT_SHELL_LOOKUP
            .get()
            .and_then(|lookup| lookup(directory, Expansion::AsWritten))
            .unwrap_or_default();
        LpmError::Script(format!(
            "the shell {} that script-shell names in .npmrc was not found, or is not executable",
            sanitize_terminal_inline(&written)
        ))
    })
}

fn can_run(program: &Path) -> bool {
    #[cfg(unix)]
    {
        unix_path_is_executable(program)
    }
    #[cfg(not(unix))]
    {
        program.is_file()
    }
}

/// Explicit `argv[0]` set by [`shell_process`] on macOS so the PTY interposer's
/// `execve` preserves POSIX `/bin/sh` mode when running `/bin/bash`.
#[cfg_attr(
    target_os = "macos",
    expect(
        clippy::unnecessary_wraps,
        reason = "returns None on non-macOS targets"
    )
)]
pub(crate) fn shell_arg0() -> Option<&'static std::ffi::OsStr> {
    #[cfg(target_os = "macos")]
    {
        Some(std::ffi::OsStr::new("/bin/sh"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub(crate) fn prepare_shell_command(cmd: &ShellCommand) -> Result<PreparedCommand, LpmError> {
    prepare_shell_command_with_extra_args(cmd, cmd.command, &[])
}

pub(crate) fn prepare_shell_command_with_extra_args(
    cmd: &ShellCommand,
    raw_command: &str,
    extra_args: &[String],
) -> Result<PreparedCommand, LpmError> {
    if let Some(shell) = script_shell(cmd.cwd)? {
        let mut command = Command::new(shell);
        command.arg("-c").arg(cmd.command);
        configure_command_env(
            &mut command,
            cmd.cwd,
            cmd.path,
            cmd.envs,
            cmd.remove_envs,
            false,
        );
        return Ok(PreparedCommand {
            command,
            arg0: None,
        });
    }
    if let Some(prepared) = try_prepare_direct_command(
        raw_command,
        extra_args,
        cmd.cwd,
        cmd.path,
        cmd.envs,
        cmd.remove_envs,
    ) {
        return Ok(prepared);
    }
    let mut command = shell_process(cmd.command)?;
    configure_command_env(
        &mut command,
        cmd.cwd,
        cmd.path,
        cmd.envs,
        cmd.remove_envs,
        false,
    );
    Ok(PreparedCommand {
        command,
        arg0: shell_arg0().map(std::borrow::Cow::Borrowed),
    })
}

fn strip_inherited_npm_managed_vars(
    command: &mut Command,
    envs: &HashMap<String, String>,
    case_insensitive: bool,
) {
    if crate::npm_context::has_lifecycle_event_with_case_policy(envs, case_insensitive) {
        for (key, _) in std::env::vars_os() {
            if crate::npm_context::is_managed_key_with_case_policy(&key, case_insensitive) {
                command.env_remove(&key);
            }
        }
    }
}

fn configure_command_env(
    command: &mut Command,
    cwd: &Path,
    path: &str,
    envs: &HashMap<String, String>,
    remove_envs: &[String],
    set_unix_pwd: bool,
) {
    command.current_dir(cwd);
    // Strip inherited hook vars before applying project envs so a `.env` override still works,
    // and set PATH last so `.env` cannot replace the bounded tool PATH.
    strip_inherited_env_hooks(command);
    strip_inherited_npm_managed_vars(command, envs, cfg!(windows));
    command.env_remove(crate::dotenv::LPM_INJECTED_ENV_MANIFEST);
    strip_command_env_keys(command, remove_envs);
    #[cfg(unix)]
    if set_unix_pwd
        && !envs.contains_key("PWD")
        && !remove_envs.iter().any(|key| key == "PWD")
        && let Ok(abs_cwd) = std::path::absolute(cwd)
    {
        command.env("PWD", abs_cwd);
    }
    #[cfg(not(unix))]
    let _ = set_unix_pwd;
    if !envs.is_empty() {
        command.envs(envs);
    }
    command.env("PATH", path);
}

#[cfg(windows)]
fn is_windows_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.starts_with(r"\\") || raw.starts_with("//")
}

fn try_prepare_direct_command(
    raw_command: &str,
    extra_args: &[String],
    cwd: &Path,
    path: &str,
    envs: &HashMap<String, String>,
    remove_envs: &[String],
) -> Option<PreparedCommand> {
    #[cfg(windows)]
    if is_windows_network_path(cwd)
        || extra_args
            .iter()
            .any(|arg| arg.contains('\0') || arg.contains('\r') || arg.contains('\n'))
    {
        return None;
    }

    let (program, args) = parse_simple_command(raw_command)?;
    let resolved = resolve_direct_executable(program, cwd, path, envs, remove_envs)?;
    let mut command = Command::new(resolved);
    #[cfg(unix)]
    let arg0 = {
        use std::os::unix::process::CommandExt;
        command.arg0(program);
        Some(std::borrow::Cow::Owned(std::ffi::OsString::from(program)))
    };
    #[cfg(not(unix))]
    let arg0 = None;
    command.args(args);
    command.args(extra_args);
    configure_command_env(&mut command, cwd, path, envs, remove_envs, true);
    Some(PreparedCommand { command, arg0 })
}

#[cfg(not(windows))]
const UNIX_SHELL_BUILTINS_AND_SHELLS: &[&str] = &[
    ":",
    ".",
    "[",
    "[[",
    "!",
    "alias",
    "bg",
    "bind",
    "break",
    "builtin",
    "case",
    "cd",
    "chdir",
    "command",
    "complete",
    "continue",
    "coproc",
    "declare",
    "dirs",
    "disown",
    "do",
    "done",
    "echo",
    "elif",
    "else",
    "enable",
    "esac",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fc",
    "fg",
    "fi",
    "for",
    "function",
    "getopts",
    "hash",
    "help",
    "history",
    "if",
    "in",
    "jobs",
    "kill",
    "let",
    "local",
    "logout",
    "mapfile",
    "popd",
    "printf",
    "pushd",
    "pwd",
    "read",
    "readarray",
    "readonly",
    "return",
    "select",
    "set",
    "shift",
    "shopt",
    "source",
    "suspend",
    "test",
    "then",
    "time",
    "times",
    "trap",
    "true",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "until",
    "wait",
    "while",
    "sh",
    "bash",
    "zsh",
    "dash",
];

#[cfg(windows)]
const WINDOWS_SHELL_BUILTINS_AND_SHELLS: &[&str] = &[
    "assoc", "break", "call", "cd", "chdir", "cls", "cmd", "cmd.exe", "color", "copy", "date",
    "del", "dir", "dpath", "echo", "endlocal", "erase", "exit", "for", "ftype", "goto", "if",
    "keys", "md", "mkdir", "mklink", "move", "path", "pause", "popd", "prompt", "pushd", "rd",
    "rem", "ren", "rename", "rmdir", "set", "setlocal", "shift", "start", "time", "title", "type",
    "ver", "verify", "vol",
];

fn has_shell_metachar(ch: char) -> bool {
    if ch.is_control() || (ch.is_whitespace() && !matches!(ch, ' ' | '\t')) {
        return true;
    }
    #[cfg(windows)]
    if matches!(ch, '%' | '^' | '\u{180E}') {
        return true;
    }
    matches!(
        ch,
        '|' | '&'
            | ';'
            | '<'
            | '>'
            | '('
            | ')'
            | '{'
            | '}'
            | '$'
            | '`'
            | '\\'
            | '\''
            | '"'
            | '*'
            | '?'
            | '['
            | ']'
            | '~'
            | '#'
            | '!'
    )
}

#[cfg(windows)]
fn is_windows_builtin_invocation(program: &str) -> bool {
    WINDOWS_SHELL_BUILTINS_AND_SHELLS.iter().any(|builtin| {
        if builtin.eq_ignore_ascii_case(program) {
            return true;
        }
        let Some(rest) = program
            .get(..builtin.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(builtin))
            .and_then(|_| program.get(builtin.len()..))
        else {
            return false;
        };
        rest.starts_with('.') || rest.starts_with('+')
    })
}

fn parse_simple_command(command: &str) -> Option<(&str, Vec<&str>)> {
    if command.is_empty() || command.chars().any(has_shell_metachar) {
        return None;
    }
    let mut tokens = command.split([' ', '\t']).filter(|token| !token.is_empty());
    let program = tokens.next()?;
    if program.contains('=') {
        return None;
    }
    #[cfg(windows)]
    if program.starts_with('@')
        || program
            .chars()
            .any(|ch| matches!(ch, '/' | ',' | ';' | '=' | ':'))
    {
        return None;
    }
    #[cfg(not(windows))]
    if UNIX_SHELL_BUILTINS_AND_SHELLS.contains(&program) {
        return None;
    }
    #[cfg(windows)]
    if is_windows_builtin_invocation(program) {
        return None;
    }
    Some((program, tokens.collect()))
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnixDirectProbe {
    NotExecutable,
    DirectExec,
    ShellFallback,
}

#[cfg(unix)]
fn unix_path_is_executable(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a NUL-terminated path passed to POSIX `access(2)`.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

#[cfg(unix)]
fn probe_unix_direct_executable(path: &Path) -> UnixDirectProbe {
    use std::io::Read;

    if !unix_path_is_executable(path) {
        return UnixDirectProbe::NotExecutable;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return UnixDirectProbe::ShellFallback;
    };
    let mut header = [0_u8; 128];
    let Ok(read) = file.read(&mut header) else {
        return UnixDirectProbe::ShellFallback;
    };
    if read >= 2 && header[0] == b'#' && header[1] == b'!' {
        let line_end = header[..read]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(read);
        let first_line = &header[2..line_end];
        if first_line.contains(&b'\r') || first_line.contains(&0) {
            return UnixDirectProbe::ShellFallback;
        }
        let Ok(shebang_str) = std::str::from_utf8(first_line) else {
            return UnixDirectProbe::ShellFallback;
        };
        let Some(interp) = shebang_str.split_ascii_whitespace().next() else {
            return UnixDirectProbe::ShellFallback;
        };
        if unix_path_is_executable(Path::new(interp)) {
            return UnixDirectProbe::DirectExec;
        }
        return UnixDirectProbe::ShellFallback;
    }
    if read < 4 {
        return UnixDirectProbe::ShellFallback;
    }
    let magic = [header[0], header[1], header[2], header[3]];
    #[cfg(target_os = "macos")]
    let is_native_magic = matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    );
    #[cfg(not(target_os = "macos"))]
    let is_native_magic = matches!(magic, [0x7f, b'E', b'L', b'F']);

    if is_native_magic {
        UnixDirectProbe::DirectExec
    } else {
        UnixDirectProbe::ShellFallback
    }
}

#[cfg(unix)]
pub(crate) fn resolve_direct_executable(
    program: &str,
    cwd: &Path,
    path: &str,
    _envs: &HashMap<String, String>,
    _remove_envs: &[String],
) -> Option<PathBuf> {
    if program.contains('/') {
        let candidate = Path::new(program);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        return match probe_unix_direct_executable(&joined) {
            UnixDirectProbe::DirectExec => std::path::absolute(&joined).ok(),
            UnixDirectProbe::NotExecutable | UnixDirectProbe::ShellFallback => None,
        };
    }
    for segment in std::env::split_paths(path) {
        let dir = if segment.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if segment.is_relative() {
            cwd.join(&segment)
        } else {
            segment
        };
        let candidate = dir.join(program);
        match probe_unix_direct_executable(&candidate) {
            UnixDirectProbe::NotExecutable => continue,
            UnixDirectProbe::DirectExec => return std::path::absolute(&candidate).ok(),
            UnixDirectProbe::ShellFallback => return None,
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn resolve_direct_executable(
    program: &str,
    cwd: &Path,
    path: &str,
    envs: &HashMap<String, String>,
    remove_envs: &[String],
) -> Option<PathBuf> {
    const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";
    let is_removed = |name: &str| remove_envs.iter().any(|k| k.eq_ignore_ascii_case(name));
    let no_cwd_lookup = envs
        .keys()
        .any(|k| k.eq_ignore_ascii_case("NoDefaultCurrentDirectoryInExePath"))
        || (!is_removed("NoDefaultCurrentDirectoryInExePath")
            && std::env::vars_os().any(|(k, _)| {
                k.to_string_lossy()
                    .eq_ignore_ascii_case("NoDefaultCurrentDirectoryInExePath")
            }));
    let pathext_raw = envs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| v.clone())
        .or_else(|| {
            (!is_removed("PATHEXT"))
                .then(|| std::env::var("PATHEXT").ok())
                .flatten()
        })
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PATHEXT.into());
    let pathext: Vec<String> = pathext_raw
        .split(';')
        .map(str::trim)
        .filter(|ext| ext.len() > 1 && ext.starts_with('.'))
        .map(str::to_ascii_lowercase)
        .collect();

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if !no_cwd_lookup {
        search_dirs.push(cwd.to_path_buf());
    }
    for segment in std::env::split_paths(path) {
        if segment.as_os_str().is_empty() {
            continue;
        }
        let dir = if segment.is_relative() {
            cwd.join(&segment)
        } else {
            segment
        };
        search_dirs.push(dir);
    }

    let has_ext = Path::new(program).extension().is_some();
    for dir in search_dirs {
        if has_ext {
            let candidate = dir.join(program);
            if candidate.is_file() {
                let is_native = candidate
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| {
                        e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com")
                    });
                return if is_native {
                    std::path::absolute(&candidate).ok()
                } else {
                    None
                };
            }
        }
        for ext in &pathext {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                let is_native =
                    ext.eq_ignore_ascii_case(".exe") || ext.eq_ignore_ascii_case(".com");
                return if is_native {
                    std::path::absolute(&candidate).ok()
                } else {
                    None
                };
            }
        }
    }
    None
}

#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Windows implementation can fail while resolving the system shell"
)]
pub(crate) fn shell_process(command: &str) -> Result<Command, LpmError> {
    #[cfg(target_os = "macos")]
    let mut process = {
        use std::os::unix::process::CommandExt;

        let mut process = Command::new(macos_selected_shell());
        process.arg0("/bin/sh");
        process
    };
    #[cfg(not(target_os = "macos"))]
    let mut process = Command::new("/bin/sh");
    process.arg("-c").arg(command);
    Ok(process)
}

/// The shell that macOS `/bin/sh` would run.
///
/// macOS `/bin/sh` is a launcher that re-executes the shell named by
/// `/private/var/select/sh` with the same arguments, so running that shell
/// with `$0` set to `/bin/sh` behaves the same and saves one exec per script.
/// Anything other than a system shell in `/bin` keeps the launcher.
#[cfg(target_os = "macos")]
fn macos_selected_shell() -> std::path::PathBuf {
    std::fs::read_link("/private/var/select/sh")
        .ok()
        .filter(|shell| shell.parent() == Some(Path::new("/bin")) && shell.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("/bin/sh"))
}

#[cfg(windows)]
pub(crate) fn shell_process(command: &str) -> Result<Command, LpmError> {
    use std::os::windows::process::CommandExt;

    let mut cmd = lpm_common::platform::windows_system_directory().map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("failed to resolve Windows system directory: {error}"),
        )
    })?;
    cmd.push("cmd.exe");
    let mut process = Command::new(cmd);
    process
        .arg("/D")
        .arg("/V:OFF")
        .arg("/S")
        .arg("/C")
        .raw_arg(format!("\"{command}\""));
    Ok(process)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_envs() -> HashMap<String, String> {
        HashMap::new()
    }

    #[cfg(unix)]
    #[test]
    fn inherited_child_env_handles_non_utf8_entries() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        const CHILD: &str = "LPM_TEST_INHERITED_ENV_NON_UTF8";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "shell::tests::inherited_child_env_handles_non_utf8_entries",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(OsStr::from_bytes(b"LPM_TEST_\xff_TOKEN"), "secret")
                .env("LPM_TEST_PLAIN", OsStr::from_bytes(b"value-\xff"))
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        set_strict_scrub_env(true);
        let inherited = inherited_child_env();
        set_strict_scrub_env(false);

        assert!(
            !inherited
                .keys()
                .any(|key| key.as_encoded_bytes().ends_with(b"_TOKEN"))
        );
        assert_eq!(
            inherited
                .get(OsStr::new("LPM_TEST_PLAIN"))
                .map(|value| value.as_encoded_bytes()),
            Some(b"value-\xff".as_slice())
        );
    }

    #[test]
    fn spawn_echo() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let status = spawn_shell(&ShellCommand {
            command: "echo hello",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(status.success());
        assert_eq!(exit_code(&status), 0);
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_process_uses_absolute_system_shell() {
        let process = shell_process("exit 0").unwrap();

        assert!(std::path::Path::new(process.get_program()).is_absolute());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn shell_process_runs_the_selected_system_shell_directly() {
        let selected = std::fs::read_link("/private/var/select/sh").unwrap();

        let process = shell_process("exit 0").unwrap();

        assert_eq!(process.get_program(), selected.as_os_str());
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_process_behaves_as_bin_sh() {
        // `$0` and the shell's POSIX mode must match a `/bin/sh -c` run.
        let probe = r#"printf '%s|' "$0"; case ":$SHELLOPTS:" in *:posix:*) echo posix;; *) echo default;; esac"#;
        let expected = Command::new("/bin/sh")
            .arg("-c")
            .arg(probe)
            .output()
            .unwrap();

        let actual = shell_process(probe).unwrap().output().unwrap();

        assert!(actual.status.success());
        assert_eq!(
            String::from_utf8_lossy(&actual.stdout),
            String::from_utf8_lossy(&expected.stdout)
        );
    }

    #[test]
    fn spawn_failing_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let status = spawn_shell(&ShellCommand {
            command: "exit 42",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(!status.success());
        assert_eq!(exit_code(&status), 42);
    }

    #[test]
    fn spawn_with_injected_env() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let mut envs = HashMap::new();
        envs.insert("LPM_TEST_VAR".into(), "injected_value".into());

        // The shell can see the injected env var
        let status = spawn_shell(&ShellCommand {
            command: &crate::test_support::script_expecting_env(&[(
                "LPM_TEST_VAR",
                "injected_value",
            )]),
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(
            status.success(),
            "injected env var should be visible in child"
        );
    }

    #[test]
    fn path_cannot_be_overridden_by_envs() {
        let dir = tempfile::tempdir().unwrap();
        let real_path = std::env::var("PATH").unwrap_or_default();

        // envs contains a malicious PATH that would break command resolution
        let mut envs = HashMap::new();
        envs.insert("PATH".into(), "/nonexistent/malicious".into());

        // If PATH is overridden by envs, `echo` won't be found
        let status = spawn_shell(&ShellCommand {
            command: "echo path-safe",
            cwd: dir.path(),
            path: &real_path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(
            status.success(),
            "PATH from envs should not override the injected PATH"
        );
    }

    #[test]
    fn spawn_shell_capture_captures_without_tee() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_capture(&ShellCommand {
            command: "echo captured-output",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(result.status.success());
        assert!(
            result.stdout.contains("captured-output"),
            "stdout should contain the echoed text"
        );
    }

    #[test]
    fn spawn_shell_capture_captures_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_capture(&ShellCommand {
            command: "echo err-text >&2",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(result.status.success());
        assert!(
            result.stderr.contains("err-text"),
            "stderr should contain the error text"
        );
    }

    #[test]
    fn spawn_shell_capture_preserves_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_capture(&ShellCommand {
            command: "echo fail-output && exit 3",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(!result.status.success());
        assert_eq!(exit_code(&result.status), 3);
        assert!(result.stdout.contains("fail-output"));
    }

    #[test]
    fn spawn_shell_prefixed_adds_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_prefixed(
            &ShellCommand {
                command: "echo prefixed-line",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            "my-task",
            "36",
            None,
        )
        .unwrap();

        assert!(result.status.success());
        assert!(
            result.stdout.contains("prefixed-line"),
            "captured output should contain the original text"
        );
    }

    #[cfg(unix)]
    #[test]
    fn signal_produces_128_plus_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let status = spawn_shell(&ShellCommand {
            command: "kill -TERM $$",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert_eq!(exit_code(&status), 143);
    }

    #[test]
    fn spawn_empty_command_succeeds() {
        // An empty command string passed to `sh -c ""` exits with 0 on Unix
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let status = spawn_shell(&ShellCommand {
            command: "",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        // sh -c "" returns 0 on Unix, which is the correct behavior
        assert!(status.success(), "empty command should exit 0 via sh -c");
    }

    #[test]
    fn spawn_shell_tee_captures_both_streams() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_tee(&ShellCommand {
            command: "echo stdout-text && echo stderr-text >&2",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(result.status.success());
        assert!(
            result.stdout.contains("stdout-text"),
            "tee should capture stdout"
        );
        assert!(
            result.stderr.contains("stderr-text"),
            "tee should capture stderr"
        );
    }

    #[test]
    fn spawn_shell_tee_preserves_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let result = spawn_shell_tee(&ShellCommand {
            command: "echo before-fail && exit 7",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(!result.status.success());
        assert_eq!(exit_code(&result.status), 7);
        assert!(result.stdout.contains("before-fail"));
    }

    #[test]
    fn multiple_env_vars_all_visible() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let mut envs = HashMap::new();
        envs.insert("LPM_A".into(), "alpha".into());
        envs.insert("LPM_B".into(), "beta".into());
        envs.insert("LPM_C".into(), "gamma".into());

        let status = spawn_shell(&ShellCommand {
            command: &crate::test_support::script_expecting_env(&[
                ("LPM_A", "alpha"),
                ("LPM_B", "beta"),
                ("LPM_C", "gamma"),
            ]),
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(status.success(), "all env vars should be visible");
    }

    /// Per-line accumulation halts at the cap. Subsequent lines
    /// are silently dropped. The marker is emitted exactly once.
    #[test]
    fn push_capped_line_truncates_at_cap_with_marker() {
        let mut buf = String::new();
        // Fill the buffer just under the cap.
        let big_line = "x".repeat(MAX_CAPTURED_STREAM_BYTES - 100);
        push_capped_line(&mut buf, &big_line);
        // Next line crosses the cap.
        push_capped_line(&mut buf, &"y".repeat(200));
        // A third line lands entirely past the cap.
        push_capped_line(&mut buf, "z");

        assert!(
            buf.contains("[output truncated at 10 MiB]"),
            "marker must be present after cap is crossed"
        );
        let marker_occurrences = buf.matches("[output truncated").count();
        assert_eq!(
            marker_occurrences, 1,
            "marker must be appended exactly once"
        );
        // The buffer should not have grown materially past the cap +
        // the marker text (account for marker + UTF-8 boundary slack).
        assert!(
            buf.len() <= MAX_CAPTURED_STREAM_BYTES + 64,
            "buffer must not exceed cap: {}",
            buf.len()
        );
    }

    /// Below-cap lines are written verbatim. Round-trip preservation.
    #[test]
    fn push_capped_line_preserves_small_outputs() {
        let mut buf = String::new();
        push_capped_line(&mut buf, "line one");
        push_capped_line(&mut buf, "line two");
        assert_eq!(buf, "line one\nline two\n");
    }

    /// When the last buffer byte lands inside a multibyte
    /// codepoint, the truncator must walk back to a `char_boundary`
    /// rather than panic on `&str` slicing.
    #[test]
    fn push_capped_line_handles_multibyte_at_cap_boundary() {
        let mut buf = "x".repeat(MAX_CAPTURED_HEAD_BYTES - 4);
        // Force the next line's content (3-byte CJK kana per char) to
        // straddle the remaining 4-byte budget mid-codepoint.
        let multibyte = "あ".repeat(100);
        push_capped_line(&mut buf, &multibyte);
        assert!(
            buf.is_char_boundary(buf.len()),
            "buf must end on a UTF-8 boundary"
        );
        assert!(buf.contains("[output truncated"));
    }

    #[test]
    fn drain_captured_stream_bounds_newline_free_input() {
        let input = vec![b'x'; MAX_CAPTURED_STREAM_BYTES * 3];

        let captured = drain_captured_stream(input.as_slice(), |_| {});

        assert!(captured.contains("[output truncated at 10 MiB]"));
        assert!(captured.len() <= MAX_CAPTURED_STREAM_BYTES + 64);
    }

    #[test]
    fn drain_captured_stream_stops_reading_and_drops_reader_on_broken_pipe_break() {
        struct CountingInfiniteReader {
            reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        impl std::io::Read for CountingInfiniteReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let line = format!("line-{n}\n");
                let bytes = line.as_bytes();
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }

        impl Drop for CountingInfiniteReader {
            fn drop(&mut self) {
                self.dropped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = CountingInfiniteReader {
            reads: std::sync::Arc::clone(&reads),
            dropped: std::sync::Arc::clone(&dropped),
        };
        let mut seen = Vec::new();
        let captured = drain_captured_stream_with_masker_until(
            reader,
            lpm_common::secret_mask::ActiveStreamMasker::capture_active(),
            |line| {
                seen.push(line.to_owned());
                if seen.len() >= 2 {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            },
        );
        assert_eq!(seen, vec!["line-0", "line-1"]);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        assert!(captured.stopped_early);
        assert!(captured.output.contains("line-0"));
        assert!(captured.output.contains("line-1"));
    }

    #[test]
    fn drain_bounded_lines_stops_reading_and_drops_reader_on_broken_pipe_break() {
        struct CountingInfiniteReader {
            reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        impl std::io::Read for CountingInfiniteReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let line = format!("endpoint-line-{n}\n");
                let bytes = line.as_bytes();
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }

        impl Drop for CountingInfiniteReader {
            fn drop(&mut self) {
                self.dropped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = CountingInfiniteReader {
            reads: std::sync::Arc::clone(&reads),
            dropped: std::sync::Arc::clone(&dropped),
        };
        let mut seen = Vec::new();
        drain_bounded_lines_with_masker_until(
            reader,
            MAX_ENDPOINT_OUTPUT_LINE_BYTES,
            lpm_common::secret_mask::ActiveStreamMasker::capture_active(),
            |line| {
                seen.push(line.to_owned());
                if seen.len() >= 2 {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            },
        );
        assert_eq!(seen, vec!["endpoint-line-0", "endpoint-line-1"]);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn streaming_drain_masks_multiline_secret_before_truncation_and_after_guard_drops() {
        let multiline_secret = "aa1\nbb2\ncc3\ndd4";
        let long_secret = "crossing-line-cap-secret-99887766";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("MULTI_SECRET", multiline_secret),
            lpm_common::secret_mask::SecretInput::value("CAP_SECRET", long_secret),
        ]);
        let guard = lpm_common::secret_mask::register_active_patterns(patterns);
        let masker_a = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
        let masker_b = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
        drop(guard);

        let captured = drain_captured_stream_with_masker(
            format!("start {multiline_secret} end\n").as_bytes(),
            masker_a,
            |_| {},
        );
        assert!(
            !captured.contains("aa1") && !captured.contains("dd4"),
            "multiline secret leaked: {captured}"
        );
        assert!(captured.contains("[hidden:MULTI_SECRET]"), "{captured}");

        let line_input = format!("0123456789012345{long_secret}\n");
        let mut emitted = Vec::new();
        drain_bounded_lines_with_masker(line_input.as_bytes(), 24, masker_b, |line| {
            emitted.push(line.to_owned());
        });
        assert_eq!(emitted.len(), 1);
        assert!(
            !emitted[0].contains("crossing"),
            "secret crossing line truncation boundary leaked raw prefix: {:?}",
            emitted[0]
        );
        assert!(emitted[0].contains("[hidden:"), "{:?}", emitted[0]);
    }

    #[test]
    fn drain_bounded_lines_caps_newline_free_endpoint_output() {
        let input = vec![b'x'; MAX_ENDPOINT_OUTPUT_LINE_BYTES * 4];
        let mut observed = Vec::new();

        drain_bounded_lines(input.as_slice(), MAX_ENDPOINT_OUTPUT_LINE_BYTES, |line| {
            observed.push(line.len());
        });

        assert_eq!(observed, vec![MAX_ENDPOINT_OUTPUT_LINE_BYTES]);
    }

    #[cfg(unix)]
    #[cfg(unix)]
    fn run_without_listening(required: bool) -> (ExitStatus, Result<Option<DevEndpoint>, String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let (endpoint_tx, endpoint_rx) = std::sync::mpsc::channel();

        let status = spawn_shell_with_endpoint(
            &ShellCommand {
                command: "sleep 1; exit 0",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery {
                timeout: std::time::Duration::from_millis(200),
                required,
            },
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Box::new(move |result| {
                let _ = endpoint_tx.send(result);
            }),
            None,
        )
        .unwrap();
        (status, endpoint_rx.recv().unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn a_dev_server_that_never_listens_keeps_running_when_no_endpoint_is_needed() {
        let (status, endpoint) = run_without_listening(false);

        assert!(status.success(), "the server was stopped: {status:?}");
        assert!(matches!(endpoint, Ok(None)), "{endpoint:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dev_server_that_never_listens_is_stopped_when_the_endpoint_is_needed() {
        let (status, endpoint) = run_without_listening(true);

        assert!(!status.success(), "the server kept running: {status:?}");
        assert!(endpoint.is_err(), "{endpoint:?}");
    }

    #[test]
    fn endpoint_aware_shell_cleans_background_pipe_holders_after_the_shell_exits() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let started = std::time::Instant::now();
        // A background child that holds the shell's output pipes after the
        // shell exits, longer than the run may take. Starting processes on a
        // loaded Windows runner takes longer, so it has a longer allowance.
        let (command, allowance) = if cfg!(windows) {
            (
                "start /b ping -n 11 127.0.0.1 & exit 0",
                std::time::Duration::from_secs(4),
            )
        } else {
            ("sleep 2 & exit 0", std::time::Duration::from_millis(500))
        };

        let status = spawn_shell_with_endpoint(
            &ShellCommand {
                command,
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(true),
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Box::new(|_| {}),
            None,
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert!(status.success());
        assert!(
            elapsed < allowance,
            "background process retained endpoint output pipes for {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn endpoint_aware_shell_invokes_the_shutdown_boundary_before_child_cleanup() {
        if !crate::ports::identity_bound_process_termination_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let started_path = dir.path().join("started");
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let controller_stop = std::sync::Arc::clone(&stop_requested);
        let controller_started = started_path.clone();
        let controller = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while !controller_started.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(controller_started.exists(), "endpoint child did not start");
            controller_stop.store(true, std::sync::atomic::Ordering::Release);
        });
        let shutdown_boundary_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback_state = std::sync::Arc::clone(&shutdown_boundary_ran);

        let result = spawn_shell_with_endpoint(
            &ShellCommand {
                command: &format!("sleep 30 & touch '{}'; wait", started_path.display()),
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(true),
            stop_requested,
            Box::new(|_| {}),
            Some(Box::new(move || {
                callback_state.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            })),
        );
        controller.join().unwrap();

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(result.is_ok(), "endpoint runner failed: {result:?}");
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("could not safely terminate 1 descendant process")
        );
        assert!(
            shutdown_boundary_ran.load(std::sync::atomic::Ordering::Acquire),
            "child cleanup started without acknowledging the shutdown boundary"
        );
    }

    /// A server that exits as the session stops leaves the tunnel to
    /// acknowledge the stop before lpm ends what the server left running, as
    /// when lpm stops the server itself.
    #[test]
    fn a_dev_server_exiting_as_the_session_stops_lets_the_tunnel_stop_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_stop = std::sync::Arc::clone(&stop_requested);
        crate::execution::on_next_stop_check(move || {
            late_stop.store(true, std::sync::atomic::Ordering::Release);
        });
        let shutdown_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback_state = std::sync::Arc::clone(&shutdown_started);

        let status = spawn_shell_with_endpoint(
            &ShellCommand {
                command: "exit 3",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(false),
            stop_requested,
            Box::new(|_| {}),
            Some(Box::new(move || {
                callback_state.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            })),
        )
        .unwrap();

        assert_eq!(status.code(), Some(3));
        assert!(
            shutdown_started.load(std::sync::atomic::Ordering::Acquire),
            "the tunnel was left out of the stop"
        );
    }

    /// A stop that arrives once the server has exited on its own, while lpm
    /// cleans up after it, didn't end the server: its exit status is still
    /// what lpm reports when the cleanup then fails.
    #[test]
    fn a_stop_during_cleanup_keeps_the_exit_status_of_a_server_that_already_failed() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_stop = std::sync::Arc::clone(&stop_requested);
        on_next_owner_cleanup(move || {
            late_stop.store(true, std::sync::atomic::Ordering::Release);
            Err(LpmError::Dev(
                "injected verified owner cleanup failure".to_string(),
            ))
        });

        let mut result = None;
        let warnings = crate::orchestrator::warnings(|| {
            result = Some(spawn_shell_with_endpoint(
                &ShellCommand {
                    command: "exit 42",
                    cwd: dir.path(),
                    path: &path,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery::required(false),
                stop_requested,
                Box::new(|_| {}),
                None,
            ));
        });

        assert!(
            matches!(result, Some(Err(LpmError::ExitCode(42)))),
            "{result:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("injected verified owner cleanup failure")),
            "{warnings:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_script_in_a_network_folder_runs_there_instead_of_the_windows_directory() {
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("marker.txt"), b"here").unwrap();
        let Some(network) = lpm_common::test_network_path::through_network(local.path()) else {
            return;
        };
        let path = std::env::var("PATH").unwrap();

        let output = spawn_shell_capture(&ShellCommand {
            command: "type marker.txt",
            cwd: &network,
            path: &path,
            envs: &empty_envs(),
            remove_envs: &[],
        })
        .unwrap();

        assert!(
            output.status.success(),
            "{:?}: {} {}",
            output.status,
            output.stdout,
            output.stderr
        );
        assert_eq!(output.stdout.trim(), "here");
        assert!(!output.stderr.contains("UNC"), "{}", output.stderr);
    }

    /// Runs `command` as single-script `lpm dev` runs its dev server on
    /// Windows, while `console_interrupted` holds, with `stop_requested`, which
    /// is set once lpm checks for a stop behind the server's exit, if not
    /// before. Returns the server's status and whether the session's shutdown
    /// began.
    #[cfg(windows)]
    fn run_dev_server_through_a_console_stop(
        command: &str,
        dir: &std::path::Path,
        stop_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
        console_interrupted: impl Fn() -> bool + 'static,
    ) -> (ExitStatus, bool) {
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let late_stop = std::sync::Arc::clone(&stop_requested);
        crate::execution::on_next_stop_check(move || {
            late_stop.store(true, std::sync::atomic::Ordering::Release);
        });
        let shutdown_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback_state = std::sync::Arc::clone(&shutdown_started);

        let status = spawn_shell_with_endpoint_using(
            &ShellCommand {
                command,
                cwd: dir,
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(false),
            stop_requested,
            Box::new(|_| {}),
            Some(Box::new(move || {
                callback_state.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            })),
            DevServerStopping {
                terminate: crate::ports::terminate_child_process_tree,
                end_job: lpm_common::process_job::ProcessJob::end,
                console_interrupted: Box::new(console_interrupted),
            },
        )
        .unwrap();
        (
            status,
            shutdown_started.load(std::sync::atomic::Ordering::Acquire),
        )
    }

    #[cfg(windows)]
    fn stop_flag(set: bool) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(set))
    }

    /// Writes `worker.js`, which records that it started, then takes 300 ms
    /// to stop itself, as on a console Ctrl+C, recording that it did.
    #[cfg(windows)]
    fn write_worker(dir: &std::path::Path) {
        std::fs::write(
            dir.join("worker.js"),
            "const fs = require('fs');\n\
             fs.writeFileSync('started', '');\n\
             setTimeout(() => fs.writeFileSync('cleaned-up', ''), 300);\n",
        )
        .unwrap();
    }

    /// A command that starts `worker.js` in the background, sharing the
    /// console, waits until it has started and `then_ms` more, then `ends`.
    #[cfg(windows)]
    fn starting_a_worker(dir: &std::path::Path, then_ms: u32, ends: &str) -> String {
        write_worker(dir);
        format!(
            "start /b node worker.js & node -e \"const fs = require('fs'); \
             const poll = setInterval(() => {{ if (fs.existsSync('started')) {{ \
             clearInterval(poll); setTimeout(() => {{}}, {then_ms}); }} }}, 10)\" & {ends}"
        )
    }

    /// A command that starts `worker.js`, then exits as a console Ctrl+C
    /// ends a process.
    #[cfg(windows)]
    fn starting_a_worker_then_ended_by_the_console(dir: &std::path::Path) -> String {
        starting_a_worker(
            dir,
            0,
            &format!("exit {}", crate::execution::STATUS_CONTROL_C_EXIT as i32),
        )
    }

    /// The dev server shares lpm's console, so the Ctrl+C that stops the
    /// session can end it before lpm's handler, which Windows runs on a
    /// thread of its own, has recorded the stop.
    #[cfg(windows)]
    #[test]
    fn a_dev_server_the_console_interrupt_ended_first_still_begins_the_shutdown() {
        let dir = tempfile::tempdir().unwrap();

        let (status, shutdown_started) = run_dev_server_through_a_console_stop(
            &format!("exit {}", crate::execution::STATUS_CONTROL_C_EXIT as i32),
            dir.path(),
            stop_flag(false),
            || false,
        );

        assert_eq!(
            status.code(),
            Some(crate::execution::STATUS_CONTROL_C_EXIT as i32)
        );
        assert!(shutdown_started, "the session's shutdown did not begin");
    }

    /// What the dev server started, such as the server behind `npm run dev`,
    /// got the console event too, and may still be cleaning up after the
    /// server itself has exited.
    #[cfg(windows)]
    #[test]
    fn what_a_dev_server_started_finishes_stopping_after_the_server_exits_on_a_console_stop() {
        let dir = tempfile::tempdir().unwrap();
        let command = starting_a_worker_then_ended_by_the_console(dir.path());

        let (_, shutdown_started) =
            run_dev_server_through_a_console_stop(&command, dir.path(), stop_flag(false), || true);

        assert!(shutdown_started);
        assert!(
            dir.path().join("cleaned-up").exists(),
            "lpm ended the worker before it had stopped itself"
        );
    }

    /// The server is still running when the stop begins, and exits before
    /// what it started has stopped itself.
    #[cfg(windows)]
    #[test]
    fn a_running_dev_server_s_processes_stop_themselves_on_a_console_stop() {
        let dir = tempfile::tempdir().unwrap();
        let command = starting_a_worker(dir.path(), 200, "exit 0");
        let stop_requested = stop_flag(false);
        let controller_stop = std::sync::Arc::clone(&stop_requested);
        let started = dir.path().join("started");
        let controller = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !started.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the worker never started"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            controller_stop.store(true, std::sync::atomic::Ordering::Release);
        });

        run_dev_server_through_a_console_stop(&command, dir.path(), stop_requested, || true);
        controller.join().unwrap();

        assert!(
            dir.path().join("cleaned-up").exists(),
            "lpm ended the worker before it had stopped itself"
        );
    }

    /// A stop lpm began itself reached none of the dev server's processes,
    /// so lpm ends them at once.
    #[cfg(windows)]
    #[test]
    fn a_dev_server_lpm_stops_itself_is_ended_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let command = starting_a_worker_then_ended_by_the_console(dir.path());

        run_dev_server_through_a_console_stop(&command, dir.path(), stop_flag(true), || false);
        std::thread::sleep(std::time::Duration::from_secs(1));

        assert!(
            !dir.path().join("cleaned-up").exists(),
            "lpm waited for a dev server no console event had reached"
        );
    }

    /// Once the Job is ended, every process in it was, so a walk of the
    /// tree could end nothing more, even where some are still exiting, and
    /// ending the Job again would only wait for them once more.
    #[cfg(windows)]
    #[test]
    fn a_dev_server_whose_ended_job_is_still_exiting_is_neither_walked_nor_ended_again() {
        static JOB_ENDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn end_leaving_processes_exiting(
            job: &lpm_common::process_job::ProcessJob,
            timeout: std::time::Duration,
        ) -> std::io::Result<bool> {
            JOB_ENDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            job.end(timeout)?;
            Ok(false)
        }
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let walked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let walk_record = std::sync::Arc::clone(&walked);

        let result = spawn_shell_with_endpoint_using(
            &ShellCommand {
                command: "ping -n 30 127.0.0.1 >nul",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(false),
            stop_flag(true),
            Box::new(|_| {}),
            None,
            DevServerStopping {
                terminate: move |child: &mut std::process::Child| {
                    walk_record.store(true, std::sync::atomic::Ordering::SeqCst);
                    crate::ports::terminate_child_process_tree(child)
                },
                end_job: end_leaving_processes_exiting,
                console_interrupted: Box::new(|| false),
            },
        );

        result.unwrap();
        assert!(
            !walked.load(std::sync::atomic::Ordering::SeqCst),
            "lpm walked the tree of a server whose Job it had ended"
        );
        assert_eq!(JOB_ENDS.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The window closing during the grace period an interrupt began ends
    /// it: Windows allows lpm only a few seconds after a close.
    #[cfg(windows)]
    #[test]
    fn a_closing_window_cuts_the_dev_server_s_grace_period_short() {
        let dir = tempfile::tempdir().unwrap();
        let started = std::time::Instant::now();
        let closed_at = started + std::time::Duration::from_millis(200);

        run_dev_server_through_a_console_stop(
            "ping -n 30 127.0.0.1 >nul",
            dir.path(),
            stop_flag(true),
            move || std::time::Instant::now() < closed_at,
        );

        assert!(
            started.elapsed() < std::time::Duration::from_millis(1500),
            "the grace period ran on after the window closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn endpoint_aware_shell_keeps_the_process_tree_failure_and_names_the_shutdown_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let started_path = dir.path().join("started");
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let controller_stop = std::sync::Arc::clone(&stop_requested);
        let controller_started = started_path.clone();
        let controller = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while !controller_started.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(controller_started.exists(), "endpoint child did not start");
            controller_stop.store(true, std::sync::atomic::Ordering::Release);
        });

        let error = spawn_shell_with_endpoint_using(
            &ShellCommand {
                command: &format!(
                    "touch '{}'; while :; do sleep 1; done",
                    started_path.display()
                ),
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(true),
            stop_requested,
            Box::new(|_| {}),
            Some(Box::new(|| {
                Err(LpmError::Tunnel(
                    "injected shutdown boundary failure".to_string(),
                ))
            })),
            DevServerStopping {
                terminate: |child: &mut std::process::Child| {
                    let _ = crate::ports::terminate_child_process_tree(child);
                    Err(std::io::Error::other(
                        "injected endpoint process-tree termination failure",
                    ))
                },
            },
        )
        .unwrap_err();
        controller.join().unwrap();

        assert!(
            matches!(&error, LpmError::Script(message)
                if message.contains("injected endpoint process-tree termination failure")
                    && message.contains("shutdown boundary also failed")
                    && message.contains("injected shutdown boundary failure")),
            "got {error:?}"
        );
    }

    #[test]
    fn output_readers_that_reach_the_end_of_the_output_are_joined() {
        let readers = [
            std::thread::spawn(|| {}),
            std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_millis(20))),
        ];

        assert!(join_output_readers(
            readers,
            std::time::Instant::now() + std::time::Duration::from_secs(5)
        ));
    }

    #[test]
    fn an_output_reader_still_waiting_at_the_deadline_is_left_to_finish_on_its_own() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let readers = [
            std::thread::spawn(|| {}),
            std::thread::spawn(move || {
                let _ = released.recv();
            }),
        ];
        let started = std::time::Instant::now();

        let all_finished =
            join_output_readers(readers, started + std::time::Duration::from_millis(100));
        let waited = started.elapsed();
        release.send(()).unwrap();

        assert!(!all_finished);
        assert!(
            waited < std::time::Duration::from_secs(5),
            "waited {waited:?} for a reader past its deadline"
        );
    }

    /// A process the dev server started can leave the server's session and
    /// outlive it, out of reach of its process group and of the walk of its
    /// tree, still holding its output open.
    #[cfg(unix)]
    #[test]
    fn a_process_holding_the_dev_server_s_output_after_it_exits_does_not_hold_up_the_stop() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("leave-a-holder.js"),
            "const { spawn } = require('child_process');\n\
             const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 40000)'], \
             { detached: true, stdio: 'inherit' });\n\
             require('fs').writeFileSync('holder.pid', String(holder.pid));\n\
             holder.unref();\n",
        )
        .unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let holder_pid = dir.path().join("holder.pid");
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let controller_stop = std::sync::Arc::clone(&stop_requested);
        // Once the script that started the holder has exited, the holder is
        // no longer in the server's tree, so only the stop's deadline ends
        // the wait for it.
        let left = dir.path().join("left");
        let controller = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !left.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            controller_stop.store(true, std::sync::atomic::Ordering::Release);
            left.exists().then(std::time::Instant::now)
        });

        let result = spawn_shell_with_endpoint_using(
            &ShellCommand {
                command: "node leave-a-holder.js && touch left; while :; do sleep 1; done",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(false),
            stop_requested,
            Box::new(|_| {}),
            None,
            DevServerStopping {
                terminate: crate::ports::terminate_child_process_tree,
            },
        );
        let stopped_at = controller.join().unwrap();
        if let Some(pid) = std::fs::read_to_string(&holder_pid)
            .ok()
            .and_then(|pid| pid.trim().parse::<libc::pid_t>().ok())
        {
            // SAFETY: the PID is the holder this test started, which runs for
            // seconds after the stop; SIGKILL dereferences no memory.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }

        let stop_took = stopped_at.expect("the holder was never left").elapsed();
        result.unwrap();
        assert!(
            stop_took < std::time::Duration::from_secs(20),
            "the stop waited {stop_took:?} for a process holding the server's output"
        );
    }

    #[cfg(unix)]
    #[test]
    fn endpoint_aware_shell_preserves_verified_owner_cleanup_failures() {
        let status = Command::new("true").status().unwrap();

        let error = compose_shell_and_shutdown_result(
            Ok(status),
            false,
            Ok(()),
            Err(LpmError::Dev(
                "injected verified owner cleanup failure".to_string(),
            )),
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("injected verified owner cleanup failure")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failing_dev_script_keeps_its_exit_status_when_owner_cleanup_also_fails() {
        let status = Command::new("sh").args(["-c", "exit 42"]).status().unwrap();

        let mut result = None;
        let warnings = crate::orchestrator::warnings(|| {
            result = Some(compose_shell_and_shutdown_result(
                Ok(status),
                false,
                Ok(()),
                Err(LpmError::Dev(
                    "injected verified owner cleanup failure".to_string(),
                )),
            ));
        });

        assert!(
            matches!(result, Some(Err(LpmError::ExitCode(42)))),
            "{result:?}"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("injected verified owner cleanup failure"),
            "{warnings:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_dev_script_reports_the_owner_cleanup_failure_instead_of_its_stop_status() {
        let status = Command::new("sh")
            .args(["-c", "kill -TERM $$"])
            .status()
            .unwrap();

        let error = compose_shell_and_shutdown_result(
            Ok(status),
            true,
            Ok(()),
            Err(LpmError::Dev(
                "injected verified owner cleanup failure".to_string(),
            )),
        )
        .unwrap_err();

        assert!(
            matches!(&error, LpmError::Dev(message) if message.contains("injected verified owner cleanup failure")),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verified_out_of_tree_owner_cleanup_failure_is_returned() {
        let mut owner_process = Command::new("sleep").arg("30").spawn().unwrap();
        let owner_pid = owner_process.id();
        let endpoint = DevEndpoint {
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3_000),
            service: None,
            owner_pid: Some(owner_pid),
            owner_identity: crate::ports::process_identity_for_pid(owner_pid),
        };

        let error = cleanup_verified_endpoint_owner_with(
            Some(&endpoint),
            owner_pid.saturating_add(1),
            |_, _, _| Err("atomic signalling unavailable".to_string()),
        )
        .unwrap_err();
        let _ = owner_process.kill();
        let _ = owner_process.wait();

        assert!(error.to_string().contains("atomic signalling unavailable"));
    }

    #[test]
    fn verified_out_of_tree_owner_without_identity_fails_closed() {
        let endpoint = DevEndpoint {
            target: lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3_000),
            service: None,
            owner_pid: Some(42),
            owner_identity: None,
        };

        let error = cleanup_verified_endpoint_owner_with(Some(&endpoint), 41, |_, _, _| {
            panic!("cleanup ran without a captured process identity")
        })
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("process identity is unavailable")
        );
    }

    #[test]
    fn endpoint_candidate_hints_are_dropped_when_the_queue_is_full() {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        publish_endpoint_candidates("http://localhost:3000", &sender);
        let started = std::time::Instant::now();

        publish_endpoint_candidates("http://localhost:3001", &sender);

        assert!(started.elapsed() < std::time::Duration::from_millis(50));
        assert_eq!(receiver.try_iter().count(), 1);
    }

    /// Each `spawn_shell` invocation strips credentials and hijack hooks under
    /// the default StrictScrub policy unless project-command dispatch opts into
    /// `ProjectCommand`.
    #[cfg(unix)]
    #[test]
    fn spawn_shell_strips_inherited_credential_and_hijack_env() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();
        let app_secret_name = format!("TEST_{}_SECRET", std::process::id());
        unsafe {
            std::env::set_var("LD_PRELOAD", "/dev/null/evil.so");
            std::env::set_var("NODE_OPTIONS", "--max-old-space-size=4096");
            std::env::set_var("LPM_TOKEN", "secret-token-value");
            std::env::set_var("CI_JOB_TOKEN", "ci-secret-token-value");
            std::env::set_var(&app_secret_name, "app-secret");
            std::env::set_var("LPM_NONSCRUB_SENTINEL", "kept");
        }

        let cmd = format!(
            r#"echo "LP=${{LD_PRELOAD-unset}} NO=${{NODE_OPTIONS-unset}} TK=${{LPM_TOKEN-unset}} CI=${{CI_JOB_TOKEN-unset}} SE=${{{app_secret_name}-unset}} S=${{LPM_NONSCRUB_SENTINEL-unset}}""#
        );
        let result = spawn_shell_capture(&ShellCommand {
            command: &cmd,
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        });

        unsafe {
            std::env::remove_var("LD_PRELOAD");
            std::env::remove_var("NODE_OPTIONS");
            std::env::remove_var("LPM_TOKEN");
            std::env::remove_var("CI_JOB_TOKEN");
            std::env::remove_var(&app_secret_name);
            std::env::remove_var("LPM_NONSCRUB_SENTINEL");
        }

        let result = result.expect("spawn_shell_capture failed");
        assert!(result.status.success());
        assert!(
            result.stdout.contains("LP=unset"),
            "LD_PRELOAD must NOT reach the child: {}",
            result.stdout
        );
        assert!(
            result.stdout.contains("NO=unset"),
            "NODE_OPTIONS must NOT reach the child under default StrictScrub: {}",
            result.stdout
        );
        assert!(
            result.stdout.contains("TK=unset"),
            "LPM_TOKEN must NOT reach the child: {}",
            result.stdout
        );
        assert!(
            result.stdout.contains("CI=unset"),
            "CI_JOB_TOKEN must NOT reach the child: {}",
            result.stdout
        );
        assert!(
            result.stdout.contains("SE=unset"),
            "app *_SECRET var must NOT reach the child under default StrictScrub: {}",
            result.stdout
        );
        assert!(
            result.stdout.contains("S=kept"),
            "non-scrubbed sentinel must pass through: {}",
            result.stdout
        );
    }

    /// A value passed via the explicit `envs` map MUST still
    /// reach the child even if its name overlaps with a stripped
    /// pattern — the strip targets *inherited* env, not project-
    /// supplied values.
    #[cfg(unix)]
    #[test]
    fn spawn_shell_honors_project_env_even_for_stripped_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let mut envs = HashMap::new();
        envs.insert("NODE_OPTIONS".into(), "--require=./project-allowed".into());

        let result = spawn_shell_capture(&ShellCommand {
            command: r#"echo "NO=${NODE_OPTIONS-unset}""#,
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();

        assert!(result.status.success());
        assert!(
            result.stdout.contains("NO=--require=./project-allowed"),
            "project-supplied envs map must overwrite the scrub: {}",
            result.stdout
        );
    }

    #[cfg(unix)]
    #[test]
    fn inherited_child_env_with_project_command_keeps_user_node_options_and_strips_lpm_ts_loader() {
        const SUB_CHILD: &str = "LPM_TEST_SHELL_SELECTIVE_NODE_OPTIONS";
        if std::env::var_os(SUB_CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "shell::tests::inherited_child_env_with_project_command_keeps_user_node_options_and_strips_lpm_ts_loader",
                    "--nocapture",
                ])
                .env(SUB_CHILD, "1")
                .env("LPM_TS_RUNTIME_TRACE", "1")
                .env(
                    "NODE_OPTIONS",
                    r#"--max-old-space-size=1234 --disable-warning=ExperimentalWarning --require="/cache/lpm-ts-runtime-loader.cjs""#,
                )
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let inherited = inherited_child_env_with_policy(ChildEnvPolicy::ProjectCommand);
        assert_eq!(
            inherited
                .get(std::ffi::OsStr::new("NODE_OPTIONS"))
                .and_then(|v| v.to_str()),
            Some("--max-old-space-size=1234")
        );
        assert!(
            !inherited.contains_key(std::ffi::OsStr::new("LPM_TS_RUNTIME_TRACE")),
            "LPM_TS_RUNTIME_TRACE must be stripped from inherited env"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_exec_bypasses_shell_preserves_argv0_and_stops_on_shebangless_shadow() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let fallback_bin_dir = dir.path().join("fallback-bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&fallback_bin_dir).unwrap();

        let shebang_tool = bin_dir.join("simple-tool");
        std::fs::write(&shebang_tool, "#!/bin/sh\nprintf '%s|' \"$@\"\n").unwrap();
        std::fs::set_permissions(&shebang_tool, std::fs::Permissions::from_mode(0o755)).unwrap();

        let shebangless_tool = bin_dir.join("shadowed-tool");
        std::fs::write(&shebangless_tool, "printf 'ran-first-via-shell'\n").unwrap();
        std::fs::set_permissions(&shebangless_tool, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let later_shebang_tool = fallback_bin_dir.join("shadowed-tool");
        std::fs::write(
            &later_shebang_tool,
            "#!/bin/sh\nprintf 'ran-later-direct'\n",
        )
        .unwrap();
        std::fs::set_permissions(&later_shebang_tool, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let crlf_tool = bin_dir.join("crlf-tool");
        std::fs::write(&crlf_tool, "#!/bin/sh\r\nprintf 'crlf'\n").unwrap();
        std::fs::set_permissions(&crlf_tool, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bad_interp_tool = bin_dir.join("bad-interp");
        std::fs::write(&bad_interp_tool, "#!/nonexistent/lpm-interp-xyz\n").unwrap();
        std::fs::set_permissions(&bad_interp_tool, std::fs::Permissions::from_mode(0o755)).unwrap();

        let path = format!(
            "{}:{}:{}",
            bin_dir.display(),
            fallback_bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let envs = HashMap::new();

        let direct = prepare_shell_command(&ShellCommand {
            command: "simple-tool alpha beta",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();
        assert_eq!(
            direct.command.get_program(),
            std::path::absolute(&shebang_tool).unwrap().as_os_str()
        );
        assert_eq!(
            direct.arg0.as_deref(),
            Some(std::ffi::OsStr::new("simple-tool"))
        );
        let captured = spawn_shell_capture(&ShellCommand {
            command: "simple-tool alpha beta",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();
        assert!(captured.status.success());
        assert_eq!(captured.stdout.trim(), "alpha|beta|");

        let extra_args = vec!["a b".into(), "$HOME".into(), "it's".into()];
        let mut with_extra = prepare_shell_command_with_extra_args(
            &ShellCommand {
                command: "simple-tool",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            "simple-tool",
            &extra_args,
        )
        .unwrap();
        assert_eq!(
            with_extra.command.get_program(),
            std::path::absolute(&shebang_tool).unwrap().as_os_str()
        );
        let extra_out = with_extra.command.output().unwrap();
        assert!(extra_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&extra_out.stdout).trim(),
            "a b|$HOME|it's|"
        );

        let shadowed = prepare_shell_command(&ShellCommand {
            command: "shadowed-tool",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();
        assert_ne!(
            shadowed.command.get_program(),
            std::path::absolute(&later_shebang_tool)
                .unwrap()
                .as_os_str()
        );
        let captured_shadowed = spawn_shell_capture(&ShellCommand {
            command: "shadowed-tool",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();
        assert!(captured_shadowed.status.success());
        assert_eq!(captured_shadowed.stdout.trim(), "ran-first-via-shell");

        for shell_only in [
            "echo hi",
            "pushd /tmp",
            "FOO=bar simple-tool",
            "simple-tool a && simple-tool b",
            "simple-tool '$HOME'",
            "crlf-tool",
            "bad-interp",
            "definitely-missing-binary-xyz",
        ] {
            assert!(
                try_prepare_direct_command(shell_only, &[], dir.path(), &path, &envs, &[])
                    .is_none(),
                "{shell_only:?} should not bypass system shell"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_direct_exec_allows_exe_and_falls_back_for_cmd_builtins_and_crlf_args() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe_path = bin_dir.join("tool.exe");
        let cmd_path = bin_dir.join("shim.cmd");
        std::fs::write(&exe_path, b"MZ").unwrap();
        std::fs::write(&cmd_path, b"@echo hi\r\n").unwrap();

        let path = bin_dir.to_string_lossy().into_owned();
        let envs = HashMap::new();

        let direct = try_prepare_direct_command("tool arg1", &[], dir.path(), &path, &envs, &[])
            .expect("native .exe should use direct exec");
        assert!(
            direct
                .command
                .get_program()
                .to_string_lossy()
                .eq_ignore_ascii_case(&std::path::absolute(&exe_path).unwrap().to_string_lossy()),
            "unexpected resolved program: {:?}",
            direct.command.get_program()
        );

        assert!(
            try_prepare_direct_command("shim arg1", &[], dir.path(), &path, &envs, &[]).is_none()
        );
        assert!(
            try_prepare_direct_command(
                "tool",
                &["line1\nline2".into()],
                dir.path(),
                &path,
                &envs,
                &[]
            )
            .is_none()
        );
        assert!(parse_simple_command("echo.exe hi").is_none());
        assert!(parse_simple_command("cd..").is_none());
        assert!(parse_simple_command("echo+hi").is_none());
    }

    #[test]
    fn case_insensitive_shell_strips_inherited_npm_keys_for_uppercased_lifecycle_event() {
        const KEY: &str = "NPM_PACKAGE_CONFIG_LPM_SHELL_UPPERCASE_LIFECYCLE_TEST";
        struct EnvGuard(&'static str);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
                unsafe { std::env::remove_var(self.0) };
            }
        }
        // SAFETY: `KEY` is unique to this test and nothing else reads or writes it.
        unsafe { std::env::set_var(KEY, "from-outer-package") };
        let _guard = EnvGuard(KEY);

        let envs = HashMap::from([("NPM_LIFECYCLE_EVENT".to_string(), "build".to_string())]);
        let mut insensitive_cmd = Command::new("echo");
        strip_inherited_npm_managed_vars(&mut insensitive_cmd, &envs, true);
        assert!(
            insensitive_cmd
                .get_envs()
                .any(|(k, v)| k == std::ffi::OsStr::new(KEY) && v.is_none()),
            "case-insensitive env stripping must remove inherited managed npm keys when NPM_LIFECYCLE_EVENT is set"
        );

        let mut sensitive_cmd = Command::new("echo");
        strip_inherited_npm_managed_vars(&mut sensitive_cmd, &envs, false);
        assert!(
            !sensitive_cmd
                .get_envs()
                .any(|(k, _)| k == std::ffi::OsStr::new(KEY)),
            "case-sensitive env stripping should not trigger on uppercased NPM_LIFECYCLE_EVENT"
        );
    }

    #[test]
    fn live_and_prefixed_task_output_preserve_tabs_and_safe_sgr_while_stripping_unsafe_controls() {
        let input = "\x1b[31mred\x1b[0m a\tb\x1b]0;title\x07\x1b[2J";
        let live_colored = sanitize_live_task_line(input, true);
        assert_eq!(live_colored, "\x1b[31mred\x1b[0m a\tb");

        let live_plain = sanitize_live_task_line(input, false);
        assert_eq!(live_plain, "red a\tb");

        let cr_line = sanitize_live_task_line("progress 1\rprogress 2", true);
        assert_eq!(cr_line, "progress 1?progress 2");

        let unclosed_live = sanitize_live_task_line("\x1b[31munclosed", true);
        assert_eq!(unclosed_live, "\x1b[31munclosed\x1b[0m");

        let prefixed_colored = sanitize_prefixed_task_line("\x1b[32mgreen a\tb", true);
        assert_eq!(prefixed_colored, "\x1b[32mgreen a\tb\x1b[0m");

        let prefixed_hostile = sanitize_prefixed_task_line(
            "safe\x1b]52;c;AAAA\x07end\u{0090}hidden\u{009c}\x08\rrewritten",
            true,
        );
        assert_eq!(prefixed_hostile, "safeend??rewritten");
    }
}
