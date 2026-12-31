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

thread_local! {
    static SCOPED_RESOLVED_NODE_PATH: std::cell::RefCell<Option<crate::bin_path::ResolvedChildNodePath>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII guard scoping a pre-resolved `NODE_PATH` (with lossless `OsString`
/// support and outer-injection tracking) onto `configure_command_env` for the
/// current thread's script phases (`pre<script>`, `<script>`, `post<script>`).
pub(crate) struct ScopedResolvedNodePath {
    previous: Option<crate::bin_path::ResolvedChildNodePath>,
}

impl Drop for ScopedResolvedNodePath {
    fn drop(&mut self) {
        let prev = self.previous.take();
        SCOPED_RESOLVED_NODE_PATH.with(|cell| {
            *cell.borrow_mut() = prev;
        });
    }
}

pub(crate) fn scope_resolved_node_path(
    resolved: crate::bin_path::ResolvedChildNodePath,
) -> ScopedResolvedNodePath {
    let previous = SCOPED_RESOLVED_NODE_PATH.with(|cell| cell.borrow_mut().replace(resolved));
    ScopedResolvedNodePath { previous }
}

fn current_resolved_node_path() -> Option<crate::bin_path::ResolvedChildNodePath> {
    SCOPED_RESOLVED_NODE_PATH.with(|cell| cell.borrow().clone())
}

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

/// Restores all three process-global inherited-env policy flags on drop.
pub struct ScopedStrictScrubEnv {
    prev_strict: bool,
    prev_explicit: bool,
    prev_configured: bool,
}

impl Drop for ScopedStrictScrubEnv {
    fn drop(&mut self) {
        STRICT_SCRUB_ENV.store(self.prev_strict, Ordering::Relaxed);
        EXPLICIT_SCRUB_ENV_FLAG.store(self.prev_explicit, Ordering::Relaxed);
        PROJECT_COMMAND_ENV_CONFIGURED.store(self.prev_configured, Ordering::Relaxed);
    }
}

/// Temporarily override strict inherited-env scrubbing and restore the exact
/// prior policy state (including unconfigured default strict scrubbing) on drop.
pub fn scope_strict_scrub_env(strict: bool) -> ScopedStrictScrubEnv {
    let guard = ScopedStrictScrubEnv {
        prev_strict: STRICT_SCRUB_ENV.load(Ordering::Relaxed),
        prev_explicit: EXPLICIT_SCRUB_ENV_FLAG.load(Ordering::Relaxed),
        prev_configured: PROJECT_COMMAND_ENV_CONFIGURED.load(Ordering::Relaxed),
    };
    set_strict_scrub_env(strict);
    guard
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
    let outer_injected_node_path =
        std::env::var_os(crate::bin_path::LPM_INTERNAL_INJECTED_NODE_PATH_ENV);
    std::env::vars_os()
        .filter_map(|(key, value)| {
            if lpm_common::child_env::inherited_env_key_is_stripped_with_policy(&key, policy) {
                return None;
            }
            if outer_injected_node_path.is_some()
                && ((cfg!(windows) && key.as_encoded_bytes().eq_ignore_ascii_case(b"NODE_PATH"))
                    || (!cfg!(windows) && key.as_encoded_bytes() == b"NODE_PATH"))
            {
                let (stripped, _) = crate::bin_path::strip_outer_injected_node_path(
                    Some(&value),
                    outer_injected_node_path.as_deref(),
                );
                return stripped.map(|cleaned| (key, cleaned));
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

#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(all(unix, not(target_os = "macos")))]
static TERMINAL_SIGINT_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(unix)]
static DIRECTED_SIGINT_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(target_os = "macos")]
static MACOS_SIGINT_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(target_os = "macos")]
static LAST_SIGINT_SENDER_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopSignalPlan {
    #[cfg(not(target_os = "macos"))]
    AlreadyDelivered,
    #[cfg(target_os = "macos")]
    AlreadyDeliveredWithLateFallback(libc::c_int),
    ForwardNow(libc::c_int),
}

#[cfg(unix)]
pub(crate) fn register_stop_signals(
    stop_requested: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<StopSignalRegistrations, LpmError> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    // The server may run in its own process group, so a closed terminal's
    // SIGHUP reaches only LPM CLI, which must stop the server rather than exit.
    let mut registrations = StopSignalRegistrations {
        registrations: Vec::with_capacity(4),
        _handled: lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
            lpm_common::termination::Signal::HangUp,
            lpm_common::termination::Signal::Quit,
        ]),
    };

    // Register SIGINT with `SA_SIGINFO` directly via `signal_hook_registry`
    // so terminal Ctrl+C can be distinguished from process-directed `kill -INT`.
    {
        let stop_requested = std::sync::Arc::clone(stop_requested);
        // SAFETY: the action only updates lock-free atomics and reads `siginfo_t`
        // fields (`si_code`, `si_pid`, or `si_pid()` on non-Linux/non-macOS Unix).
        let registration = unsafe {
            signal_hook_registry::register_sigaction(SIGINT, move |info: &libc::siginfo_t| {
                lpm_common::termination::hold_for_shutdown();
                #[cfg(target_os = "linux")]
                {
                    if info.si_code == libc::SI_KERNEL {
                        TERMINAL_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    } else {
                        DIRECTED_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if info.si_code == 0 {
                        LAST_SIGINT_SENDER_PID
                            .store(info.si_pid, std::sync::atomic::Ordering::SeqCst);
                        MACOS_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    } else {
                        DIRECTED_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    if info.si_pid() <= 0 {
                        TERMINAL_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    } else {
                        DIRECTED_SIGINT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                stop_requested.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        }
        .map_err(|error| LpmError::Dev(format!("failed to install dev SIGINT handler: {error}")))?;
        registrations.registrations.push(registration);
    }

    for signal in [SIGTERM, SIGHUP, SIGQUIT] {
        let stop_requested = std::sync::Arc::clone(stop_requested);
        // The server stops, and lpm then releases what the session holds: a
        // later signal mustn't cut that short once these handlers are gone.
        // SAFETY: the action only updates lock-free atomics.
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
            terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
            #[cfg(unix)]
            grace_timeout: DEV_SERVER_STOP_GRACE,
            #[cfg(windows)]
            end_job: lpm_common::process_job::ProcessJob::end,
            #[cfg(windows)]
            console_interrupted: Box::new(crate::execution::console_interrupted),
        },
    )
}

/// How lpm stops the dev server's processes, which tests replace.
struct DevServerStopping<T> {
    /// Optional test override for ending the server's process tree; `None` uses
    /// shared-pgrp termination in foreground-TTY mode and `terminate_child_process_tree`
    /// otherwise.
    terminate: Option<T>,
    #[cfg(unix)]
    grace_timeout: std::time::Duration,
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

fn should_inherit_endpoint_tty_stdin(
    stdin_is_foreground_tty: bool,
    masking_active: bool,
    dashboard_active: bool,
) -> bool {
    stdin_is_foreground_tty && !masking_active && !dashboard_active
}

#[cfg(unix)]
fn is_foreground_tty(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `isatty`, `tcgetpgrp`, and `getpgrp` take a raw descriptor / no pointer arguments.
    unsafe {
        if libc::isatty(fd) != 1 {
            return false;
        }
        let fg = libc::tcgetpgrp(fd);
        let own = libc::getpgrp();
        fg > 0 && fg == own
    }
}

#[cfg(unix)]
fn with_sigttou_blocked<T>(f: impl FnOnce() -> T) -> T {
    let mut block_set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    let mut prev_set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `sigemptyset`, `sigaddset`, and `pthread_sigmask` operate on valid stack `sigset_t`s.
    let masked = unsafe {
        if libc::sigemptyset(block_set.as_mut_ptr()) == 0
            && libc::sigaddset(block_set.as_mut_ptr(), libc::SIGTTOU) == 0
        {
            libc::pthread_sigmask(libc::SIG_BLOCK, block_set.as_ptr(), prev_set.as_mut_ptr()) == 0
        } else {
            false
        }
    };
    let result = f();
    if masked {
        // SAFETY: `prev_set` was initialized by the successful `pthread_sigmask` call above.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, prev_set.as_ptr(), std::ptr::null_mut());
        }
    }
    result
}

#[cfg(unix)]
struct StdinTermiosGuard {
    fd: std::os::fd::RawFd,
    own_pgrp: libc::pid_t,
    saved_termios: libc::termios,
}

#[cfg(unix)]
impl StdinTermiosGuard {
    fn save_if(fd: std::os::fd::RawFd, enabled: bool) -> Option<Self> {
        if !enabled {
            return None;
        }
        // SAFETY: `getpgrp` has no preconditions.
        let own_pgrp = unsafe { libc::getpgrp() };
        if own_pgrp <= 0 {
            return None;
        }
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is a valid terminal descriptor and `termios` is writable stack storage.
        if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } == 0 {
            // SAFETY: `tcgetattr` succeeded and initialized `termios`.
            let saved_termios = unsafe { termios.assume_init() };
            Some(Self {
                fd,
                own_pgrp,
                saved_termios,
            })
        } else {
            None
        }
    }
}

#[cfg(unix)]
impl Drop for StdinTermiosGuard {
    fn drop(&mut self) {
        with_sigttou_blocked(|| {
            // SAFETY: `tcgetpgrp` and `tcsetattr` operate on `self.fd` with
            // `SIGTTOU` blocked so dropping from a background group never stops the process.
            unsafe {
                if libc::tcgetpgrp(self.fd) == self.own_pgrp {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved_termios);
                }
            }
        });
    }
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
    #[cfg(unix)]
    let initial_sigint_counts = SigintCounters::snapshot();
    #[cfg(any(unix, windows))]
    let _stop_signal_registrations = register_stop_signals(&stop_requested)?;
    let mut command = prepare_shell_command(cmd)?.command;
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.env(crate::passive_session::LPM_NO_SESSION_ENV, "1");

    let inherit_tty_stdin = {
        #[cfg(unix)]
        let stdin_fg_tty = is_foreground_tty(libc::STDIN_FILENO);
        #[cfg(not(unix))]
        let stdin_fg_tty = {
            use std::io::IsTerminal as _;
            std::io::stdin().is_terminal()
        };
        should_inherit_endpoint_tty_stdin(
            stdin_fg_tty,
            lpm_common::secret_mask::has_active_patterns(),
            crate::orchestrator::dashboard_owns_terminal(),
        )
    };
    #[cfg(unix)]
    let _stdin_termios_guard = StdinTermiosGuard::save_if(libc::STDIN_FILENO, inherit_tty_stdin);
    #[cfg(unix)]
    let own_process_group = !inherit_tty_stdin;
    if inherit_tty_stdin {
        // Keep interactive foreground-TTY servers in LPM's foreground process
        // group so Ctrl+Z, stty tostop, and terminal Ctrl+C behave natively.
        crate::child_io::configure_inherited_stdin_for_piped_child(&mut command);
    } else {
        let _ = crate::child_io::configure_null_stdin_child_hardening(&mut command, true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(lpm_common::process_job::SUSPENDED);
    }

    let _directory = reach_directory_through_drive(&mut command)?;
    #[cfg(unix)]
    let mut shared_pgrp_baseline = if !own_process_group {
        let dev_run_id = format!("{:032x}", rand::random::<u128>());
        command.env(crate::ports::LPM_DEV_RUN_ID_ENV, &dev_run_id);
        crate::ports::SharedPgrpBaseline::capture_current(&dev_run_id)
    } else {
        None
    };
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
    #[cfg(unix)]
    let root_identity = (!own_process_group)
        .then(|| crate::ports::process_identity_for_pid(root_pid))
        .flatten();
    #[cfg(unix)]
    let root_unique_id = root_identity
        .as_ref()
        .and_then(crate::ports::root_unique_id_from_identity);
    #[cfg(unix)]
    let (stdout_pipe_open, stderr_pipe_open) = if let Some(baseline) = shared_pgrp_baseline.as_mut()
    {
        use std::os::fd::AsRawFd as _;
        let stdout_open = child
            .stdout
            .as_ref()
            .and_then(|stdout| baseline.record_child_pipe_read_fd(stdout.as_raw_fd()));
        let stderr_open = child
            .stderr
            .as_ref()
            .and_then(|stderr| baseline.record_child_pipe_read_fd(stderr.as_raw_fd()));
        (stdout_open, stderr_open)
    } else {
        (None, None)
    };
    #[cfg(not(unix))]
    let (stdout_pipe_open, stderr_pipe_open) = (None, None);
    let child_exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (candidate_tx, candidate_rx) =
        std::sync::mpsc::sync_channel(MAX_PENDING_ENDPOINT_CANDIDATES);
    let stdout_handle = spawn_endpoint_output_reader(
        child.stdout.take(),
        false,
        candidate_tx.clone(),
        stdout_pipe_open,
    );
    let stderr_handle =
        spawn_endpoint_output_reader(child.stderr.take(), true, candidate_tx, stderr_pipe_open);

    let resolver_project_dir = cmd.cwd.to_path_buf();
    let resolver_child_exited = std::sync::Arc::clone(&child_exited);
    let resolver_stop_requested = std::sync::Arc::clone(&stop_requested);
    let resolution_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let resolver_failed = std::sync::Arc::clone(&resolution_failed);
    let loop_wake = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let resolver_wake = std::sync::Arc::clone(&loop_wake);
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
            let (lock, condvar) = &*resolver_wake;
            if let Ok(mut notified) = lock.lock() {
                *notified = true;
                condvar.notify_all();
            }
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
    let mut poll_delay = std::time::Duration::from_millis(2);
    const MAX_POLL_DELAY: std::time::Duration = std::time::Duration::from_millis(25);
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
                    #[cfg(unix)]
                    if let Some(baseline) = shared_pgrp_baseline.as_ref() {
                        let stop_plan = initial_sigint_counts.resolve_stop_plan();
                        await_unix_shared_pgrp_descendants(
                            baseline,
                            root_pid,
                            root_unique_id,
                            stopping.grace_timeout,
                            stop_plan,
                        );
                    }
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
                #[cfg(unix)]
                let stop_plan = initial_sigint_counts.resolve_stop_plan();
                #[cfg(unix)]
                if let Some(result) = await_unix_dev_server_stop(
                    &mut child,
                    root_pid,
                    own_process_group,
                    shared_pgrp_baseline.as_ref(),
                    root_identity.as_ref(),
                    root_unique_id,
                    stop_plan,
                    stopping.grace_timeout,
                ) {
                    break result.map_err(|error| {
                        LpmError::Script(format!("failed to stop '{}': {error}", cmd.command))
                    });
                }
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
            if let Some(ref mut terminate) = stopping.terminate {
                break terminate(&mut child).map_err(|error| {
                    LpmError::Script(format!("failed to stop '{}': {error}", cmd.command))
                });
            }
            // In shared foreground-TTY mode, never walk detached sessions/process groups
            // when forcing an unresponsive root down: kill only the root and verified
            // shared-pgrp descendants so detached `setsid` daemons survive.
            #[cfg(unix)]
            if !own_process_group && let Some(baseline) = shared_pgrp_baseline.as_ref() {
                break terminate_shared_pgrp_root_and_descendants(
                    &mut child,
                    baseline,
                    root_identity.as_ref(),
                    root_unique_id,
                )
                .map_err(|error| {
                    LpmError::Script(format!("failed to stop '{}': {error}", cmd.command))
                });
            }
            break crate::ports::terminate_child_process_tree(&mut child).map_err(|error| {
                LpmError::Script(format!("failed to stop '{}': {error}", cmd.command))
            });
        }
        let (lock, condvar) = &*loop_wake;
        let mut notified = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*notified {
            let (guard, _) = condvar
                .wait_timeout(notified, poll_delay)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            notified = guard;
        }
        *notified = false;
        poll_delay = (poll_delay * 2).min(MAX_POLL_DELAY);
    };
    child_exited.store(true, std::sync::atomic::Ordering::Release);
    #[cfg(unix)]
    {
        if own_process_group {
            cleanup_endpoint_process_group(root_pid);
        } else if let Some(baseline) = shared_pgrp_baseline.as_ref() {
            // Root has been reaped; pass `None` for root identity so a reused PID is never walked.
            let survivors = baseline.snapshot_dev_server_members(root_pid, None, root_unique_id);
            survivors.signal_surviving_descendants_in_pgrp(
                root_pid,
                baseline.pgid(),
                libc::SIGKILL,
            );
        }
        drop(_stdin_termios_guard);
    }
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
fn endpoint_process_group_exists(root_pid: u32) -> bool {
    let Ok(process_group) = libc::pid_t::try_from(root_pid) else {
        return false;
    };
    if process_group <= 1 {
        return false;
    }
    // SAFETY: signal 0 probes whether any process remains in the child-owned group.
    let result = unsafe { libc::kill(-process_group, 0) };
    result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
struct SigintCounters {
    #[cfg(not(target_os = "macos"))]
    terminal: usize,
    directed: usize,
    #[cfg(target_os = "macos")]
    macos_sigint: usize,
}

#[cfg(unix)]
impl SigintCounters {
    fn snapshot() -> Self {
        Self {
            #[cfg(not(target_os = "macos"))]
            terminal: TERMINAL_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire),
            directed: DIRECTED_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire),
            #[cfg(target_os = "macos")]
            macos_sigint: MACOS_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire),
        }
    }

    fn resolve_stop_plan(&self) -> StopSignalPlan {
        #[cfg(not(target_os = "macos"))]
        if TERMINAL_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire) != self.terminal {
            return StopSignalPlan::AlreadyDelivered;
        }
        if DIRECTED_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire) != self.directed {
            return StopSignalPlan::ForwardNow(libc::SIGINT);
        }
        #[cfg(target_os = "macos")]
        if MACOS_SIGINT_COUNT.load(std::sync::atomic::Ordering::Acquire) != self.macos_sigint {
            let sender = LAST_SIGINT_SENDER_PID.load(std::sync::atomic::Ordering::Acquire);
            return if crate::ports::macos_pid_holds_ptmx_or_uninspectable(sender) {
                StopSignalPlan::AlreadyDeliveredWithLateFallback(libc::SIGTERM)
            } else {
                StopSignalPlan::ForwardNow(libc::SIGINT)
            };
        }
        StopSignalPlan::ForwardNow(libc::SIGTERM)
    }
}

#[cfg(unix)]
fn terminate_shared_pgrp_root_and_descendants(
    child: &mut std::process::Child,
    baseline: &crate::ports::SharedPgrpBaseline,
    root_identity: Option<&crate::ports::ProcessIdentity>,
    root_unique_id: Option<u64>,
) -> std::io::Result<ExitStatus> {
    let root_pid = child.id();
    let members = baseline.snapshot_dev_server_members(root_pid, root_identity, root_unique_id);
    members.signal_surviving_descendants_in_pgrp(root_pid, baseline.pgid(), libc::SIGKILL);
    let _ = child.kill();
    crate::ports::wait_for_ended_child(child, std::time::Instant::now() + SERVICE_TREE_EXIT_TIMEOUT)
}

#[cfg(unix)]
fn await_unix_shared_pgrp_descendants(
    baseline: &crate::ports::SharedPgrpBaseline,
    root_pid: u32,
    root_unique_id: Option<u64>,
    grace_timeout: std::time::Duration,
    stop_plan: StopSignalPlan,
) {
    if grace_timeout.is_zero() {
        return;
    }
    let pgid = baseline.pgid();
    let mut tracked = baseline.snapshot_dev_server_members(root_pid, None, root_unique_id);
    if !tracked.has_surviving_descendants_in_pgrp(root_pid, pgid) {
        return;
    }
    let start = std::time::Instant::now();
    let grace_end = start + grace_timeout;
    let mut late_fallback: Option<(libc::c_int, std::time::Instant, std::time::Duration)> = None;
    let mut deadline = grace_end;
    match stop_plan {
        #[cfg(not(target_os = "macos"))]
        StopSignalPlan::AlreadyDelivered => {}
        #[cfg(target_os = "macos")]
        StopSignalPlan::AlreadyDeliveredWithLateFallback(signal) => {
            let fallback_grace = std::time::Duration::from_millis(400).min(grace_timeout / 2);
            late_fallback = Some((signal, grace_end, fallback_grace));
            deadline = grace_end + fallback_grace;
        }
        StopSignalPlan::ForwardNow(signal) => {
            tracked.signal_surviving_descendants_in_pgrp(root_pid, pgid, signal);
        }
    }
    while tracked.has_surviving_descendants_in_pgrp(root_pid, pgid) {
        let now = std::time::Instant::now();
        if let Some((signal, fire_at, fallback_grace)) = late_fallback
            && now >= fire_at
        {
            late_fallback = None;
            tracked.signal_surviving_descendants_in_pgrp(root_pid, pgid, signal);
            deadline = now + fallback_grace;
        }
        if late_fallback.is_none() && now >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
        let fresh = baseline.snapshot_dev_server_members(root_pid, None, root_unique_id);
        let _ = tracked.merge(root_pid, fresh);
    }
    if tracked.has_surviving_descendants_in_pgrp(root_pid, pgid) {
        tracked.signal_surviving_descendants_in_pgrp(root_pid, pgid, libc::SIGKILL);
    }
}

#[cfg(unix)]
#[expect(clippy::too_many_arguments)]
fn await_unix_dev_server_stop(
    child: &mut std::process::Child,
    root_pid: u32,
    own_process_group: bool,
    shared_pgrp_baseline: Option<&crate::ports::SharedPgrpBaseline>,
    root_identity: Option<&crate::ports::ProcessIdentity>,
    root_unique_id: Option<u64>,
    stop_plan: StopSignalPlan,
    grace_timeout: std::time::Duration,
) -> Option<std::io::Result<ExitStatus>> {
    if grace_timeout.is_zero() {
        return None;
    }
    let mut late_fallback: Option<(libc::c_int, std::time::Instant, std::time::Duration)> = None;
    let start = std::time::Instant::now();
    let grace_end = start + grace_timeout;
    let mut deadline = grace_end;
    let mut tracked_pgrp = if own_process_group {
        // Always send SIGTERM to an isolated child process group: non-interactive
        // shells ignore SIGINT in background `&` jobs, so SIGTERM lets them clean up.
        if let Ok(pgid) = libc::pid_t::try_from(root_pid)
            && pgid > 1
        {
            // SAFETY: negative PID targets the isolated child process group created at spawn.
            let res = unsafe { libc::kill(-pgid, libc::SIGTERM) };
            if res != 0 {
                // SAFETY: fallback to the owned child's positive PID when the group already collapsed.
                let _ = unsafe { libc::kill(pgid, libc::SIGTERM) };
            }
        }
        None
    } else {
        let snapshot = shared_pgrp_baseline.map(|baseline| {
            baseline.snapshot_dev_server_members(root_pid, root_identity, root_unique_id)
        });
        match stop_plan {
            #[cfg(not(target_os = "macos"))]
            StopSignalPlan::AlreadyDelivered => {}
            #[cfg(target_os = "macos")]
            StopSignalPlan::AlreadyDeliveredWithLateFallback(signal) => {
                // Preserve the full `grace_timeout` for terminal Ctrl+C handlers without
                // any duplicate signal, then give a PTY-master-directed `kill(pid, SIGINT)`
                // one final graceful signal with an extra bounded window before SIGKILL.
                let fallback_grace = std::time::Duration::from_millis(400).min(grace_timeout / 2);
                late_fallback = Some((signal, grace_end, fallback_grace));
                deadline = grace_end + fallback_grace;
            }
            StopSignalPlan::ForwardNow(signal) => {
                if let Ok(pid) = libc::pid_t::try_from(root_pid)
                    && pid > 1
                {
                    // SAFETY: positive PID targets only the owned child process.
                    let _ = unsafe { libc::kill(pid, signal) };
                }
                if let (Some(baseline), Some(tracked)) = (shared_pgrp_baseline, snapshot.as_ref()) {
                    tracked.signal_surviving_descendants_in_pgrp(root_pid, baseline.pgid(), signal);
                }
            }
        }
        snapshot
    };

    let mut exited_status = None;
    loop {
        if exited_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exited_status = Some(status);
                    if let Some(tracked) = tracked_pgrp.as_mut() {
                        tracked.clear_root(root_pid);
                    }
                }
                Ok(None) => {
                    if let (Some(baseline), Some(tracked)) =
                        (shared_pgrp_baseline, tracked_pgrp.as_mut())
                    {
                        let fresh = baseline.snapshot_dev_server_members(
                            root_pid,
                            root_identity,
                            root_unique_id,
                        );
                        let _ = tracked.merge(root_pid, fresh);
                    }
                }
                Err(error) => return Some(Err(error)),
            }
        }
        if let Some(status) = exited_status {
            let survivors_remain = if own_process_group {
                endpoint_process_group_exists(root_pid)
            } else if let (Some(baseline), Some(tracked)) =
                (shared_pgrp_baseline, tracked_pgrp.as_mut())
            {
                // Root is now reaped; pass `None` so a reused root PID is never walked.
                let fresh = baseline.snapshot_dev_server_members(root_pid, None, root_unique_id);
                let _ = tracked.merge(root_pid, fresh);
                tracked.has_surviving_descendants_in_pgrp(root_pid, baseline.pgid())
            } else {
                false
            };
            if !survivors_remain {
                return Some(Ok(status));
            }
        }
        let now = std::time::Instant::now();
        if let Some((signal, fire_at, fallback_grace)) = late_fallback
            && now >= fire_at
        {
            late_fallback = None;
            if exited_status.is_none()
                && let Ok(pid) = libc::pid_t::try_from(root_pid)
                && pid > 1
            {
                // SAFETY: positive PID targets only the still-unreaped owned child process.
                let _ = unsafe { libc::kill(pid, signal) };
            }
            if let (Some(baseline), Some(tracked)) = (shared_pgrp_baseline, tracked_pgrp.as_ref()) {
                tracked.signal_surviving_descendants_in_pgrp(root_pid, baseline.pgid(), signal);
            }
            deadline = now + fallback_grace;
        }
        if late_fallback.is_none() && now >= deadline {
            if let Some(status) = exited_status {
                if own_process_group {
                    cleanup_endpoint_process_group(root_pid);
                } else if let (Some(baseline), Some(tracked)) =
                    (shared_pgrp_baseline, tracked_pgrp.as_ref())
                {
                    tracked.signal_surviving_descendants_in_pgrp(
                        root_pid,
                        baseline.pgid(),
                        libc::SIGKILL,
                    );
                }
                return Some(Ok(status));
            }
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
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

struct PipeReadOpenGuard(Option<std::sync::Arc<std::sync::atomic::AtomicBool>>);

impl Drop for PipeReadOpenGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.0.as_ref() {
            flag.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

fn spawn_endpoint_output_reader<R>(
    stream: Option<R>,
    is_stderr: bool,
    candidate_tx: std::sync::mpsc::SyncSender<lpm_common::LocalTarget>,
    pipe_read_open: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> std::thread::JoinHandle<()>
where
    R: std::io::Read + Send + 'static,
{
    let masker = lpm_common::secret_mask::ActiveStreamMasker::capture_active();
    std::thread::spawn(move || {
        // Declare `stream` before `_open_guard` so LIFO drop order always clears
        // the liveness flag before `stream` drops and closes its OS file descriptor.
        let Some(mut stream) = stream else {
            drop(PipeReadOpenGuard(pipe_read_open));
            return;
        };
        let _open_guard = PipeReadOpenGuard(pipe_read_open);
        drain_bounded_lines_with_masker_until(
            &mut stream,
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
    /// True when live stdout forwarding stopped early (such as on `BrokenPipe`
    /// or an orphaned post-exit pipe), leaving `stdout` incomplete and
    /// unsuitable for task-cache storage.
    pub stdout_truncated: bool,
    /// True when stderr capture stopped early (such as an orphaned post-exit
    /// pipe), leaving `stderr` incomplete and unsuitable for task-cache storage.
    pub stderr_truncated: bool,
}

impl CapturedOutput {
    /// True when either stdout or stderr capture is incomplete and must not be
    /// stored in the task cache.
    pub const fn output_truncated(&self) -> bool {
        self.stdout_truncated || self.stderr_truncated
    }
}

/// Bounded post-exit idle grace for piped output reader threads so an orphaned
/// background descendant that inherited stdio file descriptors cannot hang
/// `lpm run` after the script process has exited, while still draining active
/// output or slow downstream pagers without truncation.
const POST_EXIT_PIPE_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(200);

/// Absolute post-exit deadline so a continuously writing orphaned background
/// descendant that keeps resetting the idle timer cannot hang `lpm run`
/// indefinitely. In-flight downstream stdio writes of already-read chunks are
/// still allowed to finish before abandoning the pipe.
const POST_EXIT_PIPE_DRAIN_CAP: std::time::Duration = std::time::Duration::from_secs(5);

/// Maximum post-exit bytes for which blocked downstream `write_stdio` time is
/// exempted from `POST_EXIT_PIPE_DRAIN_CAP`. Covers OS pipe buffer drain from
/// an already-exited child under a slow pager, while preventing an endlessly
/// writing background descendant from bypassing the post-exit deadline.
const POST_EXIT_PIPE_ALLOWANCE_BYTES: usize = 1024 * 1024;

struct StreamBufferState {
    captured: String,
    rolling_tail: RollingTail,
    pending: Vec<u8>,
    masker: lpm_common::secret_mask::ActiveStreamMasker,
    finished: bool,
    stopped_early: bool,
    rendering_chunk: bool,
    last_activity: std::time::Instant,
    wait_start: Option<std::time::Instant>,
    stdio_entered_at: Option<std::time::Instant>,
    post_exit_stdio_time: std::time::Duration,
    post_exit_bytes_read: usize,
}

fn push_captured_line_into(captured: &mut String, rolling_tail: &mut RollingTail, line: &str) {
    if captured.len() >= MAX_CAPTURED_HEAD_BYTES {
        rolling_tail.push(line);
    } else {
        push_capped_line(captured, line);
    }
}

impl StreamBufferState {
    fn ingest_masked_bytes(&mut self, bytes: &[u8], mut lines_out: Option<&mut Vec<String>>) {
        let mut remaining = bytes;
        while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
            self.pending.extend_from_slice(&remaining[..newline]);
            let line = String::from_utf8_lossy(&self.pending);
            push_captured_line_into(&mut self.captured, &mut self.rolling_tail, &line);
            if let Some(out) = lines_out.as_deref_mut() {
                out.push(line.into_owned());
            }
            self.pending.clear();
            remaining = &remaining[newline + 1..];
        }
        if !remaining.is_empty() && self.pending.len() < MAX_CAPTURED_STREAM_BYTES {
            let keep = remaining
                .len()
                .min(MAX_CAPTURED_STREAM_BYTES - self.pending.len());
            self.pending.extend_from_slice(&remaining[..keep]);
        }
    }

    fn flush_pending(&mut self, mut lines_out: Option<&mut Vec<String>>) {
        if self.masker.is_active() {
            let mut tail = Vec::new();
            self.masker.finish(&mut tail);
            if !tail.is_empty() {
                self.ingest_masked_bytes(&tail, lines_out.as_deref_mut());
            }
        }
        if !self.pending.is_empty() {
            let pending = std::mem::take(&mut self.pending);
            let line = String::from_utf8_lossy(&pending);
            push_captured_line_into(&mut self.captured, &mut self.rolling_tail, &line);
            if let Some(out) = lines_out {
                out.push(line.into_owned());
            }
        }
    }
}

struct SharedStreamCapture {
    state: std::sync::Mutex<StreamBufferState>,
    ready: std::sync::Condvar,
    writing_to_stdio: std::sync::atomic::AtomicBool,
    waiter_active: std::sync::atomic::AtomicBool,
    cancelled: std::sync::atomic::AtomicBool,
}

impl SharedStreamCapture {
    fn new(masker: lpm_common::secret_mask::ActiveStreamMasker) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            state: std::sync::Mutex::new(StreamBufferState {
                captured: String::with_capacity(OUTPUT_READ_CHUNK_BYTES),
                rolling_tail: RollingTail::default(),
                pending: Vec::with_capacity(OUTPUT_READ_CHUNK_BYTES),
                masker,
                finished: false,
                stopped_early: false,
                rendering_chunk: false,
                last_activity: std::time::Instant::now(),
                wait_start: None,
                stdio_entered_at: None,
                post_exit_stdio_time: std::time::Duration::ZERO,
                post_exit_bytes_read: 0,
            }),
            ready: std::sync::Condvar::new(),
            writing_to_stdio: std::sync::atomic::AtomicBool::new(false),
            waiter_active: std::sync::atomic::AtomicBool::new(false),
            cancelled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn ingest_chunk(
        &self,
        bytes: &[u8],
        masked_scratch: &mut Vec<u8>,
        mut lines_out: Option<&mut Vec<String>>,
    ) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        guard.last_activity = std::time::Instant::now();
        if guard.wait_start.is_some() {
            guard.post_exit_bytes_read = guard.post_exit_bytes_read.saturating_add(bytes.len());
        }
        if guard.masker.is_active() {
            masked_scratch.clear();
            guard.masker.feed(bytes, masked_scratch);
            if !masked_scratch.is_empty() {
                guard.ingest_masked_bytes(masked_scratch, lines_out.as_deref_mut());
            }
        } else {
            guard.ingest_masked_bytes(bytes, lines_out.as_deref_mut());
        }
        if lines_out.is_some_and(|out| !out.is_empty()) {
            guard.rendering_chunk = true;
        }
        true
    }

    fn flush_at_eof(&self, mut lines_out: Option<&mut Vec<String>>) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        guard.flush_pending(lines_out.as_deref_mut());
        if lines_out.is_some_and(|out| !out.is_empty()) {
            guard.rendering_chunk = true;
        }
        true
    }

    fn finish_chunk_render(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rendering_chunk = false;
        guard.last_activity = std::time::Instant::now();
        if self.waiter_active.load(std::sync::atomic::Ordering::SeqCst) {
            self.ready.notify_all();
        }
    }

    fn finish(&self, stopped_early: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rendering_chunk = false;
        guard.finished = true;
        guard.stopped_early |= stopped_early;
        self.ready.notify_all();
    }

    fn write_stdio<F>(&self, write: F) -> std::ops::ControlFlow<()>
    where
        F: FnOnce() -> std::ops::ControlFlow<()>,
    {
        self.writing_to_stdio
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if self.waiter_active.load(std::sync::atomic::Ordering::SeqCst) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .stdio_entered_at
                .get_or_insert_with(std::time::Instant::now);
        }
        struct ResetGuard<'a>(&'a SharedStreamCapture);
        impl Drop for ResetGuard<'_> {
            fn drop(&mut self) {
                if self
                    .0
                    .waiter_active
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    let mut guard = self
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let now = std::time::Instant::now();
                    if let Some(entered) = guard.stdio_entered_at.take() {
                        let start = guard.wait_start.map_or(entered, |ws| entered.max(ws));
                        guard.post_exit_stdio_time = guard
                            .post_exit_stdio_time
                            .saturating_add(now.saturating_duration_since(start));
                    }
                    guard.last_activity = now;
                    self.0
                        .writing_to_stdio
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    self.0.ready.notify_all();
                } else {
                    self.0
                        .writing_to_stdio
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    if self
                        .0
                        .waiter_active
                        .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        let mut guard = self
                            .0
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let now = std::time::Instant::now();
                        if let Some(entered) = guard.stdio_entered_at.take() {
                            let start = guard.wait_start.map_or(entered, |ws| entered.max(ws));
                            guard.post_exit_stdio_time = guard
                                .post_exit_stdio_time
                                .saturating_add(now.saturating_duration_since(start));
                        }
                        guard.last_activity = now;
                        self.0.ready.notify_all();
                    }
                }
            }
        }
        let _reset = ResetGuard(self);
        write()
    }
}

struct ChunkRenderGuard<'a>(&'a SharedStreamCapture);

impl Drop for ChunkRenderGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_chunk_render();
    }
}

fn drain_into_shared_capture<R: std::io::Read>(
    mut reader: R,
    shared: &SharedStreamCapture,
    mut render: impl FnMut(&str) -> std::ops::ControlFlow<()>,
) {
    let mut chunk = [0u8; OUTPUT_READ_CHUNK_BYTES];
    let mut masked_scratch = Vec::new();
    let mut lines = Vec::new();
    let mut stopped_early = false;

    loop {
        if shared.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            stopped_early = true;
            break;
        }
        let read = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        lines.clear();
        if !shared.ingest_chunk(&chunk[..read], &mut masked_scratch, Some(&mut lines)) {
            stopped_early = true;
            break;
        }
        if !lines.is_empty() {
            let _render_guard = ChunkRenderGuard(shared);
            for line in &lines {
                if render(line).is_break() {
                    stopped_early = true;
                    break;
                }
            }
        }
        if stopped_early {
            break;
        }
    }

    if stopped_early {
        drop(reader);
        shared.finish(true);
        return;
    }

    lines.clear();
    if shared.flush_at_eof(Some(&mut lines)) && !lines.is_empty() {
        let _render_guard = ChunkRenderGuard(shared);
        for line in &lines {
            if render(line).is_break() {
                shared.finish(true);
                return;
            }
        }
    }

    shared.finish(false);
}

fn drain_into_shared_capture_only<R: std::io::Read>(mut reader: R, shared: &SharedStreamCapture) {
    let mut chunk = [0u8; OUTPUT_READ_CHUNK_BYTES];
    let mut masked_scratch = Vec::new();
    let mut stopped_early = false;

    loop {
        if shared.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            stopped_early = true;
            break;
        }
        let read = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        if !shared.ingest_chunk(&chunk[..read], &mut masked_scratch, None) {
            stopped_early = true;
            break;
        }
    }

    if stopped_early {
        drop(reader);
        shared.finish(true);
        return;
    }

    let _ = shared.flush_at_eof(None);
    shared.finish(false);
}

fn wait_for_shared_capture(
    shared: &SharedStreamCapture,
    handle: std::thread::JoinHandle<()>,
    child_exited_at: std::time::Instant,
    idle_grace: std::time::Duration,
    absolute_cap: std::time::Duration,
    post_exit_pipe_allowance: usize,
    mut on_cancel_flush: impl FnMut(&str),
) -> DrainedStream {
    shared
        .waiter_active
        .store(true, std::sync::atomic::Ordering::SeqCst);
    struct WaiterGuard<'a>(&'a SharedStreamCapture);
    impl Drop for WaiterGuard<'_> {
        fn drop(&mut self) {
            self.0
                .waiter_active
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _waiter_guard = WaiterGuard(shared);

    let mut guard = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wait_start = std::time::Instant::now();
    guard.wait_start = Some(wait_start);
    guard.post_exit_stdio_time = std::time::Duration::ZERO;
    guard.post_exit_bytes_read = 0;
    guard.stdio_entered_at = shared
        .writing_to_stdio
        .load(std::sync::atomic::Ordering::SeqCst)
        .then_some(wait_start);

    loop {
        if guard.finished {
            let mut flushed_lines = Vec::new();
            if shared.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                guard.flush_pending(Some(&mut flushed_lines));
            }
            let mut output = std::mem::take(&mut guard.captured);
            std::mem::take(&mut guard.rolling_tail).append_to(&mut output);
            let stopped_early = guard.stopped_early;
            drop(guard);
            let _ = handle.join();
            for line in &flushed_lines {
                on_cancel_flush(line);
            }
            return DrainedStream {
                output,
                stopped_early,
            };
        }

        let now = std::time::Instant::now();
        let in_stdio = shared
            .writing_to_stdio
            .load(std::sync::atomic::Ordering::SeqCst);
        let exempt_stdio = guard.post_exit_bytes_read <= post_exit_pipe_allowance;
        let elapsed_for_cap = if exempt_stdio {
            let current_stdio = if in_stdio {
                let entered = *guard.stdio_entered_at.get_or_insert(now);
                now.saturating_duration_since(entered.max(wait_start))
            } else {
                guard.stdio_entered_at = None;
                std::time::Duration::ZERO
            };
            let total_stdio = guard.post_exit_stdio_time.saturating_add(current_stdio);
            now.saturating_duration_since(wait_start)
                .saturating_sub(total_stdio)
        } else {
            if !in_stdio {
                guard.stdio_entered_at = None;
            }
            now.saturating_duration_since(wait_start)
        };

        let already_cancelled = shared.cancelled.load(std::sync::atomic::Ordering::SeqCst);
        let cap_exceeded = elapsed_for_cap >= absolute_cap;
        let idle_since = guard.last_activity.max(child_exited_at);
        let elapsed_idle = now.saturating_duration_since(idle_since);
        let idle_exceeded = !in_stdio && !guard.rendering_chunk && elapsed_idle >= idle_grace;

        if already_cancelled || cap_exceeded || idle_exceeded {
            if !already_cancelled {
                shared
                    .cancelled
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if guard.rendering_chunk || in_stdio {
                let (next, _) = shared
                    .ready
                    .wait_timeout(guard, idle_grace)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next;
                continue;
            }
            let mut flushed_lines = Vec::new();
            guard.flush_pending(Some(&mut flushed_lines));
            let mut output = std::mem::take(&mut guard.captured);
            std::mem::take(&mut guard.rolling_tail).append_to(&mut output);
            drop(guard);
            for line in &flushed_lines {
                on_cancel_flush(line);
            }
            return DrainedStream {
                output,
                stopped_early: true,
            };
        }

        if in_stdio || guard.rendering_chunk {
            let wait_dur = if in_stdio && exempt_stdio {
                idle_grace
            } else {
                idle_grace.min(absolute_cap.saturating_sub(elapsed_for_cap))
            };
            let (next, _) = shared
                .ready
                .wait_timeout(guard, wait_dur)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
            continue;
        }

        let remaining = idle_grace
            .saturating_sub(elapsed_idle)
            .min(absolute_cap.saturating_sub(elapsed_for_cap));
        let (next, _) = shared
            .ready
            .wait_timeout(guard, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard = next;
    }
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

    // Tee stdout: read from pipe, write to terminal + single capped buffer.
    // Stop reading and close the child pipe immediately if stdout breaks so
    // pipelines like `lpm run <long-script> | head -2` terminate promptly.
    let stdout_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stdout_capture_reader = std::sync::Arc::clone(&stdout_capture);
    let stdout_handle = std::thread::spawn(move || match child_stdout {
        Some(stdout) => {
            drain_into_shared_capture(stdout, &stdout_capture_reader, |line| {
                let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
                stdout_capture_reader.write_stdio(|| {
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
            });
        }
        None => stdout_capture_reader.finish(false),
    });

    // Tee stderr: read from pipe, write to terminal + single capped buffer.
    let stderr_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stderr_capture_reader = std::sync::Arc::clone(&stderr_capture);
    let stderr_handle = std::thread::spawn(move || match child_stderr {
        Some(stderr) => {
            drain_into_shared_capture(stderr, &stderr_capture_reader, |line| {
                let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
                stderr_capture_reader.write_stdio(|| {
                    let _ = std::io::Write::write_fmt(
                        &mut std::io::stderr().lock(),
                        format_args!("{sanitized}\n"),
                    );
                    std::ops::ControlFlow::Continue(())
                })
            });
        }
        None => stderr_capture_reader.finish(false),
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;
    let child_exited_at = std::time::Instant::now();

    let DrainedStream {
        output: stdout,
        stopped_early: stdout_truncated,
    } = wait_for_shared_capture(
        &stdout_capture,
        stdout_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |line| {
            let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
            if reserve_stdout {
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr().lock(),
                    format_args!("{sanitized}\n"),
                );
            } else {
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stdout().lock(),
                    format_args!("{sanitized}\n"),
                );
            }
        },
    );
    let DrainedStream {
        output: stderr,
        stopped_early: stderr_truncated,
    } = wait_for_shared_capture(
        &stderr_capture,
        stderr_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |line| {
            let sanitized = sanitize_live_task_line(line, lpm_common::color::enabled());
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr().lock(),
                format_args!("{sanitized}\n"),
            );
        },
    );

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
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

    let stdout_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stdout_capture_reader = std::sync::Arc::clone(&stdout_capture);
    let stdout_handle = std::thread::spawn(move || match child_stdout {
        Some(stdout) => {
            drain_into_shared_capture_only(stdout, &stdout_capture_reader);
        }
        None => stdout_capture_reader.finish(false),
    });

    let stderr_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stderr_capture_reader = std::sync::Arc::clone(&stderr_capture);
    let stderr_handle = std::thread::spawn(move || match child_stderr {
        Some(stderr) => {
            drain_into_shared_capture_only(stderr, &stderr_capture_reader);
        }
        None => stderr_capture_reader.finish(false),
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;
    let child_exited_at = std::time::Instant::now();

    let DrainedStream {
        output: stdout,
        stopped_early: stdout_truncated,
    } = wait_for_shared_capture(
        &stdout_capture,
        stdout_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |_| {},
    );
    let DrainedStream {
        output: stderr,
        stopped_early: stderr_truncated,
    } = wait_for_shared_capture(
        &stderr_capture,
        stderr_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |_| {},
    );

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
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
/// Routes stdout lines to `stdout` unless `to_stderr` is true.
pub fn print_prefixed_stream(output: &str, prefix: &str, color: &str, to_stderr: bool) {
    use std::io::Write as _;
    let prefix = styled_output_prefix(prefix, color);
    let masked = lpm_common::secret_mask::mask_active_str(output);
    let preserve_sgr = lpm_common::color::enabled();
    if to_stderr {
        let mut stderr = std::io::stderr().lock();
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
    } else {
        let mut stdout = std::io::stdout().lock();
        for line in masked.lines() {
            if writeln!(
                stdout,
                "{prefix} {}",
                sanitize_prefixed_task_line(line, preserve_sgr)
            )
            .is_err()
            {
                break;
            }
        }
    }
}

/// Replay captured output to stdout with the same prefixes as live task output.
pub fn print_prefixed_output(output: &str, prefix: &str, color: &str) {
    print_prefixed_stream(output, prefix, color, false);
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
    let prefix_out_flush = prefix_out.clone();
    let prefix_err = prefix_out.clone();
    let prefix_err_flush = prefix_out.clone();

    // Prefixed stdout reader writes child stdout to stdout.
    let stdout_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stdout_capture_reader = std::sync::Arc::clone(&stdout_capture);
    let stdout_handle = std::thread::spawn(move || match child_stdout {
        Some(stdout) => {
            drain_into_shared_capture(stdout, &stdout_capture_reader, |line| {
                use std::io::Write as _;
                let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
                stdout_capture_reader.write_stdio(|| {
                    match writeln!(std::io::stdout().lock(), "{prefix_out} {safe_line}") {
                        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                            std::ops::ControlFlow::Break(())
                        }
                        _ => std::ops::ControlFlow::Continue(()),
                    }
                })
            });
        }
        None => stdout_capture_reader.finish(false),
    });

    // Prefixed stderr reader keeps child stderr on stderr.
    let stderr_capture =
        SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
    let stderr_capture_reader = std::sync::Arc::clone(&stderr_capture);
    let stderr_handle = std::thread::spawn(move || match child_stderr {
        Some(stderr) => {
            drain_into_shared_capture(stderr, &stderr_capture_reader, |line| {
                use std::io::Write as _;
                let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
                stderr_capture_reader.write_stdio(|| {
                    let _ = writeln!(std::io::stderr().lock(), "{prefix_err} {safe_line}");
                    std::ops::ControlFlow::Continue(())
                })
            });
        }
        None => stderr_capture_reader.finish(false),
    });

    let status = wait_with_passive_session(wait, &mut child, &mut passive_session)?;
    let child_exited_at = std::time::Instant::now();

    let DrainedStream {
        output: stdout,
        stopped_early: stdout_truncated,
    } = wait_for_shared_capture(
        &stdout_capture,
        stdout_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |line| {
            use std::io::Write as _;
            let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
            let _ = writeln!(std::io::stdout().lock(), "{prefix_out_flush} {safe_line}");
        },
    );
    let DrainedStream {
        output: stderr,
        stopped_early: stderr_truncated,
    } = wait_for_shared_capture(
        &stderr_capture,
        stderr_handle,
        child_exited_at,
        POST_EXIT_PIPE_DRAIN_GRACE,
        POST_EXIT_PIPE_DRAIN_CAP,
        POST_EXIT_PIPE_ALLOWANCE_BYTES,
        |line| {
            use std::io::Write as _;
            let safe_line = sanitize_prefixed_task_line(line, lpm_common::color::enabled());
            let _ = writeln!(std::io::stderr().lock(), "{prefix_err_flush} {safe_line}");
        },
    );

    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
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
    if let Some(resolved) = current_resolved_node_path() {
        resolved.apply_to_command(command);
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
    fn captured_and_prefixed_commands_return_promptly_when_background_child_holds_pipes_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let envs = empty_envs();

        let start = std::time::Instant::now();
        let captured = spawn_shell_capture(&ShellCommand {
            command: "echo before-bg; (sleep 5) &",
            cwd: dir.path(),
            path: &path,
            envs: &envs,
            remove_envs: &[],
        })
        .unwrap();
        let elapsed = start.elapsed();
        assert!(captured.status.success());
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "spawn_shell_capture hung waiting on backgrounded pipe holder: {elapsed:?}"
        );
        assert!(
            captured.stdout.contains("before-bg"),
            "already-printed output must be retained: {:?}",
            captured.stdout
        );

        let start_prefixed = std::time::Instant::now();
        let prefixed = spawn_shell_prefixed(
            &ShellCommand {
                command: "echo prefixed-bg; (sleep 5) &",
                cwd: dir.path(),
                path: &path,
                envs: &envs,
                remove_envs: &[],
            },
            "bg",
            "36",
            None,
        )
        .unwrap();
        let elapsed_prefixed = start_prefixed.elapsed();
        assert!(prefixed.status.success());
        assert!(
            elapsed_prefixed < std::time::Duration::from_secs(2),
            "spawn_shell_prefixed hung waiting on backgrounded pipe holder: {elapsed_prefixed:?}"
        );
        assert!(
            prefixed.stdout.contains("prefixed-bg"),
            "already-printed output must be retained: {:?}",
            prefixed.stdout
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
                terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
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
                terminate: Some(move |child: &mut std::process::Child| {
                    walk_record.store(true, std::sync::atomic::Ordering::SeqCst);
                    crate::ports::terminate_child_process_tree(child)
                }),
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
                terminate: Some(|child: &mut std::process::Child| {
                    let _ = crate::ports::terminate_child_process_tree(child);
                    Err(std::io::Error::other(
                        "injected endpoint process-tree termination failure",
                    ))
                }),
                #[cfg(unix)]
                grace_timeout: std::time::Duration::ZERO,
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
                terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
                #[cfg(unix)]
                grace_timeout: DEV_SERVER_STOP_GRACE,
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

    #[cfg(unix)]
    #[test]
    fn spawn_shell_with_endpoint_delivers_sigterm_grace_period_before_killing_single_server() {
        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let cleanup_file = dir.path().join("cleanup");
        let script = format!(
            "trap 'echo sigterm > \"{0}\"; sleep 0.2; echo done >> \"{0}\"; exit 0' TERM; \
             echo up > \"{1}\"; \
             while :; do sleep 0.05; done",
            cleanup_file.display(),
            ready_file.display(),
        );
        let path_env = std::env::var("PATH").unwrap_or_default();
        let envs = HashMap::new();
        let cmd = ShellCommand {
            command: &script,
            cwd: dir.path(),
            path: &path_env,
            envs: &envs,
            remove_envs: &[],
        };
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_trigger = std::sync::Arc::clone(&stop_requested);
        let ready_poll = ready_file;
        let stopper = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready_poll.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            stop_trigger.store(true, std::sync::atomic::Ordering::Release);
        });

        let status = spawn_shell_with_endpoint(
            &cmd,
            None,
            EndpointDiscovery {
                timeout: std::time::Duration::from_secs(5),
                required: false,
            },
            stop_requested,
            Box::new(|_| {}),
            None,
        )
        .unwrap();
        stopper.join().unwrap();

        let recorded = std::fs::read_to_string(&cleanup_file).unwrap_or_default();
        assert!(
            recorded.contains("sigterm") && recorded.contains("done"),
            "single dev server must receive SIGTERM and finish graceful cleanup before exit (status={status:?}, recorded={recorded:?})"
        );
    }

    #[test]
    fn endpoint_stdin_inherits_tty_only_when_interactive_and_unmasked() {
        assert!(should_inherit_endpoint_tty_stdin(true, false, false));
        assert!(!should_inherit_endpoint_tty_stdin(false, false, false));
        assert!(!should_inherit_endpoint_tty_stdin(true, true, false));
        assert!(!should_inherit_endpoint_tty_stdin(true, false, true));
    }

    #[cfg(unix)]
    #[test]
    fn stdin_termios_guard_does_not_freeze_on_non_foreground_terminal() {
        use std::os::fd::AsRawFd as _;

        let dev_null = std::fs::File::open("/dev/null").unwrap();
        assert!(!is_foreground_tty(dev_null.as_raw_fd()));
        assert!(StdinTermiosGuard::save_if(dev_null.as_raw_fd(), true).is_none());

        // Guard created with a descriptor whose foreground group does not match
        // must drop cleanly without SIGTTOU or error.
        // SAFETY: zero-initialized `termios` is never applied because `tcgetpgrp` mismatches.
        let zero_termios = unsafe { std::mem::zeroed::<libc::termios>() };
        let guard = StdinTermiosGuard {
            fd: dev_null.as_raw_fd(),
            own_pgrp: 1,
            saved_termios: zero_termios,
        };
        drop(guard);
    }

    #[cfg(unix)]
    fn open_pty_pair(enable_tostop: bool) -> (std::fs::File, std::os::fd::OwnedFd) {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        static PTY_OPEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        let (master_file, slave_fd) = {
            // Serialize PTY allocation from `posix_openpt` through slave `open`:
            // concurrent `posix_openpt` calls intermittently fail with ENXIO on Darwin,
            // and `ptsname` uses a process-global static buffer.
            let _guard = PTY_OPEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: opens a new PTY master descriptor atomically with `O_CLOEXEC`.
            let master_raw =
                unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
            assert!(
                master_raw >= 0,
                "posix_openpt failed: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: `master_raw` is a newly opened unique descriptor.
            let master_file = unsafe { std::fs::File::from_raw_fd(master_raw) };
            // SAFETY: `master_file` is an open PTY master descriptor; `PTY_OPEN_LOCK`
            // serializes access to `ptsname`'s static buffer across test threads.
            let slave_path = unsafe {
                assert_eq!(
                    libc::grantpt(master_file.as_raw_fd()),
                    0,
                    "grantpt failed: {}",
                    std::io::Error::last_os_error()
                );
                assert_eq!(
                    libc::unlockpt(master_file.as_raw_fd()),
                    0,
                    "unlockpt failed: {}",
                    std::io::Error::last_os_error()
                );
                let name_ptr = libc::ptsname(master_file.as_raw_fd());
                assert!(
                    !name_ptr.is_null(),
                    "ptsname failed: {}",
                    std::io::Error::last_os_error()
                );
                std::ffi::CStr::from_ptr(name_ptr).to_owned()
            };
            // SAFETY: opens the granted PTY slave atomically with `O_CLOEXEC` and `O_NOCTTY`.
            let slave_raw = unsafe {
                libc::open(
                    slave_path.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            assert!(
                slave_raw >= 0,
                "open PTY slave failed: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: `slave_raw` is a newly opened unique descriptor.
            let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };
            (master_file, slave_fd)
        };
        // SAFETY: `master_file` and `slave_fd` are open PTY descriptors owned by this function.
        unsafe {
            let flags = libc::fcntl(master_file.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(
                    master_file.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                );
            }
            if enable_tostop {
                let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
                assert_eq!(
                    libc::tcgetattr(slave_fd.as_raw_fd(), termios.as_mut_ptr()),
                    0
                );
                let mut termios = termios.assume_init();
                termios.c_lflag |= libc::TOSTOP;
                assert_eq!(
                    libc::tcsetattr(slave_fd.as_raw_fd(), libc::TCSANOW, &termios),
                    0
                );
            }
        }
        (master_file, slave_fd)
    }

    #[cfg(unix)]
    fn spawn_pty_test_helper(
        test_filter: &str,
        env_key: &str,
        env_val: &std::path::Path,
        enable_tostop: bool,
    ) -> (std::process::Child, std::fs::File) {
        let (master_file, slave_fd) = open_pty_pair(enable_tostop);

        let slave_in = slave_fd.try_clone().unwrap();
        let slave_out = slave_fd.try_clone().unwrap();
        let slave_err = slave_fd.try_clone().unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", test_filter, "--nocapture"])
            .env(env_key, env_val)
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: only async-signal-safe `setsid` and `ioctl(TIOCSCTTY)` run in `pre_exec`.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "dragonfly",
                        target_os = "ios"
                    ))]
                    let tiocsctty = libc::c_ulong::from(libc::TIOCSCTTY);
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "dragonfly",
                        target_os = "ios"
                    )))]
                    let tiocsctty = libc::TIOCSCTTY;
                    if libc::ioctl(libc::STDIN_FILENO, tiocsctty, 0 as libc::c_int) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = cmd.spawn().unwrap();
        drop(slave_fd);
        (child, master_file)
    }

    #[cfg(unix)]
    fn drain_pty_master(file: &mut std::fs::File, out: &mut Vec<u8>) {
        use std::io::Read as _;
        let mut buf = [0u8; 1024];
        while let Ok(n) = file.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[cfg(unix)]
    fn wait_pid_gone(pid: libc::pid_t, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            // SAFETY: signal 0 probes whether the PID still exists.
            if unsafe { libc::kill(pid, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    #[cfg(unix)]
    #[test]
    fn single_dev_server_natural_exit_cleans_up_background_child_in_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("bg.pid");
        let script = format!("sleep 30 & echo $! > \"{}\"; exit 0", pid_file.display());
        let path_env = std::env::var("PATH").unwrap_or_default();
        let envs = HashMap::new();
        let cmd = ShellCommand {
            command: &script,
            cwd: dir.path(),
            path: &path_env,
            envs: &envs,
            remove_envs: &[],
        };
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let status = spawn_shell_with_endpoint(
            &cmd,
            None,
            EndpointDiscovery::required(false),
            stop_requested,
            Box::new(|_| {}),
            None,
        )
        .unwrap();
        assert!(status.success());

        let bg_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_pid_gone(bg_pid, std::time::Duration::from_secs(2)),
            "background child PID {bg_pid} must be terminated when single dev server exits"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_natural_exit_cleans_up_background_child() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_NATURAL_EXIT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let pid_file = dir.join("bg.pid");
            let script = format!(
                "sleep 30 & echo $! > \"{}\"; sleep 0.2; exit 0",
                pid_file.display()
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery::required(false),
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("bg.pid");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_natural_exit_cleans_up_background_child",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("foreground PTY natural-exit helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "helper failed: {status}");
        let bg_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_pid_gone(bg_pid, std::time::Duration::from_secs(2)),
            "background child PID {bg_pid} must be cleaned up on natural exit in shared foreground TTY mode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn single_dev_server_escalates_to_sigkill_when_worker_ignores_sigterm() {
        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let pid_file = dir.path().join("worker.pid");
        let script = format!(
            "(trap '' TERM; sleep 60) & echo $! > \"{0}\"; echo up > \"{1}\"; wait",
            pid_file.display(),
            ready_file.display()
        );
        let path_env = std::env::var("PATH").unwrap_or_default();
        let envs = HashMap::new();
        let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_trigger = std::sync::Arc::clone(&stop_requested);
        let ready_poll = ready_file;
        let stopper = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready_poll.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            stop_trigger.store(true, std::sync::atomic::Ordering::Release);
        });

        let _ = spawn_shell_with_endpoint_using(
            &ShellCommand {
                command: &script,
                cwd: dir.path(),
                path: &path_env,
                envs: &envs,
                remove_envs: &[],
            },
            None,
            EndpointDiscovery::required(false),
            stop_requested,
            Box::new(|_| {}),
            None,
            DevServerStopping {
                terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
                grace_timeout: std::time::Duration::from_millis(150),
            },
        )
        .unwrap();
        stopper.join().unwrap();

        let worker_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_pid_gone(worker_pid, std::time::Duration::from_secs(2)),
            "SIGTERM-ignoring worker PID {worker_pid} must be SIGKILLed after grace timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_sets_stop_requested_runs_shutdown_callback_delivers_single_sigint_and_skips_postdev()
     {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_CTRL_C_CHILD_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let log_file = dir.join("signals.log");
            let ready_file = dir.join("ready");
            let postdev_file = dir.join("postdev_ran");
            let shutdown_file = dir.join("shutdown_called");
            let stop_flag_file = dir.join("stop_requested");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     for (const sig of ['SIGINT', 'SIGTERM']) {{\n\
                       process.on(sig, () => {{\n\
                         fs.appendFileSync({:?}, sig + '\\n');\n\
                         setTimeout(() => process.exit(0), 100);\n\
                       }});\n\
                     }}\n\
                     fs.writeFileSync({:?}, String(!!process.stdin.isTTY));\n\
                     setInterval(() => {{}}, 1000);\n",
                    log_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let pkg = serde_json::json!({
                "name": "pty-ctrl-c-test",
                "version": "1.0.0",
                "scripts": {
                    "dev": format!("node \"{}\"", script_file.display()),
                    "postdev": format!("echo ran > \"{}\"", postdev_file.display()),
                }
            });
            std::fs::write(dir.join("package.json"), pkg.to_string()).unwrap();

            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let result = crate::script::run_dev_script_with_envs_and_config(
                &dir,
                &[],
                None,
                &[],
                &crate::bin_path::ManagedRuntimeHint::Unknown,
                None,
                crate::script::DevScriptEndpointOptions {
                    requested_port: None,
                    default_port: None,
                    default_envs: Vec::new(),
                    discovery: EndpointDiscovery::required(false),
                    stop_requested: std::sync::Arc::clone(&stop_requested),
                    on_endpoint: Box::new(|_| {}),
                    on_shutdown_started: Some(Box::new(move || {
                        std::fs::write(&shutdown_file, "1").map_err(LpmError::Io)
                    })),
                    on_environment_loaded: None,
                },
            );
            assert!(result.is_ok(), "run_dev_script failed: {result:?}");
            std::fs::write(
                &stop_flag_file,
                if stop_requested.load(std::sync::atomic::Ordering::Acquire) {
                    "true"
                } else {
                    "false"
                },
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let log_file = dir.path().join("signals.log");
        let postdev_file = dir.path().join("postdev_ran");
        let shutdown_file = dir.path().join("shutdown_called");
        let stop_flag_file = dir.path().join("stop_requested");

        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_sets_stop_requested_runs_shutdown_callback_delivers_single_sigint_and_skips_postdev",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!(
                    "PTY helper exited early with {status}: {}",
                    String::from_utf8_lossy(&output)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");
        assert_eq!(
            std::fs::read_to_string(&ready_file).unwrap().trim(),
            "true",
            "single dev server must see stdin.isTTY == true in a foreground PTY"
        );

        // Send Ctrl-C (ETX 0x03) through the PTY master.
        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("PTY child did not exit within 5s after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert!(
            status.success(),
            "PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );

        let content = std::fs::read_to_string(&log_file).unwrap_or_default();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines,
            vec!["SIGINT"],
            "terminal Ctrl-C must deliver a single SIGINT without a duplicate SIGTERM: {lines:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&stop_flag_file).unwrap().trim(),
            "true",
            "Ctrl-C must set stop_requested in LPM"
        );
        assert!(
            shutdown_file.exists(),
            "Ctrl-C must invoke on_shutdown_started"
        );
        assert!(
            !postdev_file.exists(),
            "Ctrl-C must skip postdev hook even when the server exits 0 from its SIGINT handler"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_z_suspends_and_resumes_cleanly() {
        use std::io::Write as _;

        const SHELL_ENV: &str = "LPM_SHELL_PTY_CTRL_Z_SHELL_DIR";
        const JOB_ENV: &str = "LPM_SHELL_PTY_CTRL_Z_JOB_DIR";

        if let Some(dir) = std::env::var_os(JOB_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     process.on('SIGINT', () => process.exit(0));\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery::required(false),
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        if let Some(dir) = std::env::var_os(SHELL_ENV) {
            use std::os::unix::process::CommandExt as _;

            let dir = std::path::PathBuf::from(dir);
            let stopped_file = dir.join("stopped");
            // SAFETY: `getpgrp` has no preconditions.
            let shell_pgrp = unsafe { libc::getpgrp() };
            let mut job_cmd = Command::new(std::env::current_exe().unwrap());
            job_cmd
                .args([
                    "--exact",
                    "shell::tests::foreground_pty_ctrl_z_suspends_and_resumes_cleanly",
                    "--nocapture",
                ])
                .env_remove(SHELL_ENV)
                .env(JOB_ENV, &dir)
                .process_group(0);
            let mut job = job_cmd.spawn().unwrap();
            let job_pid = libc::pid_t::try_from(job.id()).unwrap();
            with_sigttou_blocked(|| {
                // SAFETY: place the job in its own process group and grant it
                // foreground control of this session's controlling PTY.
                unsafe {
                    let _ = libc::setpgid(job_pid, job_pid);
                    assert_eq!(libc::tcsetpgrp(libc::STDIN_FILENO, job_pid), 0);
                }
            });

            // Wait for Ctrl-Z to suspend the foreground job.
            let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut stopped = false;
            while std::time::Instant::now() < stop_deadline {
                let mut wstatus: libc::c_int = 0;
                // SAFETY: `waitpid` with `WUNTRACED | WNOHANG` observes job stop.
                let res = unsafe {
                    libc::waitpid(job_pid, &mut wstatus, libc::WUNTRACED | libc::WNOHANG)
                };
                if res == job_pid && libc::WIFSTOPPED(wstatus) {
                    stopped = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(stopped, "foreground job was not suspended by Ctrl-Z");

            // Resume the job's process group (equivalent to `fg`) and signal test runner.
            // SAFETY: negative PID resumes the suspended foreground job process group.
            assert_eq!(unsafe { libc::kill(-job_pid, libc::SIGCONT) }, 0);
            std::fs::write(&stopped_file, "resumed").unwrap();

            let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let status = loop {
                if let Some(status) = job.try_wait().unwrap() {
                    break status;
                }
                if std::time::Instant::now() >= exit_deadline {
                    let _ = job.kill();
                    let _ = job.wait();
                    panic!("resumed foreground job did not exit after Ctrl-C");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            with_sigttou_blocked(|| {
                // SAFETY: restore foreground terminal control to the test shell.
                unsafe {
                    let _ = libc::tcsetpgrp(libc::STDIN_FILENO, shell_pgrp);
                }
            });
            assert!(status.success(), "resumed foreground job failed: {status}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let stopped_file = dir.path().join("stopped");
        let (mut shell_proc, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_z_suspends_and_resumes_cleanly",
            SHELL_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = shell_proc.try_wait() {
                panic!(
                    "PTY shell helper exited early with {status}: {}",
                    String::from_utf8_lossy(&output)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(ready_file.exists(), "PTY job did not become ready");

        // Send Ctrl-Z (SUB 0x1a) through the PTY master.
        master.write_all(&[0x1a]).unwrap();
        master.flush().unwrap();

        let resume_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !stopped_file.exists() && std::time::Instant::now() < resume_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = shell_proc.try_wait() {
                panic!(
                    "PTY shell helper exited before resume with {status}: {}",
                    String::from_utf8_lossy(&output)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            stopped_file.exists(),
            "Ctrl-Z must suspend the foreground PTY job and resume cleanly"
        );

        // Now send Ctrl-C (ETX 0x03) to stop the resumed job cleanly.
        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = shell_proc.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = shell_proc.kill();
                let _ = shell_proc.wait();
                panic!("resumed PTY shell helper did not exit within 5s after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert!(
            status.success(),
            "resumed PTY shell helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_tostop_does_not_suspend_parent_on_log_output() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_TOSTOP_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: "echo tostop-stdout-ok; echo tostop-stderr-ok >&2",
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery::required(false),
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_tostop_does_not_suspend_parent_on_log_output",
            CHILD_ENV,
            dir.path(),
            true,
        );
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            let mut wstatus: libc::c_int = 0;
            // SAFETY: check whether TOSTOP caused SIGTTOU suspension.
            let res =
                unsafe { libc::waitpid(child_pid, &mut wstatus, libc::WUNTRACED | libc::WNOHANG) };
            if res == child_pid {
                if libc::WIFSTOPPED(wstatus) {
                    // SAFETY: terminate suspended helper so test does not leak it.
                    unsafe {
                        let _ = libc::kill(-child_pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    panic!("parent was suspended by SIGTTOU under stty tostop");
                }
                assert!(
                    libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0,
                    "helper exited unexpectedly: wstatus={wstatus}"
                );
                break true;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("TOSTOP PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status);
        drain_pty_master(&mut master, &mut output);
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("tostop-stdout-ok") && text.contains("tostop-stderr-ok"),
            "expected forwarded logs under stty tostop, got: {text:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_kills_sigint_ignoring_server_after_grace() {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_IGNORE_SIGINT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let worker_pid_file = dir.join("worker.pid");
            let script = format!(
                "(trap '' INT TERM; sleep 60) & echo $! > \"{0}\"; trap '' INT TERM; echo up > \"{1}\"; sleep 60",
                worker_pid_file.display(),
                ready_file.display(),
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let _ = spawn_shell_with_endpoint_using(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery::required(false),
                stop_requested,
                Box::new(|_| {}),
                None,
                DevServerStopping {
                    terminate: None::<
                        fn(&mut std::process::Child) -> std::io::Result<std::process::ExitStatus>,
                    >,
                    grace_timeout: std::time::Duration::from_millis(150),
                },
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let worker_pid_file = dir.path().join("worker.pid");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_kills_sigint_ignoring_server_after_grace",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");
        // Give the wait loop one tick to snapshot the background worker before Ctrl-C.
        std::thread::sleep(std::time::Duration::from_millis(100));

        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("SIGINT-ignoring PTY child did not exit within 5s after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert!(status.success(), "PTY helper failed: {status}");

        let worker_pid: libc::pid_t = std::fs::read_to_string(&worker_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_pid_gone(worker_pid, std::time::Duration::from_secs(2)),
            "SIGINT-ignoring worker PID {worker_pid} must be SIGKILLed after grace timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_immediate_exit_cleans_up_background_child_without_delay() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_IMMEDIATE_EXIT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let pid_file = dir.join("bg.pid");
            let script = format!(
                "sleep 45 >/dev/null 2>&1 & echo $! > \"{}\"; exit 3",
                pid_file.display()
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert_eq!(status.code(), Some(3));
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("bg.pid");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_immediate_exit_cleans_up_background_child_without_delay",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("immediate-exit foreground PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "helper failed: {status}");
        let bg_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            wait_pid_gone(bg_pid, std::time::Duration::from_secs(2)),
            "background child PID {bg_pid} must be killed even when foreground server exits immediately without sleeping"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_preserves_detached_daemon_and_exits_promptly() {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_DETACHED_DAEMON_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let daemon_pid_file = dir.join("daemon.pid");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     const {{ spawn }} = require('child_process');\n\
                     const daemon = spawn('sleep', ['300'], {{ detached: true, stdio: 'ignore' }});\n\
                     daemon.unref();\n\
                     fs.writeFileSync({:?}, String(daemon.pid));\n\
                     process.on('SIGINT', () => process.exit(0));\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    daemon_pid_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let daemon_pid_file = dir.path().join("daemon.pid");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_preserves_detached_daemon_and_exits_promptly",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        let daemon_pid: libc::pid_t = std::fs::read_to_string(&daemon_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        struct KillOnDrop(libc::pid_t);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                // SAFETY: terminates the detached test sleep daemon created by this test.
                unsafe {
                    let _ = libc::kill(self.0, libc::SIGKILL);
                }
            }
        }
        let _daemon_cleanup = KillOnDrop(daemon_pid);

        let sent_at = std::time::Instant::now();
        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("detached-daemon PTY helper timed out after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let elapsed = sent_at.elapsed();
        assert!(status.success(), "PTY helper failed: {status}");
        assert!(
            elapsed < std::time::Duration::from_millis(1200),
            "Ctrl-C must exit promptly without stalling on a detached daemon (elapsed={elapsed:?})"
        );

        // SAFETY: signal 0 verifies the detached daemon is still alive after Ctrl-C.
        assert_eq!(
            unsafe { libc::kill(daemon_pid, 0) },
            0,
            "detached setsid daemon PID {daemon_pid} must survive Ctrl-C"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_idle_dev_server_spawns_zero_ps_subprocesses() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_ZERO_PS_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let script = format!("echo ready > \"{}\"; sleep 30", ready_file.display());
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let shim_bin = dir.path().join("bin");
        std::fs::create_dir_all(&shim_bin).unwrap();
        let ps_log = dir.path().join("ps_calls.log");
        let ps_shim = shim_bin.join("ps");
        std::fs::write(
            &ps_shim,
            format!(
                "#!/bin/sh\necho called >> \"{}\"\nexec /bin/ps \"$@\"\n",
                ps_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ps_shim, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ready_file = dir.path().join("ready");
        let prev_path = std::env::var("PATH").unwrap_or_default();
        let test_path = format!("{}:{}", shim_bin.display(), prev_path);

        // Spawn helper with our `ps` shim first in PATH.
        let (mut master_file, slave_fd) = open_pty_pair(false);

        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "shell::tests::foreground_pty_idle_dev_server_spawns_zero_ps_subprocesses",
            "--nocapture",
        ])
        .env(CHILD_ENV, dir.path())
        .env("PATH", &test_path)
        .stdin(Stdio::from(slave_fd.try_clone().unwrap()))
        .stdout(Stdio::from(slave_fd.try_clone().unwrap()))
        .stderr(Stdio::from(slave_fd.try_clone().unwrap()));
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: async-signal-safe `setsid` and `ioctl(TIOCSCTTY)`.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "dragonfly",
                        target_os = "ios"
                    ))]
                    let tiocsctty = libc::c_ulong::from(libc::TIOCSCTTY);
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "dragonfly",
                        target_os = "ios"
                    )))]
                    let tiocsctty = libc::TIOCSCTTY;
                    if libc::ioctl(libc::STDIN_FILENO, tiocsctty, 0 as libc::c_int) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = cmd.spawn().unwrap();
        drop(slave_fd);

        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master_file, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        // Let the server sit idle for 400ms (8 wait-loop ticks).
        let idle_until = std::time::Instant::now() + std::time::Duration::from_millis(400);
        while std::time::Instant::now() < idle_until {
            drain_pty_master(&mut master_file, &mut output);
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        master_file.write_all(&[0x03]).unwrap();
        master_file.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master_file, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("idle PTY helper timed out after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "PTY helper failed: {status}");
        let ps_calls = std::fs::read_to_string(&ps_log)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            ps_calls, 0,
            "idle foreground-TTY dev server must spawn zero `ps` subprocesses, got {ps_calls}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_directed_kill_sigint_forwards_graceful_signal_promptly() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_DIRECTED_SIGINT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let log_file = dir.join("signals.log");
            let ready_file = dir.join("ready");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     for (const sig of ['SIGINT', 'SIGTERM']) {{\n\
                       process.on(sig, () => {{\n\
                         fs.appendFileSync({:?}, sig + '\\n');\n\
                         process.exit(0);\n\
                       }});\n\
                     }}\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    log_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let log_file = dir.path().join("signals.log");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_directed_kill_sigint_forwards_graceful_signal_promptly",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        // Send a process-directed `kill -INT <lpm_pid>` from a non-ptmx sender
        // (matching real shell `kill` / `/bin/kill` rather than the PTY master holder).
        let sent_at = std::time::Instant::now();
        let mut sender = Command::new("/bin/sh")
            .args(["-c", &format!("kill -INT {child_pid}; sleep 2")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = sender.kill();
                let _ = sender.wait();
                panic!("PTY helper timed out after directed kill -INT");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let elapsed = sent_at.elapsed();
        let _ = sender.kill();
        let _ = sender.wait();
        assert!(status.success(), "PTY helper failed: {status}");
        assert!(
            elapsed < std::time::Duration::from_millis(1000),
            "directed kill -INT must forward a graceful signal immediately (elapsed={elapsed:?})"
        );
        let content = std::fs::read_to_string(&log_file).unwrap_or_default();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines,
            vec!["SIGINT"],
            "child must receive one forwarded graceful SIGINT from directed kill -INT: {lines:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_delivers_single_sigint_and_allows_800ms_graceful_shutdown() {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_800MS_SHUTDOWN_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let log_file = dir.join("signals.log");
            let done_file = dir.join("done");
            let ready_file = dir.join("ready");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     process.on('SIGINT', () => {{\n\
                       fs.appendFileSync({:?}, 'SIGINT\\n');\n\
                       setTimeout(() => {{\n\
                         fs.writeFileSync({:?}, 'completed-800ms');\n\
                         process.exit(0);\n\
                       }}, 800);\n\
                     }});\n\
                     process.on('SIGTERM', () => {{\n\
                       fs.appendFileSync({:?}, 'SIGTERM\\n');\n\
                     }});\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    log_file.display().to_string(),
                    done_file.display().to_string(),
                    log_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let log_file = dir.path().join("signals.log");
        let done_file = dir.path().join("done");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_delivers_single_sigint_and_allows_800ms_graceful_shutdown",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("800ms shutdown PTY helper timed out after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "PTY helper failed: {status}");
        assert_eq!(
            std::fs::read_to_string(&done_file).unwrap_or_default(),
            "completed-800ms",
            "800ms graceful shutdown handler must complete cleanly on Ctrl-C"
        );
        let lines: Vec<String> = std::fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            lines,
            vec!["SIGINT".to_string()],
            "terminal Ctrl-C must deliver exactly one SIGINT and zero follow-up signals during 800ms shutdown: {lines:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn own_process_group_kill_sigint_sends_sigterm_to_background_job() {
        const CHILD_ENV: &str = "LPM_SHELL_OWN_PGRP_KILL_INT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let cleaned_file = dir.join("cleaned");
            let worker_script = dir.join("w.sh");
            std::fs::write(
                &worker_script,
                format!(
                    "trap 'echo got-term > \"{}\"; exit 0' TERM\n\
                     echo up > \"{}\"\n\
                     while true; do sleep 1; done\n",
                    cleaned_file.display(),
                    ready_file.display(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("sh \"{}\" & wait", worker_script.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let cleaned_file = dir.path().join("cleaned");
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shell::tests::own_process_group_kill_sigint_sends_sigterm_to_background_job",
                "--nocapture",
            ])
            .env(CHILD_ENV, dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            if let Ok(Some(status)) = helper.try_wait() {
                panic!("helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            ready_file.exists(),
            "background worker did not become ready"
        );

        let sent_at = std::time::Instant::now();
        let kill_status = Command::new("/bin/kill")
            .args(["-INT", &helper.id().to_string()])
            .status()
            .unwrap();
        assert!(kill_status.success());

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            if let Some(status) = helper.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = helper.kill();
                let _ = helper.wait();
                panic!("own-pgrp helper timed out after kill -INT");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let elapsed = sent_at.elapsed();
        assert!(status.success(), "helper failed: {status}");
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "own-pgrp stop must send SIGTERM to background & job rather than waiting 2s for SIGKILL (elapsed={elapsed:?})"
        );
        assert_eq!(
            std::fs::read_to_string(&cleaned_file)
                .unwrap_or_default()
                .trim(),
            "got-term",
            "background & job must receive SIGTERM on stop in own-process-group mode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_preserves_exited_baseline_sibling_orphan_and_lpm_helper_grandchild() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_POSITIVE_ORPHAN_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let sibling_pid_file = dir.join("sibling.pid");
            let helper_pid_file = dir.join("helper.pid");
            let dev_bg_pid_file = dir.join("dev_bg.pid");

            // 1. Baseline sibling in LPM's process group is alive when `spawn_shell_with_endpoint`
            //    captures its baseline, then spawns an orphan `sleep 45` and exits (simulating
            //    `sh api.sh &`). Its orphan is NOT in the baseline map itself.
            let mut baseline_sibling = Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!(
                        "sleep 0.1; sleep 45 >/dev/null 2>&1 & echo $! > \"{}\"",
                        sibling_pid_file.display()
                    ),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            // 2. Spawn an unrelated LPM helper child in the same process group during the run
            //    that spawns an orphaned grandchild and exits while the dev server is running.
            let helper_pid_file_thread = helper_pid_file.clone();
            let helper_thread = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(80));
                let _ = Command::new("/bin/sh")
                    .args([
                        "-c",
                        &format!(
                            "sleep 45 >/dev/null 2>&1 & echo $! > \"{}\"",
                            helper_pid_file_thread.display()
                        ),
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            });

            // 3. Dev server spawns its own orphan and exits cleanly after the sibling/helper have exited.
            let script = format!(
                "sleep 45 >/dev/null 2>&1 & echo $! > \"{}\"; sleep 0.35; exit 0",
                dev_bg_pid_file.display()
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let dev_status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            let _ = baseline_sibling.wait();
            helper_thread.join().unwrap();
            assert!(dev_status.success());

            // Verify survival BEFORE this PTY session leader exits (exiting a session
            // leader causes the kernel to SIGHUP its entire foreground process group).
            let sibling_pid: libc::pid_t = std::fs::read_to_string(&sibling_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let helper_pid: libc::pid_t = std::fs::read_to_string(&helper_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let dev_bg_pid: libc::pid_t = std::fs::read_to_string(&dev_bg_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();

            struct KillMany([libc::pid_t; 3]);
            impl Drop for KillMany {
                fn drop(&mut self) {
                    for pid in self.0 {
                        // SAFETY: terminates test sleep processes spawned by this test.
                        unsafe {
                            let _ = libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
            }
            let _cleanup = KillMany([sibling_pid, helper_pid, dev_bg_pid]);

            assert!(
                wait_pid_gone(dev_bg_pid, std::time::Duration::from_secs(2)),
                "dev server's own background orphan PID {dev_bg_pid} must be killed"
            );
            // SAFETY: signal 0 verifies unrelated orphans survived dev exit untouched.
            assert_eq!(
                unsafe { libc::kill(sibling_pid, 0) },
                0,
                "exited baseline sibling's orphan PID {sibling_pid} must NOT be killed"
            );
            // SAFETY: signal 0 verifies LPM helper's orphaned grandchild survived dev exit untouched.
            assert_eq!(
                unsafe { libc::kill(helper_pid, 0) },
                0,
                "LPM helper's orphaned grandchild PID {helper_pid} must NOT be killed"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_preserves_exited_baseline_sibling_orphan_and_lpm_helper_grandchild",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("positive-orphan PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "positive-orphan PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_unresponsive_root_sigkill_preserves_detached_daemon() {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_UNRESPONSIVE_DETACHED_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let daemon_pid_file = dir.join("daemon.pid");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     const {{ spawn }} = require('child_process');\n\
                     const daemon = spawn('sleep', ['300'], {{ detached: true, stdio: 'ignore' }});\n\
                     daemon.unref();\n\
                     fs.writeFileSync({:?}, String(daemon.pid));\n\
                     process.on('SIGINT', () => {{}});\n\
                     process.on('SIGTERM', () => {{}});\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    daemon_pid_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint_using(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
                DevServerStopping {
                    terminate: None::<
                        fn(&mut std::process::Child) -> std::io::Result<std::process::ExitStatus>,
                    >,
                    grace_timeout: std::time::Duration::from_millis(150),
                },
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let daemon_pid_file = dir.path().join("daemon.pid");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_unresponsive_root_sigkill_preserves_detached_daemon",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        let daemon_pid: libc::pid_t = std::fs::read_to_string(&daemon_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        struct KillOnDrop(libc::pid_t);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                // SAFETY: terminates the detached test sleep daemon created by this test.
                unsafe {
                    let _ = libc::kill(self.0, libc::SIGKILL);
                }
            }
        }
        let _daemon_cleanup = KillOnDrop(daemon_pid);

        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("unresponsive-root PTY helper timed out after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "PTY helper failed: {status}");
        // SAFETY: signal 0 verifies the detached daemon survived SIGKILL of the unresponsive root.
        assert_eq!(
            unsafe { libc::kill(daemon_pid, 0) },
            0,
            "detached setsid daemon PID {daemon_pid} must survive forced SIGKILL of unresponsive root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_waits_for_worker_cleanup_after_immediate_root_exit() {
        use std::io::Write as _;

        const CHILD_ENV: &str = "LPM_SHELL_PTY_WORKER_CLEANUP_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let worker_done_file = dir.join("worker_done");
            let root_script = dir.join("root.js");
            let worker_script = dir.join("worker.js");
            std::fs::write(
                &worker_script,
                format!(
                    "const fs = require('fs');\n\
                     process.on('SIGINT', () => {{\n\
                       setTimeout(() => {{\n\
                         fs.writeFileSync({:?}, 'worker-cleaned');\n\
                         process.exit(0);\n\
                       }}, 400);\n\
                     }});\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    worker_done_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            std::fs::write(
                &root_script,
                format!(
                    "const {{ spawn }} = require('child_process');\n\
                     spawn(process.execPath, [{:?}], {{ stdio: 'inherit' }});\n\
                     process.on('SIGINT', () => process.exit(0));\n\
                     setInterval(() => {{}}, 1000);\n",
                    worker_script.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", root_script.display());
            let _ = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let worker_done_file = dir.path().join("worker_done");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_waits_for_worker_cleanup_after_immediate_root_exit",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "worker did not become ready");

        let sent_at = std::time::Instant::now();
        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("worker-cleanup PTY helper timed out after Ctrl-C");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let elapsed = sent_at.elapsed();
        assert!(status.success(), "PTY helper failed: {status}");
        assert_eq!(
            std::fs::read_to_string(&worker_done_file).unwrap_or_default(),
            "worker-cleaned",
            "400ms shutdown worker must finish cleanly within grace after immediate root exit"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "helper must exit once worker finishes rather than stalling to 2s grace (elapsed={elapsed:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_natural_exit_cleans_up_node_process_title_orphan() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_NODE_TITLE_ORPHAN_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let worker_pid_file = dir.join("worker.pid");
            let ready_file = dir.join("ready");
            let parent_script = dir.join("parent.js");
            let worker_script = dir.join("worker.js");
            std::fs::write(
                &worker_script,
                format!(
                    "const fs = require('fs');\n\
                     process.title = 'next-server';\n\
                     fs.writeFileSync({:?}, String(process.pid));\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    worker_pid_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            // Spawn an intermediate shell that forks the Node worker (so Node's
            // parent_unique_id is NOT root_unique_id) and exits once ready.
            std::fs::write(
                &parent_script,
                format!(
                    "const {{ spawn }} = require('child_process');\n\
                     const fs = require('fs');\n\
                     spawn(process.execPath, [{:?}], {{ stdio: 'ignore' }}).unref();\n\
                     const poll = setInterval(() => {{\n\
                       if (fs.existsSync({:?})) {{ clearInterval(poll); process.exit(0); }}\n\
                     }}, 20);\n",
                    worker_script.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", parent_script.display());
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            let worker_pid: libc::pid_t = std::fs::read_to_string(&worker_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                wait_pid_gone(worker_pid, std::time::Duration::from_secs(2)),
                "Node worker PID {worker_pid} with modified process.title must be killed on dev exit"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_natural_exit_cleans_up_node_process_title_orphan",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("node process.title orphan PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "node process.title orphan PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_natural_exit_cleans_up_sleep_grandchild_under_live_subshell() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_SUBSHELL_SLEEP_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let grandchild_pid_file = dir.join("grandchild.pid");
            let ready_file = dir.join("ready");
            // Live subshell spawns `/bin/sleep 45` (Apple SIP binary) as a grandchild
            // while holding no stdio pipe, then waits; root shell exits immediately.
            let script = format!(
                "(/bin/sleep 45 >/dev/null 2>&1 & echo $! > \"{0}\"; echo ok > \"{1}\"; wait) >/dev/null 2>&1 &\n\
                 while [ ! -f \"{1}\" ]; do /bin/sleep 0.02; done\n\
                 exit 0",
                grandchild_pid_file.display(),
                ready_file.display(),
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            let grandchild_pid: libc::pid_t = std::fs::read_to_string(&grandchild_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                wait_pid_gone(grandchild_pid, std::time::Duration::from_secs(2)),
                "grandchild /bin/sleep PID {grandchild_pid} under live subshell must be killed on dev exit"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_natural_exit_cleans_up_sleep_grandchild_under_live_subshell",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("subshell grandchild PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "subshell grandchild PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_master_holder_directed_kill_sigint_runs_graceful_fallback_before_sigkill() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_MASTER_KILL_INT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let done_file = dir.join("done");
            let ready_file = dir.join("ready");
            let script_file = dir.join("srv.js");
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     for (const sig of ['SIGINT', 'SIGTERM']) {{\n\
                       process.on(sig, () => {{\n\
                         fs.writeFileSync({:?}, 'graceful-' + sig);\n\
                         process.exit(0);\n\
                       }});\n\
                     }}\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    done_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", script_file.display());
            let _ = spawn_shell_with_endpoint_using(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
                DevServerStopping {
                    terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
                    grace_timeout: std::time::Duration::from_millis(800),
                },
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let done_file = dir.path().join("done");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_master_holder_directed_kill_sigint_runs_graceful_fallback_before_sigkill",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "PTY child did not become ready");

        // Send directed `kill(pid, SIGINT)` directly from this PTY-master-holding process.
        // SAFETY: positive PID targets only the PTY helper spawned by this test.
        assert_eq!(unsafe { libc::kill(child_pid, libc::SIGINT) }, 0);

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("PTY helper timed out after master-holder directed kill -INT");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "PTY helper failed: {status}");
        let done = std::fs::read_to_string(&done_file).unwrap_or_default();
        assert!(
            done == "graceful-SIGTERM" || done == "graceful-SIGINT",
            "child must receive a graceful signal before SIGKILL even when directed kill -INT came from PTY master holder: {done:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_ctrl_c_preserves_full_two_second_grace_for_slow_sigint_handler() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_1700MS_SIGINT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let done_file = dir.join("done");
            let script_file = dir.join("slow_sigint.js");
            // Only handles SIGINT (default SIGTERM terminates immediately).
            // Takes 1700ms to finish, which fits within the full 2.0s Ctrl+C grace window.
            std::fs::write(
                &script_file,
                format!(
                    "const fs = require('fs');\n\
                     process.once('SIGINT', () => {{\n\
                       setTimeout(() => {{\n\
                         fs.writeFileSync({:?}, 'finished-1700ms');\n\
                         process.exit(0);\n\
                       }}, 1700);\n\
                     }});\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    done_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            // Replace `/bin/sh` with `node` so shells like `dash` do not re-raise
            // SIGINT after `node` finishes its graceful shutdown with exit status 0.
            let cmd_str = format!("exec node \"{}\"", script_file.display());
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(
                status.success(),
                "1700ms SIGINT handler exited with {status}"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let done_file = dir.path().join("done");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_ctrl_c_preserves_full_two_second_grace_for_slow_sigint_handler",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            ready_file.exists(),
            "slow SIGINT server did not become ready"
        );

        use std::io::Write as _;
        master.write_all(&[0x03]).unwrap();
        master.flush().unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("1700ms SIGINT PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "1700ms SIGINT server must complete cleanly within 2.0s Ctrl+C grace: {status} ({})",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(
            std::fs::read_to_string(&done_file).unwrap_or_default(),
            "finished-1700ms"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_master_holder_directed_kill_sigint_delivers_graceful_sigterm_to_worker_after_early_root_exit()
     {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_MASTER_KILL_EARLY_ROOT_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let ready_file = dir.join("ready");
            let sigint_sent_file = dir.join("sigint_sent");
            let worker_done_file = dir.join("worker_done");
            let root_script = dir.join("root.js");
            let worker_script = dir.join("worker.js");
            std::fs::write(
                &worker_script,
                format!(
                    "const fs = require('fs');\n\
                     for (const sig of ['SIGTERM', 'SIGINT']) {{\n\
                       process.on(sig, () => {{\n\
                         fs.writeFileSync({:?}, 'worker-graceful-' + sig);\n\
                         process.exit(0);\n\
                       }});\n\
                     }}\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    worker_done_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            // Root spawns worker and exits only after the test signals SIGINT to LPM,
            // leaving the worker alive during the stop grace window without a timing race.
            std::fs::write(
                &root_script,
                format!(
                    "const {{ spawn }} = require('child_process');\n\
                     const fs = require('fs');\n\
                     spawn(process.execPath, [{:?}], {{ stdio: 'ignore' }}).unref();\n\
                     const poll = setInterval(() => {{\n\
                       if (fs.existsSync({:?})) {{\n\
                         clearInterval(poll);\n\
                         process.exit(0);\n\
                       }}\n\
                     }}, 15);\n",
                    worker_script.display().to_string(),
                    sigint_sent_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cmd_str = format!("node \"{}\"", root_script.display());
            let _ = spawn_shell_with_endpoint_using(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
                DevServerStopping {
                    terminate: None::<fn(&mut std::process::Child) -> std::io::Result<ExitStatus>>,
                    grace_timeout: std::time::Duration::from_millis(500),
                },
            )
            .unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ready_file = dir.path().join("ready");
        let sigint_sent_file = dir.path().join("sigint_sent");
        let worker_done_file = dir.path().join("worker_done");
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_master_holder_directed_kill_sigint_delivers_graceful_sigterm_to_worker_after_early_root_exit",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let child_pid = libc::pid_t::try_from(child.id()).unwrap();
        let mut output = Vec::new();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < ready_deadline {
            drain_pty_master(&mut master, &mut output);
            if let Ok(Some(status)) = child.try_wait() {
                panic!("PTY helper exited early with {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        assert!(ready_file.exists(), "worker did not become ready");

        // Send directed `kill(pid, SIGINT)` directly from this PTY-master-holding process,
        // then signal the root process to exit while LPM handles the stop.
        // SAFETY: positive PID targets only the PTY helper spawned by this test.
        assert_eq!(unsafe { libc::kill(child_pid, libc::SIGINT) }, 0);
        std::fs::write(&sigint_sent_file, "sent").unwrap();

        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("early-root-exit PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(status.success(), "PTY helper failed: {status}");
        let done = std::fs::read_to_string(&worker_done_file).unwrap_or_default();
        assert!(
            done == "worker-graceful-SIGTERM" || done == "worker-graceful-SIGINT",
            "surviving worker after early root exit must receive graceful signal before SIGKILL: {done:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_natural_exit_cleans_up_pipe_holding_sip_grandchild_orphan() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_PIPE_SIP_GRANDCHILD_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let grandchild_pid_file = dir.join("grandchild.pid");
            // Intermediate subshell spawns Apple SIP `/bin/sleep 45` holding LPM's
            // stdout pipe, writes its PID, and exits; then root exits immediately.
            // Neither root_unique_id nor KERN_PROCARGS2 proves ownership on macOS,
            // so cleanup relies on LPM's live stdout pipe-holder proof.
            let script = format!(
                "(/bin/sleep 45 & echo $! > \"{}\"); exit 0",
                grandchild_pid_file.display(),
            );
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &script,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            let grandchild_pid: libc::pid_t = std::fs::read_to_string(&grandchild_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                wait_pid_gone(grandchild_pid, std::time::Duration::from_secs(2)),
                "pipe-holding SIP grandchild /bin/sleep PID {grandchild_pid} must be killed on dev exit"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_natural_exit_cleans_up_pipe_holding_sip_grandchild_orphan",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("pipe-holding SIP grandchild PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "pipe-holding SIP grandchild PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[test]
    fn endpoint_output_reader_clears_pipe_liveness_flag_before_closing_stream() {
        struct DropCheckingReader {
            is_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
            observed_cleared_before_drop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        impl std::io::Read for DropCheckingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }

        impl Drop for DropCheckingReader {
            fn drop(&mut self) {
                let cleared = !self.is_open.load(std::sync::atomic::Ordering::Acquire);
                self.observed_cleared_before_drop
                    .store(cleared, std::sync::atomic::Ordering::Release);
            }
        }

        let is_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let observed_cleared_before_drop =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tx, _rx) = std::sync::mpsc::sync_channel(4);
        let handle = spawn_endpoint_output_reader(
            Some(DropCheckingReader {
                is_open: std::sync::Arc::clone(&is_open),
                observed_cleared_before_drop: std::sync::Arc::clone(&observed_cleared_before_drop),
            }),
            false,
            tx,
            Some(std::sync::Arc::clone(&is_open)),
        );
        handle.join().unwrap();
        assert!(
            !is_open.load(std::sync::atomic::Ordering::Acquire),
            "pipe liveness flag must be cleared when reader finishes"
        );
        assert!(
            observed_cleared_before_drop.load(std::sync::atomic::Ordering::Acquire),
            "pipe liveness flag must be cleared strictly before stream is dropped and FD closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreground_pty_natural_exit_cleans_up_exact_fit_node_process_title_orphan() {
        const CHILD_ENV: &str = "LPM_SHELL_PTY_EXACT_FIT_NODE_TITLE_ORPHAN_DIR";
        if let Some(dir) = std::env::var_os(CHILD_ENV) {
            let dir = std::path::PathBuf::from(dir);
            let worker_pid_file = dir.join("worker.pid");
            let ready_file = dir.join("ready");
            let parent_script = dir.join("parent.js");
            let worker_script = dir.join("worker.js");
            // Overwrite the entire argv span with an exact-fit title (0 extra NULs)
            // while LPM_DEV_RUN_ID sits at env index 0 and argc = 6.
            std::fs::write(
                &worker_script,
                format!(
                    "const fs = require('fs');\n\
                     process.title = 'x'.repeat(2048);\n\
                     fs.writeFileSync({:?}, String(process.pid));\n\
                     fs.writeFileSync({:?}, 'ready');\n\
                     setInterval(() => {{}}, 1000);\n",
                    worker_pid_file.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            std::fs::write(
                &parent_script,
                format!(
                    "const {{ spawn }} = require('child_process');\n\
                     const fs = require('fs');\n\
                     spawn(process.execPath, [{:?}, 'a', 'b', 'c', 'd'], {{\n\
                       stdio: 'ignore',\n\
                       env: {{ LPM_DEV_RUN_ID: process.env.LPM_DEV_RUN_ID }},\n\
                     }}).unref();\n\
                     const poll = setInterval(() => {{\n\
                       if (fs.existsSync({:?})) {{ clearInterval(poll); process.exit(0); }}\n\
                     }}, 20);\n",
                    worker_script.display().to_string(),
                    ready_file.display().to_string(),
                ),
            )
            .unwrap();
            let path_env = std::env::var("PATH").unwrap_or_default();
            let envs = HashMap::new();
            let stop_requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            // Keep `/bin/sh` as root (via `; true`) so `parent.js` has a distinct
            // unique_id from `root_unique_id` and cleanup must prove ownership via
            // `KERN_PROCARGS2` on macOS.
            let cmd_str = format!("node \"{}\"; true", parent_script.display());
            let status = spawn_shell_with_endpoint(
                &ShellCommand {
                    command: &cmd_str,
                    cwd: &dir,
                    path: &path_env,
                    envs: &envs,
                    remove_envs: &[],
                },
                None,
                EndpointDiscovery {
                    timeout: std::time::Duration::ZERO,
                    required: false,
                },
                stop_requested,
                Box::new(|_| {}),
                None,
            )
            .unwrap();
            assert!(status.success());
            let worker_pid: libc::pid_t = std::fs::read_to_string(&worker_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            struct KillOnDrop(libc::pid_t);
            impl Drop for KillOnDrop {
                fn drop(&mut self) {
                    // SAFETY: terminates the test worker if the assertion below fails.
                    unsafe {
                        let _ = libc::kill(self.0, libc::SIGKILL);
                    }
                }
            }
            let _cleanup = KillOnDrop(worker_pid);
            assert!(
                wait_pid_gone(worker_pid, std::time::Duration::from_secs(2)),
                "Node worker PID {worker_pid} with exact-fit process.title and env index 0 must be killed on dev exit"
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut child, mut master) = spawn_pty_test_helper(
            "shell::tests::foreground_pty_natural_exit_cleans_up_exact_fit_node_process_title_orphan",
            CHILD_ENV,
            dir.path(),
            false,
        );
        let mut output = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            drain_pty_master(&mut master, &mut output);
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("exact-fit process.title orphan PTY helper timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "exact-fit process.title orphan PTY helper failed: {status} ({})",
            String::from_utf8_lossy(&output)
        );
    }

    #[test]
    fn shared_capture_drains_active_stream_and_slow_stdio_past_idle_grace() {
        let (tx, rx) = std::sync::mpsc::channel::<&'static [u8]>();
        struct ChannelReader(std::sync::mpsc::Receiver<&'static [u8]>);
        impl std::io::Read for ChannelReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv() {
                    Ok(bytes) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        let idle_grace = std::time::Duration::from_millis(120);
        let absolute_cap = std::time::Duration::from_secs(5);
        let shared =
            SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
        let reader_shared = std::sync::Arc::clone(&shared);
        let (stdio_started_tx, stdio_started_rx) = std::sync::mpsc::channel();
        let (stdio_release_tx, stdio_release_rx) = std::sync::mpsc::channel();
        let first_line_blocked = std::sync::atomic::AtomicBool::new(false);

        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(ChannelReader(rx), &reader_shared, |_| {
                reader_shared.write_stdio(|| {
                    if !first_line_blocked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let _ = stdio_started_tx.send(());
                        let _ = stdio_release_rx.recv();
                    }
                    std::ops::ControlFlow::Continue(())
                })
            });
        });

        tx.send(b"line-1\n").unwrap();
        stdio_started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader should enter slow stdio write");

        let feeder = std::thread::spawn(move || {
            // Keep the first stdio write blocked well past `idle_grace` so the
            // waiter must honor `writing_to_stdio` without truncating.
            std::thread::sleep(std::time::Duration::from_millis(220));
            let _ = stdio_release_tx.send(());
            let _ = tx.send(b"line-2\n");
            let _ = tx.send(b"line-3\n");
            drop(tx);
        });

        let drained = wait_for_shared_capture(
            &shared,
            handle,
            std::time::Instant::now(),
            idle_grace,
            absolute_cap,
            POST_EXIT_PIPE_ALLOWANCE_BYTES,
            |_| {},
        );
        feeder.join().unwrap();
        assert!(
            !drained.stopped_early,
            "active stream with slow downstream stdio must never truncate"
        );
        assert_eq!(drained.output, "line-1\nline-2\nline-3\n");
    }

    #[test]
    fn shared_capture_does_not_charge_blocked_stdio_write_against_absolute_cap() {
        let (tx, rx) = std::sync::mpsc::channel::<&'static [u8]>();
        struct ChannelReader(std::sync::mpsc::Receiver<&'static [u8]>);
        impl std::io::Read for ChannelReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv() {
                    Ok(bytes) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        let idle_grace = std::time::Duration::from_millis(200);
        let absolute_cap = std::time::Duration::from_millis(150);
        let shared =
            SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
        let reader_shared = std::sync::Arc::clone(&shared);
        let (stdio_started_tx, stdio_started_rx) = std::sync::mpsc::channel();
        let (stdio_release_tx, stdio_release_rx) = std::sync::mpsc::channel();
        let first_line_blocked = std::sync::atomic::AtomicBool::new(false);
        let delivered = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let delivered_reader = std::sync::Arc::clone(&delivered);

        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(ChannelReader(rx), &reader_shared, |line| {
                reader_shared.write_stdio(|| {
                    if !first_line_blocked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let _ = stdio_started_tx.send(());
                        let _ = stdio_release_rx.recv();
                    }
                    delivered_reader.lock().unwrap().push(line.to_owned());
                    std::ops::ControlFlow::Continue(())
                })
            });
        });

        tx.send(b"line-1\n").unwrap();
        stdio_started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("reader should enter blocked stdio write");

        let feeder = std::thread::spawn(move || {
            // Block in write_stdio longer than absolute_cap, then deliver the rest of the stream.
            std::thread::sleep(std::time::Duration::from_millis(260));
            let _ = stdio_release_tx.send(());
            let _ = tx.send(b"line-2\nline-3\n");
            drop(tx);
        });

        let drained = wait_for_shared_capture(
            &shared,
            handle,
            std::time::Instant::now(),
            idle_grace,
            absolute_cap,
            POST_EXIT_PIPE_ALLOWANCE_BYTES,
            |_| {},
        );
        feeder.join().unwrap();
        assert!(
            !drained.stopped_early,
            "blocked write_stdio lasting longer than absolute_cap must not truncate"
        );
        assert_eq!(drained.output, "line-1\nline-2\nline-3\n");
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![
                "line-1".to_string(),
                "line-2".to_string(),
                "line-3".to_string()
            ]
        );
    }

    #[test]
    fn shared_capture_abandons_idle_orphaned_pipe_and_flushes_unterminated_line() {
        let (tx, rx) = std::sync::mpsc::channel::<&'static [u8]>();
        struct ChannelReader(std::sync::mpsc::Receiver<&'static [u8]>);
        impl std::io::Read for ChannelReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.recv() {
                    Ok(bytes) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        let secret = "super-secret-token-value-12345";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("TEST_SECRET", secret),
        ]);
        let masker = lpm_common::secret_mask::ActiveStreamMasker::from_pattern_set(patterns);

        tx.send(b"initial\nERR-NO-NEWLINE").unwrap();
        let emitted_after_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let emitted_clone = std::sync::Arc::clone(&emitted_after_cancel);
        let shared = SharedStreamCapture::new(masker);
        let reader_shared = std::sync::Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(ChannelReader(rx), &reader_shared, |line| {
                reader_shared.write_stdio(|| {
                    if line == "late" {
                        emitted_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    std::ops::ControlFlow::Continue(())
                })
            });
        });

        let mut flushed_to_live = Vec::new();
        let drained = wait_for_shared_capture(
            &shared,
            handle,
            std::time::Instant::now(),
            std::time::Duration::from_millis(60),
            std::time::Duration::from_secs(5),
            POST_EXIT_PIPE_ALLOWANCE_BYTES,
            |line| flushed_to_live.push(line.to_owned()),
        );
        assert!(drained.stopped_early);
        assert_eq!(drained.output, "initial\nERR-NO-NEWLINE\n");
        assert_eq!(flushed_to_live, vec!["ERR-NO-NEWLINE".to_string()]);
        let _ = tx.send(b"late\n");
        drop(tx);
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !emitted_after_cancel.load(std::sync::atomic::Ordering::SeqCst),
            "detached reader must not write to stdio after idle cancellation"
        );
    }

    #[test]
    fn shared_capture_bounds_continuously_writing_orphan_with_live_stdio_writes() {
        let stop_writer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct ContinuousReader(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl std::io::Read for ContinuousReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(0);
                }
                std::thread::sleep(std::time::Duration::from_millis(12));
                let msg = b"tick-a\ntick-b\n";
                buf[..msg.len()].copy_from_slice(msg);
                Ok(msg.len())
            }
        }

        let rendered = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let rendered_reader = std::sync::Arc::clone(&rendered);
        let shared =
            SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
        let reader_shared = std::sync::Arc::clone(&shared);
        let writer_stop = std::sync::Arc::clone(&stop_writer);
        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(ContinuousReader(writer_stop), &reader_shared, |line| {
                reader_shared.write_stdio(|| {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    rendered_reader.lock().unwrap().push(line.to_owned());
                    std::ops::ControlFlow::Continue(())
                })
            });
        });

        let wait_start = std::time::Instant::now();
        let drained = wait_for_shared_capture(
            &shared,
            handle,
            wait_start,
            std::time::Duration::from_millis(80),
            std::time::Duration::from_millis(160),
            POST_EXIT_PIPE_ALLOWANCE_BYTES,
            |line| rendered.lock().unwrap().push(line.to_owned()),
        );
        stop_writer.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            drained.stopped_early,
            "continuous background writer with active write_stdio must still hit absolute_cap"
        );
        assert!(
            wait_start.elapsed() < std::time::Duration::from_secs(2),
            "absolute post-exit cap must bound continuous background writers promptly"
        );
        let rendered_lines = rendered.lock().unwrap();
        assert_eq!(
            rendered_lines.len() % 2,
            0,
            "every ingested chunk must finish rendering all complete lines before cancelling: {rendered_lines:?}"
        );
        assert!(drained.output.contains("tick-a\ntick-b\n"));
    }

    #[test]
    fn shared_capture_caps_slow_stdio_orphan_once_post_exit_pipe_allowance_is_exceeded() {
        let stop_writer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct EndlessFastReader(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl std::io::Read for EndlessFastReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(0);
                }
                let msg = b"flood-line-0123456789\n";
                buf[..msg.len()].copy_from_slice(msg);
                Ok(msg.len())
            }
        }

        let shared =
            SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
        let reader_shared = std::sync::Arc::clone(&shared);
        let writer_stop = std::sync::Arc::clone(&stop_writer);
        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(EndlessFastReader(writer_stop), &reader_shared, |_| {
                reader_shared.write_stdio(|| {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    std::ops::ControlFlow::Continue(())
                })
            });
        });

        let wait_start = std::time::Instant::now();
        let drained = wait_for_shared_capture(
            &shared,
            handle,
            wait_start,
            std::time::Duration::from_millis(120),
            std::time::Duration::from_millis(160),
            64,
            |_| {},
        );
        stop_writer.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            drained.stopped_early,
            "continuous post-exit writer exceeding pipe allowance must cancel despite slow write_stdio"
        );
        assert!(
            wait_start.elapsed() < std::time::Duration::from_secs(2),
            "slow-stdio orphan past pipe allowance must cancel near absolute_cap, took {:?}",
            wait_start.elapsed()
        );
        assert!(drained.output.contains("flood-line-0123456789\n"));
    }

    #[test]
    fn shared_capture_does_not_truncate_second_stream_caught_between_chunk_writes_after_idle_grace()
    {
        struct TwoChunkReader {
            step: usize,
        }
        impl std::io::Read for TwoChunkReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.step += 1;
                let msg: &[u8] = match self.step {
                    1 => b"stderr-1\nstderr-2\n",
                    2 => b"stderr-3\n",
                    _ => return Ok(0),
                };
                buf[..msg.len()].copy_from_slice(msg);
                Ok(msg.len())
            }
        }

        let shared =
            SharedStreamCapture::new(lpm_common::secret_mask::ActiveStreamMasker::capture_active());
        let reader_shared = std::sync::Arc::clone(&shared);
        let (between_writes_tx, between_writes_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let rendered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let rendered_reader = std::sync::Arc::clone(&rendered);
        let handle = std::thread::spawn(move || {
            drain_into_shared_capture(TwoChunkReader { step: 0 }, &reader_shared, |line| {
                let _ = reader_shared.write_stdio(|| {
                    rendered_reader.lock().unwrap().push(line.to_owned());
                    std::ops::ControlFlow::Continue(())
                });
                if line == "stderr-1" {
                    let _ = between_writes_tx.send(());
                    let _ = resume_rx.recv();
                }
                std::ops::ControlFlow::Continue(())
            });
        });

        between_writes_rx.recv().unwrap();
        let child_exited_at = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_millis(300))
            .unwrap_or_else(std::time::Instant::now);
        let release_thread = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            let _ = resume_tx.send(());
        });

        let drained = wait_for_shared_capture(
            &shared,
            handle,
            child_exited_at,
            std::time::Duration::from_millis(120),
            std::time::Duration::from_secs(2),
            POST_EXIT_PIPE_ALLOWANCE_BYTES,
            |line| rendered.lock().unwrap().push(line.to_owned()),
        );
        release_thread.join().unwrap();

        assert!(
            !drained.stopped_early,
            "second stream actively rendering a chunk must not be cancelled as idle"
        );
        assert_eq!(drained.output, "stderr-1\nstderr-2\nstderr-3\n");
        assert_eq!(
            *rendered.lock().unwrap(),
            vec!["stderr-1", "stderr-2", "stderr-3"]
        );
    }
}
