//! PTY and pipe output-masking interposer for foreground child commands.
//!
//! When no secret-masking patterns are active, foreground commands take the
//! fast path with inherited stdio and zero added syscalls. When patterns are
//! active, every child stream is mirrored as it was: terminals get a pty owned
//! by a session-leader shim (`setsid` + `TIOCSCTTY`), non-terminals get pipes,
//! and stdout/stderr sharing the same underlying file share one pipe to
//! preserve exact ordering.
//!
//! Raw stdin forwarding is enabled when outer stdin is a terminal and every
//! output is either that same terminal or a regular file / `/dev/null` (so
//! `lpm run dev`, `> out.log`, `2> err.log`, and `> log 2>&1` all stay fully
//! interactive and mask `>&0`, `>/dev/tty`, and `>$(tty)`). When stdout or
//! stderr is a pipe (`| less`, `| tee`), the outer terminal stays cooked so
//! downstream pagers keep ownership, child stdin is `/dev/null`, and `/dev/tty`
//! is detached so prompts fail fast rather than hanging, leaking `$(tty)`,
//! echoing passwords, or stealing shell input in background `&` jobs.
//!
//! Contract for callers passing `&mut Command`: `child_io` owns the child's
//! stdio configuration (`stdin`/`stdout`/`stderr`). On Unix PTY mode the
//! session-leader shim re-executes via `execve` from `Command`'s program, args,
//! envs, and current_dir (plus optional `arg0`), so callers must not rely on
//! `pre_exec`, `process_group`, `env_clear`, or `uid`/`gid` on commands routed
//! through `child_io`.

use std::ffi::OsStr;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use lpm_common::LpmError;
use lpm_common::secret_mask::PatternSet;
#[cfg(unix)]
use lpm_common::secret_mask::{ActiveStreamMasker, MIN_PATTERN_BYTES, Release};

use crate::execution::ExecutionSignals;

#[cfg(not(unix))]
mod fallback;
#[cfg(unix)]
mod shim;
#[cfg(unix)]
mod terminal;
#[cfg(unix)]
mod unix;

/// Read buffer size per mirrored stream (16 KiB keeps 10 concurrent dev
/// services well inside the memory budget while maintaining full pipe speed).
pub(crate) const READ_BUF_BYTES: usize = 16 * 1024;

/// Initial masker capacity (`READ_BUF_BYTES` + hold headroom) so the first
/// full read with retained context does not reallocate.
pub(crate) const MASKER_INITIAL_CAPACITY: usize = READ_BUF_BYTES + 1024;

/// Idle flush and post-exit drain timers for mirrored output streams.
#[derive(Clone, Copy, Debug)]
pub struct InterposerTimers {
    /// Pipe idle flush when the active partial match is shorter than 4 bytes.
    pub pipe_short_idle: Duration,
    /// Pipe idle flush when the active partial match is 4 or more bytes (emitted masked).
    pub pipe_long_idle: Duration,
    /// Terminal idle flush while keystroke echo is active (typed within `typing_window`).
    pub term_typing_idle: Duration,
    /// Terminal idle flush when not actively typing.
    pub term_idle: Duration,
    /// Window after stdin input during which keystroke echo stays fast (`min_hold = 4`).
    pub typing_window: Duration,
    /// Maximum silence to drain remaining child output after the child exits.
    pub post_exit_drain: Duration,
    /// Hard wall-clock cap on post-exit drain so a chattering detached
    /// descendant cannot keep LPM alive indefinitely.
    pub post_exit_max_drain: Duration,
}

impl Default for InterposerTimers {
    fn default() -> Self {
        Self {
            pipe_short_idle: Duration::from_millis(50),
            pipe_long_idle: Duration::from_millis(2_000),
            term_typing_idle: Duration::from_millis(20),
            term_idle: Duration::from_millis(250),
            typing_window: Duration::from_millis(100),
            post_exit_drain: Duration::from_millis(250),
            post_exit_max_drain: Duration::from_secs(2),
        }
    }
}

/// Optional execution settings for [`run_with_signals`] and [`run_cancellable`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ChildIoOptions<'a> {
    /// Explicit `argv[0]` override (used on macOS for `/bin/sh` shell fast-path).
    pub arg0: Option<&'a OsStr>,
    /// Idle release and drain timers.
    pub timers: InterposerTimers,
    /// Force child stdin to `/dev/null` (bypassing PTY stdin forwarding) so
    /// non-interactive multi-member runners never attach to the user's TTY.
    pub null_stdin: bool,
}

/// How an outer cancellation signal reaches the running child.
pub(crate) enum StopControl<'a> {
    Signals(&'a ExecutionSignals),
    Flag(&'a AtomicBool),
}

impl StopControl<'_> {
    #[inline]
    pub(crate) fn is_stopped(&self) -> bool {
        match self {
            Self::Signals(signals) => signals.is_stopped(),
            Self::Flag(flag) => flag.load(std::sync::atomic::Ordering::Acquire),
        }
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn stop_signal(&self) -> Option<libc::c_int> {
        match self {
            Self::Signals(signals) => signals.stop_signal(),
            Self::Flag(flag) => flag
                .load(std::sync::atomic::Ordering::Acquire)
                .then_some(libc::SIGTERM),
        }
    }

    #[cfg(unix)]
    pub(crate) fn check_result(&self, fallback_status: ExitStatus) -> Result<ExitStatus, LpmError> {
        match self {
            Self::Signals(signals) => {
                signals.check()?;
                Ok(fallback_status)
            }
            Self::Flag(_) => Ok(fallback_status),
        }
    }

    /// Status returned when cancellation is already active before spawning.
    pub(crate) fn pre_spawn_stopped_result(&self) -> Result<ExitStatus, LpmError> {
        match self {
            Self::Signals(signals) => {
                signals.check()?;
                Err(LpmError::ExitCode(143))
            }
            Self::Flag(_) => {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    Ok(ExitStatus::from_raw(libc::SIGTERM))
                }
                #[cfg(not(unix))]
                {
                    Err(LpmError::ExitCode(143))
                }
            }
        }
    }
}

#[cfg(unix)]
pub(crate) use terminal::signal_is_ignored;
#[cfg(unix)]
pub(crate) use unix::DetachedJobStopGuard;

/// Configures stdin and descriptor hardening on piped child launchers outside
/// `child_io` (such as cached tee and prefixed runners) when secret masking is
/// active, taking the zero-overhead inherited-stdin fast path otherwise.
///
/// Returns `true` on Unix when the child will be detached into its own
/// session via `setsid()` so the caller can forward `SIGHUP`/`SIGQUIT`/`SIGTSTP`.
pub(crate) fn configure_piped_child_hardening(command: &mut Command) -> bool {
    #[cfg(unix)]
    {
        unix::configure_piped_child_hardening(command)
    }
    #[cfg(not(unix))]
    {
        command.stdin(std::process::Stdio::inherit());
        false
    }
}

/// Configures null stdin plus `/dev/tty` detachment and inherited extra-fd
/// closing for piped launchers that never read stdin (capture, dev-endpoint,
/// and orchestrator services). When `own_process_group` is `true`, ensures the
/// child starts in its own process group (`setsid()` when detaching a
/// controlling terminal, `process_group(0)` otherwise).
///
/// Returns `true` on Unix when the child will be detached into its own session
/// via `setsid()`.
pub(crate) fn configure_null_stdin_child_hardening(
    command: &mut Command,
    own_process_group: bool,
) -> bool {
    #[cfg(unix)]
    {
        unix::configure_null_stdin_child_hardening(command, own_process_group)
    }
    #[cfg(not(unix))]
    {
        let _ = own_process_group;
        command.stdin(std::process::Stdio::null());
        false
    }
}

/// Inherits stdin for an interactive foreground-TTY dev server whose stdout and
/// stderr remain piped through the stream masker.
pub(crate) fn configure_inherited_stdin_for_piped_child(command: &mut Command) {
    command.stdin(std::process::Stdio::inherit());
}

/// Restores outer terminal raw mode from the process panic hook before any
/// panic diagnostic is written to stderr, and halts raw stdin forwarding.
///
/// Lock-free and async-safe: a single atomic load on the fast path when no
/// PTY interposer holds raw mode.
#[inline]
pub fn restore_terminal_on_panic() {
    #[cfg(unix)]
    terminal::restore_terminal_on_panic();
}

/// Runs `command` in the foreground under `signals`, taking the zero-overhead
/// inherited-stdio fast path when no secret-masking patterns are active and
/// routing through the PTY/pipe masking interposer otherwise.
///
/// Signal-terminated children return their raw [`ExitStatus`] faithfully; LPM
/// maps signal exits to `128 + signal` at the CLI/runner layer rather than
/// re-raising, matching existing `lpm run` signal-forwarding contracts.
pub fn run_with_signals(
    command: &mut Command,
    signals: &ExecutionSignals,
    arg0: Option<&OsStr>,
) -> Result<ExitStatus, LpmError> {
    run_with_signals_observed_with_stdin(command, signals, arg0, false, None)
}

pub fn run_with_signals_with_stdin(
    command: &mut Command,
    signals: &ExecutionSignals,
    arg0: Option<&OsStr>,
    null_stdin: bool,
) -> Result<ExitStatus, LpmError> {
    run_with_signals_observed_with_stdin(command, signals, arg0, null_stdin, None)
}

pub(crate) fn run_with_signals_observed(
    command: &mut Command,
    signals: &ExecutionSignals,
    arg0: Option<&OsStr>,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    run_with_signals_observed_with_stdin(command, signals, arg0, false, on_spawn)
}

fn run_with_signals_observed_with_stdin(
    command: &mut Command,
    signals: &ExecutionSignals,
    arg0: Option<&OsStr>,
    null_stdin: bool,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    if !lpm_common::secret_mask::has_active_patterns() {
        return run_inherited_fast_path_with_signals(command, signals, null_stdin, on_spawn);
    }
    let merged = lpm_common::secret_mask::active_merged_pattern_set();
    if merged.is_empty() {
        return run_inherited_fast_path_with_signals(command, signals, null_stdin, on_spawn);
    }
    let options = ChildIoOptions {
        arg0,
        timers: InterposerTimers::default(),
        null_stdin,
    };
    run_interposed(
        command,
        merged,
        StopControl::Signals(signals),
        options,
        on_spawn,
    )
}

/// Runs `command` in the foreground with cancellation polled via
/// `stop_requested`, taking the inherited-stdio fast path when no patterns are
/// active and routing through the PTY/pipe interposer otherwise.
pub fn run_cancellable(
    command: &mut Command,
    stop_requested: &AtomicBool,
    arg0: Option<&OsStr>,
) -> Result<ExitStatus, LpmError> {
    struct ClearEnvContractOnExit;
    impl Drop for ClearEnvContractOnExit {
        fn drop(&mut self) {
            crate::lpm_json::clear_workspace_env_contract_cache();
        }
    }
    let _clear_cache = ClearEnvContractOnExit;
    if !lpm_common::secret_mask::has_active_patterns() {
        return run_inherited_fast_path_cancellable(command, stop_requested);
    }
    let merged = lpm_common::secret_mask::active_merged_pattern_set();
    if merged.is_empty() {
        return run_inherited_fast_path_cancellable(command, stop_requested);
    }
    let options = ChildIoOptions {
        arg0,
        timers: InterposerTimers::default(),
        null_stdin: false,
    };
    run_interposed(
        command,
        merged,
        StopControl::Flag(stop_requested),
        options,
        None,
    )
}

/// Runs `command` through the interposer with an explicit pattern slice
/// (merged into a single union automaton when multiple sets are provided).
pub fn run_with_patterns(
    command: &mut Command,
    patterns: &[Arc<PatternSet>],
    signals: &ExecutionSignals,
    options: ChildIoOptions<'_>,
) -> Result<ExitStatus, LpmError> {
    let merged = PatternSet::merge(patterns);
    if merged.is_empty() {
        return run_inherited_fast_path_with_signals(command, signals, options.null_stdin, None);
    }
    run_interposed(
        command,
        merged,
        StopControl::Signals(signals),
        options,
        None,
    )
}

fn run_inherited_fast_path_with_signals(
    command: &mut Command,
    signals: &ExecutionSignals,
    null_stdin: bool,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    let wait = signals.prepare_wait()?;
    let stdin = if null_stdin {
        std::process::Stdio::null()
    } else {
        std::process::Stdio::inherit()
    };
    command
        .stdin(stdin)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    let _directory = crate::shell::reach_directory_through_drive(command)?;
    let mut child = crate::env_access::spawn(command)?;
    if let Some(notify) = on_spawn {
        let mut on_long_lived = |pid: u32| notify(pid, true);
        wait.wait_with_long_lived_hook(
            &mut child,
            crate::passive_session::INITIAL_DELAY,
            &mut on_long_lived,
        )
    } else {
        wait.wait(&mut child)
    }
}

fn run_inherited_fast_path_cancellable(
    command: &mut Command,
    stop_requested: &AtomicBool,
) -> Result<ExitStatus, LpmError> {
    if stop_requested.load(std::sync::atomic::Ordering::Acquire) {
        return StopControl::Flag(stop_requested).pre_spawn_stopped_result();
    }
    command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    let _directory = crate::shell::reach_directory_through_drive(command)?;
    let mut child = crate::env_access::spawn(command)?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(error) => break Err(LpmError::Io(error)),
        }
        if stop_requested.load(std::sync::atomic::Ordering::Acquire) {
            break crate::ports::terminate_child_process_tree(&mut child).map_err(LpmError::Io);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn run_interposed(
    command: &mut Command,
    patterns: Arc<PatternSet>,
    stop: StopControl<'_>,
    options: ChildIoOptions<'_>,
    on_spawn: Option<&mut dyn FnMut(u32, bool)>,
) -> Result<ExitStatus, LpmError> {
    #[cfg(unix)]
    {
        unix::run(command, patterns, stop, options, None, on_spawn)
    }
    #[cfg(not(unix))]
    {
        fallback::run(command, patterns, stop, options, on_spawn)
    }
}

/// Computes the next idle-release deadline for a mirrored stream with pending
/// held bytes, and whether the release should be `Raw` or `Masked`.
#[cfg(unix)]
pub(crate) fn stream_idle_deadline(
    masker: &ActiveStreamMasker,
    is_terminal: bool,
    last_data_at: Option<Instant>,
    last_stdin_at: Option<Instant>,
    now: Instant,
    timers: InterposerTimers,
) -> Option<(Instant, Release)> {
    if masker.pending() == 0 {
        return None;
    }
    let since = last_data_at.unwrap_or(now);
    let partial_len = masker.partial_len();
    if is_terminal {
        let typing_active = last_stdin_at
            .is_some_and(|typed| now.saturating_duration_since(typed) < timers.typing_window);
        let delay = if typing_active {
            timers.term_typing_idle
        } else {
            timers.term_idle
        };
        let how = if partial_len >= MIN_PATTERN_BYTES {
            Release::Masked
        } else {
            Release::Raw
        };
        Some((since + delay, how))
    } else if partial_len < MIN_PATTERN_BYTES {
        Some((since + timers.pipe_short_idle, Release::Raw))
    } else {
        Some((since + timers.pipe_long_idle, Release::Masked))
    }
}

#[cfg(all(test, unix))]
pub(crate) use unix::{TestOuterFds, run_cancellable_with_test_fds, run_with_test_fds};

#[cfg(test)]
mod tests;
