//! What `swift` and `xcodebuild` print, made safe to show: in a failure's
//! message, and on LPM's stderr while a Swift command runs.

use super::{
    ProcessCancellation, SpawnedCancelableChild, reap_spawned_child, spawn_cancelable_command,
    wait_child_until_exited_unreaped,
};
use lpm_common::LpmError;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// The longest stretch of a failed Swift command's diagnostics a message shows.
const SWIFT_DIAGNOSTIC_CHARS: usize = 4096;

/// The longest line of a Swift command's own output LPM passes on. A longer
/// line is left out whole: cutting it could split a URL ahead of the `@`
/// that ends its credentials.
const SWIFT_OUTPUT_LINE_BYTES: usize = 64 * 1024;

/// How many bytes of a Swift command's output lines may wait for LPM's
/// stderr. A line that finds the queue full is left out and counted, so a
/// stderr nobody reads can't stop the reader that keeps the command's pipe
/// from filling up, and the command from exiting.
const SWIFT_OUTPUT_QUEUE_BYTES: usize = 1024 * 1024;

/// How long the pipe of a Swift command that exited may go without output
/// before LPM stops reading it, since a process the command started can
/// keep it open, and how long LPM's stderr may go without taking a line
/// before LPM stops writing the command's output to it.
const SWIFT_OUTPUT_DRAIN_GRACE: Duration = Duration::from_millis(500);

/// What `swift` or `xcodebuild` printed, with each URL's userinfo and query
/// removed, since SwiftPM quotes dependency URLs as `Package.swift` and
/// `Package.resolved` spell them, token and all. Only escape sequences go
/// before the redactor runs: one inside a URL's credentials would end the
/// URL for it. Every other control or invisible character stays until the
/// caller sanitizes the redacted text for display, since the `?` that
/// sanitizing puts in its place reads to the redactor as a query.
fn redacted_tool_text(output: &str) -> String {
    let unescaped = lpm_common::strip_terminal_escapes(output);
    lpm_http::redact_urls_in_text(&unescaped).into_owned()
}

/// Why a Swift command failed: how it ended (an exit status, or the signal
/// that killed it), then its diagnostics made safe for one terminal line, or
/// that it printed none.
pub(crate) fn swift_failure_reason(status: &std::process::ExitStatus, stderr: &[u8]) -> String {
    let stderr = String::from_utf8_lossy(stderr);
    let diagnostic = lpm_common::sanitize_terminal_inline(&redacted_tool_text(stderr.trim()))
        .chars()
        .take(SWIFT_DIAGNOSTIC_CHARS)
        .collect::<String>();
    if diagnostic.trim().is_empty() {
        format!("{status}, without output")
    } else {
        format!("{status}: {}", diagnostic.trim())
    }
}

/// What `swift` or `xcodebuild` printed, as one line of an error message
/// made safe as [`redacted_tool_text`] makes it.
pub(crate) fn tool_diagnostic(output: &[u8]) -> String {
    let output = String::from_utf8_lossy(output);
    lpm_common::sanitize_terminal_inline(&redacted_tool_text(&output)).into_owned()
}

/// A Swift command's output, as read from its pipe, cut into lines fit for
/// LPM's stderr. Escape sequences are removed first, across reads and line
/// breaks, so one spanning lines can't split a URL from the `@` that ends
/// its credentials; then each line's URL credentials are removed, and the
/// line is sanitized for display last. A line longer than
/// [`SWIFT_OUTPUT_LINE_BYTES`] is left out with a note saying so.
#[derive(Default)]
struct ToolOutputLines {
    /// The start of a UTF-8 character the last read cut off.
    utf8_tail: Vec<u8>,
    /// Reused to join `utf8_tail` to the next read.
    joined: Vec<u8>,
    escapes: lpm_common::TerminalEscapeStripper,
    line: String,
    too_long: bool,
}

impl ToolOutputLines {
    /// Takes `bytes` read from the pipe, passing each line they complete,
    /// newline included, to `emit`.
    fn push(&mut self, bytes: &[u8], emit: &mut impl FnMut(String)) {
        if self.utf8_tail.is_empty() {
            self.decode(bytes, emit);
            return;
        }
        let mut joined = std::mem::take(&mut self.joined);
        joined.clear();
        joined.append(&mut self.utf8_tail);
        joined.extend_from_slice(bytes);
        self.decode(&joined, emit);
        self.joined = joined;
    }

    /// Passes the last line on, even without its newline.
    fn finish(&mut self, emit: &mut impl FnMut(String)) {
        if !self.utf8_tail.is_empty() {
            self.utf8_tail.clear();
            self.text("\u{FFFD}", emit);
        }
        if !self.line.is_empty() || self.too_long {
            self.end_line(emit);
        }
    }

    fn decode(&mut self, bytes: &[u8], emit: &mut impl FnMut(String)) {
        let mut chunks = bytes.utf8_chunks().peekable();
        while let Some(chunk) = chunks.next() {
            self.text(chunk.valid(), emit);
            let invalid = chunk.invalid();
            if invalid.is_empty() {
                continue;
            }
            let cut_off = chunks.peek().is_none()
                && std::str::from_utf8(invalid).is_err_and(|error| error.error_len().is_none());
            if cut_off {
                self.utf8_tail.extend_from_slice(invalid);
            } else {
                self.text("\u{FFFD}", emit);
            }
        }
    }

    fn text(&mut self, text: &str, emit: &mut impl FnMut(String)) {
        let text = self.escapes.strip(text);
        let mut rest: &str = &text;
        while let Some(end) = rest.find('\n') {
            self.extend(&rest[..end]);
            self.end_line(emit);
            rest = &rest[end + 1..];
        }
        self.extend(rest);
    }

    fn extend(&mut self, text: &str) {
        if self.too_long {
            return;
        }
        if self.line.len() + text.len() > SWIFT_OUTPUT_LINE_BYTES {
            self.too_long = true;
            self.line.clear();
            return;
        }
        self.line.push_str(text);
    }

    fn end_line(&mut self, emit: &mut impl FnMut(String)) {
        let mut rendered = if self.too_long {
            format!(
                "[a line longer than {} KiB was left out]",
                SWIFT_OUTPUT_LINE_BYTES / 1024
            )
        } else {
            let line = self.line.strip_suffix('\r').unwrap_or(&self.line);
            let redacted = lpm_http::redact_urls_in_text(line);
            lpm_common::sanitize_terminal_multiline(&redacted).into_owned()
        };
        rendered.push('\n');
        self.line.clear();
        self.too_long = false;
        emit(rendered);
    }
}

/// One entry on its way to LPM's stderr.
enum Forwarded {
    /// A line of the command's output, newline included.
    Line(String),
    /// How many lines the full queue left out at this point.
    Dropped(usize),
}

impl Forwarded {
    fn dropped_note(count: usize) -> String {
        if count == 1 {
            "[1 line of Swift output was not shown]\n".to_owned()
        } else {
            format!("[{count} lines of Swift output were not shown]\n")
        }
    }
}

#[derive(Default)]
struct ForwardingState {
    queue: VecDeque<Forwarded>,
    queued_bytes: usize,
    /// Lines left out since the last one queued.
    dropped: usize,
    reader_done: bool,
    writer_done: bool,
    /// Set once nothing more is written: the command was cancelled, or
    /// LPM's stderr failed or stopped taking lines.
    abandoned: bool,
    /// How many entries the writer wrote, which shows it is moving.
    written: u64,
}

/// A Swift command's output on its way from the pipe its stdout and stderr
/// share to LPM's stderr. A reader thread keeps the pipe drained, so the
/// command can always exit, and queues the lines [`ToolOutputLines`]
/// makes; a writer thread writes them out one at a time.
struct ToolOutputForwarding {
    state: Mutex<ForwardingState>,
    /// Wakes the writer: a line was queued, the reader finished, or the
    /// output was abandoned.
    queued: Condvar,
    /// Wakes `wait_until_written`: a thread finished, or the output was
    /// abandoned.
    finished: Condvar,
    /// Tells the reader to stop reading and close the pipe.
    stopped: AtomicBool,
    /// When the command exited. From then on, the reader stops once the
    /// pipe has gone the grace period without output.
    exited_at: OnceLock<Instant>,
}

impl ToolOutputForwarding {
    /// Starts passing what the command writes to `pipe` on to `sink`.
    fn start(
        pipe: std::io::PipeReader,
        sink: impl Write + Send + 'static,
        grace: Duration,
    ) -> std::io::Result<Arc<Self>> {
        lpm_common::process_output::prepare_reader(&pipe)?;
        let forwarding = Arc::new(Self {
            state: Mutex::new(ForwardingState::default()),
            queued: Condvar::new(),
            finished: Condvar::new(),
            stopped: AtomicBool::new(false),
            exited_at: OnceLock::new(),
        });
        let writer = Arc::clone(&forwarding);
        std::thread::Builder::new()
            .name("swift-output-writer".into())
            .spawn(move || {
                let _finished = OnThreadEnd(&writer, Self::writer_finished);
                write_tool_output(sink, &writer);
            })?;
        let reader = Arc::clone(&forwarding);
        let spawned = std::thread::Builder::new()
            .name("swift-output-reader".into())
            .spawn(move || {
                let _finished = OnThreadEnd(&reader, Self::reader_finished);
                read_tool_output(pipe, &reader, grace);
            });
        if let Err(error) = spawned {
            forwarding.stop();
            return Err(error);
        }
        Ok(forwarding)
    }

    fn lock(&self) -> MutexGuard<'_, ForwardingState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_for_finish<'a>(
        &self,
        state: MutexGuard<'a, ForwardingState>,
        timeout: Duration,
    ) -> MutexGuard<'a, ForwardingState> {
        self.finished
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn queue_line(&self, line: String) {
        let mut state = self.lock();
        if state.abandoned {
            return;
        }
        if !state.queue.is_empty() && state.queued_bytes + line.len() > SWIFT_OUTPUT_QUEUE_BYTES {
            state.dropped += 1;
            return;
        }
        if state.dropped > 0 {
            let dropped = std::mem::take(&mut state.dropped);
            state.queue.push_back(Forwarded::Dropped(dropped));
        }
        state.queued_bytes += line.len();
        state.queue.push_back(Forwarded::Line(line));
        drop(state);
        self.queued.notify_one();
    }

    fn reader_finished(&self) {
        let mut state = self.lock();
        if state.dropped > 0 && !state.abandoned {
            let dropped = std::mem::take(&mut state.dropped);
            state.queue.push_back(Forwarded::Dropped(dropped));
        }
        state.reader_done = true;
        drop(state);
        self.queued.notify_one();
        self.finished.notify_all();
    }

    /// The next entry to write, once there is one, or `None` when the
    /// reader is done and everything it queued was written, or the output
    /// was abandoned.
    fn next_to_write(&self) -> Option<Forwarded> {
        let mut state = self.lock();
        loop {
            if state.abandoned {
                return None;
            }
            if let Some(entry) = state.queue.pop_front() {
                if let Forwarded::Line(line) = &entry {
                    state.queued_bytes -= line.len();
                }
                return Some(entry);
            }
            if state.reader_done {
                return None;
            }
            state = self
                .queued
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn wrote(&self) {
        self.lock().written += 1;
    }

    fn writer_finished(&self) {
        self.lock().writer_done = true;
        self.finished.notify_all();
    }

    fn is_abandoned(&self) -> bool {
        self.lock().abandoned
    }

    /// Leaves out what is queued and anything the reader queues later.
    fn abandon_output(&self) {
        let mut state = self.lock();
        state.abandoned = true;
        state.queue.clear();
        state.queued_bytes = 0;
        drop(state);
        self.queued.notify_one();
        self.finished.notify_all();
    }

    /// Stops the reader, which closes the pipe, and abandons the output.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.abandon_output();
    }

    fn command_exited(&self) {
        let _ = self.exited_at.set(Instant::now());
    }

    /// Waits for the reader to finish and the writer to write what was
    /// queued. The writer is given up on, and the rest of the output with
    /// it, once it goes `grace` without writing an entry; everything is
    /// given up on when `cancel` is cancelled.
    fn wait_until_written(&self, grace: Duration, cancel: Option<&ProcessCancellation>) {
        let cancelled = || cancel.is_some_and(ProcessCancellation::is_cancelled);
        let mut state = self.lock();
        while !state.reader_done {
            if cancelled() {
                drop(state);
                self.stop();
                return;
            }
            state = self.wait_for_finish(state, grace);
        }
        let mut written = state.written;
        let mut progressed = Instant::now();
        while !state.writer_done && !state.abandoned {
            if cancelled() || progressed.elapsed() >= grace {
                drop(state);
                self.abandon_output();
                return;
            }
            state = self.wait_for_finish(state, grace);
            if state.written != written {
                written = state.written;
                progressed = Instant::now();
            }
        }
    }
}

/// Calls its function with the forwarding when a forwarding thread ends,
/// by a panic too.
struct OnThreadEnd<'a>(&'a ToolOutputForwarding, fn(&ToolOutputForwarding));

impl Drop for OnThreadEnd<'_> {
    fn drop(&mut self) {
        (self.1)(self.0);
    }
}

/// Reads `pipe` until it closes, LPM stops the reader, or the command has
/// exited and the pipe then goes `grace` without output, queuing each line.
fn read_tool_output(
    mut pipe: std::io::PipeReader,
    forwarding: &ToolOutputForwarding,
    grace: Duration,
) {
    let mut lines = ToolOutputLines::default();
    let mut queue = |line: String| forwarding.queue_line(line);
    let mut chunk = [0u8; 16 * 1024];
    let mut last_read = Instant::now();
    loop {
        if forwarding.stopped.load(Ordering::Acquire) {
            return;
        }
        match lpm_common::process_output::read_available(&mut pipe, &mut chunk) {
            Ok(Some(0)) => break,
            Ok(Some(read)) => {
                last_read = Instant::now();
                lines.push(&chunk[..read], &mut queue);
            }
            Ok(None) => {
                let wait = match forwarding.exited_at.get() {
                    None => grace,
                    Some(&exited_at) => {
                        match grace.checked_sub(last_read.max(exited_at).elapsed()) {
                            Some(left) if !left.is_zero() => left,
                            _ => break,
                        }
                    }
                };
                if lpm_common::process_output::wait_readable(&pipe, wait).is_err() {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    lines.finish(&mut queue);
}

/// Writes what the reader queues to `sink`, one entry per write, until the
/// reader is done or the output is abandoned. A sink that fails abandons
/// the output; the reader keeps draining the pipe.
fn write_tool_output(mut sink: impl Write, forwarding: &ToolOutputForwarding) {
    while let Some(entry) = forwarding.next_to_write() {
        let note;
        let bytes = match &entry {
            Forwarded::Line(line) => line.as_bytes(),
            Forwarded::Dropped(count) => {
                note = Forwarded::dropped_note(*count);
                note.as_bytes()
            }
        };
        if !write_whole(&mut sink, bytes, forwarding) {
            forwarding.abandon_output();
            return;
        }
        forwarding.wrote();
    }
}

/// Writes all of `bytes`, waiting out a sink that would block, and returns
/// `false` when the sink fails or the output is abandoned meanwhile.
fn write_whole(sink: &mut impl Write, mut bytes: &[u8], forwarding: &ToolOutputForwarding) -> bool {
    const FIRST_PAUSE: Duration = Duration::from_millis(1);
    const LONGEST_PAUSE: Duration = Duration::from_millis(50);

    let mut pause = FIRST_PAUSE;
    while !bytes.is_empty() {
        match sink.write(bytes) {
            Ok(0) => return false,
            Ok(written) => {
                bytes = &bytes[written..];
                pause = FIRST_PAUSE;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if forwarding.is_abandoned() {
                    return false;
                }
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            Err(_) => return false,
        }
    }
    true
}

/// The command `run_forwarding_output_to` runs. While armed, dropping it
/// stops the output and kills and reaps the command, for a run that
/// returns early; the run disarms it before reaping the command itself.
struct ForwardingChild<'a, 'c> {
    spawned: SpawnedCancelableChild<'c>,
    forwarding: &'a ToolOutputForwarding,
    armed: bool,
}

impl Drop for ForwardingChild<'_, '_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.forwarding.stop();
        // A child registered for cancellation is killed with its process
        // group and reaped when `spawned` drops.
        if self.spawned.registration_id.is_none() {
            self.spawned.kill_group_or_child_now();
            let _ = self.spawned.child.wait();
        }
    }
}

/// Runs `command` and returns how it exited, passing what it prints to
/// LPM's stderr while it runs, each line made safe as [`ToolOutputLines`]
/// makes it. Its stdout and stderr share one pipe, so their lines keep the
/// order the command wrote them in, and both go to stderr, so `--json`
/// output keeps stdout for its envelope.
pub(super) fn run_forwarding_output(
    command: std::process::Command,
    cancel: Option<&ProcessCancellation>,
    display_name: &str,
) -> Result<std::process::ExitStatus, LpmError> {
    run_forwarding_output_to(
        command,
        cancel,
        display_name,
        std::io::stderr(),
        SWIFT_OUTPUT_DRAIN_GRACE,
    )
}

/// [`run_forwarding_output`], writing to `sink`. Once the command exits,
/// its output is read until the pipe goes `grace` without any, and LPM
/// waits for `sink` to take the lines queued by then while it takes one
/// at least every `grace`. A cancelled command's queued output is left out.
fn run_forwarding_output_to(
    mut command: std::process::Command,
    cancel: Option<&ProcessCancellation>,
    display_name: &str,
    sink: impl Write + Send + 'static,
    grace: Duration,
) -> Result<std::process::ExitStatus, LpmError> {
    let forwarding_failed = |error: std::io::Error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to pass on {display_name} output: {error}"),
        ))
    };
    let (pipe, stdout) = std::io::pipe().map_err(forwarding_failed)?;
    let stderr = stdout.try_clone().map_err(forwarding_failed)?;
    command.stdout(stdout).stderr(stderr);
    let forwarding = ToolOutputForwarding::start(pipe, sink, grace).map_err(forwarding_failed)?;
    // Spawning drops `command` and with it LPM's copies of the pipe's write
    // ends, so the pipe closes once the command and what it started are done.
    let spawned = spawn_cancelable_command(command, cancel, display_name)
        .inspect_err(|_| forwarding.stop())?;
    let mut child = ForwardingChild {
        spawned,
        forwarding: &forwarding,
        armed: true,
    };
    let already_reaped =
        wait_child_until_exited_unreaped(&mut child.spawned, cancel, display_name)?;
    if cancel.is_some_and(ProcessCancellation::is_cancelled) {
        forwarding.stop();
    } else {
        forwarding.command_exited();
        forwarding.wait_until_written(grace, cancel);
    }
    child.armed = false;
    reap_spawned_child(&mut child.spawned, cancel, already_reaped, display_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_swift_failure_names_how_the_process_ended_even_without_output() {
        use std::os::unix::process::ExitStatusExt;

        let killed = swift_failure_reason(&std::process::ExitStatus::from_raw(9), b"");
        assert!(killed.starts_with("signal: 9"), "{killed}");
        assert!(killed.ends_with("without output"), "{killed}");

        let failed = swift_failure_reason(
            &std::process::ExitStatus::from_raw(1 << 8),
            b"  error: no such module 'Missing'\n\x1b[31mred\x1b[0m\n",
        );
        assert!(
            failed.starts_with("exit status: 1: error: no such module 'Missing'"),
            "{failed}"
        );
        assert!(!failed.contains('\x1b'), "{failed}");

        let long = swift_failure_reason(
            &std::process::ExitStatus::from_raw(1 << 8),
            "x".repeat(10_000).as_bytes(),
        );
        assert!(long.chars().count() < 4_200, "{}", long.len());
    }

    fn forwarded(reads: &[&[u8]]) -> String {
        let mut lines = ToolOutputLines::default();
        let mut output = String::new();
        let mut emit = |line: String| output.push_str(&line);
        for read in reads {
            lines.push(read, &mut emit);
        }
        lines.finish(&mut emit);
        output
    }

    #[test]
    fn forwarded_swift_output_leaves_out_url_credentials_split_across_reads_and_escapes() {
        let output = forwarded(&[
            b"Fetching https://x-access-token:PLAIN-",
            b"SECRET@github.com/org/repo.git?token=QUERY-SECRET\r\nerror: https://user:\x1b[31mCOLORED",
            b"-SECRET\x1b[0m@github.com/org/colored.git\n\nlast line without a newline",
        ]);

        assert_eq!(
            output,
            "Fetching https://github.com/org/repo.git\n\
             error: https://github.com/org/colored.git\n\
             \n\
             last line without a newline\n"
        );
    }

    /// Characters the display sanitizer turns into a `?`, which the URL
    /// redactor reads as the start of a query: a zero-width space, a byte
    /// order mark, a direction mark and a tag character.
    const INVISIBLE_IN_A_PASSWORD: [char; 4] = ['\u{200b}', '\u{feff}', '\u{200e}', '\u{e0041}'];

    #[test]
    fn swift_diagnostics_leave_out_credentials_split_by_invisible_characters_escapes_or_quotes() {
        for invisible in INVISIBLE_IN_A_PASSWORD {
            let output = format!(
                "error: https://x-access-token:FIRST-HALF{invisible}SECOND-HALF@github.com/org/invisible.git\n\
                 error: https://user:OSC-PASSWORD\u{1b}]0;a title\nthat spans lines\u{7}@github.com/org/osc.git\n\
                 error: https://github.com/org/quote.git?label=O'Reilly&token=QUOTE-TOKEN failed\n"
            );

            let mut diagnostics = vec![tool_diagnostic(output.as_bytes())];
            #[cfg(unix)]
            diagnostics.push({
                use std::os::unix::process::ExitStatusExt as _;
                swift_failure_reason(
                    &std::process::ExitStatus::from_raw(1 << 8),
                    output.as_bytes(),
                )
            });

            for diagnostic in diagnostics {
                for shown in [
                    "https://github.com/org/invisible.git",
                    "https://github.com/org/osc.git",
                    "https://github.com/org/quote.git failed",
                ] {
                    assert!(diagnostic.contains(shown), "{diagnostic:?}");
                }
                for secret in [
                    "x-access-token",
                    "FIRST-HALF",
                    "SECOND-HALF",
                    "OSC-PASSWORD",
                    "QUOTE-TOKEN",
                ] {
                    assert!(!diagnostic.contains(secret), "{diagnostic:?}");
                }
            }
        }
    }

    #[test]
    fn forwarded_swift_output_leaves_out_credentials_split_by_invisible_characters_escapes_across_lines_or_quotes()
     {
        for invisible in INVISIBLE_IN_A_PASSWORD {
            let invisible_line = format!(
                "Fetching https://x-access-token:FIRST-HALF{invisible}SECOND-HALF@github.com/org/invisible.git\n"
            );
            let inside_the_invisible_character = invisible_line.find(invisible).unwrap() + 1;
            let (first_read, second_read) = invisible_line
                .as_bytes()
                .split_at(inside_the_invisible_character);

            let output = forwarded(&[
                first_read,
                second_read,
                b"error: https://user:OSC-PASS",
                b"WORD\x1b]0;a title\nthat spans",
                b" lines\x07@github.com/org/osc.git\n",
                b"Fetching https://github.com/org/quote.git?label=O'Reilly&token=QUOTE-TOKEN done\n",
            ]);

            assert_eq!(
                output,
                "Fetching https://github.com/org/invisible.git\n\
                 error: https://github.com/org/osc.git\n\
                 Fetching https://github.com/org/quote.git done\n",
                "{invisible:?}"
            );
        }
    }

    #[test]
    fn forwarded_swift_output_leaves_out_a_line_too_long_to_redact_safely() {
        let long = format!(
            "https://user:LONG-SECRET{}",
            "x".repeat(SWIFT_OUTPUT_LINE_BYTES)
        );
        let chunks = [long.as_bytes(), b"@example.com/repo\nnext\n"];

        let output = forwarded(&chunks);

        assert_eq!(output, "[a line longer than 64 KiB was left out]\nnext\n");
    }

    /// What a forwarding test's sink was given.
    #[cfg(unix)]
    #[derive(Clone, Default)]
    struct SharedSink(Arc<Mutex<Vec<u8>>>);

    #[cfg(unix)]
    impl SharedSink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[cfg(unix)]
    impl Write for SharedSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    fn shell(script: &str) -> std::process::Command {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    /// Kills the process whose ID a test's command wrote to the file.
    #[cfg(unix)]
    struct KillRecordedProcess(std::path::PathBuf);

    #[cfg(unix)]
    impl Drop for KillRecordedProcess {
        fn drop(&mut self) {
            if let Some(pid) = std::fs::read_to_string(&self.0)
                .ok()
                .and_then(|pid| pid.trim().parse::<libc::pid_t>().ok())
                .filter(|pid| *pid > 0)
            {
                // SAFETY: Signals only the process this test's command started.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_leaves_a_process_holding_its_pipe_returns_after_the_idle_grace_with_its_output()
     {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("sleeper");
        let _sleeper = KillRecordedProcess(pid_file.clone());
        let mut command =
            shell("echo before; echo also before >&2; sleep 30 & echo $! > \"$PID_FILE\"; exit 0");
        command.env("PID_FILE", &pid_file);
        let sink = SharedSink::default();

        let started = Instant::now();
        let status = run_forwarding_output_to(
            command,
            None,
            "pipe holder",
            sink.clone(),
            Duration::from_millis(300),
        )
        .unwrap();

        assert!(status.success(), "{status}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(sink.text(), "before\nalso before\n");
    }

    #[cfg(unix)]
    #[test]
    fn output_larger_than_a_pipe_buffer_arrives_whole_and_in_order() {
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            shell("seq 1 50000"),
            None,
            "large output",
            sink.clone(),
            SWIFT_OUTPUT_DRAIN_GRACE,
        )
        .unwrap();

        assert!(status.success(), "{status}");
        let expected: String = (1..=50_000).map(|line| format!("{line}\n")).collect();
        assert!(
            sink.text() == expected,
            "the output arrived incomplete or out of order"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stdout_and_stderr_lines_keep_the_order_the_command_wrote_them_in() {
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            shell("i=0; while [ $i -lt 200 ]; do echo \"out $i\"; echo \"err $i\" >&2; i=$((i+1)); done"),
            None,
            "interleaved output",
            sink.clone(),
            SWIFT_OUTPUT_DRAIN_GRACE,
        )
        .unwrap();

        assert!(status.success(), "{status}");
        let expected: String = (0..200)
            .map(|line| format!("out {line}\nerr {line}\n"))
            .collect();
        assert_eq!(sink.text(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_a_command_that_keeps_writing_returns_promptly() {
        let cancel = ProcessCancellation::new();
        let worker_cancel = Arc::clone(&cancel);
        let sink = SharedSink::default();
        let worker_sink = sink.clone();
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            assert!(worker_cancel.try_start());
            let result = run_forwarding_output_to(
                shell("while :; do echo output; done"),
                Some(&worker_cancel),
                "endless output",
                worker_sink,
                SWIFT_OUTPUT_DRAIN_GRACE,
            );
            worker_cancel.mark_finished();
            let _ = done.send(result);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while sink.0.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !sink.0.lock().unwrap().is_empty(),
            "the command printed nothing"
        );

        let started = Instant::now();
        let confirmed = cancel.cancel_and_wait();
        let result = finished
            .recv_timeout(Duration::from_secs(2))
            .expect("a cancelled command must return within 2 s");
        worker.join().unwrap();

        assert!(confirmed, "the worker must finish once cancelled");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        let error = result.unwrap_err();
        assert!(error.to_string().contains("was cancelled"), "{error}");
    }

    /// A sink that takes nothing until a file exists, as a stderr nobody
    /// reads, then everything.
    #[cfg(unix)]
    struct StalledSink {
        until: std::path::PathBuf,
        sink: SharedSink,
        /// Whether the file existed when the stall ended, once it ended.
        appeared: Arc<Mutex<Option<bool>>>,
    }

    #[cfg(unix)]
    impl Write for StalledSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut appeared = self.appeared.lock().unwrap();
            if appeared.is_none() {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !self.until.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                *appeared = Some(self.until.exists());
            }
            self.sink.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_stalled_stderr_lets_the_command_exit_and_notes_the_lines_it_left_out() {
        const LINES: usize = 300_000;
        let directory = tempfile::tempdir().unwrap();
        let exited = directory.path().join("exited");
        let mut command = shell("seq 1 300000; : > \"$EXITED\"");
        command.env("EXITED", &exited);
        let sink = SharedSink::default();
        let appeared = Arc::new(Mutex::new(None));

        let status = run_forwarding_output_to(
            command,
            None,
            "large output",
            StalledSink {
                until: exited,
                sink: sink.clone(),
                appeared: Arc::clone(&appeared),
            },
            Duration::from_secs(5),
        )
        .unwrap();

        assert!(status.success(), "{status}");
        assert_eq!(
            *appeared.lock().unwrap(),
            Some(true),
            "the command must finish while LPM's stderr takes nothing"
        );
        let text = sink.text();
        let mut next = 1;
        let mut notes = 0;
        for line in text.lines() {
            let left_out = line.strip_prefix('[').and_then(|note| {
                note.strip_suffix(" lines of Swift output were not shown]")
                    .or_else(|| note.strip_suffix(" line of Swift output was not shown]"))
            });
            if let Some(count) = left_out {
                next += count.parse::<usize>().unwrap();
                notes += 1;
            } else {
                assert_eq!(line, next.to_string(), "lines must arrive in order");
                next += 1;
            }
        }
        assert_eq!(next, LINES + 1, "every line must be shown or counted");
        assert!(notes > 0, "the lines left out must be noted");
    }
}
