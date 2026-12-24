//! What `swift` and `xcodebuild` print, made safe to show: in a failure's
//! message, and on LPM's stderr while a Swift command runs.

use super::{
    ProcessCancellation, SpawnedCancelableChild, reap_spawned_child, spawn_cancelable_command,
    wait_child_until_exited_unreaped,
};
use lpm_common::LpmError;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// The longest stretch of a failed Swift command's diagnostics a message shows.
const SWIFT_DIAGNOSTIC_CHARS: usize = 4096;

/// The longest line of a Swift command's own output LPM passes on, counting
/// an escape sequence still open in it. A longer line is left out whole:
/// cutting it could split a URL ahead of the `@` that ends its credentials.
const SWIFT_OUTPUT_LINE_BYTES: usize = 64 * 1024;

/// How many bytes of a Swift command's output lines may wait for LPM's
/// stderr, each line charged [`SWIFT_OUTPUT_QUEUE_ENTRY_BYTES`] beyond its
/// text. A line that finds the queue full is left out and counted, so a
/// stderr nobody reads can't stop the reader that keeps the command's pipe
/// from filling up, and the command from exiting.
const SWIFT_OUTPUT_QUEUE_BYTES: usize = 1024 * 1024;

/// What a queued line costs beyond its text: its slot in the queue and the
/// allocation its text lives in, so blank lines fill the queue as surely as
/// long ones.
const SWIFT_OUTPUT_QUEUE_ENTRY_BYTES: usize = 64;

/// How long a Swift command's output may take once the command exits.
const SWIFT_OUTPUT_DRAIN: DrainLimits = DrainLimits {
    grace: Duration::from_millis(500),
    after_exit: Duration::from_secs(10),
};

/// How often a wait on a Swift command's output checks whether it should
/// stop, since stopping doesn't wake it.
const STOP_CHECK_INTERVAL: Duration = Duration::from_millis(50);

const UNFINISHED_SEQUENCE_NOTE: &str =
    "[Swift output ended inside an unfinished escape sequence, which was left out]\n";

const CUT_SHORT_NOTE: &str = "[Swift output after it exited was cut short]\n";

/// How long LPM waits on a Swift command's output once the command exits,
/// since a process the command started can keep its pipe open, and on the
/// stderr LPM passes it to.
#[derive(Clone, Copy)]
struct DrainLimits {
    /// How long the pipe may go without output before LPM stops reading
    /// it, and LPM's stderr without taking any before LPM stops writing.
    grace: Duration,
    /// How long LPM reads the pipe after the command exited, however much
    /// keeps coming.
    after_exit: Duration,
}

/// What `swift` or `xcodebuild` printed, with each URL's userinfo and query
/// removed, since SwiftPM quotes dependency URLs as `Package.swift` and
/// `Package.resolved` spell them, token and all. Escape sequences, controls
/// and invisible characters go before the redactor runs, tabs and line
/// breaks aside: one inside a URL could hide it from the redactor, and the
/// `?` the display sanitizer would put in its place reads to the redactor
/// as a query. The caller sanitizes the redacted text for display.
fn redacted_tool_text(output: &str) -> String {
    let visible = lpm_common::untrusted_text_for_redaction(output);
    lpm_http::redact_urls_in_text(&visible).into_owned()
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

/// One line of a Swift command's output, its escape sequences already
/// removed, without every control and invisible character but its tabs, as
/// [`redacted_tool_text`] prepares text for the redactor.
fn visible_line(line: &str) -> Cow<'_, str> {
    let visible = lpm_common::untrusted_text_for_redaction(line);
    if !visible.contains('\r') {
        return visible;
    }
    Cow::Owned(visible.replace('\r', ""))
}

/// A Swift command's output, as read from its pipe, cut into lines fit for
/// LPM's stderr. Escape sequences are removed first, across reads and line
/// breaks: a line a sequence holds open waits for it to close and is joined
/// to the text after it, so one spanning lines can't split a URL from the
/// `@` that ends its credentials. Then each line is made visible as
/// [`visible_line`] makes it, its URL credentials are removed, and it is
/// sanitized for display last. A line longer than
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

    /// Passes the last line on once the pipe closed, even without its
    /// newline, unless an escape sequence still holds it open: what would
    /// have followed the sequence is unknown, so the line is left out with
    /// a note.
    fn finish(&mut self, emit: &mut impl FnMut(String)) {
        if !self.utf8_tail.is_empty() {
            self.utf8_tail.clear();
            self.text("\u{FFFD}", emit);
        }
        if self.escapes.in_sequence() {
            self.clear();
            emit(UNFINISHED_SEQUENCE_NOTE.to_owned());
        } else if !self.line.is_empty() || self.too_long {
            self.end_line(emit);
        }
    }

    /// Leaves out the line in progress, for output LPM reads no further,
    /// since what it shows so far could be a URL whose `@` was still to
    /// come, and returns whether there was one.
    fn abandon(&mut self) -> bool {
        let unfinished = !self.utf8_tail.is_empty()
            || !self.line.is_empty()
            || self.too_long
            || self.escapes.in_sequence();
        self.clear();
        unfinished
    }

    fn clear(&mut self) {
        self.utf8_tail.clear();
        self.escapes.reset();
        self.line.clear();
        self.too_long = false;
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
        let mut rest = text;
        while !rest.is_empty() {
            let (piece, after) = rest.split_at(self.next_piece_len(rest));
            rest = after;
            let stripped = self.escapes.strip(piece);
            let mut stripped: &str = &stripped;
            while let Some(end) = stripped.find('\n') {
                self.extend(&stripped[..end]);
                self.end_line(emit);
                stripped = &stripped[end + 1..];
            }
            self.extend(stripped);
            if self.held_bytes() > SWIFT_OUTPUT_LINE_BYTES {
                // A sequence this long is a stray one rather than one around
                // a URL's parts: what follows reads as text again, and the
                // rest of its line is left out with the line.
                self.escapes.reset();
                self.line.clear();
                self.too_long = true;
            }
        }
    }

    /// The bytes of the line in progress and of an escape sequence open in
    /// it.
    #[inline]
    fn held_bytes(&self) -> usize {
        self.line.len() + self.escapes.open_sequence_bytes()
    }

    /// How much of `text` to strip next: at least one character, and no
    /// more than takes the line in progress one byte past
    /// [`SWIFT_OUTPUT_LINE_BYTES`], so a sequence that runs past the limit is
    /// given up on where it passes it.
    fn next_piece_len(&self, text: &str) -> usize {
        let budget = (SWIFT_OUTPUT_LINE_BYTES + 1).saturating_sub(self.held_bytes());
        if budget >= text.len() {
            return text.len();
        }
        match text.floor_char_boundary(budget) {
            0 => text.ceil_char_boundary(1),
            end => end,
        }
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
            let visible = visible_line(line);
            let redacted = lpm_http::redact_urls_in_text(&visible);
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
    /// How many lines were left out at this point.
    Dropped(usize),
    /// The reader stopped reading output that kept coming after the
    /// command exited.
    CutShort,
}

impl Forwarded {
    fn text(&self) -> Cow<'_, str> {
        match self {
            Self::Line(line) => Cow::Borrowed(line),
            Self::Dropped(count) => Cow::Owned(dropped_note(*count)),
            Self::CutShort => Cow::Borrowed(CUT_SHORT_NOTE),
        }
    }

    /// How many of the command's lines this entry stands for.
    fn lines(&self) -> usize {
        match self {
            Self::Line(_) => 1,
            Self::Dropped(count) => *count,
            Self::CutShort => 0,
        }
    }
}

fn dropped_note(count: usize) -> String {
    if count == 1 {
        "[1 line of Swift output was not shown]\n".to_owned()
    } else {
        format!("[{count} lines of Swift output were not shown]\n")
    }
}

#[derive(Default)]
struct ForwardingState {
    queue: VecDeque<Forwarded>,
    /// What the queued lines cost against [`SWIFT_OUTPUT_QUEUE_BYTES`].
    queued_bytes: usize,
    /// Lines left out since the last entry queued.
    dropped: usize,
    reader_done: bool,
    writer_done: bool,
    /// Set once nothing more is written but a note of what was left out:
    /// the command was cancelled, or LPM's stderr failed or stopped taking
    /// output.
    abandoned: bool,
    /// How many lines the abandoned output left out, for the note the
    /// writer prints if the write it was blocked in returns.
    unshown: usize,
    /// How many writes took some output, which shows the writer is moving.
    progress: u64,
}

/// What the writer does next.
enum Next {
    Write(Forwarded),
    /// The reader is done and everything it queued was written.
    Done,
    /// The output was abandoned, leaving out this many lines.
    Abandoned(usize),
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
    /// pipe has gone the grace period without output, or the time allowed
    /// after exit has passed.
    exited_at: OnceLock<Instant>,
}

impl ToolOutputForwarding {
    fn new() -> Self {
        Self {
            state: Mutex::new(ForwardingState::default()),
            queued: Condvar::new(),
            finished: Condvar::new(),
            stopped: AtomicBool::new(false),
            exited_at: OnceLock::new(),
        }
    }

    /// Starts passing what the command writes to `pipe` on to `sink`.
    fn start(
        pipe: std::io::PipeReader,
        sink: impl Write + Send + 'static,
        limits: DrainLimits,
    ) -> std::io::Result<Arc<Self>> {
        lpm_common::process_output::prepare_reader(&pipe)?;
        let forwarding = Arc::new(Self::new());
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
                read_tool_output(pipe, &reader, limits);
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
        let cost = line.len() + SWIFT_OUTPUT_QUEUE_ENTRY_BYTES;
        if !state.queue.is_empty() && state.queued_bytes + cost > SWIFT_OUTPUT_QUEUE_BYTES {
            state.dropped += 1;
            return;
        }
        Self::queue_dropped(&mut state);
        state.queued_bytes += cost;
        state.queue.push_back(Forwarded::Line(line));
        drop(state);
        self.queued.notify_one();
    }

    /// Queues the count of lines left out since the last entry, if any.
    fn queue_dropped(state: &mut ForwardingState) {
        if state.dropped > 0 {
            let dropped = std::mem::take(&mut state.dropped);
            state.queue.push_back(Forwarded::Dropped(dropped));
        }
    }

    /// Counts a line the reader left out.
    fn leave_out_line(&self) {
        let mut state = self.lock();
        if !state.abandoned {
            state.dropped += 1;
        }
    }

    /// Notes that the reader stopped reading output that kept coming after
    /// the command exited.
    fn cut_short(&self) {
        let mut state = self.lock();
        if state.abandoned {
            return;
        }
        Self::queue_dropped(&mut state);
        state.queue.push_back(Forwarded::CutShort);
        drop(state);
        self.queued.notify_one();
    }

    fn reader_finished(&self) {
        let mut state = self.lock();
        if !state.abandoned {
            Self::queue_dropped(&mut state);
        }
        state.reader_done = true;
        drop(state);
        self.queued.notify_one();
        self.finished.notify_all();
    }

    /// What the writer does next, once there is something.
    fn next_to_write(&self) -> Next {
        let mut state = self.lock();
        loop {
            if state.abandoned {
                return Next::Abandoned(std::mem::take(&mut state.unshown));
            }
            if let Some(entry) = state.queue.pop_front() {
                if let Forwarded::Line(line) = &entry {
                    state.queued_bytes -= line.len() + SWIFT_OUTPUT_QUEUE_ENTRY_BYTES;
                }
                return Next::Write(entry);
            }
            if state.reader_done {
                return Next::Done;
            }
            state = self
                .queued
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn progressed(&self) {
        self.lock().progress += 1;
    }

    fn writer_finished(&self) {
        self.lock().writer_done = true;
        self.finished.notify_all();
    }

    fn is_abandoned(&self) -> bool {
        self.lock().abandoned
    }

    /// The lines the abandoned output left out that no note has counted.
    fn take_unshown(&self) -> usize {
        std::mem::take(&mut self.lock().unshown)
    }

    /// Leaves out what is queued and anything the reader queues later,
    /// counting the lines left out for the writer's note.
    fn abandon_output(&self) {
        let mut state = self.lock();
        if !state.abandoned {
            state.abandoned = true;
            let queued: usize = state.queue.drain(..).map(|entry| entry.lines()).sum();
            state.unshown = queued + std::mem::take(&mut state.dropped);
            state.queued_bytes = 0;
        }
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
    /// it, once its writes go `grace` without taking any; everything is
    /// given up on when `cancel` is cancelled.
    fn wait_until_written(&self, grace: Duration, cancel: Option<&ProcessCancellation>) {
        let cancelled = || cancel.is_some_and(ProcessCancellation::is_cancelled);
        let slice = if cancel.is_some() {
            STOP_CHECK_INTERVAL.min(grace)
        } else {
            grace
        };
        let mut state = self.lock();
        while !state.reader_done {
            if cancelled() {
                drop(state);
                self.stop();
                return;
            }
            state = self.wait_for_finish(state, slice);
        }
        let mut progress = state.progress;
        let mut progressed = Instant::now();
        while !state.writer_done && !state.abandoned {
            let left = grace.saturating_sub(progressed.elapsed());
            if cancelled() || left.is_zero() {
                drop(state);
                self.stop();
                return;
            }
            state = self.wait_for_finish(state, slice.min(left));
            if state.progress != progress {
                progress = state.progress;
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

/// Why the reader stopped reading a command's pipe.
enum ReadEnd {
    /// Everything that holds the pipe closed it.
    Closed,
    /// LPM stopped the reader.
    Stopped,
    /// The pipe went the grace period without output after the command
    /// exited.
    Idle,
    /// Output kept coming for the whole time allowed after the command
    /// exited.
    CutShort,
    /// Reading or waiting on the pipe failed.
    Failed,
}

/// Reads `pipe` until it closes, LPM stops the reader, or the command has
/// exited and the pipe then goes `limits.grace` without output or
/// `limits.after_exit` passes, queuing each line. Only a closed pipe ends
/// the last line: otherwise a line still unfinished is counted as left out.
fn read_tool_output(
    mut pipe: std::io::PipeReader,
    forwarding: &ToolOutputForwarding,
    limits: DrainLimits,
) {
    let mut lines = ToolOutputLines::default();
    let mut queue = |line: String| forwarding.queue_line(line);
    let mut chunk = [0u8; 16 * 1024];
    let mut last_read = Instant::now();
    let end = loop {
        if forwarding.stopped.load(Ordering::Acquire) {
            break ReadEnd::Stopped;
        }
        let exited_at = forwarding.exited_at.get().copied();
        if exited_at.is_some_and(|exited_at| exited_at.elapsed() >= limits.after_exit) {
            break ReadEnd::CutShort;
        }
        match lpm_common::process_output::read_available(&mut pipe, &mut chunk) {
            Ok(Some(0)) => break ReadEnd::Closed,
            Ok(Some(read)) => {
                last_read = Instant::now();
                lines.push(&chunk[..read], &mut queue);
            }
            Ok(None) => {
                let mut wait = STOP_CHECK_INTERVAL;
                if let Some(exited_at) = exited_at {
                    let idle_left = limits
                        .grace
                        .saturating_sub(last_read.max(exited_at).elapsed());
                    if idle_left.is_zero() {
                        break ReadEnd::Idle;
                    }
                    let exit_left = limits.after_exit.saturating_sub(exited_at.elapsed());
                    wait = wait.min(idle_left).min(exit_left);
                }
                if lpm_common::process_output::wait_readable(&pipe, wait).is_err() {
                    break ReadEnd::Failed;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break ReadEnd::Failed,
        }
    };
    match end {
        ReadEnd::Closed => lines.finish(&mut queue),
        ReadEnd::Stopped => {}
        ReadEnd::Idle | ReadEnd::Failed => {
            if lines.abandon() {
                forwarding.leave_out_line();
            }
        }
        ReadEnd::CutShort => {
            if lines.abandon() {
                forwarding.leave_out_line();
            }
            forwarding.cut_short();
        }
    }
}

/// How a write of one entry ended.
enum WriteEnd {
    Whole,
    /// The output was abandoned before all of it was written.
    Abandoned {
        wrote_some: bool,
    },
    Failed,
}

/// Writes what the reader queues to `sink` until the reader is done or the
/// output is abandoned. A sink that fails abandons the output; the reader
/// keeps draining the pipe. Once the output is abandoned, a writer that
/// can still write notes how many lines were left out.
fn write_tool_output(mut sink: impl Write, forwarding: &ToolOutputForwarding) {
    let mut cut_mid_line = false;
    let unshown = loop {
        let entry = match forwarding.next_to_write() {
            Next::Write(entry) => entry,
            Next::Done => return,
            Next::Abandoned(unshown) => break unshown,
        };
        match write_whole(&mut sink, entry.text().as_bytes(), forwarding) {
            WriteEnd::Whole => {}
            WriteEnd::Abandoned { wrote_some } => {
                cut_mid_line = wrote_some;
                break forwarding.take_unshown() + entry.lines();
            }
            WriteEnd::Failed => {
                forwarding.abandon_output();
                return;
            }
        }
    };
    if unshown == 0 {
        return;
    }
    let mut note = String::with_capacity(48);
    if cut_mid_line {
        note.push('\n');
    }
    note.push_str(&dropped_note(unshown));
    write_once(&mut sink, note.as_bytes());
}

/// Writes all of `bytes`, waiting out a sink that would block, and stops
/// when the sink fails or, checked before every write, the output is
/// abandoned. Each write that takes some of `bytes` counts as progress.
fn write_whole(
    sink: &mut impl Write,
    mut bytes: &[u8],
    forwarding: &ToolOutputForwarding,
) -> WriteEnd {
    const FIRST_PAUSE: Duration = Duration::from_millis(1);
    const LONGEST_PAUSE: Duration = Duration::from_millis(50);

    let mut pause = FIRST_PAUSE;
    let mut wrote_some = false;
    while !bytes.is_empty() {
        if forwarding.is_abandoned() {
            return WriteEnd::Abandoned { wrote_some };
        }
        match sink.write(bytes) {
            Ok(0) => return WriteEnd::Failed,
            Ok(written) => {
                bytes = &bytes[written..];
                wrote_some = true;
                forwarding.progressed();
                pause = FIRST_PAUSE;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            Err(_) => return WriteEnd::Failed,
        }
    }
    WriteEnd::Whole
}

/// Writes `bytes` while the sink keeps taking them, without waiting out
/// one that would block: nothing waits for what this writes.
fn write_once(sink: &mut impl Write, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        match sink.write(bytes) {
            Ok(0) => return,
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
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
        SWIFT_OUTPUT_DRAIN,
    )
}

/// [`run_forwarding_output`], writing to `sink`. Once the command exits,
/// its output is read while it keeps coming, until the pipe goes
/// `limits.grace` without any or `limits.after_exit` has passed, and LPM
/// waits for `sink` to take the lines queued by then while its writes take
/// some at least every `limits.grace`. A cancelled command's queued output
/// is left out.
fn run_forwarding_output_to(
    mut command: std::process::Command,
    cancel: Option<&ProcessCancellation>,
    display_name: &str,
    sink: impl Write + Send + 'static,
    limits: DrainLimits,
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
    let forwarding = ToolOutputForwarding::start(pipe, sink, limits).map_err(forwarding_failed)?;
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
        forwarding.wait_until_written(limits.grace, cancel);
    }
    child.armed = false;
    reap_spawned_child(&mut child.spawned, cancel, already_reaped, display_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The usual limits, with `grace` for the time without output.
    #[cfg(unix)]
    fn drain(grace: Duration) -> DrainLimits {
        DrainLimits {
            grace,
            ..SWIFT_OUTPUT_DRAIN
        }
    }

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

    fn exited_with_code_one() -> std::process::ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            std::process::ExitStatus::from_raw(1 << 8)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt as _;
            std::process::ExitStatus::from_raw(1)
        }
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
    /// order mark, a direction mark, a tag character, the C1 next-line
    /// control and the line and paragraph separators.
    const INVISIBLE_IN_A_PASSWORD: [char; 7] = [
        '\u{200b}',
        '\u{feff}',
        '\u{200e}',
        '\u{e0041}',
        '\u{85}',
        '\u{2028}',
        '\u{2029}',
    ];

    #[test]
    fn swift_diagnostics_leave_out_credentials_split_by_invisible_characters_escapes_or_quotes() {
        for invisible in INVISIBLE_IN_A_PASSWORD {
            let output = format!(
                "error: https://x-access-token:FIRST-HALF{invisible}SECOND-HALF@github.com/org/invisible.git\n\
                 error: https:{invisible}//user:SPLIT-SCHEME-SECRET@github.com/org/scheme.git\n\
                 error: https://user:OSC-PASSWORD\u{1b}]0;a title\nthat spans lines\u{7}@github.com/org/osc.git\n\
                 error: https://github.com/org/quote.git?label=O'Reilly&token=QUOTE-TOKEN failed\n"
            );

            let diagnostics = [
                tool_diagnostic(output.as_bytes()),
                swift_failure_reason(&exited_with_code_one(), output.as_bytes()),
            ];

            for diagnostic in diagnostics {
                for shown in [
                    "https://github.com/org/invisible.git",
                    "https://github.com/org/scheme.git",
                    "https://github.com/org/osc.git",
                    "https://github.com/org/quote.git failed",
                ] {
                    assert!(diagnostic.contains(shown), "{diagnostic:?}");
                }
                for secret in [
                    "x-access-token",
                    "FIRST-HALF",
                    "SECOND-HALF",
                    "SPLIT-SCHEME-SECRET",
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

            let split_scheme = format!(
                "Fetching https:{invisible}//user:SPLIT-SCHEME-SECRET@github.com/org/scheme.git\n"
            );

            let output = forwarded(&[
                first_read,
                second_read,
                split_scheme.as_bytes(),
                b"error: https://user:OSC-PASS",
                b"WORD\x1b]0;a title\nthat spans",
                b" lines\x07@github.com/org/osc.git\n",
                b"Fetching https://github.com/org/quote.git?label=O'Reilly&token=QUOTE-TOKEN done\n",
            ]);

            assert_eq!(
                output,
                "Fetching https://github.com/org/invisible.git\n\
                 Fetching https://github.com/org/scheme.git\n\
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

    #[test]
    fn forwarded_swift_output_holds_a_line_while_an_escape_sequence_spans_lines_and_redacts_it_whole()
     {
        let output = forwarded(&[
            b"error: https://user:HELD-PASS\x1b]0;first\n",
            b"second\n",
            b"third\x07WORD@github.com/org/held.git\nnext\n",
        ]);

        assert_eq!(output, "error: https://github.com/org/held.git\nnext\n");
    }

    #[test]
    fn forwarded_swift_output_that_ends_inside_an_escape_sequence_says_so() {
        let output = forwarded(&[b"a\n\x1b]0;x\nb\nc\n"]);

        assert_eq!(
            output,
            "a\n[Swift output ended inside an unfinished escape sequence, which was left out]\n"
        );
    }

    #[test]
    fn forwarded_swift_output_never_shows_a_line_an_unfinished_escape_sequence_holds() {
        let output = forwarded(&[b"https://user:HELD-SECRET\x1b]0;title\nmore"]);

        assert!(!output.contains("HELD-SECRET"), "{output:?}");
        assert_eq!(
            output,
            "[Swift output ended inside an unfinished escape sequence, which was left out]\n"
        );
    }

    #[test]
    fn forwarded_swift_output_leaves_out_a_runaway_escape_sequence_as_a_long_line_and_shows_later_lines()
     {
        let payload = "y".repeat(SWIFT_OUTPUT_LINE_BYTES + 4096);
        let in_one_read = format!("before\nhttps://user:RUNAWAY-SECRET\x1b]0;{payload}\nlater\n");
        let reads: [&[&[u8]]; 2] = [
            &[in_one_read.as_bytes()],
            &[
                b"before\nhttps://user:RUNAWAY-SECRET\x1b]0;",
                payload.as_bytes(),
                b"\nlater\n",
            ],
        ];

        for reads in reads {
            let output = forwarded(reads);

            assert_eq!(
                output,
                "before\n[a line longer than 64 KiB was left out]\nlater\n"
            );
        }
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
            drain(Duration::from_millis(300)),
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
            SWIFT_OUTPUT_DRAIN,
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
            SWIFT_OUTPUT_DRAIN,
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
                SWIFT_OUTPUT_DRAIN,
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
            drain(Duration::from_secs(5)),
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

    #[cfg(unix)]
    #[test]
    fn a_line_still_unfinished_at_the_idle_cutoff_is_counted_instead_of_shown() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("holder");
        let _holder = KillRecordedProcess(pid_file.clone());
        let mut command = shell(
            "echo before; printf 'Fetching https://DUMMY-ACCESS-TOKEN'; \
             sleep 30 & echo $! > \"$PID_FILE\"; exit 0",
        );
        command.env("PID_FILE", &pid_file);
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            command,
            None,
            "unfinished line",
            sink.clone(),
            drain(Duration::from_millis(300)),
        )
        .unwrap();

        assert!(status.success(), "{status}");
        assert_eq!(
            sink.text(),
            "before\n[1 line of Swift output was not shown]\n"
        );
    }

    #[test]
    fn blank_lines_fill_the_output_queue_by_their_count_as_well_as_their_size() {
        const LINES: usize = 1_000_000;
        let forwarding = ToolOutputForwarding::new();

        for _ in 0..LINES {
            forwarding.queue_line("\n".to_owned());
        }

        let state = forwarding.lock();
        assert!(
            state.queue.len() <= SWIFT_OUTPUT_QUEUE_BYTES / 32,
            "{} blank lines were queued",
            state.queue.len()
        );
        assert_eq!(state.queue.len() + state.dropped, LINES);
    }

    /// Lets a [`GatedSink`]'s first write return once opened.
    #[cfg(unix)]
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
    }

    #[cfg(unix)]
    impl Gate {
        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }

        fn wait(&self) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
        }
    }

    /// Opens the gate when a test ends, however it ends, so a writer
    /// thread blocked on it finishes.
    #[cfg(unix)]
    struct OpenOnDrop(Arc<Gate>);

    #[cfg(unix)]
    impl Drop for OpenOnDrop {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// A sink whose first write blocks until its gate opens, as a stderr
    /// nobody reads, and then takes at most `first_write_takes` bytes of it.
    /// It says when that first write starts and when the writer thread that
    /// owns it ends.
    #[cfg(unix)]
    struct GatedSink {
        taken: SharedSink,
        gate: Arc<Gate>,
        first_write_takes: usize,
        first_write_done: bool,
        entered: Option<std::sync::mpsc::Sender<()>>,
        ended: Option<std::sync::mpsc::Sender<()>>,
    }

    #[cfg(unix)]
    impl GatedSink {
        fn new(gate: &Arc<Gate>, first_write_takes: usize) -> Self {
            Self {
                taken: SharedSink::default(),
                gate: Arc::clone(gate),
                first_write_takes,
                first_write_done: false,
                entered: None,
                ended: None,
            }
        }
    }

    #[cfg(unix)]
    impl Write for GatedSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.first_write_done {
                return self.taken.write(bytes);
            }
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            self.gate.wait();
            self.first_write_done = true;
            let taken = bytes.len().min(self.first_write_takes);
            self.taken.write(&bytes[..taken])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    impl Drop for GatedSink {
        fn drop(&mut self) {
            if let Some(ended) = self.ended.take() {
                let _ = ended.send(());
            }
        }
    }

    /// Runs `command` on a worker thread, cancelable through the returned
    /// handle, and returns the channel its result arrives on.
    #[cfg(unix)]
    fn run_cancelable(
        command: std::process::Command,
        sink: impl Write + Send + 'static,
        grace: Duration,
    ) -> (
        Arc<ProcessCancellation>,
        std::sync::mpsc::Receiver<Result<std::process::ExitStatus, LpmError>>,
        std::thread::JoinHandle<()>,
    ) {
        let cancel = ProcessCancellation::new();
        let worker_cancel = Arc::clone(&cancel);
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            assert!(worker_cancel.try_start());
            let result = run_forwarding_output_to(
                command,
                Some(&worker_cancel),
                "cancelable output",
                sink,
                drain(grace),
            );
            worker_cancel.mark_finished();
            let _ = done.send(result);
        });
        (cancel, finished, worker)
    }

    /// Waits until `path` exists and then a little longer, for the command
    /// that creates it to exit.
    #[cfg(unix)]
    fn wait_for_exit_marker(path: &std::path::Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(path.exists(), "the command never got to {}", path.display());
        std::thread::sleep(Duration::from_millis(200));
    }

    #[cfg(unix)]
    #[test]
    fn a_write_that_returns_after_cancellation_is_not_followed_by_the_rest_of_its_line() {
        let gate = Arc::new(Gate::default());
        let _open_at_end = OpenOnDrop(Arc::clone(&gate));
        let mut sink = GatedSink::new(&gate, 1);
        let taken = sink.taken.clone();
        let (entered, first_write) = std::sync::mpsc::channel();
        let (ended, writer_ended) = std::sync::mpsc::channel();
        sink.entered = Some(entered);
        sink.ended = Some(ended);
        let (cancel, finished, worker) = run_cancelable(
            shell("echo first-line-of-output; while :; do sleep 1; done"),
            sink,
            Duration::from_secs(5),
        );
        first_write
            .recv_timeout(Duration::from_secs(5))
            .expect("the writer must start writing the line");

        assert!(cancel.cancel_and_wait());
        let result = finished
            .recv_timeout(Duration::from_secs(2))
            .expect("a cancelled command must return within 2 s");
        worker.join().unwrap();
        gate.open();
        writer_ended
            .recv_timeout(Duration::from_secs(5))
            .expect("the writer must stop once its blocked write returns");

        let error = result.unwrap_err();
        assert!(error.to_string().contains("was cancelled"), "{error}");
        assert_eq!(taken.text(), "f\n[1 line of Swift output was not shown]\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_given_up_writer_whose_blocked_write_returns_counts_the_lines_it_left_out() {
        let gate = Arc::new(Gate::default());
        let _open_at_end = OpenOnDrop(Arc::clone(&gate));
        let mut sink = GatedSink::new(&gate, usize::MAX);
        let taken = sink.taken.clone();
        let (ended, writer_ended) = std::sync::mpsc::channel();
        sink.ended = Some(ended);

        let status = run_forwarding_output_to(
            shell("seq 1 5"),
            None,
            "stalled stderr",
            sink,
            drain(Duration::from_millis(300)),
        )
        .unwrap();
        gate.open();
        writer_ended
            .recv_timeout(Duration::from_secs(5))
            .expect("the writer must stop once its blocked write returns");

        assert!(status.success(), "{status}");
        assert_eq!(
            taken.text(),
            "1\n[4 lines of Swift output were not shown]\n"
        );
    }

    /// A sink that takes one byte per write, slowly.
    #[cfg(unix)]
    struct TricklingSink(SharedSink);

    #[cfg(unix)]
    impl Write for TricklingSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(20));
            self.0.write(&bytes[..bytes.len().min(1)])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_stderr_that_takes_a_line_a_byte_at_a_time_is_not_given_up_on() {
        const LINE: &str = "a line that takes longer than the grace\n";
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            shell(&format!("printf '{}'", LINE.replace('\n', "\\n"))),
            None,
            "slow stderr",
            TricklingSink(sink.clone()),
            drain(Duration::from_millis(300)),
        )
        .unwrap();

        assert!(status.success(), "{status}");
        assert_eq!(sink.text(), LINE);
    }

    #[cfg(unix)]
    #[test]
    fn a_permanently_blocked_stderr_returns_within_twice_the_grace_with_the_commands_status() {
        let grace = Duration::from_millis(300);
        let gate = Arc::new(Gate::default());
        let _open_at_end = OpenOnDrop(Arc::clone(&gate));
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("holder");
        let _holder = KillRecordedProcess(pid_file.clone());
        let mut command = shell("echo one; echo two; sleep 30 & echo $! > \"$PID_FILE\"; exit 3");
        command.env("PID_FILE", &pid_file);

        let started = Instant::now();
        let status = run_forwarding_output_to(
            command,
            None,
            "blocked stderr",
            GatedSink::new(&gate, usize::MAX),
            drain(grace),
        )
        .unwrap();

        assert_eq!(status.code(), Some(3), "{status}");
        assert!(
            started.elapsed() < grace * 2 + Duration::from_secs(1),
            "took {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_while_stderr_is_permanently_blocked_returns_within_two_seconds() {
        let gate = Arc::new(Gate::default());
        let _open_at_end = OpenOnDrop(Arc::clone(&gate));
        let directory = tempfile::tempdir().unwrap();
        let exited = directory.path().join("exited");
        let mut command = shell("echo one; : > \"$EXITED\"; exit 0");
        command.env("EXITED", &exited);
        let (cancel, finished, worker) = run_cancelable(
            command,
            GatedSink::new(&gate, usize::MAX),
            Duration::from_secs(30),
        );
        wait_for_exit_marker(&exited);

        let started = Instant::now();
        cancel.cancel_and_wait_within(Duration::from_secs(2));
        let result = finished
            .recv_timeout(Duration::from_secs(2))
            .expect("a cancelled command must return within 2 s");
        worker.join().unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        let error = result.unwrap_err();
        assert!(error.to_string().contains("was cancelled"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_after_exit_while_a_process_holds_the_pipe_returns_within_two_seconds() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("holder");
        let _holder = KillRecordedProcess(pid_file.clone());
        let exited = directory.path().join("exited");
        // The holder leaves the command's process group, so cancelling
        // doesn't close the pipe by killing it.
        let mut command = shell(
            "python3 -c 'import os,time\nos.setsid()\nt=os.environ[\"PID_FILE\"]+\".tmp\"\n\
             with open(t,\"w\") as f: f.write(str(os.getpid()))\n\
             os.replace(t,os.environ[\"PID_FILE\"])\ntime.sleep(30)\n' & \
             while [ ! -s \"$PID_FILE\" ]; do sleep 0.01; done; \
             echo before; : > \"$EXITED\"; exit 0",
        );
        command.env("PID_FILE", &pid_file).env("EXITED", &exited);
        let (cancel, finished, worker) =
            run_cancelable(command, SharedSink::default(), Duration::from_secs(30));
        wait_for_exit_marker(&exited);

        let started = Instant::now();
        cancel.cancel_and_wait_within(Duration::from_secs(2));
        let result = finished
            .recv_timeout(Duration::from_secs(2))
            .expect("a cancelled command must return within 2 s");
        worker.join().unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        let error = result.unwrap_err();
        assert!(error.to_string().contains("was cancelled"), "{error}");
    }

    /// A sink whose every write fails as a closed stderr's does.
    #[cfg(unix)]
    struct BrokenSink;

    #[cfg(unix)]
    impl Write for BrokenSink {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_stderr_lets_the_command_finish_with_its_status() {
        let status = run_forwarding_output_to(
            shell("seq 1 300000"),
            None,
            "broken stderr",
            BrokenSink,
            SWIFT_OUTPUT_DRAIN,
        )
        .unwrap();

        assert!(status.success(), "{status}");
    }

    /// A sink that would block on its first writes and now and then later.
    #[cfg(unix)]
    struct HesitantSink {
        sink: SharedSink,
        calls: usize,
    }

    #[cfg(unix)]
    impl Write for HesitantSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls <= 3 || self.calls.is_multiple_of(100) {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            self.sink.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_stderr_that_would_block_now_and_then_gets_every_line_in_order() {
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            shell("seq 1 1000"),
            None,
            "hesitant stderr",
            HesitantSink {
                sink: sink.clone(),
                calls: 0,
            },
            SWIFT_OUTPUT_DRAIN,
        )
        .unwrap();

        assert!(status.success(), "{status}");
        let expected: String = (1..=1000).map(|line| format!("{line}\n")).collect();
        assert_eq!(sink.text(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_keeps_printing_after_the_command_exits_has_every_line_shown() {
        let sink = SharedSink::default();

        let status = run_forwarding_output_to(
            shell(
                "(i=1; while [ $i -le 8 ]; do echo \"late $i\"; sleep 0.1; i=$((i+1)); done) & \
                 exit 0",
            ),
            None,
            "late output",
            sink.clone(),
            drain(Duration::from_millis(300)),
        )
        .unwrap();

        assert!(status.success(), "{status}");
        let expected: String = (1..=8).map(|line| format!("late {line}\n")).collect();
        assert_eq!(sink.text(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_never_stops_printing_after_the_command_exits_is_cut_short() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("printer");
        let _printer = KillRecordedProcess(pid_file.clone());
        let mut command =
            shell("(while :; do echo tick; sleep 0.1; done) & echo $! > \"$PID_FILE\"; exit 0");
        command.env("PID_FILE", &pid_file);
        let sink = SharedSink::default();

        let started = Instant::now();
        let status = run_forwarding_output_to(
            command,
            None,
            "endless late output",
            sink.clone(),
            DrainLimits {
                grace: Duration::from_millis(300),
                after_exit: Duration::from_secs(1),
            },
        )
        .unwrap();

        assert!(status.success(), "{status}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        let text = sink.text();
        assert!(
            text.starts_with("tick\n")
                && text.ends_with("tick\n[Swift output after it exited was cut short]\n"),
            "{text:?}"
        );
    }
}
