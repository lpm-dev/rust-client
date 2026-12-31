//! Slim terminal renderer for the install pipeline.
//!
//! Distinct from `crate::output`, which wraps cliclack's bordered-gutter
//! style. The install pipeline is non-interactive: it emits status lines
//! that complete and stay on screen, never prompts. cliclack's box gutter
//! adds visual noise (`│`, `┌`, `◇`, `●`, `◆`) for a flow that doesn't
//! need it, so this module bypasses cliclack entirely and prints plain
//! lines with single-glyph prefixes.
//!
//! Color palette (consistent across slim UI surfaces):
//!   * `›` blue   — phase / progress line
//!   * `⠦⠴⠇⠸` blue — live spinner frames, settling to `›` / `✓` / `✗` / `!`
//!   * `✓` green  — success terminus, per-package verified, status values
//!   * `✗` red    — failure terminus
//!   * `!` yellow — warning / advisory line (e.g. audit summary)
//!   * `+` green  — direct-dep change in the post-install diff list
//!   * `-` red    — removed entry in an uninstall / prune diff list
//!   * `●` green/dim — active/inactive status bullet
//!   * body roles — section yellow+bold, subject yellow, path/key cyan,
//!     URL blue, label/hint dimmed, shell keyword magenta, masked secret red
//!
//! Caller is responsible for `if json_output { … } else { install_ui::… }`
//! gating; this module never inspects `--json`.
//!
//! **Stream.** Every line goes to **stderr**, above the rows of an open
//! [`crate::live_region::LiveRegion`] when there is one. Matches the
//! cliclack code path that this module replaces — install progress is
//! progress, not the "answer" of the command. Keeps stdout reserved for
//! `--json` envelopes and for output piped to another tool.
//!
//! **ANSI reset hardening.** Every line is prefixed with [`reset_prefix`]
//! — `\x1b[0m` when colors are enabled, empty otherwise. Cliclack's
//! `▲` warning / `●` info shapes sometimes emit ANSI attributes
//! (dim / color) without a clean reset before the newline, and any
//! subsequent `eprintln!` on stderr inherits the open attribute until
//! something closes it. The defensive prefix means each slim-UI line
//! starts from a known-clean ANSI state regardless of what cliclack
//! left behind — a `+ pkg@version` line will never inherit a dim or
//! color attribute from a warning printed above it.
//!
//! **Terminal trust boundary.** Short emitter names accept only static LPM text.
//! Dynamic plain text uses the explicit `*_untrusted` emitters. Styled dynamic
//! rows use [`TerminalLine`], which only combines static text with fields that
//! are sanitized before LPM-owned ANSI styling is applied.

use lpm_common::color::Painted;
use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::io::{IsTerminal, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

mod table;

pub use table::{Align, Table, stderr_columns, stdout_columns};

const SPINNER_FRAMES: [&str; 4] = ["⠦", "⠴", "⠇", "⠸"];
const SPINNER_INTERVAL: Duration = Duration::from_millis(80);

static ACTIVE_SPINNER: OnceLock<Mutex<Option<ActiveSpinner>>> = OnceLock::new();
static NEXT_SPINNER_ID: AtomicU64 = AtomicU64::new(1);

struct ActiveSpinner {
    id: u64,
    message: String,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[derive(Clone, Copy)]
enum LineKind {
    Phase,
    Done,
    Failed,
    Warn,
    Skipped,
}

/// A sanitized field with optional LPM-owned terminal styling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalFragment(String);

impl fmt::Display for TerminalFragment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        pad_to_visible_width(formatter, &self.0)
    }
}

impl From<TerminalLine> for TerminalFragment {
    fn from(line: TerminalLine) -> Self {
        Self(line.into_owned())
    }
}

impl TerminalFragment {
    /// The columns this fragment takes on screen: escape sequences take
    /// none, and wide characters take two.
    #[inline]
    pub fn visible_width(&self) -> usize {
        console::measure_text_width(&self.0)
    }
}

/// Pads styled text to the formatter's width by the columns it takes on
/// screen. `Formatter::pad` counts every `char`, escape sequences included,
/// so a colored cell would come out short by the length of its color codes.
/// A precision is ignored: cutting styled text by `char`s could split an
/// escape sequence.
fn pad_to_visible_width(formatter: &mut fmt::Formatter<'_>, rendered: &str) -> fmt::Result {
    let Some(width) = formatter.width() else {
        return formatter.write_str(rendered);
    };
    let padding = width.saturating_sub(console::measure_text_width(rendered));
    if padding == 0 {
        return formatter.write_str(rendered);
    }
    let (before, after) = match formatter.align() {
        Some(fmt::Alignment::Right) => (padding, 0),
        Some(fmt::Alignment::Center) => (padding / 2, padding - padding / 2),
        Some(fmt::Alignment::Left) | None => (0, padding),
    };
    let fill = formatter.fill();
    for _ in 0..before {
        formatter.write_char(fill)?;
    }
    formatter.write_str(rendered)?;
    for _ in 0..after {
        formatter.write_char(fill)?;
    }
    Ok(())
}

impl AsRef<str> for TerminalFragment {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for TerminalFragment {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// An LPM-owned terminal row assembled from static text and sanitized fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalLine(Cow<'static, str>);

impl TerminalLine {
    /// Starts a row with LPM-owned static text.
    pub const fn new(text: &'static str) -> Self {
        Self(Cow::Borrowed(text))
    }

    /// Appends LPM-owned static text.
    pub fn text(mut self, text: &'static str) -> Self {
        self.push_rendered(text);
        self
    }

    /// Appends an unstyled, externally controlled inline field.
    pub fn field(mut self, value: &str) -> Self {
        self.push_sanitized(value, |safe| safe.to_owned());
        self
    }

    /// Appends a dimmed, externally controlled inline field.
    pub fn dim(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::dimmed);
        self
    }

    /// Appends a bold, externally controlled inline field.
    pub fn bold(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::bold);
        self
    }

    /// Appends a yellow, externally controlled inline field.
    pub fn yellow(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::yellow);
        self
    }

    /// Appends a yellow bold, externally controlled inline field.
    pub fn section(mut self, value: &str) -> Self {
        self.push_sanitized(value, |safe| safe.yellow().bold());
        self
    }

    /// Appends a cyan, externally controlled inline field.
    pub fn cyan(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::cyan);
        self
    }

    /// Appends a blue URL field.
    pub fn url(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::blue);
        self
    }

    /// Appends a green, externally controlled inline field.
    pub fn green(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::green);
        self
    }

    /// Appends a red, externally controlled inline field.
    pub fn red(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::red);
        self
    }

    /// Appends a magenta, externally controlled inline field.
    pub fn magenta(mut self, value: &str) -> Self {
        self.push_sanitized(value, Painted::magenta);
        self
    }

    /// A row already assembled from sanitized, LPM-styled fragments.
    fn from_rendered(rendered: String) -> Self {
        Self(Cow::Owned(rendered))
    }

    #[doc(hidden)]
    pub fn from_fragments(arguments: fmt::Arguments<'_>) -> Self {
        Self(Cow::Owned(arguments.to_string()))
    }

    fn push_sanitized(&mut self, value: &str, render: impl FnOnce(&str) -> String) {
        let safe = mask_then_sanitize_inline(value);
        self.push_rendered(&render(&safe));
    }

    fn push_rendered(&mut self, fragment: &str) {
        match &mut self.0 {
            Cow::Borrowed(current) => {
                let mut rendered = String::with_capacity(current.len() + fragment.len());
                rendered.push_str(current);
                rendered.push_str(fragment);
                self.0 = Cow::Owned(rendered);
            }
            Cow::Owned(rendered) => rendered.push_str(fragment),
        }
    }

    fn into_owned(self) -> String {
        match lpm_common::secret_mask::mask_active_str(&self.0) {
            Cow::Borrowed(_) => self.0.into_owned(),
            Cow::Owned(masked) => masked,
        }
    }
}

#[doc(hidden)]
pub const fn assert_positional_terminal_format(format: &str) {
    let bytes = format.as_bytes();
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'{' {
            if index + 1 < bytes.len() && bytes[index + 1] == b'{' {
                index += 2;
                continue;
            }

            index += 1;
            while index < bytes.len() && bytes[index] != b'}' && bytes[index] != b':' {
                assert!(bytes[index].is_ascii_digit());
                index += 1;
            }
        }
        index += 1;
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::install_ui::TerminalFragment {}
    impl Sealed for crate::install_ui::TerminalLine {}
    impl Sealed for str {}
    impl Sealed for String {}
    impl Sealed for std::borrow::Cow<'_, str> {}
    impl<T: Sealed + ?Sized> Sealed for &T {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
    impl Sealed for u128 {}
    impl Sealed for usize {}
    impl Sealed for i8 {}
    impl Sealed for i16 {}
    impl Sealed for i32 {}
    impl Sealed for i64 {}
    impl Sealed for i128 {}
    impl Sealed for isize {}
    impl Sealed for f32 {}
    impl Sealed for f64 {}
    impl Sealed for bool {}
}

#[doc(hidden)]
pub trait TerminalValue: sealed::Sealed {
    fn render_terminal_fragment(&self) -> TerminalFragment;
}

impl TerminalValue for TerminalFragment {
    fn render_terminal_fragment(&self) -> TerminalFragment {
        self.clone()
    }
}

impl TerminalValue for TerminalLine {
    fn render_terminal_fragment(&self) -> TerminalFragment {
        TerminalFragment(self.0.to_string())
    }
}

impl<T: TerminalValue + ?Sized> TerminalValue for &T {
    fn render_terminal_fragment(&self) -> TerminalFragment {
        (**self).render_terminal_fragment()
    }
}

macro_rules! impl_untrusted_terminal_value {
    ($($type:ty),+ $(,)?) => {
        $(
            impl TerminalValue for $type {
                fn render_terminal_fragment(&self) -> TerminalFragment {
                    field(&self.to_string())
                }
            }
        )+
    };
}

impl_untrusted_terminal_value!(
    str,
    String,
    Cow<'_, str>,
    u8,
    u16,
    u32,
    usize,
    u64,
    u128,
    i8,
    i16,
    isize,
    i64,
    i128,
    i32,
    f32,
    f64,
    bool
);

#[doc(hidden)]
pub fn require_terminal_fragment<T: TerminalValue + ?Sized>(fragment: &T) -> TerminalFragment {
    fragment.render_terminal_fragment()
}

#[macro_export]
macro_rules! terminal_line {
    ($format:literal $(, $fragment:expr)* $(,)?) => {{
        const _: () = $crate::install_ui::assert_positional_terminal_format($format);
        $crate::install_ui::TerminalLine::from_fragments(format_args!(
            $format,
            $($crate::install_ui::require_terminal_fragment(&$fragment)),*
        ))
    }};
}

pub use crate::terminal_line;

impl fmt::Display for TerminalLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        pad_to_visible_width(formatter, &self.0)
    }
}

impl AsRef<str> for TerminalLine {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for TerminalLine {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Handle returned by [`spin`].
///
/// Dropping a live spinner settles it to a persisted `›` phase line. Prefer
/// calling [`Spinner::done`], [`Spinner::failed`], [`Spinner::warn`], or
/// [`Spinner::settle`] so the transcript records the intended outcome.
pub struct Spinner {
    id: Option<u64>,
    message: String,
}

impl Spinner {
    /// Settle the spinner to `› {message}`.
    pub fn settle(mut self) {
        self.settle_as(LineKind::Phase, None);
    }

    /// Settle the spinner to `✓ {message}`.
    pub fn done(mut self, message: &'static str) {
        self.settle_as(LineKind::Done, Some(message.to_owned()));
    }

    /// Settle the spinner to `✗ {message}`.
    pub fn failed(mut self, message: &'static str) {
        self.settle_as(LineKind::Failed, Some(message.to_owned()));
    }

    /// Settle the spinner to `! {message}`.
    pub fn warn(mut self, message: &'static str) {
        self.settle_as(LineKind::Warn, Some(message.to_owned()));
    }

    /// Settle the spinner with a sanitized dynamic success message.
    pub fn done_untrusted(mut self, message: &str) {
        self.settle_as(
            LineKind::Done,
            Some(mask_then_sanitize_inline(message).into_owned()),
        );
    }

    /// Settle the spinner with a typed success message.
    pub fn done_line(mut self, message: TerminalLine) {
        self.settle_as(LineKind::Done, Some(message.into_owned()));
    }

    /// Settle the spinner with a sanitized dynamic failure message.
    pub fn failed_untrusted(mut self, message: &str) {
        self.settle_as(
            LineKind::Failed,
            Some(mask_then_sanitize_inline(message).into_owned()),
        );
    }

    /// Settle the spinner with a typed failure message.
    pub fn failed_line(mut self, message: TerminalLine) {
        self.settle_as(LineKind::Failed, Some(message.into_owned()));
    }

    /// Settle the spinner with a sanitized dynamic warning message.
    pub fn warn_untrusted(mut self, message: &str) {
        self.settle_as(
            LineKind::Warn,
            Some(mask_then_sanitize_inline(message).into_owned()),
        );
    }

    /// Settle the spinner with a typed warning message.
    pub fn warn_line(mut self, message: TerminalLine) {
        self.settle_as(LineKind::Warn, Some(message.into_owned()));
    }

    fn settle_as(&mut self, kind: LineKind, replacement: Option<String>) {
        let Some(id) = self.id.take() else {
            if let Some(message) = replacement {
                emit_line(kind, &message);
            }
            return;
        };

        let message = replacement.as_deref().unwrap_or(&self.message);
        if !settle_active_spinner(Some(id), kind, message) {
            emit_line(kind, message);
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let message = self.message.clone();
            let _ = settle_active_spinner(Some(id), LineKind::Phase, &message);
        }
    }
}

/// ANSI full-reset (`SGR 0`) prefix, gated on the global color policy.
///
/// Empty string when colors are disabled (`NO_COLOR`, `--color=never`,
/// non-TTY pipe) so we don't emit a literal escape sequence into a
/// piped file. Always-emitted when colors are on, even if the previous
/// terminal state is unknown — that's the point.
#[inline]
fn reset_prefix() -> &'static str {
    if lpm_common::color::enabled() {
        "\x1b[0m"
    } else {
        ""
    }
}

#[inline]
fn active_spinner() -> &'static Mutex<Option<ActiveSpinner>> {
    ACTIVE_SPINNER.get_or_init(|| Mutex::new(None))
}

fn take_active_spinner(id: Option<u64>) -> Option<ActiveSpinner> {
    let mut active = active_spinner()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match (id, active.as_ref()) {
        (Some(expected), Some(spinner)) if spinner.id != expected => None,
        _ => active.take(),
    }
}

fn settle_active_spinner(id: Option<u64>, kind: LineKind, message: &str) -> bool {
    let Some(spinner) = take_active_spinner(id) else {
        return false;
    };

    spinner.stop.store(true, Ordering::Release);
    let _ = spinner.thread.join();
    let line = format_line(kind, message);
    let masked = lpm_common::secret_mask::mask_active_str(&line);
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr().lock(),
        format_args!("\r\x1b[2K{masked}\n"),
    );
    true
}

fn settle_any_active_spinner() {
    let message = {
        let active = active_spinner()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        active.as_ref().map(|spinner| spinner.message.clone())
    };
    if let Some(message) = message {
        let _ = settle_active_spinner(None, LineKind::Phase, &message);
    }
}

#[inline]
fn spinner_animation_enabled(stderr_is_terminal: bool, color_enabled: bool) -> bool {
    stderr_is_terminal && color_enabled
}

fn should_animate_spinner() -> bool {
    !crate::live_region::is_open()
        && spinner_animation_enabled(
            std::io::stderr().is_terminal(),
            lpm_common::color::enabled(),
        )
}

fn format_line(kind: LineKind, msg: &str) -> String {
    format!("{}{} {msg}", reset_prefix(), glyph(kind))
}

/// A `›` phase row for a caller that draws its own rows, as a live region.
pub fn phase_row(msg: &TerminalLine) -> String {
    format_line(LineKind::Phase, msg)
}

/// A `✓` done row for a caller that draws its own rows.
pub fn done_row(msg: &TerminalLine) -> String {
    format_line(LineKind::Done, msg)
}

/// A `!` warning row for a caller that draws its own rows.
pub fn warn_row(msg: &TerminalLine) -> String {
    format_line(LineKind::Warn, msg)
}

fn glyph(kind: LineKind) -> String {
    match kind {
        LineKind::Phase => "›".blue(),
        LineKind::Done => "✓".green(),
        LineKind::Failed => "✗".red(),
        LineKind::Warn => "!".yellow(),
        LineKind::Skipped => "○".dimmed(),
    }
}

/// Leaves the running spinner, if any, as a static line, so a prompt that
/// follows starts on a line of its own instead of under its frames.
pub fn settle_spinner() {
    settle_any_active_spinner();
}

/// Stops and erases any active spinner and live region without settling them
/// to a persisted transcript row. Used on signal cancellation so progress UI
/// cannot redraw beneath the cancellation notice.
pub fn clear_active_progress() {
    if let Some(spinner) = take_active_spinner(None) {
        spinner.stop.store(true, Ordering::Release);
        let _ = spinner.thread.join();
        let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), b"\r\x1b[2K");
    }
    let _ = crate::live_region::clear_active();
}

fn emit_line(kind: LineKind, msg: &str) {
    settle_any_active_spinner();
    crate::live_region::print_line(&format_line(kind, msg));
}

fn static_spin_fallback_line(msg: &str) -> String {
    format_line(LineKind::Phase, msg)
}

/// Start a TTY-gated slim spinner for long-running work.
///
/// Non-interactive stderr, disabled color, and test pipes degrade to the same
/// static `› {msg}` line as [`phase`], preserving byte-for-byte pipe output.
pub fn spin(msg: &'static str) -> Spinner {
    spin_owned(msg.to_owned())
}

/// Starts a spinner with sanitized dynamic plain text.
pub fn spin_untrusted(msg: &str) -> Spinner {
    spin_owned(mask_then_sanitize_inline(msg).into_owned())
}

/// Starts a spinner with a typed LPM-owned row.
pub fn spin_line(msg: TerminalLine) -> Spinner {
    spin_owned(msg.into_owned())
}

fn spin_owned(message: String) -> Spinner {
    settle_any_active_spinner();

    if !should_animate_spinner() {
        crate::live_region::print_line(&static_spin_fallback_line(&message));
        return Spinner { id: None, message };
    }

    let id = NEXT_SPINNER_ID.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_message = message.clone();

    let thread = thread::spawn(move || {
        let mut frame_index = 0usize;
        let mut stderr = std::io::stderr();
        while !thread_stop.load(Ordering::Acquire) {
            let frame = SPINNER_FRAMES[frame_index % SPINNER_FRAMES.len()].blue();
            let display_message = lpm_common::secret_mask::mask_active_str(&thread_message);
            let _ = write!(
                stderr,
                "\r\x1b[2K{}{} {display_message}",
                reset_prefix(),
                frame
            );
            let _ = stderr.flush();
            frame_index = frame_index.wrapping_add(1);
            thread::sleep(SPINNER_INTERVAL);
        }
    });

    *active_spinner()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ActiveSpinner {
        id,
        message: message.clone(),
        stop,
        thread,
    });

    Spinner {
        id: Some(id),
        message,
    }
}

/// Phase / progress line: `› {msg}`.
///
/// Persistent (stays on screen after the next phase fires). Calling `phase`
/// while a [`spin`] handle is active settles that spinner to a `›` transcript
/// line before printing this one.
pub fn phase(msg: &'static str) {
    emit_line(LineKind::Phase, msg);
}

/// Emits a phase row containing sanitized dynamic plain text.
pub fn phase_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    emit_line(LineKind::Phase, &safe);
}

/// Emits a structured multiline notice whose individual lines are owned by LPM.
/// Each line has active secrets masked and is sanitized inline so untrusted
/// content embedded in a line cannot forge extra terminal lines or escape codes.
pub fn phase_untrusted_lines(lines: &[&str]) {
    let rendered = format_phase_untrusted_lines(lines);
    if let Some((first, rest)) = rendered.split_first() {
        emit_line(LineKind::Phase, first);
        for line in rest {
            settle_any_active_spinner();
            crate::live_region::print_line(&format!("{}{}", reset_prefix(), line));
        }
    }
}

fn format_phase_untrusted_lines(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            let trimmed = line.strip_suffix('\r').unwrap_or(line);
            mask_then_sanitize_inline(trimmed).into_owned()
        })
        .collect()
}

/// Emits a typed LPM-owned phase row.
pub fn phase_line(msg: TerminalLine) {
    emit_line(LineKind::Phase, &msg.0);
}

/// Which firewalls check the packages a command is about to download.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ActiveFirewalls {
    pub lpm: bool,
    pub socket: bool,
}

pub fn with_firewall_badge(message: TerminalLine, active: ActiveFirewalls) -> TerminalLine {
    match (active.lpm, active.socket) {
        (true, true) => message.text(" - 🔥 LPM Firewall + Socket.dev Firewall active"),
        (true, false) => message.text(" - 🔥 LPM Firewall active"),
        (false, true) => message.text(" - Socket.dev Firewall active"),
        (false, false) => message,
    }
}

/// Short, user-facing form of a registry URL. Strips the `registry.`
/// subdomain prefix so `https://registry.npmjs.org/` renders as
/// `npmjs.org`. Falls back to a stable `"registry"` label when the URL
/// can't be parsed (rare; suggests a misconfigured registry, which the
/// install will surface elsewhere with a louder error).
pub fn short_registry_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .map_or_else(
            || "registry".to_owned(),
            |h| h.strip_prefix("registry.").map(str::to_owned).unwrap_or(h),
        )
}

pub fn safe_url_origin(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .map(|parsed| parsed.origin().ascii_serialization())
        .filter(|origin| origin != "null")
        .unwrap_or_else(|| "remote-url".to_owned())
}

/// Success terminus: `✓ {msg}`.
pub fn done(msg: &'static str) {
    emit_line(LineKind::Done, msg);
}

/// Emits a success row containing sanitized dynamic plain text.
pub fn done_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    emit_line(LineKind::Done, &safe);
}

/// Emits a typed LPM-owned success row.
pub fn done_line(msg: TerminalLine) {
    emit_line(LineKind::Done, &msg.0);
}

/// Failure terminus: `✗ {msg}`.
pub fn failed(msg: &'static str) {
    emit_line(LineKind::Failed, msg);
}

/// Emits a failure row containing sanitized dynamic plain text.
pub fn failed_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    emit_line(LineKind::Failed, &safe);
}

/// Emits a typed LPM-owned failure row.
pub fn failed_line(msg: TerminalLine) {
    emit_line(LineKind::Failed, &msg.0);
}

/// Advisory / warning line: `! {msg}`.
///
/// Used for the audit summary, peer-dependency mismatch notices, and
/// any other non-fatal but operator-relevant signal.
pub fn warn(msg: &'static str) {
    emit_line(LineKind::Warn, msg);
}

/// Emits a warning row containing sanitized dynamic plain text.
pub fn warn_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    emit_line(LineKind::Warn, &safe);
}

/// Emits a typed LPM-owned warning row.
pub fn warn_line(msg: TerminalLine) {
    emit_line(LineKind::Warn, &msg.0);
}

pub fn skipped(msg: &'static str) {
    emit_line(LineKind::Skipped, msg);
}

/// Emits a skipped row containing sanitized dynamic plain text.
pub fn skipped_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    emit_line(LineKind::Skipped, &safe);
}

/// Emits a typed LPM-owned skipped row.
pub fn skipped_line(msg: TerminalLine) {
    emit_line(LineKind::Skipped, &msg.0);
}

/// Plain detail row that belongs to the slim transcript.
pub fn detail(msg: &'static str) {
    settle_any_active_spinner();
    crate::live_region::print_line(&format!("{}{}", reset_prefix(), msg));
}

/// Emits a detail row containing sanitized dynamic plain text.
pub fn detail_untrusted(msg: &str) {
    let safe = mask_then_sanitize_inline(msg);
    settle_any_active_spinner();
    crate::live_region::print_line(&format!("{}{}", reset_prefix(), safe));
}

/// Emits a typed LPM-owned detail row.
pub fn detail_line(msg: TerminalLine) {
    settle_any_active_spinner();
    crate::live_region::print_line(&format!("{}{}", reset_prefix(), msg));
}

/// Columns assumed for a names preview when stderr isn't a terminal.
const PIPED_NAMES_WIDTH: usize = 100;

/// Prints the names a warning is about as one indented detail row: as many
/// as fit on the line, then how many more there are, so a long list doesn't
/// bury the rest of the output. `--json` carries every name.
pub fn detail_names<I>(names: I)
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: AsRef<str>,
{
    let width = stderr_columns().unwrap_or(PIPED_NAMES_WIDTH);
    detail_line(names_preview(names, width));
}

fn names_preview<I>(names: I, width: usize) -> TerminalLine
where
    I: IntoIterator,
    I::IntoIter: ExactSizeIterator,
    I::Item: AsRef<str>,
{
    const INDENT: usize = 2;
    let more_suffix = |more: usize| format!(", and {more} more (--json lists all)");

    let names: Vec<_> = names
        .into_iter()
        .map(|name| {
            let name = mask_then_sanitize_inline(name.as_ref()).into_owned();
            let width = console::measure_text_width(&name);
            (name, width)
        })
        .collect();
    let total = names.len();
    let separators = 2 * total.saturating_sub(1);
    let whole_list = INDENT + separators + names.iter().map(|(_, width)| width).sum::<usize>();

    let mut count = total;
    if whole_list > width {
        count = 1;
        let mut used = INDENT + names.first().map_or(0, |(_, width)| *width);
        for (index, (_, name_width)) in names.iter().enumerate().skip(1) {
            let more = total - index - 1;
            let reserve = if more == 0 {
                0
            } else {
                more_suffix(more).len()
            };
            if used + 2 + name_width + reserve > width {
                break;
            }
            used += 2 + name_width;
            count += 1;
        }
    }

    let mut shown = String::with_capacity(
        names[..count]
            .iter()
            .map(|(name, _)| name.len() + 2)
            .sum::<usize>(),
    );
    for (index, (name, _)) in names[..count].iter().enumerate() {
        if index > 0 {
            shown.push_str(", ");
        }
        shown.push_str(name);
    }
    let line = TerminalLine::new("  ").field(&shown);
    match total - count {
        0 => line,
        more => line.dim(&more_suffix(more)),
    }
}

fn diff_entry(glyph: &str, name: &str, version: Option<&str>, hint: Option<&str>) {
    settle_any_active_spinner();
    let name = lpm_common::sanitize_terminal_inline(name);
    let mut suffix = String::new();
    if let Some(version) = version {
        suffix.push('@');
        suffix.push_str(&lpm_common::sanitize_terminal_inline(version));
    }
    if let Some(hint) = hint {
        suffix.push(' ');
        suffix.push_str(&lpm_common::sanitize_terminal_inline(hint));
    }

    if suffix.is_empty() {
        crate::live_region::print_line(&format!("{}{glyph} {name}", reset_prefix()));
    } else {
        crate::live_region::print_line(&format!(
            "{}{glyph} {name}{}",
            reset_prefix(),
            suffix.dimmed()
        ));
    }
}

/// Direct-dependency diff entry: `+ {name}@{version}{?hint}`.
///
/// `name` renders unstyled; `@{version}` and the optional `hint` render
/// dimmed so the package name is the visual anchor of the line.
/// `hint` is for "(v6.0.3 available)" / "(deprecated)" / "(offline)" —
/// caller passes the parenthesized suffix verbatim.
pub fn plus(name: &str, version: &str, hint: Option<&str>) {
    diff_entry(&"+".green(), name, Some(version), hint);
}

/// Change diff entry: `~ {name}@{version}{?hint}`, for an entry that
/// stays but now reads differently.
pub fn tilde(name: &str, version: &str, hint: Option<&str>) {
    diff_entry(&"~".yellow(), name, Some(version), hint);
}

/// Removal diff entry: `- {name}{?@version}{?hint}`.
///
/// Used by uninstall / prune style flows. `name` renders unstyled; the
/// optional `@{version}` and optional `hint` render dimmed so the removed
/// thing remains the visual anchor of the line.
pub fn minus(name: &str, version: Option<&str>, hint: Option<&str>) {
    diff_entry(&"-".red(), name, version, hint);
}

/// Removal diff entry where the removed target version is the acted-on
/// subject, not low-priority metadata.
pub fn minus_target(name: &str, version: Option<&str>, hint: Option<&str>) {
    settle_any_active_spinner();
    let name = lpm_common::sanitize_terminal_inline(name);

    let mut suffix = String::new();
    if let Some(version) = version {
        let version = lpm_common::sanitize_terminal_inline(version);
        suffix.push_str(&"@".dimmed());
        suffix.push_str(&version.yellow());
    }
    if let Some(hint) = hint {
        let hint = lpm_common::sanitize_terminal_inline(hint);
        suffix.push(' ');
        suffix.push_str(&hint.dimmed());
    }

    crate::live_region::print_line(&format!("{}{} {name}{suffix}", reset_prefix(), "-".red()));
}

/// Render a Duration as a short human string suitable for inlining in
/// the "Done · installed N packages in {dur}" line.
///
/// Mirrors the cargo / pnpm convention: sub-second → "Xms", otherwise
/// "X.XXs" with two-decimal precision. Returned uncolored so the
/// caller can opt into `.green()` where the spec calls for it.
pub fn format_duration(d: std::time::Duration) -> String {
    let total_ms = d.as_millis();
    if total_ms < 1000 {
        format!("{total_ms}ms")
    } else {
        format!("{:.2}s", d.as_secs_f64())
    }
}

/// Masks active secrets BEFORE terminal sanitization so secrets containing
/// tabs, newlines, or control characters are recognized prior to escaping.
fn mask_then_sanitize_inline(text: &str) -> Cow<'_, str> {
    match lpm_common::secret_mask::mask_active_str(text) {
        Cow::Borrowed(unmasked) => lpm_common::sanitize_terminal_inline(unmasked),
        Cow::Owned(masked) => {
            Cow::Owned(lpm_common::sanitize_terminal_inline(&masked).into_owned())
        }
    }
}

fn mask_then_sanitize_multiline(text: &str) -> Cow<'_, str> {
    match lpm_common::secret_mask::mask_active_str(text) {
        Cow::Borrowed(unmasked) => lpm_common::sanitize_terminal_multiline(unmasked),
        Cow::Owned(masked) => {
            Cow::Owned(lpm_common::sanitize_terminal_multiline(&masked).into_owned())
        }
    }
}

/// Unstyled helper for an externally controlled terminal field.
pub fn field(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).into_owned())
}

/// Unstyled helper for an intentionally multiline, externally controlled block.
pub fn multiline(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_multiline(text).into_owned())
}

/// The lines of an intentionally multiline, externally controlled block, as
/// unstyled fields for rows of their own. Escape sequences and controls are
/// neutralized as in [`multiline`], tabs stay, and LF or CRLF ends a line,
/// so no line can style the terminal or rewrite another row.
pub fn untrusted_lines(block: &str) -> Vec<TerminalFragment> {
    mask_then_sanitize_multiline(block)
        .lines()
        .map(|line| TerminalFragment(line.to_owned()))
        .collect()
}

/// Dim helper — sanitizes the field before applying LPM-owned styling.
pub fn dim(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).dimmed())
}

/// Bold helper.
pub fn bold(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).bold())
}

/// Yellow helper for the subject/tool/target role.
pub fn yellow(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).yellow())
}

/// Section-header helper: yellow + bold.
pub fn section(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).yellow().bold())
}

/// Cyan helper for path/scope/identifier/key/flag roles.
pub fn cyan(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).cyan())
}

/// URL helper: blue for `http(s)://…` values.
pub fn url(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).blue())
}

/// Renders a visible HTTP(S) URL with a hyperlink in interactive color output.
/// Redirected output and invalid targets retain only the sanitized URL text.
pub fn hyperlink(text: &str) -> TerminalFragment {
    format_hyperlink(
        text,
        lpm_common::color::enabled() && std::io::stderr().is_terminal(),
    )
}

fn format_hyperlink(text: &str, enabled: bool) -> TerminalFragment {
    let masked = lpm_common::secret_mask::mask_active_str(text);
    let text = masked.as_ref();
    let safe = lpm_common::sanitize_terminal_inline(text);
    let fallback = || TerminalFragment(safe.blue());
    // A raw control character rules a link out. A Unicode format character
    // (a bidi override, a zero-width space) doesn't: the URL parser
    // percent-encodes it, and the encoded URL is both the link and the text
    // shown, so it can't reorder or hide anything.
    if !enabled || text.chars().any(char::is_control) {
        return fallback();
    }
    let Ok(target) = url::Url::parse(text) else {
        return fallback();
    };
    if !matches!(target.scheme(), "http" | "https")
        || target.host_str().is_none()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return fallback();
    }

    let visible = target.as_str().blue();
    let mut rendered = String::with_capacity(target.as_str().len() + visible.len() + 14);
    rendered.push_str("\x1b]8;;");
    rendered.push_str(target.as_str());
    rendered.push_str("\x1b\\");
    rendered.push_str(&visible);
    rendered.push_str("\x1b]8;;\x1b\\");
    TerminalFragment(rendered)
}

/// Green helper for success/status-value roles.
pub fn green(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).green())
}

/// Named status-value helper for grep-able call sites.
pub fn status_ok(text: &str) -> TerminalFragment {
    green(text)
}

/// Status bullet: green when active, dim when inactive.
pub fn bullet(active: bool) -> TerminalFragment {
    TerminalFragment(if active {
        "●".green()
    } else {
        "●".dimmed()
    })
}

/// Magenta helper for shell keywords such as `export` and `local`.
pub fn magenta(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).magenta())
}

/// Compact quota meter used by account/cache status surfaces.
pub fn usage_bar(used: u64, limit: u64, width: usize) -> TerminalFragment {
    if width == 0 || limit == 0 {
        return TerminalFragment(String::new());
    }

    let filled = usage_bar_filled_cells(used, limit, width);
    let empty = width - filled;
    let filled_segment = "█".repeat(filled);
    let empty_segment = "░".repeat(empty);

    TerminalFragment(if lpm_common::color::enabled() {
        format!(
            "{}{}",
            filled_segment.green(),
            empty_segment.green().dimmed()
        )
    } else {
        format!("{filled_segment}{empty_segment}")
    })
}

/// Yellow badge for compact role/status labels such as `admin`.
pub fn yellow_badge(text: &str) -> TerminalFragment {
    badge(text, "\x1b[1;33;48;5;236m")
}

fn badge(text: &str, open: &str) -> TerminalFragment {
    let text = mask_then_sanitize_inline(text);
    let padded = format!(" {text} ");
    TerminalFragment(if lpm_common::color::enabled() {
        format!("{open}{padded}\x1b[0m")
    } else {
        padded
    })
}

fn usage_bar_filled_cells(used: u64, limit: u64, width: usize) -> usize {
    if width == 0 || used == 0 || limit == 0 {
        return 0;
    }

    let numerator = (used as u128) * (width as u128);
    let denominator = limit as u128;
    let filled = numerator.div_ceil(denominator);
    filled.min(width as u128) as usize
}

/// Red helper (for the vulnerability count in the audit advisory).
pub fn red(text: &str) -> TerminalFragment {
    TerminalFragment(mask_then_sanitize_inline(text).red())
}

/// Pluralize "package": returns `"package"` for `count == 1`, else
/// `"packages"`. Pulled into a helper so every install-pipeline line
/// (`Installing X package(s)`, `Done · installed X package(s)`,
/// `X of Y package(s) verified`, the verbose footer's lockfile count)
/// agrees on the same singular/plural rule.
#[inline]
pub fn packages_word(count: usize) -> &'static str {
    if count == 1 { "package" } else { "packages" }
}

/// Render the audit-after-install advisory body. Caller wraps this in
/// [`warn`] to get the leading `!` glyph.
///
/// Coloring (per the slim-UI spec):
///   * `{N} vulnerabilit{y|ies}` is **red** when N > 0, otherwise plain
///   * `{N} suspicious` is plain
///   * `{N} critical` is red when N > 0, otherwise plain
///   * the elapsed time is plain
///   * the optional trailing `— run \`lpm audit\`` hint is dimmed
///
/// Returns just the message body (no `!` prefix, no trailing newline).
pub fn format_audit_advisory(
    packages_audited: usize,
    vulnerabilities: usize,
    ignored_vulnerabilities: usize,
    suspicious: usize,
    critical: usize,
    elapsed_ms: u128,
    show_audit_follow_up: bool,
) -> TerminalLine {
    let pkg_word = packages_word(packages_audited);
    let vuln_word = if vulnerabilities == 1 {
        "vulnerability"
    } else {
        "vulnerabilities"
    };
    let vuln_segment = if vulnerabilities > 0 {
        red(&format!("{vulnerabilities} {vuln_word}"))
    } else {
        field(&format!("{vulnerabilities} {vuln_word}"))
    };
    let ignored_segment = if ignored_vulnerabilities > 0 {
        dim(&format!(" ({ignored_vulnerabilities} ignored)"))
    } else {
        field("")
    };
    let critical_segment = if critical > 0 {
        red(&format!("{critical} critical"))
    } else {
        field("0 critical")
    };
    let follow_up = if show_audit_follow_up {
        dim(" — run `lpm audit`")
    } else {
        field("")
    };
    terminal_line!(
        "Audited {} {}, {}{}, {} suspicious, {} in {}ms{}",
        packages_audited,
        pkg_word,
        vuln_segment,
        ignored_segment,
        suspicious,
        critical_segment,
        elapsed_ms,
        follow_up,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        LineKind, TerminalFragment, TerminalLine, assert_positional_terminal_format, format_line,
        names_preview, safe_url_origin, spinner_animation_enabled, static_spin_fallback_line,
        usage_bar_filled_cells,
    };
    use std::borrow::Cow;

    #[test]
    fn a_names_preview_shows_every_name_that_fits() {
        let line = names_preview(["react", "react-dom", "zod"], 80);

        assert_eq!(console::strip_ansi_codes(&line), "  react, react-dom, zod");
    }

    #[test]
    fn a_names_preview_stops_at_the_width_and_counts_the_rest() {
        let names: Vec<String> = (0..40)
            .map(|index| format!("@scope/package-{index}"))
            .collect();

        let line = names_preview(&names, 80);
        let visible = console::strip_ansi_codes(&line);

        assert_eq!(
            visible,
            "  @scope/package-0, @scope/package-1, and 38 more (--json lists all)"
        );
        assert!(console::measure_text_width(&visible) <= 80);
    }

    #[test]
    fn a_names_preview_shows_the_whole_list_when_it_fits_without_a_count() {
        let line = names_preview(["abcdefghij", "klmnopqrst", "uvwxyz"], 40);

        assert_eq!(
            console::strip_ansi_codes(&line),
            "  abcdefghij, klmnopqrst, uvwxyz"
        );
    }

    #[test]
    fn a_names_preview_shows_one_name_even_when_it_is_wider_than_the_line() {
        let long = "x".repeat(120);

        let line = names_preview([long.as_str(), "y"], 40);

        assert_eq!(
            console::strip_ansi_codes(&line),
            format!("  {long}, and 1 more (--json lists all)")
        );
    }

    #[test]
    fn a_names_preview_neutralizes_terminal_controls_in_names() {
        let line = names_preview(["evil\x1b[2Jname"], 80);

        assert!(!line.contains("\x1b[2J"), "got {line:?}");
    }

    fn dimmed(text: &str) -> TerminalFragment {
        TerminalFragment(format!("\x1b[2m{text}\x1b[22m"))
    }

    #[test]
    fn a_styled_fragment_pads_to_its_visible_width() {
        let padded = format!("{:<14}|", dimmed("Integrity:"));

        assert_eq!(console::strip_ansi_codes(&padded), "Integrity:    |");
    }

    #[test]
    fn a_styled_fragment_right_aligns_by_its_visible_width() {
        let padded = format!("|{:>6}", dimmed("yes"));

        assert_eq!(console::strip_ansi_codes(&padded), "|   yes");
    }

    #[test]
    fn a_styled_fragment_centers_by_its_visible_width() {
        let padded = format!("|{:^7}|", dimmed("ok"));

        assert_eq!(console::strip_ansi_codes(&padded), "|  ok   |");
    }

    #[test]
    fn a_hyperlinked_fragment_pads_by_the_url_it_shows() {
        let link = TerminalFragment(
            "\x1b]8;;https://lpm.dev/\x1b\\\x1b[34mhttps://lpm.dev/\x1b[39m\x1b]8;;\x1b\\"
                .to_owned(),
        );
        let padded = format!("{link:<20}|");

        assert_eq!(console::strip_ansi_codes(&padded), "https://lpm.dev/    |");
    }

    #[test]
    fn a_wide_character_takes_two_columns_of_padding() {
        let padded = format!("{:<6}|", TerminalFragment("日本".to_owned()));

        assert_eq!(padded, "日本  |");
    }

    #[test]
    fn a_fragment_wider_than_the_width_is_left_whole() {
        let padded = format!("{:<3}|", dimmed("Script hash:"));

        assert_eq!(console::strip_ansi_codes(&padded), "Script hash:|");
    }

    #[test]
    fn a_styled_line_pads_to_its_visible_width() {
        let line = TerminalLine::from_rendered("\x1b[36mpath\x1b[39m".to_owned());
        let padded = format!("{line:<8}|");

        assert_eq!(console::strip_ansi_codes(&padded), "path    |");
    }

    #[test]
    fn usage_bar_rounds_visible_fraction_up_to_one_cell() {
        assert_eq!(usage_bar_filled_cells(3, 100, 10), 1);
    }

    #[test]
    fn usage_bar_matches_design_examples() {
        assert_eq!(usage_bar_filled_cells(32, 100, 10), 4);
        assert_eq!(usage_bar_filled_cells(28, 100, 10), 3);
        assert_eq!(usage_bar_filled_cells(18, 100, 10), 2);
    }

    #[test]
    fn usage_bar_clamps_over_limit_to_full_width() {
        assert_eq!(usage_bar_filled_cells(125, 100, 10), 10);
    }

    #[test]
    fn usage_bar_stays_empty_without_usage_or_limit() {
        assert_eq!(usage_bar_filled_cells(0, 100, 10), 0);
        assert_eq!(usage_bar_filled_cells(50, 0, 10), 0);
        assert_eq!(usage_bar_filled_cells(50, 100, 0), 0);
    }

    #[test]
    fn spinner_animation_requires_tty_and_color() {
        assert!(spinner_animation_enabled(true, true));
        assert!(!spinner_animation_enabled(false, true));
        assert!(!spinner_animation_enabled(true, false));
    }

    #[test]
    fn spinner_non_tty_line_matches_static_phase_line() {
        let phase_line = format_line(LineKind::Phase, "Resolving dependencies");
        let fallback_line = static_spin_fallback_line("Resolving dependencies");
        assert_eq!(fallback_line, phase_line);
    }

    #[test]
    fn terminal_line_static_text_stays_borrowed() {
        let line = TerminalLine::new("Resolving dependencies");
        assert!(matches!(line.0, Cow::Borrowed("Resolving dependencies")));
    }

    #[test]
    fn terminal_line_sanitizes_fields_without_removing_lpm_ansi() {
        let hostile = "safe\nFORGED\rrewritten\u{8}\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";
        let line = TerminalLine::new("\u{1b}[1mLPM\u{1b}[22m ").field(hostile);
        let rendered = line.to_string();

        assert_eq!(rendered, "\u{1b}[1mLPM\u{1b}[22m safe?FORGED?rewritten?end");
        assert!(!rendered.contains("\u{1b}]52"));
        assert!(!rendered.contains("hidden"));
    }

    #[test]
    fn terminal_line_macro_sanitizes_raw_positional_fragments() {
        let hostile = "safe\nFORGED\u{1b}[2Jend";
        let line = terminal_line!("\u{1b}[36mtrusted\u{1b}[39m [{}]", hostile);

        assert_eq!(
            line.to_string(),
            "\u{1b}[36mtrusted\u{1b}[39m [safe?FORGEDend]"
        );
    }

    #[test]
    fn terminal_fragments_honor_format_alignment() {
        let line = terminal_line!("|{:<8}|", super::field("safe"));
        assert_eq!(line.to_string(), "|safe    |");
    }

    #[test]
    fn terminal_line_format_rejects_implicit_named_capture() {
        let result = std::panic::catch_unwind(|| assert_positional_terminal_format("{field}"));
        assert!(result.is_err());
    }

    #[test]
    fn hyperlink_wraps_the_visible_url_and_survives_line_composition() {
        let url = "https://firewall.lpm.dev/npm/example/v/1.0.0";
        let link = super::format_hyperlink(url, true);
        let row = terminal_line!("    report: {}", link);
        assert_eq!(
            row.to_string(),
            format!(
                "    report: \x1b]8;;{url}\x1b\\{}\x1b]8;;\x1b\\",
                super::url(url)
            )
        );
    }

    #[test]
    fn hyperlink_without_terminal_support_keeps_only_the_visible_url() {
        let url = "https://firewall.lpm.dev/npm/example/v/1.0.0";
        assert_eq!(super::format_hyperlink(url, false), super::url(url));
    }

    #[test]
    fn hyperlink_uses_the_encoded_url_as_its_target() {
        for (input, target) in [
            ("https://example.test/a b", "https://example.test/a%20b"),
            (
                "https://example.test/\u{202e}forged",
                "https://example.test/%E2%80%AEforged",
            ),
        ] {
            let link = super::format_hyperlink(input, true);
            assert_eq!(
                link.to_string(),
                format!("\x1b]8;;{target}\x1b\\{}\x1b]8;;\x1b\\", super::url(target)),
            );
        }
    }

    #[test]
    fn hyperlink_rejects_non_web_targets_and_embedded_credentials() {
        for target in [
            "javascript:alert(1)",
            "file:///tmp/report",
            "mailto:user@example.test",
            "not a URL",
            "https://",
            "https://user:secret@example.test/report",
            "https://user@example.test/report",
        ] {
            assert_eq!(super::format_hyperlink(target, true), super::url(target));
        }
    }

    #[test]
    fn hyperlink_never_embeds_terminal_controls_from_the_target() {
        for target in [
            "https://example.test/\x1b]52;c;AAAA\x07",
            "https://example.test/\x1b\\\x1b[2J",
            "https://example.test/\x07",
            "https://example.test/\nforged",
            "https://example.test/\rforged",
            "https://example.test/\u{009c}",
        ] {
            let rendered = super::format_hyperlink(target, true);
            assert_eq!(rendered, super::url(target));
            assert!(!rendered.contains("\x1b]"));
        }
    }

    #[test]
    fn safe_url_origin_removes_credentials_path_query_and_fragment() {
        assert_eq!(
            safe_url_origin(
                "https://user:password@example.test/private?token=secret#fragment-secret"
            ),
            "https://example.test"
        );
    }

    #[test]
    fn terminal_fields_mask_secrets_containing_tabs_before_sanitizing() {
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("TAB_SECRET", "alpha\tsecret_token_99"),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let rendered_field = super::field("got alpha\tsecret_token_99 here");
        assert!(
            rendered_field.contains("[hidden:TAB_SECRET]"),
            "field must mask before sanitize_terminal_inline replaces tabs: {rendered_field:?}"
        );
        assert!(!rendered_field.contains("secret_token_99"));

        let rendered_line = terminal_line!("  {0}", "detail alpha\tsecret_token_99");
        assert!(rendered_line.contains("[hidden:TAB_SECRET]"));
        assert!(!rendered_line.contains("secret_token_99"));

        let rendered_link =
            super::format_hyperlink("https://example.test/?k=alpha\tsecret_token_99", true);
        assert!(rendered_link.contains("[hidden:TAB_SECRET]"));
        assert!(!rendered_link.contains("secret_token_99"));
    }

    #[test]
    fn trust_change_notice_preserves_line_breaks_and_sanitizes_package_names() {
        let notice = "Manifest trust bindings changed since last install:\r\n    + okpost@1.0.0\r\n    + evil\x1b[2J@2.0.0\n  Run `lpm trust diff` to inspect before scripts run.";
        let raw_lines: Vec<&str> = notice.lines().collect();
        let lines = super::format_phase_untrusted_lines(&raw_lines);
        assert_eq!(
            lines,
            vec![
                "Manifest trust bindings changed since last install:",
                "    + okpost@1.0.0",
                "    + evil@2.0.0",
                "  Run `lpm trust diff` to inspect before scripts run.",
            ]
        );
        assert!(lines.iter().all(|line| !line.contains('?')));
        assert!(lines.iter().all(|line| !line.contains("\x1b[2J")));

        // Single-line helper must continue collapsing embedded newlines to prevent line spoofing.
        let inline = super::mask_then_sanitize_inline("first\nforged second line");
        assert!(!inline.contains('\n'));
        assert!(!inline.contains('\r'));
    }
}
