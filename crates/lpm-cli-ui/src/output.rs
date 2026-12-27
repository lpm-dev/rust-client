//! Slim terminal output helpers for non-interactive status lines.

use crate::install_ui;
use lpm_common::color::Painted;
use serde_json::Value;
use std::io::IsTerminal;
use std::sync::{Mutex, OnceLock};

struct StdoutSuppressionState {
    active_leases: usize,
    gag: Option<gag::Gag>,
}

fn stdout_suppression_state() -> &'static Mutex<StdoutSuppressionState> {
    static STATE: OnceLock<Mutex<StdoutSuppressionState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(StdoutSuppressionState {
            active_leases: 0,
            gag: None,
        })
    })
}

pub struct StdoutSuppressionLease {
    _private: (),
}

impl Drop for StdoutSuppressionLease {
    fn drop(&mut self) {
        let mut state = stdout_suppression_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_leases -= 1;
        if state.active_leases == 0 {
            state.gag.take();
        }
    }
}

/// Whether a nested command's stdout is suppressed right now, so a document
/// printed there never reaches the reader.
pub fn stdout_suppressed() -> bool {
    stdout_suppression_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active_leases
        > 0
}

/// Suppress stdout for nested command execution when the outer command
/// owns the machine-readable stdout contract.
pub fn suppress_stdout(enabled: bool) -> Result<Option<StdoutSuppressionLease>, String> {
    if !enabled {
        return Ok(None);
    }

    let mut state = stdout_suppression_state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.active_leases == 0 {
        state.gag = Some(
            gag::Gag::stdout().map_err(|error| format!("failed to suppress stdout: {error}"))?,
        );
    }
    state.active_leases += 1;
    Ok(Some(StdoutSuppressionLease { _private: () }))
}

/// How many stderr suppressions are active.
static STDERR_SUPPRESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A stderr suppression; stderr comes back when the last one drops.
pub struct StderrSuppression {
    gag: Option<gag::Gag>,
}

impl Drop for StderrSuppression {
    fn drop(&mut self) {
        // Stderr comes back before the count drops, so no one sees it
        // unmuted while it is still muted.
        drop(self.gag.take());
        STDERR_SUPPRESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Suppress stderr for nested command execution when the outer command
/// owns the human-readable stderr contract.
pub fn suppress_stderr(enabled: bool) -> Result<Option<StderrSuppression>, String> {
    if !enabled {
        return Ok(None);
    }

    // Counted before stderr is muted, so no one writes into the mute
    // thinking stderr is still there.
    STDERR_SUPPRESSIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    match gag::Gag::stderr() {
        Ok(gag) => Ok(Some(StderrSuppression { gag: Some(gag) })),
        Err(error) => {
            STDERR_SUPPRESSIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Err(format!("failed to suppress stderr: {error}"))
        }
    }
}

/// Whether a nested command's stderr is suppressed right now, so a warning
/// written there would be lost.
pub fn stderr_suppressed() -> bool {
    STDERR_SUPPRESSIONS.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// Print a success message.
pub fn success(msg: &str) {
    install_ui::done_untrusted(msg);
}

pub fn success_line(msg: install_ui::TerminalLine) {
    install_ui::done_line(msg);
}

/// Print a warning message.
pub fn warn(msg: &str) {
    install_ui::warn_untrusted(msg);
}

pub fn warn_line(msg: install_ui::TerminalLine) {
    install_ui::warn_line(msg);
}

/// Print an info message.
pub fn info(msg: &str) {
    install_ui::phase_untrusted(msg);
}

pub fn info_line(msg: install_ui::TerminalLine) {
    install_ui::phase_line(msg);
}

/// Print a label: value pair with the label dimmed.
pub fn field(label: &'static str, value: &str) {
    use std::io::Write as _;
    let label = format!("{label}:");
    let value = lpm_common::sanitize_terminal_inline(value);
    let _ = writeln!(
        std::io::stderr().lock(),
        "    {} {value}",
        format!("{label:<24}").dimmed()
    );
}

/// Format a JSON stdout answer with syntax color only for interactive terminals.
pub fn format_json_answer(value: &Value) -> Result<String, serde_json::Error> {
    format_json_answer_for_stdout(value, std::io::stdout().is_terminal())
}

/// Maps a process-stdout I/O error: a closed downstream pipe (`BrokenPipe`)
/// becomes [`lpm_common::LpmError::StdoutBrokenPipe`], while other I/O errors
/// (such as `ENOSPC` or `EIO`) propagate unchanged.
pub fn stdout_io_error(error: std::io::Error) -> lpm_common::LpmError {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        lpm_common::LpmError::StdoutBrokenPipe
    } else {
        lpm_common::LpmError::Io(error)
    }
}

/// Maps a process-stdout `serde_json` write error, converting a closed
/// downstream pipe into [`lpm_common::LpmError::StdoutBrokenPipe`] while
/// preserving other I/O errors and serialization failures.
pub fn stdout_json_error(error: serde_json::Error, context: &str) -> lpm_common::LpmError {
    if error.is_io() {
        let error = std::io::Error::from(error);
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            return lpm_common::LpmError::StdoutBrokenPipe;
        }
        lpm_common::LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("{context}: {error}"),
        ))
    } else {
        lpm_common::LpmError::Json(serde::ser::Error::custom(format!("{context}: {error}")))
    }
}

/// Writes `bytes` to `writer` and flushes it, ignoring only `BrokenPipe` and
/// propagating real I/O errors such as `ENOSPC` or `EIO`.
pub fn write_stdout_ignoring_broken_pipe(
    writer: &mut impl std::io::Write,
    bytes: &[u8],
) -> std::io::Result<()> {
    match writer.write_all(bytes).and_then(|()| writer.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error),
    }
}

/// Writes `line` followed by a newline to `writer` and flushes it, ignoring
/// only `BrokenPipe` and propagating real I/O errors such as `ENOSPC` or `EIO`.
pub fn write_stdout_line_ignoring_broken_pipe(
    writer: &mut impl std::io::Write,
    line: &str,
) -> std::io::Result<()> {
    match writeln!(writer, "{line}").and_then(|()| writer.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error),
    }
}

/// The error for JSON output that couldn't be written, naming `context`: the
/// stream's own [`lpm_common::LpmError::Io`] when writing failed, such as a
/// closed pipe, or [`lpm_common::LpmError::Json`] when the value couldn't be
/// serialized.
pub fn json_output_error(error: serde_json::Error, context: &str) -> lpm_common::LpmError {
    if error.is_io() {
        let error = std::io::Error::from(error);
        lpm_common::LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("{context}: {error}"),
        ))
    } else {
        lpm_common::LpmError::Json(serde::ser::Error::custom(format!("{context}: {error}")))
    }
}

fn format_json_answer_for_stdout(
    value: &Value,
    stdout_is_terminal: bool,
) -> Result<String, serde_json::Error> {
    if stdout_is_terminal && lpm_common::color::enabled() {
        Ok(format_colorized_json(value))
    } else {
        serde_json::to_string_pretty(value)
    }
}

fn format_colorized_json(value: &Value) -> String {
    let capacity =
        serde_json::to_string(value).map_or(128, |compact| compact.len().saturating_mul(2));
    let mut out = String::with_capacity(capacity);
    push_colorized_json(value, 0, &mut out);
    out
}

fn push_colorized_json(value: &Value, indent: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => out.push_str(&value.to_string()),
        Value::String(value) => out.push_str(&ansi_yellow(&json_string(value))),
        Value::Array(values) => push_colorized_array(values, indent, out),
        Value::Object(entries) => push_colorized_object(entries, indent, out),
    }
}

fn push_colorized_array(values: &[Value], indent: usize, out: &mut String) {
    if values.is_empty() {
        out.push_str(&ansi_dim("[]"));
        return;
    }

    out.push_str(&ansi_dim("["));
    out.push('\n');
    for (index, value) in values.iter().enumerate() {
        push_indent(indent + 2, out);
        push_colorized_json(value, indent + 2, out);
        if index + 1 != values.len() {
            out.push_str(&ansi_dim(","));
        }
        out.push('\n');
    }
    push_indent(indent, out);
    out.push_str(&ansi_dim("]"));
}

fn push_colorized_object(
    entries: &serde_json::Map<String, Value>,
    indent: usize,
    out: &mut String,
) {
    if entries.is_empty() {
        out.push_str(&ansi_dim("{}"));
        return;
    }

    out.push_str(&ansi_dim("{"));
    out.push('\n');
    let len = entries.len();
    for (index, (key, value)) in entries.iter().enumerate() {
        push_indent(indent + 2, out);
        out.push_str(&ansi_cyan(&json_string(key)));
        out.push_str(&ansi_dim(":"));
        out.push(' ');
        push_colorized_json(value, indent + 2, out);
        if index + 1 != len {
            out.push_str(&ansi_dim(","));
        }
        out.push('\n');
    }
    push_indent(indent, out);
    out.push_str(&ansi_dim("}"));
}

fn push_indent(indent: usize, out: &mut String) {
    out.extend(std::iter::repeat_n(' ', indent));
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn ansi_cyan(value: &str) -> String {
    format!("\x1b[36m{value}\x1b[39m")
}

fn ansi_yellow(value: &str) -> String {
    format!("\x1b[33m{value}\x1b[39m")
}

fn ansi_dim(value: &str) -> String {
    format!("\x1b[2m{value}\x1b[22m")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_stdout_suppression_leases_share_one_redirect() {
        let first = suppress_stdout(true).expect("first suppression starts");
        let second = suppress_stdout(true).expect("overlapping suppression shares redirect");

        drop(first);
        assert_eq!(
            stdout_suppression_state()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active_leases,
            1
        );
        drop(second);

        let state = stdout_suppression_state()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.active_leases, 0);
        assert!(state.gag.is_none());
    }

    #[test]
    fn json_answer_non_tty_matches_serde_pretty_bytes() {
        let value = serde_json::json!({
            "name": "demo",
            "nested": {
                "enabled": true,
                "count": 2
            },
            "items": ["one", "two"]
        });

        let expected = serde_json::to_string_pretty(&value).expect("json serializes");
        let actual = format_json_answer_for_stdout(&value, false).expect("json answer formats");

        assert_eq!(actual, expected);
    }

    struct ClosedPipe;

    impl std::io::Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_output_that_cannot_be_written_is_an_io_error_naming_its_output() {
        let error = serde_json::to_writer(ClosedPipe, &serde_json::json!({ "ok": true }))
            .expect_err("a closed pipe refuses the write");

        let error = json_output_error(error, "failed to serialize add output");

        assert_eq!(error.error_code(), "io");
        let lpm_common::LpmError::Io(io) = &error else {
            panic!("expected an IO error, got {error:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(
            error.to_string().contains("failed to serialize add output"),
            "{error}"
        );
    }

    #[test]
    fn json_output_that_cannot_be_serialized_is_a_json_error_naming_its_output() {
        let unserializable = std::collections::BTreeMap::from([((1, 2), "value")]);
        let error = serde_json::to_writer(std::io::sink(), &unserializable)
            .expect_err("a map with tuple keys has no JSON form");

        let error = json_output_error(error, "failed to serialize SBOM");

        assert_eq!(error.error_code(), "json");
        assert!(
            error
                .to_string()
                .contains("failed to serialize SBOM: key must be a string"),
            "{error}"
        );
    }

    struct DiskFull;

    impl std::io::Write for DiskFull {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stdout_json_error_maps_broken_pipe_to_stdout_broken_pipe_and_preserves_other_io_errors() {
        let broken = serde_json::to_writer(ClosedPipe, &serde_json::json!({ "ok": true }))
            .expect_err("closed pipe refuses write");
        assert!(matches!(
            stdout_json_error(broken, "failed to serialize remove output"),
            lpm_common::LpmError::StdoutBrokenPipe
        ));

        let full = serde_json::to_writer(DiskFull, &serde_json::json!({ "ok": true }))
            .expect_err("full disk refuses write");
        let err = stdout_json_error(full, "failed to serialize remove output");
        let lpm_common::LpmError::Io(io) = err else {
            panic!("expected Io error for non-BrokenPipe write failure, got {err:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::StorageFull);
    }

    #[test]
    fn write_stdout_line_ignores_broken_pipe_but_propagates_disk_full() {
        write_stdout_line_ignoring_broken_pipe(&mut ClosedPipe, "{\"ok\":true}")
            .expect("broken pipe should be ignored");

        let err = write_stdout_line_ignoring_broken_pipe(&mut DiskFull, "{\"ok\":true}")
            .expect_err("non-broken-pipe IO error must propagate");
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
    }

    #[test]
    fn colorized_json_styles_keys_string_values_and_punctuation() {
        let value = serde_json::json!({
            "name": "demo",
            "count": 2
        });

        let formatted = format_colorized_json(&value);

        assert!(
            formatted.contains("\x1b[36m\"name\"\x1b[39m"),
            "keys must be cyan: {formatted:?}"
        );
        assert!(
            formatted.contains("\x1b[33m\"demo\"\x1b[39m"),
            "string values must be yellow/gold: {formatted:?}"
        );
        assert!(
            formatted.contains("\x1b[2m{\x1b[22m"),
            "punctuation must be dimmed: {formatted:?}"
        );
    }
}
