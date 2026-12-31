use crate::prompt::prompt_err;
use console::{Key, Term};
use lpm_common::LpmError;
use lpm_common::color::Painted;
#[cfg(any(unix, test))]
use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::Ordering;

/// Result of handling a file conflict.
pub(super) enum ConflictAction {
    /// The destination already holds the incoming content.
    Unchanged,
    Skip,
    Overwrite,
}

#[cfg(unix)]
struct RawModeGuard {
    fd: libc::c_int,
    original: libc::termios,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enter(fd: libc::c_int) -> io::Result<Self> {
        let mut original = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `fd` is an open TTY file descriptor and `original` points to valid termios storage.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and initialized `original`.
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // Disable ISIG as well as ICANON/ECHO so Ctrl-C arrives as byte 0x03
        // (`Key::CtrlC`), letting Drop restore terminal echo and exit cleanly
        // with code 130 even in `--dry-run` outside the locked signal scope.
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: `raw` is a valid modified copy of `original`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        // SAFETY: restores the saved termios captured in `RawModeGuard::enter`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

/// Buffered, signal-interruptible key reader that keeps unread bytes across
/// reads (so fast typing, pasted text, and combined sequences like `\x1b[B\r`
/// never drop trailing bytes) and holds raw terminal mode for the prompt's
/// lifetime so `Drop` always restores terminal echo.
pub(super) struct InterruptibleKeyReader {
    #[cfg(unix)]
    fd: libc::c_int,
    #[cfg(unix)]
    _raw_guard: RawModeGuard,
    #[cfg(unix)]
    buf: VecDeque<u8>,
}

impl Drop for InterruptibleKeyReader {
    fn drop(&mut self) {
        // On Unix, `_raw_guard` drops right after this and restores termios.
    }
}

impl InterruptibleKeyReader {
    #[cfg(unix)]
    pub(super) fn enter() -> io::Result<Self> {
        use std::os::fd::AsRawFd as _;

        let fd = io::stdin().as_raw_fd();
        let raw_guard = RawModeGuard::enter(fd)?;
        Ok(Self {
            fd,
            _raw_guard: raw_guard,
            buf: VecDeque::with_capacity(64),
        })
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches unix enter() fallible raw-mode setup"
    )]
    pub(super) fn enter() -> io::Result<Self> {
        Ok(Self {})
    }

    /// Reads one key while observing `install_recovery::cancellation_flag()`.
    #[cfg(unix)]
    pub(super) fn read_key(&mut self, _term: &Term) -> io::Result<Key> {
        let cancel_flag = crate::install_recovery::cancellation_flag();
        loop {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "operation cancelled",
                ));
            }

            if let Some(key) = decode_buffered_key(&mut self.buf, true) {
                return Ok(key);
            }

            if !self.buf.is_empty() {
                // We have the start of an escape sequence (lone 0x1b or 0x1b [ / O)
                // or a partial multi-byte UTF-8 sequence. Poll briefly (~30 ms) for
                // continuation bytes before committing the partial sequence.
                let got_more = self.poll_and_read(30, &cancel_flag)?;
                if !got_more && let Some(key) = decode_buffered_key(&mut self.buf, false) {
                    return Ok(key);
                }
                continue;
            }

            self.poll_and_read(50, &cancel_flag)?;
        }
    }

    #[cfg(not(unix))]
    pub(super) fn read_key(&mut self, term: &Term) -> io::Result<Key> {
        let cancel_flag = crate::install_recovery::cancellation_flag();
        if cancel_flag.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let key = term.read_key_raw()?;
        if cancel_flag.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        Ok(key)
    }

    #[cfg(unix)]
    fn poll_and_read(
        &mut self,
        timeout_ms: libc::c_int,
        cancel_flag: &std::sync::atomic::AtomicBool,
    ) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element `pollfd` slice.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if cancel_flag.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "operation cancelled",
                    ));
                }
                return Ok(false);
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(false);
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfd.revents & libc::POLLIN) == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "terminal closed",
            ));
        }

        let mut tmp = [0u8; 64];
        // SAFETY: `self.fd` is ready for reading and `tmp` is a valid writable byte slice.
        let n = unsafe { libc::read(self.fd, tmp.as_mut_ptr().cast(), tmp.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if cancel_flag.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "operation cancelled",
                    ));
                }
                return Ok(false);
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "terminal input closed",
            ));
        }
        self.buf.extend(&tmp[..n as usize]);
        Ok(true)
    }
}

#[cfg(any(unix, test))]
fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        1
    }
}

/// Decodes a single key from `buf`, consuming only the bytes for that key so
/// trailing bytes from fast typing or pasted input stay buffered for the next
/// read. When `wait_for_continuation` is `true`, returns `None` for incomplete
/// escape or multi-byte UTF-8 sequences so the caller can briefly poll for the
/// remaining bytes.
#[cfg(any(unix, test))]
fn decode_buffered_key(buf: &mut VecDeque<u8>, wait_for_continuation: bool) -> Option<Key> {
    let first = *buf.front()?;
    match first {
        0x03 => {
            buf.pop_front();
            Some(Key::CtrlC)
        }
        b'\r' | b'\n' => {
            buf.pop_front();
            Some(Key::Enter)
        }
        0x7f | 0x08 => {
            buf.pop_front();
            Some(Key::Backspace)
        }
        0x1b => {
            if buf.len() == 1 {
                if wait_for_continuation {
                    return None;
                }
                buf.pop_front();
                return Some(Key::Escape);
            }
            let second = buf[1];
            if second == b'[' || second == b'O' {
                if buf.len() == 2 {
                    if wait_for_continuation {
                        return None;
                    }
                    buf.pop_front();
                    return Some(Key::Escape);
                }
                if second == b'O' {
                    let third = buf[2];
                    if third == 0x03 || third == 0x1b {
                        // Incomplete SS3 sequence followed by Ctrl-C or Escape:
                        // discard only `ESC O` so the control byte is decoded next.
                        buf.drain(..2);
                        return Some(Key::Unknown);
                    }
                    buf.drain(..3);
                    return Some(match third {
                        b'A' => Key::ArrowUp,
                        b'B' => Key::ArrowDown,
                        b'C' => Key::ArrowRight,
                        b'D' => Key::ArrowLeft,
                        _ => Key::Unknown,
                    });
                }
                // CSI sequence: `ESC [` followed by optional parameter/intermediate
                // bytes (`0x20..=0x3f`) and terminated by final byte `0x40..=0x7e`.
                let mut idx = 2usize;
                while idx < buf.len() && (0x20..=0x3f).contains(&buf[idx]) {
                    idx += 1;
                }
                if idx >= buf.len() {
                    if wait_for_continuation && idx < 16 {
                        return None;
                    }
                    buf.drain(..buf.len());
                    return Some(Key::Unknown);
                }
                let final_byte = buf[idx];
                if !(0x40..=0x7e).contains(&final_byte) {
                    // Malformed CSI sequence: discard only the incomplete CSI
                    // prefix so control bytes like `0x03` (Ctrl-C) are preserved.
                    buf.drain(..idx);
                    return Some(Key::Unknown);
                }
                let seq_len = idx + 1;
                let key = if seq_len == 3 {
                    match final_byte {
                        b'A' => Key::ArrowUp,
                        b'B' => Key::ArrowDown,
                        b'C' => Key::ArrowRight,
                        b'D' => Key::ArrowLeft,
                        _ => Key::Unknown,
                    }
                } else {
                    Key::Unknown
                };
                buf.drain(..seq_len);
                Some(key)
            } else if second == 0x03 || second == 0x1b {
                // Preserve Ctrl-C or a second Escape byte following ESC.
                buf.pop_front();
                Some(Key::Escape)
            } else {
                // Alt/Option+key (`ESC` + printable/UTF-8 char): consume the
                // sequence as `Key::Unknown` so it never cancels the prompt.
                let width = utf8_char_width(second);
                if buf.len() < 1 + width {
                    if wait_for_continuation {
                        return None;
                    }
                    buf.drain(..buf.len());
                    return Some(Key::Unknown);
                }
                buf.drain(..1 + width);
                Some(Key::Unknown)
            }
        }
        _ => {
            let width = utf8_char_width(first);
            if buf.len() < width {
                if wait_for_continuation {
                    return None;
                }
                buf.pop_front();
                return Some(Key::Unknown);
            }
            let mut bytes = [0u8; 4];
            for (slot, b) in bytes.iter_mut().take(width).zip(buf.iter()) {
                *slot = *b;
            }
            match std::str::from_utf8(&bytes[..width]) {
                Ok(s) => {
                    buf.drain(..width);
                    Some(s.chars().next().map_or(Key::Unknown, Key::Char))
                }
                Err(_) => {
                    buf.pop_front();
                    Some(Key::Unknown)
                }
            }
        }
    }
}

struct CursorRestoreGuard<'a>(&'a Term);

impl Drop for CursorRestoreGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.show_cursor();
    }
}

/// Signal-interruptible single-choice terminal selector observing
/// `install_recovery::cancellation::cancellation_flag()`.
fn select_interruptible<'a>(prompt: &str, items: &[(&'a str, &str)]) -> io::Result<&'a str> {
    let term = Term::stderr();
    if !term.is_term() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "not connected to a terminal",
        ));
    }
    let _ = term.hide_cursor();
    let _cursor = CursorRestoreGuard(&term);
    let mut reader = InterruptibleKeyReader::enter()?;

    let mut cursor = 0usize;
    let mut rendered_lines = 0usize;

    let result = loop {
        if rendered_lines > 0
            && let Err(err) = term.clear_last_lines(rendered_lines)
        {
            break Err(err);
        }
        let mut lines = 0usize;
        if let Err(err) = term.write_line(&format!("◆  {prompt}")) {
            rendered_lines = lines;
            break Err(err);
        }
        lines += 1;
        let mut write_err = None;
        for (idx, (_, label)) in items.iter().enumerate() {
            let marker = if idx == cursor { "●" } else { "○" };
            if let Err(err) = term.write_line(&format!("│  {marker} {label}")) {
                write_err = Some(err);
                break;
            }
            lines += 1;
        }
        rendered_lines = lines;
        if let Some(err) = write_err {
            break Err(err);
        }

        let key = match reader.read_key(&term) {
            Ok(key) => key,
            Err(err) => break Err(err),
        };
        match key {
            Key::ArrowUp | Key::Char('k') => {
                cursor = cursor.saturating_sub(1);
            }
            Key::ArrowDown | Key::Char('j') => {
                if cursor + 1 < items.len() {
                    cursor += 1;
                }
            }
            Key::Enter => break Ok(items[cursor].0),
            Key::Escape | Key::CtrlC => {
                break Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "operation cancelled",
                ));
            }
            _ => {}
        }
    };

    if rendered_lines > 0 {
        let _ = term.clear_last_lines(rendered_lines);
    }
    drop(reader);
    drop(_cursor);
    if let Ok(chosen) = result
        && let Some((_, label)) = items.iter().find(|(v, _)| *v == chosen)
    {
        let _ = term.write_line(&format!("◇  {prompt}: {label}"));
    }
    result
}

/// Files longer than this are compared but not shown.
const MAX_DIFF_BYTES: u64 = 1024 * 1024;

/// Lines around each change that the diff shows.
const DIFF_CONTEXT_LINES: usize = 3;

/// The existing and the incoming text of a conflict, or `None` when either
/// isn't text short enough to show.
fn conflict_texts(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
) -> Result<Option<(String, String)>, LpmError> {
    let read = |path: &Path| match lpm_common::read_text_file_capped(path, MAX_DIFF_BYTES) {
        Ok(text) => Ok(Some(text)),
        Err(
            lpm_common::BoundedReadError::TooLarge { .. }
            | lpm_common::BoundedReadError::InvalidUtf8 { .. },
        ) => Ok(None),
        Err(error) => Err(LpmError::from(error)),
    };
    let incoming = match new_content {
        Some(text) if text.len() as u64 > MAX_DIFF_BYTES => None,
        Some(text) => Some(text.to_owned()),
        None => read(source_path)?,
    };
    Ok(match incoming {
        Some(incoming) => read(target_path)?.map(|existing| (existing, incoming)),
        None => None,
    })
}

/// How many lines a patch adds and removes.
fn changed_lines(patch: &diffy::Patch<'_, str>) -> (usize, usize) {
    let mut added = 0;
    let mut removed = 0;
    for line in patch.hunks().iter().flat_map(diffy::Hunk::lines) {
        match line {
            diffy::Line::Insert(_) => added += 1,
            diffy::Line::Delete(_) => removed += 1,
            diffy::Line::Context(_) => {}
        }
    }
    (added, removed)
}

/// A patch as the terminal shows it: line numbers of the file each line is
/// in, with removed lines above the ones that replace them.
fn format_conflict_diff(patch: &diffy::Patch<'_, str>) -> String {
    use std::fmt::Write as _;

    let mut shown = String::new();
    for (index, hunk) in patch.hunks().iter().enumerate() {
        if index > 0 {
            let _ = writeln!(shown, "{}", "     ⋮".dimmed());
        }
        let mut old_line = hunk.old_range().start();
        let mut new_line = hunk.new_range().start();
        for line in hunk.lines() {
            let _ = match line {
                diffy::Line::Context(text) => {
                    let row = writeln!(
                        shown,
                        "  {new_line:>4}   {}",
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                    );
                    old_line += 1;
                    new_line += 1;
                    row
                }
                diffy::Line::Delete(text) => {
                    let row = writeln!(
                        shown,
                        "  {old_line:>4} {} {}",
                        "-".red(),
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                            .red()
                    );
                    old_line += 1;
                    row
                }
                diffy::Line::Insert(text) => {
                    let row = writeln!(
                        shown,
                        "  {new_line:>4} {} {}",
                        "+".green(),
                        lpm_common::sanitize_terminal_inline(text.trim_end_matches(['\r', '\n']))
                            .green()
                    );
                    new_line += 1;
                    row
                }
            };
        }
    }
    shown
}

const COMPARE_CHUNK_BYTES: usize = 64 * 1024;

/// Whether the destination already holds exactly what `lpm add` would write:
/// the rewritten text of a JavaScript or TypeScript file, or the bytes of
/// any other source file.
fn destination_matches_incoming(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
) -> Result<bool, LpmError> {
    let target_len = target_path.metadata()?.len();
    match new_content {
        Some(text) => {
            if target_len != text.len() as u64 {
                return Ok(false);
            }
            Ok(same_contents(
                std::fs::File::open(target_path)?,
                text.as_bytes(),
            )?)
        }
        None => {
            if target_len != source_path.metadata()?.len() {
                return Ok(false);
            }
            Ok(same_contents(
                std::fs::File::open(target_path)?,
                std::fs::File::open(source_path)?,
            )?)
        }
    }
}

fn same_contents(mut left: impl Read, mut right: impl Read) -> std::io::Result<bool> {
    let mut left_chunk = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut right_chunk = vec![0_u8; COMPARE_CHUNK_BYTES];
    loop {
        let left_read = read_chunk(&mut left, &mut left_chunk)?;
        let right_read = read_chunk(&mut right, &mut right_chunk)?;
        if left_chunk[..left_read] != right_chunk[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

/// Fills `chunk` unless the reader ends first, so two readers of the same
/// bytes yield chunks of the same length.
fn read_chunk(reader: &mut impl Read, chunk: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < chunk.len() {
        match reader.read(&mut chunk[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Handle a file conflict when the destination already exists.
///
/// Compares content and prompts the user with diff preview when interactive.
pub(super) fn handle_file_conflict(
    source_path: &Path,
    target_path: &Path,
    new_content: Option<&str>,
    force: bool,
    yes: bool,
    json_output: bool,
) -> Result<ConflictAction, LpmError> {
    if force {
        return Ok(ConflictAction::Overwrite);
    }

    if destination_matches_incoming(source_path, target_path, new_content)? {
        return Ok(ConflictAction::Unchanged);
    }

    if yes
        || json_output
        || !std::io::IsTerminal::is_terminal(&std::io::stdin())
        || !std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        return Ok(ConflictAction::Skip);
    }

    let texts = conflict_texts(source_path, target_path, new_content)?;
    let patch = texts.as_ref().map(|(existing, incoming)| {
        diffy::DiffOptions::new()
            .set_context_len(DIFF_CONTEXT_LINES)
            .create_patch(existing, incoming)
    });

    // Show diff preview
    let rel_display = target_path.file_name().map_or_else(
        || target_path.display().to_string(),
        |n| n.to_string_lossy().to_string(),
    );

    eprintln!("{}", format_file_conflict_header(&rel_display));

    let mut options: Vec<(&str, &str)> =
        vec![("skip", "Skip (keep existing)"), ("overwrite", "Overwrite")];
    if let Some(patch) = &patch {
        let (added, removed) = changed_lines(patch);
        eprintln!(
            "    {} lines added, {} lines removed",
            format!("+{added}").green(),
            format!("-{removed}").red()
        );
        options.push(("diff", "View full diff"));
    }
    let action: &str = select_interruptible("How to handle?", &options).map_err(prompt_err)?;

    match action {
        "skip" => Ok(ConflictAction::Skip),
        "overwrite" => Ok(ConflictAction::Overwrite),
        "diff" => {
            if let Some(patch) = &patch {
                eprintln!("\n  --- existing");
                eprintln!("  +++ incoming\n");
                eprintln!("{}", format_conflict_diff(patch));
            }

            // Re-prompt after showing diff using the same interruptible selector.
            let re_action: &str = select_interruptible(
                "How to handle?",
                &[("skip", "Skip (keep existing)"), ("overwrite", "Overwrite")],
            )
            .map_err(prompt_err)?;

            match re_action {
                "overwrite" => Ok(ConflictAction::Overwrite),
                _ => Ok(ConflictAction::Skip),
            }
        }
        _ => Ok(ConflictAction::Skip),
    }
}

fn format_file_conflict_header(rel_display: &str) -> String {
    format!(
        "\n  {} File exists: {}",
        "!".yellow(),
        lpm_common::sanitize_terminal_inline(rel_display)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn files(source: &[u8], target: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("incoming.css");
        let target_path = directory.path().join("existing.css");
        std::fs::write(&source_path, source).unwrap();
        std::fs::write(&target_path, target).unwrap();
        (directory, source_path, target_path)
    }

    #[test]
    fn an_identical_file_that_is_not_rewritten_matches() {
        let contents = b".card { color: red }\n".repeat(10_000);
        let (_directory, source, target) = files(&contents, &contents);

        assert!(destination_matches_incoming(&source, &target, None).unwrap());
    }

    #[test]
    fn a_rewritten_file_past_the_size_limit_has_no_diff() {
        let (_directory, source, target) = files(b"short", b"short");
        let rewritten = "x".repeat(MAX_DIFF_BYTES as usize + 1);

        assert!(
            conflict_texts(&source, &target, Some(&rewritten))
                .unwrap()
                .is_none()
        );
        assert!(
            conflict_texts(&source, &target, Some("shorter"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_file_that_is_not_rewritten_and_differs_does_not_match() {
        let (_directory, source, target) = files(b".card { color: red }", b".card { color: tan }");
        assert!(!destination_matches_incoming(&source, &target, None).unwrap());

        let (_directory, source, target) = files(b".card {}", b".card {}\n.extra {}");
        assert!(!destination_matches_incoming(&source, &target, None).unwrap());
    }

    #[test]
    fn rewritten_text_is_compared_instead_of_the_source_file() {
        let (_directory, source, target) = files(b"import x from '~/x'", b"import x from '@/x'");

        assert!(
            destination_matches_incoming(&source, &target, Some("import x from '@/x'")).unwrap()
        );
        assert!(
            !destination_matches_incoming(&source, &target, Some("import x from '#/x'")).unwrap()
        );
    }

    fn shown_diff(existing: &str, incoming: &str) -> (String, (usize, usize)) {
        lpm_common::color::set_enabled(false);
        let patch = diffy::DiffOptions::new()
            .set_context_len(DIFF_CONTEXT_LINES)
            .create_patch(existing, incoming);
        (format_conflict_diff(&patch), changed_lines(&patch))
    }

    fn numbered(count: usize) -> String {
        (1..=count).map(|line| format!("line {line}\n")).collect()
    }

    #[test]
    fn a_line_inserted_at_the_top_is_the_only_change_shown() {
        let existing = numbered(20);

        let (shown, counts) = shown_diff(&existing, &format!("inserted\n{existing}"));

        assert_eq!(counts, (1, 0));
        assert_eq!(
            shown,
            "     1 + inserted\n     2   line 1\n     3   line 2\n     4   line 3\n"
        );
    }

    #[test]
    fn a_diff_shows_the_end_of_the_longer_file() {
        for (existing, incoming, tail, counts) in [
            (numbered(3), numbered(5), "+ line 5", (2, 0)),
            (numbered(5), numbered(3), "- line 5", (0, 2)),
        ] {
            let (shown, changed) = shown_diff(&existing, &incoming);

            assert!(shown.trim_end().ends_with(tail), "{shown}");
            assert_eq!(changed, counts);
        }
    }

    #[test]
    fn a_diff_marks_the_lines_it_leaves_out_between_changes() {
        let existing = numbered(30);
        let incoming = existing
            .replace("line 2\n", "second\n")
            .replace("line 28\n", "late\n");

        let (shown, counts) = shown_diff(&existing, &incoming);

        assert_eq!(counts, (2, 2));
        assert_eq!(shown.matches('⋮').count(), 1, "{shown}");
        assert!(shown.contains("    28 - line 28\n    28 + late"), "{shown}");
        assert!(!shown.contains("line 15"), "{shown}");
    }

    #[test]
    fn a_file_that_is_not_rewritten_can_be_shown_when_it_is_text() {
        let (_directory, source, target) = files(b".new {}\n", b".old {}\n");
        assert_eq!(
            conflict_texts(&source, &target, None).unwrap(),
            Some((".old {}\n".into(), ".new {}\n".into()))
        );
        assert_eq!(
            conflict_texts(&source, &target, Some("rewritten")).unwrap(),
            Some((".old {}\n".into(), "rewritten".into()))
        );

        let (_directory, source, target) = files(b"\xff\x00", b"text");
        assert_eq!(conflict_texts(&source, &target, None).unwrap(), None);
    }

    #[test]
    fn file_conflict_header_uses_slim_warning_glyph() {
        lpm_common::color::set_enabled(false);

        assert_eq!(
            format_file_conflict_header("button.tsx"),
            "\n  ! File exists: button.tsx"
        );
    }

    #[test]
    fn buffered_key_decoder_preserves_multi_key_bursts_and_split_escapes() {
        // Combined ArrowDown + Enter in one read must not drop `\r`.
        let mut buf: VecDeque<u8> = b"\x1b[B\r".iter().copied().collect();
        assert_eq!(decode_buffered_key(&mut buf, true), Some(Key::ArrowDown));
        assert_eq!(decode_buffered_key(&mut buf, true), Some(Key::Enter));
        assert!(buf.is_empty());

        // Fast pasted text (`opt17`) must yield every character in order.
        let mut pasted: VecDeque<u8> = b"opt17".iter().copied().collect();
        let chars: Vec<Key> =
            std::iter::from_fn(|| decode_buffered_key(&mut pasted, true)).collect();
        assert_eq!(
            chars,
            vec![
                Key::Char('o'),
                Key::Char('p'),
                Key::Char('t'),
                Key::Char('1'),
                Key::Char('7'),
            ]
        );

        // Lone ESC waits when continuation is allowed, then commits as Escape when timeout elapses.
        let mut esc: VecDeque<u8> = vec![0x1b].into();
        assert_eq!(decode_buffered_key(&mut esc, true), None);
        assert_eq!(decode_buffered_key(&mut esc, false), Some(Key::Escape));
        assert!(esc.is_empty());

        // Split arrow key sequence across two reads decodes once continuation arrives.
        let mut split: VecDeque<u8> = vec![0x1b].into();
        assert_eq!(decode_buffered_key(&mut split, true), None);
        split.extend(b"[A");
        assert_eq!(decode_buffered_key(&mut split, true), Some(Key::ArrowUp));
        assert!(split.is_empty());

        // Ctrl-C byte decodes cleanly without dropping trailing bytes.
        let mut ctrlc: VecDeque<u8> = vec![0x03].into();
        assert_eq!(decode_buffered_key(&mut ctrlc, true), Some(Key::CtrlC));
    }

    #[test]
    fn malformed_csi_preserves_ctrl_c_and_alt_key_does_not_emit_escape() {
        // Malformed CSI `ESC [ 1` followed by Ctrl-C (`0x03`) must NOT swallow `0x03`.
        let mut malformed: VecDeque<u8> = b"\x1b[1\x03".iter().copied().collect();
        assert_eq!(
            decode_buffered_key(&mut malformed, true),
            Some(Key::Unknown)
        );
        assert_eq!(decode_buffered_key(&mut malformed, true), Some(Key::CtrlC));
        assert!(malformed.is_empty());

        // Alt/Option+x (`ESC x`) must be ignored (`Key::Unknown`) instead of `Key::Escape`.
        let mut alt_x: VecDeque<u8> = b"\x1bx\r".iter().copied().collect();
        assert_eq!(decode_buffered_key(&mut alt_x, true), Some(Key::Unknown));
        assert_eq!(decode_buffered_key(&mut alt_x, true), Some(Key::Enter));
        assert!(alt_x.is_empty());

        // ESC immediately followed by Ctrl-C preserves Ctrl-C.
        let mut esc_ctrlc: VecDeque<u8> = b"\x1b\x03".iter().copied().collect();
        assert_eq!(decode_buffered_key(&mut esc_ctrlc, true), Some(Key::Escape));
        assert_eq!(decode_buffered_key(&mut esc_ctrlc, true), Some(Key::CtrlC));
        assert!(esc_ctrlc.is_empty());

        // Malformed SS3 `ESC O` followed by Ctrl-C (`0x03`) must NOT swallow `0x03`.
        let mut ss3_ctrlc: VecDeque<u8> = b"\x1bO\x03".iter().copied().collect();
        assert_eq!(
            decode_buffered_key(&mut ss3_ctrlc, true),
            Some(Key::Unknown)
        );
        assert_eq!(decode_buffered_key(&mut ss3_ctrlc, true), Some(Key::CtrlC));
        assert!(ss3_ctrlc.is_empty());
    }
}
