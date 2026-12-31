//! TUI dashboard for LPM dev server.
//!
//! Provides a rich terminal interface for viewing multiple service logs,
//! status indicators, and network info when running `lpm dev --dashboard`.

pub mod app;
pub mod log_buffer;
pub mod ui;

#[cfg(not(unix))]
use crossterm::event;
#[cfg(unix)]
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::{
    event::{Event, KeyCode, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::prelude::*;
use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::sync::mpsc;
#[cfg(any(not(unix), test))]
use std::time::Duration;

const MAX_EVENTS_PER_TICK: usize = 256;
pub const NON_TTY_DASHBOARD_ERROR: &str = "`lpm dev --dashboard` requires an interactive terminal; pass `--no-dashboard` for plain output.";

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputWait {
    Ready,
    Timeout,
    Disconnected,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadOutcome {
    Bytes(usize),
    Eof,
}

#[cfg(unix)]
mod unix_tty {
    use super::{InputWait, ReadOutcome, is_terminal_disconnect_error};
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};
    use std::time::{Duration, Instant};

    const MAX_READ_BYTES_PER_TICK: usize = 64 * 1024;
    const INCOMPLETE_INPUT_FLUSH_DELAY: Duration = Duration::from_millis(25);
    const BRACKETED_PASTE_IDLE_TIMEOUT: Duration = Duration::from_millis(500);
    const BRACKETED_PASTE_END: &[u8] = b"\x1b[201~";

    pub(super) fn terminal_size_on(fd: RawFd) -> io::Result<(u16, u16)> {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: `TIOCGWINSZ` writes one `libc::winsize` into `ws`.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) } == 0 {
            Ok((ws.ws_col, ws.ws_row))
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn terminal_size() -> io::Result<(u16, u16)> {
        terminal_size_on(io::stdout().as_raw_fd())
    }

    pub(super) fn poll_timeout(
        drained_events: usize,
        max_events_per_tick: usize,
        pending_since: Option<Instant>,
        now: Instant,
    ) -> Duration {
        if drained_events == max_events_per_tick {
            return Duration::ZERO;
        }
        match pending_since {
            Some(since) => {
                INCOMPLETE_INPUT_FLUSH_DELAY.saturating_sub(now.saturating_duration_since(since))
            }
            None => Duration::from_millis(100),
        }
    }

    pub(super) fn should_flush_pending(pending_since: Option<Instant>, now: Instant) -> bool {
        pending_since.is_some_and(|since| {
            now.saturating_duration_since(since) >= INCOMPLETE_INPUT_FLUSH_DELAY
        })
    }

    pub(super) fn should_abort_bracketed_paste(paste_since: Option<Instant>, now: Instant) -> bool {
        paste_since.is_some_and(|since| {
            now.saturating_duration_since(since) >= BRACKETED_PASTE_IDLE_TIMEOUT
        })
    }

    fn fd_is_tty(fd: RawFd) -> bool {
        // SAFETY: `isatty` takes only a file descriptor and never dereferences pointers.
        unsafe { libc::isatty(fd) == 1 }
    }

    fn readable_bytes_hint(fd: RawFd) -> io::Result<libc::c_int> {
        let mut available: libc::c_int = 0;
        // SAFETY: `FIONREAD` writes one `c_int` into `available`.
        if unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut available) } == 0 {
            Ok(available)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn wait_select(fd: RawFd, timeout: Duration) -> io::Result<InputWait> {
        let nfds = fd
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "fd overflow"))?;
        if !usize::try_from(fd).is_ok_and(|u| u < libc::FD_SETSIZE) {
            return Ok(InputWait::Ready);
        }
        let mut readfds: libc::fd_set = unsafe { std::mem::zeroed() };
        let mut exceptfds: libc::fd_set = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is verified `< FD_SETSIZE` and both sets are initialized.
        unsafe {
            libc::FD_ZERO(&raw mut readfds);
            libc::FD_ZERO(&raw mut exceptfds);
            libc::FD_SET(fd, &raw mut readfds);
            libc::FD_SET(fd, &raw mut exceptfds);
        }
        let mut tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: all fd sets and timeval pointers are valid for the duration of `select`.
        let rc = unsafe {
            libc::select(
                nfds,
                &raw mut readfds,
                std::ptr::null_mut(),
                &raw mut exceptfds,
                &raw mut tv,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(InputWait::Timeout);
            }
            if is_terminal_disconnect_error(&err) {
                return Ok(InputWait::Disconnected);
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(InputWait::Timeout);
        }
        // SAFETY: `readfds` was populated by `select` with `fd < FD_SETSIZE`.
        if unsafe { libc::FD_ISSET(fd, &raw const readfds) } {
            match readable_bytes_hint(fd) {
                Ok(0) => return Ok(InputWait::Disconnected),
                Ok(_) => return Ok(InputWait::Ready),
                Err(err) if is_terminal_disconnect_error(&err) => {
                    return Ok(InputWait::Disconnected);
                }
                Err(_) => return Ok(InputWait::Ready),
            }
        }
        Ok(InputWait::Disconnected)
    }

    pub(super) fn wait_for_input_on(
        stdin_fd: RawFd,
        stdout_fd: RawFd,
        timeout: Duration,
    ) -> io::Result<InputWait> {
        // Non-blocking check on stdout first so a closed/revoked output side is
        // caught promptly, without falsely flagging macOS `POLLNVAL` on a live tty.
        let mut out_pfd = libc::pollfd {
            fd: stdout_fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `out_pfd` is a valid single-element `pollfd`.
        let out_rc = unsafe { libc::poll(&raw mut out_pfd, 1, 0) };
        if out_rc > 0 {
            if (out_pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                return Ok(InputWait::Disconnected);
            }
            if (out_pfd.revents & libc::POLLNVAL) != 0 && !fd_is_tty(stdout_fd) {
                return Ok(InputWait::Disconnected);
            }
        }

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = if remaining.is_zero() {
                0
            } else {
                libc::c_int::try_from(remaining.as_nanos().div_ceil(1_000_000))
                    .unwrap_or(libc::c_int::MAX)
            };
            let mut in_pfd = libc::pollfd {
                fd: stdin_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `in_pfd` is a valid single-element `pollfd`.
            let rc = unsafe { libc::poll(&raw mut in_pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(InputWait::Timeout);
                }
                if is_terminal_disconnect_error(&err) {
                    return Ok(InputWait::Disconnected);
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(InputWait::Timeout);
            }
            if (in_pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                return Ok(InputWait::Disconnected);
            }
            if (in_pfd.revents & libc::POLLNVAL) != 0 {
                // macOS `poll()` can return `POLLNVAL` on `/dev/tty` even while
                // the controlling terminal is alive; fall back to `select()`
                // when `isatty` confirms the descriptor is still a live TTY.
                if fd_is_tty(stdin_fd) {
                    return wait_select(stdin_fd, remaining);
                }
                return Ok(InputWait::Disconnected);
            }
            if (in_pfd.revents & libc::POLLIN) != 0 {
                match readable_bytes_hint(stdin_fd) {
                    Ok(0) => return Ok(InputWait::Disconnected),
                    Ok(_) => return Ok(InputWait::Ready),
                    Err(err) if is_terminal_disconnect_error(&err) => {
                        return Ok(InputWait::Disconnected);
                    }
                    Err(_) => return Ok(InputWait::Ready),
                }
            }
            if Instant::now() >= deadline {
                return Ok(InputWait::Timeout);
            }
        }
    }

    pub(super) fn wait_for_input(timeout: Duration) -> io::Result<InputWait> {
        wait_for_input_on(io::stdin().as_raw_fd(), io::stdout().as_raw_fd(), timeout)
    }

    fn poll_more_readable(fd: RawFd) -> io::Result<InputWait> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element `pollfd`.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(InputWait::Timeout);
            }
            if is_terminal_disconnect_error(&err) {
                return Ok(InputWait::Disconnected);
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(InputWait::Timeout);
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            return match readable_bytes_hint(fd) {
                Ok(0) => Ok(InputWait::Disconnected),
                Ok(_) => Ok(InputWait::Ready),
                Err(err) if is_terminal_disconnect_error(&err) => Ok(InputWait::Disconnected),
                Err(_) => Ok(InputWait::Ready),
            };
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            return Ok(InputWait::Disconnected);
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            if fd_is_tty(fd) {
                return wait_select(fd, Duration::ZERO);
            }
            return Ok(InputWait::Disconnected);
        }
        Ok(InputWait::Timeout)
    }

    /// Read all currently queued bytes from `fd` without blocking on subsequent
    /// iterations, draining pastes larger than 1024 bytes and immediately
    /// surfacing EOF / `EIO` / `ENXIO` / `EBADF` as `ReadOutcome::Eof`.
    pub(super) fn read_available_on(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<ReadOutcome> {
        let mut total_read = 0usize;
        let mut chunk = [0u8; 4096];
        while total_read < MAX_READ_BYTES_PER_TICK {
            if total_read > 0 {
                match poll_more_readable(fd)? {
                    InputWait::Ready => {}
                    InputWait::Timeout => break,
                    InputWait::Disconnected => return Ok(ReadOutcome::Eof),
                }
            }
            // SAFETY: `chunk` is valid for writes up to `chunk.len()`.
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                let count = n as usize;
                buf.extend_from_slice(&chunk[..count]);
                total_read += count;
                continue;
            }
            if n == 0 {
                return Ok(ReadOutcome::Eof);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if total_read > 0 {
                    break;
                }
                return Ok(ReadOutcome::Bytes(0));
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if is_terminal_disconnect_error(&err) {
                return Ok(ReadOutcome::Eof);
            }
            return Err(err);
        }
        Ok(ReadOutcome::Bytes(total_read))
    }

    pub(super) fn read_available(buf: &mut Vec<u8>) -> io::Result<ReadOutcome> {
        read_available_on(io::stdin().as_raw_fd(), buf)
    }

    fn parse_decimal_u32(bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() {
            return None;
        }
        let mut value = 0u32;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        }
        Some(value)
    }

    fn decode_csi_u(params: &[u8]) -> Option<KeyEvent> {
        let mut fields = params.split(|&b| b == b';');
        let code_field = fields.next()?.split(|&b| b == b':').next()?;
        let codepoint = parse_decimal_u32(code_field)?;
        let mods_num = match fields.next() {
            Some(field) => {
                let mut sub = field.split(|&b| b == b':');
                let primary = sub.next().unwrap_or(&[]);
                // Ignore Kitty key-release events (`:3`).
                if sub.next() == Some(b"3") {
                    return None;
                }
                parse_decimal_u32(primary).unwrap_or(1)
            }
            None => 1,
        };
        let bits = mods_num.saturating_sub(1);
        // Ignore sequences carrying Super/Hyper/Meta modifiers so `Super+q`
        // does not decode as a plain `q` quit command.
        if (bits & (8 | 16 | 32)) != 0 {
            return None;
        }
        let mut modifiers = KeyModifiers::NONE;
        if (bits & 1) != 0 {
            modifiers |= KeyModifiers::SHIFT;
        }
        if (bits & 2) != 0 {
            modifiers |= KeyModifiers::ALT;
        }
        if (bits & 4) != 0 {
            modifiers |= KeyModifiers::CONTROL;
        }
        let code = match codepoint {
            9 if modifiers.contains(KeyModifiers::SHIFT) => KeyCode::BackTab,
            9 => KeyCode::Tab,
            13 => KeyCode::Enter,
            27 => KeyCode::Esc,
            8 | 127 => KeyCode::Backspace,
            cp => {
                let ch = char::from_u32(cp)?;
                if ch.is_control() {
                    return None;
                }
                let normalized =
                    if modifiers.contains(KeyModifiers::CONTROL) && ch.is_ascii_uppercase() {
                        ch.to_ascii_lowercase()
                    } else {
                        ch
                    };
                KeyCode::Char(normalized)
            }
        };
        Some(KeyEvent::new(code, modifiers))
    }

    fn decode_csi(seq: &[u8]) -> Option<KeyEvent> {
        let (&final_byte, params) = seq.split_last()?;
        let code = match final_byte {
            b'A' => KeyCode::Up,
            b'B' => KeyCode::Down,
            b'C' => KeyCode::Right,
            b'D' => KeyCode::Left,
            b'H' => KeyCode::Home,
            b'F' => KeyCode::End,
            b'Z' => KeyCode::BackTab,
            b'u' => return decode_csi_u(params),
            b'~' => {
                let first_param = params.split(|&b| b == b';').next().unwrap_or(&[]);
                match first_param {
                    b"1" | b"7" => KeyCode::Home,
                    b"4" | b"8" => KeyCode::End,
                    b"5" => KeyCode::PageUp,
                    b"6" => KeyCode::PageDown,
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn paste_end_prefix_tail_len(bytes: &[u8]) -> usize {
        let max_len = bytes.len().min(BRACKETED_PASTE_END.len() - 1);
        for len in (1..=max_len).rev() {
            if bytes.ends_with(&BRACKETED_PASTE_END[..len]) {
                return len;
            }
        }
        0
    }

    /// Decode buffered raw terminal input bytes into key events, ignoring
    /// bracketed paste payloads (`ESC[200~`..`ESC[201~`) and X10 mouse bytes
    /// (`ESC[M` + 3 bytes), and retaining any trailing incomplete escape or
    /// UTF-8 prefix until more bytes arrive or `flush_incomplete` is set.
    pub(super) fn decode_input_with_state(
        buf: &mut Vec<u8>,
        in_bracketed_paste: &mut bool,
        flush_incomplete: bool,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let remaining = &buf[pos..];
            if *in_bracketed_paste {
                let end_idx = remaining
                    .windows(BRACKETED_PASTE_END.len())
                    .position(|w| w == BRACKETED_PASTE_END);
                let ctrl_c_idx = remaining.iter().position(|&b| b == 0x03);
                if let Some(c_idx) = ctrl_c_idx
                    && end_idx.is_none_or(|e_idx| c_idx < e_idx)
                {
                    *in_bracketed_paste = false;
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Char('c'),
                        KeyModifiers::CONTROL,
                    )));
                    pos += c_idx + 1;
                    continue;
                }
                if let Some(end_idx) = end_idx {
                    pos += end_idx + BRACKETED_PASTE_END.len();
                    *in_bracketed_paste = false;
                    continue;
                }
                if flush_incomplete {
                    *in_bracketed_paste = false;
                    pos += remaining.len();
                    break;
                }
                // Discard pasted bytes while keeping only a possible trailing
                // partial prefix of `ESC[201~` (at most 5 bytes).
                let keep = paste_end_prefix_tail_len(remaining);
                pos += remaining.len() - keep;
                break;
            }
            let b0 = remaining[0];
            match b0 {
                0x1b => {
                    if remaining.len() == 1 {
                        if flush_incomplete {
                            events
                                .push(Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)));
                            pos += 1;
                        } else {
                            break;
                        }
                    } else if remaining[1] == b'[' {
                        let mut end = 2usize;
                        let mut found_final = false;
                        while end < remaining.len() {
                            let byte = remaining[end];
                            if (0x40..=0x7e).contains(&byte) {
                                found_final = true;
                                end += 1;
                                break;
                            }
                            if (0x20..=0x3f).contains(&byte) {
                                end += 1;
                            } else {
                                break;
                            }
                        }
                        if found_final {
                            let seq = &remaining[2..end];
                            if seq == b"200~" {
                                *in_bracketed_paste = true;
                                pos += end;
                            } else if seq == b"201~" {
                                *in_bracketed_paste = false;
                                pos += end;
                            } else if seq == b"M" {
                                // X10 mouse event: `ESC[M` followed by 3 payload bytes.
                                if remaining.len() < end + 3 {
                                    if flush_incomplete {
                                        pos += remaining.len();
                                    } else {
                                        break;
                                    }
                                } else {
                                    pos += end + 3;
                                }
                            } else {
                                if let Some(key) = decode_csi(seq) {
                                    events.push(Event::Key(key));
                                }
                                pos += end;
                            }
                        } else if end == remaining.len() && end < 32 && !flush_incomplete {
                            break;
                        } else {
                            // Drop incomplete or malformed CSI prefixes cleanly so
                            // trailing parameter bytes never decode as keypresses.
                            pos += end;
                        }
                    } else if remaining[1] == b'O' {
                        if remaining.len() < 3 {
                            if flush_incomplete {
                                pos += remaining.len();
                            } else {
                                break;
                            }
                        } else {
                            let code = match remaining[2] {
                                b'A' => Some(KeyCode::Up),
                                b'B' => Some(KeyCode::Down),
                                b'C' => Some(KeyCode::Right),
                                b'D' => Some(KeyCode::Left),
                                b'H' => Some(KeyCode::Home),
                                b'F' => Some(KeyCode::End),
                                _ => None,
                            };
                            if let Some(code) = code {
                                events.push(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
                            }
                            pos += 3;
                        }
                    } else {
                        events.push(Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)));
                        pos += 1;
                    }
                }
                0x03 => {
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Char('c'),
                        KeyModifiers::CONTROL,
                    )));
                    pos += 1;
                }
                0x09 => {
                    events.push(Event::Key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)));
                    pos += 1;
                }
                0x0a | 0x0d => {
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Enter,
                        KeyModifiers::NONE,
                    )));
                    pos += 1;
                }
                0x08 | 0x7f => {
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Backspace,
                        KeyModifiers::NONE,
                    )));
                    pos += 1;
                }
                0x01..=0x1a => {
                    let ch = (b0 - 1 + b'a') as char;
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Char(ch),
                        KeyModifiers::CONTROL,
                    )));
                    pos += 1;
                }
                0x20..=0x7e => {
                    events.push(Event::Key(KeyEvent::new(
                        KeyCode::Char(b0 as char),
                        KeyModifiers::NONE,
                    )));
                    pos += 1;
                }
                0x00..=0x1f => {
                    pos += 1;
                }
                _ => {
                    let expected_len = match b0 {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => {
                            pos += 1;
                            continue;
                        }
                    };
                    let available = remaining.len().min(expected_len);
                    let invalid_continuation =
                        remaining[1..available].iter().any(|&b| (b & 0xc0) != 0x80);
                    if invalid_continuation {
                        pos += 1;
                        continue;
                    }
                    if remaining.len() < expected_len {
                        if flush_incomplete {
                            pos += remaining.len();
                        } else {
                            break;
                        }
                    } else if let Ok(s) = std::str::from_utf8(&remaining[..expected_len]) {
                        if let Some(ch) = s.chars().next() {
                            events.push(Event::Key(KeyEvent::new(
                                KeyCode::Char(ch),
                                KeyModifiers::NONE,
                            )));
                        }
                        pos += expected_len;
                    } else {
                        pos += 1;
                    }
                }
            }
        }
        if pos > 0 {
            buf.drain(..pos);
        }
        if flush_incomplete && *in_bracketed_paste {
            *in_bracketed_paste = false;
        }
        events
    }
}

fn ensure_interactive_terminal(stdin_is_tty: bool, stdout_is_tty: bool) -> io::Result<()> {
    if stdin_is_tty && stdout_is_tty {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            NON_TTY_DASHBOARD_ERROR,
        ))
    }
}

fn is_terminal_disconnect_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::WriteZero
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        if matches!(
            error.raw_os_error(),
            Some(libc::EIO | libc::ENXIO | libc::EBADF)
        ) {
            return true;
        }
    }
    false
}

pub use app::{DashboardApp, ServiceState, ServiceStatus, Tab};
pub use log_buffer::LogBuffer;

/// Events that the dashboard receives.
pub enum DashboardEvent {
    /// A line of output from a service.
    ServiceLog { index: usize, line: String },
    /// Service status changed.
    StatusChange { index: usize, status: ServiceStatus },
    /// Final managed port assigned to a named service.
    PortAssigned { service: String, port: u16 },
    /// A webhook was captured by the tunnel.
    WebhookCaptured(Arc<lpm_tunnel::webhook::CapturedWebhook>),
    /// A fatal background error that must close the dashboard.
    FatalError(String),
    /// The service orchestrator stopped and the dashboard must close.
    Shutdown,
}

/// Command from the dashboard back to the orchestrator.
pub enum DashboardCommand {
    RestartService(usize),
    StopService(usize),
    StopAll,
}

/// Non-blocking sink for dashboard service-control commands.
pub type DashboardCommandSink = Arc<dyn Fn(DashboardCommand) + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
enum DashboardFlow {
    Continue,
    Stop,
}

fn mask_service_status(status: ServiceStatus) -> ServiceStatus {
    if !lpm_common::secret_mask::has_active_patterns() {
        return status;
    }
    match status {
        ServiceStatus::WaitingForDep(dep) => {
            ServiceStatus::WaitingForDep(lpm_common::secret_mask::mask_active_string(dep))
        }
        ServiceStatus::ReadinessFailed(error) => {
            ServiceStatus::ReadinessFailed(lpm_common::secret_mask::mask_active_string(error))
        }
        ServiceStatus::Crashed(error) => {
            ServiceStatus::Crashed(lpm_common::secret_mask::mask_active_string(error))
        }
        other => other,
    }
}

fn mask_dashboard_webhook(
    webhook: Arc<lpm_tunnel::webhook::CapturedWebhook>,
) -> Arc<lpm_tunnel::webhook::CapturedWebhook> {
    if !lpm_common::secret_mask::has_active_patterns() {
        return webhook;
    }
    let merged = lpm_common::secret_mask::active_merged_pattern_set();
    if merged.is_empty() {
        return webhook;
    }

    let mut changed = false;
    let path = lpm_common::secret_mask::mask_str(&merged, &webhook.path);
    changed |= matches!(path, std::borrow::Cow::Owned(_));
    let summary = lpm_common::secret_mask::mask_str(&merged, &webhook.summary);
    changed |= matches!(summary, std::borrow::Cow::Owned(_));
    let signature_diagnostic = webhook.signature_diagnostic.as_deref().map(|diag| {
        let masked = lpm_common::secret_mask::mask_str(&merged, diag);
        if matches!(masked, std::borrow::Cow::Owned(_)) {
            changed = true;
        }
        masked
    });
    let mask_headers_if_changed = |headers: &std::collections::HashMap<String, String>| {
        let any = headers.iter().any(|(k, v)| {
            lpm_common::secret_mask::matches_any(&merged, k.as_bytes())
                || lpm_common::secret_mask::matches_any(&merged, v.as_bytes())
        });
        if !any {
            return None;
        }
        let mut out = std::collections::HashMap::with_capacity(headers.len());
        for (k, v) in headers {
            let mk = lpm_common::secret_mask::mask_str(&merged, k).into_owned();
            let mv = lpm_common::secret_mask::mask_str(&merged, v).into_owned();
            out.insert(mk, mv);
        }
        Some(out)
    };
    let req_headers = mask_headers_if_changed(&webhook.request_headers);
    changed |= req_headers.is_some();
    let resp_headers = mask_headers_if_changed(&webhook.response_headers);
    changed |= resp_headers.is_some();
    let req_body = lpm_common::secret_mask::mask_bytes_cow(&merged, &webhook.request_body);
    changed |= matches!(req_body, std::borrow::Cow::Owned(_));
    let resp_body = lpm_common::secret_mask::mask_bytes_cow(&merged, &webhook.response_body);
    changed |= matches!(resp_body, std::borrow::Cow::Owned(_));

    if !changed {
        return webhook;
    }

    Arc::new(lpm_tunnel::webhook::CapturedWebhook {
        id: webhook.id.clone(),
        timestamp: webhook.timestamp.clone(),
        method: webhook.method.clone(),
        path: path.into_owned(),
        request_headers: req_headers.unwrap_or_else(|| webhook.request_headers.clone()),
        request_body: req_body.into_owned(),
        response_status: webhook.response_status,
        response_headers: resp_headers.unwrap_or_else(|| webhook.response_headers.clone()),
        response_body: resp_body.into_owned(),
        duration_ms: webhook.duration_ms,
        provider: webhook.provider,
        summary: summary.into_owned(),
        signature_diagnostic: signature_diagnostic.map(std::borrow::Cow::into_owned),
        auto_acked: webhook.auto_acked,
        response_body_incomplete: webhook.response_body_incomplete,
    })
}

fn apply_dashboard_event(
    app: &mut DashboardApp,
    event: DashboardEvent,
) -> io::Result<DashboardFlow> {
    match event {
        DashboardEvent::ServiceLog { index, line } => {
            app.push_log_owned(index, line);
        }
        DashboardEvent::StatusChange { index, status } => {
            if index < app.services.len() {
                app.services[index].status = mask_service_status(status);
            }
        }
        DashboardEvent::PortAssigned { service, port } => {
            app.set_service_port(&service, port);
        }
        DashboardEvent::WebhookCaptured(webhook) => {
            app.push_shared_webhook(mask_dashboard_webhook(webhook));
        }
        DashboardEvent::FatalError(error) => {
            let masked = lpm_common::secret_mask::mask_active_string(error);
            return Err(io::Error::other(masked));
        }
        DashboardEvent::Shutdown => return Ok(DashboardFlow::Stop),
    }
    Ok(DashboardFlow::Continue)
}

#[derive(Debug, PartialEq, Eq)]
struct DrainOutcome {
    flow: DashboardFlow,
    drained: usize,
}

fn drain_dashboard_events(
    app: &mut DashboardApp,
    event_rx: &mpsc::Receiver<DashboardEvent>,
) -> io::Result<DrainOutcome> {
    let mut drained = 0usize;
    for _ in 0..MAX_EVENTS_PER_TICK {
        let event = match event_rx.try_recv() {
            Ok(event) => event,
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
        };
        drained += 1;
        if apply_dashboard_event(app, event)? == DashboardFlow::Stop {
            return Ok(DrainOutcome {
                flow: DashboardFlow::Stop,
                drained,
            });
        }
    }
    Ok(DrainOutcome {
        flow: DashboardFlow::Continue,
        drained,
    })
}

/// RAII guard that restores the terminal to normal state on drop.
///
/// This ensures the terminal is cleaned up even if a panic occurs during
/// rendering — prevents leaving the terminal in raw mode / alternate screen.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        #[cfg(unix)]
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
        #[cfg(not(unix))]
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn handle_input_event(
    app: &mut DashboardApp,
    input_event: Event,
    command_sink: Option<&DashboardCommandSink>,
    dirty: &mut bool,
) -> DashboardFlow {
    match input_event {
        Event::Resize(_, _) => {
            *dirty = true;
        }
        Event::Key(key) => {
            match key.code {
                KeyCode::Char('q') => {
                    // Guard handles cleanup via Drop
                    return DashboardFlow::Stop;
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return DashboardFlow::Stop;
                }
                // Tab switching: 'w' for webhooks, 's' for services
                KeyCode::Char('w') => {
                    app.active_tab = app::Tab::Webhooks;
                    app.webhook_detail = None;
                    *dirty = true;
                }
                KeyCode::Char('s') => {
                    app.active_tab = app::Tab::Services;
                    *dirty = true;
                }
                // Enter toggles detail view in webhook tab
                KeyCode::Enter if app.active_tab == app::Tab::Webhooks => {
                    // Detail for the item at current scroll position
                    let idx = app.webhook_scroll;
                    app.toggle_webhook_detail(idx);
                    *dirty = true;
                }
                // Escape closes detail view
                KeyCode::Esc if app.active_tab == app::Tab::Webhooks => {
                    if app.webhook_detail.take().is_some() {
                        *dirty = true;
                    }
                }
                KeyCode::Tab => {
                    app.select_next();
                    *dirty = true;
                }
                KeyCode::BackTab => {
                    app.select_prev();
                    *dirty = true;
                }
                KeyCode::Char(c) if c.is_ascii_digit() => {
                    let idx = c.to_digit(10).unwrap_or(0) as usize;
                    if idx > 0 && idx <= app.services.len() {
                        app.selected_service = idx - 1;
                        app.scroll_offset = 0;
                        app.reset_scroll_bounds();
                        *dirty = true;
                    }
                }
                KeyCode::Char('r') if app.active_tab == app::Tab::Services => {
                    // Send restart command to orchestrator without leaving the TUI
                    if let Some(sink) = command_sink {
                        sink(DashboardCommand::RestartService(app.selected_service));
                    }
                }
                KeyCode::Char('x') if app.active_tab == app::Tab::Services => {
                    // Send stop command for selected service without leaving the TUI
                    if let Some(sink) = command_sink {
                        sink(DashboardCommand::StopService(app.selected_service));
                    }
                }
                // `o` opens the live browser inspector in the user's default
                // browser. No-op when no inspector is running (e.g. running
                // `lpm dev` without `--tunnel`, or `--no-inspect`).
                KeyCode::Char('o') => {
                    if let Some(ref url) = app.inspector_url {
                        // Best-effort: a missing `xdg-open` / no-display CI
                        // shouldn't crash the TUI. The URL is also printed
                        // in the startup banner so the user can copy-paste.
                        let _ = lpm_common::browser::open(url);
                    }
                }
                KeyCode::Up => {
                    app.scroll_up();
                    *dirty = true;
                }
                KeyCode::Down => {
                    app.scroll_down();
                    *dirty = true;
                }
                _ => {}
            }
        }
        _ => {}
    }
    DashboardFlow::Continue
}

/// Run the TUI dashboard.
///
/// Blocks until the user quits (q or Ctrl+C).
/// Returns `DashboardCommand::StopAll` when the user exits.
///
/// Service control commands (restart, stop) are sent directly to the orchestrator
/// via `command_sink` without exiting the TUI — the dashboard continues running.
///
/// `inspector_url` is the live browser-inspector URL when `lpm dev --tunnel`
/// started one. When set, the `o` key opens it in the user's default browser
/// without leaving the TUI. `None` makes the `o` key a no-op.
///
/// Terminal is always cleaned up, even on panic (via Drop guard).
pub fn run_dashboard(
    services: Vec<ServiceState>,
    event_rx: mpsc::Receiver<DashboardEvent>,
    command_sink: Option<DashboardCommandSink>,
    inspector_url: Option<String>,
) -> io::Result<DashboardCommand> {
    ensure_interactive_terminal(io::stdin().is_terminal(), io::stdout().is_terminal())?;

    // Setup terminal — TerminalGuard ensures cleanup on any exit path.
    // Treat PTY hangup/disconnect errors during startup as a clean StopAll.
    if let Err(error) = enable_raw_mode() {
        if is_terminal_disconnect_error(&error) {
            return Ok(DashboardCommand::StopAll);
        }
        return Err(error);
    }
    let mut stdout = io::stdout();
    #[cfg(unix)]
    let enter_res = execute!(stdout, EnterAlternateScreen, EnableBracketedPaste);
    #[cfg(not(unix))]
    let enter_res = execute!(stdout, EnterAlternateScreen);
    if let Err(error) = enter_res {
        let _ = disable_raw_mode();
        if is_terminal_disconnect_error(&error) {
            return Ok(DashboardCommand::StopAll);
        }
        return Err(error);
    }
    let backend = CrosstermBackend::new(stdout);
    let terminal = match Terminal::new(backend) {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = disable_raw_mode();
            #[cfg(unix)]
            let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
            #[cfg(not(unix))]
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            if is_terminal_disconnect_error(&error) {
                return Ok(DashboardCommand::StopAll);
            }
            return Err(error);
        }
    };

    let mut guard = TerminalGuard { terminal };
    let mut app = DashboardApp::new(services);
    app.inspector_url = inspector_url;
    let mut dirty = true;
    #[cfg(unix)]
    let mut pending_input: Vec<u8> = Vec::new();
    #[cfg(unix)]
    let mut in_bracketed_paste = false;
    #[cfg(unix)]
    let mut paste_since: Option<std::time::Instant> = None;
    #[cfg(unix)]
    let mut pending_since: Option<std::time::Instant> = None;
    #[cfg(unix)]
    let mut last_size = unix_tty::terminal_size().ok();

    loop {
        // Drain service events before rendering or blocking on terminal input so
        // shutdown/status updates take effect without waiting for a poll timeout.
        let outcome = drain_dashboard_events(&mut app, &event_rx)?;
        if outcome.flow == DashboardFlow::Stop {
            return Ok(DashboardCommand::StopAll);
        }
        if outcome.drained > 0 {
            dirty = true;
        }

        // Detect terminal resizes directly via `ioctl(STDOUT_FILENO, TIOCGWINSZ)`
        // without opening `/dev/tty` or spawning subprocesses on revoked TTYs.
        #[cfg(unix)]
        match unix_tty::terminal_size() {
            Ok(size) if size.0 > 0 && size.1 > 0 && Some(size) != last_size => {
                last_size = Some(size);
                dirty = true;
            }
            Ok(_) => {}
            Err(error) if is_terminal_disconnect_error(&error) => {
                return Ok(DashboardCommand::StopAll);
            }
            Err(_) => {}
        }

        #[cfg(unix)]
        let poll_timeout = unix_tty::poll_timeout(
            outcome.drained,
            MAX_EVENTS_PER_TICK,
            pending_since,
            std::time::Instant::now(),
        );
        #[cfg(not(unix))]
        let poll_timeout = if outcome.drained == MAX_EVENTS_PER_TICK {
            Duration::ZERO
        } else {
            Duration::from_millis(100)
        };

        // Render only when state or terminal size changed.
        if dirty {
            if let Err(error) = guard.terminal.draw(|frame| ui::render(frame, &app)) {
                if is_terminal_disconnect_error(&error) {
                    return Ok(DashboardCommand::StopAll);
                }
                return Err(error);
            }
            dirty = false;
        }

        // On Unix, wait directly on `STDIN_FILENO` with `poll`/`select` and read
        // raw bytes via `libc::read`, bypassing `crossterm::event::poll`/`read`
        // completely so PTY EOF/hangup, incomplete UTF-8, and >1024B writes
        // never race, block, or spin.
        #[cfg(unix)]
        {
            let wait_result = match unix_tty::wait_for_input(poll_timeout) {
                Ok(result) => result,
                Err(error) if is_terminal_disconnect_error(&error) => {
                    return Ok(DashboardCommand::StopAll);
                }
                Err(error) => return Err(error),
            };
            match wait_result {
                InputWait::Disconnected => return Ok(DashboardCommand::StopAll),
                InputWait::Ready => {
                    let read_result = match unix_tty::read_available(&mut pending_input) {
                        Ok(result) => result,
                        Err(error) if is_terminal_disconnect_error(&error) => {
                            return Ok(DashboardCommand::StopAll);
                        }
                        Err(error) => return Err(error),
                    };
                    let hit_eof = matches!(read_result, ReadOutcome::Eof);
                    for input_event in unix_tty::decode_input_with_state(
                        &mut pending_input,
                        &mut in_bracketed_paste,
                        false,
                    ) {
                        if handle_input_event(
                            &mut app,
                            input_event,
                            command_sink.as_ref(),
                            &mut dirty,
                        ) == DashboardFlow::Stop
                        {
                            return Ok(DashboardCommand::StopAll);
                        }
                    }
                    let now = std::time::Instant::now();
                    if in_bracketed_paste {
                        paste_since = Some(now);
                        pending_since = None;
                    } else {
                        paste_since = None;
                        pending_since = (!pending_input.is_empty()).then_some(now);
                    }
                    if hit_eof {
                        return Ok(DashboardCommand::StopAll);
                    }
                }
                InputWait::Timeout => {
                    let now = std::time::Instant::now();
                    if in_bracketed_paste
                        && unix_tty::should_abort_bracketed_paste(paste_since, now)
                    {
                        let _ = unix_tty::decode_input_with_state(
                            &mut pending_input,
                            &mut in_bracketed_paste,
                            true,
                        );
                        paste_since = None;
                        pending_since = None;
                    } else if !pending_input.is_empty()
                        && !in_bracketed_paste
                        && unix_tty::should_flush_pending(pending_since, now)
                    {
                        for input_event in unix_tty::decode_input_with_state(
                            &mut pending_input,
                            &mut in_bracketed_paste,
                            true,
                        ) {
                            if handle_input_event(
                                &mut app,
                                input_event,
                                command_sink.as_ref(),
                                &mut dirty,
                            ) == DashboardFlow::Stop
                            {
                                return Ok(DashboardCommand::StopAll);
                            }
                        }
                        if pending_input.is_empty() {
                            pending_since = None;
                        }
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let ready = match event::poll(poll_timeout) {
                Ok(ready) => ready,
                Err(error) if is_terminal_disconnect_error(&error) => {
                    return Ok(DashboardCommand::StopAll);
                }
                Err(error) => return Err(error),
            };
            if ready {
                loop {
                    let input_event = match event::read() {
                        Ok(event) => event,
                        Err(error) if is_terminal_disconnect_error(&error) => {
                            return Ok(DashboardCommand::StopAll);
                        }
                        Err(error) => return Err(error),
                    };
                    if handle_input_event(&mut app, input_event, command_sink.as_ref(), &mut dirty)
                        == DashboardFlow::Stop
                    {
                        return Ok(DashboardCommand::StopAll);
                    }
                    match event::poll(Duration::ZERO) {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(error) if is_terminal_disconnect_error(&error) => {
                            return Ok(DashboardCommand::StopAll);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_dashboard_event_masks_logs_status_errors_fatal_errors_and_webhooks() {
        let secret = "dashboard-event-secret-778899";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("EVENT_SECRET", secret),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let mut app = DashboardApp::new(vec![ServiceState {
            proxy_port: None,
            name: "api".into(),
            port: Some(3000),
            hosts: Vec::new(),
            status: ServiceStatus::Starting,
            logs: LogBuffer::new(10),
        }]);

        apply_dashboard_event(
            &mut app,
            DashboardEvent::ServiceLog {
                index: 0,
                line: format!("started with {secret}"),
            },
        )
        .unwrap();
        assert_eq!(
            app.services[0].logs.lines().collect::<Vec<_>>(),
            vec!["started with [hidden:EVENT_SECRET]"]
        );

        apply_dashboard_event(
            &mut app,
            DashboardEvent::StatusChange {
                index: 0,
                status: ServiceStatus::ReadinessFailed(format!("connect failed: {secret}")),
            },
        )
        .unwrap();
        assert_eq!(
            app.services[0].status,
            ServiceStatus::ReadinessFailed("connect failed: [hidden:EVENT_SECRET]".into())
        );

        let fatal = apply_dashboard_event(
            &mut app,
            DashboardEvent::FatalError(format!("fatal: {secret}")),
        )
        .unwrap_err();
        assert_eq!(fatal.to_string(), "fatal: [hidden:EVENT_SECRET]");

        let wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w1".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: format!("/cb?k={secret}"),
            request_headers: std::collections::HashMap::from([(
                "X-Auth".into(),
                secret.to_owned(),
            )]),
            request_body: format!("body={secret}").into_bytes(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 5,
            provider: None,
            summary: format!("sum {secret}"),
            signature_diagnostic: Some(format!("diag {secret}")),
            auto_acked: false,
            response_body_incomplete: false,
        });
        apply_dashboard_event(&mut app, DashboardEvent::WebhookCaptured(wh)).unwrap();
        let stored = app.webhooks.iter().next().expect("stored webhook");
        assert_eq!(stored.path, "/cb?k=[hidden:EVENT_SECRET]");
        assert_eq!(stored.summary, "sum [hidden:EVENT_SECRET]");
        assert_eq!(
            stored.signature_diagnostic.as_deref(),
            Some("diag [hidden:EVENT_SECRET]")
        );
        assert_eq!(
            stored.request_headers.get("X-Auth").map(String::as_str),
            Some("[hidden:EVENT_SECRET]")
        );
        assert_eq!(stored.request_body, b"body=[hidden:EVENT_SECRET]");

        // Header names carrying a secret are masked too, and a clean webhook
        // reuses the original `Arc` without cloning.
        let header_secret_wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w2".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: "/ok".into(),
            request_headers: std::collections::HashMap::from([(
                format!("X-{secret}"),
                "clean".into(),
            )]),
            request_body: b"clean".to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 1,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        });
        let masked_hdr = mask_dashboard_webhook(header_secret_wh);
        assert!(
            masked_hdr
                .request_headers
                .contains_key("X-[hidden:EVENT_SECRET]")
        );

        let clean_wh = Arc::new(lpm_tunnel::webhook::CapturedWebhook {
            id: "w3".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "GET".into(),
            path: "/health".into(),
            request_headers: std::collections::HashMap::from([("Accept".into(), "*/*".into())]),
            request_body: b"clean".to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: b"ok".to_vec(),
            duration_ms: 1,
            provider: None,
            summary: "ok".into(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        });
        let returned_clean = mask_dashboard_webhook(Arc::clone(&clean_wh));
        assert!(
            Arc::ptr_eq(&clean_wh, &returned_clean),
            "unchanged webhook must reuse original Arc without cloning"
        );
    }

    #[test]
    fn shutdown_event_stops_dashboard_without_keyboard_input() {
        let mut app = DashboardApp::new(Vec::new());

        let flow = apply_dashboard_event(&mut app, DashboardEvent::Shutdown).unwrap();

        assert_eq!(flow, DashboardFlow::Stop);
    }

    #[test]
    fn one_dashboard_tick_processes_a_bounded_event_batch() {
        let mut app = DashboardApp::new(Vec::new());
        let (tx, rx) = mpsc::channel();
        for _ in 0..=MAX_EVENTS_PER_TICK {
            tx.send(DashboardEvent::PortAssigned {
                service: "missing".to_string(),
                port: 3000,
            })
            .unwrap();
        }

        let outcome = drain_dashboard_events(&mut app, &rx).unwrap();
        assert_eq!(outcome.flow, DashboardFlow::Continue);
        assert_eq!(outcome.drained, MAX_EVENTS_PER_TICK);
        assert!(
            rx.try_recv().is_ok(),
            "one event must remain for the next tick"
        );
    }

    #[test]
    fn non_interactive_terminal_returns_actionable_dashboard_error() {
        for (stdin_tty, stdout_tty) in [(false, false), (false, true), (true, false)] {
            let err = ensure_interactive_terminal(stdin_tty, stdout_tty).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotConnected);
            assert_eq!(err.to_string(), NON_TTY_DASHBOARD_ERROR);
        }
        assert!(ensure_interactive_terminal(true, true).is_ok());
    }

    #[test]
    fn terminal_disconnect_errors_trigger_clean_stop() {
        assert!(is_terminal_disconnect_error(&io::Error::from(
            io::ErrorKind::UnexpectedEof
        )));
        assert!(is_terminal_disconnect_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
        assert!(is_terminal_disconnect_error(&io::Error::from(
            io::ErrorKind::NotConnected
        )));
        assert!(is_terminal_disconnect_error(&io::Error::from(
            io::ErrorKind::WriteZero
        )));
        assert!(!is_terminal_disconnect_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        #[cfg(unix)]
        assert!(is_terminal_disconnect_error(&io::Error::from_raw_os_error(
            libc::EIO
        )));
    }

    #[cfg(unix)]
    fn pty_test_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        &LOCK
    }

    #[cfg(unix)]
    fn open_pty_pair() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` initializes `master` and `slave` on zero return.
        let rc = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
        // Mark both descriptors `FD_CLOEXEC` so child processes spawned by
        // tests never inherit the master fd and keep the PTY artificially open.
        for fd in [master, slave] {
            // SAFETY: `fd` is a valid open descriptor just created by `openpty`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                flags >= 0,
                "fcntl(F_GETFD) failed: {}",
                io::Error::last_os_error()
            );
            // SAFETY: `fd` is a valid open descriptor.
            let set_rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            assert_eq!(
                set_rc,
                0,
                "fcntl(F_SETFD) failed: {}",
                io::Error::last_os_error()
            );
        }
        // SAFETY: freshly created descriptors owned exclusively by these `OwnedFd`s.
        unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(master),
                std::os::fd::OwnedFd::from_raw_fd(slave),
            )
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_poll_detects_closed_peer_as_hangup() {
        use std::os::fd::AsRawFd;

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        assert_eq!(
            unix_tty::wait_for_input_on(
                slave.as_raw_fd(),
                slave.as_raw_fd(),
                Duration::from_millis(20),
            )
            .unwrap(),
            InputWait::Timeout,
            "idle open PTY must time out without false disconnect"
        );
        drop(master);
        let started = std::time::Instant::now();
        assert_eq!(
            unix_tty::wait_for_input_on(
                slave.as_raw_fd(),
                slave.as_raw_fd(),
                Duration::from_secs(2),
            )
            .unwrap(),
            InputWait::Disconnected,
            "closed PTY master must report Disconnected immediately"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "PTY hangup detection took too long: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_exits_cleanly_within_one_second_when_pty_master_closes() {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_CHILD").is_some() {
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            let result = run_dashboard(services, rx, None, None)
                .expect("dashboard should exit cleanly on PTY hangup");
            assert!(matches!(result, DashboardCommand::StopAll));
            // Exit directly so libtest does not panic trying to print the test
            // summary to the intentionally hung-up PTY stdout.
            std::process::exit(0);
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is a valid PTY descriptor and `ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
        let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::run_dashboard_exits_cleanly_within_one_second_when_pty_master_closes",
                "--nocapture",
            ])
            .env("LPM_DASHBOARD_PTY_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY child");

        // Wait until the child has actually entered raw mode + alternate screen
        // (`\x1b[?1049h`) rather than stopping at libtest's initial banner.
        let mut master_file = std::fs::File::from(master);
        let mut seen = Vec::new();
        let wait_started = std::time::Instant::now();
        while !seen.windows(8).any(|w| w == b"\x1b[?1049h") {
            assert!(
                wait_started.elapsed() < Duration::from_secs(3),
                "dashboard child did not enter alternate screen; output so far: {:?}",
                String::from_utf8_lossy(&seen)
            );
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single-element `pollfd`.
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 200) };
            if ready > 0 {
                let mut buf = [0u8; 512];
                match master_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        }

        // Close the master side of the PTY and assert the child exits promptly.
        let closed_at = std::time::Instant::now();
        drop(master_file);

        loop {
            if let Some(status) = child.try_wait().expect("poll child status") {
                if !status.success() {
                    let mut stderr = String::new();
                    if let Some(mut pipe) = child.stderr.take() {
                        let _ = pipe.read_to_string(&mut stderr);
                    }
                    panic!(
                        "dashboard child should exit 0 with StopAll on PTY hangup, got: {status}\nstderr:\n{stderr}"
                    );
                }
                assert!(
                    closed_at.elapsed() < Duration::from_secs(1),
                    "dashboard took too long to exit after PTY hangup: {:?}",
                    closed_at.elapsed()
                );
                break;
            }
            if closed_at.elapsed() >= Duration::from_secs(1) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("dashboard did not exit within 1s after PTY master closed");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    fn read_pty_until(
        master_file: &mut std::fs::File,
        needle: &[u8],
        timeout: Duration,
    ) -> (bool, Vec<u8>) {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        let mut seen = Vec::new();
        let started = std::time::Instant::now();
        while !seen.windows(needle.len()).any(|w| w == needle) {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return (false, seen);
            }
            let wait_ms = libc::c_int::try_from(remaining.as_millis().min(50)).unwrap_or(50);
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single-element `pollfd`.
            let ready = unsafe { libc::poll(&raw mut pfd, 1, wait_ms) };
            if ready > 0 {
                let mut buf = [0u8; 1024];
                match master_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        }
        (seen.windows(needle.len()).any(|w| w == needle), seen)
    }

    #[cfg(unix)]
    fn drain_pty_available(master_file: &mut std::fs::File) {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        loop {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single-element `pollfd`.
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 20) };
            if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                break;
            }
            let mut buf = [0u8; 1024];
            match master_file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_redraws_on_sigwinch_resize_without_prior_keypress() {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_RESIZE_CHILD").is_some() {
            // Make the PTY slave this child's controlling terminal so `/dev/tty`
            // reflects `TIOCSWINSZ` on the master side, just like a real terminal.
            // Ignore `SIGHUP` so closing the PTY master cannot terminate the
            // child with a signal before `TerminalGuard` finishes cleanup.
            // SAFETY: child-only test process with no other threads yet using ctty.
            unsafe {
                let _ = libc::signal(libc::SIGHUP, libc::SIG_IGN);
                let _ = libc::setsid();
                let _ = libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0);
            }
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            let result = run_dashboard(services, rx, None, None)
                .expect("dashboard should exit cleanly after resize");
            assert!(matches!(result, DashboardCommand::StopAll));
            std::process::exit(0);
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        let initial_ws = libc::winsize {
            ws_row: 24,
            ws_col: 90,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is a valid PTY descriptor and `initial_ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const initial_ws) };
        let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::run_dashboard_redraws_on_sigwinch_resize_without_prior_keypress",
                "--nocapture",
            ])
            .env("LPM_DASHBOARD_PTY_RESIZE_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY resize child");

        let mut master_file = std::fs::File::from(master);
        let (saw_full, initial_out) =
            read_pty_until(&mut master_file, b"Logs (web)", Duration::from_secs(3));
        assert!(
            saw_full,
            "dashboard did not render initial 90-col full frame: {:?}",
            String::from_utf8_lossy(&initial_out)
        );
        drain_pty_available(&mut master_file);

        // Resize below the 80-column compact threshold and signal SIGWINCH with NO keypress.
        let compact_ws = libc::winsize {
            ws_row: 20,
            ws_col: 65,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master_file` is the PTY master fd and `compact_ws` is initialized.
        let rc = unsafe {
            libc::ioctl(
                master_file.as_raw_fd(),
                libc::TIOCSWINSZ,
                &raw const compact_ws,
            )
        };
        assert_eq!(rc, 0, "TIOCSWINSZ failed: {}", io::Error::last_os_error());
        // SAFETY: sending SIGWINCH to our own spawned child process.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGWINCH) };

        let (saw_compact, resize_out) =
            read_pty_until(&mut master_file, b"switch)", Duration::from_secs(1));
        // Send `q` and drain any LeaveAlternateScreen output while waiting for
        // clean exit so macOS `ttyclose()` does not wait on an unread PTY buffer.
        use std::io::Write as _;
        let _ = master_file.write_all(b"q");
        let quit_deadline = std::time::Instant::now() + Duration::from_secs(1);
        let status = loop {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 10) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 512];
                let _ = master_file.read(&mut buf);
            }
            if let Some(status) = child.try_wait().expect("poll child status") {
                drop(master_file);
                break status;
            }
            if std::time::Instant::now() >= quit_deadline {
                drop(master_file);
                let _ = child.kill();
                break child.wait().expect("wait for killed child");
            }
        };
        if !saw_compact {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!(
                "dashboard did not redraw on SIGWINCH without prior keypress; output: {:?}\nstderr:\n{stderr}",
                String::from_utf8_lossy(&resize_out)
            );
        }
        assert!(status.success(), "expected clean exit, got: {status}");
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_drains_batched_keys_in_single_write() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_BATCH_CHILD").is_some() {
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            let result = run_dashboard(services, rx, None, None)
                .expect("dashboard should exit cleanly on batched keys");
            assert!(matches!(result, DashboardCommand::StopAll));
            std::process::exit(0);
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is a valid PTY descriptor and `ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
        let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::run_dashboard_drains_batched_keys_in_single_write",
                "--nocapture",
            ])
            .env("LPM_DASHBOARD_PTY_BATCH_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY batch child");

        let mut master_file = std::fs::File::from(master);
        let (saw_alt, initial_out) =
            read_pty_until(&mut master_file, b"\x1b[?1049h", Duration::from_secs(3));
        assert!(
            saw_alt,
            "dashboard child did not enter alternate screen: {:?}",
            String::from_utf8_lossy(&initial_out)
        );
        drain_pty_available(&mut master_file);

        // Send two keys (`w` to switch to Webhooks, then `q` to quit) in ONE write.
        let written_at = std::time::Instant::now();
        master_file
            .write_all(b"wq")
            .expect("write batched keys to PTY master");

        loop {
            if let Some(status) = child.try_wait().expect("poll child status") {
                if !status.success() {
                    let mut stderr = String::new();
                    if let Some(mut pipe) = child.stderr.take() {
                        let _ = pipe.read_to_string(&mut stderr);
                    }
                    panic!("dashboard child failed on batched keys: {status}\nstderr:\n{stderr}");
                }
                assert!(
                    written_at.elapsed() < Duration::from_secs(1),
                    "dashboard took too long to drain batched keys: {:?}",
                    written_at.elapsed()
                );
                break;
            }
            if written_at.elapsed() >= Duration::from_secs(1) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("dashboard stalled on batched `wq` write without draining queued key");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_input_decoder_handles_control_csi_ss3_utf8_and_incomplete_prefixes() {
        use crossterm::event::KeyEvent;

        let decode = |buf: &mut Vec<u8>, paste: &mut bool, flush: bool| {
            unix_tty::decode_input_with_state(buf, paste, flush)
        };
        let mut in_paste = false;

        let mut buf = b"\x03\t\r\n\x1b[A\x1b[B\x1b[Z\x1bOA\x1b[5~\x1b[6~\x1b[H\x1b[Fq".to_vec();
        let events = decode(&mut buf, &mut in_paste, false);
        assert!(buf.is_empty());
        assert_eq!(
            events,
            vec![
                Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
                Event::Key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE)),
                Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            ]
        );

        // Lone Esc is retained until timeout flush.
        let mut esc_buf = vec![0x1b];
        assert!(decode(&mut esc_buf, &mut in_paste, false).is_empty());
        assert_eq!(esc_buf, vec![0x1b]);
        assert_eq!(
            decode(&mut esc_buf, &mut in_paste, true),
            vec![Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE))]
        );
        assert!(esc_buf.is_empty());

        // Split UTF-8 is retained until completed, while an invalid lead byte
        // before ASCII is dropped without losing the following key.
        let mut utf8_buf = vec![0xc3];
        assert!(decode(&mut utf8_buf, &mut in_paste, false).is_empty());
        utf8_buf.push(0xa9); // 'é'
        assert_eq!(
            decode(&mut utf8_buf, &mut in_paste, false),
            vec![Event::Key(KeyEvent::new(
                KeyCode::Char('é'),
                KeyModifiers::NONE
            ))]
        );
        assert!(utf8_buf.is_empty());

        let mut bad_utf8 = vec![0xc2, b'q'];
        assert_eq!(
            decode(&mut bad_utf8, &mut in_paste, false),
            vec![Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE
            ))]
        );
        assert!(bad_utf8.is_empty());

        // Stale lone incomplete UTF-8 prefix is discarded on timeout flush.
        let mut stale_utf8 = vec![0xc2];
        assert!(decode(&mut stale_utf8, &mut in_paste, false).is_empty());
        assert!(decode(&mut stale_utf8, &mut in_paste, true).is_empty());
        assert!(stale_utf8.is_empty());

        // Incomplete CSI prefix drops cleanly on timeout without emitting Esc/[ /5.
        let mut incomplete_csi = b"\x1b[5".to_vec();
        assert!(decode(&mut incomplete_csi, &mut in_paste, false).is_empty());
        assert_eq!(incomplete_csi, b"\x1b[5");
        assert!(
            decode(&mut incomplete_csi, &mut in_paste, true).is_empty(),
            "flushing an incomplete CSI prefix must drop it without emitting stray keys"
        );
        assert!(incomplete_csi.is_empty());

        // CSI-u key sequences (Ctrl-C and printable chars), ignoring release (`:3`) and Super (`;9`).
        let mut csi_u = b"\x1b[99;5u\x1b[120;1:3u\x1b[113;9u\x1b[113u".to_vec();
        assert_eq!(
            decode(&mut csi_u, &mut in_paste, false),
            vec![
                Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
                Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            ]
        );
        assert!(csi_u.is_empty());

        // Unpaired bracketed paste exits on Ctrl-C or timeout flush without locking input.
        let mut stuck_paste = b"\x1b[200~abc\x03".to_vec();
        assert_eq!(
            decode(&mut stuck_paste, &mut in_paste, false),
            vec![Event::Key(KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL
            ))]
        );
        assert!(!in_paste);
        assert!(stuck_paste.is_empty());

        let mut timed_out_paste = b"\x1b[200~abc".to_vec();
        assert!(decode(&mut timed_out_paste, &mut in_paste, false).is_empty());
        assert!(in_paste);
        assert!(decode(&mut timed_out_paste, &mut in_paste, true).is_empty());
        assert!(!in_paste);
        assert!(timed_out_paste.is_empty());

        // X10 mouse sequence (`ESC[M` + 3 payload bytes) is skipped completely.
        let mut x10_mouse = b"\x1b[M !q".to_vec();
        assert!(
            decode(&mut x10_mouse, &mut in_paste, false).is_empty(),
            "X10 mouse payload bytes must not decode as dashboard commands"
        );
        assert!(x10_mouse.is_empty());

        // Bracketed paste (`ESC[200~...ESC[201~`) ignores pasted commands, even across reads.
        let mut paste = b"\x1b[200~xroq\x1b[201~".to_vec();
        assert!(
            decode(&mut paste, &mut in_paste, false).is_empty(),
            "bracketed paste payload must not execute dashboard commands"
        );
        assert!(!in_paste);
        assert!(paste.is_empty());

        let mut split_paste = b"\x1b[200~xroq\x1b[20".to_vec();
        assert!(decode(&mut split_paste, &mut in_paste, false).is_empty());
        assert!(in_paste);
        assert_eq!(split_paste, b"\x1b[20");
        split_paste.extend_from_slice(b"1~q");
        assert_eq!(
            decode(&mut split_paste, &mut in_paste, false),
            vec![Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE
            ))]
        );
        assert!(!in_paste);
        assert!(split_paste.is_empty());

        // Pending flush waits for the full 25ms window even across zero-timeout ticks.
        let t0 = std::time::Instant::now();
        assert!(!unix_tty::should_flush_pending(Some(t0), t0));
        assert!(!unix_tty::should_flush_pending(
            Some(t0),
            t0 + Duration::from_millis(24)
        ));
        assert!(unix_tty::should_flush_pending(
            Some(t0),
            t0 + Duration::from_millis(25)
        ));
        assert_eq!(
            unix_tty::poll_timeout(
                MAX_EVENTS_PER_TICK,
                MAX_EVENTS_PER_TICK,
                Some(t0),
                t0 + Duration::from_millis(5)
            ),
            Duration::ZERO
        );
        assert_eq!(
            unix_tty::poll_timeout(
                0,
                MAX_EVENTS_PER_TICK,
                Some(t0),
                t0 + Duration::from_millis(10)
            ),
            Duration::from_millis(15)
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_exits_cleanly_on_varied_delay_pty_closes() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_VARIED_CLOSE_CHILD").is_some() {
            let _ = io::stdout().write_all(b"DASHBOARD_START\n");
            let _ = io::stdout().flush();
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            match run_dashboard(services, rx, None, None) {
                Ok(DashboardCommand::StopAll) => std::process::exit(0),
                Err(err) if is_terminal_disconnect_error(&err) => std::process::exit(0),
                other => {
                    let _ = writeln!(
                        io::stderr(),
                        "unexpected dashboard outcome on PTY close: {:?}",
                        other.err()
                    );
                    std::process::exit(2);
                }
            }
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exe = std::env::current_exe().expect("current test binary");

        // Cover startup-race closes (0ms, 5ms, 20ms) and post-render idle closes.
        let delays_ms: [Option<u64>; 8] = [
            Some(0),
            Some(5),
            Some(20),
            Some(40),
            None,
            None,
            Some(10),
            None,
        ];
        for (attempt, delay) in delays_ms.into_iter().enumerate() {
            let (master, slave) = open_pty_pair();
            let ws = libc::winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: `slave` is a valid PTY descriptor and `ws` is initialized.
            let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
            let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
            let mut child = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tests::run_dashboard_exits_cleanly_on_varied_delay_pty_closes",
                    "--nocapture",
                ])
                .env("LPM_DASHBOARD_PTY_VARIED_CLOSE_CHILD", "1")
                .stdin(std::process::Stdio::from(slave))
                .stdout(std::process::Stdio::from(slave_stdout))
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn PTY varied-close child");

            let mut master_file = std::fs::File::from(master);
            match delay {
                Some(ms) => {
                    let (started_dashboard, _) = read_pty_until(
                        &mut master_file,
                        b"DASHBOARD_START",
                        Duration::from_secs(3),
                    );
                    assert!(
                        started_dashboard,
                        "attempt {attempt}: child did not reach run_dashboard startup"
                    );
                    if ms > 0 {
                        std::thread::sleep(Duration::from_millis(ms));
                    }
                }
                None => {
                    let (saw_alt, _) =
                        read_pty_until(&mut master_file, b"\x1b[?1049h", Duration::from_secs(3));
                    assert!(
                        saw_alt,
                        "attempt {attempt}: child did not enter alternate screen"
                    );
                    drain_pty_available(&mut master_file);
                    std::thread::sleep(Duration::from_millis(30));
                }
            }

            let closed_at = std::time::Instant::now();
            drop(master_file);

            loop {
                if let Some(status) = child.try_wait().expect("poll child status") {
                    if !status.success() {
                        let mut stderr = String::new();
                        if let Some(mut pipe) = child.stderr.take() {
                            let _ = pipe.read_to_string(&mut stderr);
                        }
                        panic!(
                            "attempt {attempt} (delay={delay:?}): dashboard child exited with {status}\nstderr:\n{stderr}"
                        );
                    }
                    break;
                }
                if closed_at.elapsed() >= Duration::from_secs(2) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "attempt {attempt} (delay={delay:?}): dashboard hung after PTY master closed"
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_handles_incomplete_utf8_prefix_before_startup_and_exits_on_pty_close() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_UTF8_CHILD").is_some() {
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            let result = run_dashboard(services, rx, None, None)
                .expect("dashboard should exit cleanly after incomplete UTF-8 + PTY close");
            assert!(matches!(result, DashboardCommand::StopAll));
            std::process::exit(0);
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is a valid PTY descriptor and `ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
        let mut master_file = std::fs::File::from(master);
        // Queue a lone incomplete UTF-8 lead byte BEFORE spawning the dashboard.
        master_file
            .write_all(&[0xc2])
            .expect("queue incomplete UTF-8 byte");

        let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::run_dashboard_handles_incomplete_utf8_prefix_before_startup_and_exits_on_pty_close",
                "--nocapture",
            ])
            .env("LPM_DASHBOARD_PTY_UTF8_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY UTF-8 child");

        let (saw_frame, initial_out) =
            read_pty_until(&mut master_file, b"Logs (web)", Duration::from_secs(3));
        assert!(
            saw_frame,
            "dashboard did not render initial frame with queued 0xc2: {:?}",
            String::from_utf8_lossy(&initial_out)
        );
        drain_pty_available(&mut master_file);
        std::thread::sleep(Duration::from_millis(120));

        let closed_at = std::time::Instant::now();
        drop(master_file);
        loop {
            if let Some(status) = child.try_wait().expect("poll child status") {
                if !status.success() {
                    let mut stderr = String::new();
                    if let Some(mut pipe) = child.stderr.take() {
                        let _ = pipe.read_to_string(&mut stderr);
                    }
                    panic!("dashboard failed after 0xc2 + PTY close: {status}\nstderr:\n{stderr}");
                }
                assert!(
                    closed_at.elapsed() < Duration::from_secs(1),
                    "dashboard exit after 0xc2 + PTY close took too long: {:?}",
                    closed_at.elapsed()
                );
                break;
            }
            if closed_at.elapsed() >= Duration::from_secs(1) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("dashboard hung on incomplete UTF-8 0xc2 + PTY close");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_dashboard_drains_over_1024_byte_write_ending_in_quit() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        if std::env::var_os("LPM_DASHBOARD_PTY_LARGE_PASTE_CHILD").is_some() {
            let (_tx, rx) = mpsc::channel();
            let services = vec![ServiceState {
                proxy_port: None,
                name: "web".into(),
                port: Some(3000),
                hosts: Vec::new(),
                status: ServiceStatus::Ready,
                logs: LogBuffer::new(10),
            }];
            let result = run_dashboard(services, rx, None, None)
                .expect("dashboard should exit cleanly after >1024B paste ending in q");
            assert!(matches!(result, DashboardCommand::StopAll));
            std::process::exit(0);
        }

        let _guard = pty_test_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair();
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `slave` is a valid PTY descriptor and `ws` is initialized.
        let _ = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
        let slave_stdout = slave.try_clone().expect("clone slave fd for stdout");
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::run_dashboard_drains_over_1024_byte_write_ending_in_quit",
                "--nocapture",
            ])
            .env("LPM_DASHBOARD_PTY_LARGE_PASTE_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY large-paste child");

        let mut master_file = std::fs::File::from(master);
        let (saw_alt, initial_out) =
            read_pty_until(&mut master_file, b"\x1b[?1049h", Duration::from_secs(3));
        assert!(
            saw_alt,
            "dashboard child did not enter alternate screen: {:?}",
            String::from_utf8_lossy(&initial_out)
        );
        drain_pty_available(&mut master_file);

        let mut payload = vec![b'a'; 1024];
        payload.push(b'q');
        let written_at = std::time::Instant::now();
        master_file
            .write_all(&payload)
            .expect("write 1024 'a' + 'q' to PTY master");

        loop {
            if let Some(status) = child.try_wait().expect("poll child status") {
                if !status.success() {
                    let mut stderr = String::new();
                    if let Some(mut pipe) = child.stderr.take() {
                        let _ = pipe.read_to_string(&mut stderr);
                    }
                    panic!("dashboard child failed on >1024B paste: {status}\nstderr:\n{stderr}");
                }
                assert!(
                    written_at.elapsed() < Duration::from_secs(1),
                    "dashboard took too long to drain >1024B paste: {:?}",
                    written_at.elapsed()
                );
                break;
            }
            if written_at.elapsed() >= Duration::from_secs(1) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("dashboard stalled on 1024 'a' + 'q' write without draining past 1024B");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
