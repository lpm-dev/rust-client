//! Outer terminal ownership, raw-mode transitions, winsize sync, and
//! panic-safe restoration for the Unix `child_io` interposer.

use std::cell::UnsafeCell;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};

const SLOT_EMPTY: u8 = 0;
const SLOT_UPDATING: u8 = 1;
const SLOT_ACTIVE: u8 = 2;
const SLOT_RESTORING: u8 = 3;

struct PanicTermiosSlot {
    state: AtomicU8,
    fd: AtomicI32,
    termios: UnsafeCell<libc::termios>,
}

// SAFETY: Access to `termios` is strictly serialized by `state` transitions
// (only written in `SLOT_UPDATING` by the single terminal owner, and only read
// in `SLOT_RESTORING` after an atomic `compare_exchange(SLOT_ACTIVE, SLOT_RESTORING)`).
unsafe impl Sync for PanicTermiosSlot {}

static TERMINAL_CLAIMED: AtomicBool = AtomicBool::new(false);
static STOP_STDIN_ON_PANIC: AtomicBool = AtomicBool::new(false);

static PANIC_SLOT: PanicTermiosSlot = PanicTermiosSlot {
    state: AtomicU8::new(SLOT_EMPTY),
    fd: AtomicI32::new(-1),
    // SAFETY: `libc::termios` is a plain C struct; zero-initialization is valid
    // and overwritten before `state` ever transitions to `SLOT_ACTIVE`.
    termios: UnsafeCell::new(unsafe { std::mem::zeroed() }),
};

/// Restores outer terminal mode from the panic hook without acquiring locks.
#[inline]
pub(super) fn restore_terminal_on_panic() {
    STOP_STDIN_ON_PANIC.store(true, Ordering::Release);
    if PANIC_SLOT
        .state
        .compare_exchange(
            SLOT_ACTIVE,
            SLOT_RESTORING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        let fd = PANIC_SLOT.fd.load(Ordering::Acquire);
        if fd >= 0 {
            // SAFETY: `SLOT_RESTORING` grants exclusive read access to `termios`
            // initialized while transitioning to `SLOT_ACTIVE`.
            let saved = unsafe { *PANIC_SLOT.termios.get() };
            // SAFETY: `TCSANOW` never blocks on output drain and never discards
            // buffered typeahead.
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &saved);
            }
        }
        PANIC_SLOT.fd.store(-1, Ordering::Release);
        PANIC_SLOT.state.store(SLOT_EMPTY, Ordering::Release);
    }
}

#[inline]
pub(super) fn panic_stopped_stdin() -> bool {
    STOP_STDIN_ON_PANIC.load(Ordering::Acquire)
}

/// Exclusive ownership claim over the outer controlling terminal.
///
/// Only one relay in a process may own raw mode at a time; a concurrent second
/// launcher falls back to pipe mode rather than racing on `tcsetattr`.
pub(super) struct OuterTerminalGuard {
    tty_fd: RawFd,
    saved: libc::termios,
    raw_active: bool,
}

impl OuterTerminalGuard {
    /// Attempts to claim exclusive ownership of `tty_fd` and reads its current
    /// terminal attributes. Returns `None` if another relay already owns it or
    /// `tcgetattr` fails.
    pub(super) fn try_claim(tty_fd: RawFd) -> Option<Self> {
        if TERMINAL_CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        STOP_STDIN_ON_PANIC.store(false, Ordering::Release);
        match get_termios(tty_fd) {
            Ok(saved) => Some(Self {
                tty_fd,
                saved,
                raw_active: false,
            }),
            Err(_) => {
                TERMINAL_CLAIMED.store(false, Ordering::Release);
                None
            }
        }
    }

    #[inline]
    pub(super) fn saved_termios(&self) -> &libc::termios {
        &self.saved
    }

    #[inline]
    pub(super) fn is_raw(&self) -> bool {
        self.raw_active
    }

    /// Re-reads the outer terminal's attributes (e.g. after `SIGCONT`, in case
    /// the user ran `stty` while stopped).
    pub(super) fn refresh_saved(&mut self) {
        if !self.raw_active
            && let Ok(current) = get_termios(self.tty_fd)
        {
            self.saved = current;
        }
    }

    /// Transitions the outer terminal to raw mode using `TCSANOW` and publishes
    /// the saved attributes to the lock-free panic slot.
    pub(super) fn enter_raw(&mut self) -> io::Result<()> {
        if self.raw_active {
            return Ok(());
        }
        let mut raw = self.saved;
        // SAFETY: `raw` is a valid initialized `termios` struct.
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;

        self.publish_panic_slot();
        if let Err(error) = set_termios_now(self.tty_fd, &raw) {
            self.clear_panic_slot();
            return Err(error);
        }
        self.raw_active = true;
        Ok(())
    }

    /// Restores the saved outer terminal attributes using `TCSANOW`.
    pub(super) fn restore(&mut self) {
        if !self.raw_active {
            return;
        }
        self.raw_active = false;
        self.clear_panic_slot();
        let _ = set_termios_now_ignoring_ttou(self.tty_fd, &self.saved);
    }

    fn publish_panic_slot(&self) {
        if PANIC_SLOT
            .state
            .compare_exchange(
                SLOT_EMPTY,
                SLOT_UPDATING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // SAFETY: `SLOT_UPDATING` grants exclusive write access.
            unsafe {
                *PANIC_SLOT.termios.get() = self.saved;
            }
            PANIC_SLOT.fd.store(self.tty_fd, Ordering::Release);
            PANIC_SLOT.state.store(SLOT_ACTIVE, Ordering::Release);
        }
    }

    fn clear_panic_slot(&self) {
        if PANIC_SLOT
            .state
            .compare_exchange(
                SLOT_ACTIVE,
                SLOT_UPDATING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            PANIC_SLOT.fd.store(-1, Ordering::Release);
            PANIC_SLOT.state.store(SLOT_EMPTY, Ordering::Release);
        }
    }
}

impl Drop for OuterTerminalGuard {
    fn drop(&mut self) {
        self.restore();
        TERMINAL_CLAIMED.store(false, Ordering::Release);
    }
}

#[inline]
pub(super) fn is_tty(fd: RawFd) -> bool {
    // SAFETY: `isatty` is safe on any integer fd and returns 0 on invalid fds.
    unsafe { libc::isatty(fd) == 1 }
}

/// Returns `true` when `a` and `b` refer to the same underlying file/pipe/tty
/// (`st_dev` and `st_ino` match).
pub(super) fn same_open_file(a: RawFd, b: RawFd) -> bool {
    if a == b {
        return true;
    }
    let mut stat_a = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let mut stat_b = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: Both `stat` buffers are valid pointers for `fstat`.
    let rc_a = unsafe { libc::fstat(a, stat_a.as_mut_ptr()) };
    // SAFETY: Both `stat` buffers are valid pointers for `fstat`.
    let rc_b = unsafe { libc::fstat(b, stat_b.as_mut_ptr()) };
    if rc_a != 0 || rc_b != 0 {
        return false;
    }
    // SAFETY: Both `fstat` calls returned 0.
    let stat_a = unsafe { stat_a.assume_init() };
    // SAFETY: Both `fstat` calls returned 0.
    let stat_b = unsafe { stat_b.assume_init() };
    stat_a.st_dev == stat_b.st_dev && stat_a.st_ino == stat_b.st_ino
}

/// Returns `true` when this process is in the foreground process group of
/// `tty_fd`.
pub(super) fn is_foreground(tty_fd: RawFd) -> bool {
    // SAFETY: `tcgetpgrp` and `getpgrp` take no pointers and have no UB.
    let fg = unsafe { libc::tcgetpgrp(tty_fd) };
    if fg < 0 {
        return false;
    }
    // SAFETY: `getpgrp` is always safe.
    let pgrp = unsafe { libc::getpgrp() };
    fg == pgrp
}

pub(super) fn get_termios(fd: RawFd) -> io::Result<libc::termios> {
    let mut termios = std::mem::MaybeUninit::<libc::termios>::zeroed();
    // SAFETY: `termios` points to valid writable storage.
    if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tcgetattr` succeeded and initialized `termios`.
    Ok(unsafe { termios.assume_init() })
}

pub(super) fn set_termios_now(fd: RawFd, termios: &libc::termios) -> io::Result<()> {
    // SAFETY: `termios` is a valid initialized struct; `TCSANOW` avoids
    // discarding typeahead (`TCSAFLUSH`) or blocking on drain (`TCSADRAIN`).
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Restores terminal modes while temporarily ignoring `SIGTTOU` so a background
/// restore during teardown or signal handling cannot stop the process.
fn set_termios_now_ignoring_ttou(fd: RawFd, termios: &libc::termios) -> io::Result<()> {
    let mut prev = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    let mut ign = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: `sigaction` with `SIG_IGN` is valid and restored immediately after.
    unsafe {
        (*ign.as_mut_ptr()).sa_sigaction = libc::SIG_IGN;
        libc::sigemptyset(&mut (*ign.as_mut_ptr()).sa_mask);
        (*ign.as_mut_ptr()).sa_flags = 0;
        let swapped = libc::sigaction(libc::SIGTTOU, ign.as_ptr(), prev.as_mut_ptr()) == 0;
        let result = set_termios_now(fd, termios);
        if swapped {
            libc::sigaction(libc::SIGTTOU, prev.as_ptr(), std::ptr::null_mut());
        }
        result
    }
}

/// Standard cooked `termios` derived from a newly opened PTY slave (preserving
/// platform default `c_cc` control characters and baud rates) so a relay
/// started in the background (`&`) never copies the shell's raw line-editor
/// modes into the child's PTY.
pub(super) fn cooked_termios_from(base: &libc::termios) -> libc::termios {
    let mut t = *base;
    #[cfg(target_os = "macos")]
    let utf8_flag = libc::IUTF8;
    #[cfg(not(target_os = "macos"))]
    let utf8_flag = {
        #[cfg(target_os = "linux")]
        {
            libc::IUTF8
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    };
    t.c_iflag = libc::ICRNL | libc::IXON | utf8_flag;
    t.c_oflag = libc::OPOST | libc::ONLCR;
    t.c_cflag = (t.c_cflag & !(libc::CSIZE | libc::PARENB)) | libc::CS8 | libc::CREAD;
    t.c_lflag = libc::ISIG | libc::ICANON | libc::ECHO | libc::ECHOE | libc::ECHOK | libc::IEXTEN;
    t
}

/// Copies the window size from `outer_tty_fd` to `inner_master_fd`.
pub(super) fn sync_winsize(outer_tty_fd: RawFd, inner_master_fd: RawFd) {
    let mut ws = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: `ws` points to valid `winsize` storage.
    if unsafe { libc::ioctl(outer_tty_fd, libc::TIOCGWINSZ, ws.as_mut_ptr()) } == 0 {
        // SAFETY: `TIOCGWINSZ` succeeded and initialized `ws`.
        let ws = unsafe { ws.assume_init() };
        if ws.ws_row > 0 || ws.ws_col > 0 {
            // SAFETY: `ws` is a valid initialized `winsize` struct.
            unsafe {
                libc::ioctl(inner_master_fd, libc::TIOCSWINSZ, &ws);
            }
        }
    }
}

/// Opens a new PTY pair `(master, slave)` with `FD_CLOEXEC` set on both ends
/// and neither descriptor occupying fds 0..=2.
pub(super) fn open_pty_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    // SAFETY: `openpty` writes owned descriptors to both pointers on success.
    if unsafe {
        libc::openpty(
            &mut master_raw,
            &mut slave_raw,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openpty` returned two unique owned fds.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
    // SAFETY: `openpty` returned two unique owned fds.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    let master = ensure_cloexec_above_stdio(master)?;
    let slave = ensure_cloexec_above_stdio(slave)?;
    Ok((master, slave))
}

/// Creates a pipe `(read, write)` with `FD_CLOEXEC` set and neither descriptor
/// occupying fds 0..=2.
pub(super) fn open_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe` returned two unique owned fds.
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe` returned two unique owned fds.
    let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let read = ensure_cloexec_above_stdio(read)?;
    let write = ensure_cloexec_above_stdio(write)?;
    Ok((read, write))
}

/// Ensures `fd` has `FD_CLOEXEC` set and sits at `>= 3` so grandchild `dup2`
/// onto stdin/stdout/stderr can never clobber internal control descriptors.
pub(super) fn ensure_cloexec_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    let raw = fd.as_raw_fd();
    if raw < 3 {
        // SAFETY: `F_DUPFD_CLOEXEC` duplicates `raw` onto the lowest fd >= 3
        // with `FD_CLOEXEC` atomically set.
        let moved = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
        if moved < 0 {
            return Err(io::Error::last_os_error());
        }
        // `fd` drops here, closing the original < 3 descriptor.
        // SAFETY: `moved` is a newly created unique fd.
        return Ok(unsafe { OwnedFd::from_raw_fd(moved) });
    }
    // SAFETY: `raw` is owned by `fd`.
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub(super) fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fd` is a valid open descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: `fd` is a valid open descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, next) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Pushes unread typeahead captured from the inner PTY back into the outer
/// controlling terminal after restoring terminal modes. Best-effort: ignored
/// when the kernel disables `TIOCSTI` (e.g. Linux 6.2+ `legacy_tiocsti=0`) or
/// the descriptor is no longer the controlling terminal.
pub(super) fn push_back_typeahead(outer_tty_fd: RawFd, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))]
    {
        for byte in bytes {
            // SAFETY: `TIOCSTI` reads one `char` from the provided pointer.
            let rc = unsafe { libc::ioctl(outer_tty_fd, libc::TIOCSTI, byte as *const u8) };
            if rc != 0 {
                break;
            }
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        let _ = (outer_tty_fd, bytes);
    }
}
