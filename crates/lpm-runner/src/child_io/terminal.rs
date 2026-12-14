//! Outer terminal ownership, raw-mode transitions, POSIX PTY opening, winsize
//! sync, inherited-fd inspection, and panic-safe restoration for `child_io`.

use std::cell::UnsafeCell;
use std::ffi::CStr;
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
///
/// Only halts stdin forwarding when a raw-mode slot is actually active so a
/// caught unwind on an unrelated thread does not permanently wedge a later
/// foreground resume.
#[inline]
pub(super) fn restore_terminal_on_panic() {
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
        STOP_STDIN_ON_PANIC.store(true, Ordering::Release);
        let fd = PANIC_SLOT.fd.load(Ordering::Acquire);
        if fd >= 0 {
            // SAFETY: `SLOT_RESTORING` grants exclusive read access to `termios`
            // initialized while transitioning to `SLOT_ACTIVE`.
            let saved = unsafe { *PANIC_SLOT.termios.get() };
            let _ = set_termios_now_ignoring_ttou(fd, &saved);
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
        STOP_STDIN_ON_PANIC.store(false, Ordering::Release);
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
        STOP_STDIN_ON_PANIC.store(false, Ordering::Release);
        TERMINAL_CLAIMED.store(false, Ordering::Release);
    }
}

/// Lightweight exclusive claim on `TERMINAL_CLAIMED` for pipe-mode job-control
/// signal installation so two concurrent relays never clobber process-wide
/// `SIGTSTP`/`SIGCONT`/`SIGWINCH` handlers.
pub(super) struct SignalClaim;

impl SignalClaim {
    pub(super) fn try_claim() -> Option<Self> {
        TERMINAL_CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for SignalClaim {
    fn drop(&mut self) {
        TERMINAL_CLAIMED.store(false, Ordering::Release);
    }
}

#[inline]
pub(super) fn is_tty(fd: RawFd) -> bool {
    // SAFETY: `isatty` is safe on any integer fd and returns 0 on invalid fds.
    unsafe { libc::isatty(fd) == 1 }
}

/// Returns `true` when `fd` refers to a regular file or `/dev/null` (neither
/// blocks on a downstream reader, so outward writes can flush full buffers in
/// one syscall without `POLLOUT` or `PIPE_BUF` slicing).
pub(super) fn is_regular_file_or_dev_null(fd: RawFd) -> bool {
    static DEV_NULL_ID: std::sync::OnceLock<Option<(libc::dev_t, libc::dev_t)>> =
        std::sync::OnceLock::new();

    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `st` points to valid `stat` storage.
    if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `fstat` succeeded.
    let st = unsafe { st.assume_init() };
    let file_type = st.st_mode & libc::S_IFMT;
    if file_type == libc::S_IFREG {
        return true;
    }
    if file_type == libc::S_IFCHR {
        let dev_null = DEV_NULL_ID.get_or_init(|| {
            let mut null_st = std::mem::MaybeUninit::<libc::stat>::zeroed();
            // SAFETY: Static NUL-terminated path and valid `stat` buffer.
            if unsafe { libc::stat(c"/dev/null".as_ptr(), null_st.as_mut_ptr()) } == 0 {
                // SAFETY: `stat` succeeded.
                let null_st = unsafe { null_st.assume_init() };
                Some((null_st.st_dev, null_st.st_rdev))
            } else {
                None
            }
        });
        return *dev_null == Some((st.st_dev, st.st_rdev));
    }
    false
}

/// Returns `true` when `fd` was opened with write permission (`O_WRONLY` or
/// `O_RDWR`).
pub(super) fn is_fd_writable(fd: RawFd) -> bool {
    // SAFETY: `F_GETFL` is safe on any integer fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    flags >= 0 && matches!(flags & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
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

/// Relationship between this process's process group and `tty_fd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForegroundState {
    /// `tty_fd` is our controlling terminal and we own its foreground group.
    Foreground,
    /// `tty_fd` is our controlling terminal and another group owns foreground.
    Background,
    /// `tty_fd` is a TTY without job-control association to our session
    /// (`tcgetpgrp` returned `ENOTTY`, e.g. stdout redirected to another PTY).
    NoJobControl,
}

impl ForegroundState {
    #[inline]
    pub(super) fn runs_in_foreground(self) -> bool {
        !matches!(self, Self::Background)
    }
}

/// Probes whether this process owns the foreground group of `tty_fd`.
pub(super) fn foreground_state(tty_fd: RawFd) -> ForegroundState {
    // SAFETY: `tcgetpgrp` and `getpgrp` take no pointers and have no UB.
    let fg = unsafe { libc::tcgetpgrp(tty_fd) };
    if fg < 0 {
        return ForegroundState::NoJobControl;
    }
    // SAFETY: `getpgrp` is always safe.
    let pgrp = unsafe { libc::getpgrp() };
    if fg == pgrp {
        ForegroundState::Foreground
    } else {
        ForegroundState::Background
    }
}

/// Returns `true` when this process currently has an openable controlling
/// terminal (`/dev/tty`).
pub(super) fn has_controlling_tty() -> bool {
    // SAFETY: Opening and immediately closing `/dev/tty` with `O_NOCTTY`.
    let fd = unsafe {
        libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: Valid fd just opened.
        unsafe {
            libc::close(fd);
        }
        true
    } else {
        false
    }
}

/// Reopens the terminal behind `tty_fd` read-only (`O_RDONLY | O_NOCTTY`) so a
/// child that inherits stdin without raw forwarding cannot bypass masking by
/// writing to fd 0 (`echo $SECRET >&0` fails with `EBADF`). Falls back to
/// `/dev/null` if the tty path cannot be resolved or reopened.
pub(super) fn open_readonly_tty_or_null(tty_fd: RawFd) -> io::Result<OwnedFd> {
    let mut name_buf = [0 as libc::c_char; 256];
    // SAFETY: `ttyname_r` writes a NUL-terminated path into `name_buf`.
    let resolved = unsafe { libc::ttyname_r(tty_fd, name_buf.as_mut_ptr(), name_buf.len()) == 0 };
    if resolved {
        // SAFETY: `name_buf` is NUL-terminated by `ttyname_r`.
        let fd = unsafe {
            libc::open(
                name_buf.as_ptr(),
                libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: Fresh owned fd.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            return ensure_cloexec_above_stdio(owned);
        }
    }
    // SAFETY: Static NUL-terminated path.
    let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if null_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Fresh owned fd.
    ensure_cloexec_above_stdio(unsafe { OwnedFd::from_raw_fd(null_fd) })
}

/// Collects all currently open descriptors `>= 3` that lack `FD_CLOEXEC`
/// (such as shell-inherited `3>&1`), excluding `keep_open`, so the child
/// closes them before `execve` without scanning up to `RLIMIT_NOFILE`.
pub(super) fn collect_inherited_extra_fds(keep_open: &[RawFd]) -> Vec<RawFd> {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "ios"
    ))]
    let fd_dir = "/dev/fd";
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "ios"
    )))]
    let fd_dir = "/proc/self/fd";

    let mut extras = Vec::new();
    if let Ok(entries) = std::fs::read_dir(fd_dir) {
        for entry in entries.flatten() {
            let Some(fd) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<RawFd>().ok())
            else {
                continue;
            };
            if fd < 3 || keep_open.contains(&fd) {
                continue;
            }
            // SAFETY: `F_GETFD` is safe on any integer fd.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                extras.push(fd);
            }
        }
        return extras;
    }

    // Fail-closed fallback when `/dev/fd` or `/proc/self/fd` is unavailable:
    // probe open descriptors up to a bounded cap so extra inherited fds are
    // still closed instead of silently leaking through.
    // SAFETY: `sysconf(_SC_OPEN_MAX)` is always safe.
    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = if open_max > 3 {
        (open_max as RawFd).min(1024)
    } else {
        1024
    };
    for fd in 3..limit {
        if keep_open.contains(&fd) {
            continue;
        }
        // SAFETY: `F_GETFD` is safe on any integer fd.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            extras.push(fd);
        }
    }
    extras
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
/// restore during teardown, signal handling, or panic cannot stop the process.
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
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let utf8_flag = libc::IUTF8;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let utf8_flag = 0;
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

/// Opens a new PTY pair `(master, slave)` via POSIX `posix_openpt` +
/// `grantpt` + `unlockpt` (avoids `-lutil` linkage issues on older glibc and
/// opens both ends with `O_CLOEXEC` cleanly), ensuring neither descriptor
/// occupies fds 0..=2.
pub(super) fn open_pty_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    // SAFETY: `posix_openpt` returns a newly owned master fd or -1.
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    let master_raw = if master_raw < 0 {
        // Fallback for older kernels that reject `O_CLOEXEC` in `posix_openpt`.
        // SAFETY: Standard POSIX `posix_openpt` flags.
        unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) }
    } else {
        master_raw
    };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `master_raw` is a fresh unique descriptor.
    let master = ensure_cloexec_above_stdio(unsafe { OwnedFd::from_raw_fd(master_raw) })?;

    // SAFETY: `master` is a valid open PTY master fd.
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0
        || unsafe { libc::unlockpt(master.as_raw_fd()) } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let slave_path = pty_slave_path(master.as_raw_fd())?;
    // SAFETY: `slave_path` is NUL-terminated.
    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `slave_raw` is a fresh unique descriptor.
    let slave = ensure_cloexec_above_stdio(unsafe { OwnedFd::from_raw_fd(slave_raw) })?;
    Ok((master, slave))
}

fn pty_slave_path(master_fd: RawFd) -> io::Result<std::ffi::CString> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0 as libc::c_char; 128];
        // SAFETY: `TIOCPTYGNAME` writes a NUL-terminated 128-byte slave path on macOS.
        if unsafe {
            libc::ioctl(
                master_fd,
                libc::c_ulong::from(libc::TIOCPTYGNAME),
                buf.as_mut_ptr(),
            )
        } == 0
        {
            // SAFETY: NUL-terminated by `TIOCPTYGNAME`.
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
            return Ok(cstr.to_owned());
        }
        Err(io::Error::last_os_error())
    }
    #[cfg(target_os = "linux")]
    {
        let mut buf = [0 as libc::c_char; 256];
        // SAFETY: `ptsname_r` writes a NUL-terminated path into `buf`.
        if unsafe { libc::ptsname_r(master_fd, buf.as_mut_ptr(), buf.len()) } == 0 {
            // SAFETY: NUL-terminated by `ptsname_r`.
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
            return Ok(cstr.to_owned());
        }
        Err(io::Error::last_os_error())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        static PTSNAME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = PTSNAME_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: Serialized by `PTSNAME_LOCK`; `ptsname` returns static NUL string.
        let ptr = unsafe { libc::ptsname(master_fd) };
        if ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Non-null NUL-terminated string from `ptsname`.
        Ok(unsafe { CStr::from_ptr(ptr) }.to_owned())
    }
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
/// controlling terminal after restoring terminal modes.
///
/// Drops push-back if the buffered bytes match any secret (or hold a 4+ byte
/// partial secret prefix) so the restored outer terminal cannot echo a hidden
/// secret raw, and skips unsafe control bytes (preserving `\t`, `\n`, `\r`,
/// and printable/UTF-8 bytes).
pub(super) fn push_back_typeahead(
    outer_tty_fd: RawFd,
    bytes: &[u8],
    patterns: &std::sync::Arc<lpm_common::secret_mask::PatternSet>,
) {
    if bytes.is_empty() || lpm_common::secret_mask::matches_any_active(bytes) {
        return;
    }
    if !patterns.is_empty() {
        let mut masker = lpm_common::secret_mask::Masker::new(std::sync::Arc::clone(patterns));
        let mut out = Vec::with_capacity(bytes.len());
        masker.feed(bytes, &mut out);
        if masker.partial_len() >= super::MIN_PATTERN_BYTES {
            return;
        }
        masker.finish(&mut out);
        if out != bytes {
            return;
        }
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
        for &byte in bytes {
            if (byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r')) || byte == 0x7f {
                continue;
            }
            // SAFETY: `TIOCSTI` reads one `char` from the provided pointer.
            let rc = unsafe { libc::ioctl(outer_tty_fd, libc::TIOCSTI, &byte as *const u8) };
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
