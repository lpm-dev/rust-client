//! Async-signal-safe session-leader shim for the Unix PTY interposer.
//!
//! A parent relay cannot call `tcsetpgrp` on an inner PTY because the inner PTY
//! is not the parent's controlling terminal. This module forks a minimal
//! session-leader process (`setsid` + `TIOCSCTTY`) that executes only
//! POSIX async-signal-safe syscalls after `fork()` (zero Rust allocations,
//! zero locks), spawns the target command in its own process group, mediates
//! foreground/background process-group ownership, forwards signals, and drains
//! unread typeahead from the slave before exiting.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::terminal::{open_pipe_cloexec, set_nonblocking};

pub(super) const CMD_FOREGROUND: u8 = 1;
pub(super) const CMD_BACKGROUND: u8 = 2;
pub(super) const CMD_SIGNAL_FG: u8 = 3;
pub(super) const CMD_SIGNAL_GROUP: u8 = 4;
pub(super) const CMD_TERMINATE_TREE: u8 = 5;

pub(super) const EVT_STARTED: u8 = 1;
pub(super) const EVT_EXEC_ERROR: u8 = 2;
pub(super) const EVT_STOPPED: u8 = 3;
pub(super) const EVT_CONTINUED: u8 = 4;
pub(super) const EVT_TYPEAHEAD: u8 = 5;
pub(super) const EVT_EXITED: u8 = 6;
pub(super) const EVT_SHIM_ERROR: u8 = 7;

pub(super) const MAX_TYPEAHEAD_BYTES: usize = 4096;

/// Signals whose `SIG_IGN` disposition is preserved from the parent (such as
/// `nohup`'s `SIGHUP`). `SIGPIPE` is deliberately excluded and always reset to
/// `SIG_DFL` in the grandchild to match `std::process::Command`.
const PRESERVABLE_IGNORED_SIGNALS: [libc::c_int; 7] = [
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

/// Write end of the shim's own `SIGCHLD` self-pipe. Only written inside the
/// single-threaded forked shim process before installing the `SIGCHLD` handler.
static SHIM_SIGCHLD_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn shim_sigchld_handler(_sig: libc::c_int) {
    let saved_errno = raw_errno();
    let fd = SHIM_SIGCHLD_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        // SAFETY: `write` to a non-blocking pipe is POSIX async-signal-safe.
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        }
    }
    set_raw_errno(saved_errno);
}

/// Pre-built `execve` payload allocated entirely in the parent before `fork()`.
///
/// Environment entries are stored as NUL-terminated `Zeroizing<Vec<u8>>` so
/// secret values are wiped deterministically on `Drop`.
pub(super) struct ExecSpec {
    resolved_program: CString,
    fallback_sh: CString,
    _argv_storage: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    fallback_argv_ptrs: Vec<*const libc::c_char>,
    _envp_storage: Vec<Zeroizing<Vec<u8>>>,
    envp_ptrs: Vec<*const libc::c_char>,
    cwd: Option<CString>,
    ignored_signals_mask: u32,
}

impl ExecSpec {
    pub(super) fn from_command(command: &Command, arg0: Option<&OsStr>) -> io::Result<Self> {
        let mut env_map: BTreeMap<OsString, Zeroizing<Vec<u8>>> = std::env::vars_os()
            .map(|(k, v)| (k, Zeroizing::new(v.into_vec())))
            .collect();
        for (key, value) in command.get_envs() {
            match value {
                Some(val) => {
                    env_map.insert(key.to_os_string(), Zeroizing::new(val.as_bytes().to_vec()));
                }
                None => {
                    env_map.remove(key);
                }
            }
        }

        let program = command.get_program();
        let cwd_path = command.get_current_dir();
        let search_path = env_map
            .get(OsStr::new("PATH"))
            .map_or_else(|| OsStr::new("/usr/bin:/bin"), |v| OsStr::from_bytes(v));
        let resolved_path = resolve_program(program, search_path, cwd_path)?;

        let resolved_program = os_to_cstring(resolved_path.as_os_str())?;
        let fallback_sh = CString::new("/bin/sh").expect("static path has no interior NUL");

        let raw_args: Vec<&OsStr> = command.get_args().collect();
        let mut argv_storage = Vec::with_capacity(raw_args.len() + 1);
        argv_storage.push(os_to_cstring(arg0.unwrap_or(program))?);
        for arg in &raw_args {
            argv_storage.push(os_to_cstring(arg)?);
        }

        let mut argv_ptrs = Vec::with_capacity(argv_storage.len() + 1);
        for arg in &argv_storage {
            argv_ptrs.push(arg.as_ptr());
        }
        argv_ptrs.push(std::ptr::null());

        let mut fallback_argv_ptrs = Vec::with_capacity(argv_storage.len() + 2);
        fallback_argv_ptrs.push(fallback_sh.as_ptr());
        fallback_argv_ptrs.push(resolved_program.as_ptr());
        for arg in argv_storage.iter().skip(1) {
            fallback_argv_ptrs.push(arg.as_ptr());
        }
        fallback_argv_ptrs.push(std::ptr::null());

        let mut envp_storage: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(env_map.len());
        for (key, value) in &env_map {
            let key_bytes = key.as_bytes();
            let val_bytes = value.as_slice();
            if key_bytes.contains(&0) || val_bytes.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "environment entry contains NUL",
                ));
            }
            let mut entry =
                Zeroizing::new(Vec::with_capacity(key_bytes.len() + val_bytes.len() + 2));
            entry.extend_from_slice(key_bytes);
            entry.push(b'=');
            entry.extend_from_slice(val_bytes);
            entry.push(0);
            envp_storage.push(entry);
        }
        let mut envp_ptrs = Vec::with_capacity(envp_storage.len() + 1);
        for entry in &envp_storage {
            envp_ptrs.push(entry.as_ptr().cast::<libc::c_char>());
        }
        envp_ptrs.push(std::ptr::null());

        let cwd = match cwd_path {
            Some(dir) => Some(os_to_cstring(dir.as_os_str())?),
            None => None,
        };

        let mut ignored_signals_mask = 0u32;
        for (bit, &sig) in PRESERVABLE_IGNORED_SIGNALS.iter().enumerate() {
            if signal_is_ignored(sig) {
                ignored_signals_mask |= 1u32 << bit;
            }
        }

        Ok(Self {
            resolved_program,
            fallback_sh,
            _argv_storage: argv_storage,
            argv_ptrs,
            fallback_argv_ptrs,
            _envp_storage: envp_storage,
            envp_ptrs,
            cwd,
            ignored_signals_mask,
        })
    }
}

fn os_to_cstring(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "argument contains interior NUL",
        )
    })
}

fn resolve_program(program: &OsStr, path_env: &OsStr, cwd: Option<&Path>) -> io::Result<PathBuf> {
    if program.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    if program.as_bytes().contains(&b'/') {
        return Ok(PathBuf::from(program));
    }
    let mut permission_denied = false;
    for dir in std::env::split_paths(path_env) {
        let candidate = if dir.as_os_str().is_empty() {
            match cwd {
                Some(base) => base.join(program),
                None => PathBuf::from(program),
            }
        } else if dir.is_relative() {
            match cwd {
                Some(base) => base.join(&dir).join(program),
                None => dir.join(program),
            }
        } else {
            dir.join(program)
        };
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let Ok(c_path) = CString::new(candidate.as_os_str().as_bytes()) {
            // SAFETY: `c_path` is NUL-terminated.
            if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } == 0 {
                // Convert relative candidates to absolute paths so `chdir(cwd)`
                // in the grandchild never doubles a relative `cwd` prefix.
                return if candidate.is_relative() {
                    std::path::absolute(&candidate)
                } else {
                    Ok(candidate)
                };
            }
            if io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
                permission_denied = true;
            }
        }
    }
    Err(io::Error::from_raw_os_error(if permission_denied {
        libc::EACCES
    } else {
        libc::ENOENT
    }))
}

fn signal_is_ignored(sig: libc::c_int) -> bool {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: Reading the current signal action into initialized storage.
    if unsafe { libc::sigaction(sig, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `sigaction` returned 0.
    unsafe { action.assume_init() }.sa_sigaction == libc::SIG_IGN
}

/// Stdio wiring for the grandchild spawned by the session-leader shim.
#[derive(Clone, Copy)]
pub(super) struct ShimStdio {
    /// If `true`, `dup2(slave_fd, 0)`.
    pub(super) stdin_to_slave: bool,
    /// When `!stdin_to_slave` and `>= 0`, `dup2(stdin_fd_override, 0)` (used
    /// for a read-only TTY reopen so `echo $SECRET >&0` fails with `EBADF`).
    pub(super) stdin_fd_override: RawFd,
    /// If `true`, `dup2(slave_fd, 1)`; otherwise `dup2(stdout_pipe_w, 1)`.
    pub(super) stdout_to_slave: bool,
    /// If `true`, `dup2(slave_fd, 2)`; otherwise `dup2(stderr_pipe_w, 2)`.
    pub(super) stderr_to_slave: bool,
    /// Optional pipe write end for stdout when `!stdout_to_slave`.
    pub(super) stdout_pipe_w: RawFd,
    /// Optional pipe write end for stderr when `!stderr_to_slave`.
    pub(super) stderr_pipe_w: RawFd,
    /// Whether the child starts as foreground of the inner PTY.
    pub(super) start_foreground: bool,
    /// Whether the shim acquires the inner PTY slave as its controlling terminal
    /// (`TIOCSCTTY`). Disabled for piped-output TTY-stdin runs (`| tee`, `| less`)
    /// so `/dev/tty` reads fail fast (`ENXIO`) rather than hanging or echoing
    /// passwords onto the outer terminal.
    pub(super) attach_ctty: bool,
}

/// Parent-side handle to the live session-leader shim process.
///
/// Closing `ctl_w` on drop signals the shim to send `SIGHUP + SIGCONT` to the
/// child process group if still running, and `Drop` reaps the shim pid so no
/// zombie process is ever leaked.
pub(super) struct ShimHandle {
    shim_pid: libc::pid_t,
    child_pid: libc::pid_t,
    ctl_w: Option<OwnedFd>,
    evt_r: OwnedFd,
    reaped: bool,
}

#[derive(Debug)]
pub(super) enum ShimEvent {
    Stopped(libc::c_int),
    Continued,
    Typeahead(Zeroizing<Vec<u8>>),
    Exited(libc::c_int),
    ShimError,
}

impl ShimHandle {
    /// Forks the session-leader shim, waits for the grandchild `execve` result,
    /// and returns the live handle.
    pub(super) fn spawn(
        spec: &ExecSpec,
        master_fd: RawFd,
        slave_fd: OwnedFd,
        stdio: ShimStdio,
        extra_parent_fds_to_close: &[RawFd],
        inherited_extra_fds_to_close: &[RawFd],
    ) -> io::Result<Self> {
        let (ctl_r, ctl_w) = open_pipe_cloexec()?;
        let (evt_r, evt_w) = open_pipe_cloexec()?;
        let (sigchld_r, sigchld_w) = open_pipe_cloexec()?;
        set_nonblocking(sigchld_r.as_raw_fd(), true)?;
        set_nonblocking(sigchld_w.as_raw_fd(), true)?;

        // Pre-allocate the exec-error pipe in the parent so the shim performs
        // only async-signal-safe syscalls after `fork()`.
        let (exec_err_r, exec_err_w) = open_pipe_cloexec()?;

        // SAFETY: The forked child immediately calls `shim_main`, which uses
        // exclusively POSIX async-signal-safe syscalls and never touches Rust
        // heap allocators, locks, or standard I/O before `_exit`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: Running in the newly forked single-threaded shim process.
            unsafe {
                shim_main(
                    spec,
                    master_fd,
                    slave_fd.as_raw_fd(),
                    ctl_r.as_raw_fd(),
                    ctl_w.as_raw_fd(),
                    evt_r.as_raw_fd(),
                    evt_w.as_raw_fd(),
                    sigchld_r.as_raw_fd(),
                    sigchld_w.as_raw_fd(),
                    exec_err_r.as_raw_fd(),
                    exec_err_w.as_raw_fd(),
                    stdio,
                    extra_parent_fds_to_close,
                    inherited_extra_fds_to_close,
                );
            }
        }

        // Parent closes all shim-owned ends immediately so EOF is observed on
        // exit and the slave PTY is held solely by the shim/child session.
        drop(slave_fd);
        drop(ctl_r);
        drop(evt_w);
        drop(sigchld_r);
        drop(sigchld_w);
        drop(exec_err_r);
        drop(exec_err_w);

        let mut handle = Self {
            shim_pid: pid,
            child_pid: -1,
            ctl_w: Some(ctl_w),
            evt_r,
            reaped: false,
        };

        // Read the initial startup event (`EVT_STARTED` or `EVT_EXEC_ERROR`).
        let (tag, val) = read_frame_blocking(handle.evt_r.as_raw_fd())?;
        match tag {
            EVT_STARTED => {
                handle.child_pid = val;
                Ok(handle)
            }
            EVT_EXEC_ERROR => {
                handle.reap();
                Err(io::Error::from_raw_os_error(val))
            }
            _ => {
                handle.reap();
                Err(io::Error::other(
                    "session-leader shim exited before starting child",
                ))
            }
        }
    }

    #[inline]
    pub(super) fn event_fd(&self) -> RawFd {
        self.evt_r.as_raw_fd()
    }

    #[inline]
    pub(super) fn child_pid(&self) -> libc::pid_t {
        self.child_pid
    }

    pub(super) fn send_cmd(&self, opcode: u8, arg: libc::c_int) {
        let Some(ctl_w) = &self.ctl_w else {
            return;
        };
        let frame = encode_frame(opcode, arg);
        // SAFETY: `ctl_w` is an open pipe fd; small 8-byte writes are atomic.
        let _ = unsafe { write_all_raw(ctl_w.as_raw_fd(), &frame) };
    }

    /// Reads the next event frame from `evt_r`. Returns `Ok(None)` on EOF.
    pub(super) fn read_event(&self) -> io::Result<Option<ShimEvent>> {
        let mut header = [0u8; 8];
        let mut read = 0usize;
        while read < header.len() {
            // SAFETY: `evt_r` is a valid open fd and `header` is writable.
            let n = unsafe {
                libc::read(
                    self.evt_r.as_raw_fd(),
                    header[read..].as_mut_ptr().cast(),
                    header.len() - read,
                )
            };
            if n == 0 {
                return Ok(None);
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            read += n as usize;
        }
        let tag = header[0];
        let val = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        match tag {
            EVT_STOPPED => Ok(Some(ShimEvent::Stopped(val))),
            EVT_CONTINUED => Ok(Some(ShimEvent::Continued)),
            EVT_EXITED => Ok(Some(ShimEvent::Exited(val))),
            EVT_SHIM_ERROR => Ok(Some(ShimEvent::ShimError)),
            EVT_TYPEAHEAD => {
                let len = usize::try_from(val).unwrap_or(0).min(MAX_TYPEAHEAD_BYTES);
                let mut payload = Zeroizing::new(vec![0u8; len]);
                let mut filled = 0usize;
                while filled < len {
                    // SAFETY: `evt_r` is valid and `payload` slice is in bounds.
                    let n = unsafe {
                        libc::read(
                            self.evt_r.as_raw_fd(),
                            payload[filled..].as_mut_ptr().cast(),
                            len - filled,
                        )
                    };
                    if n == 0 {
                        payload.truncate(filled);
                        break;
                    }
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    filled += n as usize;
                }
                Ok(Some(ShimEvent::Typeahead(payload)))
            }
            _ => Ok(Some(ShimEvent::ShimError)),
        }
    }

    pub(super) fn reap(&mut self) {
        if self.reaped {
            return;
        }
        // Dropping `ctl_w` notifies the shim to tear down if still alive.
        self.ctl_w = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut backoff = Duration::from_micros(50);
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: Reaping our own direct child pid.
            let waited = unsafe { libc::waitpid(self.shim_pid, &mut status, libc::WNOHANG) };
            if waited == self.shim_pid || (waited < 0 && raw_errno() == libc::ECHILD) {
                self.reaped = true;
                return;
            }
            if Instant::now() >= deadline {
                // SAFETY: Bounded escalation if the shim failed to exit.
                unsafe {
                    libc::kill(self.shim_pid, libc::SIGKILL);
                    loop {
                        let rc = libc::waitpid(self.shim_pid, &mut status, 0);
                        if rc >= 0 || raw_errno() != libc::EINTR {
                            break;
                        }
                    }
                }
                self.reaped = true;
                return;
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_millis(5));
        }
    }
}

impl Drop for ShimHandle {
    fn drop(&mut self) {
        self.reap();
    }
}

fn read_frame_blocking(fd: RawFd) -> io::Result<(u8, libc::c_int)> {
    let mut header = [0u8; 8];
    let mut read = 0usize;
    while read < header.len() {
        // SAFETY: `fd` is a valid open pipe read descriptor.
        let n = unsafe { libc::read(fd, header[read..].as_mut_ptr().cast(), header.len() - read) };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "shim closed event pipe before startup",
            ));
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        read += n as usize;
    }
    let tag = header[0];
    let val = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    Ok((tag, val))
}

#[inline]
const fn encode_frame(tag: u8, val: libc::c_int) -> [u8; 8] {
    let b = val.to_le_bytes();
    [tag, 0, 0, 0, b[0], b[1], b[2], b[3]]
}

#[inline]
pub(super) fn raw_errno() -> libc::c_int {
    // SAFETY: Reading the thread-local errno value.
    unsafe { *raw_errno_ptr() }
}

#[inline]
pub(super) fn set_raw_errno(value: libc::c_int) {
    // SAFETY: Writing the thread-local errno value (e.g. restoring inside a signal handler).
    unsafe {
        *raw_errno_ptr() = value;
    }
}

#[inline]
unsafe fn raw_errno_ptr() -> *mut libc::c_int {
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "ios"))]
    // SAFETY: `__error` returns the thread-local errno pointer.
    unsafe {
        libc::__error()
    }
    #[cfg(any(target_os = "netbsd", target_os = "openbsd", target_os = "android"))]
    // SAFETY: `__errno` returns the thread-local errno pointer.
    unsafe {
        libc::__errno()
    }
    #[cfg(any(target_os = "linux", target_os = "dragonfly"))]
    // SAFETY: `__errno_location` returns the thread-local errno pointer.
    unsafe {
        libc::__errno_location()
    }
}

/// Async-signal-safe write loop used inside the forked shim and parent.
unsafe fn write_all_raw(fd: RawFd, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        // SAFETY: Caller passes a valid open fd and initialized byte slice.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n > 0 {
            buf = &buf[n as usize..];
            continue;
        }
        if n < 0 && raw_errno() == libc::EINTR {
            continue;
        }
        return false;
    }
    true
}

unsafe fn set_sig_action(sig: libc::c_int, handler: libc::sighandler_t, flags: libc::c_int) {
    let mut act = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
    // SAFETY: Zeroed `sigaction` struct initialized with valid fields.
    unsafe {
        (*act.as_mut_ptr()).sa_sigaction = handler;
        libc::sigemptyset(&mut (*act.as_mut_ptr()).sa_mask);
        (*act.as_mut_ptr()).sa_flags = flags;
        libc::sigaction(sig, act.as_ptr(), std::ptr::null_mut());
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "async-signal-safe post-fork entry point passes raw pre-allocated descriptors without heap structs"
)]
unsafe fn shim_main(
    spec: &ExecSpec,
    master_fd: RawFd,
    slave_fd: RawFd,
    ctl_r: RawFd,
    ctl_w: RawFd,
    evt_r: RawFd,
    evt_w: RawFd,
    sigchld_r: RawFd,
    sigchld_w: RawFd,
    exec_err_r: RawFd,
    exec_err_w: RawFd,
    stdio: ShimStdio,
    extra_parent_fds_to_close: &[RawFd],
    inherited_extra_fds_to_close: &[RawFd],
) -> ! {
    // SAFETY: Everything in `shim_main` uses only POSIX async-signal-safe
    // syscalls and stack-allocated buffers; zero heap allocations or locks.
    unsafe {
        libc::close(master_fd);
        libc::close(ctl_w);
        libc::close(evt_r);
        for &fd in extra_parent_fds_to_close {
            if fd >= 0 {
                libc::close(fd);
            }
        }

        // Become session leader and optionally acquire the inner PTY as
        // controlling terminal.
        if libc::setsid() < 0 {
            let err = raw_errno();
            let frame = encode_frame(EVT_EXEC_ERROR, err);
            let _ = write_all_raw(evt_w, &frame);
            libc::_exit(127);
        }
        if stdio.attach_ctty {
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
            if libc::ioctl(slave_fd, tiocsctty, 0 as libc::c_int) < 0 {
                let err = raw_errno();
                let frame = encode_frame(EVT_EXEC_ERROR, err);
                let _ = write_all_raw(evt_w, &frame);
                libc::_exit(127);
            }
        }

        // Unblock all signals in the shim so `SIGCHLD` is always delivered.
        let mut empty_mask = std::mem::MaybeUninit::<libc::sigset_t>::zeroed();
        libc::sigemptyset(empty_mask.as_mut_ptr());
        libc::sigprocmask(libc::SIG_SETMASK, empty_mask.as_ptr(), std::ptr::null_mut());

        // Clear any inherited parent handlers (`SIGWINCH`, `SIGCONT`) before
        // ignoring job-control and hang-up signals in the shim itself.
        set_sig_action(libc::SIGWINCH, libc::SIG_DFL, 0);
        set_sig_action(libc::SIGCONT, libc::SIG_DFL, 0);
        set_sig_action(libc::SIGPIPE, libc::SIG_IGN, 0);
        for &sig in &PRESERVABLE_IGNORED_SIGNALS {
            set_sig_action(sig, libc::SIG_IGN, 0);
        }
        SHIM_SIGCHLD_WRITE_FD.store(sigchld_w, Ordering::Relaxed);
        set_sig_action(
            libc::SIGCHLD,
            shim_sigchld_handler as *const () as libc::sighandler_t,
            libc::SA_RESTART,
        );

        let child_pid = libc::fork();
        if child_pid < 0 {
            let err = raw_errno();
            let frame = encode_frame(EVT_EXEC_ERROR, err);
            let _ = write_all_raw(evt_w, &frame);
            libc::_exit(127);
        }
        if child_pid == 0 {
            // Grandchild: own process group, foreground PTY claim BEFORE execve
            // (while `SIGTTOU` is still ignored), restored signals, wired stdio.
            libc::setpgid(0, 0);
            if stdio.attach_ctty && stdio.start_foreground {
                let _ = libc::tcsetpgrp(slave_fd, libc::getpid());
            }

            for (bit, &sig) in PRESERVABLE_IGNORED_SIGNALS.iter().enumerate() {
                let handler = if (spec.ignored_signals_mask & (1u32 << bit)) != 0 {
                    libc::SIG_IGN
                } else {
                    libc::SIG_DFL
                };
                set_sig_action(sig, handler, 0);
            }
            // Always reset `SIGPIPE` to `SIG_DFL` (matching `std::process::Command`).
            for sig in [libc::SIGPIPE, libc::SIGCHLD, libc::SIGWINCH, libc::SIGCONT] {
                set_sig_action(sig, libc::SIG_DFL, 0);
            }
            libc::sigprocmask(libc::SIG_SETMASK, empty_mask.as_ptr(), std::ptr::null_mut());

            if stdio.stdin_to_slave {
                if libc::dup2(slave_fd, libc::STDIN_FILENO) < 0 {
                    let err = raw_errno().to_le_bytes();
                    let _ = write_all_raw(exec_err_w, &err);
                    libc::_exit(127);
                }
            } else if stdio.stdin_fd_override >= 0
                && libc::dup2(stdio.stdin_fd_override, libc::STDIN_FILENO) < 0
            {
                let err = raw_errno().to_le_bytes();
                let _ = write_all_raw(exec_err_w, &err);
                libc::_exit(127);
            }
            let out_src = if stdio.stdout_to_slave {
                slave_fd
            } else {
                stdio.stdout_pipe_w
            };
            if out_src >= 0 && libc::dup2(out_src, libc::STDOUT_FILENO) < 0 {
                let err = raw_errno().to_le_bytes();
                let _ = write_all_raw(exec_err_w, &err);
                libc::_exit(127);
            }
            let err_src = if stdio.stderr_to_slave {
                slave_fd
            } else {
                stdio.stderr_pipe_w
            };
            if err_src >= 0 && libc::dup2(err_src, libc::STDERR_FILENO) < 0 {
                let err = raw_errno().to_le_bytes();
                let _ = write_all_raw(exec_err_w, &err);
                libc::_exit(127);
            }

            libc::close(slave_fd);
            libc::close(ctl_r);
            libc::close(evt_w);
            libc::close(sigchld_r);
            libc::close(sigchld_w);
            libc::close(exec_err_r);
            if stdio.stdin_fd_override >= 0 {
                libc::close(stdio.stdin_fd_override);
            }
            if stdio.stdout_pipe_w >= 0 {
                libc::close(stdio.stdout_pipe_w);
            }
            if stdio.stderr_pipe_w >= 0 && stdio.stderr_pipe_w != stdio.stdout_pipe_w {
                libc::close(stdio.stderr_pipe_w);
            }
            for &fd in inherited_extra_fds_to_close {
                if fd >= 3 && fd != exec_err_w {
                    libc::close(fd);
                }
            }

            if let Some(cwd) = &spec.cwd
                && libc::chdir(cwd.as_ptr()) != 0
            {
                let err = raw_errno().to_le_bytes();
                let _ = write_all_raw(exec_err_w, &err);
                libc::close(exec_err_w);
                libc::_exit(127);
            }

            libc::execve(
                spec.resolved_program.as_ptr(),
                spec.argv_ptrs.as_ptr(),
                spec.envp_ptrs.as_ptr(),
            );
            if raw_errno() == libc::ENOEXEC {
                libc::execve(
                    spec.fallback_sh.as_ptr(),
                    spec.fallback_argv_ptrs.as_ptr(),
                    spec.envp_ptrs.as_ptr(),
                );
            }
            let err = raw_errno().to_le_bytes();
            let _ = write_all_raw(exec_err_w, &err);
            libc::close(exec_err_w);
            libc::_exit(127);
        }

        // Shim parent side: put child in its own pgrp and set foreground BEFORE
        // waiting on `execve` (race-free with grandchild's `setpgid` + `tcsetpgrp`).
        let shim_pid = libc::getpid();
        libc::setpgid(child_pid, child_pid);
        if stdio.attach_ctty {
            if stdio.start_foreground {
                libc::tcsetpgrp(slave_fd, child_pid);
            } else {
                libc::tcsetpgrp(slave_fd, shim_pid);
            }
        }

        libc::close(exec_err_w);
        if stdio.stdin_fd_override >= 0 {
            libc::close(stdio.stdin_fd_override);
        }
        if stdio.stdout_pipe_w >= 0 {
            libc::close(stdio.stdout_pipe_w);
        }
        if stdio.stderr_pipe_w >= 0 && stdio.stderr_pipe_w != stdio.stdout_pipe_w {
            libc::close(stdio.stderr_pipe_w);
        }

        // Wait for `execve` outcome (EOF on success, 4-byte errno on failure).
        let mut err_buf = [0u8; 4];
        let mut err_len = 0usize;
        while err_len < err_buf.len() {
            let n = libc::read(
                exec_err_r,
                err_buf[err_len..].as_mut_ptr().cast(),
                err_buf.len() - err_len,
            );
            if n == 0 {
                break;
            }
            if n < 0 {
                if raw_errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            err_len += n as usize;
        }
        libc::close(exec_err_r);
        if err_len == 4 {
            let err = i32::from_le_bytes(err_buf);
            let mut status: libc::c_int = 0;
            libc::waitpid(child_pid, &mut status, 0);
            let frame = encode_frame(EVT_EXEC_ERROR, err);
            let _ = write_all_raw(evt_w, &frame);
            libc::close(slave_fd);
            libc::_exit(127);
        }

        let mut saved_fg: libc::pid_t = child_pid;

        let started_frame = encode_frame(EVT_STARTED, child_pid);
        if !write_all_raw(evt_w, &started_frame) {
            libc::kill(-child_pid, libc::SIGHUP);
            libc::kill(-child_pid, libc::SIGCONT);
            libc::close(slave_fd);
            libc::_exit(0);
        }

        let mut ctl_buf = [0u8; 8];
        let mut ctl_len = 0usize;

        loop {
            match poll_child_status(child_pid, shim_pid, slave_fd, evt_w, &mut saved_fg) {
                ChildPoll::Running => {}
                ChildPoll::Exited(raw_exit_status) => {
                    if stdio.stdin_to_slave {
                        drain_and_send_typeahead(slave_fd, evt_w);
                    }
                    let exit_frame = encode_frame(EVT_EXITED, raw_exit_status);
                    let _ = write_all_raw(evt_w, &exit_frame);
                    libc::close(slave_fd);
                    libc::close(evt_w);
                    libc::close(ctl_r);
                    libc::_exit(0);
                }
                ChildPoll::Error => {
                    let err_frame = encode_frame(EVT_SHIM_ERROR, raw_errno());
                    let _ = write_all_raw(evt_w, &err_frame);
                    libc::close(slave_fd);
                    libc::close(evt_w);
                    libc::close(ctl_r);
                    libc::_exit(1);
                }
            }

            let mut pfds = [
                libc::pollfd {
                    fd: ctl_r,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: sigchld_r,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = libc::poll(pfds.as_mut_ptr(), 2, 1_000);
            if rc < 0 {
                if raw_errno() == libc::EINTR {
                    continue;
                }
                let err_frame = encode_frame(EVT_SHIM_ERROR, raw_errno());
                let _ = write_all_raw(evt_w, &err_frame);
                signal_child_and_fg(child_pid, shim_pid, slave_fd, saved_fg, libc::SIGHUP);
                signal_child_and_fg(child_pid, shim_pid, slave_fd, saved_fg, libc::SIGCONT);
                libc::close(slave_fd);
                libc::_exit(1);
            }

            if (pfds[1].revents & libc::POLLIN) != 0 {
                let mut drain = [0u8; 64];
                while libc::read(sigchld_r, drain.as_mut_ptr().cast(), drain.len()) > 0 {}
            }

            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let n = libc::read(
                    ctl_r,
                    ctl_buf[ctl_len..].as_mut_ptr().cast(),
                    ctl_buf.len() - ctl_len,
                );
                if n == 0 || (n < 0 && raw_errno() != libc::EINTR && raw_errno() != libc::EAGAIN) {
                    // Parent closed `ctl_w` or died: hang up the child group.
                    signal_child_and_fg(child_pid, shim_pid, slave_fd, saved_fg, libc::SIGHUP);
                    signal_child_and_fg(child_pid, shim_pid, slave_fd, saved_fg, libc::SIGCONT);
                    libc::close(slave_fd);
                    libc::_exit(0);
                }
                if n > 0 {
                    ctl_len += n as usize;
                    if ctl_len == ctl_buf.len() {
                        let opcode = ctl_buf[0];
                        let arg =
                            i32::from_le_bytes([ctl_buf[4], ctl_buf[5], ctl_buf[6], ctl_buf[7]]);
                        ctl_len = 0;
                        handle_shim_cmd(
                            opcode,
                            arg,
                            child_pid,
                            shim_pid,
                            slave_fd,
                            stdio.attach_ctty,
                            &mut saved_fg,
                        );
                    }
                }
            }
        }
    }
}

enum ChildPoll {
    Running,
    Exited(libc::c_int),
    Error,
}

unsafe fn poll_child_status(
    child_pid: libc::pid_t,
    shim_pid: libc::pid_t,
    slave_fd: RawFd,
    evt_w: RawFd,
    saved_fg: &mut libc::pid_t,
) -> ChildPoll {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid` with `WNOHANG | WUNTRACED | WCONTINUED` on our direct child.
        let waited = unsafe {
            libc::waitpid(
                child_pid,
                &mut status,
                libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED,
            )
        };
        if waited == 0 {
            return ChildPoll::Running;
        }
        if waited < 0 {
            return ChildPoll::Error;
        }
        if libc::WIFSTOPPED(status) {
            // SAFETY: `slave_fd` is our controlling terminal.
            let fg = unsafe { libc::tcgetpgrp(slave_fd) };
            if fg > 0 && fg != shim_pid {
                *saved_fg = fg;
            }
            let frame = encode_frame(EVT_STOPPED, libc::WSTOPSIG(status));
            // SAFETY: `evt_w` is an open pipe write fd.
            let _ = unsafe { write_all_raw(evt_w, &frame) };
        } else if libc::WIFCONTINUED(status) {
            let frame = encode_frame(EVT_CONTINUED, 0);
            // SAFETY: `evt_w` is an open pipe write fd.
            let _ = unsafe { write_all_raw(evt_w, &frame) };
        } else {
            return ChildPoll::Exited(status);
        }
    }
}

unsafe fn handle_shim_cmd(
    opcode: u8,
    arg: libc::c_int,
    child_pid: libc::pid_t,
    shim_pid: libc::pid_t,
    slave_fd: RawFd,
    attach_ctty: bool,
    saved_fg: &mut libc::pid_t,
) {
    // SAFETY: All calls are POSIX async-signal-safe syscalls on valid pids/fds.
    unsafe {
        match opcode {
            CMD_FOREGROUND => {
                let target = if attach_ctty && *saved_fg > 0 && *saved_fg != shim_pid {
                    *saved_fg
                } else {
                    child_pid
                };
                if attach_ctty {
                    libc::tcsetpgrp(slave_fd, target);
                }
                libc::kill(-target, libc::SIGCONT);
                if target != child_pid {
                    libc::kill(-child_pid, libc::SIGCONT);
                }
            }
            CMD_BACKGROUND => {
                if attach_ctty {
                    let fg = libc::tcgetpgrp(slave_fd);
                    if fg > 0 && fg != shim_pid {
                        *saved_fg = fg;
                    }
                    libc::tcsetpgrp(slave_fd, shim_pid);
                }
                if arg != 0 {
                    let target = if attach_ctty && *saved_fg > 0 && *saved_fg != shim_pid {
                        *saved_fg
                    } else {
                        child_pid
                    };
                    libc::kill(-target, libc::SIGCONT);
                    if target != child_pid {
                        libc::kill(-child_pid, libc::SIGCONT);
                    }
                }
            }
            CMD_SIGNAL_FG => {
                let target = if attach_ctty {
                    let fg = libc::tcgetpgrp(slave_fd);
                    if fg > 0 && fg != shim_pid {
                        fg
                    } else if *saved_fg > 0 && *saved_fg != shim_pid {
                        *saved_fg
                    } else {
                        child_pid
                    }
                } else {
                    child_pid
                };
                libc::kill(-target, arg);
                if arg == libc::SIGHUP {
                    libc::kill(-target, libc::SIGCONT);
                }
            }
            CMD_SIGNAL_GROUP => {
                signal_child_and_fg(child_pid, shim_pid, slave_fd, *saved_fg, arg);
                if arg == libc::SIGHUP {
                    signal_child_and_fg(child_pid, shim_pid, slave_fd, *saved_fg, libc::SIGCONT);
                }
            }
            CMD_TERMINATE_TREE => {
                signal_child_and_fg(child_pid, shim_pid, slave_fd, *saved_fg, arg);
                if arg != libc::SIGKILL {
                    signal_child_and_fg(child_pid, shim_pid, slave_fd, *saved_fg, libc::SIGCONT);
                }
            }
            _ => {}
        }
    }
}

unsafe fn signal_child_and_fg(
    child_pid: libc::pid_t,
    shim_pid: libc::pid_t,
    slave_fd: RawFd,
    saved_fg: libc::pid_t,
    sig: libc::c_int,
) {
    // SAFETY: Signaling the child's process group and any active foreground
    // descendant process group inside the inner PTY session.
    unsafe {
        libc::kill(-child_pid, sig);
        let fg = libc::tcgetpgrp(slave_fd);
        if fg > 0 && fg != shim_pid && fg != child_pid {
            libc::kill(-fg, sig);
        }
        if saved_fg > 0 && saved_fg != shim_pid && saved_fg != child_pid && saved_fg != fg {
            libc::kill(-saved_fg, sig);
        }
    }
}

/// Drains unread input buffered in the inner PTY slave while the shim is still
/// session leader (closing the session on macOS revokes/flushes the PTY).
/// Reclaims foreground process-group ownership and switches the slave to
/// non-canonical non-blocking mode so partial lines are recovered too.
unsafe fn drain_and_send_typeahead(slave_fd: RawFd, evt_w: RawFd) {
    // SAFETY: Stack-only buffer and async-signal-safe syscalls on `slave_fd`.
    unsafe {
        let _ = libc::tcsetpgrp(slave_fd, libc::getpid());
        let mut t = std::mem::MaybeUninit::<libc::termios>::zeroed();
        if libc::tcgetattr(slave_fd, t.as_mut_ptr()) == 0 {
            let mut raw = t.assume_init();
            raw.c_lflag &= !libc::ICANON;
            raw.c_cc[libc::VMIN] = 0;
            raw.c_cc[libc::VTIME] = 0;
            let _ = libc::tcsetattr(slave_fd, libc::TCSANOW, &raw);
        }
        let flags = libc::fcntl(slave_fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(slave_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let mut buf = [0u8; MAX_TYPEAHEAD_BYTES];
        let mut total = 0usize;
        while total < buf.len() {
            let n = libc::read(
                slave_fd,
                buf[total..].as_mut_ptr().cast(),
                buf.len() - total,
            );
            if n <= 0 {
                if n < 0 && raw_errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            total += n as usize;
        }
        if total > 0 {
            let header = encode_frame(EVT_TYPEAHEAD, total as libc::c_int);
            if write_all_raw(evt_w, &header) {
                let _ = write_all_raw(evt_w, &buf[..total]);
            }
        }
    }
}
