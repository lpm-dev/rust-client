//! The Sessions menu's control socket. One menu runs per LPM home: it holds
//! an exclusive lock for its lifetime and answers owner-only requests to
//! show itself or quit. Requests carry no commands, paths or process IDs.

use crate::private_dir::{effective_uid, ensure_private_directory};
use lpm_common::{LpmError, LpmRoot};
use serde::{Deserialize, Serialize};
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Bumped when a request or reply changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

const MAX_MESSAGE_BYTES: u64 = 4096;
/// How long either end waits on the other, and the longest any client
/// waits for a reply.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// `sockaddr_un` holds 104 bytes on macOS, including the final NUL.
const MAX_SOCKET_PATH_BYTES: usize = 100;

/// Where one LPM home's menu keeps its lock and socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuPaths {
    pub lock: PathBuf,
    pub socket: PathBuf,
}

impl MenuPaths {
    /// The paths for `root` on this computer. A socket path too long for
    /// `sockaddr_un` moves to an owner-only folder under `/tmp`, named for
    /// the user and keyed by the LPM home's identity.
    pub fn for_root(root: &LpmRoot) -> Self {
        Self::for_root_on(root, this_host())
    }

    /// The paths for `root` on the computer `host` names. Each computer
    /// that shares one LPM home keeps a menu of its own: a lock one takes
    /// on a network folder need not hold on another, and a socket answers
    /// only on the computer that bound it.
    fn for_root_on(root: &LpmRoot, host: Option<&str>) -> Self {
        use sha2::Digest as _;

        let name = host.map_or_else(
            || "menu".to_owned(),
            |host| {
                let digest = sha2::Sha256::digest(host.as_bytes());
                format!("menu-{}", hex::encode(&digest[..8]))
            },
        );
        // From the canonical home, so every spelling of one home, such as a
        // symlink, finds the same socket.
        let directory = root.identity().join("sessions");
        let socket = directory.join(format!("{name}.sock"));
        let socket = if socket.as_os_str().len() <= MAX_SOCKET_PATH_BYTES {
            socket
        } else {
            short_socket_path(root)
        };
        Self {
            lock: directory.join(format!("{name}.lock")),
            socket,
        }
    }
}

#[inline]
fn this_host() -> Option<&'static str> {
    lpm_runner::dev_session::host_marker()
}

fn short_socket_path(root: &LpmRoot) -> PathBuf {
    use sha2::Digest as _;

    let digest = sha2::Sha256::digest(root.identity().as_os_str().as_encoded_bytes());
    short_socket_directory().join(format!("lpm-sessions-{}.sock", hex::encode(&digest[..8])))
}

/// The user's own temporary folder, which only they can write to, so no
/// other user can claim the socket's path first; `/tmp/lpm-<uid>` when the
/// system names none or it is too long for a socket.
fn short_socket_directory() -> PathBuf {
    let mut buffer = [0u8; 1024];
    // SAFETY: the buffer and its length match; confstr writes at most that
    // many bytes, NUL included.
    let written = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if written > 0 && written <= buffer.len() {
        let directory = std::ffi::CStr::from_bytes_until_nul(&buffer)
            .ok()
            .map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes())));
        if let Some(directory) = directory
            && directory.as_os_str().len() + 40 <= MAX_SOCKET_PATH_BYTES
        {
            return directory;
        }
    }
    PathBuf::from(format!("/tmp/lpm-{}", effective_uid()))
}

/// A request to the running menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Report the menu's version without changing anything.
    Hello,
    /// Show the menu's popover.
    Reveal,
    /// Close the menu. Dev sessions keep running.
    Quit,
    /// Close the menu atomically only if no menubar-managed tunnels are live.
    QuitIfIdle,
    /// An operation a newer CLI sent.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    v: u32,
    op: Operation,
    /// When the client stops waiting for the reply, on [`monotonic_now`]'s
    /// clock in nanoseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_by_ns: Option<u64>,
    /// For a quit, the process of the menu it is meant for: another menu
    /// that took that one's place since stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    for_pid: Option<u32>,
}

/// A request as the menu acts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    pub operation: Operation,
    /// When the client stops waiting for the reply, on [`monotonic_now`]'s
    /// clock; `None` from a client that doesn't say.
    pub reply_by: Option<Duration>,
}

/// A time on a monotonic clock every process on this computer shares, which
/// on macOS keeps counting while the Mac sleeps.
pub fn monotonic_now() -> Option<Duration> {
    #[cfg(target_os = "macos")]
    let clock = libc::CLOCK_MONOTONIC_RAW;
    #[cfg(not(target_os = "macos"))]
    let clock = libc::CLOCK_MONOTONIC;
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    let status = unsafe { libc::clock_gettime(clock, &mut time) };
    (status == 0).then(|| {
        Duration::new(
            u64::try_from(time.tv_sec).unwrap_or(0),
            u32::try_from(time.tv_nsec).unwrap_or(0),
        )
    })
}

/// The menu's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub v: u32,
    pub ok: bool,
    /// The CLI version the menu runs.
    pub version: String,
    /// What tells two builds of one version apart, such as a nightly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Number of menubar-managed tunnels currently live in this menu process.
    /// `None` when the running menu predates tunnel-count reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tunnels: Option<u32>,
}

/// What the menu says about itself in every reply.
#[derive(Debug, Clone)]
pub struct MenuIdentity {
    pub version: String,
    pub build: Option<String>,
    pub active_tunnels: Option<std::sync::Arc<std::sync::atomic::AtomicU32>>,
}

impl MenuIdentity {
    /// Identity for a menu that reports its live managed tunnel count
    /// (initially zero, serialized explicitly so callers distinguish 0 from a
    /// legacy menu that omits the field).
    pub fn new(version: impl Into<String>, build: Option<String>) -> Self {
        Self {
            version: version.into(),
            build,
            active_tunnels: Some(std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0))),
        }
    }

    /// Identity for a simulated pre-tunnel-count menu that omits
    /// `active_tunnels` on the wire.
    #[cfg(test)]
    pub fn legacy(version: impl Into<String>, build: Option<String>) -> Self {
        Self {
            version: version.into(),
            build,
            active_tunnels: None,
        }
    }

    pub fn with_active_tunnels(
        mut self,
        active_tunnels: std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) -> Self {
        self.active_tunnels = Some(active_tunnels);
        self
    }

    fn active_tunnels_count(&self) -> Option<u32> {
        self.active_tunnels
            .as_ref()
            .map(|counter| counter.load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// The menu's end of the socket, holding its lifetime lock.
pub struct ControlServer {
    listener: UnixListener,
    socket: PathBuf,
    lock_path: PathBuf,
    /// The device and inode of the lock file this menu locked.
    lock_identity: (u64, u64),
    _lock: lpm_common::ExclusiveLockHandle,
}

impl ControlServer {
    /// Takes the lock and listens. `None` when another menu holds the lock.
    pub fn bind(paths: &MenuPaths) -> Result<Option<Self>, LpmError> {
        if let Some(directory) = paths.lock.parent() {
            ensure_private_directory(directory)?;
        }
        let Some(lock) = lpm_common::try_acquire_exclusive_lock(&paths.lock)? else {
            return Ok(None);
        };
        // Read before the menu reports itself ready: without it, the menu
        // could never tell its home was replaced.
        let lock_identity = lock.data_file_identity()?;
        if let Some(directory) = paths.socket.parent() {
            ensure_private_directory(directory)?;
        }
        // Holding the lock means no menu serves this socket: a file left at
        // the path is a crashed menu's.
        match std::fs::symlink_metadata(&paths.socket) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                std::fs::remove_file(&paths.socket)?;
            }
            Ok(_) => {
                return Err(LpmError::Io(std::io::Error::other(format!(
                    "{} is not a socket",
                    paths.socket.display()
                ))));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(LpmError::Io(error)),
        }
        let listener = UnixListener::bind(&paths.socket)?;
        std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(0o600))?;
        Ok(Some(Self {
            listener,
            socket: paths.socket.clone(),
            lock_path: paths.lock.clone(),
            lock_identity,
            _lock: lock,
        }))
    }

    /// Answers requests on a background thread, passing each valid one to
    /// `handle`, for as long as the returned value lives.
    pub fn serve(
        self,
        identity: MenuIdentity,
        handle: impl Fn(Asked) -> Result<(), String> + Send + Sync + 'static,
    ) -> std::io::Result<ServedControl> {
        let Self {
            listener,
            socket,
            lock_path,
            lock_identity,
            _lock: lock,
        } = self;
        let bound = socket_identity(&socket).ok_or_else(|| {
            std::io::Error::other(format!("{} is not a socket", socket.display()))
        })?;
        let accepting = AcceptLoop::start(listener, identity.clone(), std::sync::Arc::new(handle))?;
        Ok(ServedControl {
            socket,
            lock_path,
            lock_identity,
            state: std::sync::Mutex::new(Served { bound, accepting }),
            identity,
            _lock: lock,
        })
    }
}

type Handler = std::sync::Arc<dyn Fn(Asked) -> Result<(), String> + Send + Sync>;

/// A menu's control socket while it answers, with the lock that makes this
/// menu the only one for its LPM home.
pub struct ServedControl {
    socket: PathBuf,
    lock_path: PathBuf,
    lock_identity: (u64, u64),
    state: std::sync::Mutex<Served>,
    identity: MenuIdentity,
    _lock: lpm_common::ExclusiveLockHandle,
}

struct Served {
    /// The device and inode of the socket file this menu bound last.
    bound: (u64, u64),
    accepting: AcceptLoop,
}

/// What keeping the socket reachable found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reachability {
    /// The socket is this menu's and answers.
    Bound,
    /// It was gone or replaced, and is bound again.
    Rebound,
    /// The LPM home this menu locked was replaced: another menu may own the
    /// new one, so this one must not take its socket and should quit.
    Orphaned,
}

impl ServedControl {
    /// Binds the socket again when its file is gone or was replaced, as a
    /// cleanup of the temporary folder can remove it from a menu that runs
    /// for days; until then no command can reach the menu.
    pub fn keep_reachable(&self) -> std::io::Result<Reachability> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Before the socket: a socket moved to a short path outlives the
        // LPM home it was keyed by, and must not keep a menu that lost its
        // lock answering for the new home.
        // Only a lock file that is gone or another file now orphans the menu;
        // one that can't be looked at for now says neither.
        if file_identity(&self.lock_path)? != Some(self.lock_identity) {
            return Ok(Reachability::Orphaned);
        }
        if socket_identity(&self.socket) == Some(state.bound) {
            return Ok(Reachability::Bound);
        }
        // This menu still holds the home's lock, so no other one serves
        // this path.
        match std::fs::symlink_metadata(&self.socket) {
            Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(&self.socket)?,
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "{} is not a socket",
                    self.socket.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if let Some(directory) = self.socket.parent() {
            ensure_private_directory(directory).map_err(std::io::Error::other)?;
        }
        let listener = UnixListener::bind(&self.socket)?;
        std::fs::set_permissions(&self.socket, std::fs::Permissions::from_mode(0o600))?;
        let bound = socket_identity(&self.socket).ok_or_else(|| {
            std::io::Error::other(format!("{} is not a socket", self.socket.display()))
        })?;
        let handle = std::sync::Arc::clone(&state.accepting.handle);
        // Replacing the loop stops the old one and closes its listener.
        state.accepting = AcceptLoop::start(listener, self.identity.clone(), handle)?;
        state.bound = bound;
        Ok(Reachability::Rebound)
    }
}

impl Drop for ServedControl {
    fn drop(&mut self) {
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if socket_identity(&self.socket) == Some(state.bound) {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

/// A thread answering on one listener until its stop pipe is written to
/// or closed, when it closes the listener and ends.
struct AcceptLoop {
    stop: std::os::fd::OwnedFd,
    handle: Handler,
}

impl AcceptLoop {
    fn start(
        listener: UnixListener,
        identity: MenuIdentity,
        handle: Handler,
    ) -> std::io::Result<Self> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};

        let mut fds = [0; 2];
        // SAFETY: `fds` holds room for both descriptors pipe writes.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: pipe returned two new descriptors this function now owns.
        let (stopped, stop) = unsafe {
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        };
        for fd in [&stopped, &stop] {
            // SAFETY: setting close-on-exec on an owned descriptor.
            unsafe {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        listener.set_nonblocking(true)?;
        let answering = std::sync::Arc::clone(&handle);
        std::thread::Builder::new()
            .name("lpm-sessions-control".to_string())
            .spawn(move || accept_until_stopped(&listener, &stopped, &identity, &*answering))?;
        Ok(Self { stop, handle })
    }
}

impl Drop for AcceptLoop {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;

        // SAFETY: a one-byte write from a live local to the owned pipe; the
        // descriptor closing right after also wakes the loop.
        unsafe {
            libc::write(self.stop.as_raw_fd(), [1u8].as_ptr().cast(), 1);
        }
    }
}

fn accept_until_stopped(
    listener: &UnixListener,
    stopped: &std::os::fd::OwnedFd,
    identity: &MenuIdentity,
    handle: &(dyn Fn(Asked) -> Result<(), String> + Send + Sync),
) {
    use std::os::fd::AsRawFd as _;

    loop {
        let mut waiting = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stopped.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfd entries, waited on without a timeout.
        let ready = unsafe { libc::poll(waiting.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if waiting[1].revents != 0 {
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) = stream
                    .set_nonblocking(true)
                    .and_then(|()| answer(stream, identity, handle))
                {
                    tracing::debug!(%error, "rejected a Sessions control request");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                // Out of descriptors or the like: wait instead of spinning on
                // the same error.
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// The device and inode of the socket at `path`, if a socket is there.
fn socket_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.file_type().is_socket())
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

/// The device and inode of the file at `path`; `None` when no file is there,
/// as when a folder on its path was removed or replaced by a file.
fn file_identity(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt as _;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn answer(
    stream: UnixStream,
    identity: &MenuIdentity,
    handle: &(dyn Fn(Asked) -> Result<(), String> + Send + Sync),
) -> std::io::Result<()> {
    if peer_uid(&stream)? != effective_uid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "control request from another user",
        ));
    }
    let request = read_message::<Request>(&stream, Instant::now() + IO_TIMEOUT)?;
    let asked = |operation| Asked {
        operation,
        reply_by: request.reply_by_ns.map(Duration::from_nanos),
    };
    // Every version can ask who runs and ask it to quit, so an upgrade can
    // always replace an older menu. Anything else needs this version.
    let result = match request.op {
        // Acted on once the reply is written: the menu can exit as soon as
        // it acts, which would cut the reply off.
        Operation::Quit | Operation::QuitIfIdle
            if request.for_pid.is_some_and(|pid| pid != std::process::id()) =>
        {
            Err("this is another Sessions menu than the one asked to close".to_string())
        }
        Operation::Quit => Ok(()),
        // Checked atomically before writing the reply so a tunnel started
        // concurrently cannot be killed after the check passes.
        Operation::QuitIfIdle => handle(asked(Operation::QuitIfIdle)),
        Operation::Hello => handle(asked(request.op)),
        Operation::Unknown => Err("unsupported operation".to_string()),
        _ if request.v != PROTOCOL_VERSION => {
            Err(format!("unsupported protocol version {}", request.v))
        }
        operation => handle(asked(operation)),
    };
    let quits = matches!(request.op, Operation::Quit | Operation::QuitIfIdle) && result.is_ok();
    let written = write_message(
        &stream,
        &Reply {
            v: PROTOCOL_VERSION,
            ok: result.is_ok(),
            version: identity.version.clone(),
            build: identity.build.clone(),
            pid: std::process::id(),
            error: result.err(),
            active_tunnels: identity.active_tunnels_count(),
        },
        Instant::now() + IO_TIMEOUT,
    );
    if quits {
        drop(stream);
        let _ = handle(asked(Operation::Quit));
    }
    written
}

/// Sends `operation` to the menu for `paths`. `None` when no menu listens.
pub fn request(paths: &MenuPaths, operation: Operation) -> Result<Option<Reply>, LpmError> {
    request_within(paths, operation, None, IO_TIMEOUT)
}

/// Asks the menu for `paths` to quit; with `for_pid`, only the menu that
/// process runs. `None` when no menu listens.
pub fn request_quit(paths: &MenuPaths, for_pid: Option<u32>) -> Result<Option<Reply>, LpmError> {
    request_within(paths, Operation::Quit, for_pid, IO_TIMEOUT)
}

/// Asks the menu for `paths` to quit only if no menubar-managed tunnels are
/// live; with `for_pid`, only the menu that process runs.
pub fn request_quit_if_idle(
    paths: &MenuPaths,
    for_pid: Option<u32>,
) -> Result<Option<Reply>, LpmError> {
    request_within(paths, Operation::QuitIfIdle, for_pid, IO_TIMEOUT)
}

/// Asks who runs, waiting no longer than `wait` for the answer.
pub(crate) fn hello_within(paths: &MenuPaths, wait: Duration) -> Result<Option<Reply>, LpmError> {
    request_within(paths, Operation::Hello, None, wait)
}

fn request_within(
    paths: &MenuPaths,
    operation: Operation,
    for_pid: Option<u32>,
    wait: Duration,
) -> Result<Option<Reply>, LpmError> {
    let stream = match UnixStream::connect(&paths.socket) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(LpmError::Io(error)),
    };
    let deadline = Instant::now() + wait;
    let exchange = || -> std::io::Result<Reply> {
        if peer_uid(&stream)? != effective_uid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{} belongs to another user", paths.socket.display()),
            ));
        }
        stream.set_nonblocking(true)?;
        write_message(
            &stream,
            &Request {
                v: PROTOCOL_VERSION,
                op: operation,
                reply_by_ns: monotonic_now()
                    .and_then(|now| u64::try_from((now + wait).as_nanos()).ok()),
                for_pid,
            },
            deadline,
        )?;
        read_message::<Reply>(&stream, deadline)
    };
    exchange().map(Some).map_err(|error| match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            LpmError::Sessions(format!(
                "the Sessions menu is not answering: it did not reply within {} s",
                wait.as_secs_f32()
            ))
        }
        // However far the exchange got before the menu closed its end.
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::NotConnected => LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            HUNG_UP,
        )),
        _ => LpmError::Io(error),
    })
}

const HUNG_UP: &str = "the Sessions menu closed the connection without a reply";

/// Whether a request failed because the menu closed the connection before
/// it replied, as one that is exiting does.
pub fn hung_up(error: &LpmError) -> bool {
    matches!(error, LpmError::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
}

/// Writes one message line, all of it by `deadline`, to a non-blocking
/// `stream`. Each write waits in `poll`: macOS refuses to set a socket
/// timeout once the peer has closed its end.
fn write_message(
    mut stream: &UnixStream,
    message: &impl Serialize,
    deadline: Instant,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut rest = line.as_slice();
    while !rest.is_empty() {
        wait_ready(stream, libc::POLLOUT, deadline)?;
        match stream.write(rest) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = &rest[written..],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Reads one message line, all of it by `deadline`, from a non-blocking
/// `stream`: a timeout per read would let a peer that sends a byte at a
/// time hold the exchange, and the menu answers one at a time.
fn read_message<T: serde::de::DeserializeOwned>(
    mut stream: &UnixStream,
    deadline: Instant,
) -> std::io::Result<T> {
    const MAX_LINE: usize = MAX_MESSAGE_BYTES as usize;

    let mut line = Vec::with_capacity(256);
    let mut chunk = [0_u8; 512];
    while line.last() != Some(&b'\n') && line.len() < MAX_LINE {
        wait_ready(stream, libc::POLLIN, deadline)?;
        let room = chunk.len().min(MAX_LINE - line.len());
        let read = match stream.read(&mut chunk[..room]) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let read = &chunk[..read];
        match read.iter().position(|&byte| byte == b'\n') {
            Some(end) => line.extend_from_slice(&read[..=end]),
            None => line.extend_from_slice(read),
        }
    }
    if line.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the other end closed the control connection without a message",
        ));
    }
    if line.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message was empty, unterminated or too long",
        ));
    }
    serde_json::from_slice(&line)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))
}

/// Returns once `stream` is ready for `events`, or has an end or an error
/// to report, or a timeout at `deadline`.
fn wait_ready(
    stream: &UnixStream,
    events: libc::c_short,
    deadline: Instant,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    loop {
        let left = time_left(deadline)?;
        let mut waiting = libc::pollfd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        };
        let millis =
            libc::c_int::try_from(left.as_micros().div_ceil(1_000)).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd entry for a descriptor `stream` keeps
        // open during the call.
        match unsafe { libc::poll(&mut waiting, 1, millis) } {
            ready if ready > 0 => return Ok(()),
            0 => {}
            _ => {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// What is left until `deadline`, or a timeout once nothing is.
fn time_left(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd as _;

    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: the descriptor is a live Unix socket for the duration of the
    // call, and both out-pointers refer to writable locals.
    let status = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if status == 0 {
        Ok(uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(version: &str) -> MenuIdentity {
        MenuIdentity::new(version, Some("build-a".to_string()))
    }

    fn paths(temp: &Path) -> MenuPaths {
        MenuPaths {
            lock: temp.join("s").join("menu.lock"),
            socket: temp.join("s").join("menu.sock"),
        }
    }

    #[test]
    fn a_second_menu_cannot_take_the_lock_and_requests_reach_the_first() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let server = ControlServer::bind(&paths)
            .unwrap()
            .expect("first menu takes the lock");
        assert!(ControlServer::bind(&paths).unwrap().is_none());
        let (sender, received) = std::sync::mpsc::channel();
        let _served = server
            .serve(identity("9.9.9"), move |asked: Asked| {
                sender.send(asked.operation).unwrap();
                Ok(())
            })
            .unwrap();

        let reply = request(&paths, Operation::Reveal).unwrap().unwrap();

        assert!(reply.ok);
        assert_eq!(reply.version, "9.9.9");
        assert_eq!(reply.pid, std::process::id());
        assert_eq!(received.recv().unwrap(), Operation::Reveal);
        let mode = std::fs::metadata(&paths.socket)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_quit_is_answered_before_the_menu_acts_on_it() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let (replied, reply_seen) = std::sync::mpsc::channel::<()>();
        let reply_seen = std::sync::Mutex::new(reply_seen);
        let (acted, acted_seen) = std::sync::mpsc::channel::<bool>();
        let _served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), move |asked: Asked| {
                if asked.operation == Operation::Quit {
                    let answered_first = reply_seen
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(2))
                        .is_ok();
                    acted.send(answered_first).unwrap();
                }
                Ok(())
            })
            .unwrap();

        assert!(request(&paths, Operation::Quit).unwrap().unwrap().ok);
        replied.send(()).unwrap();

        assert!(
            acted_seen.recv().unwrap(),
            "the menu acted on Quit before its reply was written"
        );
    }

    #[test]
    fn no_menu_means_no_reply() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();

        assert_eq!(request(&paths(temp.path()), Operation::Quit).unwrap(), None);
    }

    #[test]
    fn a_quit_meant_for_another_menu_leaves_this_one_running() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let (sender, received) = std::sync::mpsc::channel();
        let _served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), move |asked: Asked| {
                sender.send(asked.operation).unwrap();
                Ok(())
            })
            .unwrap();
        let this = std::process::id();

        let elsewhere = request_quit(&paths, Some(this + 1)).unwrap().unwrap();

        assert!(
            !elsewhere.ok,
            "a menu closed on a quit meant for another one"
        );
        assert_eq!(elsewhere.pid, this);
        assert!(received.try_recv().is_err());
        assert!(request_quit(&paths, Some(this)).unwrap().unwrap().ok);
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)),
            Ok(Operation::Quit)
        );
    }

    #[test]
    fn a_menu_that_never_answers_is_reported_as_such() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        std::fs::create_dir_all(paths.socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        let held = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(500));
            drop(stream);
        });

        let asked = hello_within(&paths, Duration::from_millis(100));

        assert!(
            matches!(&asked, Err(LpmError::Sessions(message)) if message.contains("not answering")),
            "{asked:?}"
        );
        held.join().unwrap();
    }

    #[test]
    fn a_menu_that_hangs_up_before_it_replies_reads_as_hung_up() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        std::fs::create_dir_all(paths.socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hanging_up = {
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                listener.set_nonblocking(true).unwrap();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => drop(stream),
                        Err(_) => std::thread::sleep(Duration::from_micros(50)),
                    }
                }
            })
        };

        // An exiting menu can hang up at any point of the exchange.
        for _ in 0..300 {
            match request_quit(&paths, Some(1)) {
                Ok(None) => {}
                Ok(Some(reply)) => panic!("a menu that hung up replied: {reply:?}"),
                Err(error) => assert!(hung_up(&error), "{error:?}"),
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        hanging_up.join().unwrap();
    }

    #[test]
    fn a_menu_that_sends_its_reply_a_byte_at_a_time_is_given_up_on_in_time() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        std::fs::create_dir_all(paths.socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        let trickling = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(150));
                if stream.write_all(b" ").is_err() {
                    return;
                }
            }
        });
        let started = std::time::Instant::now();

        let asked = hello_within(&paths, Duration::from_millis(500));

        let took = started.elapsed();
        assert!(
            matches!(&asked, Err(LpmError::Sessions(message)) if message.contains("not answering")),
            "{asked:?}"
        );
        assert!(
            took < Duration::from_millis(1_500),
            "a reply sent a byte at a time held the client for {took:?}"
        );
        trickling.join().unwrap();
    }

    #[test]
    fn a_client_that_sends_its_request_a_byte_at_a_time_never_holds_up_the_next() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let _served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), |_| Ok(()))
            .unwrap();
        let socket = paths.socket.clone();
        let trickling = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(socket).unwrap();
            let started = std::time::Instant::now();
            while started.elapsed() < IO_TIMEOUT * 4 {
                std::thread::sleep(Duration::from_millis(250));
                if stream.write_all(b" ").is_err() {
                    return;
                }
            }
        });
        std::thread::sleep(Duration::from_millis(500));

        let asked = hello_within(&paths, IO_TIMEOUT * 2);

        assert!(
            asked
                .as_ref()
                .is_ok_and(|reply| reply.as_ref().is_some_and(|reply| reply.ok)),
            "{asked:?}"
        );
        trickling.join().unwrap();
    }

    #[test]
    fn a_menu_whose_socket_file_was_removed_binds_it_again() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), |_| Ok(()))
            .unwrap();
        assert_eq!(served.keep_reachable().unwrap(), Reachability::Bound);

        std::fs::remove_file(&paths.socket).unwrap();
        assert_eq!(request(&paths, Operation::Hello).unwrap(), None);
        assert_eq!(served.keep_reachable().unwrap(), Reachability::Rebound);

        assert!(request(&paths, Operation::Hello).unwrap().unwrap().ok);
        drop(served);
        assert!(!paths.socket.exists(), "the menu left its socket behind");
    }

    #[test]
    fn a_menu_whose_home_was_replaced_leaves_the_new_menu_s_socket_alone() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let first = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("first"), |_| Ok(()))
            .unwrap();
        std::fs::rename(temp.path().join("s"), temp.path().join("s.old")).unwrap();
        let second = ControlServer::bind(&paths)
            .unwrap()
            .expect("the replaced home's lock is free")
            .serve(identity("second"), |_| Ok(()))
            .unwrap();

        assert_eq!(first.keep_reachable().unwrap(), Reachability::Orphaned);

        let reply = request(&paths, Operation::Hello).unwrap().unwrap();
        assert_eq!(reply.version, "second", "the orphaned menu took the socket");
        drop(second);
    }

    #[test]
    fn a_request_says_when_its_client_stops_waiting_for_the_reply() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let (sender, received) = std::sync::mpsc::channel();
        let _served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), move |asked: Asked| {
                sender.send(asked.reply_by).unwrap();
                Ok(())
            })
            .unwrap();
        let before = monotonic_now().unwrap();

        assert!(request(&paths, Operation::Reveal).unwrap().unwrap().ok);

        let reply_by = received
            .recv()
            .unwrap()
            .expect("the request named no deadline");
        let after = monotonic_now().unwrap();
        assert!(
            reply_by > before + IO_TIMEOUT / 2,
            "{reply_by:?} from {before:?}"
        );
        assert!(
            reply_by <= after + IO_TIMEOUT,
            "{reply_by:?} from {after:?}"
        );
    }

    #[test]
    fn a_lock_that_cannot_be_looked_at_for_now_never_orphans_the_menu() {
        use std::os::unix::fs::PermissionsExt as _;

        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths {
            lock: temp.path().join("home").join("menu.lock"),
            socket: temp.path().join("short").join("menu.sock"),
        };
        let served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), |_| Ok(()))
            .unwrap();
        let home = temp.path().join("home");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o000)).unwrap();

        let reachability = served.keep_reachable();

        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            reachability.is_err(),
            "a lock that couldn't be looked at made the menu quit: {reachability:?}"
        );
        assert_eq!(served.keep_reachable().unwrap(), Reachability::Bound);
    }

    #[test]
    fn a_menu_whose_home_was_replaced_quits_even_when_its_short_socket_survives() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths {
            lock: temp.path().join("home").join("menu.lock"),
            socket: temp.path().join("short").join("menu.sock"),
        };
        let served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), |_| Ok(()))
            .unwrap();
        assert_eq!(served.keep_reachable().unwrap(), Reachability::Bound);

        std::fs::rename(temp.path().join("home"), temp.path().join("home.old")).unwrap();

        assert_eq!(served.keep_reachable().unwrap(), Reachability::Orphaned);
    }

    #[test]
    fn binding_again_stops_the_accept_loop_of_the_old_socket() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(identity("1"), |_| Ok(()))
            .unwrap();

        for _ in 0..5 {
            std::fs::remove_file(&paths.socket).unwrap();
            assert_eq!(served.keep_reachable().unwrap(), Reachability::Rebound);
        }

        let live = || std::sync::Arc::strong_count(&served.state.lock().unwrap().accepting.handle);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while live() > 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(live(), 2, "replaced accept loops kept running");
        assert!(request(&paths, Operation::Hello).unwrap().unwrap().ok);
    }

    #[test]
    fn a_crashed_menu_s_socket_is_replaced() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        ensure_private_directory(paths.socket.parent().unwrap()).unwrap();
        drop(UnixListener::bind(&paths.socket).unwrap());
        assert!(paths.socket.exists());

        let server = ControlServer::bind(&paths).unwrap().unwrap();
        let _served = server.serve(identity("1"), |_| Ok(())).unwrap();

        assert!(request(&paths, Operation::Hello).unwrap().unwrap().ok);
    }

    #[test]
    fn a_long_lpm_home_moves_the_socket_to_a_short_private_path() {
        let root = LpmRoot::from_dir(PathBuf::from("/tmp").join("x".repeat(120)));
        let paths = MenuPaths::for_root(&root);

        assert!(paths.socket.as_os_str().len() <= MAX_SOCKET_PATH_BYTES);
        assert!(paths.socket.starts_with(short_socket_directory()));
        assert!(
            !short_socket_directory().starts_with("/tmp/")
                || short_socket_directory().as_os_str()
                    == format!("/tmp/lpm-{}", effective_uid()).as_str(),
            "the socket left the user's own temporary folder for a shared one"
        );
        assert!(paths.lock.starts_with(root.identity()));
    }

    #[test]
    fn two_computers_sharing_one_lpm_home_each_keep_a_menu_of_their_own() {
        let root = LpmRoot::from_dir(PathBuf::from("/tmp/h"));
        let one = MenuPaths::for_root_on(&root, Some("macos:0123456789abcdef0123456789abcdef"));
        let other = MenuPaths::for_root_on(&root, Some("macos:fedcba9876543210fedcba9876543210"));

        assert_ne!(one.lock, other.lock);
        assert_ne!(one.socket, other.socket);
        assert_eq!(
            one,
            MenuPaths::for_root_on(&root, Some("macos:0123456789abcdef0123456789abcdef"))
        );
        assert_eq!(
            MenuPaths::for_root(&root),
            MenuPaths::for_root_on(&root, this_host())
        );
        let unnamed = MenuPaths::for_root_on(&root, None);
        assert_eq!(unnamed.lock.file_name().unwrap(), "menu.lock");
        assert_eq!(unnamed.socket.file_name().unwrap(), "menu.sock");
    }

    #[test]
    fn every_spelling_of_one_lpm_home_finds_the_same_menu() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let real = temp.path().join("x".repeat(90));
        std::fs::create_dir_all(&real).unwrap();
        let alias = temp.path().join("h");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let through_alias = MenuPaths::for_root(&LpmRoot::from_dir(alias));
        let direct = MenuPaths::for_root(&LpmRoot::from_dir(real));

        assert_eq!(through_alias, direct);
    }

    #[test]
    fn any_version_can_quit_the_menu_but_only_this_one_can_do_more() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let server = ControlServer::bind(&paths).unwrap().unwrap();
        let (sender, received) = std::sync::mpsc::channel();
        let _served = server
            .serve(identity("1"), move |asked: Asked| {
                sender.send(asked.operation).unwrap();
                Ok(())
            })
            .unwrap();
        let ask = |request: serde_json::Value| {
            let stream = UnixStream::connect(&paths.socket).unwrap();
            let deadline = Instant::now() + IO_TIMEOUT;
            write_message(&stream, &request, deadline).unwrap();
            read_message::<Reply>(&stream, deadline).unwrap()
        };

        let quit = ask(serde_json::json!({"v": 99, "op": "quit"}));
        let reveal = ask(serde_json::json!({"v": 99, "op": "reveal"}));
        let unknown = ask(serde_json::json!({"v": 1, "op": "restart_everything"}));

        assert!(quit.ok, "a newer CLI could not close this menu");
        assert_eq!(quit.build.as_deref(), Some("build-a"));
        assert_eq!(received.try_recv(), Ok(Operation::Quit));
        assert!(!reveal.ok);
        assert!(
            reveal
                .error
                .unwrap()
                .contains("unsupported protocol version")
        );
        assert!(!unknown.ok);
        assert_eq!(unknown.error.as_deref(), Some("unsupported operation"));
        assert!(
            received.try_recv().is_err(),
            "a refused request reached the handler"
        );
    }

    #[test]
    fn reply_explicitly_serializes_zero_active_tunnels_and_deserializes_legacy_reply_as_none() {
        let current = Reply {
            v: PROTOCOL_VERSION,
            ok: true,
            version: "0.92.0".to_string(),
            build: Some("build-b".to_string()),
            pid: 42,
            error: None,
            active_tunnels: Some(0),
        };
        let encoded = serde_json::to_string(&current).unwrap();
        assert!(
            encoded.contains(r#""active_tunnels":0"#),
            "zero active_tunnels must be serialized explicitly: {encoded}"
        );
        let decoded: Reply = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.active_tunnels, Some(0));

        // Raw 0.91.0 reply omits `active_tunnels`.
        let legacy_raw = r#"{"v":1,"ok":true,"version":"0.91.0","build":"old","pid":12}"#;
        let legacy: Reply = serde_json::from_str(legacy_raw).unwrap();
        assert_eq!(legacy.active_tunnels, None);
    }

    #[test]
    fn quit_if_idle_refuses_when_handler_rejects_and_quits_when_accepted() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = paths(temp.path());
        let allow_quit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let allow_for_handler = std::sync::Arc::clone(&allow_quit);
        let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let (tx, rx) = std::sync::mpsc::channel();
        let _served = ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                MenuIdentity::new("0.92.0", Some("b".to_string()))
                    .with_active_tunnels(std::sync::Arc::clone(&tunnels)),
                move |asked: Asked| {
                    let _ = tx.send(asked.operation);
                    if asked.operation == Operation::QuitIfIdle
                        && !allow_for_handler.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        return Err("active_tunnels".to_string());
                    }
                    Ok(())
                },
            )
            .unwrap();

        let refused = request_quit_if_idle(&paths, Some(std::process::id()))
            .unwrap()
            .unwrap();
        assert!(!refused.ok);
        assert_eq!(refused.active_tunnels, Some(1));
        assert_eq!(rx.try_recv(), Ok(Operation::QuitIfIdle));
        assert!(
            rx.try_recv().is_err(),
            "refused QuitIfIdle must not send Quit"
        );

        tunnels.store(0, std::sync::atomic::Ordering::Relaxed);
        allow_quit.store(true, std::sync::atomic::Ordering::Relaxed);
        let accepted = request_quit_if_idle(&paths, Some(std::process::id()))
            .unwrap()
            .unwrap();
        assert!(accepted.ok);
        assert_eq!(accepted.active_tunnels, Some(0));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)),
            Ok(Operation::QuitIfIdle)
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)), Ok(Operation::Quit));
    }
}
