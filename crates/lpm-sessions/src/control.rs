//! The Sessions menu's control socket. One menu runs per LPM home: it holds
//! an exclusive lock for its lifetime and answers owner-only requests to
//! show itself or quit. Requests carry no commands, paths or process IDs.

use crate::private_dir::{effective_uid, ensure_private_directory};
use lpm_common::{LpmError, LpmRoot};
use serde::{Deserialize, Serialize};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

/// Bumped when a request or reply changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

const MAX_MESSAGE_BYTES: u64 = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// `sockaddr_un` holds 104 bytes on macOS, including the final NUL.
const MAX_SOCKET_PATH_BYTES: usize = 100;

/// Where one LPM home's menu keeps its lock and socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuPaths {
    pub lock: PathBuf,
    pub socket: PathBuf,
}

impl MenuPaths {
    /// The paths for `root`. A socket path too long for `sockaddr_un` moves
    /// to an owner-only folder under `/tmp`, named for the user and keyed by
    /// the LPM home's identity.
    pub fn for_root(root: &LpmRoot) -> Self {
        // From the canonical home, so every spelling of one home, such as a
        // symlink, finds the same socket.
        let directory = root.identity().join("sessions");
        let socket = directory.join("menu.sock");
        let socket = if socket.as_os_str().len() <= MAX_SOCKET_PATH_BYTES {
            socket
        } else {
            short_socket_path(root)
        };
        Self {
            lock: directory.join("menu.lock"),
            socket,
        }
    }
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
    /// An operation a newer CLI sent.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    v: u32,
    op: Operation,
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
}

/// What the menu says about itself in every reply.
#[derive(Debug, Clone)]
pub struct MenuIdentity {
    pub version: String,
    pub build: Option<String>,
}

/// The menu's end of the socket, holding its lifetime lock.
pub struct ControlServer {
    listener: UnixListener,
    socket: PathBuf,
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
            _lock: lock,
        }))
    }

    /// Answers requests on a background thread, passing each valid one to
    /// `handle`. The server stops when the process exits.
    pub fn serve(
        self,
        identity: MenuIdentity,
        handle: impl Fn(Operation) -> Result<(), String> + Send + 'static,
    ) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name("lpm-sessions-control".to_string())
            .spawn(move || {
                let server = self;
                for stream in server.listener.incoming() {
                    let stream = match stream {
                        Ok(stream) => stream,
                        Err(_) => {
                            // Out of descriptors or the like: wait instead of
                            // spinning on the same error.
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    };
                    if let Err(error) = answer(stream, &identity, &handle) {
                        tracing::debug!(%error, "rejected a Sessions control request");
                    }
                }
            })
            .map(drop)
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn answer(
    stream: UnixStream,
    identity: &MenuIdentity,
    handle: &impl Fn(Operation) -> Result<(), String>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    if peer_uid(&stream)? != effective_uid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "control request from another user",
        ));
    }
    let request = read_message::<Request>(&stream)?;
    // Every version can ask who runs and ask it to quit, so an upgrade can
    // always replace an older menu. Anything else needs this version.
    let result = match request.op {
        Operation::Hello | Operation::Quit => handle(request.op),
        Operation::Unknown => Err("unsupported operation".to_string()),
        _ if request.v != PROTOCOL_VERSION => {
            Err(format!("unsupported protocol version {}", request.v))
        }
        operation => handle(operation),
    };
    write_message(
        &stream,
        &Reply {
            v: PROTOCOL_VERSION,
            ok: result.is_ok(),
            version: identity.version.clone(),
            build: identity.build.clone(),
            pid: std::process::id(),
            error: result.err(),
        },
    )
}

/// Sends `operation` to the menu for `paths`. `None` when no menu listens.
pub fn request(paths: &MenuPaths, operation: Operation) -> Result<Option<Reply>, LpmError> {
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
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    if peer_uid(&stream)? != effective_uid() {
        return Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} belongs to another user", paths.socket.display()),
        )));
    }
    write_message(
        &stream,
        &Request {
            v: PROTOCOL_VERSION,
            op: operation,
        },
    )?;
    Ok(Some(read_message::<Reply>(&stream)?))
}

fn write_message(mut stream: &UnixStream, message: &impl Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()
}

fn read_message<T: serde::de::DeserializeOwned>(stream: &UnixStream) -> std::io::Result<T> {
    let mut line = Vec::with_capacity(256);
    let read = BufReader::new(stream.take(MAX_MESSAGE_BYTES)).read_until(b'\n', &mut line)?;
    if read == 0 || line.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control message was empty, unterminated or too long",
        ));
    }
    serde_json::from_slice(&line)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))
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
    use std::path::Path;

    fn identity(version: &str) -> MenuIdentity {
        MenuIdentity {
            version: version.to_string(),
            build: Some("build-a".to_string()),
        }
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
        server
            .serve(identity("9.9.9"), move |operation| {
                sender.send(operation).unwrap();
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
    fn no_menu_means_no_reply() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();

        assert_eq!(request(&paths(temp.path()), Operation::Quit).unwrap(), None);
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
        server.serve(identity("1"), |_| Ok(())).unwrap();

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
        server
            .serve(identity("1"), move |operation| {
                sender.send(operation).unwrap();
                Ok(())
            })
            .unwrap();
        let ask = |request: serde_json::Value| {
            let stream = UnixStream::connect(&paths.socket).unwrap();
            write_message(&stream, &request).unwrap();
            read_message::<Reply>(&stream).unwrap()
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
}
