//! Starting the menu as a detached copy of the running executable, and the
//! one-line handshake that says whether its icon is in the menu bar.

use crate::control::{self, MenuPaths, Operation};
use lpm_common::{LpmError, LpmRoot};
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

/// The descriptor the menu reports its startup on.
pub(super) const READY_FD: libc::c_int = 3;
/// The private argument that starts the menu.
pub const MENU_ARGUMENT: &str = "internal-sessions-menu";
/// Set by the launcher, so a menu started any other way never writes to a
/// descriptor 3 it merely inherited.
const READY_FD_VARIABLE: &str = "LPM_SESSIONS_READY_FD";
/// Set by quiet launchers (`lpm sessions start`, `install.sh`, `self-update`)
/// so a concurrent start never reveals an already-running menu's popover.
const QUIET_START_VARIABLE: &str = "LPM_SESSIONS_QUIET_START";

pub(super) fn is_quiet_start() -> bool {
    std::env::var_os(QUIET_START_VARIABLE).is_some_and(|value| value == "1")
}

/// A first launch can wait on Gatekeeper and on AppKit loading.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a handover waits for a menu to say who it is: an exiting one
/// may stop answering.
const HANDOVER_HELLO_WAIT: Duration = Duration::from_millis(250);

/// What `lpm sessions` found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchOutcome {
    /// A new menu started and its icon is in the menu bar.
    Started,
    /// The menu was already running and showed its popover.
    Revealed,
}

/// What `lpm sessions start` (quiet background start) found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOutcome {
    /// A new menu started and its icon is in the menu bar.
    Started,
    /// This build's menu was already running; the popover was left closed.
    AlreadyRunning,
    /// Another build's menu was closed and replaced with this build.
    Restarted,
    /// Another build's menu is running with active managed tunnels, so it was
    /// left running.
    DeferredActiveTunnels(u32),
    /// Another build's menu predates tunnel-count reporting, so it was left
    /// running rather than risking active tunnels.
    DeferredUnknownTunnels,
}

/// What a post-upgrade handover (`lpm self-update`) found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandOverOutcome {
    /// No menu was running, so nothing was started.
    NotRunning,
    /// The running menu already runs the target executable.
    AlreadyCurrent,
    /// The older menu was closed and replaced with the target executable.
    Restarted,
    /// The running menu has active managed tunnels, so it was left running.
    DeferredActiveTunnels(u32),
    /// The running menu predates tunnel-count reporting, so it was left
    /// running rather than risking active tunnels.
    DeferredUnknownTunnels,
}

/// Shows the running menu for `root`, or starts one. A menu from another
/// CLI version is closed first, so an upgrade takes over; dev sessions are
/// not affected either way.
pub fn launch_or_reveal(root: &LpmRoot) -> Result<LaunchOutcome, LpmError> {
    show_or_start(&MenuPaths::for_root(root), || start(root, false))
}

/// Starts the menu for `root` without popping open the popover. If this
/// build's menu is already running, leaves it untouched. If another build's
/// menu is running with zero active managed tunnels, hands it over atomically
/// to this build; if it has active tunnels or cannot confirm zero tunnels,
/// leaves it running.
pub fn start_quiet(root: &LpmRoot) -> Result<StartOutcome, LpmError> {
    let executable = crate::resolve_live_executable(Some(root))?;
    start_quiet_with(&MenuPaths::for_root(root), || {
        start_executable(root, &executable, true)
    })
}

/// If a menu is currently running for `root` from a different build than
/// `new_executable` and confirms zero active managed tunnels, closes it
/// atomically and starts `new_executable`'s menu quietly. Does nothing if no
/// menu is running.
pub fn hand_over_if_running(
    root: &LpmRoot,
    new_executable: &std::path::Path,
) -> Result<HandOverOutcome, LpmError> {
    let new_exe = std::fs::canonicalize(new_executable)?;
    let target_build = super::build_identity_for_path(&new_exe);
    hand_over_if_running_with(&MenuPaths::for_root(root), target_build.as_deref(), || {
        start_executable(root, &new_exe, true)
    })
}

fn start_quiet_with(
    paths: &MenuPaths,
    mut start_fn: impl FnMut() -> Result<Shown, LpmError>,
) -> Result<StartOutcome, LpmError> {
    let mut handovers_left = HANDOVER_ATTEMPTS;
    let mut replaced_older = false;
    for _ in 0..=HANDOVER_ATTEMPTS {
        match control::request(paths, Operation::Hello) {
            Ok(Some(reply)) if compatible(&reply) => {
                return Ok(if replaced_older {
                    StartOutcome::Restarted
                } else {
                    StartOutcome::AlreadyRunning
                });
            }
            Ok(Some(reply)) => match reply.active_tunnels {
                None => return Ok(StartOutcome::DeferredUnknownTunnels),
                Some(0) => {
                    replaced_older = true;
                    match settle_quiet(paths, reply, &mut handovers_left, compatible)? {
                        QuietSettled::TargetRunning => return Ok(StartOutcome::Restarted),
                        QuietSettled::DeferredActiveTunnels(count) => {
                            return Ok(StartOutcome::DeferredActiveTunnels(count));
                        }
                        QuietSettled::DeferredUnknownTunnels => {
                            return Ok(StartOutcome::DeferredUnknownTunnels);
                        }
                        QuietSettled::NoneRunning => {}
                    }
                }
                Some(n) => return Ok(StartOutcome::DeferredActiveTunnels(n)),
            },
            Ok(None) => {}
            Err(error) if control::hung_up(&error) => {}
            Err(error) => return Err(error),
        }
        match start_fn()? {
            Shown::Ours(LaunchOutcome::Started) => {
                return Ok(if replaced_older {
                    StartOutcome::Restarted
                } else {
                    StartOutcome::Started
                });
            }
            Shown::Ours(LaunchOutcome::Revealed) => {
                return Ok(if replaced_older {
                    StartOutcome::Restarted
                } else {
                    StartOutcome::AlreadyRunning
                });
            }
            Shown::OtherBuild | Shown::Gone => {}
        }
    }
    Err(LpmError::Sessions(
        "the Sessions menu kept changing while it was being started; run `lpm sessions` again"
            .to_string(),
    ))
}

enum QuietSettled {
    NoneRunning,
    TargetRunning,
    DeferredActiveTunnels(u32),
    DeferredUnknownTunnels,
}

fn settle_quiet(
    paths: &MenuPaths,
    mut incumbent: control::Reply,
    handovers_left: &mut usize,
    is_target: impl Fn(&control::Reply) -> bool,
) -> Result<QuietSettled, LpmError> {
    loop {
        if is_target(&incumbent) {
            return Ok(QuietSettled::TargetRunning);
        }
        match incumbent.active_tunnels {
            None => return Ok(QuietSettled::DeferredUnknownTunnels),
            Some(0) => {}
            Some(n) => return Ok(QuietSettled::DeferredActiveTunnels(n)),
        }
        if *handovers_left == 0 {
            return Err(other_version_did_not_close());
        }
        *handovers_left -= 1;
        match close_matching(paths, Some(incumbent.pid), true, &is_target)? {
            Closing::NoneOpen | Closing::Closed => return Ok(QuietSettled::NoneRunning),
            Closing::Replaced => return Ok(QuietSettled::TargetRunning),
            Closing::Superseded(reply) => incumbent = reply,
            Closing::RefusedIdle(Some(n)) if n > 0 => {
                return Ok(QuietSettled::DeferredActiveTunnels(n));
            }
            Closing::RefusedIdle(_) => return Ok(QuietSettled::DeferredUnknownTunnels),
        }
    }
}

fn hand_over_if_running_with(
    paths: &MenuPaths,
    target_build: Option<&str>,
    mut start_fn: impl FnMut() -> Result<Shown, LpmError>,
) -> Result<HandOverOutcome, LpmError> {
    let is_target =
        |reply: &control::Reply| target_build.is_some() && reply.build.as_deref() == target_build;
    let mut handovers_left = HANDOVER_ATTEMPTS;
    let mut saw_running = false;
    for _ in 0..=HANDOVER_ATTEMPTS {
        let reply = match control::request(paths, Operation::Hello) {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                if !saw_running {
                    return Ok(HandOverOutcome::NotRunning);
                }
                match start_fn()? {
                    Shown::Ours(_) => return Ok(HandOverOutcome::Restarted),
                    Shown::OtherBuild | Shown::Gone => continue,
                }
            }
            Err(error) if control::hung_up(&error) => {
                if !saw_running {
                    return Ok(HandOverOutcome::NotRunning);
                }
                match start_fn()? {
                    Shown::Ours(_) => return Ok(HandOverOutcome::Restarted),
                    Shown::OtherBuild | Shown::Gone => continue,
                }
            }
            Err(error) => return Err(error),
        };
        saw_running = true;
        if is_target(&reply) {
            return Ok(HandOverOutcome::AlreadyCurrent);
        }
        match settle_quiet(paths, reply, &mut handovers_left, is_target)? {
            QuietSettled::TargetRunning => return Ok(HandOverOutcome::AlreadyCurrent),
            QuietSettled::DeferredActiveTunnels(count) => {
                return Ok(HandOverOutcome::DeferredActiveTunnels(count));
            }
            QuietSettled::DeferredUnknownTunnels => {
                return Ok(HandOverOutcome::DeferredUnknownTunnels);
            }
            QuietSettled::NoneRunning => match start_fn()? {
                Shown::Ours(_) => return Ok(HandOverOutcome::Restarted),
                Shown::OtherBuild | Shown::Gone => {}
            },
        }
    }
    Err(LpmError::Sessions(
        "the Sessions menu did not settle on the updated version".to_string(),
    ))
}

/// How many menus of other builds one launch hands over: the one that
/// answered, and one more that took its place meanwhile.
const HANDOVER_ATTEMPTS: usize = 2;

/// What showing or starting a menu found.
#[derive(Debug)]
enum Shown {
    /// This build's menu runs, started or shown.
    Ours(LaunchOutcome),
    /// A menu of another build answered: the command of a third build
    /// started its own since this one looked.
    OtherBuild,
    /// The menu closed while it was being shown.
    Gone,
}

/// Shows this build's menu for `paths`, or starts one with `start`. A menu
/// of another build can take the place of the one this launch handed over
/// at any step, as two different upgraded commands at once do; each one met
/// is handed over too, up to [`HANDOVER_ATTEMPTS`] in all.
fn show_or_start(
    paths: &MenuPaths,
    mut start: impl FnMut() -> Result<Shown, LpmError>,
) -> Result<LaunchOutcome, LpmError> {
    let mut handovers_left = HANDOVER_ATTEMPTS;
    for _ in 0..=HANDOVER_ATTEMPTS {
        let settled = match control::request(paths, Operation::Hello) {
            Ok(Some(reply)) => settle(paths, reply, &mut handovers_left)?,
            // A menu that hangs up is exiting; the one started next waits
            // for its lock.
            Ok(None) => Settled::NoneRunning,
            Err(error) if control::hung_up(&error) => Settled::NoneRunning,
            Err(error) => return Err(error),
        };
        let shown = match settled {
            Settled::ThisBuild => reveal(paths)?,
            Settled::NoneRunning => start()?,
        };
        if let Shown::Ours(outcome) = shown {
            return Ok(outcome);
        }
    }
    Err(LpmError::Sessions(
        "the Sessions menu kept changing while it was being opened; run `lpm sessions` again"
            .to_string(),
    ))
}

fn other_version_did_not_close() -> LpmError {
    LpmError::Sessions("the Sessions menu from another LPM version did not close".to_string())
}

/// What runs for the home once the menus of other builds are handed over.
#[derive(Debug)]
enum Settled {
    /// No menu runs, so this build starts one.
    NoneRunning,
    /// A menu of this build runs.
    ThisBuild,
}

/// Hands the menu that answered with `incumbent` over to this build, and a
/// menu of a third build that takes its place meanwhile too, while
/// `handovers_left` allows.
fn settle(
    paths: &MenuPaths,
    mut incumbent: control::Reply,
    handovers_left: &mut usize,
) -> Result<Settled, LpmError> {
    loop {
        if compatible(&incumbent) {
            return Ok(Settled::ThisBuild);
        }
        if *handovers_left == 0 {
            return Err(other_version_did_not_close());
        }
        *handovers_left -= 1;
        match hand_over(paths, incumbent.pid)? {
            HandOver::Closed => return Ok(Settled::NoneRunning),
            HandOver::Replaced => return Ok(Settled::ThisBuild),
            HandOver::Superseded(reply) => incumbent = reply,
        }
    }
}

/// Whether the menu that answered with `reply` runs this CLI's build.
pub(super) fn compatible(reply: &control::Reply) -> bool {
    reply.version == super::VERSION && reply.build.as_deref() == super::build_identity()
}

fn reveal(paths: &MenuPaths) -> Result<Shown, LpmError> {
    match control::request(paths, Operation::Reveal) {
        Ok(Some(reply)) if !compatible(&reply) => Ok(Shown::OtherBuild),
        Ok(Some(reply)) if reply.ok => Ok(Shown::Ours(LaunchOutcome::Revealed)),
        Ok(Some(reply)) => Err(LpmError::Sessions(format!(
            "the Sessions menu could not show itself: {}",
            reply.error.as_deref().unwrap_or("no reason given")
        ))),
        Ok(None) => Ok(Shown::Gone),
        Err(error) if control::hung_up(&error) => Ok(Shown::Gone),
        Err(error) => Err(error),
    }
}

/// Closes a menu from another version and waits until it released its
/// lock: it removes its socket while still exiting, so the socket alone
/// doesn't say it's gone. Another client may have replaced it meanwhile, as
/// two upgraded commands at once do; that menu stays.
fn hand_over(paths: &MenuPaths, incumbent: u32) -> Result<HandOver, LpmError> {
    match close_matching(paths, Some(incumbent), false, &compatible) {
        Ok(Closing::Replaced) => Ok(HandOver::Replaced),
        Ok(Closing::Superseded(reply)) => Ok(HandOver::Superseded(reply)),
        Ok(Closing::NoneOpen | Closing::Closed | Closing::RefusedIdle(_)) => Ok(HandOver::Closed),
        Err(LpmError::Sessions(_)) => Err(other_version_did_not_close()),
        Err(error) => Err(error),
    }
}

/// How handing an older menu over ended.
#[derive(Debug)]
enum HandOver {
    Closed,
    /// A menu of this build already took its place.
    Replaced,
    /// A menu of a third build took its place, and answered so.
    Superseded(control::Reply),
}

/// How closing a menu ended.
enum Closing {
    NoneOpen,
    Closed,
    /// A menu of the target build runs instead of the one meant.
    Replaced,
    /// A menu of another build runs instead of the one meant.
    Superseded(control::Reply),
    /// A conditional `QuitIfIdle` was refused (e.g. a tunnel started
    /// concurrently, or a legacy menu rejected the operation).
    RefusedIdle(Option<u32>),
}

/// Closes the menu for `root`, if one runs, and returns once it has let go
/// of its lock, so a menu started right after can take its place. Returns
/// whether one was open.
pub fn quit(root: &LpmRoot) -> Result<bool, LpmError> {
    Ok(!matches!(
        close_matching(&MenuPaths::for_root(root), None, false, &compatible)?,
        Closing::NoneOpen
    ))
}

/// Closes the menu, or with `only`, the menu that process runs.
fn close_matching(
    paths: &MenuPaths,
    only: Option<u32>,
    quit_if_idle: bool,
    is_target: &dyn Fn(&control::Reply) -> bool,
) -> Result<Closing, LpmError> {
    let response = if quit_if_idle {
        control::request_quit_if_idle(paths, only)
    } else {
        control::request_quit(paths, only)
    };
    match response {
        Ok(None) => return Ok(Closing::NoneOpen),
        Ok(Some(reply)) if !reply.ok && only.is_some_and(|pid| pid != reply.pid) => {
            return Ok(if is_target(&reply) {
                Closing::Replaced
            } else {
                Closing::Superseded(reply)
            });
        }
        Ok(Some(reply)) if !reply.ok && quit_if_idle => {
            return Ok(Closing::RefusedIdle(reply.active_tunnels));
        }
        Ok(Some(reply)) if !reply.ok => {
            return Err(LpmError::Sessions(format!(
                "the Sessions menu refused to close: {}",
                reply.error.as_deref().unwrap_or("no reason given")
            )));
        }
        Ok(Some(_)) => {}
        // A menu that exits on the request may hang up before it replies;
        // whether it let go of its lock tells.
        Err(error) if control::hung_up(&error) => {}
        Err(error) => return Err(error),
    }
    let deadline = Instant::now() + HANDOVER_TIMEOUT;
    while Instant::now() < deadline {
        if lpm_common::try_acquire_exclusive_lock(&paths.lock)?.is_some() {
            return Ok(Closing::Closed);
        }
        // Another client may have started its own menu in its place; check
        // `reply.pid != meant` first so a dying menu matching the caller's
        // build identity is never mistaken for a replacement.
        if let Some(meant) = only
            && let Some(reply) = control::hello_within(paths, HANDOVER_HELLO_WAIT)
                .ok()
                .flatten()
            && reply.pid != meant
        {
            if is_target(&reply) {
                return Ok(Closing::Replaced);
            }
            return Ok(Closing::Superseded(reply));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(LpmError::Sessions(
        "the Sessions menu did not close".to_string(),
    ))
}

fn start(root: &LpmRoot, quiet: bool) -> Result<Shown, LpmError> {
    // Through a symlink macOS doesn't treat the process as part of the app
    // bundle, so the menu runs from the executable's real path.
    let executable = std::env::current_exe()?.canonicalize()?;
    start_executable(root, &executable, quiet)
}

fn start_executable(
    root: &LpmRoot,
    executable: &std::path::Path,
    quiet: bool,
) -> Result<Shown, LpmError> {
    let executable = executable.canonicalize()?;
    let (reader, writer) = pipe()?;
    let mut command = std::process::Command::new(&executable);
    command
        .arg(MENU_ARGUMENT)
        .current_dir("/")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for name in [
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "__CF_USER_TEXT_ENCODING",
        "LPM_NO_UPDATE_CHECK",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LPM_HOME", root.root())
        .env(READY_FD_VARIABLE, READY_FD.to_string());
    if quiet {
        command.env(QUIET_START_VARIABLE, "1");
    }
    // Descriptors this process holds without close-on-exec, such as a task
    // runner's pipes, would otherwise stay open in a menu that runs for days.
    detach_with_handshake(
        &mut command,
        writer.as_raw_fd(),
        open_descriptors_from(READY_FD + 1),
    );
    let mut child = command.spawn().map_err(|error| {
        LpmError::Sessions(format!(
            "could not start the Sessions menu from {}: {error}",
            executable.display()
        ))
    })?;
    drop(writer);
    let answer = read_answer(reader, HANDSHAKE_TIMEOUT);
    match answer.as_deref() {
        Some("READY") => Ok(Shown::Ours(LaunchOutcome::Started)),
        Some("REVEALED") | Some("RUNNING") => {
            let _ = child.wait();
            Ok(Shown::Ours(LaunchOutcome::Revealed))
        }
        Some("OTHER") => {
            let _ = child.wait();
            Ok(Shown::OtherBuild)
        }
        Some(line) => {
            let _ = child.wait();
            let reason = line.strip_prefix("ERROR ").unwrap_or(line);
            Err(LpmError::Sessions(format!(
                "the Sessions menu could not start: {}",
                lpm_common::sanitize_server_text(reason, 200)
            )))
        }
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(LpmError::Sessions(
                "the Sessions menu did not confirm that it started".to_string(),
            ))
        }
    }
}

/// Starts the child in a session of its own with the handshake pipe's
/// `writer_fd` at [`READY_FD`], and closes the `inherited` descriptors it
/// would otherwise keep.
fn detach_with_handshake(
    command: &mut std::process::Command,
    writer_fd: libc::c_int,
    inherited: Vec<libc::c_int>,
) {
    use std::os::unix::process::CommandExt as _;

    // SAFETY: the closure runs in the forked child before exec and calls
    // only async-signal-safe functions: setsid, dup2, fcntl and close.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(writer_fd, READY_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for &descriptor in &inherited {
                // A number listed before the fork can have been closed and
                // reused since, for one of the close-on-exec pipes spawning
                // itself needs, such as the one reporting a failed exec:
                // those close on their own.
                let flags = libc::fcntl(descriptor, libc::F_GETFD);
                if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
                    libc::close(descriptor);
                }
            }
            Ok(())
        });
    }
}

/// The descriptors numbered `from` or higher that an exec would keep, listed
/// before the fork so the child only has to close them. Close-on-exec ones
/// close by themselves, and leaving them out keeps the listing's own
/// descriptor, whose number spawning may reuse, off the list.
fn open_descriptors_from(from: libc::c_int) -> Vec<libc::c_int> {
    let listed: Vec<libc::c_int> = std::fs::read_dir("/dev/fd")
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
                .filter(|descriptor| *descriptor >= from)
                .collect()
        })
        .unwrap_or_default();
    listed
        .into_iter()
        .filter(|descriptor| {
            // SAFETY: F_GETFD only reads the descriptor's flags.
            let flags = unsafe { libc::fcntl(*descriptor, libc::F_GETFD) };
            flags >= 0 && flags & libc::FD_CLOEXEC == 0
        })
        .collect()
}

/// A close-on-exec pipe whose ends are both numbered above [`READY_FD`]:
/// with stdin or stderr closed, `pipe` hands out 0 to 2, which the menu's
/// own stdio replaces in the child before the writer reaches fd 3.
fn pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` holds room for both descriptors pipe writes.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: pipe returned two new descriptors this function now owns.
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((above_ready_fd(reader)?, above_ready_fd(writer)?))
}

fn above_ready_fd(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC duplicates an owned descriptor to the lowest
    // free number above READY_FD and returns it, or fails.
    let raised = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, READY_FD + 1) };
    if raised < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor this function now owns; the
    // original closes when `fd` drops.
    Ok(unsafe { OwnedFd::from_raw_fd(raised) })
}

/// The first line the menu writes, or `None` when it wrote nothing before
/// closing the pipe or the deadline.
fn read_answer(reader: OwnedFd, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let mut file = std::fs::File::from(reader);
    let mut answer = Vec::with_capacity(64);
    let mut chunk = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let mut poll = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = libc::c_int::try_from(remaining.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one live pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if ready == 0 {
            return None;
        }
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                answer.extend_from_slice(&chunk[..read]);
                if answer.contains(&b'\n') || answer.len() > 1024 {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let line = answer.split(|byte| *byte == b'\n').next()?;
    let line = String::from_utf8_lossy(line).trim().to_owned();
    (!line.is_empty()).then_some(line)
}

/// The menu's end of the handshake: descriptor 3, when the launcher left a
/// pipe there.
pub(super) struct ReadySignal(Option<std::fs::File>);

impl ReadySignal {
    #[cfg(feature = "menu-preview")]
    pub(super) fn none() -> Self {
        Self(None)
    }

    pub(super) fn inherited() -> Self {
        let from_launcher = std::env::var_os(READY_FD_VARIABLE)
            .is_some_and(|value| value == READY_FD.to_string().as_str());
        if !from_launcher {
            return Self(None);
        }
        // SAFETY: fstat only reads the descriptor's type into a local.
        let is_pipe = unsafe {
            let mut stat = std::mem::zeroed::<libc::stat>();
            libc::fstat(READY_FD, &mut stat) == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFIFO
        };
        // SAFETY: the launcher handed descriptor 3 to this process for the
        // handshake, and nothing else in it uses that descriptor.
        Self(is_pipe.then(|| unsafe { std::fs::File::from_raw_fd(READY_FD) }))
    }

    fn send(&mut self, line: &str) {
        use std::io::Write as _;

        if let Some(mut file) = self.0.take() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.write_all(b"\n");
        }
    }

    pub(super) fn ready(&mut self) {
        self.send("READY");
    }

    pub(super) fn revealed(&mut self) {
        self.send("REVEALED");
    }

    pub(super) fn running(&mut self) {
        self.send("RUNNING");
    }

    /// The running menu that answered is another build's.
    pub(super) fn other_build(&mut self) {
        self.send("OTHER");
    }

    pub(super) fn failed(&mut self, reason: &str) {
        self.send(&format!("ERROR {}", reason.replace('\n', " ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn the_handshake_reads_the_first_line_or_nothing() {
        let (reader, writer) = pipe().unwrap();
        let mut writer = std::fs::File::from(writer);
        writer.write_all(b"READY\nignored").unwrap();
        drop(writer);
        assert_eq!(
            read_answer(reader, Duration::from_secs(1)).as_deref(),
            Some("READY")
        );

        let (reader, writer) = pipe().unwrap();
        drop(writer);
        assert_eq!(read_answer(reader, Duration::from_secs(1)), None);
    }

    #[test]
    fn the_launcher_closes_inherited_descriptors_but_leaves_close_on_exec_ones() {
        let (reader, writer) = pipe().unwrap();
        // SAFETY: clearing close-on-exec on a descriptor this test owns.
        unsafe {
            libc::fcntl(writer.as_raw_fd(), libc::F_SETFD, 0);
        }

        let listed = open_descriptors_from(READY_FD + 1);

        assert!(listed.contains(&writer.as_raw_fd()), "{listed:?}");
        assert!(!listed.contains(&reader.as_raw_fd()), "{listed:?}");
        assert!(listed.iter().all(|descriptor| *descriptor > READY_FD));
    }

    #[test]
    fn the_menu_process_holds_the_handshake_pipe_but_no_inherited_descriptor() {
        let (reader, writer) = pipe().unwrap();
        let (_held_reader, held_writer) = pipe().unwrap();
        // SAFETY: clearing close-on-exec on a descriptor this test owns.
        unsafe {
            libc::fcntl(held_writer.as_raw_fd(), libc::F_SETFD, 0);
        }
        let held = held_writer.as_raw_fd();
        let mut command = std::process::Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(format!(
                "if [ -e /dev/fd/{held} ]; then echo kept >&{READY_FD}; else echo closed >&{READY_FD}; fi"
            ))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        detach_with_handshake(
            &mut command,
            writer.as_raw_fd(),
            open_descriptors_from(READY_FD + 1),
        );
        let mut child = command.spawn().unwrap();
        drop(writer);

        assert_eq!(
            read_answer(reader, Duration::from_secs(5)).as_deref(),
            Some("closed")
        );
        child.wait().unwrap();
    }

    #[test]
    fn the_handshake_pipe_stays_above_the_descriptors_the_menu_s_stdio_takes() {
        // SAFETY: the child only closes descriptors, calls pipe and fcntl,
        // and exits; all async-signal-safe and allocation-free.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: closing this forked child's own stdin and stderr.
            unsafe {
                libc::close(0);
                libc::close(2);
            }
            let above = pipe().is_ok_and(|(reader, writer)| {
                reader.as_raw_fd() > READY_FD && writer.as_raw_fd() > READY_FD
            });
            // SAFETY: ending the forked child without running the parent's
            // exit handlers.
            unsafe { libc::_exit(if above { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waiting for the child this test forked.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);

        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "with stdin and stderr closed, the pipe took a descriptor the child's stdio replaces"
        );
    }

    #[test]
    fn quitting_returns_only_once_the_menu_let_go_of_its_lock() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let root = LpmRoot::from_dir(temp.path().join("h"));
        let paths = MenuPaths::for_root(&root);
        let (asked, quit_asked) = std::sync::mpsc::channel();
        let served = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("1", None),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();
        let menu = std::thread::spawn(move || {
            assert_eq!(quit_asked.recv().unwrap(), Operation::Quit);
            std::thread::sleep(Duration::from_millis(300));
            drop(served);
        });

        assert!(quit(&root).unwrap());

        assert!(
            lpm_common::try_acquire_exclusive_lock(&paths.lock)
                .unwrap()
                .is_some(),
            "quit returned while the menu still held its lock"
        );
        menu.join().unwrap();
        assert!(!quit(&root).unwrap(), "a closed menu still answered");
    }

    #[test]
    fn a_handover_that_finds_a_compatible_menu_already_running_leaves_it_be() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let root = LpmRoot::from_dir(temp.path().join("h"));
        let paths = MenuPaths::for_root(&root);
        let (asked, quit_asked) = std::sync::mpsc::channel();
        // Another client's upgrade already replaced the old menu.
        let _replacement = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new(
                    super::super::VERSION,
                    super::super::build_identity().map(str::to_owned),
                ),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();
        let old_menu = std::process::id() + 1;

        let handed = hand_over(&paths, old_menu);

        assert!(
            matches!(handed, Ok(HandOver::Replaced)),
            "{handed:?}: the replacement was closed or waited on"
        );
        assert!(
            quit_asked.try_recv().is_err(),
            "the replacement was asked to quit"
        );
    }

    /// A menu of another build that closes once it is asked to quit.
    fn other_build_menu(paths: &MenuPaths, version: &str) -> std::thread::JoinHandle<()> {
        let (quit, quit_asked) = std::sync::mpsc::channel();
        let served = control::ControlServer::bind(paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new(version, None),
                move |request: control::Asked| {
                    if request.operation == Operation::Quit {
                        let _ = quit.send(());
                    }
                    Ok(())
                },
            )
            .unwrap();
        std::thread::spawn(move || {
            let _ = quit_asked.recv_timeout(Duration::from_secs(10));
            drop(served);
        })
    }

    /// A menu that is exiting: it holds the lock and hangs up on every
    /// request until `closes_after`, then lets go of the lock.
    fn exiting_menu(paths: &MenuPaths, closes_after: Duration) -> std::thread::JoinHandle<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = paths.socket.parent().unwrap();
        std::fs::create_dir_all(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = lpm_common::try_acquire_exclusive_lock(&paths.lock)
            .unwrap()
            .unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let socket = paths.socket.clone();
        std::thread::spawn(move || {
            let until = Instant::now() + closes_after;
            while Instant::now() < until {
                match listener.accept() {
                    Ok((stream, _)) => drop(stream),
                    Err(_) => std::thread::sleep(Duration::from_millis(1)),
                }
            }
            drop(listener);
            let _ = std::fs::remove_file(socket);
            drop(lock);
        })
    }

    #[test]
    fn a_menu_that_hangs_up_on_the_first_hello_is_waited_out_by_a_start() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let exiting = exiting_menu(&paths, Duration::from_millis(300));
        let mut starts = 0;

        let shown = show_or_start(&paths, || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        });

        assert!(matches!(shown, Ok(LaunchOutcome::Started)), "{shown:?}");
        assert_eq!(starts, 1);
        exiting.join().unwrap();
    }

    #[test]
    fn a_starting_menu_waits_out_one_that_hangs_up_while_it_exits() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let exiting = exiting_menu(&paths, Duration::from_millis(300));

        let taken = super::super::take_over_or_reveal(&paths, false);

        assert!(
            matches!(taken, Ok(super::super::TakeOver::Serving(_))),
            "a menu that hung up while exiting failed the start: {:?}",
            taken.as_ref().err()
        );
        exiting.join().unwrap();
    }

    #[test]
    fn a_reveal_answered_by_another_build_s_menu_is_not_this_build_s() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let _third = other_build_menu(&paths, "0.0.2-third");

        assert!(matches!(reveal(&paths), Ok(Shown::OtherBuild)));
        assert!(
            matches!(
                super::super::take_over_or_reveal(&paths, false),
                Ok(super::super::TakeOver::OtherBuild)
            ),
            "a menu starting up took another build's menu for its own"
        );
    }

    #[test]
    fn a_third_build_s_menu_that_wins_the_start_is_handed_over_too() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let old = other_build_menu(&paths, "0.0.1-old");
        let mut third = None;
        let mut starts = 0;

        let shown = show_or_start(&paths, || {
            starts += 1;
            if starts == 1 {
                // Another build's command started its menu first.
                third = Some(other_build_menu(&paths, "0.0.2-third"));
                return Ok(Shown::OtherBuild);
            }
            Ok(Shown::Ours(LaunchOutcome::Started))
        });

        assert!(
            matches!(shown, Ok(LaunchOutcome::Started)),
            "{shown:?}: the third build's menu was left running"
        );
        assert_eq!(starts, 2);
        old.join().unwrap();
        third.unwrap().join().unwrap();
    }

    #[test]
    fn a_menu_of_a_third_build_that_took_the_old_one_s_place_is_handed_over_too() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let root = LpmRoot::from_dir(temp.path().join("h"));
        let paths = MenuPaths::for_root(&root);
        let (quit, quit_asked) = std::sync::mpsc::channel();
        // Another build's command closed the old menu and started its own.
        let third = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("0.0.2-third", None),
                move |request: control::Asked| {
                    if request.operation == Operation::Quit {
                        let _ = quit.send(());
                    }
                    Ok(())
                },
            )
            .unwrap();
        let closing = std::thread::spawn(move || {
            quit_asked.recv().unwrap();
            drop(third);
        });
        let old_menu = control::Reply {
            v: control::PROTOCOL_VERSION,
            ok: true,
            version: "0.0.1-old".to_string(),
            build: None,
            pid: std::process::id() + 1,
            error: None,
            active_tunnels: Some(0),
        };

        let mut handovers_left = HANDOVER_ATTEMPTS;
        let settled = settle(&paths, old_menu, &mut handovers_left);

        assert!(
            matches!(settled, Ok(Settled::NoneRunning)),
            "{settled:?}: the third build's menu was not handed over"
        );
        closing.join().unwrap();
    }

    #[test]
    fn a_menu_started_in_place_of_the_closing_one_is_left_running() {
        use std::io::{BufRead as _, Write as _};
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let root = LpmRoot::from_dir(temp.path().join("h"));
        let paths = MenuPaths::for_root(&root);
        let directory = paths.socket.parent().unwrap();
        std::fs::create_dir_all(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let old_menu = std::process::id() + 1;
        let lock = lpm_common::try_acquire_exclusive_lock(&paths.lock)
            .unwrap()
            .unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        let (asked, replacement_asked) = std::sync::mpsc::channel();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let menus = {
            let paths = paths.clone();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = String::new();
                std::io::BufReader::new(&stream)
                    .read_line(&mut request)
                    .unwrap();
                // Another client's upgrade starts this build's menu as soon
                // as the old one lets go, before this one looks.
                drop((listener, lock));
                let _replacement = control::ControlServer::bind(&paths)
                    .unwrap()
                    .unwrap()
                    .serve(
                        control::MenuIdentity::new(
                            super::super::VERSION,
                            super::super::build_identity().map(str::to_owned),
                        ),
                        move |request: control::Asked| {
                            let _ = asked.send(request.operation);
                            Ok(())
                        },
                    )
                    .unwrap();
                writeln!(
                    stream,
                    r#"{{"v":1,"ok":true,"version":"0.0.1","build":null,"pid":{old_menu},"error":null}}"#
                )
                .unwrap();
                drop(stream);
                let _ = stopped.recv();
            })
        };

        let handed = hand_over(&paths, old_menu);

        assert!(
            matches!(handed, Ok(HandOver::Replaced)),
            "{handed:?}: the menu that took the old one's place was not recognized"
        );
        assert!(
            !replacement_asked
                .try_iter()
                .any(|operation| operation == Operation::Quit),
            "the menu that took the old one's place was asked to quit"
        );
        drop(stop);
        menus.join().unwrap();
    }

    #[test]
    fn a_menu_that_exits_on_quit_before_replying_counts_as_closed() {
        use std::io::BufRead as _;
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let root = LpmRoot::from_dir(temp.path().join("h"));
        let paths = MenuPaths::for_root(&root);
        let directory = paths.socket.parent().unwrap();
        std::fs::create_dir_all(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = lpm_common::try_acquire_exclusive_lock(&paths.lock)
            .unwrap()
            .unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
        let menu = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut request)
                .unwrap();
            drop((stream, listener, lock));
        });

        assert!(quit(&root).unwrap());
        menu.join().unwrap();
    }

    #[test]
    fn a_silent_menu_times_out_instead_of_hanging() {
        let (reader, _writer) = pipe().unwrap();
        let started = Instant::now();

        assert_eq!(read_answer(reader, Duration::from_millis(200)), None);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn start_quiet_leaves_compatible_running_menu_unrevealed() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new(
                    super::super::VERSION,
                    super::super::build_identity().map(str::to_owned),
                ),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let outcome = start_quiet_with(&paths, || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, StartOutcome::AlreadyRunning);
        assert_eq!(starts, 0);
        assert!(!ops.try_iter().any(|op| op == Operation::Reveal));
    }

    #[test]
    fn start_quiet_defers_handover_when_other_build_has_active_tunnels() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2));
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("0.0.1-old", None).with_active_tunnels(tunnels),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let outcome = start_quiet_with(&paths, || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, StartOutcome::DeferredActiveTunnels(2));
        assert_eq!(starts, 0);
        assert!(!ops.try_iter().any(|op| op == Operation::Quit));
    }

    #[test]
    fn start_quiet_hands_over_other_build_without_active_tunnels() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let old = other_build_menu(&paths, "0.0.1-old");

        let mut starts = 0;
        let outcome = start_quiet_with(&paths, || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, StartOutcome::Restarted);
        assert_eq!(starts, 1);
        old.join().unwrap();
    }

    #[test]
    fn hand_over_if_running_does_not_start_when_no_menu_is_running() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let mut starts = 0;

        let outcome = hand_over_if_running_with(&paths, Some("new-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::NotRunning);
        assert_eq!(starts, 0);
    }

    #[test]
    fn hand_over_if_running_skips_restart_when_build_is_already_current() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("0.92.0", Some("same-build".to_string())),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let outcome = hand_over_if_running_with(&paths, Some("same-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::AlreadyCurrent);
        assert_eq!(starts, 0);
        assert!(!ops.try_iter().any(|op| op == Operation::Quit));
    }

    #[test]
    fn hand_over_if_running_defers_when_running_menu_has_active_tunnels() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1));
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("0.91.0", Some("old-build".to_string()))
                    .with_active_tunnels(tunnels),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let outcome = hand_over_if_running_with(&paths, Some("new-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::DeferredActiveTunnels(1));
        assert_eq!(starts, 0);
        assert!(!ops.try_iter().any(|op| op == Operation::Quit));
    }

    #[test]
    fn hand_over_if_running_replaces_stale_menu_without_active_tunnels() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let old = other_build_menu(&paths, "0.91.0");
        let mut starts = 0;

        let outcome = hand_over_if_running_with(&paths, Some("new-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::Restarted);
        assert_eq!(starts, 1);
        old.join().unwrap();
    }

    #[test]
    fn quiet_take_over_checks_hello_instead_of_revealing_running_menu() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new(
                    super::super::VERSION,
                    super::super::build_identity().map(str::to_owned),
                ),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let taken = super::super::take_over_or_reveal(&paths, true);
        assert!(matches!(taken, Ok(super::super::TakeOver::AlreadyRunning)));
        assert!(!ops.try_iter().any(|op| op == Operation::Reveal));
    }

    #[test]
    fn start_quiet_and_hand_over_defer_when_legacy_menu_omits_active_tunnels() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (asked, ops) = std::sync::mpsc::channel();
        let _legacy = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::legacy("0.91.0", Some("legacy-build".to_string())),
                move |request: control::Asked| {
                    let _ = asked.send(request.operation);
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let quiet = start_quiet_with(&paths, || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();
        assert_eq!(quiet, StartOutcome::DeferredUnknownTunnels);

        let handed = hand_over_if_running_with(&paths, Some("new-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();
        assert_eq!(handed, HandOverOutcome::DeferredUnknownTunnels);
        assert_eq!(starts, 0);
        assert!(
            !ops.try_iter()
                .any(|op| matches!(op, Operation::Quit | Operation::QuitIfIdle))
        );
    }

    #[test]
    fn hand_over_if_running_waits_for_dying_menu_matching_caller_build_identity() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let (quit, quit_asked) = std::sync::mpsc::channel();
        // Simulate self-update running from the OLD binary while the old menu
        // (same build identity as caller!) takes 150ms to exit after QuitIfIdle.
        let served = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new(
                    super::super::VERSION,
                    super::super::build_identity().map(str::to_owned),
                ),
                move |request: control::Asked| {
                    if request.operation == Operation::Quit {
                        let _ = quit.send(());
                    }
                    Ok(())
                },
            )
            .unwrap();
        let old_menu = std::thread::spawn(move || {
            quit_asked.recv_timeout(Duration::from_secs(5)).unwrap();
            std::thread::sleep(Duration::from_millis(150));
            drop(served);
        });

        let mut starts = 0;
        let outcome = hand_over_if_running_with(&paths, Some("newly-installed-build"), || {
            // Lock must already be free when start_fn runs.
            assert!(
                lpm_common::try_acquire_exclusive_lock(&paths.lock)
                    .unwrap()
                    .is_some(),
                "start_fn ran while the dying old menu still held its lock"
            );
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::Restarted);
        assert_eq!(starts, 1);
        old_menu.join().unwrap();
    }

    #[test]
    fn hand_over_if_running_defers_when_quit_if_idle_detects_concurrent_tunnel() {
        let temp = tempfile::Builder::new()
            .prefix("lpm")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = MenuPaths::for_root(&LpmRoot::from_dir(temp.path().join("h")));
        let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let tunnels_for_handler = std::sync::Arc::clone(&tunnels);
        let _menu = control::ControlServer::bind(&paths)
            .unwrap()
            .unwrap()
            .serve(
                control::MenuIdentity::new("0.91.0", Some("old-build".to_string()))
                    .with_active_tunnels(tunnels),
                move |request: control::Asked| {
                    if request.operation == Operation::QuitIfIdle {
                        // Simulate a tunnel starting between Hello and QuitIfIdle.
                        tunnels_for_handler.store(1, std::sync::atomic::Ordering::Relaxed);
                        return Err("active_tunnels".to_string());
                    }
                    Ok(())
                },
            )
            .unwrap();

        let mut starts = 0;
        let outcome = hand_over_if_running_with(&paths, Some("new-build"), || {
            starts += 1;
            Ok(Shown::Ours(LaunchOutcome::Started))
        })
        .unwrap();

        assert_eq!(outcome, HandOverOutcome::DeferredActiveTunnels(1));
        assert_eq!(starts, 0);
    }
}
