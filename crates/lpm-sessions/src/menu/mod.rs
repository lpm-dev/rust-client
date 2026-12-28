//! The macOS menu bar item `lpm sessions` opens. It runs as a detached copy
//! of the signed executable, so the terminal gets its prompt back, and it
//! loads AppKit only in that process.

mod app;
pub mod autostart;
mod launch;
mod main_queue;
mod refresh;
mod watch;

pub use launch::{
    HandOverOutcome, LaunchOutcome, MENU_ARGUMENT, StartOutcome, hand_over_if_running,
    launch_or_reveal, quit, start_quiet,
};

use crate::control::{self, ControlServer, MenuPaths, Operation};
use lpm_common::LpmRoot;

/// The version the menu reports, the same as the CLI it ships in.
pub const VERSION: &str = match option_env!("LPM_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

/// What tells `executable` from another build of the same version, such as a
/// nightly: a digest of its real path, size and modification time.
pub fn build_identity_for_path(executable: &std::path::Path) -> Option<String> {
    use sha2::Digest as _;

    let executable = std::fs::canonicalize(executable).ok()?;
    let metadata = std::fs::metadata(&executable).ok()?;
    let modified = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let mut digest = sha2::Sha256::new();
    digest.update(executable.as_os_str().as_encoded_bytes());
    digest.update(metadata.len().to_le_bytes());
    digest.update(modified.as_nanos().to_le_bytes());
    Some(hex::encode(&digest.finalize()[..8]))
}

/// What tells this executable from another build of the same version, such
/// as a nightly: a digest of its real path, size and modification time.
pub fn build_identity() -> Option<&'static str> {
    static IDENTITY: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    IDENTITY
        .get_or_init(|| {
            let executable = std::env::current_exe().ok()?;
            build_identity_for_path(&executable)
        })
        .as_deref()
}

const APPKIT: &std::ffi::CStr = c"/System/Library/Frameworks/AppKit.framework/AppKit";

/// The LPM home the menu serves, resolved once: the lock, the socket, the
/// scans and the watch all follow this one folder, even if a link that
/// named it is pointed elsewhere while the menu runs.
fn canonical_root(root: &LpmRoot) -> LpmRoot {
    LpmRoot::from_dir(root.identity())
}

/// The menu process. Returns an exit code only when it could not start or
/// another menu took its place; otherwise it runs until it is asked to quit.
pub fn run_child() -> i32 {
    let mut ready = launch::ReadySignal::inherited();
    let root = match LpmRoot::from_env() {
        Ok(root) => canonical_root(&root),
        Err(error) => {
            ready.failed(&format!("could not find the LPM home: {error}"));
            return 1;
        }
    };
    let Some(mtm) = objc2::MainThreadMarker::new() else {
        ready.failed("the menu must run on the main thread");
        return 1;
    };
    if !load_appkit() {
        ready.failed("AppKit could not be loaded");
        return 1;
    }
    let paths = MenuPaths::for_root(&root);
    let quiet = launch::is_quiet_start();
    match take_over_or_reveal(&paths, quiet) {
        Ok(TakeOver::Serving(server)) => app::run(mtm, root, server, ready),
        Ok(TakeOver::Revealed) => {
            ready.revealed();
            0
        }
        Ok(TakeOver::AlreadyRunning) => {
            ready.running();
            0
        }
        Ok(TakeOver::OtherBuild) => {
            ready.other_build();
            0
        }
        Err(reason) => {
            ready.failed(&reason);
            1
        }
    }
}

/// How long a menu that lost the lock keeps trying: the winner may still be
/// binding its socket, or exiting after a quit.
const WINNER_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How a starting menu found the home.
enum TakeOver {
    /// It holds the lock and socket, and serves.
    Serving(ControlServer),
    /// A menu of this build already ran and showed itself.
    Revealed,
    /// A menu of this build already ran; quiet start left the popover closed.
    AlreadyRunning,
    /// A menu of another build took the lock first; the launcher hands it
    /// over.
    OtherBuild,
}

/// The lock and socket for a new menu, unless a running menu answers
/// instead. A running menu that doesn't answer or hangs up may be exiting,
/// so the lock is tried again until it frees or the menu answers.
fn take_over_or_reveal(paths: &MenuPaths, quiet: bool) -> Result<TakeOver, String> {
    let deadline = std::time::Instant::now() + WINNER_ANSWER_TIMEOUT;
    let operation = if quiet {
        Operation::Hello
    } else {
        Operation::Reveal
    };
    loop {
        if let Some(server) = ControlServer::bind(paths)
            .map_err(|error| format!("could not take the Sessions menu lock: {error}"))?
        {
            return Ok(TakeOver::Serving(server));
        }
        match control::request(paths, operation) {
            Ok(Some(reply)) if !launch::compatible(&reply) => return Ok(TakeOver::OtherBuild),
            Ok(Some(reply)) if reply.ok => {
                return Ok(if quiet {
                    TakeOver::AlreadyRunning
                } else {
                    TakeOver::Revealed
                });
            }
            Ok(Some(reply)) => {
                return Err(format!(
                    "the running Sessions menu could not show itself: {}",
                    reply.error.as_deref().unwrap_or("no reason given")
                ));
            }
            // Not listening yet, or hanging up while it exits.
            Ok(None) => {}
            Err(error) if control::hung_up(&error) => {}
            Err(error) => {
                return Err(format!(
                    "could not reach the running Sessions menu: {error}"
                ));
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err("another Sessions menu did not finish starting".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Loads AppKit into this process. Nothing else in LPM links it, so its
/// classes exist only after this.
fn load_appkit() -> bool {
    // SAFETY: dlopen of a system framework path; the handle is kept for the
    // life of the process on purpose.
    let handle = unsafe { libc::dlopen(APPKIT.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL) };
    !handle.is_null() && objc2::runtime::AnyClass::get(c"NSApplication").is_some()
}

/// Renders the popover for `snapshot` to a PNG at `path`, for design review,
/// with scrollers always shown when `legacy_scrollers`, as with a mouse.
#[cfg(feature = "menu-preview")]
#[doc(hidden)]
pub fn render_preview(
    snapshot: crate::Snapshot,
    expanded: &[usize],
    dark: bool,
    legacy_scrollers: bool,
    path: &std::path::Path,
) -> Result<(), String> {
    let mtm = objc2::MainThreadMarker::new().ok_or("run the preview on the main thread")?;
    if !load_appkit() {
        return Err("AppKit could not be loaded".to_string());
    }
    app::render_png(mtm, snapshot, expanded, dark, legacy_scrollers, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_serves_the_folder_a_linked_home_named_when_it_started() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let link = temp.path().join("lpm");
        std::os::unix::fs::symlink(&first, &link).unwrap();

        let root = canonical_root(&LpmRoot::from_dir(&link));
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();

        assert_eq!(root.root(), std::fs::canonicalize(&first).unwrap());
        assert_eq!(
            root.dev_sessions_dir(),
            std::fs::canonicalize(&first).unwrap().join("dev-sessions")
        );
    }
}
