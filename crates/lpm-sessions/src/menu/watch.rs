//! Telling the menu when session records change, without polling: kqueue
//! vnode watches on the sessions folder and on the LPM home above it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Changes this close together count as one.
const COALESCE: Duration = Duration::from_millis(250);
/// A steady stream of changes still refreshes at least this often.
const COALESCE_LIMIT: Duration = Duration::from_secs(1);
/// How long to wait before trying again when no folder can be watched.
const RETRY: Duration = Duration::from_secs(5);

/// Watches `sessions_dir` on a background thread and calls `changed` after
/// each burst of changes. Returns `false` when no watch could start, in
/// which case the menu still refreshes on open, on request and on wake.
pub(super) fn watch(sessions_dir: PathBuf, changed: impl Fn() + Send + 'static) -> bool {
    std::thread::Builder::new()
        .name("lpm-sessions-watch".to_string())
        .spawn(move || run(&sessions_dir, &changed))
        .is_ok()
}

const MAX_WATCHED_RUN_FILES: usize = 64;

/// Watches `$LPM_HOME/cron` (plus its `runs/`, `runs/*.jsonl`, and `locks/`
/// entries) on a background kqueue thread and calls `changed` after each burst
/// of cron changes. Also watches `update_dir` (when it differs from `$LPM_HOME`)
/// and calls `home_changed` when either directory changes (e.g. when
/// `update-check.json` is written).
pub(super) fn watch_cron(
    cron_dir: PathBuf,
    update_dir: Option<PathBuf>,
    changed: impl Fn() + Send + 'static,
    home_changed: impl Fn() + Send + 'static,
) -> bool {
    std::thread::Builder::new()
        .name("lpm-sessions-cron-watch".to_string())
        .spawn(move || run_cron(&cron_dir, update_dir.as_deref(), &changed, &home_changed))
        .is_ok()
}

fn open_run_history_watches(runs_dir: &Path) -> Vec<Fd> {
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return Vec::new();
    };
    let mut watched = Vec::new();
    for entry in entries.flatten() {
        if watched.len() >= MAX_WATCHED_RUN_FILES {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("jsonl")
            && let Some(fd) = open_file_for_events(&path)
        {
            watched.push(fd);
        }
    }
    watched
}

fn open_file_for_events(path: &Path) -> Option<Fd> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    (descriptor >= 0).then_some(Fd(descriptor))
}

fn run_cron(
    cron_dir: &Path,
    update_dir: Option<&Path>,
    changed: &dyn Fn(),
    home_changed: &dyn Fn(),
) {
    let Some(home) = cron_dir.parent() else {
        return;
    };
    let extra_update_dir = update_dir.filter(|dir| *dir != home);
    let runs_dir = cron_dir.join("runs");
    let locks_dir = cron_dir.join("locks");
    // SAFETY: kqueue takes no arguments.
    let queue = unsafe { libc::kqueue() };
    if queue < 0 {
        return;
    }
    let queue = Fd(queue);
    // SAFETY: setting close-on-exec on the descriptor just created.
    unsafe {
        libc::fcntl(queue.0, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut first_arm = true;
    let mut mismatched = false;
    let mut lost = false;
    loop {
        let Some(home_watch) = open_for_events(home) else {
            if std::mem::take(&mut lost) {
                changed();
                home_changed();
            }
            std::thread::sleep(RETRY);
            continue;
        };
        let update_watch = extra_update_dir.and_then(open_for_events);
        let cron_watch = open_for_events(cron_dir);
        let runs_watch = open_for_events(&runs_dir);
        let locks_watch = open_for_events(&locks_dir);
        let run_file_watches = if runs_watch.is_some() {
            open_run_history_watches(&runs_dir)
        } else {
            Vec::new()
        };
        let armed = arm(&queue, &home_watch)
            && update_watch.as_ref().is_none_or(|fd| arm(&queue, fd))
            && cron_watch.as_ref().is_none_or(|fd| arm(&queue, fd))
            && runs_watch.as_ref().is_none_or(|fd| arm(&queue, fd))
            && locks_watch.as_ref().is_none_or(|fd| arm(&queue, fd))
            && run_file_watches.iter().all(|fd| arm(&queue, fd));
        if !armed {
            if std::mem::take(&mut lost) {
                changed();
                home_changed();
            }
            std::thread::sleep(RETRY);
            continue;
        }
        lost = false;
        let cron_id = cron_watch.as_ref().and_then(Fd::identity);
        let runs_id = runs_watch.as_ref().and_then(Fd::identity);
        let locks_id = locks_watch.as_ref().and_then(Fd::identity);
        let mismatch = cron_id != path_identity(cron_dir)
            || runs_id != path_identity(&runs_dir)
            || locks_id != path_identity(&locks_dir);
        if !first_arm && !(mismatch && mismatched) {
            changed();
        }
        first_arm = false;
        if mismatch {
            if std::mem::replace(&mut mismatched, true) {
                std::thread::sleep(RETRY);
            }
            continue;
        }
        mismatched = false;
        loop {
            let Some(first) = next_change(&queue, None) else {
                return;
            };
            let mut went = false;
            let mut cron_dirty = false;
            let mut home_dirty = false;
            let mut rearm_runs = false;
            let mut home_or_cron_changed = false;
            let mut record_event = |(ident, flags): (libc::uintptr_t, u32)| {
                let is_gone = flags & (libc::NOTE_DELETE | libc::NOTE_RENAME) != 0;
                went |= is_gone;
                if ident == home_watch.0 as libc::uintptr_t {
                    home_dirty = true;
                    home_or_cron_changed = true;
                } else if update_watch
                    .as_ref()
                    .is_some_and(|fd| ident == fd.0 as libc::uintptr_t)
                {
                    home_dirty = true;
                } else if cron_watch
                    .as_ref()
                    .is_some_and(|fd| ident == fd.0 as libc::uintptr_t)
                {
                    cron_dirty = true;
                    home_or_cron_changed = true;
                } else if runs_watch
                    .as_ref()
                    .is_some_and(|fd| ident == fd.0 as libc::uintptr_t)
                {
                    cron_dirty = true;
                    // A new `.jsonl` file may have been added or replaced; re-arm
                    // so future in-place appends to it are observed too.
                    rearm_runs = true;
                } else if locks_watch
                    .as_ref()
                    .is_some_and(|fd| ident == fd.0 as libc::uintptr_t)
                {
                    cron_dirty = true;
                } else if run_file_watches
                    .iter()
                    .any(|fd| ident == fd.0 as libc::uintptr_t)
                {
                    cron_dirty = true;
                    if is_gone {
                        rearm_runs = true;
                    }
                }
            };
            record_event(first);
            let burst_ends = Instant::now() + COALESCE_LIMIT;
            loop {
                let left = burst_ends.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match next_change(&queue, Some(COALESCE.min(left))) {
                    Some(more) => record_event(more),
                    None => break,
                }
            }
            if home_dirty {
                home_changed();
            }
            if went
                || rearm_runs
                || (home_or_cron_changed
                    && (cron_id != path_identity(cron_dir)
                        || runs_id != path_identity(&runs_dir)
                        || locks_id != path_identity(&locks_dir)))
            {
                lost = went;
                break;
            }
            if cron_dirty {
                changed();
            }
        }
    }
}

fn run(sessions_dir: &Path, changed: &dyn Fn()) {
    let Some(home) = sessions_dir.parent() else {
        return;
    };
    // SAFETY: kqueue takes no arguments.
    let queue = unsafe { libc::kqueue() };
    if queue < 0 {
        return;
    }
    let queue = Fd(queue);
    // SAFETY: setting close-on-exec on the descriptor just created; nothing
    // the menu starts should inherit it.
    unsafe {
        libc::fcntl(queue.0, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut mismatched = false;
    // The watch went away and the menu hasn't been told yet: arming again
    // tells it, and when that fails it is told before the wait, so it can
    // tell whether it still owns its home.
    let mut lost = false;
    loop {
        // The home is watched too: its sessions folder can appear, or be
        // replaced along with the whole home, which leaves a watch on the
        // old folder silent.
        let Some(home_watch) = open_for_events(home) else {
            if std::mem::take(&mut lost) {
                changed();
            }
            std::thread::sleep(RETRY);
            continue;
        };
        let records_watch = open_for_events(sessions_dir);
        let armed = arm(&queue, &home_watch)
            && records_watch
                .as_ref()
                .is_none_or(|records| arm(&queue, records));
        if !armed {
            if std::mem::take(&mut lost) {
                changed();
            }
            std::thread::sleep(RETRY);
            continue;
        }
        lost = false;
        let records_identity = records_watch.as_ref().and_then(Fd::identity);
        let mismatch = records_identity != path_identity(sessions_dir);
        // Anything that changed while no watch was armed (before the first
        // one, or while the folder appeared or went) is only seen by
        // looking again now; a folder that stays unwatchable shows nothing
        // new each time.
        if !(mismatch && mismatched) {
            changed();
        }
        if mismatch {
            // Once is the folder appearing or going while arming; again, it
            // is a folder this watch can't open, which only time may change.
            if std::mem::replace(&mut mismatched, true) {
                std::thread::sleep(RETRY);
            }
            continue;
        }
        mismatched = false;
        loop {
            let Some(first) = next_change(&queue, None) else {
                return;
            };
            let mut burst = Burst::default();
            burst.add(first, &home_watch, records_watch.as_ref());
            let burst_ends = Instant::now() + COALESCE_LIMIT;
            loop {
                let left = burst_ends.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match next_change(&queue, Some(COALESCE.min(left))) {
                    Some(more) => burst.add(more, &home_watch, records_watch.as_ref()),
                    None => break,
                }
            }
            if burst.watch_went
                || (burst.home_changed && records_identity != path_identity(sessions_dir))
            {
                break;
            }
            if burst.records_changed {
                changed();
            }
        }
        lost = true;
    }
}

/// What one burst of events touched.
#[derive(Default)]
struct Burst {
    records_changed: bool,
    home_changed: bool,
    watch_went: bool,
}

impl Burst {
    fn add(&mut self, (ident, flags): (libc::uintptr_t, u32), home: &Fd, records: Option<&Fd>) {
        let went = flags & (libc::NOTE_DELETE | libc::NOTE_RENAME) != 0;
        if ident == home.0 as libc::uintptr_t {
            self.home_changed = true;
            self.watch_went |= went;
        } else if records.is_some_and(|records| ident == records.0 as libc::uintptr_t) {
            self.records_changed = true;
            self.watch_went |= went;
        }
    }
}

/// The device and inode at `path`, which tell a replaced folder apart.
fn path_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_dir)
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

struct Fd(libc::c_int);

impl Fd {
    /// The device and inode of the folder this descriptor watches.
    fn identity(&self) -> Option<(u64, u64)> {
        // SAFETY: an all-zero stat is a valid output buffer.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `stat` is a writable buffer.
        if unsafe { libc::fstat(self.0, &mut stat) } != 0 {
            return None;
        }
        Some((stat.st_dev as u64, stat.st_ino))
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned and closed once.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn open_for_events(path: &Path) -> Option<Fd> {
    use std::os::unix::ffi::OsStrExt as _;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_EVTONLY | libc::O_CLOEXEC | libc::O_DIRECTORY,
        )
    };
    (descriptor >= 0).then_some(Fd(descriptor))
}

/// Registers the vnode watch. A descriptor closing removes its watch, so
/// each newly opened folder is registered once.
fn arm(queue: &Fd, watched: &Fd) -> bool {
    let change = libc::kevent {
        ident: watched.0 as libc::uintptr_t,
        filter: libc::EVFILT_VNODE,
        flags: libc::EV_ADD | libc::EV_CLEAR,
        fflags: libc::NOTE_WRITE
            | libc::NOTE_DELETE
            | libc::NOTE_RENAME
            | libc::NOTE_EXTEND
            | libc::NOTE_ATTRIB,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let immediately = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: one valid change, no event buffer, and a live timespec.
    unsafe { libc::kevent(queue.0, &change, 1, std::ptr::null_mut(), 0, &immediately) >= 0 }
}

/// The watched descriptor and flags of the next change, waiting at most
/// `timeout` (forever when `None`). `None` once the timeout passed or the
/// queue failed.
fn next_change(queue: &Fd, timeout: Option<Duration>) -> Option<(libc::uintptr_t, u32)> {
    let timespec = timeout.map(|timeout| libc::timespec {
        tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_nsec: libc::c_long::from(timeout.subsec_nanos() as i32),
    });
    let timeout_pointer = timespec
        .as_ref()
        .map_or(std::ptr::null(), std::ptr::from_ref);
    loop {
        // SAFETY: an all-zero kevent is a valid output buffer of length one.
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        // SAFETY: no changes, one event buffer of length one, and a null or
        // live timeout for the call.
        let found =
            unsafe { libc::kevent(queue.0, std::ptr::null(), 0, &mut event, 1, timeout_pointer) };
        match found {
            1 => return Some((event.ident, event.fflags)),
            0 if timeout.is_some() => return None,
            0 => continue,
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_for(received: &std::sync::mpsc::Receiver<()>) -> bool {
        received.recv_timeout(Duration::from_secs(5)).is_ok()
    }

    #[test]
    fn the_watch_follows_a_sessions_folder_created_later_and_its_later_changes() {
        let temp = tempfile::tempdir().unwrap();
        let sessions = temp.path().join("dev-sessions");
        let (sender, received) = std::sync::mpsc::channel();
        assert!(watch(sessions.clone(), move || {
            let _ = sender.send(());
        }));
        assert!(wait_for(&received), "arming the watch did not look once");
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}

        std::fs::create_dir(&sessions).unwrap();
        std::fs::write(sessions.join("1-a.json"), b"{}").unwrap();
        assert!(wait_for(&received), "the folder's creation went unnoticed");
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}

        std::fs::write(sessions.join("2-b.json"), b"{}").unwrap();
        assert!(wait_for(&received), "a record written later went unnoticed");
    }

    #[test]
    fn a_sessions_path_that_is_no_watchable_folder_never_spins_the_watch() {
        use std::os::unix::fs::PermissionsExt as _;

        for unusable in ["file", "unreadable"] {
            let temp = tempfile::tempdir().unwrap();
            let sessions = temp.path().join("dev-sessions");
            if unusable == "file" {
                std::fs::write(&sessions, b"not a folder").unwrap();
            } else {
                std::fs::create_dir(&sessions).unwrap();
                std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o000))
                    .unwrap();
            }
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = std::sync::Arc::clone(&calls);
            assert!(watch(sessions.clone(), move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }));

            std::thread::sleep(Duration::from_millis(300));
            let seen = calls.load(std::sync::atomic::Ordering::Relaxed);
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).ok();
            if unusable == "unreadable" {
                std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }

            assert!(
                seen <= 2,
                "{unusable}: the watch looked {seen} times in 300 ms"
            );
        }
    }

    #[test]
    fn a_sessions_folder_created_in_the_home_is_reported_once() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        std::fs::create_dir_all(&home).unwrap();
        let sessions = home.join("dev-sessions");
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&calls);
        assert!(watch(sessions.clone(), move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        std::thread::sleep(Duration::from_millis(500));
        let armed = calls.load(std::sync::atomic::Ordering::Relaxed);

        std::fs::create_dir(&sessions).unwrap();
        std::thread::sleep(Duration::from_millis(1_500));

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed) - armed,
            1,
            "one new folder asked for more than one scan"
        );
    }

    #[test]
    fn losing_the_home_is_reported_while_it_stays_gone() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let sessions = home.join("dev-sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let (sender, received) = std::sync::mpsc::channel();
        assert!(watch(sessions, move || {
            let _ = sender.send(());
        }));
        assert!(wait_for(&received), "arming the watch did not look once");
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}

        std::fs::rename(&home, temp.path().join("lpm.moved")).unwrap();

        assert!(
            wait_for(&received),
            "the menu was not told its LPM home went away"
        );
    }

    #[test]
    fn a_sessions_path_that_stays_unwatchable_is_reported_once() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let sessions = temp.path().join("dev-sessions");
        std::fs::create_dir(&sessions).unwrap();
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o000)).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&calls);
        assert!(watch(sessions.clone(), move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));

        std::thread::sleep(RETRY + Duration::from_millis(700));
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the menu was asked to look again with nothing changed"
        );
    }

    #[test]
    fn the_watch_follows_a_home_replaced_while_its_sessions_folder_stays() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let sessions = home.join("dev-sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        let (sender, received) = std::sync::mpsc::channel();
        assert!(watch(sessions.clone(), move || {
            let _ = sender.send(());
        }));
        assert!(wait_for(&received), "arming the watch did not look once");
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}

        std::fs::rename(&home, temp.path().join("lpm.moved")).unwrap();
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}
        std::fs::create_dir_all(&sessions).unwrap();
        while received.recv_timeout(Duration::from_millis(400)).is_ok() {}
        std::fs::write(sessions.join("1-a.json"), b"{}").unwrap();

        // The watch retries a home that is briefly missing after RETRY.
        assert!(
            received.recv_timeout(RETRY * 2).is_ok(),
            "a record in the new home's sessions folder went unnoticed"
        );
    }

    #[test]
    fn watch_cron_notifies_on_in_place_run_history_appends_and_home_changes() {
        use std::io::Write as _;

        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("lpm");
        let cron_dir = home.join("cron");
        let runs_dir = cron_dir.join("runs");
        std::fs::create_dir_all(&runs_dir).unwrap();
        let history = runs_dir.join("job1.jsonl");
        std::fs::write(&history, b"{\"run\":1}\n").unwrap();

        let (cron_tx, cron_rx) = std::sync::mpsc::channel();
        let (home_tx, home_rx) = std::sync::mpsc::channel();
        assert!(watch_cron(
            cron_dir,
            None,
            move || {
                let _ = cron_tx.send(());
            },
            move || {
                let _ = home_tx.send(());
            },
        ));
        std::thread::sleep(Duration::from_millis(200));
        while cron_rx.try_recv().is_ok() {}
        while home_rx.try_recv().is_ok() {}

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&history)
            .unwrap();
        writeln!(file, "{{\"run\":2}}").unwrap();
        drop(file);
        assert!(
            wait_for(&cron_rx),
            "in-place append to existing runs/job1.jsonl was missed by watch_cron"
        );

        std::fs::write(home.join("update-check.json"), b"{\"latest\":\"0.99.0\"}").unwrap();
        assert!(
            wait_for(&home_rx),
            "writing update-check.json in home was missed by watch_cron"
        );
    }
}
