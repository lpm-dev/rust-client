use std::ffi::OsString;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    static ENV_LOCK_CONTENTION_SIGNAL: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

pub fn lock_env() -> MutexGuard<'static, ()> {
    match ENV_LOCK.try_lock() {
        Ok(guard) => return guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            return poisoned.into_inner();
        }
        Err(std::sync::TryLockError::WouldBlock) => {
            ENV_LOCK_CONTENTION_SIGNAL.with(|signal| {
                if let Some(signal) = signal.borrow_mut().take() {
                    signal.send(()).unwrap();
                }
            });
        }
    }

    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn signal_next_env_lock_contention(signal: std::sync::mpsc::Sender<()>) {
    ENV_LOCK_CONTENTION_SIGNAL.with(|slot| {
        assert!(
            slot.borrow_mut().replace(signal).is_none(),
            "environment lock contention signal already registered for this thread"
        );
    });
}

pub struct ScopedEnv {
    previous: Vec<(&'static str, Option<OsString>)>,
    _guard: MutexGuard<'static, ()>,
}

impl ScopedEnv {
    pub fn set<I>(vars: I) -> Self
    where
        I: IntoIterator<Item = (&'static str, OsString)>,
    {
        Self::update(vars.into_iter().map(|(key, value)| (key, Some(value))))
    }

    pub fn update<I>(vars: I) -> Self
    where
        I: IntoIterator<Item = (&'static str, Option<OsString>)>,
    {
        let mut vars = vars.into_iter().collect::<Vec<_>>();
        // A test that moves `HOME` means the LPM root inside it, which the
        // process-wide `LPM_HOME` would otherwise hide.
        let names = |name| vars.iter().any(|(key, _)| *key == name);
        if (names("HOME") || names("USERPROFILE")) && !names("LPM_HOME") {
            vars.push(("LPM_HOME", None));
        }
        let guard = lock_env();
        let previous = vars
            .iter()
            .map(|(key, _)| (*key, std::env::var_os(key)))
            .collect();

        // Windows names variables case-insensitively, so removing
        // `npm_config_x` after setting `NPM_CONFIG_X` would undo the set.
        // Removals go first so every listed value holds on each platform.
        let removals = vars.iter().filter(|(_, value)| value.is_none());
        let sets = vars.iter().filter(|(_, value)| value.is_some());
        for (key, value) in removals.chain(sets) {
            // SAFETY: ENV_LOCK serializes test-owned process-environment mutations.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }

        Self {
            previous,
            _guard: guard,
        }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (key, value) in self.previous.iter().rev() {
            // SAFETY: this guard retains ENV_LOCK until restoration completes.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

/// Point `LPM_HOME` at an empty place, unless the process was started with one,
/// so unit tests never read or write the developer's own `~/.lpm`. Settings
/// there are signed with a secret in the OS keychain, which asks the developer
/// for their password on behalf of every new test binary.
///
/// Only for [`before_unit_tests!`](crate::before_unit_tests), which runs while
/// the process has a single thread.
pub fn isolate_from_user_lpm_home() {
    if std::env::var_os("LPM_HOME").is_some_and(|home| !home.is_empty()) {
        return;
    }
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let home =
        std::env::temp_dir().join(format!("lpm-unit-tests-{}-{started}", std::process::id()));
    // SAFETY: no other thread exists before the test harness starts.
    unsafe { std::env::set_var("LPM_HOME", home) };
}

/// A fresh, empty `LPM_HOME` for as long as the returned guard lives.
pub fn isolated_lpm_home() -> (tempfile::TempDir, ScopedEnv) {
    let home = tempfile::tempdir().unwrap();
    let env = ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_owned())]);
    (home, env)
}

/// Whether this process runs only the test `path` (its full name, such as
/// `commands::doctor::runtime::tests::a_test`), so it may set the process
/// environment, which every test sharing a process reads; otherwise runs
/// `path` alone in a child process of this test binary and asserts that it
/// passed.
pub fn alone_in_a_process(path: &str) -> bool {
    const ALONE: &str = "LPM_CLI_TEST_ALONE";
    if std::env::var_os(ALONE).is_some_and(|alone| alone == path) {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([path, "--exact", "--test-threads=1"])
        .env(ALONE, path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{path} alone in a process:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_without_isolation_of_its_own_does_not_see_the_users_lpm_home() {
        let _env = lock_env();
        let home = std::env::var_os("LPM_HOME").expect("set before the first test");
        assert!(!home.is_empty());
        assert_ne!(
            Some(std::path::PathBuf::from(home)),
            std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".lpm"))
        );
    }

    #[test]
    fn moving_home_alone_moves_the_lpm_root_with_it() {
        let env = ScopedEnv::set([("HOME", OsString::from("/elsewhere"))]);
        assert_eq!(std::env::var_os("LPM_HOME"), None);
        drop(env);
        let _env = lock_env();
        assert!(std::env::var_os("LPM_HOME").is_some());
    }

    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn scoped_overrides_serialize_threads_and_restore_previous_values() {
        const KEY: &str = "LPM_TEST_SHARED_ENV_BOUNDARY";
        let original = std::env::var_os(KEY);
        // SAFETY: KEY is private to this test and has no concurrent readers or writers.
        unsafe { std::env::set_var(KEY, "baseline") };
        let (first_ready_tx, first_ready_rx) = mpsc::channel();
        let (release_first_tx, release_first_rx) = mpsc::channel();
        let (second_started_tx, second_started_rx) = mpsc::channel();
        let (second_acquired_tx, second_acquired_rx) = mpsc::channel();

        let first = std::thread::spawn(move || {
            let _env = ScopedEnv::set([(KEY, OsString::from("first"))]);
            first_ready_tx.send(()).unwrap();
            release_first_rx.recv().unwrap();
            assert_eq!(std::env::var_os(KEY), Some(OsString::from("first")));
        });
        first_ready_rx.recv().unwrap();

        let second = std::thread::spawn(move || {
            second_started_tx.send(()).unwrap();
            let _env = ScopedEnv::set([(KEY, OsString::from("second"))]);
            second_acquired_tx.send(std::env::var_os(KEY)).unwrap();
        });

        second_started_rx.recv().unwrap();
        assert!(
            second_acquired_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err(),
            "second override acquired the process environment before the first guard dropped"
        );
        release_first_tx.send(()).unwrap();
        assert_eq!(
            second_acquired_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            Some(OsString::from("second"))
        );
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(std::env::var_os(KEY), Some(OsString::from("baseline")));
        // SAFETY: both worker threads have joined and KEY is private to this test.
        unsafe {
            match original {
                Some(value) => std::env::set_var(KEY, value),
                None => std::env::remove_var(KEY),
            }
        }
    }

    #[test]
    fn scoped_overrides_restore_previous_values_after_unwind() {
        const KEY: &str = "LPM_TEST_PANIC_ENV_RESTORE";
        let original = std::env::var_os(KEY);
        // SAFETY: KEY is private to this test and has no concurrent readers or writers.
        unsafe { std::env::set_var(KEY, "baseline") };

        let result = std::panic::catch_unwind(|| {
            let _env = ScopedEnv::set([(KEY, OsString::from("temporary"))]);
            panic!("exercise ScopedEnv drop during unwind");
        });

        assert!(result.is_err());
        assert_eq!(std::env::var_os(KEY), Some(OsString::from("baseline")));
        // SAFETY: the unwind completed and KEY is private to this test.
        unsafe {
            match original {
                Some(value) => std::env::set_var(KEY, value),
                None => std::env::remove_var(KEY),
            }
        }
    }

    #[test]
    fn scoped_env_restores_previous_value_on_drop() {
        const KEY: &str = "LPM_TEST_SCOPED_ENV_RESTORE";
        let previous = std::env::var_os(KEY);
        {
            let _env = ScopedEnv::set([(KEY, OsString::from("temporary"))]);
            assert_eq!(std::env::var_os(KEY), Some(OsString::from("temporary")));
        }
        assert_eq!(std::env::var_os(KEY), previous);
    }
}
