//! Synchronous, pre-Tokio fast-path tick dispatcher (`lpm internal-cron-tick`).
//!
//! Invoked by the single per-user OS scheduler entry. When nothing is due,
//! checks the 40-byte binary `schedule.idx`, updates the `last_tick_utc`
//! heartbeat, and exits in ~1–2 ms without starting Tokio, clap, tracing, or
//! parsing `jobs.json`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Win32 `CREATE_NO_WINDOW` (`0x0800_0000`).
///
/// Must NOT be combined with `DETACHED_PROCESS`: Win32 ignores
/// `CREATE_NO_WINDOW` when `DETACHED_PROCESS` is also set, leaving the runner
/// without a hidden console so every child console program (`cmd`,
/// `powershell`, `node`) flashes a visible terminal window and steals focus.
#[cfg(any(test, windows))]
pub const WINDOWS_CRON_CREATION_FLAGS: u32 = 0x0800_0000;

/// Fast pre-clap argv matcher for `lpm internal-cron-tick --home <dir> [--now <epoch>]`.
pub fn argv_fast_internal_cron_tick<I, S>(args: I) -> Option<(PathBuf, Option<i64>)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    let program = iter.next()?;
    if lpm_common::is_lpx_program(Some(program.as_ref())) {
        return None;
    }
    let cmd = iter.next()?;
    if cmd.as_ref() != OsStr::new("internal-cron-tick") {
        return None;
    }

    let mut home: Option<PathBuf> = None;
    let mut now: Option<i64> = None;

    while let Some(arg) = iter.next() {
        let s = arg.as_ref().to_str()?;
        match s {
            "--home" => {
                home = Some(PathBuf::from(iter.next()?.as_ref()));
            }
            "--now" => {
                let raw = iter.next()?;
                now = Some(raw.as_ref().to_str()?.parse::<i64>().ok()?);
            }
            _ => return None,
        }
    }

    Some((home?, now))
}

const MAX_DISPATCHER_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Run one synchronous tick pass and return the process exit code.
pub fn run_tick_sync(lpm_home: &Path, injected_now: Option<i64>) -> i32 {
    let now_utc = injected_now.unwrap_or_else(current_utc_secs);
    let store = lpm_cron::CronStore::new(lpm_home);
    cap_dispatcher_logs(store.root());

    // Zero-JSON, zero-Tokio fast path when nothing is due yet.
    if store.try_fast_noop_tick(now_utc) {
        return 0;
    }

    let decision = match store.plan_tick(now_utc) {
        Ok(decision) => decision,
        Err(error) => {
            eprintln!("lpm internal-cron-tick: {error}");
            return 1;
        }
    };

    let mut any_failed = false;
    if !decision.due.is_empty() {
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(error) => {
                eprintln!("lpm internal-cron-tick: failed to locate lpm executable: {error}");
                return 1;
            }
        };

        for due in decision.due {
            let trigger = match due.trigger {
                lpm_cron::RunTrigger::Schedule => "schedule",
                lpm_cron::RunTrigger::CatchUp => "catch_up",
                lpm_cron::RunTrigger::Manual => "manual",
            };
            if let Err(error) =
                spawn_detached_runner(&exe, lpm_home, &due.job_id, due.slot_utc, trigger)
            {
                eprintln!(
                    "lpm internal-cron-tick: failed to spawn runner for {}: {error}",
                    due.job_id
                );
                any_failed = true;
            }
        }
    }

    // Re-sync the OS dispatcher AFTER spawning due jobs so a macOS `launchctl
    // bootout` cannot interrupt due-job dispatch.
    if decision.tz_changed {
        let local_tz = jiff::tz::TimeZone::system();
        if std::env::var_os("LPM_CRON_SKIP_OS_SYNC").is_some_and(|v| v == "1") {
            let _ = super::ops::with_cron_ops_lock(&store, || {
                let registry = store
                    .load_registry()
                    .map_err(super::platform::cron_err_to_lpm)?;
                let hints = lpm_cron::compile_wake_hints(&registry.jobs, &local_tz);
                let _ = super::platform::sync_os_dispatcher_without_enable(lpm_home, &hints);
                Ok(())
            });
        } else if cfg!(target_os = "macos") {
            // Detach dispatcher resync into its own session so `launchctl bootout`
            // does not terminate this tick process before `bootstrap` completes.
            if let Ok(exe) = std::env::current_exe() {
                let _ = spawn_detached_dispatcher_resync(&exe, lpm_home);
            }
        } else {
            let _ = super::ops::with_cron_ops_lock(&store, || {
                let registry = store
                    .load_registry()
                    .map_err(super::platform::cron_err_to_lpm)?;
                let hints = lpm_cron::compile_wake_hints(&registry.jobs, &local_tz);
                let _ = super::platform::sync_os_dispatcher_without_enable(lpm_home, &hints);
                Ok(())
            });
        }
    }

    i32::from(any_failed)
}

fn spawn_detached_dispatcher_resync(exe: &Path, lpm_home: &Path) -> std::io::Result<()> {
    let mut cmd = Command::new(exe);
    cmd.arg("internal-cron-run")
        .arg("--home")
        .arg(lpm_home)
        .arg("--resync-dispatcher")
        .env("LPM_HOME", lpm_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the resync helper
        // from the launchd tick session.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    cmd.spawn()?;
    Ok(())
}

fn spawn_detached_runner(
    exe: &Path,
    lpm_home: &Path,
    job_id: &str,
    slot_utc: i64,
    trigger: &str,
) -> std::io::Result<()> {
    let build_cmd = || {
        let mut cmd = Command::new(exe);
        cmd.arg("internal-cron-run")
            .arg("--home")
            .arg(lpm_home)
            .args([
                "--id",
                job_id,
                "--slot",
                &slot_utc.to_string(),
                "--trigger",
                trigger,
            ])
            .env("LPM_HOME", lpm_home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    };

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut cmd = build_cmd();
        // SAFETY: `setsid` is async-signal-safe and detaches the worker into its
        // own session so launchd / systemd oneshot tick exit never kills running jobs.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()?;
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        // Task Scheduler's job object has no kill-on-close limit (`LimitFlags=0`),
        // so the worker survives tick exit naturally. Using `CREATE_NO_WINDOW`
        // alone (without `DETACHED_PROCESS`) gives the worker a hidden console
        // that child console processes inherit instead of flashing visible windows.
        let mut cmd = build_cmd();
        cmd.creation_flags(WINDOWS_CRON_CREATION_FLAGS);
        cmd.spawn()?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        build_cmd().spawn()?;
        Ok(())
    }
}

fn cap_dispatcher_logs(cron_dir: &Path) {
    for name in ["dispatcher.out.log", "dispatcher.err.log"] {
        let path = cron_dir.join(name);
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.len() > MAX_DISPATCHER_LOG_BYTES
        {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path);
        }
    }
}

pub fn current_utc_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_argv_matcher_parses_home_and_optional_now() {
        assert_eq!(
            argv_fast_internal_cron_tick(["lpm", "internal-cron-tick", "--home", "/tmp/home"]),
            Some((PathBuf::from("/tmp/home"), None))
        );
        assert_eq!(
            argv_fast_internal_cron_tick([
                "lpm",
                "internal-cron-tick",
                "--home",
                "/tmp/home",
                "--now",
                "1781517600"
            ]),
            Some((PathBuf::from("/tmp/home"), Some(1_781_517_600)))
        );
        assert_eq!(argv_fast_internal_cron_tick(["lpm", "cron", "list"]), None);
        assert_eq!(
            argv_fast_internal_cron_tick(["lpx", "internal-cron-tick", "--home", "/tmp/home"]),
            None,
            "lpx runs a package of that name"
        );
        assert_eq!(
            argv_fast_internal_cron_tick(["lpm", "internal-cron-tick"]),
            None
        );
    }

    #[test]
    fn windows_creation_flags_set_create_no_window_without_detached_process() {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        assert_ne!(WINDOWS_CRON_CREATION_FLAGS & CREATE_NO_WINDOW, 0);
        assert_eq!(WINDOWS_CRON_CREATION_FLAGS & DETACHED_PROCESS, 0);
    }
}
