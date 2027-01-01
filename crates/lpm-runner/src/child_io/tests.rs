use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(unix)]
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use lpm_common::secret_mask::register_active_patterns;
use lpm_common::secret_mask::{PatternSet, SecretInput};

use super::*;
#[cfg(unix)]
use crate::execution::ExecutionSignals;

fn test_secret_value() -> String {
    format!("{}9zXyAbCdEfGhIjKlMnOpQrSt", concat!("tok_", "test_"))
}

fn test_patterns() -> Vec<Arc<PatternSet>> {
    vec![PatternSet::build(&[SecretInput::value(
        "API_TOKEN",
        test_secret_value(),
    )])]
}

#[cfg(not(unix))]
mod fallback_tests {
    use super::*;
    use crate::execution::ExecutionSignals;
    use lpm_common::secret_mask::register_active_patterns;

    #[test]
    fn fallback_pre_spawn_stop_requested_returns_nonzero_or_error() {
        let stop = AtomicBool::new(true);
        let patterns = test_patterns();
        let _guard = register_active_patterns(Arc::clone(&patterns[0]));
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "echo ok"]);
        let result = run_cancellable(&mut cmd, &stop, None);
        if let Ok(status) = result {
            assert!(!status.success(), "pre-spawn stop must not report success");
        }
    }

    #[test]
    fn fallback_runs_command_with_explicit_patterns() {
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "exit 0"]);
        let status = run_with_patterns(&mut cmd, &patterns, &signals, ChildIoOptions::default())
            .expect("fallback run");
        assert!(status.success());
    }
}

#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Stdio;

    use crate::child_io::terminal::{
        OuterTerminalGuard, get_termios, open_pipe_cloexec, open_pty_pair, set_nonblocking,
    };

    fn read_fd_to_end(fd: OwnedFd) -> Vec<u8> {
        let mut file = std::fs::File::from(fd);
        let mut out = Vec::new();
        let _ = file.read_to_end(&mut out);
        out
    }

    #[test]
    fn fast_path_preserves_exit_code_and_signal_when_no_patterns_active() {
        let signals = ExecutionSignals::new().expect("signals");

        let mut ok_cmd = Command::new("/bin/sh");
        ok_cmd.args(["-c", "exit 42"]);
        let status = run_with_patterns(&mut ok_cmd, &[], &signals, ChildIoOptions::default())
            .expect("run ok");
        assert_eq!(status.code(), Some(42));

        let mut sig_cmd = Command::new("/bin/sh");
        sig_cmd.args(["-c", "kill -KILL $$"]);
        let sig_status = run_with_patterns(&mut sig_cmd, &[], &signals, ChildIoOptions::default())
            .expect("run sig");
        assert_eq!(sig_status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn pipe_mode_masks_raw_encoded_and_split_ansi_secrets_on_stdout_and_stderr() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        let script = format!(
            "printf 'raw=%s\\n' '{secret}'; \
             printf 'ansi=%s\\033[31m%s\\033[0m\\n' '{}' '{}'; \
             printf 'err=%s\\n' '{secret}' >&2",
            &secret[..6],
            &secret[6..]
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("pipe interposer");
        drop(out_w);
        drop(err_w);
        drop(in_r);

        assert_eq!(status.code(), Some(0));
        let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
        let stderr = String::from_utf8(read_fd_to_end(err_r)).expect("utf8 stderr");

        assert!(
            !stdout.contains(&secret),
            "stdout leaked secret: {stdout:?}"
        );
        assert!(
            !stderr.contains(&secret),
            "stderr leaked secret: {stderr:?}"
        );
        assert!(stdout.contains("raw=[hidden:API_TOKEN]"), "{stdout:?}");
        assert!(stdout.contains("ansi=[hidden:API_TOKEN]"), "{stdout:?}");
        assert!(stderr.contains("err=[hidden:API_TOKEN]"), "{stderr:?}");
    }

    #[test]
    fn pipe_mode_shared_stdout_stderr_preserves_exact_interleaved_line_order() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (shared_r, shared_w) = open_pipe_cloexec().expect("shared pipe");

        let script = format!(
            "i=0; while [ $i -lt 120 ]; do \
               printf 'O:%d:%s\\n' $i '{secret}'; \
               printf 'E:%d:%s\\n' $i '{secret}' >&2; \
               i=$((i+1)); \
             done"
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: shared_w.as_raw_fd(),
                stderr: shared_w.as_raw_fd(),
            },
        )
        .expect("shared pipe interposer");
        drop(shared_w);
        drop(in_r);

        assert_eq!(status.code(), Some(0));
        let combined = String::from_utf8(read_fd_to_end(shared_r)).expect("utf8");
        assert!(!combined.contains(&secret), "secret leaked");
        let lines: Vec<&str> = combined.lines().collect();
        assert_eq!(lines.len(), 240);
        for i in 0..120 {
            assert_eq!(lines[i * 2], format!("O:{i}:[hidden:API_TOKEN]"));
            assert_eq!(lines[i * 2 + 1], format!("E:{i}:[hidden:API_TOKEN]"));
        }
    }

    #[test]
    fn pipe_mode_idle_timers_release_short_partial_raw_and_long_partial_masked_without_deadlock() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, mut in_w) = {
            let (r, w) = open_pipe_cloexec().expect("in pipe");
            (r, std::fs::File::from(w))
        };
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Request-and-reply protocol: child prints a 3-byte prefix, waits for
        // a line on stdin; then prints a 6-byte prefix, waits for a line on
        // stdin; then prints the rest of the secret and exits.
        let p3 = secret[..3].to_owned();
        let p6 = secret[..6].to_owned();
        let rest = &secret[6..];
        let script = format!(
            "printf 'A:%s' '{p3}'; read _line; \
             printf '\\nB:%s' '{p6}'; read _line; \
             printf '%s\\n' '{rest}'"
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let timers = InterposerTimers {
            pipe_short_idle: Duration::from_millis(50),
            pipe_long_idle: Duration::from_millis(300),
            ..InterposerTimers::default()
        };

        let expected_short = format!("A:{p3}");
        let driver = std::thread::spawn(move || {
            let mut reader = std::fs::File::from(out_r);
            let mut acc = Vec::new();
            let mut buf = [0u8; 256];

            // Wait for 3-byte prefix `A:tok` released raw after 50 ms.
            let t0 = Instant::now();
            while !String::from_utf8_lossy(&acc).contains(&expected_short) {
                let n = reader.read(&mut buf).expect("read short release");
                assert!(n > 0, "unexpected EOF before short release");
                acc.extend_from_slice(&buf[..n]);
            }
            assert!(
                t0.elapsed() < Duration::from_millis(250),
                "short partial took too long: {:?}",
                t0.elapsed()
            );
            writeln!(in_w, "go1").expect("reply 1");

            // Wait for 6-byte prefix released as `B:[hidden]` after 300 ms.
            let t1 = Instant::now();
            while !String::from_utf8_lossy(&acc).contains("B:[hidden]") {
                let n = reader.read(&mut buf).expect("read long release");
                assert!(n > 0, "unexpected EOF before long release");
                acc.extend_from_slice(&buf[..n]);
            }
            assert!(
                t1.elapsed() >= Duration::from_millis(200),
                "long partial released too early: {:?}",
                t1.elapsed()
            );
            writeln!(in_w, "go2").expect("reply 2");

            let _ = reader.read_to_end(&mut acc);
            String::from_utf8(acc).expect("utf8")
        });

        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions {
                arg0: None,
                timers,
                null_stdin: false,
            },
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("req-reply interposer");
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = read_fd_to_end(err_r);

        assert_eq!(status.code(), Some(0));
        let output = driver.join().expect("driver thread");
        assert!(!output.contains(&secret), "secret leaked: {output:?}");
        assert!(
            !output.contains(&p6),
            "6-byte prefix leaked raw: {output:?}"
        );
        assert!(output.contains(&format!("A:{p3}")), "{output:?}");
        assert!(output.contains("B:[hidden]"), "{output:?}");
    }

    #[test]
    fn pipe_mode_slow_one_byte_trickle_never_leaks_more_than_three_prefix_bytes() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Write one byte every 60 ms (slower than the 50 ms short-idle timer).
        // Counting the whole partial match ensures at most 3 bytes ever appear.
        let mut script = String::from("printf 'k='; ");
        for ch in secret.chars().take(12) {
            script.push_str(&format!("printf '{ch}'; sleep 0.06; "));
        }
        script.push_str(&format!("printf '{}\\n'", &secret[12..]));

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("trickle run");
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = read_fd_to_end(err_r);

        assert_eq!(status.code(), Some(0));
        let output = String::from_utf8(read_fd_to_end(out_r)).expect("utf8");
        assert!(!output.contains(&secret), "full secret leaked: {output:?}");
        assert!(
            !output.contains(&secret[..4]),
            "4+ bytes of secret leaked during trickle: {output:?}"
        );
        assert!(output.contains("[hidden"), "expected mask in: {output:?}");
    }

    #[test]
    fn pipe_mode_broken_outer_reader_closes_child_side_so_flooding_child_exits() {
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Close outer stdout reader BEFORE spawning so writing outward hits EPIPE.
        drop(out_r);

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "yes 'hello world'"]);

        let started = Instant::now();
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("broken pipe run");
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = read_fd_to_end(err_r);

        assert!(
            started.elapsed() < Duration::from_secs(3),
            "flooding child hung after outer reader closed: {:?}",
            started.elapsed()
        );
        assert!(
            !status.success(),
            "child should fail on SIGPIPE/EPIPE, got {status:?}"
        );
    }

    #[test]
    fn pipe_mode_post_exit_drain_finishes_within_silence_cap_when_grandchild_holds_pipe_open() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Background grandchild inherits stdout and sleeps for 10s, while the
        // direct child prints a secret and exits immediately.
        let script = format!("sleep 10 & printf 'done=%s\\n' '{secret}'; exit 0");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let started = Instant::now();
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("post-exit drain");
        let elapsed = started.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = read_fd_to_end(err_r);

        assert_eq!(status.code(), Some(0));
        assert!(
            elapsed < Duration::from_secs(2),
            "relay waited for background grandchild instead of 250 ms drain cap: {elapsed:?}"
        );
        let out = String::from_utf8(read_fd_to_end(out_r)).expect("utf8");
        assert!(!out.contains(&secret), "secret leaked: {out:?}");
        assert!(out.contains("done=[hidden:API_TOKEN]"), "{out:?}");
    }

    #[test]
    fn pipe_mode_cancellable_flag_stops_running_child() {
        let patterns = test_patterns();
        let _guard = register_active_patterns(Arc::clone(&patterns[0]));
        let stop = Arc::new(AtomicBool::new(false));
        let stopper_flag = Arc::clone(&stop);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            stopper_flag.store(true, Ordering::Release);
        });

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let result = run_cancellable(&mut cmd, &stop, None);
        stopper.join().expect("stopper thread");

        assert!(result.is_ok(), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "cancellable child did not stop promptly: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn pipe_mode_respects_env_access_scope_denial_latch() {
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");
        let scope = crate::env_access::EnvAccessScope::default();
        let _binding = scope.bind();
        let _: Result<Option<()>, String> =
            crate::env_access::read_vaults(|| Err("approval denied".into()));

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo should-not-run"]);
        let err = run_with_patterns(&mut cmd, &patterns, &signals, ChildIoOptions::default())
            .expect_err("denied scope must refuse spawn");
        assert!(
            err.to_string().contains("approval denied"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn pty_mode_panic_hook_restores_outer_terminal_from_raw_mode() {
        let (_master, slave) = open_pty_pair().expect("openpty");
        let before = get_termios(slave.as_raw_fd()).expect("tcgetattr before");
        assert_ne!(before.c_lflag & libc::ECHO, 0, "fresh PTY starts echoed");
        assert_ne!(
            before.c_lflag & libc::ICANON,
            0,
            "fresh PTY starts canonical"
        );

        let mut guard = OuterTerminalGuard::try_claim(slave.as_raw_fd()).expect("claim tty");
        guard.enter_raw().expect("enter raw");
        let raw = get_termios(slave.as_raw_fd()).expect("tcgetattr raw");
        assert_eq!(raw.c_lflag & libc::ECHO, 0, "raw mode clears ECHO");
        assert_eq!(raw.c_lflag & libc::ICANON, 0, "raw mode clears ICANON");

        // Simulate panic hook firing while `guard` is still live.
        restore_terminal_on_panic();
        let restored = get_termios(slave.as_raw_fd()).expect("tcgetattr restored");
        assert_ne!(
            restored.c_lflag & libc::ECHO,
            0,
            "panic restore must re-enable ECHO"
        );
        assert_ne!(
            restored.c_lflag & libc::ICANON,
            0,
            "panic restore must re-enable ICANON"
        );
        drop(guard);
    }

    // -----------------------------------------------------------------------
    // Real controlling-terminal PTY end-to-end tests via env-gated self-reexec
    // -----------------------------------------------------------------------
    //
    // A real shell (bash/zsh) is the session leader of the outer PTY while LPM
    // runs in a non-orphaned child process group. On macOS, a session leader's
    // exit revokes the PTY (causing `ENOTTY` on subsequent `tcgetattr`/`FIONREAD`),
    // and POSIX silently discards `SIGTSTP`/`SIGTTIN`/`SIGTTOU` for orphaned
    // process groups. Our tiny `pty_session_host_helper` plays the outer shell:
    // it holds the session (`setsid` + `TIOCSCTTY`), spawns the relay helper in
    // its own process group, reports stops/exits over a pipe, and stays alive
    // until the test finishes inspecting `tcgetattr` / `FIONREAD`.

    const PTY_HELPER_ENV: &str = "LPM_TEST_CHILD_IO_PTY_SCENARIO";
    const PTY_HOST_ENV: &str = "LPM_TEST_CHILD_IO_PTY_HOST";
    const PTY_HOST_BG_ENV: &str = "LPM_TEST_CHILD_IO_PTY_HOST_BG";
    const PTY_HOST_CTL_FD_ENV: &str = "LPM_TEST_CHILD_IO_PTY_CTL_FD";
    const PTY_HOST_EVT_FD_ENV: &str = "LPM_TEST_CHILD_IO_PTY_EVT_FD";

    #[test]
    fn pty_session_host_helper() {
        let Ok(scenario) = std::env::var(PTY_HOST_ENV) else {
            return;
        };
        let start_bg = std::env::var(PTY_HOST_BG_ENV).as_deref() == Ok("1");
        let ctl_fd: libc::c_int = std::env::var(PTY_HOST_CTL_FD_ENV)
            .expect("ctl fd")
            .parse()
            .expect("parse ctl fd");
        let evt_fd: libc::c_int = std::env::var(PTY_HOST_EVT_FD_ENV)
            .expect("evt fd")
            .parse()
            .expect("parse evt fd");
        // SAFETY: Passed from test parent without CLOEXEC; re-enable CLOEXEC
        // immediately so the child relay helper never inherits host control fds.
        unsafe {
            libc::fcntl(ctl_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(evt_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // SAFETY: Passed from test parent without CLOEXEC.
        let ctl = unsafe { std::fs::File::from_raw_fd(ctl_fd) };
        // SAFETY: Passed from test parent without CLOEXEC.
        let mut evt = unsafe { std::fs::File::from_raw_fd(evt_fd) };

        // Ignore job-control and hang-up signals in the outer shell host so
        // `tcsetpgrp` works and the host reports `EXITED` after outer PTY HUP.
        // SAFETY: Standard shell setup for job control.
        unsafe {
            for sig in [
                libc::SIGTTOU,
                libc::SIGTTIN,
                libc::SIGTSTP,
                libc::SIGINT,
                libc::SIGHUP,
            ] {
                libc::signal(sig, libc::SIG_IGN);
            }
        }

        // Open `/dev/tty` (our outer PTY controlling terminal) for `tcsetpgrp`.
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .expect("host open /dev/tty");
        let tty_fd = tty.as_raw_fd();
        // SAFETY: `getpid` is always safe.
        let host_pid = unsafe { libc::getpid() };

        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "child_io::tests::unix_tests::pty_relay_subprocess_helper",
            "--nocapture",
        ])
        .env_remove(PTY_HOST_ENV)
        .env(PTY_HELPER_ENV, &scenario);
        // SAFETY: `setpgid(0, 0)`, `tcsetpgrp`, and signal reset are async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                libc::setpgid(0, 0);
                if !start_bg {
                    let _ = libc::tcsetpgrp(tty_fd, libc::getpid());
                }
                for sig in [
                    libc::SIGTTOU,
                    libc::SIGTTIN,
                    libc::SIGTSTP,
                    libc::SIGINT,
                    libc::SIGHUP,
                ] {
                    libc::signal(sig, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        #[expect(
            clippy::zombie_processes,
            reason = "reaped directly via waitpid(WNOHANG | WUNTRACED | WCONTINUED) in the loop below"
        )]
        let child = cmd.spawn().expect("host spawn relay helper");
        let child_pid = child.id() as libc::pid_t;
        // SAFETY: Race-free pgrp assignment with child's `setpgid(0, 0)`.
        unsafe {
            let _ = libc::setpgid(child_pid, child_pid);
            if start_bg {
                let _ = libc::tcsetpgrp(tty_fd, host_pid);
            } else {
                let _ = libc::tcsetpgrp(tty_fd, child_pid);
            }
        }

        let _ = writeln!(evt, "STARTED {child_pid}");
        let _ = evt.flush();

        // Spawn a tiny reader thread for commands (`FG`, `BG`, `KILL`, `QUIT`).
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(ctl);
            let mut line = String::new();
            while matches!(std::io::BufRead::read_line(&mut reader, &mut line), Ok(n) if n > 0) {
                let _ = cmd_tx.send(line.trim().to_owned());
                line.clear();
            }
        });

        let mut exited = false;
        loop {
            if !exited {
                let mut wstatus: libc::c_int = 0;
                // SAFETY: Polling our direct child with `WUNTRACED | WCONTINUED`.
                let waited = unsafe {
                    libc::waitpid(
                        child_pid,
                        &mut wstatus,
                        libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED,
                    )
                };
                if waited == child_pid {
                    if libc::WIFSTOPPED(wstatus) {
                        let sig = libc::WSTOPSIG(wstatus);
                        // Shell takes back foreground when job stops.
                        // SAFETY: `tty_fd` is our controlling terminal.
                        unsafe {
                            let _ = libc::tcsetpgrp(tty_fd, host_pid);
                        }
                        let _ = writeln!(evt, "STOPPED {sig}");
                        let _ = evt.flush();
                    } else if libc::WIFCONTINUED(wstatus) {
                        let _ = writeln!(evt, "CONTINUED");
                        let _ = evt.flush();
                    } else {
                        exited = true;
                        let code = if libc::WIFEXITED(wstatus) {
                            libc::WEXITSTATUS(wstatus)
                        } else if libc::WIFSIGNALED(wstatus) {
                            128 + libc::WTERMSIG(wstatus)
                        } else {
                            1
                        };
                        // Shell takes back foreground when job exits (keeps session alive!).
                        // SAFETY: `tty_fd` is our controlling terminal.
                        unsafe {
                            let _ = libc::tcsetpgrp(tty_fd, host_pid);
                        }
                        let _ = writeln!(evt, "EXITED {code}");
                        let _ = evt.flush();
                    }
                }
            }

            match cmd_rx.recv_timeout(Duration::from_millis(15)) {
                Ok(cmd_str) => match cmd_str.as_str() {
                    "FG" => unsafe {
                        let _ = libc::tcsetpgrp(tty_fd, child_pid);
                        let _ = libc::kill(-child_pid, libc::SIGCONT);
                    },
                    "BG" => unsafe {
                        let _ = libc::tcsetpgrp(tty_fd, host_pid);
                        let _ = libc::kill(-child_pid, libc::SIGCONT);
                    },
                    "TSTP" => unsafe {
                        let _ = libc::kill(-child_pid, libc::SIGTSTP);
                    },
                    "SIGQUIT" => unsafe {
                        let _ = libc::kill(-child_pid, libc::SIGQUIT);
                    },
                    "SIGHUP" => unsafe {
                        let _ = libc::kill(-child_pid, libc::SIGHUP);
                    },
                    "QUIT" => {
                        if !exited {
                            unsafe {
                                let _ = libc::kill(-child_pid, libc::SIGKILL);
                                let mut st = 0;
                                let _ = libc::waitpid(child_pid, &mut st, 0);
                            }
                        }
                        std::process::exit(0);
                    }
                    _ => {}
                },
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    if !exited {
                        unsafe {
                            let _ = libc::kill(-child_pid, libc::SIGKILL);
                            let mut st = 0;
                            let _ = libc::waitpid(child_pid, &mut st, 0);
                        }
                    }
                    std::process::exit(0);
                }
            }
        }
    }

    #[test]
    fn pty_relay_subprocess_helper() {
        let Ok(scenario) = std::env::var(PTY_HELPER_ENV) else {
            return;
        };
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let mut cmd = Command::new("/bin/sh");
        let script = match scenario.as_str() {
            "mask_and_dev_tty" => format!(
                "printf 'stdout=%s\\n' '{secret}'; \
                 printf 'devtty=%s\\n' '{secret}' > /dev/tty; \
                 if [ -t 0 ] && [ -t 1 ] && [ -t 2 ]; then printf 'ISATTY=111\\n'; fi"
            ),
            "winch" => String::from(
                "trap 'stty size; exit 0' WINCH; \
                 printf 'READY_WINCH\\n'; \
                 i=0; while [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; exit 2",
            ),
            "ctrl_c" => String::from("printf 'READY_CTRLC\\n'; sleep 30"),
            "ctrl_z_resize_fg" => {
                let done_file = std::env::var("LPM_TEST_DONE_FILE").expect("done file");
                format!(
                    "printf 'READY_Z:%s' '{}'; \
                     i=0; while [ ! -f '{done_file}' ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done; \
                     printf '\\nSIZE='; stty size",
                    &secret[..2]
                )
            }
            "bg_ttin_fg" => String::from(
                "printf 'READY_BG\\n'; \
                 IFS= read -r line; \
                 printf 'GOT:%s\\n' \"$line\"",
            ),
            "pollhup_stopped" => {
                let marker = std::env::var("LPM_TEST_HUP_MARKER").expect("marker path");
                // POSIX `sh` runs traps immediately while in `wait`, whereas a
                // foreground `sleep` defers trap execution until it finishes.
                format!(
                    "trap 'printf HUP > \"{marker}\"; exit 0' HUP; \
                     printf 'READY_HUP\\n'; \
                     sleep 30 & wait"
                )
            }
            "stdin_pipe_stdout_tty" => format!(
                "IFS= read -r line; \
                 printf 'IN=%s SECRET=%s\\n' \"$line\" '{secret}'"
            ),
            "mixed_out_tty_err_pipe" => format!(
                "printf 'OUT=%s\\n' '{secret}'; \
                 printf 'ERR=%s\\n' '{secret}' >&2"
            ),
            "mixed_out_pipe_err_tty" => format!(
                "printf 'OUT=%s\\n' '{secret}'; \
                 printf 'ERR=%s\\n' '{secret}' >&2"
            ),
            "keystroke_echo" => String::from(
                "printf 'READY_ECHO\\n'; \
                 IFS= read -r line; \
                 printf 'LINE=%s\\n' \"$line\"",
            ),
            "typeahead_exit" => String::from("printf 'FAST_DONE\\n'; sleep 0.15; exit 0"),
            "ctrl_z_bg_ttin_fg" => String::from(
                "printf 'READY_ZBG\\n'; \
                 IFS= read -r line; \
                 printf 'DONE_ZBG:%s\\n' \"$line\"",
            ),
            "arg0_check" => {
                let mut sh_cmd = Command::new("/bin/sh");
                sh_cmd.args(["-c", "printf 'ARG0=%s\\n' \"$0\""]);
                let status = run_with_patterns(
                    &mut sh_cmd,
                    &patterns,
                    &signals,
                    ChildIoOptions {
                        arg0: Some(std::ffi::OsStr::new("lpm-custom-arg0")),
                        timers: InterposerTimers::default(),
                        null_stdin: false,
                    },
                )
                .expect("arg0 run");
                std::process::exit(status.code().unwrap_or(1));
            }
            "ctrl_z_after_pty_run" => {
                // Run one full PTY interposer session to completion, then
                // block reading stdin so the test can send ^Z AFTER `child_io`
                // has returned and verify `SIGTSTP` was restored to `SIG_DFL`.
                let mut first = Command::new("/bin/sh");
                first.args(["-c", "printf 'FIRST_DONE\\n'"]);
                let st =
                    run_with_patterns(&mut first, &patterns, &signals, ChildIoOptions::default())
                        .expect("first pty run");
                assert_eq!(st.code(), Some(0));
                let _ = writeln!(std::io::stdout(), "AFTER_PTY_READY");
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                let _ = writeln!(std::io::stdout(), "AFTER_PTY_RESUMED:{}", line.trim());
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "external_sigtstp_fg" => {
                let done_file = std::env::var("LPM_TEST_DONE_FILE").expect("done file");
                format!(
                    "printf 'READY_EXT_TSTP\\n'; \
                     i=0; while [ ! -f '{done_file}' ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done; \
                     printf 'DONE_EXT_TSTP\\n'"
                )
            }
            "sigpipe_default_check" => {
                // Simulate Rust runtime ignoring SIGPIPE in the parent before
                // launching a foreground PTY child.
                // SAFETY: Setting SIGPIPE to SIG_IGN is async-signal-safe.
                unsafe {
                    libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                }
                let mut sh_cmd = Command::new("/bin/sh");
                sh_cmd.args(["-c", "kill -PIPE $$; printf 'SURVIVED_SIGPIPE\\n'"]);
                let st =
                    run_with_patterns(&mut sh_cmd, &patterns, &signals, ChildIoOptions::default())
                        .expect("sigpipe pty run");
                let code = if st.signal() == Some(libc::SIGPIPE) {
                    0
                } else {
                    42
                };
                std::process::exit(code);
            }
            "immediate_stty_loop" => {
                for i in 0..8 {
                    let mut sh_cmd = Command::new("/bin/sh");
                    sh_cmd.args([
                        "-c",
                        &format!("stty -echo && stty echo && printf 'STTY_OK_{i}\\n'"),
                    ]);
                    let st = run_with_patterns(
                        &mut sh_cmd,
                        &patterns,
                        &signals,
                        ChildIoOptions::default(),
                    )
                    .expect("stty pty run");
                    if st.code() != Some(0) {
                        std::process::exit(10 + i);
                    }
                }
                std::process::exit(0);
            }
            "shim_death_check" => {
                let mut sh_cmd = Command::new("/bin/sh");
                sh_cmd.args(["-c", "kill -KILL $PPID; sleep 1"]);
                let res =
                    run_with_patterns(&mut sh_cmd, &patterns, &signals, ChildIoOptions::default());
                match res {
                    Err(LpmError::Script(_)) => std::process::exit(0),
                    other => panic!("expected Err(LpmError::Script) on shim death, got {other:?}"),
                }
            }
            "pipe_tty_stdin_escape_check" => {
                let extra_fd = std::env::var("LPM_TEST_EXTRA_FD").unwrap_or_default();
                let extra_cmd = if extra_fd.is_empty() {
                    String::new()
                } else {
                    format!(
                        "(printf 'VIA_EXTRA=%s\\n' '{secret}' >&{extra_fd}) 2>/dev/null || true; "
                    )
                };
                format!(
                    "(printf 'VIA_STDIN=%s\\n' '{secret}' >&0) 2>/dev/null || true; \
                     (printf 'VIA_DEVTTY=%s\\n' '{secret}' >/dev/tty) 2>/dev/null || true; \
                     if t=$(tty 2>/dev/null); then (printf 'VIA_TTYNAME=%s\\n' '{secret}' >\"$t\") 2>/dev/null || true; fi; \
                     {extra_cmd}\
                     printf 'VIA_STDOUT=%s\\n' '{secret}'"
                )
            }
            "ctrl_z_stalled_stdout" => format!(
                "printf 'READY_STALL_Z\\n' >&2; \
                 i=0; while [ $i -lt 3000 ]; do printf 'FLOOD:%s:0123456789abcdef\\n' '{secret}'; i=$((i+1)); done; \
                 printf 'DONE_STALL_Z\\n' >&2"
            ),
            "post_exit_ctrl_z_stalled_stdout" => {
                // Exceed one outer pipe buffer (16 KiB on macOS, 64 KiB on Linux)
                // while staying under outer + relay chunk + inner pipe capacity
                // so the child exits before SIGTSTP.
                let lines = if cfg!(target_os = "macos") {
                    1000
                } else {
                    2500
                };
                format!(
                    "i=0; while [ $i -lt {lines} ]; do printf 'POSTZ:%s:0123456789abcdef\\n' '{secret}'; i=$((i+1)); done; \
                     printf 'POSTZ_CHILD_DONE\\n' >&2"
                )
            }
            "tstp_exit_race" => String::from(
                "sleep 30 & bg=$!; \
                 trap 'kill -9 $bg 2>/dev/null; exit 7' TSTP; \
                 printf 'READY_TSTP_EXIT\\n'; \
                 wait; exit 0",
            ),
            "tty_stdin_file_out_tty_err" => format!(
                "printf 'READY_FILE_OUT\\n' >&2; \
                 IFS= read -r line; \
                 printf 'GOT_FILE_OUT:%s\\nOUT_SECRET=%s\\n' \"$line\" '{secret}'; \
                 (printf 'VIA_STDIN=%s\\n' '{secret}' >&0) 2>/dev/null || true; \
                 (printf 'VIA_DEVTTY=%s\\n' '{secret}' >/dev/tty) 2>/dev/null || true; \
                 if t=$(tty 2>/dev/null); then (printf 'VIA_TTYNAME=%s\\n' '{secret}' >\"$t\") 2>/dev/null || true; fi"
            ),
            "tty_stdin_piped_out_fail_fast" => format!(
                "if IFS= read -r line; then printf 'READ_STDIN=%s\\n' \"$line\"; else printf 'STDIN_EOF=1\\n'; fi; \
                 if (IFS= read -r tline < /dev/tty) 2>/dev/null; then printf 'READ_TTY=%s\\n' \"$tline\"; else printf 'TTY_FAIL=1\\n'; fi; \
                 printf 'SECRET=%s\\n' '{secret}'"
            ),
            "pipe_detached_ctrl_z" => {
                let tick_file = std::env::var("LPM_TEST_TICK_FILE").expect("tick file");
                let done_file = std::env::var("LPM_TEST_DONE_FILE").expect("done file");
                format!(
                    "i=0; while [ $i -lt 240 ]; do \
                       printf . >> '{tick_file}'; \
                       if [ -f '{done_file}' ]; then break; fi; \
                       sleep 0.025; \
                       i=$((i+1)); \
                     done; \
                     printf 'PIPE_Z_DONE=%s\\n' '{secret}'"
                )
            }
            "detached_launcher_signal_check" => {
                let kind = std::env::var("LPM_TEST_LAUNCHER_KIND").expect("launcher kind");
                let pid_file = std::env::var("LPM_TEST_CHILD_PID_FILE").expect("pid file");
                let _guard = register_active_patterns(Arc::clone(&patterns[0]));
                let dir = tempfile::tempdir().expect("tempdir");
                let path = std::env::var("PATH").unwrap_or_default();
                let envs = std::collections::HashMap::new();
                let child_script = format!("echo $$ > '{pid_file}'; exec sleep 30");
                let shell_cmd = crate::shell::ShellCommand {
                    command: &child_script,
                    cwd: dir.path(),
                    path: &path,
                    envs: &envs,
                    remove_envs: &[],
                };
                let res = match kind.as_str() {
                    "capture" => crate::shell::spawn_shell_capture(&shell_cmd).map(|o| o.status),
                    "tee" => crate::shell::spawn_shell_tee(&shell_cmd).map(|o| o.status),
                    "pipe_mode" => {
                        let mut c = Command::new("/bin/sh");
                        c.args(["-c", &child_script]);
                        run_with_patterns(&mut c, &patterns, &signals, ChildIoOptions::default())
                    }
                    other => panic!("unknown launcher kind: {other}"),
                };
                match res {
                    Ok(st) => std::process::exit(st.code().unwrap_or(1)),
                    Err(LpmError::ExitCode(code)) => std::process::exit(code),
                    Err(err) => panic!("detached launcher error: {err}"),
                }
            }
            "detached_capture_ctrl_z" => {
                let tick_file = std::env::var("LPM_TEST_TICK_FILE").expect("tick file");
                let done_file = std::env::var("LPM_TEST_DONE_FILE").expect("done file");
                let _guard = register_active_patterns(Arc::clone(&patterns[0]));
                let dir = tempfile::tempdir().expect("tempdir");
                let path = std::env::var("PATH").unwrap_or_default();
                let envs = std::collections::HashMap::new();
                let capture_script = format!(
                    "i=0; while [ $i -lt 240 ]; do \
                       printf . >> '{tick_file}'; \
                       if [ -f '{done_file}' ]; then break; fi; \
                       sleep 0.025; \
                       i=$((i+1)); \
                     done; \
                     printf 'CAP_Z_DONE=%s\\n' '{secret}'"
                );
                let result = crate::shell::spawn_shell_capture(&crate::shell::ShellCommand {
                    command: &capture_script,
                    cwd: dir.path(),
                    path: &path,
                    envs: &envs,
                    remove_envs: &[],
                })
                .expect("spawn_shell_capture");
                assert!(result.status.success());
                assert!(result.stdout.contains("CAP_Z_DONE=[hidden:API_TOKEN]"));
                let _ = writeln!(std::io::stdout(), "CAPTURE_Z_OK");
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "nohup_ignored_sighup" => {
                // Simulate running under `nohup`: SIGHUP is ignored at startup.
                // Verify both an interposed `child_io` pipe run AND a later
                // plain `Command` preserve `SIG_IGN` on `SIGHUP`.
                // SAFETY: Setting `SIGHUP` to `SIG_IGN` in an isolated helper process.
                unsafe {
                    libc::signal(libc::SIGHUP, libc::SIG_IGN);
                }
                let mut first = Command::new("/bin/sh");
                first.args(["-c", "kill -HUP $$; printf 'INTERPOSED_SURVIVED\\n'"]);
                let st1 =
                    run_with_patterns(&mut first, &patterns, &signals, ChildIoOptions::default())
                        .expect("interposed nohup run");
                assert_eq!(st1.code(), Some(0), "interposed child died on ignored HUP");

                let out2 = Command::new("/bin/sh")
                    .args(["-c", "kill -HUP $$; printf 'PLAIN_SURVIVED\\n'"])
                    .output()
                    .expect("plain post-relay nohup run");
                assert_eq!(
                    out2.status.code(),
                    Some(0),
                    "plain child after relay lost SIG_IGN on SIGHUP"
                );
                let _ = std::io::stdout().write_all(&out2.stdout);
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "shell_capture_hardening" => {
                let extra_fd = std::env::var("LPM_TEST_EXTRA_FD").unwrap_or_default();
                let _guard = register_active_patterns(Arc::clone(&patterns[0]));
                let dir = tempfile::tempdir().expect("tempdir");
                let path = std::env::var("PATH").unwrap_or_default();
                let envs = std::collections::HashMap::new();
                let extra_cmd = if extra_fd.is_empty() {
                    String::new()
                } else {
                    format!(
                        "(printf 'VIA_EXTRA=%s\\n' '{secret}' >&{extra_fd}) 2>/dev/null || true; "
                    )
                };
                let capture_script = format!(
                    "(printf 'VIA_DEVTTY=%s\\n' '{secret}' >/dev/tty) 2>/dev/null || true; \
                     {extra_cmd}\
                     printf 'VIA_STDOUT=%s\\n' '{secret}'"
                );
                let result = crate::shell::spawn_shell_capture(&crate::shell::ShellCommand {
                    command: &capture_script,
                    cwd: dir.path(),
                    path: &path,
                    envs: &envs,
                    remove_envs: &[],
                })
                .expect("spawn_shell_capture");
                assert!(result.status.success());
                assert!(
                    !result.stdout.contains(&secret),
                    "captured stdout leaked secret: {:?}",
                    result.stdout
                );
                assert!(
                    result.stdout.contains("VIA_STDOUT=[hidden:API_TOKEN]"),
                    "captured stdout missing mask: {:?}",
                    result.stdout
                );
                let _ = writeln!(std::io::stdout(), "CAPTURE_OK");
                let _ = std::io::stdout().flush();
                std::process::exit(0);
            }
            "bg_tty_stdin_file_out" => String::from(
                "printf 'READY_BG_FILE\\n'; \
                 IFS= read -r line; \
                 printf 'GOT_BG_FILE:%s\\n' \"$line\"",
            ),
            "relative_cwd_path_check" => {
                let dir = std::env::var("LPM_TEST_REL_DIR").expect("rel dir");
                let mut rel_cmd = Command::new("mytool");
                rel_cmd.current_dir(&dir);
                rel_cmd.env("PATH", "./bin:/usr/bin:/bin");
                let st =
                    run_with_patterns(&mut rel_cmd, &patterns, &signals, ChildIoOptions::default())
                        .expect("relative cwd+PATH pty run");
                std::process::exit(st.code().unwrap_or(1));
            }
            "large_paste_check" => format!(
                "printf 'READY_PASTE\\n'; \
                 count=0; \
                 while IFS= read -r line; do \
                   if [ \"$line\" = 'END_PASTE' ]; then break; fi; \
                   count=$((count + ${{#line}})); \
                 done; \
                 printf 'PASTE_TOTAL=%s SECRET=%s\\n' \"$count\" '{secret}'"
            ),
            other => panic!("unknown scenario: {other}"),
        };
        cmd.args(["-c", &script]);

        let status = run_with_patterns(&mut cmd, &patterns, &signals, ChildIoOptions::default());
        match status {
            Ok(st) => {
                let code = st
                    .code()
                    .unwrap_or_else(|| st.signal().map_or(1, |s| 128 + s));
                std::process::exit(code);
            }
            Err(LpmError::ExitCode(code)) => std::process::exit(code),
            Err(err) => panic!("helper failed: {err}"),
        }
    }

    struct PtyTestHarness {
        host: std::process::Child,
        master: Option<OwnedFd>,
        slave: Option<OwnedFd>,
        ctl_w: std::fs::File,
        evt_rx: std::sync::mpsc::Receiver<String>,
    }

    impl PtyTestHarness {
        fn spawn(
            scenario: &str,
            stdin_override: Option<Stdio>,
            stdout_override: Option<Stdio>,
            stderr_override: Option<Stdio>,
            extra_env: &[(&str, &str)],
            start_background: bool,
        ) -> Self {
            let (master, slave) = open_pty_pair().expect("outer openpty");
            let ws = libc::winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: Valid `winsize` on newly opened master PTY.
            unsafe {
                libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws);
            }
            set_nonblocking(master.as_raw_fd(), true).expect("nonblocking outer master");

            let (ctl_r, ctl_w) = open_pipe_cloexec().expect("ctl pipe");
            let (evt_r, evt_w) = open_pipe_cloexec().expect("evt pipe");
            // Clear CLOEXEC on the ends inherited by the session host.
            let ctl_r_raw = ctl_r.as_raw_fd();
            let evt_w_raw = evt_w.as_raw_fd();
            // SAFETY: Valid owned pipe descriptors.
            unsafe {
                libc::fcntl(ctl_r_raw, libc::F_SETFD, 0);
                libc::fcntl(evt_w_raw, libc::F_SETFD, 0);
            }

            let exe = std::env::current_exe().expect("current_exe");
            let mut cmd = Command::new(exe);
            cmd.args([
                "--exact",
                "child_io::tests::unix_tests::pty_session_host_helper",
                "--nocapture",
            ])
            .env(PTY_HOST_ENV, scenario)
            .env(PTY_HOST_BG_ENV, if start_background { "1" } else { "0" })
            .env(PTY_HOST_CTL_FD_ENV, ctl_r_raw.to_string())
            .env(PTY_HOST_EVT_FD_ENV, evt_w_raw.to_string());
            for &(k, v) in extra_env {
                cmd.env(k, v);
            }

            let slave_raw = slave.as_raw_fd();
            let dup_slave = || -> Stdio {
                // SAFETY: Duplicating `slave` for the subprocess stdio.
                let fd = unsafe { libc::fcntl(slave_raw, libc::F_DUPFD_CLOEXEC, 3) };
                assert!(fd >= 0);
                // SAFETY: Fresh owned fd.
                Stdio::from(unsafe { OwnedFd::from_raw_fd(fd) })
            };

            cmd.stdin(stdin_override.unwrap_or_else(&dup_slave));
            cmd.stdout(stdout_override.unwrap_or_else(&dup_slave));
            cmd.stderr(stderr_override.unwrap_or_else(&dup_slave));

            // Make the host the session leader of `slave`.
            // SAFETY: Only async-signal-safe syscalls inside `pre_exec`.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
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
                    if libc::ioctl(slave_raw, tiocsctty, 0 as libc::c_int) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            let host = cmd.spawn().expect("spawn pty session host");
            drop(ctl_r);
            drop(evt_w);

            let (evt_tx, evt_rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                let mut reader = std::io::BufReader::new(std::fs::File::from(evt_r));
                let mut line = String::new();
                while matches!(std::io::BufRead::read_line(&mut reader, &mut line), Ok(n) if n > 0)
                {
                    let _ = evt_tx.send(line.trim().to_owned());
                    line.clear();
                }
            });

            let started = evt_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("host STARTED event");
            assert!(
                started.starts_with("STARTED "),
                "unexpected event: {started}"
            );

            Self {
                host,
                master: Some(master),
                slave: Some(slave),
                ctl_w: std::fs::File::from(ctl_w),
                evt_rx,
            }
        }

        fn master(&self) -> &OwnedFd {
            self.master.as_ref().expect("master open")
        }

        fn slave(&self) -> &OwnedFd {
            self.slave.as_ref().expect("slave open")
        }

        fn send_host_cmd(&mut self, line: &str) {
            let _ = writeln!(self.ctl_w, "{line}");
            let _ = self.ctl_w.flush();
        }

        fn wait_event_matching(
            &self,
            prefix: &str,
            raw: &mut Vec<u8>,
            timeout: Duration,
        ) -> Option<String> {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if let Some(master) = &self.master {
                    drain_master_nonblocking(master, raw);
                }
                match self.evt_rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(ev) if ev.starts_with(prefix) => {
                        if let Some(master) = &self.master {
                            drain_master_nonblocking(master, raw);
                        }
                        return Some(ev);
                    }
                    Ok(_) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return None,
                }
            }
            None
        }

        fn settle_master(&self, raw: &mut Vec<u8>) {
            let settle = Instant::now() + Duration::from_millis(120);
            while Instant::now() < settle {
                if let Some(master) = &self.master
                    && drain_master_nonblocking(master, raw) == 0
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }

        fn wait_exit(&self, raw: &mut Vec<u8>, timeout: Duration) -> i32 {
            let ev = self
                .wait_event_matching("EXITED ", raw, timeout)
                .expect("relay did not emit EXITED within timeout");
            self.settle_master(raw);
            ev["EXITED ".len()..].parse().expect("exit code")
        }
    }

    impl Drop for PtyTestHarness {
        fn drop(&mut self) {
            // Close the outer PTY fds before waiting on the session-leader host:
            // on macOS, `exit()` in a PTY session leader can block in kernel
            // `ttywait()` while `master` stays open with unread output.
            self.master = None;
            self.slave = None;
            self.send_host_cmd("QUIT");
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.host.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.host.kill();
            let _ = self.host.wait();
        }
    }

    fn drain_master_nonblocking(master: &OwnedFd, buf: &mut Vec<u8>) -> usize {
        let mut total = 0;
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: `master` is non-blocking and `chunk` is writable.
            let n =
                unsafe { libc::read(master.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                buf.extend_from_slice(&chunk[..n as usize]);
                total += n as usize;
            } else {
                break;
            }
        }
        total
    }

    fn read_master_until(
        master: &OwnedFd,
        buf: &mut Vec<u8>,
        needle: &[u8],
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            drain_master_nonblocking(master, buf);
            if buf.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
            let mut pfd = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Valid single `pollfd`.
            unsafe {
                libc::poll(&mut pfd, 1, 20);
            }
        }
        drain_master_nonblocking(master, buf);
        buf.windows(needle.len()).any(|w| w == needle)
    }

    fn write_master(master: &OwnedFd, bytes: &[u8]) {
        let mut off = 0;
        while off < bytes.len() {
            // SAFETY: Valid fd and byte slice.
            let n = unsafe {
                libc::write(
                    master.as_raw_fd(),
                    bytes[off..].as_ptr().cast(),
                    bytes.len() - off,
                )
            };
            assert!(n > 0, "write to outer master failed");
            off += n as usize;
        }
    }

    #[test]
    fn pty_mode_masks_stdout_and_dev_tty_writes_and_restores_outer_terminal_modes() {
        let secret = test_secret_value();
        let harness = PtyTestHarness::spawn("mask_and_dev_tty", None, None, None, &[], false);
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(10));
        assert_eq!(code, 0);

        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "PTY leaked secret: {text:?}");
        assert!(text.contains("stdout=[hidden:API_TOKEN]"), "{text:?}");
        assert!(
            text.contains("devtty=[hidden:API_TOKEN]"),
            "/dev/tty must pass through masker: {text:?}"
        );
        assert!(
            text.contains("ISATTY=111"),
            "child must see TTY fds: {text:?}"
        );

        let after = get_termios(harness.slave().as_raw_fd()).expect("tcgetattr after");
        assert_ne!(after.c_lflag & libc::ECHO, 0, "outer ECHO must be restored");
        assert_ne!(
            after.c_lflag & libc::ICANON,
            0,
            "outer ICANON must be restored"
        );
    }

    #[test]
    fn pty_mode_propagates_sigwinch_window_resize_to_child() {
        let harness = PtyTestHarness::spawn("winch", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_WINCH",
                Duration::from_secs(5)
            ),
            "child never printed READY_WINCH: {}",
            String::from_utf8_lossy(&raw)
        );

        let new_ws = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: Valid `winsize` on outer master triggers `SIGWINCH` on relay.
        unsafe {
            assert_eq!(
                libc::ioctl(harness.master().as_raw_fd(), libc::TIOCSWINSZ, &new_ws),
                0
            );
        }

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("40 120"),
            "resized dimensions did not reach child: {text:?}"
        );
    }

    #[test]
    fn pty_mode_ctrl_c_terminates_child_and_restores_outer_terminal() {
        let harness = PtyTestHarness::spawn("ctrl_c", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_CTRLC",
                Duration::from_secs(5)
            ),
            "child never ready"
        );

        write_master(harness.master(), &[0x03]); // Ctrl-C
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 130, "expected 128+SIGINT, got {code}");

        let after = get_termios(harness.slave().as_raw_fd()).expect("tcgetattr after ctrl-c");
        assert_ne!(after.c_lflag & libc::ECHO, 0, "ECHO restored after Ctrl-C");
        assert_ne!(
            after.c_lflag & libc::ICANON,
            0,
            "ICANON restored after Ctrl-C"
        );
    }

    #[test]
    fn pty_mode_ctrl_z_flushes_held_bytes_restores_terminal_and_resumes_on_fg_with_resize() {
        let secret = test_secret_value();
        let dir = tempfile::tempdir().expect("tempdir");
        let done_path = dir.path().join("done.flag");
        let done_str = done_path.to_str().expect("utf8 done path");
        let mut harness = PtyTestHarness::spawn(
            "ctrl_z_resize_fg",
            None,
            None,
            None,
            &[("LPM_TEST_DONE_FILE", done_str)],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_Z:",
                Duration::from_secs(5)
            ),
            "child never ready: {}",
            String::from_utf8_lossy(&raw)
        );

        // Send Ctrl-Z while the 2-byte partial prefix may still be held.
        write_master(harness.master(), &[0x1a]);

        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(10))
            .unwrap_or_else(|| {
                panic!(
                    "relay must mirror SIGTSTP; master output: {:?}",
                    String::from_utf8_lossy(&raw)
                )
            });
        assert_eq!(
            stopped,
            format!("STOPPED {}", libc::SIGTSTP),
            "expected SIGTSTP stop"
        );

        // Held 2-byte prefix must have been flushed BEFORE stopping, and outer
        // terminal must be restored to cooked mode while stopped.
        let before_cont = String::from_utf8_lossy(&raw).into_owned();
        assert!(
            before_cont.contains(&format!("READY_Z:{}", &secret[..2])),
            "held short prefix must flush before stop: {before_cont:?}"
        );
        let while_stopped =
            get_termios(harness.slave().as_raw_fd()).expect("tcgetattr while stopped");
        assert_ne!(
            while_stopped.c_lflag & libc::ECHO,
            0,
            "outer ECHO must be restored while stopped"
        );
        assert_ne!(
            while_stopped.c_lflag & libc::ICANON,
            0,
            "outer ICANON must be restored while stopped"
        );

        // Resize the outer terminal while stopped, then resume in foreground (`fg`).
        let resized = libc::winsize {
            ws_row: 33,
            ws_col: 101,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: Valid `winsize` on outer master.
        unsafe {
            assert_eq!(
                libc::ioctl(harness.master().as_raw_fd(), libc::TIOCSWINSZ, &resized),
                0
            );
        }
        harness.send_host_cmd("FG");
        std::fs::write(&done_path, b"done").expect("write done flag");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(10));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("SIZE=33 101"),
            "resize performed while stopped must reach child on resume: {text:?}"
        );
    }

    #[test]
    fn pty_mode_started_in_background_triggers_sigttin_on_tty_read_and_resumes_on_fg() {
        let mut harness = PtyTestHarness::spawn("bg_ttin_fg", None, None, None, &[], true);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_BG",
                Duration::from_secs(5)
            ),
            "bg child never ready: {}",
            String::from_utf8_lossy(&raw)
        );

        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("background child reading TTY must mirror SIGTTIN");
        assert_eq!(
            stopped,
            format!("STOPPED {}", libc::SIGTTIN),
            "expected SIGTTIN stop"
        );

        // Resume in foreground (`fg`), wait briefly for raw mode, and send a line.
        harness.send_host_cmd("FG");
        std::thread::sleep(Duration::from_millis(80));
        write_master(harness.master(), b"resumed-line\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("GOT:resumed-line"),
            "resumed child did not receive foreground input: {text:?}"
        );
    }

    #[test]
    fn pty_mode_outer_hup_sends_sighup_to_child() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("hup.txt");
        let marker_str = marker.to_str().expect("utf8 path");

        let mut harness = PtyTestHarness::spawn(
            "pollhup_stopped",
            None,
            None,
            None,
            &[("LPM_TEST_HUP_MARKER", marker_str)],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_HUP",
                Duration::from_secs(5)
            ),
            "hup child never ready"
        );

        // Closing the outer master triggers SIGHUP/EOF on the controlling terminal.
        harness.slave = None;
        harness.master = None;

        let ev = harness.wait_event_matching("EXITED ", &mut raw, Duration::from_secs(5));
        assert!(
            ev.is_some(),
            "relay did not exit promptly after outer PTY hangup"
        );
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap_or_default(),
            "HUP",
            "child did not receive SIGHUP on outer hangup"
        );
    }

    #[test]
    fn pty_mode_stdin_pipe_with_stdout_tty_never_enters_raw_mode_and_masks_output() {
        let secret = test_secret_value();
        let (in_r, mut in_w) = {
            let (r, w) = open_pipe_cloexec().expect("in pipe");
            (r, std::fs::File::from(w))
        };
        let harness = PtyTestHarness::spawn(
            "stdin_pipe_stdout_tty",
            Some(Stdio::from(in_r)),
            None,
            None,
            &[],
            false,
        );

        // Give helper a moment to start, verify outer terminal stayed cooked,
        // then feed piped stdin.
        std::thread::sleep(Duration::from_millis(80));
        let during = get_termios(harness.slave().as_raw_fd()).expect("tcgetattr during");
        assert_ne!(
            during.c_lflag & libc::ICANON,
            0,
            "outer terminal must NOT enter raw mode when stdin is a pipe"
        );
        assert_ne!(
            during.c_lflag & libc::ECHO,
            0,
            "outer ECHO must stay untouched when stdin is a pipe"
        );

        writeln!(in_w, "piped-payload").expect("write stdin pipe");
        drop(in_w);

        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "secret leaked: {text:?}");
        assert!(
            text.contains("IN=piped-payload SECRET=[hidden:API_TOKEN]"),
            "{text:?}"
        );
    }

    #[test]
    fn pty_mode_mixed_stdout_tty_and_stderr_pipe_masks_both_streams_independently() {
        let secret = test_secret_value();
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");
        let harness = PtyTestHarness::spawn(
            "mixed_out_tty_err_pipe",
            None,
            None,
            Some(Stdio::from(err_w)),
            &[],
            false,
        );

        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);
        let tty_text = String::from_utf8_lossy(&raw);
        let err_text = String::from_utf8(read_fd_to_end(err_r)).expect("utf8 err");

        assert!(!tty_text.contains(&secret), "tty leaked: {tty_text:?}");
        assert!(!err_text.contains(&secret), "err leaked: {err_text:?}");
        assert!(tty_text.contains("OUT=[hidden:API_TOKEN]"), "{tty_text:?}");
        assert!(
            !tty_text.contains("ERR="),
            "stderr bled into tty: {tty_text:?}"
        );
        assert!(err_text.contains("ERR=[hidden:API_TOKEN]"), "{err_text:?}");
    }

    #[test]
    fn pty_mode_mixed_stdout_pipe_and_stderr_tty_keeps_outer_terminal_cooked_and_masks_both() {
        let secret = test_secret_value();
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let harness = PtyTestHarness::spawn(
            "mixed_out_pipe_err_tty",
            None,
            Some(Stdio::from(out_w)),
            None,
            &[],
            false,
        );

        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        let after = get_termios(harness.slave().as_raw_fd()).expect("tcgetattr");
        drop(harness);
        assert_eq!(code, 0);
        assert_ne!(after.c_lflag & libc::ICANON, 0);

        let out_text = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 out");
        let err_tty = String::from_utf8_lossy(&raw);
        assert!(
            !out_text.contains(&secret),
            "stdout pipe leaked: {out_text:?}"
        );
        assert!(!err_tty.contains(&secret), "stderr tty leaked: {err_tty:?}");
        assert!(out_text.contains("OUT=[hidden:API_TOKEN]"), "{out_text:?}");
        assert!(err_tty.contains("ERR=[hidden:API_TOKEN]"), "{err_tty:?}");
    }

    #[test]
    fn pty_mode_keystroke_echo_passes_ordinary_chars_immediately_and_masks_typed_secret() {
        let secret = test_secret_value();
        let harness = PtyTestHarness::spawn("keystroke_echo", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_ECHO",
                Duration::from_secs(5)
            ),
            "echo child never ready"
        );

        // Wait until raw mode is active, then type a 2-byte prefix of the secret
        // (ordinary text under 4 bytes) and measure echo latency.
        std::thread::sleep(Duration::from_millis(50));
        let t0 = Instant::now();
        write_master(harness.master(), b"to");
        assert!(
            read_master_until(harness.master(), &mut raw, b"to", Duration::from_secs(2)),
            "keystroke echo did not arrive"
        );
        let echo_ms = t0.elapsed();
        assert!(
            echo_ms < Duration::from_millis(150),
            "ordinary 2-byte keystroke echo was delayed: {echo_ms:?}"
        );

        // Type the rest of the secret + newline; neither echo nor `LINE=...` may leak it.
        write_master(harness.master(), &secret.as_bytes()[2..]);
        write_master(harness.master(), b"\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "typed secret leaked: {text:?}");
        assert!(text.contains("LINE=[hidden:API_TOKEN]"), "{text:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pty_mode_recovers_unconsumed_typeahead_via_tiocsti_on_macos() {
        let harness = PtyTestHarness::spawn("typeahead_exit", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"FAST_DONE",
                Duration::from_secs(5)
            ),
            "fast child never ready"
        );

        // Send typeahead while the child is sleeping before exit (never reads stdin).
        write_master(harness.master(), b"next-cmd\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);

        // Unread bytes pushed back via TIOCSTI must wait in the outer PTY's input queue.
        let mut waiting: libc::c_int = 0;
        // SAFETY: `FIONREAD` reads queued input byte count from valid PTY fd.
        assert_eq!(
            unsafe { libc::ioctl(harness.slave().as_raw_fd(), libc::FIONREAD, &mut waiting) },
            0
        );
        assert!(
            waiting >= "next-cmd\n".len() as libc::c_int,
            "expected recovered typeahead in outer PTY input queue, got {waiting} bytes"
        );
    }

    #[test]
    fn pty_mode_ctrl_z_then_bg_triggers_sigttin_and_fg_completes_read() {
        let mut harness = PtyTestHarness::spawn("ctrl_z_bg_ttin_fg", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_ZBG",
                Duration::from_secs(5)
            ),
            "child never ready"
        );

        // 1. Ctrl-Z stops the foreground child.
        write_master(harness.master(), &[0x1a]);
        let stopped_tstp = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("expected SIGTSTP stop");
        assert_eq!(stopped_tstp, format!("STOPPED {}", libc::SIGTSTP));

        // 2. Resume in background (`bg`): shim takes inner PTY fg and sends
        //    SIGCONT, so the child's `read` immediately raises `SIGTTIN`.
        harness.send_host_cmd("BG");
        let stopped_ttin = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("expected SIGTTIN stop after bg");
        assert_eq!(stopped_ttin, format!("STOPPED {}", libc::SIGTTIN));

        // 3. Resume in foreground (`fg`) and provide the input line.
        harness.send_host_cmd("FG");
        std::thread::sleep(Duration::from_millis(80));
        write_master(harness.master(), b"after-bg\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("DONE_ZBG:after-bg"),
            "child did not complete read after bg->fg: {text:?}"
        );
    }

    #[test]
    fn pty_mode_preserves_explicit_arg0_through_session_leader_shim() {
        let harness = PtyTestHarness::spawn("arg0_check", None, None, None, &[], false);
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("ARG0=lpm-custom-arg0"),
            "explicit arg0 lost: {text:?}"
        );
    }

    #[test]
    fn pipe_mode_multi_pattern_set_idle_release_never_leaks_either_secret() {
        let secret_a = format!("{}a1b2c3d4e5f6g7h8i9j0", concat!("tok_", "setA_"));
        let secret_b = format!("{}z9y8x7w6v5u4t3s2r1q0", concat!("tok_", "setB_"));
        let set_a = PatternSet::build(&[SecretInput::value("SET_A", secret_a.clone())]);
        let set_b = PatternSet::build(&[SecretInput::value("SET_B", secret_b.clone())]);

        let timers = InterposerTimers {
            pipe_short_idle: Duration::from_millis(40),
            pipe_long_idle: Duration::from_millis(120),
            ..InterposerTimers::default()
        };

        for patterns in [
            vec![Arc::clone(&set_a), Arc::clone(&set_b)],
            vec![Arc::clone(&set_b), Arc::clone(&set_a)],
        ] {
            let signals = ExecutionSignals::new().expect("signals");
            let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
            drop(in_w);
            let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
            let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

            // Trickle both secrets across an idle gap longer than `pipe_long_idle`.
            let script = format!(
                "printf '%s' '{}'; sleep 0.16; printf '%s\\n' '{}'; \
                 printf '%s' '{}'; sleep 0.16; printf '%s\\n' '{}'",
                &secret_a[..8],
                &secret_a[8..],
                &secret_b[..8],
                &secret_b[8..],
            );
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &script]);

            let status = run_with_test_fds(
                &mut cmd,
                &patterns,
                &signals,
                ChildIoOptions {
                    arg0: None,
                    timers,
                    null_stdin: false,
                },
                TestOuterFds {
                    stdin: in_r.as_raw_fd(),
                    stdout: out_w.as_raw_fd(),
                    stderr: err_w.as_raw_fd(),
                },
            )
            .expect("multi-set pipe run");
            drop(out_w);
            drop(err_w);
            drop(in_r);

            assert_eq!(status.code(), Some(0));
            let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
            let _ = read_fd_to_end(err_r);
            assert!(!stdout.contains(&secret_a), "secret_a leaked: {stdout:?}");
            assert!(!stdout.contains(&secret_b), "secret_b leaked: {stdout:?}");
            assert!(
                !stdout.contains(&secret_a[..10]),
                "prefix of secret_a leaked: {stdout:?}"
            );
            assert!(
                !stdout.contains(&secret_b[..10]),
                "prefix of secret_b leaked: {stdout:?}"
            );
        }
    }

    #[test]
    fn pty_mode_restores_sigtstp_disposition_so_ctrl_z_works_after_run() {
        let mut harness =
            PtyTestHarness::spawn("ctrl_z_after_pty_run", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"AFTER_PTY_READY",
                Duration::from_secs(5)
            ),
            "helper never finished first PTY run: {}",
            String::from_utf8_lossy(&raw)
        );

        // Send ^Z AFTER `child_io::run_with_patterns` has already returned.
        write_master(harness.master(), &[0x1a]);
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("SIGTSTP must still stop the process after a PTY run returns");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));

        harness.send_host_cmd("FG");
        std::thread::sleep(Duration::from_millis(50));
        write_master(harness.master(), b"ok\n");
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("AFTER_PTY_RESUMED:ok"), "{text:?}");
    }

    #[test]
    fn pty_mode_external_sigtstp_stops_once_and_resumes_cleanly_on_fg() {
        let dir = tempfile::tempdir().expect("tempdir");
        let done_path = dir.path().join("done.flag");
        let done_str = done_path.to_str().expect("utf8 done path");
        let mut harness = PtyTestHarness::spawn(
            "external_sigtstp_fg",
            None,
            None,
            None,
            &[("LPM_TEST_DONE_FILE", done_str)],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_EXT_TSTP",
                Duration::from_secs(5)
            ),
            "helper never ready"
        );

        // Send external `kill(-pgid, SIGTSTP)` (not ^Z through raw stdin).
        harness.send_host_cmd("TSTP");
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("external SIGTSTP must suspend the relay and child");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));

        harness.send_host_cmd("FG");

        // After `fg`, let the resumed child run briefly to catch any spurious
        // second `STOPPED`, then signal completion via `done_path`.
        let release_at = Instant::now() + Duration::from_millis(150);
        let mut released = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_second_stop = false;
        let mut exit_code = None;
        while Instant::now() < deadline {
            if !released && Instant::now() >= release_at {
                std::fs::write(&done_path, b"done").expect("write done flag");
                released = true;
            }
            if let Some(m) = harness.master.as_ref() {
                drain_master_nonblocking(m, &mut raw);
            }
            match harness.evt_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(ev) if ev.starts_with("STOPPED ") => {
                    saw_second_stop = true;
                    harness.send_host_cmd("FG");
                }
                Ok(ev) if ev.starts_with("EXITED ") => {
                    exit_code = ev
                        .strip_prefix("EXITED ")
                        .and_then(|s| s.parse::<i32>().ok());
                    break;
                }
                _ => {}
            }
        }
        harness.settle_master(&mut raw);
        assert!(!saw_second_stop, "external SIGTSTP + fg stopped twice");
        assert_eq!(exit_code, Some(0));
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("DONE_EXT_TSTP"), "{text:?}");
    }

    #[test]
    fn pty_mode_resets_sigpipe_to_default_even_when_parent_ignores_sigpipe() {
        let harness = PtyTestHarness::spawn("sigpipe_default_check", None, None, None, &[], false);
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(
            code,
            0,
            "child must terminate on SIGPIPE instead of inheriting SIG_IGN: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    #[test]
    fn pty_mode_immediate_stty_toggles_at_startup_never_trigger_sigttou() {
        let harness = PtyTestHarness::spawn("immediate_stty_loop", None, None, None, &[], false);
        let mut raw = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_stop = false;
        let mut exit_code = None;
        while Instant::now() < deadline {
            if let Some(m) = harness.master.as_ref() {
                drain_master_nonblocking(m, &mut raw);
            }
            match harness.evt_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(ev) if ev.starts_with("STOPPED ") => {
                    saw_stop = true;
                    break;
                }
                Ok(ev) if ev.starts_with("EXITED ") => {
                    exit_code = ev
                        .strip_prefix("EXITED ")
                        .and_then(|s| s.parse::<i32>().ok());
                    break;
                }
                _ => {}
            }
        }
        harness.settle_master(&mut raw);
        assert!(
            !saw_stop,
            "foreground child hit spurious SIGTTOU at startup"
        );
        assert_eq!(exit_code, Some(0));
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("STTY_OK_7"), "{text:?}");
    }

    #[test]
    fn pipe_mode_stop_requested_drains_large_shutdown_output_masked_without_deadlock() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Drain stdout concurrently on a reader thread so OS pipe capacity never stalls.
        let reader_handle = std::thread::spawn(move || read_fd_to_end(out_r));
        let err_handle = std::thread::spawn(move || read_fd_to_end(err_r));

        // On SIGTERM, emit >128 KiB of shutdown output containing the secret, then exit 0.
        let line = format!("SHUTDOWN_CHUNK:{secret}:0123456789abcdef0123456789abcdef\\n");
        let script = format!(
            "trap 'i=0; while [ $i -lt 2500 ]; do printf \"{line}\"; i=$((i+1)); done; exit 0' TERM; \
             printf 'READY_STOP\\n'; \
             sleep 30 & wait"
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            stop_trigger.store(true, Ordering::Release);
        });

        let start = Instant::now();
        let status = run_cancellable_with_test_fds(
            &mut cmd,
            &patterns,
            &stop,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("pipe stop run");
        let elapsed = start.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);

        let stdout = String::from_utf8(reader_handle.join().expect("join stdout")).expect("utf8");
        let _ = err_handle.join().expect("join stderr");

        assert!(
            elapsed < Duration::from_secs(4),
            "pipe stop deadlocked or stalled: {elapsed:?}"
        );
        assert_eq!(status.code(), Some(0));
        assert!(!stdout.contains(&secret), "shutdown output leaked secret");
        assert!(
            stdout.matches("[hidden:API_TOKEN]").count() >= 2500,
            "shutdown output was truncated: got {} masked lines",
            stdout.matches("[hidden:API_TOKEN]").count()
        );
    }

    #[test]
    fn pipe_mode_trivial_child_exits_without_idle_shutdown_delay() {
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "true"]);

        let timers = InterposerTimers {
            post_exit_drain: Duration::from_millis(500),
            post_exit_max_drain: Duration::from_secs(2),
            ..InterposerTimers::default()
        };
        let t0 = Instant::now();
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions {
                arg0: None,
                timers,
                null_stdin: false,
            },
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("trivial pipe run");
        let elapsed = t0.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = read_fd_to_end(out_r);
        let _ = read_fd_to_end(err_r);

        assert_eq!(status.code(), Some(0));
        assert!(
            elapsed < Duration::from_millis(350),
            "trivial pipe child hit post_exit_drain delay (parent kept pipe write end?): {elapsed:?}"
        );
    }

    #[test]
    fn pipe_mode_chattering_orphan_respects_post_exit_max_drain_cap() {
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");
        let drain_out = std::thread::spawn(move || read_fd_to_end(out_r));
        let drain_err = std::thread::spawn(move || read_fd_to_end(err_r));

        // Background orphan emits a byte every 10ms for 4s while the direct child exits immediately.
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "(i=0; while [ $i -lt 400 ]; do printf x; sleep 0.01; i=$((i+1)); done) & exit 0",
        ]);

        let timers = InterposerTimers {
            post_exit_drain: Duration::from_millis(200),
            post_exit_max_drain: Duration::from_millis(300),
            ..InterposerTimers::default()
        };
        let t0 = Instant::now();
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions {
                arg0: None,
                timers,
                null_stdin: false,
            },
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("orphan chatter run");
        let elapsed = t0.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);
        let _ = drain_out.join();
        let _ = drain_err.join();

        assert_eq!(status.code(), Some(0));
        assert!(
            elapsed < Duration::from_secs(1),
            "chattering orphan defeated post_exit_max_drain cap: {elapsed:?}"
        );
    }

    #[test]
    fn pty_mode_non_controlling_tty_stdout_does_not_suspend_with_sigttin() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (outer_master, outer_slave) = open_pty_pair().expect("non-ctty outer pty");
        set_nonblocking(outer_master.as_raw_fd(), true).expect("nonblocking");

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("printf 'NON_CTTY=%s\\n' '{secret}'")]);

        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: outer_slave.as_raw_fd(),
                stderr: outer_slave.as_raw_fd(),
            },
        )
        .expect("non-ctty pty run");

        assert_eq!(status.code(), Some(0));
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                &outer_master,
                &mut raw,
                b"NON_CTTY=",
                Duration::from_secs(2)
            ),
            "expected NON_CTTY output from non-controlling outer PTY"
        );
        drain_master_nonblocking(&outer_master, &mut raw);
        drop(outer_slave);
        drop(in_r);
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "secret leaked: {text:?}");
        assert!(text.contains("NON_CTTY=[hidden:API_TOKEN]"), "{text:?}");
    }

    #[test]
    fn pty_mode_shim_death_returns_error_instead_of_success() {
        let harness = PtyTestHarness::spawn("shim_death_check", None, None, None, &[], false);
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(
            code,
            0,
            "helper panicked because shim death did not return Err(LpmError::Script): {}",
            String::from_utf8_lossy(&raw)
        );
    }

    #[test]
    fn pre_spawn_stop_requested_returns_nonzero_exit_status() {
        let stop = AtomicBool::new(true);
        let mut fast_cmd = Command::new("/bin/sh");
        fast_cmd.args(["-c", "exit 0"]);
        let fast_status = run_cancellable(&mut fast_cmd, &stop, None).expect("fast pre-spawn stop");
        assert!(
            !fast_status.success(),
            "fast path pre-spawn stop must return non-zero"
        );

        let patterns = test_patterns();
        let _guard = register_active_patterns(Arc::clone(&patterns[0]));
        let mut interposed_cmd = Command::new("/bin/sh");
        interposed_cmd.args(["-c", "exit 0"]);
        let interposed_status =
            run_cancellable(&mut interposed_cmd, &stop, None).expect("interposed pre-spawn stop");
        assert!(
            !interposed_status.success(),
            "interposed pre-spawn stop must return non-zero"
        );
    }

    #[test]
    fn pty_mode_tty_stdin_with_piped_outputs_masks_dev_tty_and_blocks_extra_fds() {
        let secret = test_secret_value();
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");
        let (extra_r, extra_w) = open_pipe_cloexec().expect("extra pipe");
        let extra_w_raw = extra_w.as_raw_fd();
        // Deliberately clear CLOEXEC on `extra_w` to verify pipe mode closes
        // inherited extra writable descriptors before exec.
        // SAFETY: Valid owned descriptor.
        unsafe {
            libc::fcntl(extra_w_raw, libc::F_SETFD, 0);
        }
        let extra_fd_str = extra_w_raw.to_string();

        let harness = PtyTestHarness::spawn(
            "pipe_tty_stdin_escape_check",
            None, // stdin = outer PTY slave!
            Some(Stdio::from(out_w)),
            Some(Stdio::from(err_w)),
            &[("LPM_TEST_EXTRA_FD", &extra_fd_str)],
            false,
        );
        drop(extra_w);

        let mut outer_tty_raw = Vec::new();
        let code = harness.wait_exit(&mut outer_tty_raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);

        let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
        let stderr = String::from_utf8(read_fd_to_end(err_r)).expect("utf8 stderr");
        let extra = String::from_utf8(read_fd_to_end(extra_r)).expect("utf8 extra");
        let tty_text = String::from_utf8_lossy(&outer_tty_raw);

        assert!(!stdout.contains(&secret), "stdout leaked: {stdout:?}");
        assert!(!stderr.contains(&secret), "stderr leaked: {stderr:?}");
        assert!(
            !tty_text.contains(&secret),
            "pipe mode child bypassed masking via >&0 or /dev/tty: {tty_text:?}"
        );
        assert!(
            !extra.contains(&secret),
            "pipe mode child bypassed masking via inherited extra fd: {extra:?}"
        );
        assert!(
            stdout.contains("VIA_STDOUT=[hidden:API_TOKEN]"),
            "{stdout:?}"
        );
    }

    #[test]
    fn pipe_mode_stalled_outer_stdout_cancels_promptly_on_stop_requested() {
        let patterns = test_patterns();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (_out_r, out_w) = open_pipe_cloexec().expect("stalled out pipe");
        let (_err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Child floods stdout (exceeding OS pipe buffer) while `_out_r` is
        // intentionally never read.
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "dd if=/dev/zero bs=4096 count=256 2>/dev/null | tr '\\0' 'A'",
        ]);

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            stop_trigger.store(true, Ordering::Release);
        });

        let t0 = Instant::now();
        let _status = run_cancellable_with_test_fds(
            &mut cmd,
            &patterns,
            &stop,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("cancelled stalled stdout");
        let elapsed = t0.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);

        assert!(
            elapsed < Duration::from_secs(2),
            "stalled outer stdout hung past stop_requested: {elapsed:?}"
        );
    }

    #[test]
    fn pty_mode_resolves_relative_program_using_command_cwd_and_relative_path() {
        use std::os::unix::fs::PermissionsExt;

        let secret = test_secret_value();
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir(&bin_dir).expect("mkdir bin");
        let tool = bin_dir.join("mytool");
        std::fs::write(
            &tool,
            format!("#!/bin/sh\nprintf 'REL_TOOL=%s\\n' '{secret}'\n"),
        )
        .expect("write tool");
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let dir_str = dir.path().to_str().expect("utf8 tempdir");
        let harness = PtyTestHarness::spawn(
            "relative_cwd_path_check",
            None,
            None,
            None,
            &[("LPM_TEST_REL_DIR", dir_str)],
            false,
        );
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "secret leaked: {text:?}");
        assert!(text.contains("REL_TOOL=[hidden:API_TOKEN]"), "{text:?}");
    }

    #[test]
    fn pty_mode_large_input_paste_and_output_do_not_deadlock() {
        let secret = test_secret_value();
        let harness = PtyTestHarness::spawn("large_paste_check", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_PASTE",
                Duration::from_secs(5)
            ),
            "paste helper never ready"
        );

        std::thread::sleep(Duration::from_millis(50));
        // Send 64 lines x 128 bytes (= 8 KiB, exceeding the 4 KiB stdin
        // staging buffer while keeping each line under POSIX `MAX_CANON`).
        let mut payload = Vec::with_capacity(64 * 129 + 16);
        for _ in 0..64 {
            payload.extend_from_slice(&[b'x'; 128]);
            payload.push(b'\n');
        }
        payload.extend_from_slice(b"END_PASTE\n");
        for chunk in payload.chunks(512) {
            write_master(harness.master(), chunk);
            drain_master_nonblocking(harness.master(), &mut raw);
            std::thread::sleep(Duration::from_millis(2));
        }

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains(&secret), "secret leaked: {text:?}");
        assert!(text.contains("SECRET=[hidden:API_TOKEN]"), "{text:?}");
        assert!(text.contains("PASTE_TOTAL=8192"), "{text:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pty_mode_typeahead_containing_secret_is_not_pushed_back_via_tiocsti() {
        let secret = test_secret_value();
        let harness = PtyTestHarness::spawn("typeahead_exit", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"FAST_DONE",
                Duration::from_secs(5)
            ),
            "fast child never ready"
        );

        // Send typeahead containing a secret while the child sleeps before exit.
        let payload = format!("{secret}\n");
        write_master(harness.master(), payload.as_bytes());

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        assert_eq!(code, 0);

        // Secret-bearing typeahead must be dropped rather than pushed back via TIOCSTI.
        let mut waiting: libc::c_int = 0;
        // SAFETY: Valid PTY fd for FIONREAD.
        assert_eq!(
            unsafe { libc::ioctl(harness.slave().as_raw_fd(), libc::FIONREAD, &mut waiting) },
            0
        );
        assert_eq!(
            waiting, 0,
            "secret-bearing typeahead must not be pushed back via TIOCSTI, got {waiting} bytes"
        );
    }

    #[test]
    fn pty_mode_ctrl_z_behind_stalled_stdout_pipe_suspends_promptly_and_resumes_on_fg() {
        let secret = test_secret_value();
        let (out_r, out_w) = open_pipe_cloexec().expect("stalled out pipe");

        // `stdout` is an unread pipe (like `lpm run build | less`), `stderr`
        // and `stdin` are the outer PTY.
        let mut harness = PtyTestHarness::spawn(
            "ctrl_z_stalled_stdout",
            None,
            Some(Stdio::from(out_w)),
            None,
            &[],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_STALL_Z",
                Duration::from_secs(5)
            ),
            "stalled stdout helper never ready: {}",
            String::from_utf8_lossy(&raw)
        );
        // Let the child fill the outer stdout pipe completely while nobody reads `out_r`.
        std::thread::sleep(Duration::from_millis(120));

        // Send `SIGTSTP` while `out_w` is full — must suspend promptly instead of hanging.
        let t0 = Instant::now();
        harness.send_host_cmd("TSTP");
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(2))
            .expect("SIGTSTP behind a full outer stdout pipe must suspend promptly");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "SIGTSTP took too long behind full pipe: {:?}",
            t0.elapsed()
        );

        // Now start draining `out_r` (simulating `fg` resuming `less`) and resume the relay.
        let drain_handle = std::thread::spawn(move || read_fd_to_end(out_r));
        harness.send_host_cmd("FG");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(6));
        drop(harness);
        let stdout = String::from_utf8(drain_handle.join().expect("join stdout")).expect("utf8");
        let tty_text = String::from_utf8_lossy(&raw);

        assert_eq!(code, 0);
        assert!(tty_text.contains("DONE_STALL_Z"), "{tty_text:?}");
        assert!(!stdout.contains(&secret), "secret leaked into stdout pipe");
        assert!(
            stdout.matches("[hidden:API_TOKEN]").count() >= 3000,
            "resumed stdout pipe lost lines across SIGTSTP: got {}",
            stdout.matches("[hidden:API_TOKEN]").count()
        );
    }

    #[test]
    fn pipe_mode_stalled_outer_pipe_after_child_exit_does_not_busy_spin_cpu() {
        fn self_cpu_time() -> Duration {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
            // SAFETY: Valid `rusage` buffer for `RUSAGE_SELF`.
            assert_eq!(
                unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
                0
            );
            // SAFETY: `getrusage` succeeded.
            let usage = unsafe { usage.assume_init() };
            let secs = (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec).max(0) as u64;
            let usecs = (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec).max(0) as u64;
            Duration::from_secs(secs) + Duration::from_micros(usecs)
        }

        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Child writes ~90 KiB (> OS pipe buffer) and exits, firing `SIGCHLD`
        // onto `wake_fd` while `out_r` stays unread for 400 ms.
        let line = format!("SPIN:{secret}:0123456789abcdef0123456789abcdef\\n");
        let script = format!("i=0; while [ $i -lt 1600 ]; do printf \"{line}\"; i=$((i+1)); done");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        let reader_handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            read_fd_to_end(out_r)
        });
        let err_handle = std::thread::spawn(move || read_fd_to_end(err_r));

        let cpu_before = self_cpu_time();
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("stalled pipe run");
        let cpu_delta = self_cpu_time().saturating_sub(cpu_before);
        drop(out_w);
        drop(err_w);
        drop(in_r);

        let stdout = String::from_utf8(reader_handle.join().expect("join stdout")).expect("utf8");
        let _ = err_handle.join();

        assert_eq!(status.code(), Some(0));
        assert!(
            cpu_delta < Duration::from_millis(200),
            "relay busy-spun CPU while waiting on stalled outer pipe: cpu={cpu_delta:?}"
        );
        assert!(!stdout.contains(&secret), "secret leaked");
        assert_eq!(
            stdout.matches("[hidden:API_TOKEN]").count(),
            1600,
            "trailing masked output was dropped behind stalled outer pipe"
        );
    }

    #[test]
    fn pipe_mode_slow_downstream_reader_receives_all_trailing_output_after_child_exit() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let signals = ExecutionSignals::new().expect("signals");

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Child writes 1,800 lines (~100 KiB) and exits immediately.
        let line = format!("SLOW:{secret}:0123456789abcdef0123456789abcdef\\n");
        let script = format!("i=0; while [ $i -lt 1800 ]; do printf \"{line}\"; i=$((i+1)); done");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        // Slow downstream reader consumes only 8 KiB every 60 ms (~750 ms total,
        // intentionally exceeding both tight post_exit_drain and post_exit_max_drain).
        let reader_handle = std::thread::spawn(move || {
            let mut file = std::fs::File::from(out_r);
            let mut out = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match file.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        out.extend_from_slice(&chunk[..n]);
                        std::thread::sleep(Duration::from_millis(60));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            out
        });
        let err_handle = std::thread::spawn(move || read_fd_to_end(err_r));

        let timers = InterposerTimers {
            post_exit_drain: Duration::from_millis(80),
            post_exit_max_drain: Duration::from_millis(160),
            ..InterposerTimers::default()
        };
        let status = run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions {
                arg0: None,
                timers,
                null_stdin: false,
            },
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("slow reader pipe run");
        drop(out_w);
        drop(err_w);
        drop(in_r);

        let stdout = String::from_utf8(reader_handle.join().expect("join stdout")).expect("utf8");
        let _ = err_handle.join();

        assert_eq!(status.code(), Some(0));
        assert!(!stdout.contains(&secret), "secret leaked");
        assert_eq!(
            stdout.matches("[hidden:API_TOKEN]").count(),
            1800,
            "slow downstream reader lost trailing output after child exit"
        );
    }

    #[test]
    fn pty_mode_tty_stdin_with_file_stdout_started_in_background_stops_with_sigttin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("dev.log");
        let out_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .expect("open out log");
        let err_file = out_file.try_clone().expect("clone err log");

        // Mirrors `lpm run dev > dev.log 2>&1 &`: stdin is the outer TTY,
        // stdout & stderr are regular files, started in background.
        let mut harness = PtyTestHarness::spawn(
            "bg_tty_stdin_file_out",
            None,
            Some(Stdio::from(out_file)),
            Some(Stdio::from(err_file)),
            &[],
            true,
        );
        let mut raw = Vec::new();
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("background job with TTY stdin and file stdout must stop on SIGTTIN");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTTIN));

        harness.send_host_cmd("FG");
        std::thread::sleep(Duration::from_millis(80));
        write_master(harness.master(), b"fg-input\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);
        let log_text = std::fs::read_to_string(&log_path).expect("read dev.log");
        assert!(
            log_text.contains("GOT_BG_FILE:fg-input"),
            "resumed file-redirected job did not receive fg input: {log_text:?}"
        );
    }

    #[test]
    fn pty_mode_external_sigtstp_while_child_exits_preserves_exit_code_instead_of_shim_error() {
        let mut harness = PtyTestHarness::spawn("tstp_exit_race", None, None, None, &[], false);
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_TSTP_EXIT",
                Duration::from_secs(5)
            ),
            "tstp_exit_race helper never ready"
        );

        harness.send_host_cmd("TSTP");
        // Under heavy CPU load, the child's trap exit can take longer than the
        // 100 ms `EXTERNAL_TSTP_WAIT` window, causing the relay to mirror
        // `STOPPED` before `EXITED 7` arrives. Resume via `FG` if that happens
        // so the test still verifies exit code 7 instead of `ShimError`.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut exit_code = None;
        while Instant::now() < deadline {
            if let Some(m) = harness.master.as_ref() {
                drain_master_nonblocking(m, &mut raw);
            }
            match harness.evt_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(ev) if ev.starts_with("STOPPED ") => harness.send_host_cmd("FG"),
                Ok(ev) if ev.starts_with("EXITED ") => {
                    exit_code = ev
                        .strip_prefix("EXITED ")
                        .and_then(|s| s.parse::<i32>().ok());
                    break;
                }
                _ => {}
            }
        }
        harness.settle_master(&mut raw);
        assert_eq!(
            exit_code,
            Some(7),
            "child exit during external SIGTSTP wait must preserve exit code 7 instead of ShimError: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    #[test]
    fn pty_mode_tty_stdin_with_file_stdout_and_tty_stderr_reads_stdin_without_hanging() {
        let secret = test_secret_value();
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("out.log");
        let out_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .expect("open out.log");

        // Mirrors `lpm run x > out.log`: stdin and stderr share the outer TTY,
        // stdout is a regular file.
        let harness = PtyTestHarness::spawn(
            "tty_stdin_file_out_tty_err",
            None,
            Some(Stdio::from(out_file)),
            None,
            &[],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"READY_FILE_OUT",
                Duration::from_secs(5)
            ),
            "file-stdout child never ready: {}",
            String::from_utf8_lossy(&raw)
        );

        std::thread::sleep(Duration::from_millis(50));
        write_master(harness.master(), b"hello-file\n");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);

        let log_text = std::fs::read_to_string(&log_path).expect("read out.log");
        let tty_text = String::from_utf8_lossy(&raw);
        assert!(
            !log_text.contains(&secret),
            "out.log leaked secret: {log_text:?}"
        );
        assert!(
            !tty_text.contains(&secret),
            "outer tty leaked secret: {tty_text:?}"
        );
        assert!(
            log_text.contains("GOT_FILE_OUT:hello-file"),
            "stdin input did not reach child: {log_text:?}"
        );
        assert!(
            log_text.contains("OUT_SECRET=[hidden:API_TOKEN]"),
            "stdout file missing masked secret: {log_text:?}"
        );
        assert!(
            tty_text.contains("VIA_TTYNAME=[hidden:API_TOKEN]"),
            "$(tty) write must route through masked inner PTY: {tty_text:?}"
        );
    }

    #[test]
    fn pty_mode_tty_stdin_with_piped_stdout_fails_fast_on_stdin_and_dev_tty_without_hanging_or_echoing()
     {
        let secret = test_secret_value();

        // Case 1: `lpm run x | tee log` (stdin=TTY, stdout=pipe, stderr=TTY).
        // Case 2: `lpm run x 2>&1 | cat` (stdin=TTY, stdout=pipe, stderr=pipe).
        // Case 3: `lpm run x | tee log &` (background job — must never steal shell input).
        for (stderr_is_tty, start_bg) in [(true, false), (false, false), (true, true)] {
            let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
            let (err_r, err_w) = if stderr_is_tty {
                (None, None)
            } else {
                let (r, w) = open_pipe_cloexec().expect("err pipe");
                (Some(r), Some(w))
            };
            let harness = PtyTestHarness::spawn(
                "tty_stdin_piped_out_fail_fast",
                None,
                Some(Stdio::from(out_w)),
                err_w.map(Stdio::from),
                &[],
                start_bg,
            );
            // Queue a line on the outer PTY to prove neither foreground nor
            // background piped jobs steal shell input or echo passwords.
            write_master(harness.master(), b"shell-only-input\n");

            let mut raw = Vec::new();
            let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
            let after = get_termios(harness.slave().as_raw_fd()).expect("tcgetattr after");
            drop(harness);
            assert_eq!(code, 0);
            assert_ne!(
                after.c_lflag & libc::ICANON,
                0,
                "outer terminal must remain cooked when stdout is piped"
            );

            let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
            if let Some(er) = err_r {
                let _ = read_fd_to_end(er);
            }
            let tty_text = String::from_utf8_lossy(&raw);
            assert!(!stdout.contains(&secret), "stdout pipe leaked: {stdout:?}");
            assert!(
                !tty_text.contains(&secret),
                "outer tty leaked: {tty_text:?}"
            );
            assert!(
                !stdout.contains("shell-only-input"),
                "piped-stdout job stole outer terminal input (stderr_tty={stderr_is_tty}, bg={start_bg}): {stdout:?}"
            );
            assert!(
                stdout.contains("STDIN_EOF=1"),
                "piped-stdout child stdin must fail fast with EOF: {stdout:?}"
            );
            assert!(
                stdout.contains("TTY_FAIL=1"),
                "piped-stdout child /dev/tty read must fail fast with ENXIO: {stdout:?}"
            );
            assert!(
                stdout.contains("SECRET=[hidden:API_TOKEN]"),
                "stdout missing masked secret: {stdout:?}"
            );
        }

        // Also verify `>$(tty)`, `>&0`, `>/dev/tty`, and extra fds leak nothing
        // when `stdout = pipe, stderr = TTY` (`lpm run x | tee log`).
        {
            let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
            let harness = PtyTestHarness::spawn(
                "pipe_tty_stdin_escape_check",
                None,
                Some(Stdio::from(out_w)),
                None,
                &[],
                false,
            );
            let mut raw = Vec::new();
            let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
            drop(harness);
            assert_eq!(code, 0);

            let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
            let tty_text = String::from_utf8_lossy(&raw);
            assert!(!stdout.contains(&secret), "stdout pipe leaked: {stdout:?}");
            assert!(
                !tty_text.contains(&secret),
                "piped-stdout stderr-tty child bypassed masking via >&0, /dev/tty, or $(tty): {tty_text:?}"
            );
            assert!(
                stdout.contains("VIA_STDOUT=[hidden:API_TOKEN]"),
                "{stdout:?}"
            );
        }
    }

    #[test]
    fn pipe_mode_post_exit_stop_on_exact_read_buf_boundary_does_not_hang() {
        // Test both 16 KiB (macOS default pipe size / `READ_BUF_BYTES`) and
        // 64 KiB (Linux default pipe size) with a short expanding secret so
        // `pending_out` exceeds `READ_BUF_BYTES` right as the pipe fills.
        let short_secret = "abcdef";
        let patterns = vec![PatternSet::build(&[SecretInput::value(
            "SHORT_BOUNDARY_KEY",
            short_secret,
        )])];

        for raw_len in [16_384usize, 65_536usize] {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_trigger = Arc::clone(&stop);

            let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
            drop(in_w);
            let (_out_r, out_w) = open_pipe_cloexec().expect("stalled out pipe");
            let (_err_r, err_w) = open_pipe_cloexec().expect("err pipe");

            let pad = raw_len - (short_secret.len() + 2);
            let script = format!(
                "dd if=/dev/zero bs=1 count={pad} 2>/dev/null | tr '\\0' ' '; printf ' {short_secret} '"
            );
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &script]);

            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                stop_trigger.store(true, Ordering::Release);
            });

            let t0 = Instant::now();
            let _status = run_cancellable_with_test_fds(
                &mut cmd,
                &patterns,
                &stop,
                ChildIoOptions::default(),
                TestOuterFds {
                    stdin: in_r.as_raw_fd(),
                    stdout: out_w.as_raw_fd(),
                    stderr: err_w.as_raw_fd(),
                },
            )
            .expect("cancelled exact-boundary stalled backlog");
            let elapsed = t0.elapsed();
            drop(out_w);
            drop(err_w);
            drop(in_r);

            assert!(
                elapsed < Duration::from_secs(2),
                "post-exit stop hung on exact {raw_len}-byte READ_BUF_BYTES boundary: {elapsed:?}"
            );
        }
    }

    #[test]
    fn pty_mode_ctrl_z_during_post_exit_stalled_backlog_suspends_and_resumes_cleanly() {
        let secret = test_secret_value();
        let (out_r, out_w) = open_pipe_cloexec().expect("stalled out pipe");

        let mut harness = PtyTestHarness::spawn(
            "post_exit_ctrl_z_stalled_stdout",
            None,
            Some(Stdio::from(out_w)),
            None,
            &[],
            false,
        );
        let mut raw = Vec::new();
        assert!(
            read_master_until(
                harness.master(),
                &mut raw,
                b"POSTZ_CHILD_DONE",
                Duration::from_secs(5)
            ),
            "post-exit stall child never finished: {}",
            String::from_utf8_lossy(&raw)
        );
        // Wait briefly so the child has definitely exited while the relay is
        // holding queued backlog behind the unread outer stdout pipe.
        std::thread::sleep(Duration::from_millis(120));

        let t0 = Instant::now();
        harness.send_host_cmd("TSTP");
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(2))
            .expect("SIGTSTP during post-exit backlog drain must suspend LPM");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "post-exit SIGTSTP stalled: {:?}",
            t0.elapsed()
        );

        let drain_handle = std::thread::spawn(move || read_fd_to_end(out_r));
        harness.send_host_cmd("FG");

        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        let stdout = String::from_utf8(drain_handle.join().expect("join stdout")).expect("utf8");
        assert_eq!(code, 0);
        assert!(!stdout.contains(&secret), "secret leaked into stdout pipe");
        let expected_lines = if cfg!(target_os = "macos") {
            1000
        } else {
            2500
        };
        assert_eq!(
            stdout.matches("[hidden:API_TOKEN]").count(),
            expected_lines,
            "post-exit SIGTSTP + FG lost masked output lines"
        );
    }

    #[test]
    fn detached_capture_tee_and_pipe_mode_terminate_on_sigquit_and_sighup_and_pause_on_ctrl_z() {
        // 1. Verify SIGQUIT and SIGHUP terminate detached `setsid` children for
        //    `spawn_shell_capture`, `spawn_shell_tee`, and `child_io` pipe mode
        //    instead of leaving orphaned children alive.
        for kind in ["capture", "tee", "pipe_mode"] {
            for sig_cmd in ["SIGQUIT", "SIGHUP"] {
                let dir = tempfile::tempdir().expect("tempdir");
                let pid_path = dir.path().join("child.pid");
                let pid_str = pid_path.to_str().expect("utf8 pid path");
                let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
                let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

                let mut harness = PtyTestHarness::spawn(
                    "detached_launcher_signal_check",
                    Some(Stdio::null()),
                    Some(Stdio::from(out_w)),
                    Some(Stdio::from(err_w)),
                    &[
                        ("LPM_TEST_LAUNCHER_KIND", kind),
                        ("LPM_TEST_CHILD_PID_FILE", pid_str),
                    ],
                    false,
                );

                // Wait until the grandchild writes its pid.
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut child_pid: Option<libc::pid_t> = None;
                while Instant::now() < deadline {
                    if let Ok(text) = std::fs::read_to_string(&pid_path)
                        && let Ok(pid) = text.trim().parse::<libc::pid_t>()
                    {
                        child_pid = Some(pid);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                let child_pid = child_pid.expect("detached grandchild wrote its pid");

                let mut raw = Vec::new();
                harness.send_host_cmd(sig_cmd);
                let _code = harness.wait_exit(&mut raw, Duration::from_secs(5));
                drop(harness);
                let _ = read_fd_to_end(out_r);
                let _ = read_fd_to_end(err_r);

                // Verify the grandchild pid is gone (clean up if a regression left it alive).
                let gone_deadline = Instant::now() + Duration::from_secs(2);
                let mut alive = true;
                while Instant::now() < gone_deadline {
                    // SAFETY: `kill(pid, 0)` probes liveness without signaling.
                    let rc = unsafe { libc::kill(child_pid, 0) };
                    if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                    {
                        alive = false;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                if alive {
                    // SAFETY: Clean up leaked test process before failing.
                    unsafe {
                        libc::kill(-child_pid, libc::SIGKILL);
                        libc::kill(child_pid, libc::SIGKILL);
                    }
                }
                assert!(
                    !alive,
                    "detached {kind} child (pid {child_pid}) survived {sig_cmd}"
                );
            }
        }

        // 2. Verify `spawn_shell_capture` pauses its detached `setsid` child on
        //    `SIGTSTP` (`SIGSTOP`) and resumes it on `FG` (`SIGCONT`).
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let tick_path = dir.path().join("cap_ticks.txt");
            let done_path = dir.path().join("cap_done.flag");
            let tick_str = tick_path.to_str().expect("utf8 tick path");
            let done_str = done_path.to_str().expect("utf8 done path");
            let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
            let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

            let mut harness = PtyTestHarness::spawn(
                "detached_capture_ctrl_z",
                Some(Stdio::null()),
                Some(Stdio::from(out_w)),
                Some(Stdio::from(err_w)),
                &[
                    ("LPM_TEST_TICK_FILE", tick_str),
                    ("LPM_TEST_DONE_FILE", done_str),
                ],
                false,
            );

            let wait_ticks = |min_bytes: u64| -> u64 {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if let Ok(meta) = std::fs::metadata(&tick_path)
                        && meta.len() >= min_bytes
                    {
                        return meta.len();
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                std::fs::metadata(&tick_path).map_or(0, |m| m.len())
            };

            assert!(wait_ticks(2) >= 2, "capture child never started ticking");
            let mut raw = Vec::new();
            harness.send_host_cmd("TSTP");
            let stopped = harness
                .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
                .expect("capture helper must stop on SIGTSTP");
            assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));

            std::thread::sleep(Duration::from_millis(50));
            let paused_len = std::fs::metadata(&tick_path).map_or(0, |m| m.len());
            std::thread::sleep(Duration::from_millis(200));
            let still_paused_len = std::fs::metadata(&tick_path).map_or(0, |m| m.len());
            assert_eq!(
                still_paused_len, paused_len,
                "detached capture child kept running after SIGTSTP"
            );

            harness.send_host_cmd("FG");
            assert!(
                wait_ticks(paused_len + 2) >= paused_len + 2,
                "detached capture child did not resume on FG"
            );

            std::fs::write(&done_path, b"done").expect("write done flag");
            let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
            drop(harness);
            assert_eq!(code, 0);
            let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
            let _ = read_fd_to_end(err_r);
            assert!(stdout.contains("CAPTURE_Z_OK"), "{stdout:?}");
        }
    }

    #[test]
    fn pipe_mode_post_exit_stalled_backlog_cancels_promptly_on_stop_requested() {
        let secret = test_secret_value();
        let patterns = test_patterns();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);

        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (_out_r, out_w) = open_pipe_cloexec().expect("stalled out pipe");
        let (_err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Child emits ~90 KiB (> OS pipe buffer) and exits immediately while
        // `_out_r` remains open and unread, leaving the relay flushing a
        // post-exit backlog.
        let line = format!("POST:{secret}:0123456789abcdef0123456789abcdef\\n");
        let script = format!("i=0; while [ $i -lt 1600 ]; do printf \"{line}\"; i=$((i+1)); done");
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);

        // Trigger cancellation AFTER the child has already exited and entered
        // post-exit backlog draining.
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            stop_trigger.store(true, Ordering::Release);
        });

        let t0 = Instant::now();
        let _status = run_cancellable_with_test_fds(
            &mut cmd,
            &patterns,
            &stop,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("cancelled post-exit stalled backlog");
        let elapsed = t0.elapsed();
        drop(out_w);
        drop(err_w);
        drop(in_r);

        assert!(
            elapsed < Duration::from_secs(2),
            "post-exit stalled backlog ignored stop_requested: {elapsed:?}"
        );
    }

    #[test]
    fn pipe_mode_detached_session_ctrl_z_pauses_child_with_sigstop_and_resumes_on_fg() {
        let secret = test_secret_value();
        let dir = tempfile::tempdir().expect("tempdir");
        let tick_path = dir.path().join("ticks.txt");
        let done_path = dir.path().join("done.flag");
        let tick_str = tick_path.to_str().expect("utf8 tick path");
        let done_str = done_path.to_str().expect("utf8 done path");

        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // All stdio streams are non-TTY while the helper still has an outer
        // controlling terminal (`/dev/tty`), exercising `run_pipe_mode` with
        // `detach_ctty = true` (`setsid`).
        let mut harness = PtyTestHarness::spawn(
            "pipe_detached_ctrl_z",
            Some(Stdio::null()),
            Some(Stdio::from(out_w)),
            Some(Stdio::from(err_w)),
            &[
                ("LPM_TEST_TICK_FILE", tick_str),
                ("LPM_TEST_DONE_FILE", done_str),
            ],
            false,
        );

        let wait_ticks = |min_bytes: u64| -> u64 {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok(meta) = std::fs::metadata(&tick_path)
                    && meta.len() >= min_bytes
                {
                    return meta.len();
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            std::fs::metadata(&tick_path).map_or(0, |m| m.len())
        };

        assert!(
            wait_ticks(2) >= 2,
            "pipe-mode child never started ticking before SIGTSTP"
        );

        let mut raw = Vec::new();
        harness.send_host_cmd("TSTP");
        let stopped = harness
            .wait_event_matching("STOPPED ", &mut raw, Duration::from_secs(5))
            .expect("detached pipe-mode relay must stop on SIGTSTP");
        assert_eq!(stopped, format!("STOPPED {}", libc::SIGTSTP));

        // Let any in-flight `printf .` settle, then verify the `setsid` child
        // is genuinely paused by `SIGSTOP` across a 200 ms observation window.
        std::thread::sleep(Duration::from_millis(50));
        let paused_len = std::fs::metadata(&tick_path).map_or(0, |m| m.len());
        std::thread::sleep(Duration::from_millis(200));
        let still_paused_len = std::fs::metadata(&tick_path).map_or(0, |m| m.len());
        assert_eq!(
            still_paused_len, paused_len,
            "setsid pipe child kept running after SIGTSTP (was SIGTSTP dropped instead of SIGSTOP?)"
        );

        // Resume via `FG`, confirm ticks advance again, then let child finish.
        harness.send_host_cmd("FG");
        let resumed_len = wait_ticks(paused_len + 2);
        assert!(
            resumed_len >= paused_len + 2,
            "setsid pipe child did not resume after FG (stayed at {resumed_len})"
        );

        std::fs::write(&done_path, b"done").expect("write done flag");
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);

        let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
        let _ = read_fd_to_end(err_r);
        assert!(
            !stdout.contains(&secret),
            "stdout leaked secret: {stdout:?}"
        );
        assert!(
            stdout.contains("PIPE_Z_DONE=[hidden:API_TOKEN]"),
            "stdout missing masked completion marker: {stdout:?}"
        );
    }

    #[test]
    fn spawn_shell_capture_blocks_dev_tty_and_extra_fd_bypass_when_masking_active() {
        let secret = test_secret_value();
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");
        let (extra_r, extra_w) = open_pipe_cloexec().expect("extra pipe");
        let extra_w_raw = extra_w.as_raw_fd();
        // Clear CLOEXEC on `extra_w` to verify `spawn_shell_capture` closes
        // inherited extra writable descriptors before exec when masking is active.
        // SAFETY: Valid owned descriptor.
        unsafe {
            libc::fcntl(extra_w_raw, libc::F_SETFD, 0);
        }
        let extra_fd_str = extra_w_raw.to_string();

        let harness = PtyTestHarness::spawn(
            "shell_capture_hardening",
            None,
            Some(Stdio::from(out_w)),
            Some(Stdio::from(err_w)),
            &[("LPM_TEST_EXTRA_FD", &extra_fd_str)],
            false,
        );
        drop(extra_w);

        let mut outer_tty_raw = Vec::new();
        let code = harness.wait_exit(&mut outer_tty_raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(code, 0);

        let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
        let _ = read_fd_to_end(err_r);
        let extra = String::from_utf8(read_fd_to_end(extra_r)).expect("utf8 extra");
        let tty_text = String::from_utf8_lossy(&outer_tty_raw);

        assert!(stdout.contains("CAPTURE_OK"), "helper output: {stdout:?}");
        assert!(
            !tty_text.contains(&secret),
            "spawn_shell_capture child bypassed masking via /dev/tty: {tty_text:?}"
        );
        assert!(
            !extra.contains(&secret),
            "spawn_shell_capture child bypassed masking via inherited extra fd: {extra:?}"
        );
    }

    #[test]
    fn pipe_mode_named_fifo_stalled_reader_cancels_promptly_on_stop_requested() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo_path = dir.path().join("stalled.fifo");
        let fifo_cstr =
            std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("cstr");
        // SAFETY: Valid NUL-terminated path for `mkfifo`.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);

        // Open reader `O_RDONLY | O_NONBLOCK` so the writer opens without
        // blocking, then keep `_fifo_r` open and unread to stall the 8 KiB FIFO.
        // SAFETY: Valid FIFO path.
        let rfd = unsafe {
            libc::open(
                fifo_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(rfd >= 0, "open fifo read end");
        // SAFETY: Fresh owned fd.
        let _fifo_r = unsafe { OwnedFd::from_raw_fd(rfd) };
        // SAFETY: Valid FIFO path; reader is already open so `O_WRONLY` returns immediately.
        let wfd = unsafe { libc::open(fifo_cstr.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        assert!(wfd >= 0, "open fifo write end");
        // SAFETY: Fresh owned fd.
        let fifo_w = unsafe { OwnedFd::from_raw_fd(wfd) };

        let patterns = test_patterns();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop);
        let (in_r, in_w) = open_pipe_cloexec().expect("in pipe");
        drop(in_w);
        let (_err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        // Write 32 KiB (> 8 KiB macOS FIFO capacity) so a bad 16 KiB write
        // would block unconditionally in `libc::write`.
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "dd if=/dev/zero bs=4096 count=8 2>/dev/null | tr '\\0' 'A'",
        ]);

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            stop_trigger.store(true, Ordering::Release);
        });

        let t0 = Instant::now();
        let _status = run_cancellable_with_test_fds(
            &mut cmd,
            &patterns,
            &stop,
            ChildIoOptions::default(),
            TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: fifo_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("cancelled stalled named fifo");
        let elapsed = t0.elapsed();
        drop(fifo_w);
        drop(err_w);
        drop(in_r);

        assert!(
            elapsed < Duration::from_secs(2),
            "named FIFO stalled writer blocked stop_requested: {elapsed:?}"
        );
    }

    #[test]
    fn pipe_mode_preserves_ignored_sighup_under_nohup() {
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");

        let harness = PtyTestHarness::spawn(
            "nohup_ignored_sighup",
            Some(Stdio::null()),
            Some(Stdio::from(out_w)),
            Some(Stdio::from(err_w)),
            &[],
            false,
        );
        let mut raw = Vec::new();
        let code = harness.wait_exit(&mut raw, Duration::from_secs(5));
        drop(harness);
        assert_eq!(
            code,
            0,
            "nohup helper failed: {}",
            String::from_utf8_lossy(&raw)
        );

        let stdout = String::from_utf8(read_fd_to_end(out_r)).expect("utf8 stdout");
        let _ = read_fd_to_end(err_r);
        assert!(
            stdout.contains("INTERPOSED_SURVIVED"),
            "interposed child lost SIG_IGN on SIGHUP: {stdout:?}"
        );
        assert!(
            stdout.contains("PLAIN_SURVIVED"),
            "subsequent plain child lost SIG_IGN on SIGHUP: {stdout:?}"
        );
    }

    #[test]
    fn null_stdin_option_forces_non_tty_eof_stdin_even_with_active_mask_patterns() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "if [ -t 0 ]; then exit 2; fi; read -r line && exit 3 || exit 0",
        ]);
        let signals = ExecutionSignals::new().expect("signals");
        let patterns = vec![PatternSet::build(&[SecretInput::value(
            "SECRET",
            "SECRET_VALUE",
        )])];
        let (out_r, out_w) = open_pipe_cloexec().expect("out pipe");
        let (err_r, err_w) = open_pipe_cloexec().expect("err pipe");
        let (in_r, _in_w) = open_pipe_cloexec().expect("in pipe");
        let status = unix::run_with_test_fds(
            &mut cmd,
            &patterns,
            &signals,
            ChildIoOptions {
                arg0: None,
                timers: InterposerTimers::default(),
                null_stdin: true,
            },
            unix::TestOuterFds {
                stdin: in_r.as_raw_fd(),
                stdout: out_w.as_raw_fd(),
                stderr: err_w.as_raw_fd(),
            },
        )
        .expect("run_with_test_fds");
        drop(out_w);
        drop(err_w);
        let _ = read_fd_to_end(out_r);
        let _ = read_fd_to_end(err_r);
        assert!(
            status.success(),
            "null_stdin must give child non-TTY EOF stdin even when outer stdin pipe stays open: {status:?}"
        );
    }
}
