//! CLI-binary PTY coverage verifying that `SIGTERM` and `SIGHUP` delivered
//! while an interactive `lpm add` conflict prompt is open unwind the source
//! transaction, restore terminal state, and release the project lock promptly.

#[cfg(unix)]
mod tty {
    use std::ffi::CStr;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use serde_json::json;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn open_pty() -> (File, File) {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` writes two valid file descriptors when returning 0.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        // SAFETY: both descriptors are newly allocated and owned exclusively here.
        unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
    }

    fn set_nonblocking(fd: libc::c_int) {
        // SAFETY: `fcntl(F_GETFL/F_SETFL)` on an open PTY master fd.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK), 0);
        }
    }

    #[tokio::test]
    async fn terminating_an_open_conflict_prompt_rolls_back_and_releases_the_project_lock() {
        let shadcn_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/widget.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "widget",
                "type": "registry:ui",
                "files": [
                    {
                        "path": "ui/first.tsx",
                        "type": "registry:ui",
                        "content": "export const First = 'created-before-conflict';\n"
                    },
                    {
                        "path": "ui/widget.tsx",
                        "type": "registry:ui",
                        "content": "export const Widget = 'incoming';\n"
                    }
                ]
            })))
            .mount(&shadcn_server)
            .await;

        for signal in [libc::SIGTERM, libc::SIGHUP] {
            let project = TempDir::new().unwrap();
            let lpm_home = TempDir::new().unwrap();
            std::fs::write(
                project.path().join("package.json"),
                r#"{"name":"app","version":"1.0.0"}"#,
            )
            .unwrap();
            std::fs::write(
                project.path().join("tsconfig.json"),
                r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
            )
            .unwrap();
            std::fs::write(
                project.path().join("components.json"),
                r#"{"style":"new-york","tsx":true,"aliases":{"components":"@/components","utils":"@/lib/utils","ui":"@/components/ui","lib":"@/lib","hooks":"@/hooks"}}"#,
            )
            .unwrap();
            std::fs::create_dir_all(project.path().join("src/components/ui")).unwrap();
            let existing = "export const Widget = 'local-user-content';\n";
            std::fs::write(
                project.path().join("src/components/ui/widget.tsx"),
                existing,
            )
            .unwrap();

            let (mut master, slave) = open_pty();
            set_nonblocking(master.as_raw_fd());
            let slave_stdin = slave.try_clone().unwrap();
            let slave_stdout = slave.try_clone().unwrap();
            let slave_stderr = slave;

            let widget_url = format!("{}/r/widget.json", shadcn_server.uri());
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
            cmd.current_dir(project.path())
                .env("LPM_HOME", lpm_home.path())
                .env("LPM_KEY_STORAGE", "file")
                .env("NO_COLOR", "1")
                .env("TERM", "xterm-256color")
                .args(["add", &widget_url, "--no-install-deps", "--no-skills"])
                .stdin(Stdio::from(slave_stdin))
                .stdout(Stdio::from(slave_stdout))
                .stderr(Stdio::from(slave_stderr));

            // Put the child in its own session with the PTY slave as controlling terminal,
            // and reset SIGHUP to SIG_DFL in case the outer test runner inherited SIG_IGN.
            // SAFETY: only async-signal-safe `setsid`, `ioctl(TIOCSCTTY)`, and `signal` are called.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0);
                    let _ = libc::signal(libc::SIGHUP, libc::SIG_DFL);
                    Ok(())
                });
            }

            let mut child = cmd.spawn().expect("spawn lpm-rs in PTY");
            let child_pid = child.id() as libc::pid_t;

            // Wait until the conflict prompt appears on the PTY.
            let prompt_deadline = Instant::now() + Duration::from_secs(15);
            let mut transcript = Vec::new();
            let mut buf = [0u8; 4096];
            let mut saw_prompt = false;
            while Instant::now() < prompt_deadline {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        transcript.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&transcript);
                        if text.contains("How to handle?") {
                            saw_prompt = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            if !saw_prompt {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "expected conflict prompt in PTY transcript, got:\n{}",
                    String::from_utf8_lossy(&transcript)
                );
            }

            // Give the prompt loop a moment to enter raw polling mode, then deliver the signal.
            std::thread::sleep(Duration::from_millis(75));
            // SAFETY: `child_pid` is the live child process we spawned above.
            let kill_rc = unsafe { libc::kill(child_pid, signal) };
            assert_eq!(kill_rc, 0, "failed to send signal {signal}");

            // The child must terminate promptly without needing SIGKILL.
            let exit_deadline = Instant::now() + Duration::from_secs(5);
            let mut status = None;
            while Instant::now() < exit_deadline {
                match child.try_wait().unwrap() {
                    Some(st) => {
                        status = Some(st);
                        break;
                    }
                    None => {
                        let _ = master.read(&mut buf);
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            let status = match status {
                Some(st) => {
                    let _ = child.wait();
                    st
                }
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let sig_name = unsafe { CStr::from_ptr(libc::strsignal(signal)) }
                        .to_string_lossy()
                        .into_owned();
                    panic!(
                        "lpm add ignored {sig_name} while conflict prompt was open:\n{}",
                        String::from_utf8_lossy(&transcript)
                    );
                }
            };
            assert!(
                !status.success(),
                "interrupted add must exit non-zero (signal={signal}, code={:?}, sig={:?})",
                status.code(),
                status.signal()
            );

            // Transaction must have rolled back: earlier file removed, conflicting file intact.
            assert!(
                !project.path().join("src/components/ui/first.tsx").exists(),
                "earlier file created before conflict must be rolled back on signal {signal}"
            );
            assert_eq!(
                std::fs::read_to_string(project.path().join("src/components/ui/widget.tsx"))
                    .unwrap(),
                existing
            );
            assert!(
                !project.path().join("lpm-sources.json").exists(),
                "lpm-sources.json must not be committed on signal {signal}"
            );

            // Project lock must be released immediately so a follow-up command finishes quickly.
            let followup_start = Instant::now();
            let followup = Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
                .current_dir(project.path())
                .env("LPM_HOME", lpm_home.path())
                .env("LPM_KEY_STORAGE", "file")
                .env("NO_COLOR", "1")
                .args([
                    "add",
                    &widget_url,
                    "--yes",
                    "--no-install-deps",
                    "--no-skills",
                ])
                .output()
                .expect("follow-up lpm add");
            assert!(
                followup.status.success(),
                "follow-up add failed after signal {signal}: {}",
                String::from_utf8_lossy(&followup.stderr)
            );
            assert!(
                followup_start.elapsed() < Duration::from_secs(5),
                "follow-up command waited too long for project lock after signal {signal}"
            );
        }
    }

    #[tokio::test]
    async fn combined_arrow_and_enter_selects_conflict_option_without_dropping_bytes() {
        let shadcn_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/widget.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "widget",
                "type": "registry:ui",
                "files": [
                    {
                        "path": "ui/widget.tsx",
                        "type": "registry:ui",
                        "content": "export const Widget = 'incoming-overwrite';\n"
                    }
                ]
            })))
            .mount(&shadcn_server)
            .await;

        let project = TempDir::new().unwrap();
        let lpm_home = TempDir::new().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("components.json"),
            r#"{"style":"new-york","tsx":true,"aliases":{"components":"@/components","utils":"@/lib/utils","ui":"@/components/ui","lib":"@/lib","hooks":"@/hooks"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("src/components/ui")).unwrap();
        std::fs::write(
            project.path().join("src/components/ui/widget.tsx"),
            "export const Widget = 'local';\n",
        )
        .unwrap();

        let (mut master, slave) = open_pty();
        set_nonblocking(master.as_raw_fd());
        let slave_stdin = slave.try_clone().unwrap();
        let slave_stdout = slave.try_clone().unwrap();
        let slave_stderr = slave;

        let widget_url = format!("{}/r/widget.json", shadcn_server.uri());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
        cmd.current_dir(project.path())
            .env("LPM_HOME", lpm_home.path())
            .env("LPM_KEY_STORAGE", "file")
            .env("NO_COLOR", "1")
            .env("TERM", "xterm-256color")
            .args(["add", &widget_url, "--no-install-deps", "--no-skills"])
            .stdin(Stdio::from(slave_stdin))
            .stdout(Stdio::from(slave_stdout))
            .stderr(Stdio::from(slave_stderr));
        // SAFETY: only async-signal-safe calls in `pre_exec`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0);
                Ok(())
            });
        }

        let mut child = cmd.spawn().expect("spawn lpm-rs in PTY");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut transcript = Vec::new();
        let mut buf = [0u8; 4096];
        let mut saw_prompt = false;
        while Instant::now() < deadline {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    transcript.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&transcript).contains("How to handle?") {
                        saw_prompt = true;
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        assert!(
            saw_prompt,
            "expected conflict prompt:\n{}",
            String::from_utf8_lossy(&transcript)
        );
        std::thread::sleep(Duration::from_millis(75));

        // Send ArrowDown + Enter in a single write; the second option ("Overwrite")
        // must be selected without dropping `\r`.
        master.write_all(b"\x1b[B\r").unwrap();
        let exit_deadline = Instant::now() + Duration::from_secs(10);
        let mut status = None;
        while Instant::now() < exit_deadline {
            match child.try_wait().unwrap() {
                Some(st) => {
                    status = Some(st);
                    break;
                }
                None => {
                    let _ = master.read(&mut buf);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        let status = status.unwrap_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "lpm add hung after \\x1b[B\\r burst:\n{}",
                String::from_utf8_lossy(&transcript)
            );
        });
        assert!(
            status.success(),
            "expected overwrite to succeed: {status:?}"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("src/components/ui/widget.tsx")).unwrap(),
            "export const Widget = 'incoming-overwrite';\n"
        );
    }

    #[tokio::test]
    async fn ctrl_c_in_dry_run_multiselect_picker_exits_130_and_restores_terminal_echo() {
        use base64::Engine as _;
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use sha2::{Digest, Sha512};

        let mut options = Vec::new();
        let mut files_arr = Vec::new();
        for i in 1..=15 {
            let key = format!("opt{i}");
            options.push(json!({ "value": key, "label": format!("Option {i}") }));
            files_arr.push(json!({
                "src": format!("src/{key}.ts"),
                "include": "when",
                "condition": { "features": key }
            }));
        }
        let lpm_config = serde_json::to_vec_pretty(&json!({
            "configSchema": {
                "features": {
                    "type": "select",
                    "multiSelect": true,
                    "label": "Select features",
                    "required": true,
                    "options": options
                }
            },
            "files": files_arr
        }))
        .unwrap();

        let mut tar_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut tar_buf, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let append_bytes = |b: &mut tar::Builder<_>, path: &str, data: &[u8]| {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                b.append_data(&mut header, path, data).unwrap();
            };
            append_bytes(
                &mut builder,
                "package/package.json",
                br#"{"name":"my-kit","version":"1.0.0"}"#,
            );
            append_bytes(&mut builder, "package/lpm.config.json", &lpm_config);
            for i in 1..=15 {
                append_bytes(
                    &mut builder,
                    &format!("package/src/opt{i}.ts"),
                    format!("export const opt{i} = {i};\n").as_bytes(),
                );
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        let integrity = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tar_buf))
        );

        let registry = MockServer::start().await;
        let tarball_url = format!("{}/my-kit/-/my-kit-1.0.0.tgz", registry.uri());
        Mock::given(method("GET"))
            .and(path("/my-kit"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "my-kit",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "my-kit",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": tarball_url,
                            "integrity": integrity
                        }
                    }
                }
            })))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path("/my-kit/-/my-kit-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tar_buf))
            .mount(&registry)
            .await;

        let project = TempDir::new().unwrap();
        let lpm_home = TempDir::new().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join(".npmrc"),
            format!("registry={}/\n", registry.uri()),
        )
        .unwrap();

        let (mut master, slave) = open_pty();
        set_nonblocking(master.as_raw_fd());
        let slave_check = slave.try_clone().unwrap();
        let slave_stdin = slave.try_clone().unwrap();
        let slave_stdout = slave.try_clone().unwrap();
        let slave_stderr = slave;

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
        cmd.current_dir(project.path())
            .env("LPM_HOME", lpm_home.path())
            .env("LPM_KEY_STORAGE", "file")
            .env("NO_COLOR", "1")
            .env("TERM", "xterm-256color")
            .args([
                "add",
                "my-kit",
                "--dry-run",
                "--no-install-deps",
                "--no-skills",
            ])
            .stdin(Stdio::from(slave_stdin))
            .stdout(Stdio::from(slave_stdout))
            .stderr(Stdio::from(slave_stderr));
        // SAFETY: only async-signal-safe calls in `pre_exec`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0);
                Ok(())
            });
        }

        let mut child = cmd.spawn().expect("spawn lpm-rs --dry-run picker");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut transcript = Vec::new();
        let mut buf = [0u8; 4096];
        let mut saw_picker = false;
        while Instant::now() < deadline {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    transcript.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&transcript).contains("Select features") {
                        saw_picker = true;
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        assert!(
            saw_picker,
            "expected dry-run fuzzy picker prompt:\n{}",
            String::from_utf8_lossy(&transcript)
        );
        std::thread::sleep(Duration::from_millis(75));

        // Send Ctrl-C (`0x03`) directly through the PTY during `--dry-run`.
        master.write_all(&[0x03]).unwrap();

        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let mut status = None;
        while Instant::now() < exit_deadline {
            match child.try_wait().unwrap() {
                Some(st) => {
                    status = Some(st);
                    break;
                }
                None => {
                    let _ = master.read(&mut buf);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        let status = status.unwrap_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "lpm add --dry-run hung after Ctrl-C:\n{}",
                String::from_utf8_lossy(&transcript)
            );
        });
        assert_eq!(
            status.code(),
            Some(130),
            "expected Ctrl-C in --dry-run picker to exit 130, got {status:?}"
        );

        // Verify terminal ECHO and ICANON were restored on the PTY (query the
        // master fd because macOS revokes the slave fd after the session leader exits).
        let mut termios = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `master` is an open PTY master fd.
        assert_eq!(
            unsafe { libc::tcgetattr(master.as_raw_fd(), termios.as_mut_ptr()) },
            0
        );
        drop(slave_check);
        // SAFETY: initialized by `tcgetattr`.
        let termios = unsafe { termios.assume_init() };
        assert_ne!(
            termios.c_lflag & libc::ECHO,
            0,
            "terminal ECHO must be restored after Ctrl-C in --dry-run picker"
        );
        assert_ne!(
            termios.c_lflag & libc::ICANON,
            0,
            "terminal ICANON must be restored after Ctrl-C in --dry-run picker"
        );
    }
}
