//! Cli-binary tier: real-terminal consent, dev hooks, and foreground command input.
mod common;

#[cfg(all(unix, debug_assertions))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_certificate_consent_stays_visible_before_dependency_installation() {
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_delay(Duration::from_secs(5)))
        .mount(&server)
        .await;
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"consent-visibility","version":"1.0.0","scripts":{"dev":"node server.js"},"dependencies":{"delayed-dependency":"1.0.0"}}"#).unwrap();
    let (visible, _, transcript) = run_dev_tty(
        project.path(),
        home.path(),
        Some(&server.uri()),
        &["dev", "--https", "--no-open"],
        &[],
        &["Fingerprint:", "Install now?"],
        b"n\r",
    );
    assert!(
        visible,
        "certificate consent disappeared during startup:\n{transcript}"
    );
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn declining_dev_certificate_consent_prints_a_cancelled_line_and_exits_1() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"consent-decline","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
    )
    .unwrap();

    let (visible, status, transcript) = run_dev_tty(
        project.path(),
        home.path(),
        None,
        &["dev", "--https", "--no-open", "--no-install"],
        &[],
        &["Install now?"],
        b"n\r",
    );

    assert!(visible, "certificate consent never appeared:\n{transcript}");
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "{transcript}"
    );
    assert!(
        transcript.contains("trust-store install declined"),
        "{transcript}"
    );
    assert!(
        !transcript.contains("Certificate error") && !transcript.contains("lpm cert status"),
        "a declined prompt must not read as a certificate failure:\n{transcript}"
    );
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn declining_dev_certificate_consent_under_json_leaves_only_the_error_envelope_on_stdout() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"consent-decline-json","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
    )
    .unwrap();
    let stdout_file = home.path().join("stdout.json");

    let (visible, status, transcript) = run_in_tty(TtyRun {
        project: project.path(),
        home: home.path(),
        registry: None,
        args: &["--json", "dev", "--https", "--no-open", "--no-install"],
        envs: &[],
        prompts: &["Install now?"],
        reply: b"",
        stdout_file: Some(&stdout_file),
    });

    assert!(
        !visible,
        "--json must not prompt interactively on the terminal:\n{transcript}"
    );
    assert!(
        !transcript.contains("Install now?"),
        "--json must refuse instead of prompting:\n{transcript}"
    );
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "{transcript}"
    );
    let stdout = std::fs::read_to_string(&stdout_file).unwrap();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("stdout must hold one JSON document ({error}):\n{stdout}\nterminal:\n{transcript}")
    });
    assert_eq!(
        envelope["error_code"], "confirmation_required",
        "{envelope}"
    );
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn hosts_clean_json_needs_yes_even_with_a_terminal() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let hosts = project.path().join("hosts");
    let original = "127.0.0.1 localhost\n# >>> lpm:project-abc >>>\n127.0.0.1 api.test\n# <<< lpm:project-abc <<<\n";
    std::fs::write(&hosts, original).unwrap();

    let (visible, status, transcript) = run_dev_tty(
        project.path(),
        home.path(),
        None,
        &["--json", "hosts", "clean"],
        &[("LPM_HOSTS_FILE", &hosts)],
        &["confirmation_required"],
        b"y\r",
    );

    assert!(
        visible,
        "--json must refuse instead of asking:\n{transcript}"
    );
    assert!(
        !transcript.contains("Clean LPM hosts entries now?"),
        "--json must not ask:\n{transcript}"
    );
    assert!(
        status.is_some_and(|status| !status.success()),
        "{transcript}"
    );
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
}

#[cfg(all(unix, debug_assertions))]
fn run_dev_tty(
    project: &std::path::Path,
    home: &std::path::Path,
    registry: Option<&str>,
    args: &[&str],
    envs: &[(&str, &std::path::Path)],
    prompts: &[&str],
    reply: &[u8],
) -> (bool, Option<std::process::ExitStatus>, String) {
    run_in_tty(TtyRun {
        project,
        home,
        registry,
        args,
        envs,
        prompts,
        reply,
        stdout_file: None,
    })
}

/// One `lpm` run inside a pseudo-terminal that answers `reply` once every
/// prompt in `prompts` is on screen.
#[cfg(all(unix, debug_assertions))]
struct TtyRun<'a> {
    project: &'a std::path::Path,
    home: &'a std::path::Path,
    registry: Option<&'a str>,
    args: &'a [&'a str],
    envs: &'a [(&'a str, &'a std::path::Path)],
    prompts: &'a [&'a str],
    reply: &'a [u8],
    /// Where stdout goes instead of the terminal, so it can be read apart
    /// from the prompt that stays on the terminal.
    stdout_file: Option<&'a std::path::Path>,
}

#[cfg(all(unix, debug_assertions))]
fn run_in_tty(run: TtyRun<'_>) -> (bool, Option<std::process::ExitStatus>, String) {
    let TtyRun {
        project,
        home,
        registry,
        args,
        envs,
        prompts,
        reply,
        stdout_file,
    } = run;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let mut master_fd = -1;
    let mut slave_fd = -1;
    // SAFETY: openpty initializes both owned descriptors on success.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: each descriptor is uniquely owned after successful openpty.
    let mut master = unsafe { File::from_raw_fd(master_fd) };
    // SAFETY: each descriptor is uniquely owned after successful openpty.
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    // Close-on-exec, so a command another test in this process starts holds
    // neither end, which would keep this terminal from hanging up.
    for descriptor in [master.as_raw_fd(), slave.as_raw_fd()] {
        // SAFETY: the descriptor is valid; fcntl only sets its flag.
        assert_eq!(
            unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
    }
    // SAFETY: the descriptor is valid; fcntl only changes its read mode.
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    // SAFETY: the descriptor and flags are valid.
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    let mut command = common::lpm_command(project, home, registry, args);
    command
        .env("LPM_CERT_TEST_TRUST_STORE_DIR", home.join("test-trust"))
        .env("LPM_CERT_AUDIT_DIR", home.join("cert-audit"))
        .envs(envs.iter().copied())
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(match stdout_file {
            Some(path) => Stdio::from(File::create(path).unwrap()),
            None => Stdio::from(slave.try_clone().unwrap()),
        })
        .stderr(Stdio::from(slave));
    // SAFETY: only async-signal-safe terminal/session syscalls run after fork.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1
                || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as libc::c_ulong, 0) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(command);
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut transcript = Vec::new();
    let mut buffer = [0u8; 4096];
    let drain = |master: &mut File, transcript: &mut Vec<u8>, buffer: &mut [u8]| loop {
        match master.read(buffer) {
            Ok(0) => break,
            Ok(count) => transcript.extend_from_slice(&buffer[..count]),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::EIO) =>
            {
                break;
            }
            Err(error) => panic!("read consent transcript: {error}"),
        }
    };
    let visible = loop {
        drain(&mut master, &mut transcript, &mut buffer);
        let text = String::from_utf8_lossy(&transcript);
        if prompts.iter().all(|prompt| text.contains(prompt)) {
            break true;
        }
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let _ = master.write_all(reply);
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        drain(&mut master, &mut transcript, &mut buffer);
        if Instant::now() >= deadline {
            if let Ok(pid) = std::fs::read_to_string(project.join("hook.pid"))
                && let Ok(pid) = pid.parse::<i32>()
            {
                // SAFETY: this PID belongs to the hook recorded by this fixture.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            // SAFETY: this process group was created for the fixture above.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    drain(&mut master, &mut transcript, &mut buffer);
    drop(master);
    // A loaded runner can take seconds to wind `lpm` down once the terminal
    // hangs up; a passing run returns as soon as it exits.
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    (
        visible,
        status,
        String::from_utf8_lossy(&transcript).into_owned(),
    )
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn dev_hooks_can_read_from_the_foreground_terminal() {
    for phase in ["predev", "postdev"] {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            serde_json::json!({
                "name":"interactive-hook", "version":"1.0.0",
                "scripts":{"dev":"node -e \"\"",phase:"node hook.js"}
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            project.path().join("hook.js"),
            r#"
const fs=require('fs');
fs.writeFileSync('hook.pid',String(process.pid));
console.log('Hook input:');
const buffer=Buffer.alloc(32);
const count=fs.readSync(0,buffer,0,buffer.length,null);
fs.writeFileSync('reply.txt',buffer.subarray(0,count));
"#,
        )
        .unwrap();
        let (visible, status, transcript) = run_dev_tty(
            project.path(),
            home.path(),
            None,
            &["dev", "--no-install", "--no-open"],
            &[],
            &["Hook input:"],
            b"yes\r",
        );
        if !status.is_some_and(|status| status.success())
            && let Ok(pid) = std::fs::read_to_string(project.path().join("hook.pid"))
            && let Ok(pid) = pid.parse::<i32>()
        {
            // SAFETY: the PID belongs to the hook launched in this fixture.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        assert!(
            visible && status.is_some_and(|status| status.success()),
            "{phase} could not read terminal input: {status:?}\n{transcript}"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("reply.txt"))
                .unwrap()
                .trim(),
            "yes"
        );
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn exec_files_and_local_tools_can_read_from_the_foreground_terminal() {
    use std::os::unix::fs::PermissionsExt;
    for args in [vec!["entry.js"], vec!["exec", "tool"]] {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"interactive-exec","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("entry.js"),
            r#"
const fs=require('fs');
fs.writeFileSync('hook.pid',String(process.pid));
console.log('Exec input:');
const buffer=Buffer.alloc(32);
const count=fs.readSync(0,buffer,0,buffer.length,null);
fs.writeFileSync('reply.txt',buffer.subarray(0,count));
"#,
        )
        .unwrap();
        let bin = project.path().join("node_modules/.bin/tool");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "#!/bin/sh\nexec node entry.js\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (visible, status, transcript) = run_dev_tty(
            project.path(),
            home.path(),
            None,
            &args,
            &[],
            &["Exec input:"],
            b"yes\r",
        );
        assert!(
            visible && status.is_some_and(|status| status.success()),
            "{args:?}: {status:?}\n{transcript}"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("reply.txt"))
                .unwrap()
                .trim(),
            "yes"
        );
    }
}
