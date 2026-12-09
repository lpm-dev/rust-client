//! Backend runtime gate: in strict mode a lifecycle script can't reach the
//! network through the macOS system services that make requests for a client
//! from their own process, outside the client's sandbox. Each route that can
//! reach a loopback listener runs end to end with `sandbox-exec`; the unit
//! tests in `macos.rs` check every refused service name against the policy. Every refusal is paired with a
//! control that reaches the same kind of listener with no sandbox, and every
//! run must show its request was made, so only the sandbox can stop it.

#![cfg(target_os = "macos")]

use lpm_sandbox::{
    SandboxMode, SandboxOptions, SandboxSpec, SandboxStdio, SandboxedCommand,
    new_for_platform_with_options,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const PROBE: &str = env!("CARGO_BIN_EXE_network-service-probe");
const REQUESTED: &str = "network-service-probe: requested";

/// A loopback listener that counts the connections it accepts and answers
/// each with an empty HTTP 404, which completes a download and fails a proxy
/// auto-configuration fetch.
struct Listener {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl Listener {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the listener");
        let port = listener.local_addr().expect("listener address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.read(&mut [0_u8; 1024]);
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        Self { port, connections }
    }

    fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}/probe", self.port)
    }

    /// The connections seen once at least `expected` arrived, or `within`
    /// passed.
    fn connections_after(&self, expected: usize, within: Duration) -> usize {
        let deadline = Instant::now() + within;
        loop {
            let seen = self.connections.load(Ordering::SeqCst);
            if seen >= expected || Instant::now() >= deadline {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn spec(tmpdir: &Path) -> SandboxSpec {
    let home = dirs::home_dir().expect("home dir for test");
    SandboxSpec {
        package_dir: home.join(".lpm/store/testpkg@0.1.0"),
        project_dir: tmpdir.to_path_buf(),
        package_name: "testpkg".into(),
        package_version: "0.1.0".into(),
        store_root: home.join(".lpm/store"),
        home_dir: home,
        tmpdir: tmpdir.to_path_buf(),
        read_project_full: false,
        secret_read_allow: Vec::new(),
        dependency_read_dirs: Vec::new(),
        dependency_links: Vec::new(),
        workspace_read_dirs: Vec::new(),
        unix_socket_connect_allow: Vec::new(),
        extra_write_dirs: Vec::new(),
    }
}

/// What a run did, shown whole in failure messages.
struct Ran {
    status: Option<std::process::ExitStatus>,
    stdout: String,
    stderr: String,
}

impl Ran {
    /// Whether the program exited successfully after making its request.
    fn completed(&self) -> bool {
        self.status.is_some_and(|status| status.success()) && self.stdout.contains(REQUESTED)
    }
}

impl std::fmt::Display for Ran {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "{status}")?,
            None => formatter.write_str("killed after the time limit")?,
        }
        write!(
            formatter,
            ", stdout {:?}, stderr {:?}",
            self.stdout, self.stderr
        )
    }
}

/// Runs `program args` under `mode`, ending it after fifteen seconds at most.
fn run(mode: SandboxMode, deny_outbound_network: bool, program: &str, args: &[String]) -> Ran {
    let tmp = tempfile::tempdir().expect("script tmpdir");
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec(tmp.path()), mode, options)
        .expect("sandbox construction");
    let mut cmd = SandboxedCommand::new(program);
    cmd.args.extend(args.iter().map(Into::into));
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let mut child = sandbox.spawn(cmd).expect("spawn");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stdout_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ran {
        status,
        stdout: stdout_reader.join().expect("stdout reader"),
        stderr: stderr_reader.join().expect("stderr reader"),
    }
}

/// Asserts that `request` reaches a listener with no sandbox and doesn't in
/// strict mode, and that both runs made the request. `request` gets the
/// listener and returns the program and its arguments; the program prints
/// [`REQUESTED`] once it has asked the service, and exits successfully.
fn assert_strict_mode_refuses(service: &str, request: impl Fn(&Listener) -> (String, Vec<String>)) {
    let control = Listener::start();
    let (program, args) = request(&control);
    let ran = run(SandboxMode::Disabled, false, &program, &args);
    assert!(ran.completed(), "control: {service} wasn't asked: {ran}");
    assert!(
        control.connections_after(1, Duration::from_secs(10)) >= 1,
        "control: {service} never reached port {} without the sandbox: {ran}",
        control.port
    );

    let strict = Listener::start();
    let (program, args) = request(&strict);
    let ran = run(SandboxMode::Enforce, true, &program, &args);
    assert!(
        ran.completed(),
        "the strict-mode run didn't finish after asking {service}, so the test can't tell a refusal: {ran}"
    );
    assert_eq!(
        strict.connections_after(1, Duration::from_secs(3)),
        0,
        "a strict-mode script reached port {} through {service}: {ran}",
        strict.port
    );
}

fn probe(mode: &str, listener: &Listener) -> (String, Vec<String>) {
    (PROBE.to_owned(), vec![mode.to_owned(), listener.http_url()])
}

#[test]
fn strict_mode_refuses_a_request_made_through_the_background_transfer_service() {
    assert_strict_mode_refuses("the background transfer service", |listener| {
        probe("background-download", listener)
    });
}

#[test]
fn strict_mode_refuses_a_proxy_autoconfig_fetch_made_through_the_network_agent() {
    assert_strict_mode_refuses("the proxy auto-configuration agent", |listener| {
        probe("proxy-autoconfig", listener)
    });
}

#[test]
fn strict_mode_refuses_a_timestamp_request_made_through_securitys_bundled_service() {
    assert_strict_mode_refuses("Security's timestamping service", |listener| {
        probe("timestamp-service", listener)
    });
}

#[test]
fn strict_mode_refuses_an_ldap_connection_made_through_the_directory_service() {
    // `dscl` prints nothing a test can rely on, so a shell runs it and prints
    // the marker with its exit status; 126 or 127 would mean it never ran.
    assert_strict_mode_refuses("the directory service", |listener| {
        (
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                format!(
                    "/usr/bin/dscl /LDAPv3/ldap://127.0.0.1:{} -list / >/dev/null 2>&1; \
                     status=$?; [ $status -lt 126 ] && echo '{REQUESTED}'; exit 0",
                    listener.port
                ),
            ],
        )
    });
}

#[test]
fn strict_mode_refuses_webkits_bundled_networking_service() {
    // Allowed, the connection stays up or is interrupted; only a refused one
    // is invalid.
    let args = [
        "webkit-xpc-service".to_owned(),
        "com.apple.WebKit.Networking".to_owned(),
    ];
    let invalid = "network-service-probe: xpc invalid";
    for (mode, deny_outbound_network, refused) in [
        (SandboxMode::Disabled, false, false),
        (SandboxMode::Enforce, false, false),
        (SandboxMode::Enforce, true, true),
    ] {
        let ran = run(mode, deny_outbound_network, PROBE, &args);
        assert!(
            ran.completed(),
            "{mode:?}: the probe never connected: {ran}"
        );
        assert_eq!(
            ran.stdout.contains(invalid),
            refused,
            "{mode:?} with deny_outbound_network={deny_outbound_network}: {ran}"
        );
    }
}

#[test]
fn strict_mode_still_resolves_users_and_groups() {
    let strict = run(SandboxMode::Enforce, true, "/usr/bin/id", &[]);
    let unsandboxed = std::process::Command::new("/usr/bin/id")
        .output()
        .expect("run id without the sandbox");
    assert!(
        strict.status.is_some_and(|status| status.success()),
        "id failed in strict mode: {strict}"
    );
    assert_eq!(
        strict.stdout,
        String::from_utf8_lossy(&unsandboxed.stdout),
        "strict mode changed what `id` resolves: {strict}"
    );
}

#[test]
fn strict_log_only_lets_a_service_request_through() {
    let listener = Listener::start();
    let (program, args) = probe("background-download", &listener);
    let ran = run(SandboxMode::LogOnly, true, &program, &args);
    assert!(ran.completed(), "log-only never made the request: {ran}");
    assert!(
        listener.connections_after(1, Duration::from_secs(10)) >= 1,
        "log-only refused a background transfer instead of reporting it: {ran}"
    );
}

/// A loopback listener that answers with headers and part of the body, then
/// holds each connection open until the client closes it.
struct HeldListener {
    port: u16,
    accepted: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

impl HeldListener {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the listener");
        let port = listener.local_addr().expect("listener address").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let open = Arc::new(AtomicUsize::new(0));
        let (counted, held) = (Arc::clone(&accepted), Arc::clone(&open));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                counted.fetch_add(1, Ordering::SeqCst);
                held.fetch_add(1, Ordering::SeqCst);
                let held = Arc::clone(&held);
                std::thread::spawn(move || {
                    let mut buffer = [0_u8; 1024];
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                    let _ = stream.read(&mut buffer);
                    let _ =
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npart");
                    while matches!(stream.read(&mut buffer), Ok(read) if read > 0) {}
                    held.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            port,
            accepted,
            open,
        }
    }
}

#[test]
fn the_probe_cancels_its_background_transfer_before_it_exits() {
    let listener = HeldListener::start();
    let url = format!("http://127.0.0.1:{}/probe", listener.port);
    let ran = run(
        SandboxMode::Disabled,
        false,
        PROBE,
        &["background-download".to_owned(), url],
    );
    assert!(ran.completed(), "the probe never asked: {ran}");
    let accepted = listener.accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= 1,
        "control: the transfer never reached the listener: {ran}"
    );
    // The transfer is held open well inside its 30-second resource timeout,
    // so only the probe's cancellation closes it.
    let deadline = Instant::now() + Duration::from_secs(3);
    while listener.open.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        listener.open.load(Ordering::SeqCst),
        0,
        "the background transfer was still open after the probe exited"
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        listener.accepted.load(Ordering::SeqCst),
        accepted,
        "the background transfer service tried again after the probe exited"
    );
}

#[test]
#[should_panic(expected = "the strict-mode run didn't finish")]
fn a_strict_run_that_fails_after_asking_does_not_count_as_a_refusal() {
    let calls = std::cell::Cell::new(0_u32);
    assert_strict_mode_refuses("a probe that fails", |listener| {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            probe("background-download", listener)
        } else {
            (
                "/bin/sh".to_owned(),
                vec!["-c".to_owned(), format!("echo '{REQUESTED}'; exit 1")],
            )
        }
    });
}
