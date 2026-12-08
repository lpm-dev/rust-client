//! Backend runtime gate: in strict mode a lifecycle script can't reach the
//! network through the macOS system services that make requests for a client
//! from their own process, outside the client's sandbox. Runs `sandbox-exec`
//! end to end against a loopback listener; each refusal is paired with a
//! control that reaches the same kind of listener with no sandbox, so only
//! the sandbox can stop the request.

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

    fn http_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}/{path}", self.port)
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

/// Runs `program args` under `mode`, ending it after ten seconds at most.
fn run(mode: SandboxMode, deny_outbound_network: bool, program: &str, args: &[String]) {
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
    cmd.stdout = SandboxStdio::Null;
    cmd.stderr = SandboxStdio::Null;
    let mut child = sandbox.spawn(cmd).expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().expect("poll the child").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Asserts that `request` reaches a listener with no sandbox and doesn't in
/// strict mode. `request` gets the listener and returns the program and its
/// arguments.
fn assert_strict_mode_refuses(service: &str, request: impl Fn(&Listener) -> (String, Vec<String>)) {
    let control = Listener::start();
    let (program, args) = request(&control);
    run(SandboxMode::Disabled, false, &program, &args);
    assert!(
        control.connections_after(1, Duration::from_secs(10)) >= 1,
        "control: {service} never reached port {} without the sandbox",
        control.port
    );

    let strict = Listener::start();
    let (program, args) = request(&strict);
    run(SandboxMode::Enforce, true, &program, &args);
    assert_eq!(
        strict.connections_after(1, Duration::from_secs(3)),
        0,
        "a strict-mode script reached port {} through {service}",
        strict.port
    );
}

fn probe(mode: &str, listener: &Listener) -> (String, Vec<String>) {
    (
        PROBE.to_owned(),
        vec![mode.to_owned(), listener.http_url("probe")],
    )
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
fn strict_mode_refuses_an_ldap_connection_made_through_the_directory_service() {
    assert_strict_mode_refuses("the directory service", |listener| {
        (
            "/usr/bin/dscl".to_owned(),
            vec![
                format!("/LDAPv3/ldap://127.0.0.1:{}", listener.port),
                "-list".to_owned(),
                "/".to_owned(),
            ],
        )
    });
}

#[test]
fn strict_mode_still_resolves_users_and_groups() {
    let tmp = tempfile::tempdir().expect("script tmpdir");
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network: true,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec(tmp.path()), SandboxMode::Enforce, options)
        .expect("sandbox construction");
    let mut cmd = SandboxedCommand::new("/usr/bin/id");
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let output = sandbox
        .spawn(cmd)
        .expect("spawn id")
        .wait_with_output()
        .expect("collect id output");
    let unsandboxed = std::process::Command::new("/usr/bin/id")
        .output()
        .expect("run id without the sandbox");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&unsandboxed.stdout),
        "strict mode changed what `id` resolves: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn strict_log_only_lets_a_service_request_through() {
    let listener = Listener::start();
    let (program, args) = probe("background-download", &listener);
    run(SandboxMode::LogOnly, true, &program, &args);
    assert!(
        listener.connections_after(1, Duration::from_secs(10)) >= 1,
        "log-only refused a background transfer instead of reporting it: port {}",
        listener.port
    );
}
