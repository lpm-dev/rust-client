//! Backend runtime gate: in strict mode a lifecycle script can't reach the
//! network through the macOS system services that make requests for a client
//! from their own process, outside the client's sandbox. Each route that can
//! reach a loopback listener runs end to end with `sandbox-exec`; the unit
//! tests in `macos.rs` check every refused service name against the policy.
//! Security's bundled timestamping service is refused in every posture, as
//! every bundled XPC service is. Every refusal is paired with a control that
//! reaches the same kind of listener with no sandbox, and every run must show
//! its request was made, so only the sandbox can stop it.

#![cfg(target_os = "macos")]

mod macos_runtime;

use lpm_sandbox::SandboxMode;
use macos_runtime::{PROBE, REQUESTED, Ran, run};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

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

/// Asserts that `request` reaches a listener with no sandbox and doesn't in
/// strict mode, and that both runs made the request. `request` gets the
/// listener and returns the program and its arguments; the program prints
/// [`REQUESTED`] once it has asked the service, and exits successfully.
/// Returns the control's and the strict run's output, for checks of their own.
fn assert_strict_mode_refuses(
    service: &str,
    request: impl Fn(&Listener) -> (String, Vec<String>),
) -> (Ran, Ran) {
    let control = Listener::start();
    let (program, args) = request(&control);
    let control_ran = run(SandboxMode::Disabled, false, &program, &args);
    assert!(
        control_ran.completed(),
        "control: {service} wasn't asked: {control_ran}"
    );
    assert!(
        control.connections_after(1, Duration::from_secs(10)) >= 1,
        "control: {service} never reached port {} without the sandbox: {control_ran}",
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
    (control_ran, ran)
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
fn every_posture_refuses_a_timestamp_request_made_through_securitys_bundled_service() {
    let (control, strict) =
        assert_strict_mode_refuses("Security's timestamping service", |listener| {
            probe("timestamp-service", listener)
        });
    assert!(
        control
            .stdout
            .contains("network-service-probe: xpc replied"),
        "control: the service never replied: {control}"
    );
    assert!(
        strict.stdout.contains("network-service-probe: xpc invalid"),
        "strict mode didn't refuse the connection itself: {strict}"
    );
    let mut attempts = Vec::with_capacity(3);
    for (label, mode, deny_outbound_network) in [
        ("default", SandboxMode::Enforce, false),
        ("log-only", SandboxMode::LogOnly, false),
        ("strict log-only", SandboxMode::LogOnly, true),
    ] {
        let listener = Listener::start();
        let (program, args) = probe("timestamp-service", &listener);
        let ran = run(mode, deny_outbound_network, &program, &args);
        assert!(ran.completed(), "{label}: the service wasn't asked: {ran}");
        assert!(
            ran.stdout.contains("network-service-probe: xpc invalid"),
            "{label}: a script reached Security's bundled timestamping service: {ran}"
        );
        attempts.push((label, listener, ran));
    }
    // Each run has returned, so one wait covers a fetch any of them started.
    std::thread::sleep(Duration::from_secs(3));
    for (label, listener, ran) in attempts {
        assert_eq!(
            listener.connections.load(Ordering::SeqCst),
            0,
            "{label}: Security's bundled timestamping service fetched for a script: {ran}"
        );
    }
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
fn every_posture_including_log_only_refuses_background_transfer_proxy_autoconfig_and_directory_services()
 {
    for (label, mode, deny_outbound_network) in [
        ("default", SandboxMode::Enforce, false),
        ("log-only", SandboxMode::LogOnly, false),
        ("strict log-only", SandboxMode::LogOnly, true),
    ] {
        let listener = Listener::start();
        let (program, args) = probe("background-download", &listener);
        let ran = run(mode, deny_outbound_network, &program, &args);
        assert!(
            ran.completed(),
            "{label}: background-download didn't finish: {ran}"
        );
        assert_eq!(
            listener.connections_after(1, Duration::from_secs(3)),
            0,
            "{label}: script reached port {} through nsurlsessiond: {ran}",
            listener.port
        );
    }
}

#[test]
fn every_posture_refuses_outbound_and_bind_on_broker_port_block() {
    // Positive control: prove the python3 probe connects and binds normally on
    // a loopback port outside `23552..=23615` in default and log-only postures.
    let control_listener = TcpListener::bind("127.0.0.1:0").expect("bind control listener");
    let control_port = control_listener.local_addr().expect("control addr").port();
    assert!(
        !lpm_broker_protocol::is_in_port_block(control_port),
        "ephemeral control port {control_port} unexpectedly landed inside broker block"
    );
    let control_connect_cmd = format!(
        "python3 -c 'import socket, sys; s = socket.socket(); s.settimeout(1); \
         sys.exit(0 if s.connect_ex((\"127.0.0.1\", {control_port})) == 0 else 1)'"
    );
    let control_bind_cmd = "python3 -c 'import socket, sys; s = socket.socket(); \
         s.bind((\"127.0.0.1\", 0)); sys.exit(0)'"
        .to_owned();
    for (label, mode) in [
        ("default", SandboxMode::Enforce),
        ("log-only", SandboxMode::LogOnly),
    ] {
        let ran = run(
            mode,
            false,
            "/bin/sh",
            &["-c".to_owned(), control_connect_cmd.clone()],
        );
        assert!(
            ran.status.is_some_and(|s| s.success()),
            "{label}: control connect outside broker port block failed: {ran}"
        );
        let ran_bind = run(
            mode,
            false,
            "/bin/sh",
            &["-c".to_owned(), control_bind_cmd.clone()],
        );
        assert!(
            ran_bind.status.is_some_and(|s| s.success()),
            "{label}: control bind outside broker port block failed: {ran_bind}"
        );
    }
    drop(control_listener);

    // Scan for a free port inside `23552..=23615` so the connect check always
    // executes even if another local process happens to hold `PORT_BLOCK_START`.
    let (blocked_port, listener) = (lpm_broker_protocol::PORT_BLOCK_START
        ..=lpm_broker_protocol::PORT_BLOCK_END)
        .find_map(|port| {
            TcpListener::bind(("127.0.0.1", port))
                .ok()
                .map(|l| (port, l))
        })
        .expect(
            "at least one port inside the 64-port broker block must be free for the runtime test",
        );
    let bind_port = (lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END)
        .rev()
        .find(|&p| p != blocked_port && TcpListener::bind(("127.0.0.1", p)).is_ok())
        .unwrap_or(lpm_broker_protocol::PORT_BLOCK_END);

    let connect_cmd = format!(
        "python3 -c 'import socket, sys; s = socket.socket(); s.settimeout(1); \
         sys.exit(0 if s.connect_ex((\"127.0.0.1\", {blocked_port})) == 0 else 1)'"
    );
    let bind_cmd = format!(
        "python3 -c 'import socket, sys; s = socket.socket(); \
         s.bind((\"127.0.0.1\", {bind_port})); sys.exit(0)'"
    );
    for (label, mode, deny_outbound_network) in [
        ("default", SandboxMode::Enforce, false),
        ("strict", SandboxMode::Enforce, true),
        ("log-only", SandboxMode::LogOnly, false),
        ("strict log-only", SandboxMode::LogOnly, true),
    ] {
        let ran = run(
            mode,
            deny_outbound_network,
            "/bin/sh",
            &["-c".to_owned(), connect_cmd.clone()],
        );
        assert!(
            !ran.status.is_some_and(|s| s.success()),
            "{label}: sandboxed script connected to broker port {blocked_port}: {ran}"
        );
        let ran_bind = run(
            mode,
            deny_outbound_network,
            "/bin/sh",
            &["-c".to_owned(), bind_cmd.clone()],
        );
        assert!(
            !ran_bind.status.is_some_and(|s| s.success()),
            "{label}: sandboxed script bound broker port {bind_port}: {ran_bind}"
        );
    }
    drop(listener);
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
    assert!(
        ran.stdout
            .contains("network-service-probe: transfer running at cancel"),
        "the transfer ended before the probe cancelled it, so the test can't tell a cancel: {ran}"
    );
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
