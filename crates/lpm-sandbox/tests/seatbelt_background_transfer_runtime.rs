//! Backend runtime gate: in strict mode a lifecycle script can't reach the
//! network through macOS's background transfer service, which makes requests
//! from its own process, outside the script's sandbox. Runs `sandbox-exec`
//! end to end with a real background download; the refusal is paired with a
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

/// An HTTP listener on loopback that counts the requests it gets and answers
/// each with an empty 404, which completes the download.
struct Listener {
    url: String,
    requests: Arc<AtomicUsize>,
}

impl Listener {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the listener");
        let url = format!(
            "http://127.0.0.1:{}/background",
            listener.local_addr().expect("listener address").port()
        );
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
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
        Self { url, requests }
    }

    /// The requests seen once at least `expected` arrived, or `within` passed.
    fn requests_after(&self, expected: usize, within: Duration) -> usize {
        let deadline = Instant::now() + within;
        loop {
            let seen = self.requests.load(Ordering::SeqCst);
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
        unix_socket_connect_allow: Vec::new(),
        extra_write_dirs: Vec::new(),
    }
}

/// Runs the probe, which asks for a background download of `url` and exits
/// after three seconds.
fn download_in_background(mode: SandboxMode, deny_outbound_network: bool, url: &str) {
    let tmp = tempfile::tempdir().expect("script tmpdir");
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec(tmp.path()), mode, options)
        .expect("sandbox construction");
    let mut cmd = SandboxedCommand::new(env!("CARGO_BIN_EXE_background-download-probe"));
    cmd.args.push(url.into());
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Null;
    cmd.stderr = SandboxStdio::Null;
    sandbox
        .spawn(cmd)
        .expect("spawn the probe")
        .wait()
        .expect("wait for the probe");
}

#[test]
fn strict_mode_refuses_a_request_made_through_the_background_transfer_service() {
    let control = Listener::start();
    download_in_background(SandboxMode::Disabled, false, &control.url);
    assert!(
        control.requests_after(1, Duration::from_secs(10)) >= 1,
        "control: the background transfer service never reached {} without the sandbox",
        control.url
    );

    let strict = Listener::start();
    download_in_background(SandboxMode::Enforce, true, &strict.url);
    let seen = strict.requests_after(1, Duration::from_secs(3));
    assert_eq!(
        seen, 0,
        "a strict-mode script reached {} through the background transfer service",
        strict.url
    );
}

#[test]
fn strict_log_only_lets_a_background_transfer_through() {
    let listener = Listener::start();
    download_in_background(SandboxMode::LogOnly, true, &listener.url);
    assert!(
        listener.requests_after(1, Duration::from_secs(10)) >= 1,
        "log-only refused a background transfer instead of reporting it: {}",
        listener.url
    );
}
