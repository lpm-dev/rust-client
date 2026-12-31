//! Workflow tests for `lpm dev`, `lpm tunnel`, and `lpm internal-update-check`.
//!
//! These commands all sit on the network/TTY/server boundary and
//! cannot fully run inside the workflow tier:
//!
//! - `lpm dev` starts long-lived service orchestration (HTTPS server,
//!   tunnel, dashboard) — only the parse-time / help / error paths are
//!   testable hermetically.
//! - `lpm tunnel` opens a network connection to the LPM tunnel
//!   service. A local WebSocket relay covers the successful JSON handshake;
//!   other tests stay on parse-time and local error paths.
//! - `lpm internal-update-check` is a hidden subcommand that refreshes
//!   the update cache — exits cleanly even when the network is down,
//!   since the parent already checked staleness.

#[allow(unused_imports)]
use crate::support;

use futures_util::SinkExt;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use support::auth_state::{SessionSeed, seed_sessions};
use support::{TempProject, lpm, lpm_spawnable};
use tokio_tungstenite::tungstenite::Message;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

const MAX_CAPTURED_STREAM_BYTES: usize = 256 * 1024;

fn captured_webhook(
    id: &str,
    timestamp: &str,
    status: u16,
) -> lpm_tunnel::webhook::CapturedWebhook {
    lpm_tunnel::webhook::CapturedWebhook {
        id: id.to_string(),
        timestamp: timestamp.to_string(),
        method: "POST".to_string(),
        path: "/webhooks/stripe".to_string(),
        request_headers: std::collections::HashMap::from([(
            "stripe-signature".to_string(),
            "t=123,v1=test".to_string(),
        )]),
        request_body: br#"{"type":"payment_intent.payment_failed"}"#.to_vec(),
        response_status: status,
        response_headers: std::collections::HashMap::new(),
        response_body: br#"{"accepted":false}"#.to_vec(),
        response_body_incomplete: false,
        duration_ms: 18,
        provider: Some(lpm_tunnel::webhook::WebhookProvider::Stripe),
        summary: "Stripe: payment_intent.payment_failed".to_string(),
        signature_diagnostic: None,
        auto_acked: false,
    }
}

fn command_output_with_deadline(
    mut command: std::process::Command,
    timeout: Duration,
) -> std::process::Output {
    configure_bounded_command(&mut command);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn bounded workflow command");
    let stdout = child.stdout.take().expect("bounded stdout pipe");
    let stderr = child.stderr.take().expect("bounded stderr pipe");
    let stdout_capture = std::thread::spawn(move || read_bounded_stream(stdout, "stdout"));
    let stderr_capture = std::thread::spawn(move || read_bounded_stream(stderr, "stderr"));
    let deadline = Instant::now() + timeout;
    let (status, timed_out) = loop {
        if child
            .try_wait()
            .expect("poll bounded workflow command")
            .is_some()
        {
            break (cleanup_bounded_command(&mut child), false);
        }
        if Instant::now() >= deadline {
            break (cleanup_bounded_command(&mut child), true);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_capture
        .join()
        .expect("bounded stdout reader thread")
        .expect("read bounded stdout");
    let stderr = stderr_capture
        .join()
        .expect("bounded stderr reader thread")
        .expect("read bounded stderr");
    if timed_out {
        panic!(
            "workflow command exceeded {timeout:?}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

#[cfg(unix)]
fn configure_bounded_command(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;

    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_bounded_command(_command: &mut std::process::Command) {}

#[cfg(unix)]
fn cleanup_bounded_command(child: &mut std::process::Child) -> std::process::ExitStatus {
    let process_group = libc::pid_t::try_from(child.id()).expect("bounded child PID fits pid_t");
    // SAFETY: the child was placed in a dedicated process group before spawn;
    // a negative PID targets that owned group without dereferencing memory.
    unsafe {
        libc::kill(-process_group, libc::SIGKILL);
    }
    child.wait().expect("reap bounded workflow command")
}

#[cfg(not(unix))]
fn cleanup_bounded_command(child: &mut std::process::Child) -> std::process::ExitStatus {
    lpm_runner::ports::terminate_child_process_tree(child)
        .expect("terminate bounded workflow process tree")
}

fn read_bounded_stream(mut reader: impl Read, stream: &str) -> std::io::Result<Vec<u8>> {
    let retained_head = MAX_CAPTURED_STREAM_BYTES / 2;
    let retained_tail = MAX_CAPTURED_STREAM_BYTES - retained_head;
    let mut head = Vec::with_capacity(retained_head);
    let mut tail = VecDeque::with_capacity(retained_tail);
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        let mut chunk = &buffer[..read];
        if head.len() < retained_head {
            let head_bytes = (retained_head - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..head_bytes]);
            chunk = &chunk[head_bytes..];
        }
        tail.extend(chunk.iter().copied());
        let overflow = tail.len().saturating_sub(retained_tail);
        if overflow != 0 {
            tail.drain(..overflow);
        }
    }
    if total <= MAX_CAPTURED_STREAM_BYTES as u64 {
        head.extend(tail);
        return Ok(head);
    }

    let omitted = total - MAX_CAPTURED_STREAM_BYTES as u64;
    let marker = format!("\n<{stream} truncated: omitted {omitted} bytes>\n");
    let mut output = Vec::with_capacity(MAX_CAPTURED_STREAM_BYTES + marker.len());
    output.extend_from_slice(&head);
    output.extend_from_slice(marker.as_bytes());
    output.extend(tail);
    Ok(output)
}

fn exact_test_name(name: &str) -> String {
    match module_path!().split_once("::") {
        Some((_, rest)) => format!("{rest}::{name}"),
        None => name.to_string(),
    }
}

#[test]
fn deadline_helper_drains_output_while_the_child_is_running() {
    let helper = exact_test_name("emit_large_output_for_deadline_helper");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &helper, "--nocapture"])
        .env("LPM_TEST_EMIT_LARGE_DEADLINE_OUTPUT", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(output.status.success());
    assert!(output.stdout.len() <= MAX_CAPTURED_STREAM_BYTES + 128);
    assert!(output.stderr.len() <= MAX_CAPTURED_STREAM_BYTES + 128);
    assert!(
        output
            .stdout
            .windows(b"<stdout truncated:".len())
            .any(|window| window == b"<stdout truncated:")
    );
    assert!(
        output
            .stderr
            .windows(b"<stderr truncated:".len())
            .any(|window| window == b"<stderr truncated:")
    );
}

#[cfg(unix)]
#[test]
fn deadline_helper_does_not_spool_output_to_unbounded_files() {
    use std::os::unix::process::CommandExt as _;

    let helper = exact_test_name("emit_large_output_for_deadline_helper");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &helper, "--nocapture"])
        .env("LPM_TEST_EMIT_LARGE_DEADLINE_OUTPUT", "1");
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: (MAX_CAPTURED_STREAM_BYTES * 2) as libc::rlim_t,
                rlim_max: (MAX_CAPTURED_STREAM_BYTES * 2) as libc::rlim_t,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(output.status.success());
    assert!(
        output
            .stdout
            .windows(b"<stdout truncated:".len())
            .any(|window| window == b"<stdout truncated:"),
        "deadline helper test must actually run the child helper"
    );
}

#[test]
fn emit_large_output_for_deadline_helper() {
    if std::env::var_os("LPM_TEST_EMIT_LARGE_DEADLINE_OUTPUT").is_none() {
        return;
    }
    let bytes = vec![b'x'; 2 * 1024 * 1024];
    std::io::stdout().write_all(&bytes).unwrap();
    std::io::stderr().write_all(&bytes).unwrap();
}

#[test]
fn deadline_helper_cleans_a_descendant_that_inherits_output_handles() {
    let fixture = tempfile::tempdir().unwrap();
    let pid_file = fixture.path().join("descendant.pid");
    let helper = exact_test_name("spawn_inherited_pipe_holder_for_deadline_helper");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", &helper, "--nocapture"])
        .env("LPM_TEST_SPAWN_INHERITED_PIPE_HOLDER", "1")
        .env("LPM_TEST_DESCENDANT_PID_FILE", &pid_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = Instant::now();

    let output = command_output_with_deadline(command, Duration::from_secs(2));
    let descendant_pid = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    let cleanup_deadline = Instant::now() + Duration::from_secs(1);
    while lpm_runner::ports::process_is_running(descendant_pid) && Instant::now() < cleanup_deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(output.status.success());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!lpm_runner::ports::process_is_running(descendant_pid));
}

#[test]
#[expect(
    clippy::zombie_processes,
    reason = "the fixture must orphan a short-lived descendant that retains the inherited pipes"
)]
fn spawn_inherited_pipe_holder_for_deadline_helper() {
    if std::env::var_os("LPM_TEST_SPAWN_INHERITED_PIPE_HOLDER").is_none() {
        return;
    }
    let pid_file = std::env::var_os("LPM_TEST_DESCENDANT_PID_FILE").unwrap();
    let holder = exact_test_name("hold_inherited_pipes_for_deadline_helper");
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &holder, "--nocapture"])
        .env("LPM_TEST_HOLD_INHERITED_PIPES", "1")
        .env("LPM_TEST_DESCENDANT_PID_FILE", &pid_file)
        .spawn()
        .unwrap();
    let pid_file = Path::new(&pid_file);
    let deadline = Instant::now() + Duration::from_secs(1);
    while !pid_file.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(pid_file.is_file());
}

#[test]
fn hold_inherited_pipes_for_deadline_helper() {
    if std::env::var_os("LPM_TEST_HOLD_INHERITED_PIPES").is_some() {
        let pid_file = std::env::var_os("LPM_TEST_DESCENDANT_PID_FILE").unwrap();
        std::fs::write(pid_file, std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Read a request head before answering. Closing a socket with unread request
/// bytes sends a reset, which can reach the client before it reads the response.
async fn read_request_head(socket: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt as _;

    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = socket.read(&mut chunk).await.unwrap();
        assert_ne!(read, 0, "the client closed before sending its request");
        head.extend_from_slice(&chunk[..read]);
    }
}

async fn finish_bounded_tunnel_workflow(
    output_task: tokio::task::JoinHandle<std::process::Output>,
    mut relay_task: tokio::task::JoinHandle<()>,
) -> std::process::Output {
    let output = match output_task.await {
        Ok(output) => output,
        Err(error) => {
            relay_task.abort();
            let _ = relay_task.await;
            panic!("bounded tunnel command task failed: {error}");
        }
    };
    match tokio::time::timeout(Duration::from_secs(2), &mut relay_task).await {
        Ok(result) => result.expect("local relay task failed"),
        Err(_) => {
            relay_task.abort();
            let _ = relay_task.await;
            panic!("local relay task did not finish after the tunnel command exited");
        }
    }
    output
}

// ─── dev: --help dispatches and exits cleanly ─────────────────────────

#[test]
fn dev_help_emits_command_usage_and_flags() {
    let project = TempProject::empty(r#"{"name":"dev","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["dev", "--help"])
        .output()
        .expect("failed to run lpm dev --help");

    assert!(
        output.status.success(),
        "lpm dev --help must succeed (clap-level dispatch)"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    // The help text must mention key flags so a future doc/clap drift
    // (e.g., --tunnel renamed) fails this test.
    assert!(
        stdout.contains("--tunnel") && stdout.contains("--https"),
        "dev --help must list the documented flags, got:\n{stdout}",
    );
}

#[test]
fn dev_human_output_suppresses_nested_install_chatter_and_legacy_glyphs() {
    let project =
        TempProject::empty(r#"{"name":"dev-output","version":"1.0.0","dependencies":{}}"#);
    project.write_file("node_modules/stale-install-marker", "");
    project.write_file(
        "output-server.js",
        r#"
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(0)), 1200);
});
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "services": {
                "web": {
                    "command": "node output-server.js", "primary": true
                }
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["dev", "--no-open"])
        .output()
        .expect("failed to run lpm dev for human-output regression test");

    assert!(
        output.status.success(),
        "lpm dev fixture must exit cleanly; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human lpm dev should not write progress chatter to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Dependencies out of date, installing..."),
        "expected dev-owned install phase line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("Resolving dependencies from")
            && !stderr.contains("No dependencies to install")
            && !stderr.contains("◆")
            && !stderr.contains("▲")
            && !stderr.contains("│"),
        "nested install chatter and legacy glyphs must be absent from dev stderr, got:\n{stderr}"
    );
}

#[test]
fn dev_generic_script_accepts_an_unrelated_compact_short_p_option() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve generic dev port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(
        r#"{"name":"generic-short-p","version":"1.0.0","scripts":{"dev":"node server.js -production"}}"#,
    );
    project.write_file(
        "server.js",
        r#"
const http = require('node:http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1', () => {
  setTimeout(() => server.close(), 100);
});
"#,
    );
    let mut command = lpm_spawnable(&project);
    command.args([
        "dev",
        "--port",
        &port.to_string(),
        "--no-install",
        "--no-open",
        "--no-dashboard",
    ]);

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(
        output.status.success(),
        "generic dev command failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dev_wrapped_generic_service_accepts_an_unrelated_separated_short_p_option() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve wrapped service port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(
        r#"{"name":"wrapped-generic-short-p","version":"1.0.0","scripts":{"api":"node server.js"}}"#,
    );
    project.write_file(
        "server.js",
        r#"
const http = require('node:http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1', () => {
  setTimeout(() => server.close(), 1500);
});
"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{"services":{{"api":{{"command":"npm run api -- -p preview","port":{port},"primary":true}}}}}}"#
        ),
    );
    let mut command = lpm_spawnable(&project);
    command.args(["dev", "--no-install", "--no-open", "--no-dashboard"]);

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(
        output.status.success(),
        "wrapped generic service failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dev_generic_script_rejects_a_conflicting_long_port_option_before_spawning() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve managed dev port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(
        r#"{"name":"generic-long-port","version":"1.0.0","scripts":{"dev":"node server.js --port 4321"}}"#,
    );
    project.write_file(
        "server.js",
        "require('node:fs').writeFileSync('started', 'yes');",
    );
    let mut command = lpm_spawnable(&project);
    command.args([
        "dev",
        "--port",
        &port.to_string(),
        "--no-install",
        "--no-open",
        "--no-dashboard",
    ]);

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("conflicts with managed port"));
    assert!(!project.path().join("started").exists());
}

#[test]
fn dev_wrapped_generic_service_rejects_a_conflicting_long_port_option_before_spawning() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve managed service port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(
        r#"{"name":"wrapped-generic-long-port","version":"1.0.0","scripts":{"api":"node server.js"}}"#,
    );
    project.write_file(
        "server.js",
        "require('node:fs').writeFileSync('started', 'yes');",
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{"services":{{"api":{{"command":"npm run api -- --port=4321","port":{port},"primary":true}}}}}}"#
        ),
    );
    let mut command = lpm_spawnable(&project);
    command.args(["dev", "--no-install", "--no-open", "--no-dashboard"]);

    let output = command_output_with_deadline(command, Duration::from_secs(10));

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("conflicts with managed port"));
    assert!(!project.path().join("started").exists());
}

#[test]
fn dev_tunnel_propagates_an_explicit_inspector_port_bind_failure() {
    let occupied_inspector = TcpListener::bind("127.0.0.1:0").expect("occupy inspector port");
    let inspector_port = occupied_inspector
        .local_addr()
        .expect("read occupied inspector port")
        .port();
    let child_listener = TcpListener::bind("127.0.0.1:0").expect("reserve child server port");
    let child_port = child_listener
        .local_addr()
        .expect("read child server port")
        .port();
    drop(child_listener);

    let project = TempProject::empty(
        r#"{"name":"dev-tunnel-bind-failure","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
    );
    project.write_file(
        "server.js",
        r#"
const http = require('http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1', () => {
  console.log(`Local: http://localhost:${process.env.PORT}/`);
  setTimeout(() => server.close(), 750);
});
"#,
    );

    let output = lpm(&project)
        .env("LPM_TUNNEL_RELAY", "ws://127.0.0.1:9/connect")
        .args([
            "--token",
            "workflow-token",
            "dev",
            "--tunnel",
            "--inspect-port",
            &inspector_port.to_string(),
            "--no-install",
            "--no-open",
            "--no-dashboard",
            "--port",
            &child_port.to_string(),
        ])
        .output()
        .expect("run dev with an occupied explicit inspector port");

    assert!(
        !output.status.success(),
        "fatal tunnel startup errors must determine the dev exit status\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&format!(
            "inspector port {inspector_port} is already in use"
        )),
        "dev must report the occupied inspector port\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn dev_tunnel_rejects_an_inspector_port_equal_to_the_dev_port_before_spawning() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve shared port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(
        r#"{"name":"dev-tunnel-same-port","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
    );
    project.write_file(
        "server.js",
        "require('node:fs').writeFileSync('child-started', 'yes'); setInterval(() => {}, 1000);\n",
    );
    let mut command = lpm_spawnable(&project);
    command
        .env("LPM_TUNNEL_RELAY", "ws://127.0.0.1:9/connect")
        .args([
            "--token",
            "workflow-token",
            "dev",
            "--tunnel",
            "--inspect-port",
            &port.to_string(),
            "--port",
            &port.to_string(),
            "--no-install",
            "--no-open",
            "--no-dashboard",
        ]);

    let output = command_output_with_deadline(command, Duration::from_secs(5));

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("conflicts with the dev port"));
    assert!(!project.file_exists("child-started"));
}

#[test]
fn dev_tunnel_rejects_a_configured_service_inspector_port_before_spawning() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve service port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let project = TempProject::empty(r#"{"name":"dev-tunnel-service-port","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{"services":{{"web":{{"command":"node -e \"require('node:fs').writeFileSync('child-started','yes')\"","port":{port},"primary":true}}}}}}"#
        ),
    );
    let mut command = lpm_spawnable(&project);
    command
        .env("LPM_TUNNEL_RELAY", "ws://127.0.0.1:9/connect")
        .args([
            "--token",
            "workflow-token",
            "dev",
            "--tunnel",
            "--inspect-port",
            &port.to_string(),
            "--no-install",
            "--no-open",
            "--no-dashboard",
        ]);

    let output = command_output_with_deadline(command, Duration::from_secs(5));

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("configured service 'web'"));
    assert!(!project.file_exists("child-started"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_tunnel_stops_a_long_running_server_when_the_relay_fails() {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "error",
                        "message": "the account plan does not permit this tunnel",
                        "code": "plan_required"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            websocket.close(None).await.unwrap();
        })
        .await
        .expect("terminal-failure tunnel relay handshake timed out");
    });
    let child_listener = TcpListener::bind("127.0.0.1:0").expect("reserve child port");
    let child_port = child_listener.local_addr().unwrap().port();
    drop(child_listener);
    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(
            r#"{"name":"dev-tunnel-relay-failure","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
        );
        project.write_file(
            "server.js",
            r#"
const http = require('node:http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1', () => {
  console.log(`Local: http://localhost:${process.env.PORT}/`);
});
setInterval(() => {}, 1000);
"#,
        );
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "dev",
            "--tunnel",
            "--no-inspect",
            "--port",
            &child_port.to_string(),
            "--no-install",
            "--no-open",
            "--no-dashboard",
        ]);
        command_output_with_deadline(command, Duration::from_secs(12))
    });
    let started = Instant::now();

    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;

    assert!(!output.status.success());
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Tunnel failed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_service_dev_stops_when_the_tunnel_fails_after_readiness() {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "hello",
                        "subdomain": "multi-ready.lpm.test",
                        "tunnel_url": "https://multi-ready.lpm.test",
                        "session_id": "session-multi-ready",
                        "plan": "pro",
                        "base_domain": "lpm.test",
                        "domain_kind": "account"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "error",
                        "message": "relay failed after all services became ready",
                        "code": "plan_required"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            websocket.close(None).await.unwrap();
        })
        .await
        .expect("post-readiness tunnel relay workflow timed out");
    });
    let output_task = tokio::task::spawn_blocking(move || {
        let project =
            TempProject::empty(r#"{"name":"multi-service-tunnel-failure","version":"1.0.0"}"#);
        project.write_file(
            "web.js",
            r#"
const http = require('node:http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1');
setInterval(() => {}, 1000);
"#,
        );
        project.write_file("worker.js", "setInterval(() => {}, 1000);\n");
        project.write_file(
            "lpm.json",
            r#"{
                "services": {
                    "web": {
                        "command": "node web.js",
                        "primary": true,
                        "readyTimeout": 5
                    },
                    "worker": {
                        "command": "node worker.js"
                    }
                }
            }"#,
        );
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "dev",
            "--tunnel",
            "--no-inspect",
            "--no-install",
            "--no-open",
            "--no-dashboard",
        ]);
        command_output_with_deadline(command, Duration::from_secs(12))
    });
    let started = Instant::now();

    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;

    assert!(!output.status.success());
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("relay failed after all services became ready")
    );
}

/// The first published `lpm dev` record under `home` that `matches`, read
/// until one does or `deadline` passes. Staged and set-aside files are
/// hidden and never read.
fn wait_for_published_record(
    home: &Path,
    deadline: Instant,
    matches: impl Fn(&serde_json::Value) -> bool,
) -> Option<serde_json::Value> {
    let sessions_dir = home.join(".lpm").join("dev-sessions");
    while Instant::now() < deadline {
        for entry in fs::read_dir(&sessions_dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let Ok(bytes) = fs::read(entry.path()) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            if record.get("launch").is_some() && matches(&record) {
                return Some(record);
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_service_dev_unpublishes_a_tunnel_the_relay_closed_normally() {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let (tunnel_seen, tunnel_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(12), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "hello",
                        "subdomain": "multi-close.lpm.test",
                        "tunnel_url": "https://multi-close.lpm.test",
                        "session_id": "session-multi-close",
                        "plan": "pro",
                        "base_domain": "lpm.test",
                        "domain_kind": "account"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            let _ = tunnel_seen_rx.await;
            websocket.close(None).await.unwrap();
        })
        .await
        .expect("normally closing tunnel relay workflow timed out");
    });
    let project = TempProject::empty(r#"{"name":"multi-service-tunnel-close","version":"1.0.0"}"#);
    // Both services run until the test has watched the record, then exit.
    let stop_when_told =
        "setInterval(() => { if (require('node:fs').existsSync('stop')) process.exit(0); }, 50);\n";
    project.write_file(
        "web.js",
        &format!(
            r#"
const http = require('node:http');
const server = http.createServer((_request, response) => response.end('ok'));
server.listen(Number(process.env.PORT), '127.0.0.1');
{stop_when_told}"#
        ),
    );
    project.write_file("worker.js", stop_when_told);
    project.write_file(
        "lpm.json",
        r#"{
            "services": {
                "web": { "command": "node web.js", "primary": true, "readyTimeout": 5 },
                "worker": { "command": "node worker.js" }
            }
        }"#,
    );
    let home = project.home().to_path_buf();
    let stop = project.path().join("stop");
    let mut command = lpm_spawnable(&project);
    command.env("LPM_TUNNEL_RELAY", relay_url).args([
        "--token",
        "workflow-token",
        "dev",
        "--tunnel",
        "--no-inspect",
        "--no-install",
        "--no-open",
        "--no-dashboard",
    ]);
    let output_task = tokio::task::spawn_blocking(move || {
        command_output_with_deadline(command, Duration::from_secs(10))
    });

    let watched = tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        let published = wait_for_published_record(&home, deadline, |record| {
            record["launch"]["tunnel"]["domain"] == "multi-close.lpm.test"
        });
        let _ = tunnel_seen.send(());
        let unpublished = published.as_ref().is_some_and(|published| {
            let launch = &published["launch"];
            wait_for_published_record(&home, deadline, |record| {
                record["launch"]["sessionId"] == launch["sessionId"]
                    && record["launch"]["generation"].as_u64() > launch["generation"].as_u64()
                    && record["launch"]
                        .get("tunnel")
                        .is_none_or(serde_json::Value::is_null)
            })
            .is_some()
        });
        fs::write(&stop, b"").unwrap();
        (published.is_some(), unpublished)
    })
    .await
    .unwrap();
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        watched.0,
        "the confirmed tunnel was never published:\n{stderr}"
    );
    assert!(
        watched.1,
        "the record kept a tunnel the relay closed while the services ran:\n{stderr}"
    );
    drop(project);
}

#[test]
fn dev_fails_when_a_ready_service_exits_nonzero() {
    let project = TempProject::empty(r#"{"name":"dev-exit","version":"1.0.0"}"#);
    project.write_file(
        "exit-after-ready.js",
        "setTimeout(() => process.exit(23), 350);\n",
    );
    project.write_file(
        "stay-alive.js",
        "setTimeout(() => process.exit(0), 10000);\n",
    );
    project.write_file(
        "lpm.json",
        r#"{
            "services": {
                "worker": {
                    "command": "node exit-after-ready.js"
                },
                "independent": {
                    "command": "node stay-alive.js"
                }
            }
        }"#,
    );

    let started = std::time::Instant::now();
    let output = lpm(&project)
        .args(["dev", "--no-open", "--no-install"])
        .output()
        .expect("failed to run lpm dev service-exit fixture");

    assert!(
        !output.status.success(),
        "lpm dev must fail when a ready service exits nonzero; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("worker"),
        "failure must name the service: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "a terminal service failure must promptly stop independent services"
    );
}

#[test]
fn dev_rejects_an_invalid_service_cwd_before_starting_any_service() {
    let project = TempProject::empty(r#"{"name":"dev-cwd","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "services": {
                "a-marker": {
                    "command": "touch service-started; sleep 1"
                },
                "z-invalid": {
                    "command": "node server.js",
                    "cwd": "missing-directory"
                }
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["dev", "--no-open", "--no-install"])
        .output()
        .expect("failed to run invalid-cwd fixture");

    assert!(!output.status.success());
    assert!(
        !project.path().join("service-started").exists(),
        "no service may start before every configured cwd passes preflight"
    );
}

#[test]
fn dev_rejects_a_missing_script_before_proxy_or_hosts_file_side_effects() {
    let project = TempProject::empty(r#"{"name":"dev-preflight","version":"1.0.0"}"#);
    let hosts_path = project.path().join("hosts");
    fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
    project.write_file(
        "lpm.json",
        r#"{
            "proxy": {
                "host": "app.test",
                "port": 19443,
                "httpRedirect": false
            }
        }"#,
    );

    let output = lpm(&project)
        .env("LPM_HOSTS_FILE", &hosts_path)
        .args(["dev", "--no-open", "--no-install", "--yes"])
        .output()
        .expect("failed to run missing-script preflight fixture");

    assert!(!output.status.success());
    assert_eq!(
        fs::read_to_string(&hosts_path).unwrap(),
        "127.0.0.1 localhost\n"
    );
    assert!(
        !project.home().join(".lpm/proxy.json").exists(),
        "proxy startup must not precede single-script validation"
    );
}

#[test]
fn dev_restart_republishes_the_active_session_with_the_new_listener_owner() {
    let project = TempProject::empty(r#"{"name":"dev-restart","version":"1.0.0"}"#);
    project.write_file(
        "restart-server.js",
        r#"
const fs = require("fs");
const net = require("net");
const marker = ".first-run-complete";
const firstRun = !fs.existsSync(marker);
if (firstRun) fs.writeFileSync(marker, "done");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(firstRun ? 1 : 0)), 1200);
});
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "services": {
                "web": {
                    "command": "node restart-server.js",
                    "primary": true,
                    "restart": true,
                    "readyTimeout": 3
                }
            }
        }"#,
    );

    let child = lpm_spawnable(&project)
        .args(["dev", "--no-open"])
        .spawn()
        .expect("failed to start restartable lpm dev fixture");
    let sessions_dir = project.home().join(".lpm").join("dev-sessions");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut first_owner = None;
    let mut restarted_owner = None;
    let mut target_port = None;
    let mut first_launch = None::<serde_json::Value>;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(&sessions_dir) {
            for entry in entries.flatten() {
                let Ok(bytes) = fs::read(entry.path()) else {
                    continue;
                };
                let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                    continue;
                };
                let owner = record["ownerPid"].as_u64();
                let port = record["target"]["port"].as_u64();
                let launch = &record["launch"];
                if first_owner.is_none() {
                    first_owner = owner;
                    target_port = port;
                    first_launch = Some(launch.clone());
                } else if owner != first_owner {
                    restarted_owner = owner;
                    assert_eq!(port, target_port);
                    let first_launch = first_launch.as_ref().unwrap();
                    assert_eq!(launch["sessionId"], first_launch["sessionId"]);
                    assert!(
                        launch["generation"].as_u64() > first_launch["generation"].as_u64(),
                        "a republished record must carry a newer generation: {launch}"
                    );
                    assert_eq!(launch["preview"]["port"].as_u64(), port);
                    break;
                }
            }
        }
        if restarted_owner.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let output = child
        .wait_with_output()
        .expect("failed to wait for restartable lpm dev fixture");
    assert!(
        output.status.success(),
        "restartable lpm dev fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        first_owner.is_some(),
        "initial active session was not written"
    );
    assert!(
        restarted_owner.is_some(),
        "active session was not republished with the restarted listener owner:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_ne!(first_owner, restarted_owner);
}

#[test]
fn dev_publishes_its_launch_id_preview_url_and_task_cache_policy_with_the_session() {
    let project = TempProject::empty(
        r#"{"name":"dev-launch","version":"1.0.0","scripts":{"dev":"node server.js"}}"#,
    );
    project.write_file(
        "server.js",
        r#"
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(0)), 4000);
});
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
    );

    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    let child = lpm_spawnable(&project)
        .args(["dev", "--no-open", "--no-install", "--port", &port])
        .env_remove("LPM_REMOTE_CACHE")
        .spawn()
        .expect("failed to start lpm dev fixture");
    let sessions_dir = project.home().join(".lpm").join("dev-sessions");
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut published = None;
    while Instant::now() < deadline && published.is_none() {
        if let Ok(entries) = fs::read_dir(&sessions_dir) {
            published = entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                .filter_map(|entry| fs::read(entry.path()).ok())
                .filter_map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .find(|record| record.get("launch").is_some());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child
        .wait_with_output()
        .expect("failed to wait for lpm dev fixture");

    let record = published.unwrap_or_else(|| {
        panic!(
            "lpm dev published no session launch:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let launch = &record["launch"];
    let session_id = launch["sessionId"].as_str().unwrap();
    assert_eq!(session_id.len(), 32);
    assert!(session_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(launch["generation"], 1);
    assert_eq!(launch["readiness"], "listener");
    assert_eq!(launch["preview"]["scheme"], "http");
    assert_eq!(launch["preview"]["host"], "localhost");
    assert_eq!(launch["preview"]["port"].to_string(), port);
    assert_eq!(launch["preview"]["port"], record["target"]["port"]);
    assert_eq!(launch["preview"]["basePath"], "/");
    assert!(launch.get("tunnel").is_none());
    assert!(launch.get("network").is_none());
    assert_eq!(launch["taskCache"]["cacheableTasks"], true);
    assert_eq!(launch["taskCache"]["remote"]["mode"], "off");
    assert!(
        launch["startedAtMs"].as_u64() <= launch["readyAtMs"].as_u64(),
        "a launch is ready only after it started: {launch}"
    );
    let active_records: Vec<_> = fs::read_dir(&sessions_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
        .collect();
    assert!(
        active_records.is_empty(),
        "lpm dev left its session record behind after it stopped: {active_records:?}"
    );
    assert!(
        sessions_dir.join(".recent.jsonl").is_file(),
        "lpm dev should record the stopped session into recent history"
    );
}

// ─── tunnel: --help dispatches and exits cleanly ──────────────────────

#[test]
fn tunnel_help_emits_action_summary() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["tunnel", "--help"])
        .output()
        .expect("failed to run lpm tunnel --help");

    assert!(output.status.success(), "lpm tunnel --help must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Document the action names so a future rename ("claim" →
    // "register"?) fails this test.
    assert!(
        stdout.contains("claim") || stdout.contains("unclaim") || stdout.contains("Actions"),
        "tunnel --help must document the action list, got:\n{stdout}",
    );
}

// ─── tunnel claim: requires auth ──────────────────────────────────────

#[test]
fn tunnel_start_without_auth_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    // A numeric first arg routes to "start <port>" in the tunnel
    // dispatcher. Like every other tunnel action it requires a
    // session-backed bearer — fails before opening any socket.
    let output = lpm(&project)
        .args([
            "--registry",
            "http://127.0.0.1:1",
            "--insecure",
            "--json",
            "tunnel",
            "4567",
        ])
        .output()
        .expect("failed to run lpm --json tunnel 4567");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json tunnel <port> error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("auth_required"));
}

#[test]
fn tunnel_bare_domain_error_suggests_the_supported_positional_domain() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: lpm_common::DEFAULT_REGISTRY_URL,
            access_token: Some("workflow-access-token"),
            refresh_token: Some("workflow-refresh-token"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .args(["tunnel", "3000", "acme"])
        .output()
        .expect("failed to run lpm tunnel with a bare domain");

    assert!(!output.status.success(), "a bare domain must be rejected");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lpm tunnel start acme.lpm.llc"),
        "the recovery hint must use the supported positional domain, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("--domain"),
        "the recovery hint must not suggest the rejected --domain flag, got:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_under_json_emits_pretty_success_contract_on_stdout() {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "hello",
                        "subdomain": "review-test.lpm.test",
                        "tunnel_url": "https://review-test.lpm.test",
                        "session_id": "session-review-test",
                        "plan": "pro",
                        "base_domain": "lpm.test",
                        "domain_kind": "account"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            websocket.close(None).await.unwrap();
        })
        .await
        .expect("JSON tunnel relay handshake timed out");
    });

    let local_server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = local_server.local_addr().unwrap().port();
    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(12))
    });
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;
    drop(local_server);

    assert!(
        output.status.success(),
        "tunnel command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("{\n  \"success\""),
        "tunnel JSON must use the pretty JSON formatter, got:\n{stdout}"
    );
    let contract: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(contract["local_port"], port);
    assert_eq!(contract["local_url"], format!("http://127.0.0.1:{port}/"));
    insta::assert_json_snapshot!(contract, {
        ".local_port" => "[port]",
        ".local_url" => "[local url]",
    }, @r#"
    {
      "success": true,
      "tunnel_url": "https://review-test.lpm.test",
      "domain": "review-test.lpm.test",
      "local_port": "[port]",
      "local_url": "[local url]",
      "session_id": "session-review-test",
      "plan": "pro",
      "base_domain": "lpm.test",
      "domain_kind": "account",
      "limits": null,
      "usage": null,
      "tunnel_auth": null,
      "inspector_url": null,
      "auto_ack": false
    }
    "#);
}

/// Serves `body` to every request on `listener` until the task is aborted.
/// A connection closed before its request, as the tunnel's startup probe
/// does, gets nothing.
fn serve_fixed_body(
    listener: tokio::net::TcpListener,
    body: &'static str,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;

                let mut head = Vec::with_capacity(1024);
                let mut chunk = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&chunk[..read]),
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes())
                    .await
                    .unwrap();
            });
        }
    })
}

/// A relay that greets the tunnel, proxies one `GET /` through it, and hands
/// back the tunnel's `http_response` message.
fn single_request_relay() -> (
    String,
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<serde_json::Value>,
) {
    single_request_relay_after(std::future::ready(()), None, std::future::ready(()))
}

/// [`single_request_relay`] that reports when the tunnel has connected,
/// holds the request until `send_request` resolves, and closes the tunnel
/// once `close` resolves.
fn single_request_relay_after(
    send_request: impl std::future::Future<Output = ()> + Send + 'static,
    connected: Option<tokio::sync::oneshot::Sender<()>>,
    close: impl std::future::Future<Output = ()> + Send + 'static,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<serde_json::Value>,
) {
    use futures_util::StreamExt as _;

    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let relay = tokio::net::TcpListener::from_std(relay).unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let (response_tx, response_rx) = tokio::sync::oneshot::channel();
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            if let Some(connected) = connected {
                connected.send(()).unwrap();
            }
            send_request.await;
            for message in [
                serde_json::json!({
                    "type": "hello",
                    "subdomain": "family.lpm.test",
                    "tunnel_url": "https://family.lpm.test",
                    "session_id": "session-family",
                    "plan": "pro",
                    "base_domain": "lpm.test",
                    "domain_kind": "account"
                }),
                serde_json::json!({
                    "type": "http_request",
                    "id": "req-family",
                    "method": "GET",
                    "url": "/",
                    "headers": {},
                    "body": ""
                }),
            ] {
                websocket
                    .send(Message::text(message.to_string()))
                    .await
                    .unwrap();
            }
            let response = loop {
                let Message::Text(text) = websocket.next().await.unwrap().unwrap() else {
                    continue;
                };
                let message: serde_json::Value = serde_json::from_str(&text).unwrap();
                if message["type"] == "http_response" && message["id"] == "req-family" {
                    break message;
                }
            };
            response_tx.send(response).unwrap();
            close.await;
            let _ = websocket.close(None).await;
        })
        .await
        .expect("single-request tunnel relay timed out");
    });
    (relay_url, relay_task, response_rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_port_reaches_a_dev_server_listening_only_on_ipv6_loopback() {
    let server = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let server_task = serve_fixed_body(server, "served over ipv6");
    let (relay_url, relay_task, response_rx) = single_request_relay();

    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(15))
    });
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;
    server_task.abort();

    assert!(
        output.status.success(),
        "tunnel command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response = response_rx.await.expect("relay saw the tunnel's response");
    let body = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        response["body"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        (response["status"].as_u64(), String::from_utf8_lossy(&body)),
        (Some(200), "served over ipv6".into()),
    );
    let ready: serde_json::Value = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .next()
        .expect("tunnel ready event")
        .unwrap();
    assert_eq!(
        ready["local_url"],
        format!("http://[::1]:{port}/"),
        "{ready}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_port_reaches_an_ipv6_dev_server_started_after_the_tunnel() {
    let (port, [reserved_ipv4, reserved_ipv6]) = refused_loopback_port();
    let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
    let (server_up_tx, server_up_rx) = tokio::sync::oneshot::channel::<()>();
    let (relay_url, relay_task, response_rx) = single_request_relay_after(
        async move { server_up_rx.await.unwrap() },
        Some(connected_tx),
        std::future::ready(()),
    );

    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(15))
    });
    connected_rx.await.expect("tunnel connected to the relay");
    drop(reserved_ipv6);
    let server = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port))
        .await
        .unwrap();
    let server_task = serve_fixed_body(server, "started after the tunnel");
    server_up_tx.send(()).unwrap();
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;
    server_task.abort();
    drop(reserved_ipv4);

    assert!(
        output.status.success(),
        "tunnel command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response = response_rx.await.expect("relay saw the tunnel's response");
    let body = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        response["body"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        (response["status"].as_u64(), String::from_utf8_lossy(&body)),
        (Some(200), "started after the tunnel".into()),
    );
}

/// A dev server that, like Vite, completes a WebSocket upgrade only for the
/// `vite-hmr` subprotocol and leaves any other upgrade unanswered.
fn serve_vite_hmr_upgrades(listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

                let mut head = Vec::with_capacity(1024);
                let mut chunk = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&chunk[..read]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let header = |name: &str| {
                    head.lines().find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.trim()
                            .eq_ignore_ascii_case(name)
                            .then(|| value.trim().to_owned())
                    })
                };
                let wants_hmr = header("sec-websocket-protocol").is_some_and(|protocols| {
                    protocols
                        .split(',')
                        .any(|protocol| protocol.trim() == "vite-hmr")
                });
                if wants_hmr {
                    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                        header("sec-websocket-key").unwrap().as_bytes(),
                    );
                    let response = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: vite-hmr\r\n\r\n"
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
                while matches!(socket.read(&mut chunk).await, Ok(read) if read > 0) {}
            });
        }
    })
}

/// A relay that greets the tunnel, asks it to open a WebSocket with
/// `headers`, and hands back the tunnel's `ws_ready` or `ws_reject` answer.
fn websocket_upgrade_relay(
    headers: serde_json::Value,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<serde_json::Value>,
) {
    use futures_util::StreamExt as _;

    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let relay = tokio::net::TcpListener::from_std(relay).unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let (answer_tx, answer_rx) = tokio::sync::oneshot::channel();
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            for message in [
                serde_json::json!({
                    "type": "hello",
                    "subdomain": "family.lpm.test",
                    "tunnel_url": "https://family.lpm.test",
                    "session_id": "session-websocket",
                    "plan": "pro",
                    "base_domain": "lpm.test",
                    "domain_kind": "account"
                }),
                serde_json::json!({
                    "type": "ws_upgrade",
                    "id": "ws-hmr",
                    "url": "/?token=hmr",
                    "headers": headers
                }),
            ] {
                websocket
                    .send(Message::text(message.to_string()))
                    .await
                    .unwrap();
            }
            let answer = loop {
                let Message::Text(text) = websocket.next().await.unwrap().unwrap() else {
                    continue;
                };
                let message: serde_json::Value = serde_json::from_str(&text).unwrap();
                if matches!(message["type"].as_str(), Some("ws_ready" | "ws_reject"))
                    && message["id"] == "ws-hmr"
                {
                    break message;
                }
            };
            answer_tx.send(answer).unwrap();
            let _ = websocket.close(None).await;
        })
        .await
        .expect("WebSocket upgrade relay timed out");
    });
    (relay_url, relay_task, answer_rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_relays_the_websocket_subprotocol_a_vite_dev_server_requires() {
    let server = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let server_task = serve_vite_hmr_upgrades(server);
    let (relay_url, relay_task, answer_rx) = websocket_upgrade_relay(serde_json::json!({
        "origin": "https://family.lpm.test",
        "sec-websocket-protocol": "vite-hmr",
        "sec-websocket-version": "13",
        "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
        "upgrade": "websocket",
        "connection": "Upgrade"
    }));

    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(20))
    });
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;
    server_task.abort();

    assert!(
        output.status.success(),
        "tunnel command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer = answer_rx.await.expect("relay saw the tunnel's answer");
    assert_eq!(
        answer,
        serde_json::json!({ "type": "ws_ready", "id": "ws-hmr", "protocol": "vite-hmr" })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_clear_removes_the_session_of_a_tunnel_that_was_killed() {
    let server = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let server_task = serve_fixed_body(server, "served");
    let (killed_tx, killed_rx) = tokio::sync::oneshot::channel::<()>();
    let (relay_url, relay_task, response_rx) =
        single_request_relay_after(std::future::ready(()), None, async move {
            let _ = killed_rx.await;
        });
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let mut command = lpm_spawnable(&project);
    command
        .env("LPM_TUNNEL_RELAY", relay_url)
        .args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut tunnel = command.spawn().unwrap();

    let response = tokio::time::timeout(Duration::from_secs(15), response_rx)
        .await
        .expect("the tunnel forwarded a request")
        .unwrap();
    tunnel.kill().unwrap();
    tunnel.wait().unwrap();
    killed_tx.send(()).unwrap();
    relay_task.await.unwrap();
    server_task.abort();
    assert_eq!(response["status"], 200, "{response}");

    let output = lpm(&project)
        .args(["--json", "tunnel", "log", "--clear"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let db = lpm_inspect::db::InspectorDb::open_for_review(project.path()).unwrap();
    let sessions: Vec<String> = db
        .list_sessions(10)
        .await
        .unwrap()
        .into_iter()
        .map(|session| session.id)
        .collect();
    assert!(
        sessions.is_empty(),
        "the killed tunnel's session must not stay open: {sessions:?}"
    );
}

/// A relay that refuses the first connect with `plan_required` and reports
/// whether the CLI tried again.
fn plan_required_relay() -> (String, tokio::task::JoinHandle<bool>) {
    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let relay = tokio::net::TcpListener::from_std(relay).unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(12), relay.accept())
            .await
            .expect("no connect reached the relay")
            .unwrap();
        read_request_head(&mut socket).await;
        let body = r#"{"error":"Tunnels need a Pro plan. Upgrade at https://lpm.dev/pricing","code":"plan_required"}"#;
        tokio::io::AsyncWriteExt::write_all(&mut socket, format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        drop(socket);
        tokio::time::timeout(Duration::from_secs(4), relay.accept())
            .await
            .is_ok()
    });
    (relay_url, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_without_a_paid_plan_explains_it_and_stops() {
    let (relay_url, relay_task) = plan_required_relay();
    let output = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "tunnel",
            "5173",
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(15))
    })
    .await
    .unwrap();
    assert!(
        !relay_task.await.unwrap(),
        "the CLI connected again after plan_required"
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("plan_required"), "{stderr}");
    assert!(stderr.contains("lpm tunnel <port> <domain>"), "{stderr}");
    assert!(
        !stderr.contains("Check your network connection"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_json_reports_a_plan_refusal_with_its_relay_code() {
    let (relay_url, relay_task) = plan_required_relay();
    let output = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            "5173",
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(15))
    })
    .await
    .unwrap();
    assert!(
        !relay_task.await.unwrap(),
        "the CLI connected again after plan_required"
    );
    assert!(!output.status.success());
    let events: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    let failure = events.last().expect("no JSON output");
    assert_eq!(failure["error_code"], "tunnel_access", "{failure}");
    assert_eq!(failure["error"]["relay_code"], "plan_required", "{failure}");
    assert!(
        failure["error"]["help"]
            .as_str()
            .unwrap()
            .contains("https://lpm.dev/pricing"),
        "{failure}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_json_reports_a_retry_before_a_successful_reconnection() {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(12), async {
            let (mut socket, _) = relay.accept().await.unwrap();
            read_request_head(&mut socket).await;
            let body = r#"{"error":"Unable to initialize tunnel usage","code":"usage_unavailable"}"#;
            tokio::io::AsyncWriteExt::write_all(&mut socket, format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            drop(socket);
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket.send(Message::text(serde_json::json!({
                "type":"hello", "subdomain":"retry.lpm.test", "tunnel_url":"https://retry.lpm.test",
                "session_id":"session-retry", "plan":"pro", "base_domain":"lpm.test", "domain_kind":"account"
            }).to_string())).await.unwrap();
            websocket.close(None).await.unwrap();
        }).await.expect("retry relay timed out");
    });
    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "--json",
            "tunnel",
            "5173",
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(15))
    });
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        events.len(),
        2,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(events[0]["event"], "retry");
    assert_eq!(events[0]["retrying"], true);
    assert!(
        events[0]["error"]
            .as_str()
            .unwrap()
            .contains("usage_unavailable")
    );
    assert_eq!(events[1]["success"], true);
    insta::assert_json_snapshot!(events[0], {".error" => "[retry delay and relay rejection]"}, @r#"
    {
      "schema_version": 1,
      "success": false,
      "event": "retry",
      "error_code": "tunnel_retry",
      "error": "[retry delay and relay rejection]",
      "retrying": true
    }
    "#);
}

/// Starts `lpm tunnel 5173` against a relay that greets it and closes, in a
/// project `prepare` sets up, and returns its stderr.
async fn tunnel_start_stderr(prepare: impl FnOnce(&Path) + Send + 'static) -> String {
    tunnel_start_stderr_on_port(5173, prepare).await
}

/// [`tunnel_start_stderr`] for `lpm tunnel <port>`.
async fn tunnel_start_stderr_on_port(
    port: u16,
    prepare: impl FnOnce(&Path) + Send + 'static,
) -> String {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}/connect", relay.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (socket, _) = relay.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            websocket
                .send(Message::text(
                    serde_json::json!({
                        "type": "hello",
                        "subdomain": "capture-warning.lpm.test",
                        "tunnel_url": "https://capture-warning.lpm.test",
                        "session_id": "session-capture-warning",
                        "plan": "pro",
                        "base_domain": "lpm.test",
                        "domain_kind": "account"
                    })
                    .to_string(),
                ))
                .await
                .unwrap();
            websocket.close(None).await.unwrap();
        })
        .await
        .expect("capture-warning tunnel relay handshake timed out");
    });

    let output_task = tokio::task::spawn_blocking(move || {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        prepare(project.path());
        let mut command = lpm_spawnable(&project);
        command.env("LPM_TUNNEL_RELAY", relay_url).args([
            "--token",
            "workflow-token",
            "tunnel",
            &port.to_string(),
            "--no-inspect",
        ]);
        command_output_with_deadline(command, Duration::from_secs(12))
    });
    let output = finish_bounded_tunnel_workflow(output_task, relay_task).await;

    assert!(
        output.status.success(),
        "tunnel command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn git(directory: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(directory)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
}

/// A port bound on both loopback families without listening, so every
/// connection to it is refused while the returned sockets live.
fn refused_loopback_port() -> (u16, [tokio::net::TcpSocket; 2]) {
    for _ in 0..16 {
        let ipv4 = tokio::net::TcpSocket::new_v4().unwrap();
        ipv4.bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let port = ipv4.local_addr().unwrap().port();
        let ipv6 = tokio::net::TcpSocket::new_v6().unwrap();
        if ipv6
            .bind((std::net::Ipv6Addr::LOCALHOST, port).into())
            .is_ok()
        {
            return (port, [ipv4, ipv6]);
        }
    }
    panic!("no port was free on both loopback families");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_port_with_nothing_listening_warns_that_requests_get_a_502() {
    let (port, _reserved) = refused_loopback_port();

    let stderr = tunnel_start_stderr_on_port(port, |_| {}).await;

    assert!(
        stderr.contains(&format!(
            "nothing is listening on port {port} yet; requests get a 502 until your dev server starts"
        )),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_port_with_a_listener_does_not_warn_about_502s() {
    let local_server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = local_server.local_addr().unwrap().port();

    let stderr = tunnel_start_stderr_on_port(port, |_| {}).await;

    assert!(!stderr.contains("nothing is listening"), "{stderr}");
    assert!(
        stderr.contains(&format!("http://127.0.0.1:{port}/")),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_warns_that_capture_history_persists_sensitive_request_data() {
    let stderr = tunnel_start_stderr(|_| {}).await;

    assert_eq!(
        stderr
            .matches("tunnel webhook capture persists full request/response bodies and headers")
            .count(),
        1,
        "human tunnel startup must disclose capture persistence once:\n{stderr}"
    );
    assert!(
        stderr.contains(".lpm/inspector.db")
            && stderr.contains("owner-only on Unix")
            && stderr.contains("project ACLs on Windows"),
        "human tunnel startup must disclose capture persistence:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_names_capture_files_git_tracks_and_how_to_stop_it() {
    let stderr = tunnel_start_stderr(|project| {
        git(project, &["init", "--quiet"]);
        std::fs::create_dir(project.join(".lpm")).unwrap();
        std::fs::write(project.join(".lpm/inspector.db"), b"").unwrap();
        git(project, &["add", ".lpm/inspector.db"]);
    })
    .await;

    assert!(
        stderr.contains("git tracks '.lpm/inspector.db'")
            && stderr.contains("run `git rm --cached -- .lpm/inspector.db`")
            && !stderr.contains("git -C .lpm")
            && stderr.contains("rotate any credentials"),
        "tunnel startup must name tracked capture files:\n{stderr}"
    );
    assert!(
        !stderr.contains("git ignores it"),
        "a tracked capture isn't ignored by git:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_asks_a_repository_inside_lpm_about_the_captures_it_tracks() {
    let stderr = tunnel_start_stderr(|project| {
        git(project, &["init", "--quiet"]);
        let lpm_dir = project.join(".lpm");
        std::fs::create_dir(&lpm_dir).unwrap();
        git(&lpm_dir, &["init", "--quiet"]);
        std::fs::write(lpm_dir.join("inspector.db"), b"").unwrap();
        git(&lpm_dir, &["add", "inspector.db"]);
    })
    .await;

    assert!(
        stderr.contains("git tracks '.lpm/inspector.db'")
            && stderr.contains("git -C .lpm rm --cached -- inspector.db")
            && !stderr.contains("git ignores it"),
        "a repository inside .lpm must answer for the captures it tracks:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_says_git_ignores_captures_once_it_does() {
    let stderr = tunnel_start_stderr(|project| git(project, &["init", "--quiet"])).await;

    assert!(
        stderr.contains("; git ignores it") && !stderr.contains("git tracks"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_start_says_to_replace_a_linked_lpm_gitignore_git_doesnt_read() {
    let outside = tempfile::tempdir().unwrap();
    let rules = outside.path().join("rules");
    std::fs::write(&rules, "inspector.db*\n").unwrap();
    let stderr = tunnel_start_stderr(move |project| {
        git(project, &["init", "--quiet"]);
        std::fs::create_dir(project.join(".lpm")).unwrap();
        std::os::unix::fs::symlink(&rules, project.join(".lpm/.gitignore")).unwrap();
    })
    .await;

    assert!(
        stderr.contains("git doesn't ignore")
            && stderr.contains(
                "replace .lpm/.gitignore, which git doesn't read as a file of the project's, \
                 with a file that holds `*`, so git ignores all of .lpm"
            )
            && !stderr.contains("git ignores it"),
        "{stderr}"
    );
}

#[test]
fn tunnel_claim_without_auth_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--registry",
            "http://127.0.0.1:1",
            "--insecure",
            "--json",
            "tunnel",
            "claim",
            "test-tunnel.example.test",
        ])
        .output()
        .expect("failed to run lpm --json tunnel claim");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json tunnel claim error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("auth_required"));
}

/// A registry whose tunnel domain endpoints answer `status` with `body`
/// exactly once, and an `lpm` command logged in to it.
async fn tunnel_domain_refusal(
    method: &str,
    status: u16,
    body: serde_json::Value,
    args: &[&str],
) -> std::process::Output {
    tunnel_domain_refusal_waiting(method, status, body, None, args).await
}

async fn tunnel_domain_refusal_waiting(
    method: &str,
    status: u16,
    body: serde_json::Value,
    retry_after: Option<&str>,
    args: &[&str],
) -> std::process::Output {
    use wiremock::matchers::{method as http_method, path_regex};

    let server = MockServer::start().await;
    let mut answer = ResponseTemplate::new(status).set_body_json(body);
    if let Some(retry_after) = retry_after {
        answer = answer.insert_header("retry-after", retry_after);
    }
    Mock::given(http_method(method))
        .and(path_regex(r"^/api/tunnel/domains"))
        .respond_with(answer)
        .expect(1)
        .mount(&server)
        .await;
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &server.uri(),
            access_token: Some("workflow-access-token"),
            refresh_token: Some("workflow-refresh-token"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );
    let mut command = lpm(&project);
    command
        .args(["--registry", &server.uri(), "--insecure"])
        .args(args);
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .expect("failed to run lpm tunnel");
    server.verify().await;
    output
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_claim_reports_the_registrys_refusal_and_reason_under_json() {
    let output = tunnel_domain_refusal(
        "POST",
        409,
        serde_json::json!({
            "error": "Domain \"neo.lpm.llc\" is reserved. \"neo\" is the name of another account.",
            "reason": "reserved"
        }),
        &["--json", "tunnel", "claim", "neo.lpm.llc"],
    )
    .await;

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "tunnel_domain",
      "error": {
        "code": "TUNNEL_DOMAIN",
        "reason": "reserved",
        "message": "Domain \"neo.lpm.llc\" is reserved. \"neo\" is the name of another account."
      }
    }
    "#);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_claim_rate_limit_reports_rate_limited_with_the_registrys_message_and_any_wait() {
    for (retry_after, wait) in [(Some("60"), Some(60)), (None, None)] {
        let output = tunnel_domain_refusal_waiting(
            "POST",
            429,
            serde_json::json!({
                "error": "Too many requests. Please try again later.",
                "reason": "rate_limited"
            }),
            retry_after,
            &["--json", "tunnel", "claim", "busy.lpm.llc"],
        )
        .await;

        assert!(!output.status.success());
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], "rate_limited", "{envelope}");
        assert_eq!(envelope["http_status"], 429, "{envelope}");
        assert_eq!(envelope["registry_message"], true, "{envelope}");
        let message = envelope["error"].as_str().unwrap();
        assert!(
            message.contains("Too many requests. Please try again later"),
            "{message}"
        );
        assert_eq!(
            envelope
                .get("retry_after_secs")
                .and_then(serde_json::Value::as_u64),
            wait,
            "{envelope}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_domain_refusal_never_shows_the_session_token_the_registry_echoed() {
    for (method, status, reason, code, command) in [
        ("POST", 429, "rate_limited", "rate_limited", "claim"),
        ("POST", 409, "already_claimed", "tunnel_domain", "claim"),
        ("DELETE", 429, "rate_limited", "rate_limited", "unclaim"),
        ("DELETE", 409, "not_claimed", "tunnel_domain", "unclaim"),
    ] {
        for json in [true, false] {
            let mut args = vec!["tunnel", command, "busy.lpm.llc"];
            if json {
                args.insert(0, "--json");
            }
            let output = tunnel_domain_refusal_waiting(
                method,
                status,
                serde_json::json!({
                    "error": "Session workflow-access-token can't change busy.lpm.llc now.",
                    "reason": reason
                }),
                Some("60"),
                &args,
            )
            .await;

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!("{method} {status} {reason} json={json}");
            assert!(!output.status.success(), "{case}");
            assert!(
                !stdout.contains("workflow-access-token")
                    && !stderr.contains("workflow-access-token"),
                "{case} showed the session token:\n{stdout}\n{stderr}"
            );
            assert!(
                stdout.contains("can't change busy.lpm.llc now")
                    || stderr.contains("can't change busy.lpm.llc now"),
                "{case} lost the Registry's message:\n{stdout}\n{stderr}"
            );
            if json {
                let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(envelope["error_code"], code, "{case}: {envelope}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_claim_shows_the_registrys_refusal_instead_of_its_raw_answer() {
    let output = tunnel_domain_refusal(
        "POST",
        409,
        serde_json::json!({
            "error": "Domain \"neo.lpm.llc\" is reserved. \"neo\" is the name of another account.",
            "reason": "reserved"
        }),
        &["tunnel", "claim", "neo.lpm.llc"],
    )
    .await;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .contains(r#"Domain "neo.lpm.llc" is reserved. "neo" is the name of another account."#),
        "{stderr}"
    );
    assert!(
        !stderr.contains("HTTP 409") && !stderr.contains(r#"{"error""#),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_unclaim_reports_a_release_it_could_not_confirm_without_asking_again() {
    let output = tunnel_domain_refusal(
        "DELETE",
        503,
        serde_json::json!({
            "error": "The domain was released, but immediate tunnel enforcement could not be confirmed.",
            "reason": "revocation_unconfirmed",
            "released": true,
            "domain": "staging.lpm.llc"
        }),
        &["--json", "tunnel", "unclaim", "staging.lpm.llc"],
    )
    .await;

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "tunnel_domain");
    assert_eq!(envelope["error"]["reason"], "revocation_unconfirmed");
    assert_eq!(
        envelope["error"]["message"],
        "The domain was released, but immediate tunnel enforcement could not be confirmed."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_claim_reports_a_refusal_from_a_registry_that_names_no_reason() {
    let output = tunnel_domain_refusal(
        "POST",
        409,
        serde_json::json!({ "error": "Domain \"taken.lpm.llc\" is already claimed." }),
        &["--json", "tunnel", "claim", "taken.lpm.llc"],
    )
    .await;

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "tunnel_domain");
    assert_eq!(envelope["error"]["reason"], serde_json::Value::Null);
    assert_eq!(
        envelope["error"]["message"],
        r#"Domain "taken.lpm.llc" is already claimed."#
    );
}

#[test]
fn tunnel_list_without_auth_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--registry",
            "http://127.0.0.1:1",
            "--insecure",
            "--json",
            "tunnel",
            "list",
        ])
        .output()
        .expect("failed to run lpm --json tunnel list");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json tunnel list error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("auth_required"));
}

#[test]
fn tunnel_inspect_reports_a_capture_database_it_cant_open_as_a_disk_error_under_json() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    std::fs::create_dir(project.path().join(".lpm")).unwrap();
    std::fs::write(project.path().join(".lpm/inspector.db"), b"not a database").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            project.path().join(".lpm/inspector.db"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let output = lpm(&project)
        .args(["--json", "tunnel", "inspect"])
        .output()
        .expect("failed to run lpm --json tunnel inspect");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json tunnel inspect error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("io"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.ends_with(
                "move it aside together with any inspector.db-wal, inspector.db-shm and \
                 inspector.db-journal beside it, renamed alike with each suffix kept and left \
                 in .lpm so git goes on ignoring them, and retry"
            )),
        "{envelope}"
    );
}

#[test]
fn tunnel_inspect_without_auth_reads_project_inspector_database_under_json() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    let runtime = tokio::runtime::Runtime::new().expect("create fixture runtime");
    runtime.block_on(async {
        let db =
            lpm_inspect::db::InspectorDb::open(project.path()).expect("open inspector database");
        let state = lpm_inspect::state::InspectorState::with_db(3000, db);
        state
            .push(captured_webhook(
                "wh-stripe-402",
                "2026-05-22T10:05:00Z",
                402,
            ))
            .await;
        state.flush().await.unwrap();
    });

    let output = lpm(&project)
        .args(["--json", "tunnel", "inspect"])
        .output()
        .expect("failed to run lpm --json tunnel inspect");

    assert!(
        output.status.success(),
        "local tunnel inspect should not require auth when only reading the on-disk log"
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let entries: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json tunnel inspect must emit the local webhook list: {e}\n---\n{stdout}")
    });
    let rows = entries
        .as_array()
        .expect("expected tunnel inspect JSON output to be an array");
    assert_eq!(rows.len(), 1, "expected one seeded webhook row");
    assert_eq!(rows[0]["provider"], serde_json::json!("Stripe"));
    assert_eq!(rows[0]["status"], serde_json::json!(402));
}

#[cfg(unix)]
#[test]
fn reading_captures_others_could_open_works_while_another_process_records_and_warns() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let db_path = project.path().join(".lpm/inspector.db");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let recording = runtime.block_on(async {
        let state = lpm_inspect::state::InspectorState::with_db(
            3000,
            lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
        );
        state
            .push(captured_webhook("wh-kept", "2026-05-22T10:05:00Z", 200))
            .await;
        state.flush().await.unwrap();
        state
    });
    // As an earlier release or a checkout left it.
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let human = lpm(&project).args(["tunnel", "log"]).output().unwrap();
    let json = lpm(&project)
        .args(["--json", "tunnel", "log"])
        .output()
        .unwrap();

    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(human.status.success(), "{rendered}");
    assert!(rendered.contains("is open to other users"), "{rendered}");
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let rows: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
    let json_log = String::from_utf8_lossy(&json.stderr);
    assert!(
        json_log.contains("is open to other users")
            && json_log.contains("makes it owner-only where file modes keep other users out"),
        "{json_log}"
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    drop(recording);
}

#[test]
fn tunnel_inspect_filters_and_details_share_deterministic_project_history() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let state = lpm_inspect::state::InspectorState::with_db(
            3000,
            lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
        );
        state
            .push(captured_webhook(
                "oldest-stripe",
                "2026-05-22T10:05:00Z",
                200,
            ))
            .await;
        state
            .push(captured_webhook(
                "middle-stripe",
                "2026-05-22T10:05:01Z",
                402,
            ))
            .await;
        let mut newest = captured_webhook("newest-github", "2026-05-22T10:05:02Z", 500);
        newest.provider = Some(lpm_tunnel::webhook::WebhookProvider::GitHub);
        state.push(newest).await;
        state.flush().await.unwrap();
    });

    let filtered = lpm(&project)
        .args([
            "--json", "tunnel", "inspect", "--last", "10", "--filter", "stripe", "--status", "4xx",
        ])
        .output()
        .unwrap();
    assert!(filtered.status.success());
    let rows: serde_json::Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["id"], "middle-stripe");

    let detail = lpm(&project)
        .args(["--json", "tunnel", "inspect", "--detail", "2"])
        .output()
        .unwrap();
    assert!(
        detail.status.success(),
        "detail failed: {}",
        String::from_utf8_lossy(&detail.stderr)
    );
    let webhook: serde_json::Value = serde_json::from_slice(&detail.stdout).unwrap();
    assert_eq!(webhook["id"], "middle-stripe");
    assert_eq!(
        webhook["request_headers"]["stripe-signature"],
        "t=123,v1=test"
    );
}

#[test]
fn tunnel_inspect_ignores_but_preserves_legacy_capture_files() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let lpm_dir = project.path().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    let legacy_path = lpm_dir.join("webhook-log.jsonl");
    let legacy = b"{\"id\":\"legacy-only\"}\n";
    std::fs::write(&legacy_path, legacy).unwrap();

    let output = lpm(&project)
        .args(["--json", "tunnel", "inspect"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!([])
    );
    assert_eq!(std::fs::read(legacy_path).unwrap(), legacy);
}

#[test]
fn tunnel_log_clear_removes_only_active_sqlite_history_under_json() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let lpm_dir = project.path().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    let legacy_path = lpm_dir.join("webhook-log.jsonl");
    let legacy = b"{\"id\":\"legacy-preserved\"}\n";
    std::fs::write(&legacy_path, legacy).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let state = lpm_inspect::state::InspectorState::with_db(
            3000,
            lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
        );
        state
            .push(captured_webhook(
                "active-capture",
                "2026-05-22T10:05:00Z",
                200,
            ))
            .await;
        state.flush().await.unwrap();
    });

    let output = lpm(&project)
        .args(["--json", "tunnel", "log", "--clear"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "success": true,
            "cleared": true,
            "store": ".lpm/inspector.db"
        })
    );
    assert_eq!(std::fs::read(legacy_path).unwrap(), legacy);

    let inspect = lpm(&project)
        .args(["--json", "tunnel", "inspect"])
        .output()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&inspect.stdout).unwrap(),
        serde_json::json!([])
    );
}

#[test]
fn tunnel_inspect_reports_an_actionable_corrupt_database_error() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let lpm_dir = project.path().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("inspector.db"), b"not sqlite").unwrap();

    let output = lpm(&project).args(["tunnel", "inspect"]).output().unwrap();

    assert!(!output.status.success());
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(rendered.contains(".lpm/inspector.db"));
    assert!(rendered.contains(
        "move it aside together with any inspector.db-wal, inspector.db-shm and \
         inspector.db-journal beside it, renamed alike with each suffix kept and left in .lpm \
         so git goes on ignoring them, and retry"
    ));
    assert!(
        !rendered.contains("network connection"),
        "a local database error isn't a network one:\n{rendered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_replay_uses_persisted_headers_and_body_and_emits_one_json_document() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let state = lpm_inspect::state::InspectorState::with_db(
        server.address().port(),
        lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
    );
    let mut webhook = captured_webhook("replay-fidelity", "2026-05-22T10:05:00Z", 500);
    webhook.path = "/webhooks/replay?source=sqlite".to_string();
    webhook
        .request_headers
        .insert("x-replay-canary".to_string(), "header-value".to_string());
    webhook.request_body = b"exact replay body".to_vec();
    state.push(webhook).await;
    state.flush().await.unwrap();

    let port = server.address().port().to_string();
    let output = tokio::task::spawn_blocking(move || {
        for args in [
            vec!["--last".to_string(), "--port".to_string(), port.clone()],
            vec!["--".to_string(), "-n".to_string(), format!("-p={port}")],
            vec![
                "--".to_string(),
                "--port".to_string(),
                port.clone(),
                "1".to_string(),
            ],
        ] {
            let output = lpm(&project)
                .args(["--json", "tunnel", "replay"])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        lpm(&project)
            .args(["--json", "tunnel", "replay", "--last", "--port", &port])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["id"], "replay-fidelity");
    assert_eq!(envelope["status"], 204);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].method.as_str(), "POST");
    assert_eq!(requests[0].url.path(), "/webhooks/replay");
    assert_eq!(requests[0].url.query(), Some("source=sqlite"));
    assert_eq!(
        requests[0]
            .headers
            .get("x-replay-canary")
            .and_then(|value| value.to_str().ok()),
        Some("header-value")
    );
    assert_eq!(requests[0].body, b"exact replay body");
}

#[test]
fn tunnel_claim_without_auth_fails_with_clear_message() {
    // `lpm tunnel claim <domain>` calls the registry to claim the
    // domain. On an isolated HOME (no token) the call must fail with
    // a clear auth message instead of crashing or hanging.
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--registry",
            "http://127.0.0.1:1",
            "--insecure",
            "tunnel",
            "claim",
            "test-tunnel.example.test",
        ])
        .output()
        .expect("failed to run lpm tunnel claim");

    assert!(
        !output.status.success(),
        "tunnel claim without auth must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    // Either an auth-required message OR a network error against the
    // broken localhost endpoint. Both are acceptable contracts; the
    // process MUST exit (not hang).
    assert!(
        !stderr.is_empty() || !String::from_utf8_lossy(&output.stdout).is_empty(),
        "must produce a diagnostic on failure"
    );
}

// ─── internal-update-check: hidden, exits cleanly ─────────────────────

#[test]
fn internal_update_check_hidden_command_exits_zero_even_offline() {
    let project = TempProject::empty(r#"{"name":"iuc","version":"1.0.0"}"#);

    // Point at a deliberately broken registry so the cache-refresh
    // network call fails. The command persists the failure to cache
    // (so the parent's stale check backs off) and exits 0 regardless.
    let output = lpm(&project)
        .args([
            "--registry",
            "http://127.0.0.1:1",
            "--insecure",
            "internal-update-check",
        ])
        .output()
        .expect("failed to run lpm internal-update-check");

    assert!(
        output.status.success(),
        "internal-update-check must always exit 0 (even on network failure) so the parent loop doesn't escalate\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn internal_update_check_is_hidden_from_help() {
    let project = TempProject::empty(r#"{"name":"iuc","version":"1.0.0"}"#);

    let output = lpm(&project)
        .arg("--help")
        .output()
        .expect("failed to run lpm --help");

    assert!(output.status.success(), "lpm --help must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("internal-update-check"),
        "the hidden internal-update-check subcommand must not appear in user-facing help, got:\n{stdout}",
    );
}

#[test]
fn tunnel_rejects_inapplicable_options_before_opening_capture_history() {
    for args in [
        vec!["inspect", "--auto-ack"],
        vec!["inspect", "--tunnel-auth"],
        vec!["inspect", "--session", "ignored"],
        vec!["inspect", "--org", "ignored"],
        vec!["inspect", "--no-inspect"],
        vec!["inspect", "--inspect-port", "4500"],
        vec!["inspect", "--ui", "--json"],
        vec!["inspect", "--ui", "--filter", "stripe"],
        vec!["log", "--clear", "--filter", "stripe"],
        vec!["log", "--clear", "--last", "1"],
        vec!["replay", "1", "--last", "--port", "3000"],
        vec!["list", "unused.example"],
        vec!["start", "--org", "ignored"],
        vec!["start", "--no-inspect", "--inspect-port", "4500"],
    ] {
        let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
        let mut command = lpm_spawnable(&project);
        command.arg("tunnel").args(&args);
        let output = command_output_with_deadline(command, Duration::from_secs(5));
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "accepted {args:?}: {rendered}");
        assert!(
            rendered.contains("not valid") || rendered.contains("cannot combine"),
            "wrong error for {args:?}: {rendered}"
        );
        assert!(
            !project.path().join(".lpm/inspector.db").exists(),
            "created history for {args:?}"
        );
    }
}

#[test]
fn tunnel_replay_requires_a_selection_before_resolving_a_target() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args(["--json", "tunnel", "replay", "--", "--port", "3000"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        rendered.contains("specify a webhook number or use --last"),
        "{rendered}"
    );
    assert!(!project.path().join(".lpm/inspector.db").exists());
}

#[test]
fn tunnel_filtered_detail_and_short_equals_flags_select_the_requested_capture() {
    let project = TempProject::empty(r#"{"name":"tunnel","version":"1.0.0"}"#);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let state = lpm_inspect::state::InspectorState::with_db(
            3000,
            lpm_inspect::db::InspectorDb::open(project.path()).unwrap(),
        );
        state
            .push(captured_webhook("stripe", "2026-05-22T10:05:00Z", 402))
            .await;
        let mut other = captured_webhook("github", "2026-05-22T10:05:01Z", 500);
        other.provider = Some(lpm_tunnel::webhook::WebhookProvider::GitHub);
        state.push(other).await;
        state.flush().await.unwrap();
    });
    for args in [
        vec!["inspect", "--filter", "stripe", "--detail", "1"],
        vec!["inspect", "--", "--filter=stripe", "-d=1"],
    ] {
        let output = lpm(&project)
            .arg("--json")
            .arg("tunnel")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let detail: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(detail["id"], "stripe", "{args:?}");
    }
}

#[path = "dev_tunnel/auto_ack.rs"]
mod auto_ack;
