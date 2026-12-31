//! `lpm sessions`: listing, opening and closing the view of running
//! `lpm dev` sessions.

#[allow(unused_imports)]
use crate::support;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};
use support::{TempProject, lpm, lpm_spawnable};

const SERVER_JS: &str = r#"
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(0)), 20000);
});
"#;

/// A server on Node's default address: the IPv6 wildcard, which takes IPv4
/// connections too where the system allows it.
#[cfg(unix)]
const DUAL_STACK_SERVER_JS: &str = r#"
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), () => {
  setTimeout(() => server.close(() => process.exit(0)), 20000);
});
"#;

/// An `lpm dev` run, stopped the way a user stops it, so it stops its
/// server too: a killed `lpm dev` leaves the server holding its port.
struct DevServer {
    child: Option<Child>,
    /// Where the run records its session, which names its server.
    #[cfg_attr(not(unix), allow(dead_code))]
    sessions_dir: PathBuf,
}

impl DevServer {
    /// Kills the run without letting it stop its server, then the server,
    /// which `lpm dev` starts in a process group of its own.
    #[cfg(unix)]
    fn kill(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let Ok(pid) = libc::pid_t::try_from(child.id()) else {
            return;
        };
        let servers = recorded_server_groups(&self.sessions_dir, child.id());
        // SAFETY: the child leads a process group of its own, made at
        // spawn; a negative PID signals that group only.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        let _ = child.wait();
        for group in servers {
            // SAFETY: a negative PID signals only the server's own group.
            unsafe {
                libc::kill(-group, libc::SIGKILL);
            }
        }
    }
}

impl Drop for DevServer {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let Some(child) = self.child.as_mut() else {
                return;
            };
            let Ok(pid) = libc::pid_t::try_from(child.id()) else {
                return;
            };
            // SAFETY: `pid` is this test's own child, not yet reaped.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            self.kill();
        }
        #[cfg(not(unix))]
        if let Some(mut child) = self.child.take() {
            let _ = lpm_runner::ports::terminate_child_process_tree(&mut child);
        }
    }
}

/// The process groups of the servers the `lpm dev` run `lpm_pid` recorded:
/// `lpm dev` starts each server's shell in a group of its own, which the
/// recorded owner, the shell or a process it started, belongs to.
#[cfg(unix)]
fn recorded_server_groups(sessions_dir: &Path, lpm_pid: u32) -> Vec<libc::pid_t> {
    let Ok(entries) = std::fs::read_dir(sessions_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.starts_with('.') && name.ends_with(".json"))
        })
        .filter_map(|entry| std::fs::read(entry.path()).ok())
        .filter_map(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .filter(|record| record["lpmPid"].as_u64() == Some(u64::from(lpm_pid)))
        .filter_map(|record| record["ownerPid"].as_u64())
        .filter_map(|owner| libc::pid_t::try_from(owner).ok())
        // SAFETY: getpgid and getpgrp have no preconditions; a PID that
        // names no process returns -1.
        .map(|owner| unsafe { libc::getpgid(owner) })
        .filter(|&group| group > 1 && group != unsafe { libc::getpgrp() })
        .collect()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_dev_project(directory: &Path, name: &str, lpm_json: &str) {
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(
        directory.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0","scripts":{{"dev":"node server.js"}}}}"#),
    )
    .unwrap();
    std::fs::write(directory.join("server.js"), SERVER_JS).unwrap();
    std::fs::write(directory.join("lpm.json"), lpm_json).unwrap();
}

fn start_dev(project: &TempProject, directory: &Path, port: u16) -> DevServer {
    start_dev_with(project, directory, port, &[])
}

fn start_dev_with(project: &TempProject, directory: &Path, port: u16, extra: &[&str]) -> DevServer {
    let mut command = lpm_spawnable(project);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let child = command
        .current_dir(directory)
        .args([
            "dev",
            "--no-open",
            "--no-install",
            "--port",
            &port.to_string(),
        ])
        .args(extra)
        .env_remove("LPM_REMOTE_CACHE")
        .spawn()
        .expect("failed to start lpm dev");
    DevServer {
        child: Some(child),
        sessions_dir: project.home().join(".lpm").join("dev-sessions"),
    }
}

fn sessions_json(project: &TempProject) -> serde_json::Value {
    let output = lpm(project)
        .args(["sessions", "list", "--json"])
        .output()
        .expect("failed to run lpm sessions list --json");
    assert!(
        output.status.success(),
        "lpm sessions list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("lpm sessions list --json printed invalid JSON")
}

fn wait_for_ready_sessions(project: &TempProject, count: usize) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let listed = sessions_json(project);
        let ready = listed["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|session| session["state"] == "ready")
            .count();
        if ready == count {
            return listed;
        }
        assert!(
            Instant::now() < deadline,
            "expected {count} ready sessions, last listing: {listed:#}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(unix)]
#[test]
fn a_dev_run_killed_outright_leaves_no_server_on_its_port() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("shop");
    write_dev_project(&checkout, "storefront", "{}");
    let port = free_port();
    let mut dev = start_dev(&project, &checkout, port);
    wait_for_ready_sessions(&project, 1);

    dev.kill();

    let deadline = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
        assert!(
            Instant::now() < deadline,
            "the server still holds port {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn sessions_list_reports_an_explicit_empty_state() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);

    let listed = sessions_json(&project);
    let human = lpm(&project)
        .args(["sessions", "list"])
        .output()
        .expect("failed to run lpm sessions list");

    insta::assert_json_snapshot!("sessions_list_json_empty", listed);
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("0 running"), "{stdout}");
    assert!(stdout.contains("No sessions are running"), "{stdout}");
}

#[test]
fn sessions_list_shows_a_running_dev_session_with_its_verified_preview() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("shop");
    write_dev_project(&checkout, "storefront", "{}");
    let port = free_port();
    let _dev = start_dev(&project, &checkout, port);

    let listed = wait_for_ready_sessions(&project, 1);

    let session = &listed["sessions"][0];
    let id = session["id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert_eq!(session["short_id"].as_str().unwrap(), &id[..8]);
    assert_eq!(
        session["preview"]["url"],
        format!("http://localhost:{port}/")
    );
    assert_eq!(session["preview"]["listening"], true);
    assert_eq!(
        session["actions"],
        serde_json::json!(["open_preview", "copy_url", "reveal_folder"])
    );
    insta::assert_json_snapshot!("sessions_list_json_one_ready_session", listed, {
        ".sessions[].id" => "[ID]",
        ".sessions[].short_id" => "[SHORT_ID]",
        ".sessions[].project.path" => "[PATH]",
        ".sessions[].preview.url" => "[URL]",
        ".sessions[].started_at_ms" => "[TIME]",
        ".sessions[].ready_at_ms" => "[TIME]",
    });
}

#[test]
fn a_session_published_on_every_address_is_listed_as_localhost() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("shop");
    write_dev_project(&checkout, "storefront", "{}");
    let port = free_port();
    let _dev = start_dev_with(&project, &checkout, port, &["--host", "0.0.0.0"]);

    let listed = wait_for_ready_sessions(&project, 1);

    let session = &listed["sessions"][0];
    assert_eq!(
        session["preview"]["url"],
        format!("http://localhost:{port}/")
    );
    assert_eq!(
        session["actions"],
        serde_json::json!(["open_preview", "copy_url", "reveal_folder"])
    );
}

#[test]
fn two_checkouts_of_one_project_are_listed_apart_with_their_own_ports() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let main = project.path().join("shop");
    let fix = project.path().join("shop-fix");
    write_dev_project(&main, "storefront", "{}");
    write_dev_project(&fix, "storefront", "{}");
    let (main_port, fix_port) = (free_port(), free_port());
    let _main = start_dev(&project, &main, main_port);
    let _fix = start_dev(&project, &fix, fix_port);

    let listed = wait_for_ready_sessions(&project, 2);

    let sessions = listed["sessions"].as_array().unwrap();
    let titles: Vec<&str> = sessions
        .iter()
        .map(|session| session["title"].as_str().unwrap())
        .collect();
    assert_ne!(
        titles[0], titles[1],
        "two checkouts share a title: {titles:?}"
    );
    assert!(
        titles.iter().any(|title| title.contains("shop-fix")),
        "{titles:?}"
    );
    assert_ne!(sessions[0]["id"], sessions[1]["id"]);
    let mut urls: Vec<&str> = sessions
        .iter()
        .map(|session| session["preview"]["url"].as_str().unwrap())
        .collect();
    urls.sort_unstable();
    let mut expected = vec![
        format!("http://localhost:{main_port}/"),
        format!("http://localhost:{fix_port}/"),
    ];
    expected.sort_unstable();
    assert_eq!(urls, expected);
}

#[test]
fn a_configured_remote_cache_reads_as_unverified_until_a_check_runs() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    write_dev_project(
        &checkout,
        "cached-app",
        r#"{"remoteCache":{"enabled":true},"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
    );
    let _dev = start_dev(&project, &checkout, free_port());

    let listed = wait_for_ready_sessions(&project, 1);

    assert_eq!(
        listed["sessions"][0]["task_cache"],
        serde_json::json!({
            "badge": "unverified",
            "provider": "LPM.dev",
            "reason": "never_checked",
            "checked_at_ms": null,
        })
    );
}

#[cfg(unix)]
#[test]
fn sessions_open_opens_the_verified_preview_with_the_configured_browser() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    write_dev_project(&checkout, "open-app", "{}");
    let port = free_port();
    let _dev = start_dev(&project, &checkout, port);
    let listed = wait_for_ready_sessions(&project, 1);
    let short_id = listed["sessions"][0]["short_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (browser, opened) = recording_browser(&project);

    let output = lpm(&project)
        .args(["sessions", "open", &short_id, "--json"])
        .env("BROWSER", &browser)
        .output()
        .expect("failed to run lpm sessions open");

    assert!(
        output.status.success(),
        "lpm sessions open failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["url"], format!("http://localhost:{port}/"));
    assert_eq!(reply["id"], listed["sessions"][0]["id"]);
    assert_eq!(reply["generation"], listed["sessions"][0]["generation"]);
    assert_eq!(
        std::fs::read_to_string(&opened).unwrap(),
        format!("http://localhost:{port}/")
    );
    insta::assert_json_snapshot!("sessions_open_json_opened", reply, {
        ".id" => "[ID]",
        ".url" => "[URL]",
    });
}

/// A `BROWSER` that writes the URL it is given to the returned file.
#[cfg(unix)]
fn recording_browser(project: &TempProject) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let opened = project.path().join("opened-url");
    let browser = project.path().join("record-browser.sh");
    std::fs::write(
        &browser,
        format!("#!/bin/sh\nprintf '%s' \"$1\" > '{}'\n", opened.display()),
    )
    .unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
    (browser, opened)
}

#[cfg(unix)]
#[test]
fn sessions_open_opens_a_session_published_on_every_address_as_localhost() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    write_dev_project(&checkout, "wildcard-app", "{}");
    std::fs::write(checkout.join("server.js"), DUAL_STACK_SERVER_JS).unwrap();
    let port = free_port();
    let _dev = start_dev_with(&project, &checkout, port, &["--host", "0.0.0.0"]);
    let listed = wait_for_ready_sessions(&project, 1);
    let id = listed["sessions"][0]["id"].as_str().unwrap().to_owned();
    let (browser, opened) = recording_browser(&project);

    let output = lpm(&project)
        .args(["sessions", "open", &id, "--json"])
        .env("BROWSER", &browser)
        .output()
        .expect("failed to run lpm sessions open");

    assert!(
        output.status.success(),
        "lpm sessions open failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&opened).unwrap(),
        format!("http://localhost:{port}/"),
        "a preview published under 0.0.0.0 opened at an address browsers refuse"
    );
}

#[cfg(unix)]
#[test]
fn sessions_open_keeps_localhost_for_a_server_listening_on_every_address() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    write_dev_project(&checkout, "dual-stack-app", "{}");
    std::fs::write(checkout.join("server.js"), DUAL_STACK_SERVER_JS).unwrap();
    let port = free_port();
    let _dev = start_dev(&project, &checkout, port);
    let listed = wait_for_ready_sessions(&project, 1);
    let id = listed["sessions"][0]["id"].as_str().unwrap().to_owned();
    let browser = project.path().join("browser.sh");
    std::fs::write(&browser, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let output = lpm(&project)
        .args(["sessions", "open", &id, "--json"])
        .env("BROWSER", &browser)
        .output()
        .expect("failed to run lpm sessions open");

    assert!(
        output.status.success(),
        "lpm sessions open failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        reply["url"],
        format!("http://localhost:{port}/"),
        "the session's own socket answering IPv4 was taken for another process"
    );
}

#[test]
fn logging_out_forgets_the_remote_cache_checks_cache_badges_rely_on() {
    let project = TempProject::empty(r#"{"name":"logout-checks","version":"1.0.0"}"#);
    let checks = project
        .home()
        .join(".lpm")
        .join("sessions")
        .join("remote-cache");
    std::fs::create_dir_all(&checks).unwrap();
    // A check filed before any login or logout, in the first generation.
    let check = checks.join(format!("{}.0.json", "a".repeat(32)));
    std::fs::write(&check, b"{}").unwrap();

    let output = lpm(&project)
        .args(["--json", "logout"])
        .output()
        .expect("failed to run lpm logout");

    assert!(
        output.status.success(),
        "lpm logout failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !check.exists(),
        "a check made under the previous login still stands for the badge"
    );
}

#[test]
fn sessions_open_rejects_an_id_no_session_has_with_a_stable_error_code() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["sessions", "open", "deadbeef", "--json"])
        .output()
        .expect("failed to run lpm sessions open");

    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(error["success"], false);
    assert_eq!(error["error_code"], "sessions");
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("no running session has the ID `deadbeef`"),
        "{error}"
    );
}

#[test]
fn sessions_open_rejects_a_selector_that_is_not_an_id() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["sessions", "open", "../x", "--json"])
        .output()
        .expect("failed to run lpm sessions open");

    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(error["error_code"], "sessions");
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("is not a session ID")
    );
}

#[test]
fn sessions_quit_succeeds_when_no_menu_is_open() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["sessions", "quit", "--json"])
        .output()
        .expect("failed to run lpm sessions quit");

    assert!(output.status.success());
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!("sessions_quit_json_no_menu", reply);
}

#[test]
fn sessions_list_reports_unreadable_records_as_partial_discovery_and_keeps_them() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);
    let sessions_dir = project.home().join(".lpm").join("dev-sessions");
    std::fs::create_dir_all(&sessions_dir).unwrap();
    let malformed = sessions_dir.join("4242-abcdef.json");
    std::fs::write(&malformed, b"{not a record").unwrap();

    let listed = sessions_json(&project);

    assert_eq!(listed["count"], 0);
    assert_eq!(listed["discovery"]["status"], "partial");
    assert_eq!(listed["discovery"]["skipped_records"], 1);
    assert!(
        malformed.is_file(),
        "listing removed a record it could not read"
    );
    let human = lpm(&project)
        .args(["sessions", "list"])
        .output()
        .expect("failed to run lpm sessions list");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        !stdout.contains("No sessions are running"),
        "a list that could not read every record said none run: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("could not be read"), "{stdout}{stderr}");
}

#[test]
fn sessions_builtin_leaves_a_project_sessions_script_to_lpm_run() {
    let project = TempProject::empty(
        r#"{"name":"script-sessions","version":"1.0.0","scripts":{"sessions":"node -e \"console.log('project sessions script')\""}}"#,
    );

    let builtin = lpm(&project)
        .args(["sessions", "list", "--json"])
        .output()
        .expect("failed to run lpm sessions list");
    let script = lpm(&project)
        .args(["run", "sessions"])
        .output()
        .expect("failed to run lpm run sessions");

    assert!(builtin.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&builtin.stdout).unwrap();
    assert_eq!(listed["command"], "sessions list");
    assert!(script.status.success());
    assert!(String::from_utf8_lossy(&script.stdout).contains("project sessions script"));
}

#[test]
fn sessions_without_a_terminal_lists_instead_of_opening_the_menu() {
    let project = TempProject::empty(r#"{"name":"no-sessions","version":"1.0.0"}"#);

    let output = lpm(&project)
        .arg("sessions")
        .output()
        .expect("failed to run lpm sessions");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("LPM Sessions"), "{stdout}");
    assert!(stdout.contains("0 running"), "{stdout}");
    let menu_files: Vec<_> = std::fs::read_dir(project.home().join(".lpm/sessions"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("menu"))
        .collect();
    assert!(
        menu_files.is_empty(),
        "lpm sessions with piped output started the menu: {menu_files:?}"
    );
}

fn start_script_server(
    project: &TempProject,
    directory: &Path,
    port: u16,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> DevServer {
    let mut command = lpm_spawnable(project);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    command
        .current_dir(directory)
        .args(args)
        .env("PORT", port.to_string())
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITLAB_CI")
        .env_remove("BUILDKITE")
        .env_remove("CIRCLECI")
        .env_remove("LPM_NO_SESSION")
        .env_remove("LPM_SCRIPT_CHILD")
        .env_remove("LPM_REMOTE_CACHE");
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let child = command
        .spawn()
        .expect("failed to start script server via lpm");
    DevServer {
        child: Some(child),
        sessions_dir: project.home().join(".lpm").join("dev-sessions"),
    }
}

fn wait_for_port_open(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < deadline,
            "server did not start listening on port {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn script_shortcut_start_publishes_a_verified_session_with_script_label_and_cleans_up_on_exit() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("api");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"storefront-api","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    let stoppable_server_js = r#"
const fs = require("fs");
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  const timer = setInterval(() => {
    if (fs.existsSync("stop.flag")) {
      clearInterval(timer);
      server.close(() => process.exit(0));
    }
  }, 50);
  setTimeout(() => {
    clearInterval(timer);
    server.close(() => process.exit(0));
  }, 20000);
});
"#;
    std::fs::write(checkout.join("server.js"), stoppable_server_js).unwrap();
    let port = free_port();

    let mut server = start_script_server(&project, &checkout, port, &["start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    let session = &listed["sessions"][0];
    assert_eq!(session["service"], serde_json::Value::Null);
    assert_eq!(session["script"], "start");
    assert_eq!(session["readiness"], "listener");
    assert_eq!(
        session["preview"]["url"],
        format!("http://127.0.0.1:{port}/")
    );
    assert_eq!(session["preview"]["listening"], true);

    let human = lpm(&project)
        .args(["sessions", "list"])
        .output()
        .expect("failed to run lpm sessions list");
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout.contains("· start"),
        "expected script name in terminal list:\n{stdout}"
    );

    // Signal the server to exit cleanly so `lpm start` unwinds normally on all
    // platforms (including Windows, where `DevServer::drop` hard-kills).
    std::fs::write(checkout.join("stop.flag"), "stop").unwrap();
    let child = server.child.as_mut().unwrap();
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "expected clean exit from lpm start, got {status}"
            );
            break;
        }
        assert!(
            Instant::now() < exit_deadline,
            "lpm start did not exit after stop.flag was written"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(server);

    // Assert the `.json` record file itself was removed on disk (not merely
    // pruned during `lpm sessions list`).
    let sessions_dir = project.home().join(".lpm").join("dev-sessions");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining: Vec<_> = std::fs::read_dir(&sessions_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
            .collect();
        if remaining.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "passive session record file remained on disk after lpm start exited: {remaining:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn explicit_lpm_run_preview_publishes_a_verified_session_with_script_label() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("web");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"web-app","version":"1.0.0","scripts":{"preview":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();
    let port = free_port();

    let _server = start_script_server(&project, &checkout, port, &["run", "preview"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    let session = &listed["sessions"][0];
    assert_eq!(session["script"], "preview");
    assert_eq!(session["service"], serde_json::Value::Null);
    assert_eq!(
        session["preview"]["url"],
        format!("http://127.0.0.1:{port}/")
    );
}

#[test]
fn one_shot_build_and_excluded_test_scripts_do_not_publish_sessions() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"app","version":"1.0.0","scripts":{"build":"node -e \"setTimeout(() => {}, 900)\"","test":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();

    let build = lpm(&project)
        .current_dir(&checkout)
        .arg("build")
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITLAB_CI")
        .env_remove("BUILDKITE")
        .env_remove("CIRCLECI")
        .env_remove("LPM_NO_SESSION")
        .env_remove("LPM_SCRIPT_CHILD")
        .output()
        .expect("failed to run lpm build");
    assert!(build.status.success());
    assert_eq!(sessions_json(&project)["count"], 0);

    let port = free_port();
    let _test_server = start_script_server(&project, &checkout, port, &["run", "test"], &[]);
    wait_for_port_open(port);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        sessions_json(&project)["count"],
        0,
        "excluded test script should not publish a passive session"
    );
}

#[test]
fn ci_and_lpm_no_session_suppress_passive_script_session_publishing() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("app");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"app","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();

    for (key, value) in [("LPM_NO_SESSION", "1"), ("CI", "true")] {
        let port = free_port();
        let _server = start_script_server(&project, &checkout, port, &["start"], &[(key, value)]);
        wait_for_port_open(port);
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            sessions_json(&project)["count"],
            0,
            "{key}={value} should suppress passive script session publishing"
        );
    }
}

#[test]
fn nested_script_invocation_publishes_only_one_session() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("nested");
    std::fs::create_dir_all(&checkout).unwrap();
    let lpm_bin = support::lpm_binary();
    let start_cmd = format!("\"{}\" run serve", lpm_bin.display());
    let pkg = serde_json::json!({
        "name": "nested-app",
        "version": "1.0.0",
        "scripts": {
            "start": start_cmd,
            "serve": "node server.js"
        }
    });
    std::fs::write(
        checkout.join("package.json"),
        serde_json::to_string_pretty(&pkg).unwrap(),
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();
    let port = free_port();

    let _server = start_script_server(&project, &checkout, port, &["start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    std::thread::sleep(Duration::from_millis(1200));
    let listed_again = sessions_json(&project);

    assert_eq!(listed["count"], 1);
    assert_eq!(
        listed_again["count"], 1,
        "nested script invocation published duplicate sessions: {listed_again:#}"
    );
    assert_eq!(listed_again["sessions"][0]["script"], "start");
}

#[test]
fn passive_discovery_never_opens_an_unsolicited_tcp_connection_to_a_single_client_server() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("single-client");
    std::fs::create_dir_all(&checkout).unwrap();
    let single_client_js = r#"
const net = require("net");
let connections = 0;
const server = net.createServer((socket) => {
  connections += 1;
  socket.end();
  server.close(() => process.exit(42));
});
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(connections === 0 ? 0 : 42)), 20000);
});
"#;
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"single-client","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), single_client_js).unwrap();
    let port = free_port();

    let mut server = start_script_server(&project, &checkout, port, &["start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    assert_eq!(listed["sessions"][0]["script"], "start");

    // Child must still be alive (not killed by an unsolicited TCP probe).
    assert!(
        server.child.as_mut().unwrap().try_wait().unwrap().is_none(),
        "single-client server exited because passive discovery opened a TCP connection"
    );
}

#[test]
fn script_wrapping_lpm_dev_publishes_only_the_native_dev_session() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("wrapped-dev");
    std::fs::create_dir_all(&checkout).unwrap();
    let lpm_bin = support::lpm_binary();
    let port = free_port();
    let start_cmd = format!(
        "\"{}\" dev --no-install --no-open --port {port}",
        lpm_bin.display()
    );
    let pkg = serde_json::json!({
        "name": "wrapped-dev",
        "version": "1.0.0",
        "scripts": {
            "start": start_cmd,
            "dev": "node server.js"
        }
    });
    std::fs::write(
        checkout.join("package.json"),
        serde_json::to_string_pretty(&pkg).unwrap(),
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();

    let _server = start_script_server(&project, &checkout, port, &["start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    std::thread::sleep(Duration::from_millis(1200));
    let listed_again = sessions_json(&project);

    assert_eq!(listed["count"], 1);
    assert_eq!(
        listed_again["count"], 1,
        "wrapping lpm dev published duplicate sessions: {listed_again:#}"
    );
    assert_eq!(
        listed_again["sessions"][0]["script"],
        serde_json::Value::Null
    );
}

#[test]
fn json_output_mode_also_publishes_passive_script_session() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("json-start");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"json-start","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), SERVER_JS).unwrap();
    let port = free_port();

    let _server = start_script_server(&project, &checkout, port, &["--json", "run", "start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    assert_eq!(listed["sessions"][0]["script"], "start");
    assert_eq!(
        listed["sessions"][0]["preview"]["url"],
        format!("http://127.0.0.1:{port}/")
    );
}

#[test]
fn parallel_stream_scripts_publish_one_session_per_server() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("parallel-app");
    std::fs::create_dir_all(&checkout).unwrap();
    let port_api = free_port();
    let port_web = free_port();
    let argv_server_js = r#"
const net = require("net");
const port = Number(process.argv[2] || process.env.PORT);
const server = net.createServer();
server.listen(port, "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(0)), 20000);
});
"#;
    let pkg = serde_json::json!({
        "name": "parallel-app",
        "version": "1.0.0",
        "scripts": {
            "api": format!("node server.js {port_api}"),
            "web": format!("node server.js {port_web}")
        }
    });
    std::fs::write(
        checkout.join("package.json"),
        serde_json::to_string_pretty(&pkg).unwrap(),
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), argv_server_js).unwrap();

    let _server = start_script_server(
        &project,
        &checkout,
        port_api,
        &["run", "api", "web", "--parallel", "--stream"],
        &[],
    );
    let listed = wait_for_ready_sessions(&project, 2);
    let mut scripts: Vec<&str> = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["script"].as_str())
        .collect();
    scripts.sort_unstable();
    assert_eq!(scripts, vec!["api", "web"]);
}

#[cfg(unix)]
#[test]
fn lpm_json_fifo_created_after_launch_never_hangs_script_exit() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("fifo-app");
    std::fs::create_dir_all(&checkout).unwrap();
    let port = free_port();
    // Start a short-lived server that listens for ~1.5s, while we replace
    // `lpm.json` with an unread FIFO immediately after spawn.
    let short_server_js = r#"
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  setTimeout(() => server.close(() => process.exit(0)), 1400);
});
"#;
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"fifo-app","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), short_server_js).unwrap();

    let mut server = start_script_server(&project, &checkout, port, &["start"], &[]);
    wait_for_port_open(port);

    let fifo_path = checkout.join("lpm.json");
    let fifo_c = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `fifo_c` is a valid NUL-terminated path in a private tempdir.
    let mkfifo_rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
    assert_eq!(mkfifo_rc, 0, "failed to create test FIFO");

    let child = server.child.as_mut().unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "lpm start hung on exit because observer blocked reading lpm.json FIFO"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "expected clean exit, got {status}");
}

#[cfg(unix)]
#[test]
fn dual_stack_node_script_publishes_localhost_preview_url_and_reports_listening() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("dual-stack");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"dual-stack","version":"1.0.0","scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("server.js"), DUAL_STACK_SERVER_JS).unwrap();
    let port = free_port();

    let _server = start_script_server(&project, &checkout, port, &["start"], &[]);
    let listed = wait_for_ready_sessions(&project, 1);
    let session = &listed["sessions"][0];
    assert_eq!(session["script"], "start");
    assert_eq!(
        session["preview"]["url"],
        format!("http://localhost:{port}/")
    );
    assert_eq!(session["preview"]["listening"], true);
}

#[test]
fn sessions_list_worktree_isolates_linked_git_worktrees() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let main_repo = project.path().join("repo");
    write_dev_project(&main_repo, "storefront", "{}");

    let run_git = |dir: &Path, args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .output()
            .expect("git must run");
        assert!(
            status.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&status.stderr)
        );
    };

    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "init"]);

    let wt_dir = project.path().join("repo-wt-agent");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent-task",
            wt_dir.to_str().unwrap(),
        ],
    );

    let main_port = free_port();
    let wt_port = free_port();
    let _main_dev = start_dev(&project, &main_repo, main_port);
    let _wt_dev = start_dev(&project, &wt_dir, wt_port);

    let all = wait_for_ready_sessions(&project, 2);
    assert_eq!(all["count"], 2);

    let list_wt = |dir: &Path| -> serde_json::Value {
        let output = lpm(&project)
            .current_dir(dir)
            .args(["sessions", "list", "--worktree", "--json"])
            .output()
            .expect("failed to run lpm sessions list --worktree --json");
        assert!(
            output.status.success(),
            "sessions list --worktree failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("valid JSON")
    };

    let main_only = list_wt(&main_repo);
    assert_eq!(main_only["count"], 1);
    assert_eq!(
        main_only["sessions"][0]["project"]["path"],
        std::fs::canonicalize(&main_repo)
            .unwrap()
            .display()
            .to_string()
    );
    assert_eq!(
        main_only["worktree_root"],
        std::fs::canonicalize(&main_repo)
            .unwrap()
            .display()
            .to_string()
    );

    let wt_only = list_wt(&wt_dir);
    assert_eq!(wt_only["count"], 1);
    assert_eq!(
        wt_only["sessions"][0]["project"]["path"],
        std::fs::canonicalize(&wt_dir)
            .unwrap()
            .display()
            .to_string()
    );
    assert_eq!(wt_only["sessions"][0]["project"]["worktree"], true);
}

#[test]
fn sessions_wait_returns_ready_session_in_worktree_json() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("shop");
    write_dev_project(&checkout, "storefront", "{}");
    let port = free_port();
    let _dev = start_dev(&project, &checkout, port);

    let output = lpm(&project)
        .current_dir(&checkout)
        .args([
            "sessions",
            "wait",
            "--worktree",
            "--timeout",
            "20",
            "--json",
        ])
        .output()
        .expect("failed to run lpm sessions wait");
    assert!(
        output.status.success(),
        "lpm sessions wait failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let mut waited: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(waited["success"], true);
    assert_eq!(waited["command"], "sessions wait");
    assert_eq!(waited["session"]["state"], "ready");
    assert!(waited["waited_ms"].as_u64().is_some());

    waited["waited_ms"] = serde_json::json!("[MS]");
    waited["worktree_root"] = serde_json::json!("[PATH]");
    waited["session"]["id"] = serde_json::json!("[ID]");
    waited["session"]["short_id"] = serde_json::json!("[SHORT_ID]");
    waited["session"]["project"]["path"] = serde_json::json!("[PATH]");
    waited["session"]["started_at_ms"] = serde_json::json!("[TIME]");
    waited["session"]["ready_at_ms"] = serde_json::json!("[TIME]");
    waited["session"]["preview"]["url"] = serde_json::json!("[URL]");
    insta::assert_json_snapshot!("sessions_wait_json_ready", waited);
}

#[test]
fn sessions_wait_times_out_with_structured_error_and_agent_remediation() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("idle-app");
    write_dev_project(&checkout, "idle-app", "{}");

    let output = lpm(&project)
        .current_dir(&checkout)
        .args(["sessions", "wait", "--worktree", "--timeout", "0", "--json"])
        .output()
        .expect("failed to run lpm sessions wait");
    assert!(
        !output.status.success(),
        "expected timeout failure when no dev session is running"
    );

    let mut err_json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    assert_eq!(err_json["success"], false);
    assert_eq!(err_json["error_code"], "sessions_wait_timeout");
    assert_eq!(err_json["remediation"]["actor"], "agent");
    assert_eq!(err_json["remediation"]["command"], "lpm dev");

    let canonical_checkout = std::fs::canonicalize(&checkout)
        .unwrap()
        .display()
        .to_string();
    if let Some(msg) = err_json["error"].as_str() {
        err_json["error"] = serde_json::json!(msg.replace(&canonical_checkout, "[PATH]"));
    }
    insta::assert_json_snapshot!("sessions_wait_json_timeout", err_json);
}

#[test]
fn sessions_wait_service_matches_non_primary_service_in_multi_service_dev() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("fullstack");
    let web_port = free_port();
    let api_port = free_port();
    let lpm_json = format!(
        r#"{{
  "services": {{
    "web": {{
      "command": "node server.js",
      "port": {web_port},
      "primary": true
    }},
    "api": {{
      "command": "node server.js",
      "port": {api_port}
    }}
  }}
}}"#
    );
    write_dev_project(&checkout, "fullstack", &lpm_json);

    let mut command = lpm_spawnable(&project);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let child = command
        .current_dir(&checkout)
        .args(["dev", "--no-open", "--no-install"])
        .env_remove("LPM_REMOTE_CACHE")
        .spawn()
        .expect("failed to start multi-service lpm dev");
    let _dev = DevServer {
        child: Some(child),
        sessions_dir: project.home().join(".lpm").join("dev-sessions"),
    };

    let output = lpm(&project)
        .current_dir(&checkout)
        .args([
            "sessions",
            "wait",
            "--worktree",
            "--service",
            "api",
            "--timeout",
            "20",
            "--json",
        ])
        .output()
        .expect("failed to run lpm sessions wait --service api");
    assert!(
        output.status.success(),
        "lpm sessions wait --service api failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let waited: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(waited["success"], true);
    assert_eq!(waited["service"], "api");
    let services = waited["session"]["services"]
        .as_array()
        .expect("multi-service session should include services array");
    assert_eq!(services.len(), 2);
    assert_eq!(services[0]["name"], "api");
    assert_eq!(services[0]["port"], api_port);
    assert_eq!(services[0]["ready"], true);
    assert_eq!(services[0]["primary"], false);
    assert_eq!(services[1]["name"], "web");
    assert_eq!(services[1]["port"], web_port);
    assert_eq!(services[1]["ready"], true);
    assert_eq!(services[1]["primary"], true);

    // Multi-service launch without `primary: true` still publishes services,
    // satisfies `lpm sessions wait --worktree --service api`, preserves package
    // metadata on `--session <id>`, and stays ready after `api` restarts.
    let no_primary_dir = project.path().join("no-primary");
    let np_web_port = free_port();
    let np_api_port = free_port();
    let np_lpm_json = format!(
        r#"{{
  "services": {{
    "web": {{ "command": "node server.js", "port": {np_web_port}, "restart": true }},
    "api": {{ "command": "node api.js", "port": {np_api_port}, "restart": true }}
  }}
}}"#
    );
    write_dev_project(&no_primary_dir, "no-primary-pkg", &np_lpm_json);
    std::fs::write(
        no_primary_dir.join("api.js"),
        r#"
const fs = require("fs");
const http = require("http");
const server = http.createServer((_req, res) => { res.writeHead(200); res.end("ok"); });
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  fs.writeFileSync("api.pid", String(process.pid));
});
"#,
    )
    .unwrap();
    let mut np_cmd = lpm_spawnable(&project);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        np_cmd.process_group(0);
    }
    let np_child = np_cmd
        .current_dir(&no_primary_dir)
        .args(["dev", "--no-open", "--no-install"])
        .env_remove("LPM_REMOTE_CACHE")
        .spawn()
        .expect("failed to start no-primary multi-service dev");
    let _np_dev = DevServer {
        child: Some(np_child),
        sessions_dir: project.home().join(".lpm").join("dev-sessions"),
    };
    let np_out = lpm(&project)
        .current_dir(&no_primary_dir)
        .args([
            "sessions",
            "wait",
            "--worktree",
            "--service",
            "api",
            "--timeout",
            "20",
            "--json",
        ])
        .output()
        .expect("wait on no-primary api");
    assert!(
        np_out.status.success(),
        "wait on no-primary multi-service launch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&np_out.stdout),
        String::from_utf8_lossy(&np_out.stderr)
    );
    let np_waited: serde_json::Value = serde_json::from_slice(&np_out.stdout).expect("valid JSON");
    assert_eq!(np_waited["service"], "api");
    assert_eq!(np_waited["session"]["state"], "ready");
    assert_eq!(np_waited["session"]["project"]["name"], "no-primary-pkg");
    assert_eq!(np_waited["session"]["services"][0]["name"], "api");
    assert_eq!(np_waited["session"]["services"][0]["ready"], true);

    // Waiting by `--session <id>` must hydrate full package.json metadata.
    let np_id = np_waited["session"]["id"].as_str().expect("session id");
    let by_id_out = lpm(&project)
        .current_dir(&no_primary_dir)
        .args([
            "sessions",
            "wait",
            "--session",
            np_id,
            "--timeout",
            "5",
            "--json",
        ])
        .output()
        .expect("wait by session id");
    assert!(by_id_out.status.success());
    let by_id: serde_json::Value = serde_json::from_slice(&by_id_out.stdout).expect("valid JSON");
    assert_eq!(
        by_id["session"]["project"]["name"], "no-primary-pkg",
        "wait --session must hydrate package.json name instead of falling back to folder name"
    );

    // Restarting the alphabetically first service (`api`) in a no-primary
    // session must not leave the session stuck in `not_listening`.
    #[cfg(unix)]
    {
        let old_pid: i32 = std::fs::read_to_string(no_primary_dir.join("api.pid"))
            .expect("api.pid")
            .trim()
            .parse()
            .expect("pid");
        // SAFETY: `old_pid` is the child node process spawned by this test.
        unsafe {
            libc::kill(old_pid, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(raw) = std::fs::read_to_string(no_primary_dir.join("api.pid"))
                && let Ok(new_pid) = raw.trim().parse::<i32>()
                && new_pid != old_pid
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no-primary api service did not restart after SIGKILL"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let after_restart = lpm(&project)
            .current_dir(&no_primary_dir)
            .args([
                "sessions",
                "wait",
                "--worktree",
                "--timeout",
                "10",
                "--json",
            ])
            .output()
            .expect("wait after no-primary restart");
        assert!(
            after_restart.status.success(),
            "no-primary session must remain ready after anchor service restarts:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&after_restart.stdout),
            String::from_utf8_lossy(&after_restart.stderr)
        );
        let after_json: serde_json::Value =
            serde_json::from_slice(&after_restart.stdout).expect("valid JSON");
        assert_eq!(after_json["session"]["state"], "ready");
    }
}

#[cfg(unix)]
#[test]
fn sessions_wait_service_reports_not_ready_after_secondary_service_closes_listener() {
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let checkout = project.path().join("crash-api");
    let web_port = free_port();
    let api_port = free_port();
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("package.json"),
        r#"{"name":"crash-api","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(checkout.join("web.js"), SERVER_JS).unwrap();
    // API server listens, writes its PID, and closes its TCP listener on
    // SIGUSR1 while keeping its process alive so the orchestrator stays up.
    std::fs::write(
        checkout.join("api.js"),
        r#"
const fs = require("fs");
const net = require("net");
const server = net.createServer();
server.listen(Number(process.env.PORT), "127.0.0.1", () => {
  fs.writeFileSync("api.pid", String(process.pid));
});
process.on("SIGUSR1", () => {
  server.close();
});
setInterval(() => {}, 60000);
"#,
    )
    .unwrap();
    std::fs::write(
        checkout.join("lpm.json"),
        format!(
            r#"{{
  "services": {{
    "web": {{ "command": "node web.js", "port": {web_port}, "primary": true }},
    "api": {{ "command": "node api.js", "port": {api_port} }}
  }}
}}"#
        ),
    )
    .unwrap();

    let mut command = lpm_spawnable(&project);
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let child = command
        .current_dir(&checkout)
        .args(["dev", "--no-open", "--no-install"])
        .env_remove("LPM_REMOTE_CACHE")
        .spawn()
        .expect("start crash-api dev");
    let _dev = DevServer {
        child: Some(child),
        sessions_dir: project.home().join(".lpm").join("dev-sessions"),
    };

    // Wait until api is initially ready.
    let initial = lpm(&project)
        .current_dir(&checkout)
        .args([
            "sessions",
            "wait",
            "--worktree",
            "--service",
            "api",
            "--timeout",
            "20",
            "--json",
        ])
        .output()
        .expect("initial wait");
    assert!(initial.status.success());

    // Tell api to close its listening socket while web stays healthy.
    let api_pid: i32 = std::fs::read_to_string(checkout.join("api.pid"))
        .expect("api.pid written")
        .trim()
        .parse()
        .expect("valid pid");
    // SAFETY: `api_pid` is the child node process spawned by this test.
    unsafe {
        libc::kill(api_pid, libc::SIGUSR1);
    }

    // Verify `lpm sessions wait --worktree --service api --timeout 0` refuses it
    // while the primary `web` service remains ready.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let check = lpm(&project)
            .current_dir(&checkout)
            .args([
                "sessions",
                "wait",
                "--worktree",
                "--service",
                "api",
                "--timeout",
                "0",
                "--json",
            ])
            .output()
            .expect("post-close wait");
        if !check.status.success() {
            let err_json: serde_json::Value =
                serde_json::from_slice(&check.stdout).expect("valid error JSON");
            assert_eq!(err_json["error_code"], "sessions_wait_timeout");
            assert!(
                err_json["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("service:api=not_ready"),
                "expected service:api=not_ready in timeout error: {err_json:#}"
            );
            // Positive timeout must also preserve the final poll's service diagnostic.
            let check_positive = lpm(&project)
                .current_dir(&checkout)
                .args([
                    "sessions",
                    "wait",
                    "--worktree",
                    "--service",
                    "api",
                    "--timeout",
                    "1",
                    "--json",
                ])
                .output()
                .expect("positive timeout wait");
            assert!(!check_positive.status.success());
            let err_pos: serde_json::Value =
                serde_json::from_slice(&check_positive.stdout).expect("valid error JSON");
            assert_eq!(err_pos["error_code"], "sessions_wait_timeout");
            assert!(
                err_pos["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("service:api=not_ready"),
                "expected service:api=not_ready in --timeout 1 error: {err_pos:#}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stopped secondary service api kept reporting ready after closing its listener"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn sessions_autostart_rejects_start_and_if_unset_flags_for_status_and_off() {
    let project = TempProject::empty(r#"{"name":"autostart-invalid","version":"1.0.0"}"#);
    for (action, flag) in [
        ("status", "--start"),
        ("off", "--start"),
        ("status", "--if-unset"),
        ("off", "--if-unset"),
    ] {
        let output = lpm(&project)
            .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
            .args(["sessions", "autostart", action, flag, "--json"])
            .output()
            .expect("run sessions autostart with invalid flag");
        assert!(
            !output.status.success(),
            "expected `{flag}` with `{action}` to fail"
        );
        let doc: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("valid error JSON");
        assert_eq!(doc["success"], false);
        assert!(
            doc["error"].as_str().unwrap_or("").contains(flag),
            "unexpected error for {action} {flag}: {doc:#}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn sessions_autostart_on_status_off_lifecycle_and_json_contract() {
    let project = TempProject::empty(r#"{"name":"autostart-macos","version":"1.0.0"}"#);

    let initial = lpm(&project)
        .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
        .args(["sessions", "autostart", "status", "--json"])
        .output()
        .expect("run initial sessions autostart status");
    assert!(
        initial.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let initial_json: serde_json::Value =
        serde_json::from_slice(&initial.stdout).expect("valid status JSON");
    assert_eq!(initial_json["schema_version"], 1);
    assert_eq!(initial_json["success"], true);
    assert_eq!(initial_json["command"], "sessions autostart");
    assert_eq!(initial_json["action"], "status");
    assert_eq!(initial_json["supported"], true);
    assert_eq!(initial_json["enabled"], false);
    assert_eq!(initial_json["plist_present"], false);
    assert_eq!(initial_json["executable_exists"], false);
    assert_eq!(initial_json["opted_out"], false);
    assert!(initial_json["executable"].is_null());

    let enabled = lpm(&project)
        .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
        .args(["sessions", "autostart", "on", "--json"])
        .output()
        .expect("run sessions autostart on");
    assert!(
        enabled.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let enabled_json: serde_json::Value =
        serde_json::from_slice(&enabled.stdout).expect("valid on JSON");
    assert_eq!(enabled_json["success"], true);
    assert_eq!(enabled_json["action"], "on");
    assert_eq!(enabled_json["supported"], true);
    assert_eq!(enabled_json["enabled"], true);
    assert_eq!(enabled_json["plist_present"], true);
    assert_eq!(enabled_json["executable_exists"], true);
    assert_eq!(enabled_json["opted_out"], false);
    let plist_path = PathBuf::from(
        enabled_json["plist_path"]
            .as_str()
            .expect("plist_path string"),
    );
    assert!(
        plist_path.starts_with(project.home().join("Library").join("LaunchAgents")),
        "plist must be written inside isolated HOME: {}",
        plist_path.display()
    );
    let plist_body = std::fs::read_to_string(&plist_path).expect("plist readable");
    assert!(plist_body.contains("<string>internal-sessions-menu</string>"));
    assert!(plist_body.contains("<key>LPM_SESSIONS_QUIET_START</key>\n    <string>1</string>"));
    assert!(plist_body.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
    assert!(plist_body.contains("<key>RunAtLoad</key>\n  <true/>"));
    assert!(plist_body.contains("<key>KeepAlive</key>\n  <false/>"));

    let status_after_on = lpm(&project)
        .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
        .args(["sessions", "autostart", "--json"])
        .output()
        .expect("run sessions autostart default status");
    assert!(status_after_on.status.success());
    let status_after_on_json: serde_json::Value =
        serde_json::from_slice(&status_after_on.stdout).expect("valid status JSON");
    assert_eq!(status_after_on_json["enabled"], true);
    assert_eq!(
        status_after_on_json["executable"],
        enabled_json["executable"]
    );

    let disabled = lpm(&project)
        .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
        .args(["sessions", "autostart", "off", "--json"])
        .output()
        .expect("run sessions autostart off");
    assert!(disabled.status.success());
    let disabled_json: serde_json::Value =
        serde_json::from_slice(&disabled.stdout).expect("valid off JSON");
    assert_eq!(disabled_json["success"], true);
    assert_eq!(disabled_json["action"], "off");
    assert_eq!(disabled_json["enabled"], false);
    assert_eq!(disabled_json["opted_out"], true);
    assert!(disabled_json["executable"].is_null());
    assert!(!plist_path.exists(), "plist should be removed on off");

    // `--if-unset` respects the user's explicit opt-out.
    let opted_out_res = lpm(&project)
        .env("LPM_SESSIONS_SKIP_LAUNCHCTL", "1")
        .args([
            "sessions",
            "autostart",
            "on",
            "--if-unset",
            "--start",
            "--json",
        ])
        .output()
        .expect("run sessions autostart on --if-unset --start");
    assert!(opted_out_res.status.success());
    let opted_out_json: serde_json::Value =
        serde_json::from_slice(&opted_out_res.stdout).expect("valid opted_out JSON");
    assert_eq!(opted_out_json["success"], true);
    assert_eq!(opted_out_json["enabled"], false);
    assert_eq!(opted_out_json["opted_out"], true);
    assert_eq!(opted_out_json["menu_status"], "opted_out");
    assert!(
        !plist_path.exists(),
        "opt-out must prevent re-creating plist"
    );

    insta::with_settings!({
        filters => vec![
            (r"dev\.lpm\.sessions\.[0-9a-f]{8}", "dev.lpm.sessions.<HASH>"),
        ]
    }, {
        let mut normalized_on = enabled_json.clone();
        normalized_on["plist_path"] = serde_json::json!("<PLIST_PATH>");
        normalized_on["executable"] = serde_json::json!("<EXECUTABLE>");
        let mut normalized_off = disabled_json.clone();
        normalized_off["plist_path"] = serde_json::json!("<PLIST_PATH>");
        let mut normalized_opted_out = opted_out_json.clone();
        normalized_opted_out["plist_path"] = serde_json::json!("<PLIST_PATH>");
        insta::assert_json_snapshot!(
            "sessions_autostart_macos_on_and_off_envelopes",
            serde_json::json!({
                "on": normalized_on,
                "off": normalized_off,
                "if_unset_opted_out": normalized_opted_out,
            })
        );
    });
}

#[cfg(not(target_os = "macos"))]
#[test]
fn sessions_autostart_and_start_report_unsupported_outside_macos() {
    let project = TempProject::empty(r#"{"name":"autostart-non-macos","version":"1.0.0"}"#);

    let status = lpm(&project)
        .args(["sessions", "autostart", "status", "--json"])
        .output()
        .expect("run autostart status");
    assert!(status.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&status.stdout).expect("valid status JSON");
    assert_eq!(status_json["success"], true);
    assert_eq!(status_json["supported"], false);
    assert_eq!(status_json["enabled"], false);

    let on = lpm(&project)
        .args(["sessions", "autostart", "on", "--json"])
        .output()
        .expect("run autostart on");
    assert!(!on.status.success());

    let start = lpm(&project)
        .args(["sessions", "start", "--json"])
        .output()
        .expect("run sessions start");
    assert!(start.status.success());
    let start_json: serde_json::Value =
        serde_json::from_slice(&start.stdout).expect("valid start JSON");
    assert_eq!(start_json["success"], true);
    assert_eq!(start_json["status"], "unsupported");
}

#[test]
fn sessions_wait_ignores_another_projects_server() {
    let project_a = TempProject::empty(r#"{"name":"sessions-proj-a","version":"1.0.0"}"#);
    write_dev_project(project_a.path(), "sessions-proj-a", "{}");

    let project_b_dir = project_a.home().join("project-b");
    write_dev_project(&project_b_dir, "sessions-proj-b", "{}");

    let port_a = free_port();
    let _server_a = start_dev(&project_a, project_a.path(), port_a);
    let listed = wait_for_ready_sessions(&project_a, 1);
    let session_a_id = listed["sessions"][0]["id"]
        .as_str()
        .expect("ready session id")
        .to_string();

    // Default `lpm sessions wait` from project B must ignore project A's server.
    let scoped = lpm(&project_a)
        .current_dir(&project_b_dir)
        .args(["sessions", "wait", "--timeout", "0", "--json"])
        .output()
        .expect("failed to run default lpm sessions wait from project B");
    assert!(
        !scoped.status.success(),
        "default sessions wait in project B must time out instead of matching project A\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&scoped.stdout),
        String::from_utf8_lossy(&scoped.stderr),
    );
    let scoped_json: serde_json::Value =
        serde_json::from_slice(&scoped.stdout).expect("valid timeout JSON");
    assert_eq!(
        scoped_json["error_code"], "sessions_wait_timeout",
        "{scoped_json:#}"
    );

    // `--all` matches sessions across all projects.
    let all = lpm(&project_a)
        .current_dir(&project_b_dir)
        .args(["sessions", "wait", "--all", "--timeout", "5", "--json"])
        .output()
        .expect("failed to run lpm sessions wait --all from project B");
    assert!(
        all.status.success(),
        "sessions wait --all must match project A's ready server\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&all.stdout),
        String::from_utf8_lossy(&all.stderr),
    );
    let all_json: serde_json::Value =
        serde_json::from_slice(&all.stdout).expect("valid ready JSON");
    assert_eq!(all_json["session"]["id"], session_a_id, "{all_json:#}");

    // Explicit `--session <id>` stays unscoped and matches project A's server from project B.
    let by_id = lpm(&project_a)
        .current_dir(&project_b_dir)
        .args([
            "sessions",
            "wait",
            "--session",
            &session_a_id,
            "--timeout",
            "5",
            "--json",
        ])
        .output()
        .expect("failed to run lpm sessions wait --session from project B");
    assert!(
        by_id.status.success(),
        "sessions wait --session <id> must stay unscoped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&by_id.stdout),
        String::from_utf8_lossy(&by_id.stderr),
    );
    let by_id_json: serde_json::Value =
        serde_json::from_slice(&by_id.stdout).expect("valid ready JSON");
    assert_eq!(by_id_json["session"]["id"], session_a_id, "{by_id_json:#}");
}
