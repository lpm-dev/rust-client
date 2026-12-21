//! Workflow tests for `lpm self-update`.
//!
//! The full happy path probes npm + GitHub Releases for the latest
//! version and then shells out to the installer, neither of which is
//! reproducible in CI. Workflow coverage focuses on the cache-driven
//! branches that don't require network: cache-hit "already on latest"
//! and the recent-failure backoff path. It also pins the CLI contract of
//! `lpm internal-verify-release`, which the release workflow runs against
//! every freshly signed `SHA256SUMS.txt` before publishing it.

#[cfg(unix)]
#[path = "self_update_maintenance/mod.rs"]
mod self_update_maintenance;
#[allow(unused_imports)]
use crate::support;

#[cfg(unix)]
use std::process::{Child, Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use support::lpm_spawnable_from_path;
use support::{TempProject, lpm, lpm_from_path};

#[cfg(unix)]
struct KillOnDropChild {
    child: Option<Child>,
    release_on_drop: Option<std::path::PathBuf>,
}

#[cfg(unix)]
impl KillOnDropChild {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            release_on_drop: None,
        }
    }

    fn with_release_on_drop(child: Child, release_on_drop: std::path::PathBuf) -> Self {
        Self {
            child: Some(child),
            release_on_drop: Some(release_on_drop),
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child should be available")
    }

    fn release(&self) -> std::io::Result<()> {
        let release = self
            .release_on_drop
            .as_ref()
            .expect("child should own a release barrier");
        std::fs::write(release, b"release\n")
    }

    fn wait_with_output(&mut self) -> std::io::Result<Output> {
        self.child
            .take()
            .expect("child should be available")
            .wait_with_output()
    }
}

#[cfg(unix)]
impl Drop for KillOnDropChild {
    fn drop(&mut self) {
        if let Some(release) = self.release_on_drop.as_ref() {
            let _ = std::fs::write(release, b"release\n");
        }
        if let Some(mut child) = self.child.take() {
            if self.release_on_drop.is_some() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while std::time::Instant::now() < deadline {
                    if child.try_wait().ok().flatten().is_some() {
                        let _ = child.wait();
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
#[test]
fn release_on_drop_child_unblocks_and_reaps_a_waiting_process() {
    let directory = tempfile::tempdir().unwrap();
    let release = directory.path().join("release");
    let finished = directory.path().join("finished");
    let child = Command::new("sh")
        .args([
            "-c",
            "while [ ! -f \"$1\" ]; do /bin/sleep 0.01; done; : > \"$2\"",
            "release-on-drop-child",
        ])
        .arg(&release)
        .arg(&finished)
        .spawn()
        .unwrap();

    {
        let _child = KillOnDropChild::with_release_on_drop(child, release);
    }

    assert!(finished.is_file());
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cache_path(project: &TempProject) -> std::path::PathBuf {
    project.home().join(".lpm").join("update-check.json")
}

fn seed_available_update_notice(project: &TempProject) {
    std::fs::create_dir_all(cache_path(project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": "99999.0.0",
        "lastCheck": now_secs(),
    });
    std::fs::write(cache_path(project), payload.to_string()).expect("seed update notice");
}

fn read_current_version(project: &TempProject) -> String {
    let output = lpm(project)
        .arg("--version")
        .output()
        .expect("failed to run lpm --version");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Format: `lpm-rs 0.40.0` (or similar)
    stdout
        .split_whitespace()
        .last()
        .unwrap_or("0.0.0")
        .trim()
        .to_string()
}

fn npm_managed_lpm_path(project: &TempProject) -> std::path::PathBuf {
    managed_lpm_path(
        project,
        std::path::Path::new("lib")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
    )
}

fn managed_lpm_path(
    project: &TempProject,
    relative_parent: std::path::PathBuf,
) -> std::path::PathBuf {
    let source = support::lpm_binary();
    let file_name = if cfg!(windows) {
        "lpm-rs.exe"
    } else {
        "lpm-rs"
    };
    let destination = project.home().join(relative_parent).join(file_name);
    std::fs::create_dir_all(destination.parent().unwrap()).expect("create npm-shaped path");
    std::fs::copy(source, &destination).expect("copy lpm binary into npm-shaped path");
    destination
}

fn configure_plan_manager(
    project: &TempProject,
    binary: &std::path::Path,
    manager: &str,
) -> std::path::PathBuf {
    let bin = project.home().join("bin");
    std::fs::create_dir_all(&bin).expect("create manager plan bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        symlink(binary, bin.join("lpm")).expect("link manager plan launcher");
        let query_result = match manager {
            "npm" => project.home().to_path_buf(),
            "pnpm" | "bun" | "yarn" => bin.clone(),
            "volta" => binary.to_path_buf(),
            _ => panic!("unsupported plan manager {manager}"),
        };
        let query = match manager {
            "npm" => "prefix --global",
            "pnpm" => "bin --global",
            "bun" => "pm bin --global",
            "yarn" => "global bin",
            "volta" => "which lpm",
            _ => unreachable!(),
        };
        let manager_path = bin.join(manager);
        std::fs::write(
            &manager_path,
            format!(
                "#!/bin/sh\nif [ \"$*\" = '{query}' ]; then printf '%s\\n' '{}'; exit 0; fi\nexit 9\n",
                query_result.display()
            ),
        )
        .expect("write plan manager");
        std::fs::set_permissions(&manager_path, std::fs::Permissions::from_mode(0o755))
            .expect("make plan manager executable");
    }
    #[cfg(windows)]
    {
        std::fs::write(
            bin.join("lpm.cmd"),
            format!("@echo off\r\n\"{}\" %*\r\n", binary.display()),
        )
        .expect("write manager plan launcher");
        let query_result = match manager {
            "npm" => project.home().to_path_buf(),
            "pnpm" | "bun" | "yarn" => bin.clone(),
            "volta" => binary.to_path_buf(),
            _ => panic!("unsupported plan manager {manager}"),
        };
        let query = match manager {
            "npm" => "prefix --global",
            "pnpm" => "bin --global",
            "bun" => "pm bin --global",
            "yarn" => "global bin",
            "volta" => "which lpm",
            _ => unreachable!(),
        };
        std::fs::write(
            bin.join(format!("{manager}.cmd")),
            format!(
                "@echo off\r\nif /I \"%*\"==\"{query}\" (echo {}& exit /b 0)\r\nexit /b 9\r\n",
                query_result.display()
            ),
        )
        .expect("write plan manager");
    }
    bin
}

fn platform_plan_command(posix: &str) -> String {
    if cfg!(windows) {
        let mut fields = posix.split_ascii_whitespace();
        let program = fields.next().expect("plan command program");
        let mut rendered = format!("& '{program}'");
        for field in fields {
            rendered.push_str(" '");
            rendered.push_str(field);
            rendered.push('\'');
        }
        rendered
    } else {
        posix.to_string()
    }
}

fn seed_newer_stable_release(project: &TempProject) {
    std::fs::create_dir_all(cache_path(project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": "99999.0.0",
        "lastCheck": now_secs(),
    });
    std::fs::write(cache_path(project), payload.to_string()).expect("seed stable update cache");
}

// ─── cache-hit "already on latest" ───────────────────────────────────

#[test]
fn no_update_check_suppresses_cached_notice_on_version_fast_path() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_available_update_notice(&project);

    let output = lpm(&project)
        .arg("--version")
        .output()
        .expect("run lpm --version");

    assert!(output.status.success(), "--version must succeed");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("Update available"),
        "LPM_NO_UPDATE_CHECK must suppress cached notices on --version, got:\n{combined}"
    );
}

#[test]
fn no_update_check_suppresses_cached_notice_after_regular_command() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_available_update_notice(&project);

    let output = lpm(&project)
        .args(["store", "path"])
        .output()
        .expect("run lpm store path");

    assert!(output.status.success(), "store path must succeed");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("Update available"),
        "LPM_NO_UPDATE_CHECK must suppress cached notices after commands, got:\n{combined}"
    );
}

#[test]
fn cached_notice_prints_after_a_regular_command() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_available_update_notice(&project);

    let output = lpm(&project)
        .env_remove("LPM_NO_UPDATE_CHECK")
        .args(["store", "path"])
        .output()
        .expect("run lpm store path");

    assert!(output.status.success(), "store path must succeed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Update available") && stderr.contains("99999.0.0"),
        "a cached notice must print after the command, got:\n{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn a_notice_cached_while_a_command_runs_prints_after_it() {
    let project = TempProject::empty(
        r#"{"name":"su","version":"1.0.0","scripts":{"seed":"mkdir -p \"$LPM_TEST_ACCOUNT_HOME/.lpm\" && printf '{\"latest\":\"99999.0.0\",\"lastCheck\":%s}' \"$(date +%s)\" > \"$LPM_TEST_ACCOUNT_HOME/.lpm/update-check.json\""}}"#,
    );
    assert!(!cache_path(&project).exists());

    let output = lpm(&project)
        .env_remove("LPM_NO_UPDATE_CHECK")
        .env("LPM_TEST_ACCOUNT_HOME", project.home())
        .args(["run", "seed"])
        .output()
        .expect("run lpm run seed");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Update available") && stderr.contains("99999.0.0"),
        "the cache must be read after the command, got:\n{stderr}"
    );
}

#[test]
fn self_update_cache_hit_with_matching_latest_reports_up_to_date() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let current = read_current_version(&project);

    // Seed the cache so the network probe is skipped entirely.
    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": current,
        "lastCheck": now_secs(),
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed cache");

    let output = lpm(&project)
        .args(["--json", "self-update"])
        .output()
        .expect("failed to run lpm self-update --json");

    assert!(
        output.status.success(),
        "cache-hit on matching latest must exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("self-update --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["up_to_date"], serde_json::json!(true));
    assert_eq!(envelope["cache_hit"], serde_json::json!(true));
    assert_eq!(envelope["current"], serde_json::json!(current));
    assert_eq!(envelope["latest"], serde_json::json!(current));
    assert_eq!(envelope["channel"], serde_json::json!("stable"));
    assert_eq!(envelope["target_channel"], serde_json::json!("stable"));
    assert_eq!(envelope["channel_changed"], serde_json::json!(false));
    assert!(envelope["duration_ms"].is_u64());
    assert!(output.stderr.is_empty(), "JSON mode must keep stderr empty");

    let mut snapshot = envelope;
    snapshot["current"] = serde_json::json!("<current-version>");
    snapshot["latest"] = serde_json::json!("<current-version>");
    snapshot["duration_ms"] = serde_json::json!("<duration-ms>");
    insta::assert_json_snapshot!(snapshot, @r#"
    {
      "success": true,
      "current": "<current-version>",
      "latest": "<current-version>",
      "up_to_date": true,
      "cache_hit": true,
      "channel": "stable",
      "target_channel": "stable",
      "channel_changed": false,
      "duration_ms": "<duration-ms>"
    }
    "#);
}

/// On Windows, an up-to-date standalone lpm reports the sandbox helper
/// beside it, here the one its own build made, which is current.
#[cfg(windows)]
#[test]
fn self_update_up_to_date_reports_the_sandbox_helper_beside_a_standalone_lpm() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let current = read_current_version(&project);
    let helper = support::locate_test_sandbox_helper()
        .expect("lpm-sandbox-helper.exe must be built beside lpm-rs: cargo build -p lpm-sandbox");
    let bin = project.home().join(".lpm").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let standalone = bin.join("lpm.exe");
    std::fs::copy(support::lpm_binary(), &standalone).unwrap();
    std::fs::copy(&helper, bin.join("lpm-sandbox-helper.exe")).unwrap();
    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).unwrap();
    let payload = serde_json::json!({ "latest": current, "lastCheck": now_secs() });
    std::fs::write(cache_path(&project), payload.to_string()).unwrap();

    let output = lpm_from_path(&project, &standalone)
        .env_remove("LPM_SANDBOX_HELPER")
        .args(["--json", "self-update"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let mut envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["up_to_date"], true);
    assert_eq!(envelope["sandbox_helper"]["status"], "current");
    let reported = envelope["sandbox_helper"]["path"].as_str().unwrap();
    assert_eq!(
        std::fs::canonicalize(reported).unwrap(),
        std::fs::canonicalize(bin.join("lpm-sandbox-helper.exe")).unwrap()
    );

    envelope["current"] = serde_json::json!("<current-version>");
    envelope["latest"] = serde_json::json!("<current-version>");
    envelope["duration_ms"] = serde_json::json!("<duration-ms>");
    envelope["sandbox_helper"]["path"] =
        serde_json::json!("<home>\\.lpm\\bin\\lpm-sandbox-helper.exe");
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "success": true,
      "current": "<current-version>",
      "latest": "<current-version>",
      "up_to_date": true,
      "cache_hit": true,
      "channel": "stable",
      "target_channel": "stable",
      "channel_changed": false,
      "duration_ms": "<duration-ms>",
      "sandbox_helper": {
        "status": "current",
        "path": "<home>\\.lpm\\bin\\lpm-sandbox-helper.exe"
      }
    }
    "#);
}

#[test]
fn self_update_explicit_nightly_switch_returns_exact_npm_install_plan() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let nightly = "999.0.0-nightly.20260728.42.d82ceea";

    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "nightly": {
            "latest": nightly,
            "lastCheck": now_secs(),
        }
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed nightly cache");

    let binary = npm_managed_lpm_path(&project);
    let bin = configure_plan_manager(&project, &binary, "npm");
    let mut command = lpm_from_path(&project, &binary);
    command.env("PATH", &bin).env("PATHEXT", ".EXE;.CMD").args([
        "--json",
        "self-update",
        "--channel",
        "nightly",
    ]);
    let output = command.output().expect("run npm-managed lpm self-update");

    assert!(
        output.status.success(),
        "stable to nightly plan must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("self-update JSON must parse: {error}\n{stdout}"));
    assert_eq!(envelope["channel"], "stable");
    assert_eq!(envelope["target_channel"], "nightly");
    assert_eq!(envelope["channel_changed"], true);
    assert_eq!(envelope["latest"], nightly);
    assert_eq!(envelope["install_method"], "npm");
    assert_eq!(envelope["applied"], false);
    assert_eq!(envelope["launcher_verified"], true);
    assert_eq!(envelope["manager_target_verified"], true);
    assert!(envelope["duration_ms"].is_u64());
    assert!(output.stderr.is_empty(), "JSON mode must keep stderr empty");
    assert_eq!(envelope.get("verified"), None);
    let manager_program =
        std::fs::canonicalize(bin.join(if cfg!(windows) { "npm.cmd" } else { "npm" }))
            .expect("canonicalize verified npm manager");
    assert_eq!(
        envelope["update_program"],
        manager_program.to_string_lossy().as_ref()
    );
    assert_eq!(
        envelope["update_args"],
        serde_json::json!(["install", "-g", format!("@lpm-registry/cli@{nightly}")])
    );
    assert_eq!(
        envelope["update_command"],
        platform_plan_command(&format!(
            "{} install -g @lpm-registry/cli@{nightly}",
            manager_program.display()
        ))
    );
    assert_eq!(
        envelope["update_shell"],
        if cfg!(windows) { "powershell" } else { "posix" }
    );

    let mut snapshot = envelope;
    snapshot["current"] = serde_json::json!("<current-version>");
    snapshot["update_command"] = serde_json::json!("<platform-update-command>");
    snapshot["update_program"] = serde_json::json!("<verified-manager>");
    snapshot["update_shell"] = serde_json::json!("<platform-shell>");
    snapshot["duration_ms"] = serde_json::json!("<duration-ms>");
    insta::assert_json_snapshot!(snapshot, @r#"
    {
      "success": true,
      "current": "<current-version>",
      "latest": "999.0.0-nightly.20260728.42.d82ceea",
      "up_to_date": false,
      "install_method": "npm",
      "update_command": "<platform-update-command>",
      "update_shell": "<platform-shell>",
      "update_program": "<verified-manager>",
      "update_args": [
        "install",
        "-g",
        "@lpm-registry/cli@999.0.0-nightly.20260728.42.d82ceea"
      ],
      "applied": false,
      "launcher_verified": true,
      "manager_target_verified": true,
      "cache_hit": true,
      "channel": "stable",
      "target_channel": "nightly",
      "channel_changed": true,
      "duration_ms": "<duration-ms>"
    }
    "#);
}

#[test]
fn self_update_json_plan_refuses_an_unverified_manager_target() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let nightly = "999.0.0-nightly.20260728.42.d82ceea";
    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    std::fs::write(
        cache_path(&project),
        serde_json::json!({
            "nightly": { "latest": nightly, "lastCheck": now_secs() }
        })
        .to_string(),
    )
    .expect("seed nightly cache");
    let binary = npm_managed_lpm_path(&project);
    let bin = configure_plan_manager(&project, &binary, "npm");
    let unrelated = tempfile::tempdir().expect("create unrelated manager target");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let manager = bin.join("npm");
        std::fs::write(
            &manager,
            format!(
                "#!/bin/sh\nif [ \"$*\" = 'prefix --global' ]; then printf '%s\\n' '{}'; exit 0; fi\nexit 9\n",
                unrelated.path().display()
            ),
        )
        .expect("write unrelated npm target");
        std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    std::fs::write(
        bin.join("npm.cmd"),
        format!(
            "@echo off\r\nif /I \"%*\"==\"prefix --global\" (echo {}& exit /b 0)\r\nexit /b 9\r\n",
            unrelated.path().display()
        ),
    )
    .expect("write unrelated npm target");
    let mut command = lpm_from_path(&project, &binary);
    command.env("PATH", &bin).env("PATHEXT", ".EXE;.CMD").args([
        "--json",
        "self-update",
        "--channel",
        "nightly",
    ]);

    let output = command.output().expect("run unverified manager plan");

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("does not own the active LPM launcher"));
}

#[test]
fn self_update_rejects_a_manager_from_an_unrecognized_working_directory() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let nightly = "999.0.0-nightly.20260728.42.d82ceea";
    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    std::fs::write(
        cache_path(&project),
        serde_json::json!({
            "nightly": { "latest": nightly, "lastCheck": now_secs() }
        })
        .to_string(),
    )
    .expect("seed nightly cache");

    let binary = npm_managed_lpm_path(&project);
    let working_dir = project.home().join("unrecognized-checkout");
    let local_bin = working_dir.join("bin");
    std::fs::create_dir_all(&local_bin).expect("create unrecognized local bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        symlink(&binary, local_bin.join("lpm")).expect("link local launcher");
        let manager = local_bin.join("npm");
        std::fs::write(
            &manager,
            format!(
                "#!/bin/sh\nif [ \"$*\" = 'prefix --global' ]; then printf '%s\\n' '{}'; exit 0; fi\nexit 9\n",
                project.home().display()
            ),
        )
        .expect("write local npm manager");
        std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o755))
            .expect("make local npm manager executable");
    }
    #[cfg(windows)]
    {
        std::fs::write(
            local_bin.join("lpm.cmd"),
            format!("@echo off\r\n\"{}\" %*\r\n", binary.display()),
        )
        .expect("write local launcher");
        std::fs::write(
            local_bin.join("npm.cmd"),
            format!(
                "@echo off\r\nif /I \"%*\"==\"prefix --global\" (echo {}& exit /b 0)\r\nexit /b 9\r\n",
                project.home().display()
            ),
        )
        .expect("write local npm manager");
    }

    let mut command = lpm_from_path(&project, &binary);
    command
        .current_dir(&working_dir)
        .env("PATH", &local_bin)
        .env("PATHEXT", ".EXE;.CMD")
        .args(["--json", "self-update", "--channel", "nightly"]);
    let output = command
        .output()
        .expect("run self-update from unrecognized checkout");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "self-update must not trust a manager from the working directory\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("`npm` does not resolve to an absolute non-project executable on PATH"),
        "self-update failed for an unrelated reason: {combined}"
    );
}

fn assert_manager_plan(relative_parent: std::path::PathBuf, manager: &str, command: &str) {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let nightly = "999.0.0-nightly.20260728.42.d82ceea";

    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "nightly": {
            "latest": nightly,
            "lastCheck": now_secs(),
        }
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed nightly cache");

    let binary = managed_lpm_path(&project, relative_parent);
    let bin = configure_plan_manager(&project, &binary, manager);
    let mut invocation = lpm_from_path(&project, &binary);
    invocation
        .env("PATH", &bin)
        .env("PATHEXT", ".EXE;.CMD")
        .args(["--json", "self-update", "--channel", "nightly"]);
    let output = invocation
        .output()
        .expect("run package-manager-owned lpm self-update");

    assert!(
        output.status.success(),
        "{manager} self-update plan must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("self-update JSON must parse: {error}"));
    let manager_program = std::fs::canonicalize(bin.join(if cfg!(windows) {
        format!("{manager}.cmd")
    } else {
        manager.to_string()
    }))
    .expect("canonicalize verified package manager");
    let (_, args) = command
        .split_once(' ')
        .expect("manager plan contains arguments");
    assert_eq!(envelope["install_method"], manager);
    assert_eq!(
        envelope["update_program"],
        manager_program.to_string_lossy().as_ref()
    );
    assert_eq!(
        envelope["update_command"],
        platform_plan_command(&format!("{} {args}", manager_program.display()))
    );
    assert_eq!(envelope["applied"], false);
    assert_eq!(envelope["launcher_verified"], true);
    assert_eq!(envelope["manager_target_verified"], true);
    assert_eq!(envelope.get("verified"), None);
}

#[test]
fn self_update_pnpm_install_plan_uses_pnpm_global_owner() {
    assert_manager_plan(
        std::path::Path::new(".local")
            .join("share")
            .join("pnpm")
            .join("global")
            .join("5")
            .join(".pnpm")
            .join("@lpm-registry+cli@1.0.0")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        "pnpm",
        "pnpm add --global @lpm-registry/cli@999.0.0-nightly.20260728.42.d82ceea",
    );
}

#[test]
fn self_update_bun_install_plan_uses_bun_global_owner() {
    assert_manager_plan(
        std::path::Path::new(".bun")
            .join("install")
            .join("global")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        "bun",
        "bun add --global @lpm-registry/cli@999.0.0-nightly.20260728.42.d82ceea",
    );
}

#[test]
fn self_update_yarn_install_plan_uses_yarn_global_owner() {
    assert_manager_plan(
        std::path::Path::new(".config")
            .join("yarn")
            .join("global")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        "yarn",
        "yarn global add @lpm-registry/cli@999.0.0-nightly.20260728.42.d82ceea",
    );
}

#[test]
fn self_update_volta_install_plan_uses_volta_owner() {
    assert_manager_plan(
        std::path::Path::new(".volta")
            .join("tools")
            .join("image")
            .join("packages")
            .join("@lpm-registry")
            .join("cli")
            .join("bin"),
        "volta",
        "volta install @lpm-registry/cli@999.0.0-nightly.20260728.42.d82ceea",
    );
}

#[cfg(unix)]
fn assert_manager_execution(
    relative_install: std::path::PathBuf,
    relative_bin: std::path::PathBuf,
    manager: &str,
    query_condition: &str,
    query_target_is_executable: bool,
    expected_install_args: &str,
) {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let installation = managed_lpm_path(&project, relative_install);
    let bin = project.home().join(relative_bin);
    std::fs::create_dir_all(&bin).expect("create manager bin");
    symlink(&installation, bin.join("lpm")).expect("link manager-owned public launcher");
    let invocation = bin.join("manager-invocation");
    let query_target = if query_target_is_executable {
        installation.as_path()
    } else {
        bin.as_path()
    };
    let manager_path = bin.join(manager);
    std::fs::write(
        &manager_path,
        format!(
            "#!/bin/sh\nif [ \"$*\" = '{}' ]; then printf '%s\\n' '{}'; exit 0; fi\nprintf '%s' \"$*\" > '{}'\n",
            query_condition,
            query_target.display(),
            invocation.display()
        ),
    )
    .expect("write fake manager");
    std::fs::set_permissions(&manager_path, std::fs::Permissions::from_mode(0o755))
        .expect("make fake manager executable");

    let output = lpm_from_path(&project, &installation)
        .arg("self-update")
        .env("PATH", &bin)
        .output()
        .expect("run manager-owned self-update");

    assert!(
        !output.status.success(),
        "unchanged fake launcher must fail post-update verification"
    );
    let invocation = std::fs::read_to_string(&invocation).unwrap_or_else(|error| {
        panic!(
            "manager install command must run: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    assert_eq!(invocation, expected_install_args);
}

#[cfg(unix)]
#[test]
fn self_update_pnpm_execution_uses_the_verified_global_owner() {
    assert_manager_execution(
        std::path::Path::new(".local")
            .join("share")
            .join("pnpm")
            .join("global")
            .join("5")
            .join(".pnpm")
            .join("@lpm-registry+cli@1.0.0")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        std::path::Path::new(".local").join("share").join("pnpm"),
        "pnpm",
        "bin --global",
        false,
        "add --global @lpm-registry/cli@99999.0.0",
    );
}

#[cfg(unix)]
#[test]
fn self_update_bun_execution_uses_the_verified_global_owner() {
    assert_manager_execution(
        std::path::Path::new(".bun")
            .join("install")
            .join("global")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        std::path::Path::new(".bun").join("bin"),
        "bun",
        "pm bin --global",
        false,
        "add --global @lpm-registry/cli@99999.0.0",
    );
}

#[cfg(unix)]
#[test]
fn self_update_yarn_execution_uses_the_verified_global_owner() {
    assert_manager_execution(
        std::path::Path::new(".config")
            .join("yarn")
            .join("global")
            .join("node_modules")
            .join("@lpm-registry")
            .join("cli"),
        std::path::Path::new(".yarn").join("bin"),
        "yarn",
        "global bin",
        false,
        "global add @lpm-registry/cli@99999.0.0",
    );
}

#[cfg(unix)]
#[test]
fn self_update_volta_execution_uses_the_verified_global_owner() {
    assert_manager_execution(
        std::path::Path::new(".volta")
            .join("tools")
            .join("image")
            .join("packages")
            .join("@lpm-registry")
            .join("cli")
            .join("bin"),
        std::path::Path::new(".volta").join("bin"),
        "volta",
        "which lpm",
        true,
        "install @lpm-registry/cli@99999.0.0",
    );
}

#[cfg(unix)]
fn write_successful_fake_installer(
    bin_dir: &std::path::Path,
    name: &str,
    launcher_target: &std::path::Path,
    ownership_path: &std::path::Path,
) -> std::path::PathBuf {
    use std::os::unix::fs::{PermissionsExt, symlink};

    std::fs::create_dir_all(bin_dir).expect("create fake manager bin");
    let installer = bin_dir.join(name);
    std::fs::write(
        &installer,
        format!(
            "#!/bin/sh\ncase \"$1 $2\" in\n  'prefix --global'|'--prefix lpm') printf '%s\\n' '{}' ; exit 0 ;;\nesac\nexit 0\n",
            ownership_path.display()
        ),
    )
    .expect("write fake installer");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make fake installer executable");
    let launcher = bin_dir.join("lpm");
    symlink(launcher_target, &launcher).expect("link public launcher to current installation");
    bin_dir.to_path_buf()
}

#[cfg(unix)]
#[test]
fn self_update_refuses_success_when_installer_does_not_change_active_version() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let binary = npm_managed_lpm_path(&project);
    let fake_bin = write_successful_fake_installer(
        &project.home().join("bin"),
        "npm",
        &binary,
        project.home(),
    );

    let output = lpm_from_path(&project, &binary)
        .arg("self-update")
        .env("PATH", fake_bin)
        .output()
        .expect("run npm-owned lpm self-update");

    assert!(
        !output.status.success(),
        "zero installer exit with a stale binary must not report success\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Done · LPM updated to"),
        "stale executable must not print a success line"
    );
}

#[cfg(unix)]
#[test]
fn self_update_stamps_success_only_after_the_bound_launcher_reports_the_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let installation = npm_managed_lpm_path(&project);
    let bin_dir = project.home().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("create global bin");
    let launcher = bin_dir.join("lpm");
    symlink(&installation, &launcher).expect("link public launcher to current installation");
    let installer = bin_dir.join("npm");
    std::fs::write(
        &installer,
        format!(
            r#"#!/bin/sh
if [ "$1" = prefix ]; then printf '%s\n' '{}'; exit 0; fi
/bin/rm -f '{}'
printf '%s\n' '#!/bin/sh' 'printf "lpm 99999.0.0\n"' > '{}'
/bin/chmod 755 '{}'
"#,
            project.home().display(),
            launcher.display(),
            launcher.display(),
            launcher.display()
        ),
    )
    .expect("write launcher-updating manager");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make launcher-updating manager executable");

    let output = lpm_from_path(&project, &installation)
        .arg("self-update")
        .env("PATH", &bin_dir)
        .output()
        .expect("run exact-version self-update");

    assert!(
        output.status.success(),
        "exact post-update launcher version must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let cache: serde_json::Value = serde_json::from_slice(
        &std::fs::read(cache_path(&project)).expect("read stamped update cache"),
    )
    .expect("parse stamped update cache");
    assert_eq!(cache["latest"], "99999.0.0");
}

#[cfg(unix)]
#[test]
fn concurrent_self_updates_serialize_the_manager_mutation_window() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let installation = npm_managed_lpm_path(&project);
    let bin = project.home().join("bin");
    std::fs::create_dir_all(&bin).expect("create manager bin");
    symlink(&installation, bin.join("lpm")).expect("link manager-owned launcher");
    let critical = project.home().join("manager-critical");
    let overlap = project.home().join("manager-overlap");
    let release = project.home().join("manager-release");
    let manager = bin.join("npm");
    std::fs::write(
        &manager,
        format!(
            "#!/bin/sh\nif [ \"$*\" = 'prefix --global' ]; then printf '%s\\n' '{}'; exit 0; fi\nif ! /bin/mkdir '{}'; then : > '{}'; exit 0; fi\nattempts=0\nwhile [ ! -f '{}' ]; do\n  attempts=$((attempts + 1))\n  if [ \"$attempts\" -ge 2400 ]; then exit 70; fi\n  /bin/sleep 0.05\ndone\n/bin/rmdir '{}'\n",
            project.home().display(),
            critical.display(),
            overlap.display(),
            release.display(),
            critical.display(),
        ),
    )
    .expect("write contended manager");
    std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o755))
        .expect("make contended manager executable");

    let mut first = lpm_spawnable_from_path(&project, &installation);
    first.arg("self-update").env("PATH", &bin);
    let mut second = lpm_spawnable_from_path(&project, &installation);
    second.arg("self-update").env("PATH", &bin);

    let mut first = KillOnDropChild::with_release_on_drop(
        first.spawn().expect("start first self-update"),
        release,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !critical.exists() {
        if let Some(status) = first
            .child_mut()
            .try_wait()
            .expect("poll first self-update")
        {
            let output = first
                .wait_with_output()
                .expect("collect early first self-update output");
            panic!(
                "first self-update exited before entering the manager mutation window with {status}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "first self-update did not enter the manager mutation window"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut second = KillOnDropChild::new(second.spawn().expect("start second self-update"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if second
            .child_mut()
            .try_wait()
            .expect("poll second self-update")
            .is_some()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "contending self-update waited for the active manager operation"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        critical.exists(),
        "contending self-update did not refuse before the active manager operation finished"
    );
    let second = second
        .wait_with_output()
        .expect("collect second self-update output");
    first.release().expect("release first manager operation");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if first
            .child_mut()
            .try_wait()
            .expect("poll first self-update after manager release")
            .is_some()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "first self-update did not exit after releasing the manager operation"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let first = first
        .wait_with_output()
        .expect("wait for first self-update");

    assert!(!first.status.success());
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("another self-update operation"),
        "contending self-update must explain why it refused\nsecond stderr: {}",
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        !overlap.exists(),
        "two package-manager mutations overlapped despite the self-update lock\nfirst stdout: {}\nfirst stderr: {}\nsecond stdout: {}\nsecond stderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
}

#[cfg(windows)]
#[test]
fn windows_cmd_manager_update_binds_ownership_arguments_and_replacement_launcher() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let installation = npm_managed_lpm_path(&project);
    let bin = project.home().join("bin");
    std::fs::create_dir_all(&bin).expect("create Windows manager bin");
    let launcher = bin.join("lpm.cmd");
    std::fs::write(
        &launcher,
        format!("@echo off\r\n\"{}\" %*\r\n", installation.display()),
    )
    .expect("write Windows public launcher");
    let replacement = bin.join("replacement-lpm.cmd");
    std::fs::write(
        &replacement,
        "@echo off\r\nif /I \"%1\"==\"-V\" (echo lpm 99999.0.0& exit /b 0)\r\nexit /b 9\r\n",
    )
    .expect("write replacement Windows launcher");
    let invocation = bin.join("manager-invocation.txt");
    std::fs::write(
        bin.join("npm.cmd"),
        format!(
            "@echo off\r\nif /I \"%*\"==\"prefix --global\" (echo {}& exit /b 0)\r\nif /I not \"%*\"==\"install -g @lpm-registry/cli@99999.0.0\" exit /b 17\r\n>\"{}\" echo %*\r\ncopy /Y \"{}\" \"{}\" >NUL\r\n",
            project.home().display(),
            invocation.display(),
            replacement.display(),
            launcher.display()
        ),
    )
    .expect("write Windows npm manager");
    let mut command = lpm_from_path(&project, &installation);
    command
        .env("PATH", &bin)
        .env("PATHEXT", ".EXE;.CMD")
        .arg("self-update");

    let output = command.output().expect("run Windows cmd manager update");

    assert!(
        output.status.success(),
        "Windows manager update must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(invocation).unwrap().trim(),
        "install -g @lpm-registry/cli@99999.0.0"
    );
}

#[cfg(unix)]
#[test]
fn self_update_homebrew_refuses_success_when_formula_lags_requested_version() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let binary = managed_lpm_path(
        &project,
        std::path::Path::new("homebrew")
            .join("Cellar")
            .join("lpm")
            .join("0.1.0")
            .join("bin"),
    );
    let fake_bin = write_successful_fake_installer(
        &project.home().join("homebrew").join("bin"),
        "brew",
        &binary,
        binary.parent().and_then(std::path::Path::parent).unwrap(),
    );

    let output = lpm_from_path(&project, &binary)
        .arg("self-update")
        .env("PATH", fake_bin)
        .output()
        .expect("run Homebrew-owned lpm self-update");

    assert!(
        !output.status.success(),
        "Homebrew must not claim a requested version that the active executable does not report\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Done · LPM updated to 99999.0.0"),
        "lagging formula must not print an exact-version success line"
    );
}

#[cfg(unix)]
#[test]
fn self_update_rejects_the_wrong_public_launcher_before_running_the_installer() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let binary = npm_managed_lpm_path(&project);
    let tools = tempfile::tempdir().expect("create external fake tools");
    let installer = tools.path().join("npm");
    std::fs::write(&installer, "#!/bin/sh\n: > \"$LPM_TEST_INSTALL_MARKER\"\n")
        .expect("write observable fake installer");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make fake installer executable");
    let launcher = tools.path().join("lpm");
    std::fs::write(&launcher, "#!/bin/sh\nprintf 'lpm 0.0.0\\n'\n")
        .expect("write wrong public launcher");
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
        .expect("make wrong public launcher executable");
    let marker = tools.path().join("installer-ran");

    let output = lpm_from_path(&project, &binary)
        .arg("self-update")
        .env("PATH", tools.path())
        .env("LPM_TEST_INSTALL_MARKER", &marker)
        .output()
        .expect("run npm-owned lpm self-update");

    assert!(
        !output.status.success(),
        "a launcher that does not match the running version must fail preflight\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !marker.exists(),
        "the installer must not run before launcher preflight succeeds"
    );
}

#[cfg(unix)]
#[test]
fn self_update_rejects_a_same_version_launcher_from_another_installation() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let current = read_current_version(&project);
    let installation_a = npm_managed_lpm_path(&project);
    let installation_b = tempfile::tempdir().expect("create second global installation");
    let updated = installation_b.path().join("updated");
    let installer = installation_b.path().join("npm");
    std::fs::write(&installer, "#!/bin/sh\n: > \"$LPM_TEST_UPDATED\"\n")
        .expect("write second-installation updater");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make second-installation updater executable");
    let launcher = installation_b.path().join("lpm");
    std::fs::write(
        &launcher,
        format!(
            "#!/bin/sh\nif [ -e \"$LPM_TEST_UPDATED\" ]; then printf 'lpm 99999.0.0\\n'; else printf 'lpm {current}\\n'; fi\n"
        ),
    )
    .expect("write second-installation launcher");
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755))
        .expect("make second-installation launcher executable");

    let output = lpm_from_path(&project, &installation_a)
        .arg("self-update")
        .env("PATH", installation_b.path())
        .env("LPM_TEST_UPDATED", &updated)
        .output()
        .expect("run first installation against second installation PATH");

    assert!(
        !output.status.success(),
        "self-update must not report that installation A changed after updating only installation B\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !updated.exists(),
        "ownership preflight must refuse before mutating installation B"
    );
}

#[cfg(unix)]
#[test]
fn self_update_rejects_a_project_local_executable_before_manager_mutation() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let local = project
        .path()
        .join("node_modules")
        .join("@lpm-registry")
        .join("cli")
        .join("lpm-rs");
    std::fs::create_dir_all(local.parent().unwrap()).expect("create local package path");
    std::fs::copy(support::lpm_binary(), &local).expect("copy project-local LPM");
    let tools = tempfile::tempdir().expect("create external manager tools");
    let marker = tools.path().join("installer-ran");
    let installer = tools.path().join("npm");
    std::fs::write(&installer, "#!/bin/sh\n: > \"$LPM_TEST_INSTALL_MARKER\"\n")
        .expect("write observable installer");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make observable installer executable");
    let launcher = tools.path().join("lpm");
    std::os::unix::fs::symlink(&local, launcher).expect("link global-looking launcher");

    let output = lpm_from_path(&project, &local)
        .arg("self-update")
        .env("PATH", tools.path())
        .env("LPM_TEST_INSTALL_MARKER", &marker)
        .output()
        .expect("run project-local self-update");

    assert!(!output.status.success());
    assert!(!marker.exists());
}

#[cfg(unix)]
#[test]
fn self_update_manager_does_not_inherit_code_injection_environment() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_stable_release(&project);
    let installation = npm_managed_lpm_path(&project);
    let tools = project.home().join("bin");
    std::fs::create_dir_all(&tools).expect("create global manager tools");
    symlink(&installation, tools.join("lpm")).expect("link public launcher to installation");
    let environment_record = tools.join("manager-environment");
    let bash_env = tools.join("bash-env");
    std::fs::write(&bash_env, "").expect("write inert BASH_ENV fixture");
    let installer = tools.join("npm");
    std::fs::write(
        &installer,
        format!(
            "#!/bin/sh\nif [ \"$1\" = prefix ]; then printf '%s\\n' '{}'; exit 0; fi\nprintf '%s|%s|%s' \"${{NODE_OPTIONS-unset}}\" \"${{BASH_ENV-unset}}\" \"${{RUBYOPT-unset}}\" > '{}'\n",
            project.home().display(),
            environment_record.display()
        ),
    )
    .expect("write environment-recording manager");
    std::fs::set_permissions(&installer, std::fs::Permissions::from_mode(0o755))
        .expect("make environment-recording manager executable");

    let output = lpm_from_path(&project, &installation)
        .arg("self-update")
        .env("PATH", &tools)
        .env("NODE_OPTIONS", "--require=/project/owned.js")
        .env("BASH_ENV", &bash_env)
        .env("RUBYOPT", "-r/project/owned.rb")
        .output()
        .expect("run self-update with hostile inherited environment");

    let environment = std::fs::read_to_string(&environment_record).unwrap_or_else(|error| {
        panic!(
            "manager must record its environment: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    assert_eq!(environment, "unset|unset|unset");
}

#[test]
fn self_update_human_cache_hit_uses_slim_status() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let current = read_current_version(&project);

    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": current,
        "lastCheck": now_secs(),
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed cache");

    let output = lpm(&project)
        .args(["self-update"])
        .output()
        .expect("failed to run lpm self-update");

    assert!(
        output.status.success(),
        "cache-hit on matching latest must exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Checking for updates")
            && stderr.contains("current")
            && stderr.contains("latest")
            && stderr.contains("✓ Done · already on latest version"),
        "self-update cache hit must use slim status output, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "self-update must not use cliclack spinner/gutter output, got:\n{stderr}",
    );
}

#[test]
fn self_update_human_cache_hit_applies_slim_color_roles_when_forced() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    let current = read_current_version(&project);

    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": current,
        "lastCheck": now_secs(),
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed cache");

    let output = lpm(&project)
        .args(["--color=always", "self-update"])
        .output()
        .expect("failed to run colored lpm self-update");

    assert!(
        output.status.success(),
        "colored cache-hit self-update must exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("\x1b[2mcurrent\x1b[22m")
            && stderr.contains("\x1b[2mlatest\x1b[22m")
            && stderr.contains("\x1b[32m")
            && stderr.contains("\x1b[33m"),
        "self-update should dim labels, green latest status, and yellow version targets, got:\n{stderr:?}",
    );
}

// ─── failure-backoff path ─────────────────────────────────────────────

#[test]
fn self_update_recent_failure_short_circuits_with_backoff_error() {
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);

    // Seed a recent failure so the backoff gate trips before probing.
    std::fs::create_dir_all(cache_path(&project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "lastFailureCheck": now_secs(),
    });
    std::fs::write(cache_path(&project), payload.to_string()).expect("seed cache");

    let output = lpm(&project)
        .args(["self-update"])
        .output()
        .expect("failed to run lpm self-update");

    assert!(
        !output.status.success(),
        "recent-failure backoff must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("last attempt failed") || stderr.contains("--refresh"),
        "stderr must mention the backoff condition + --refresh, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('◇'),
        "self-update backoff must not use cliclack spinner glyphs, got:\n{stderr}",
    );
}

/// Runs a standalone `lpm self-update` that must be refused, against release
/// endpoints that know no release, as a human and with `--json`.
#[cfg(unix)]
fn refused_standalone_self_update(
    project: &TempProject,
    standalone: &std::path::Path,
    releases: &str,
    channel: Option<&str>,
) -> (String, serde_json::Value) {
    let mut arguments = vec!["self-update"];
    if let Some(channel) = channel {
        arguments.extend(["--channel", channel]);
    }
    let run = |json: bool| {
        let mut command = lpm_from_path(project, standalone);
        command
            .env(
                "LPM_GITHUB_RELEASE_BY_TAG_URL_OVERRIDE",
                format!("{releases}/releases/tags/v{{tag}}"),
            )
            .env(
                "LPM_GITHUB_RELEASE_DOWNLOAD_URL_OVERRIDE",
                format!("{releases}/download/v{{tag}}/{{file}}"),
            );
        if json {
            command.arg("--json");
        }
        let output = command.args(&arguments).output().unwrap();
        assert!(
            !output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        output
    };
    let human = String::from_utf8(run(false).stderr).unwrap();
    let json = run(true);
    let envelope = serde_json::from_slice(&json.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&json.stdout),
            String::from_utf8_lossy(&json.stderr),
        )
    });
    (human, envelope)
}

#[cfg(unix)]
fn assert_refusal_names(human: &str, envelope: &serde_json::Value, installer: &str) {
    assert!(human.contains("Self-update refused"), "{human}");
    assert!(human.contains(installer), "{human}");
    assert_eq!(envelope["success"], false, "{envelope}");
    assert_eq!(envelope["error_code"], "self_update", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("self-update refused: ")),
        "{envelope}"
    );
    assert_eq!(
        envelope["next_steps"][0]["command"], installer,
        "{envelope}"
    );
}

/// Seeds update caches that name a newer release on both channels, so no
/// release lookup reaches the network.
#[cfg(unix)]
fn seed_newer_releases_on_both_channels(project: &TempProject) {
    std::fs::create_dir_all(cache_path(project).parent().unwrap()).expect("mkdir ~/.lpm");
    let payload = serde_json::json!({
        "latest": "99999.0.0",
        "lastCheck": now_secs(),
        "nightly": {
            "latest": "99999.0.0-nightly.20990101.1.0000000",
            "lastCheck": now_secs(),
        },
    });
    std::fs::write(cache_path(project), payload.to_string()).expect("seed update caches");
}

/// Reinstalling doesn't fix an installation directory any account can write
/// to, so that refusal names no installer and explains itself.
#[cfg(unix)]
#[tokio::test]
async fn refused_shared_writable_standalone_installation_names_no_reinstall() {
    use std::os::unix::fs::PermissionsExt as _;

    let releases = support::mock_registry::MockRegistry::start().await;
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_releases_on_both_channels(&project);
    let bin = project.home().join(".lpm").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let standalone = bin.join("lpm");
    std::fs::copy(support::lpm_binary(), &standalone).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();

    let (human, envelope) =
        refused_standalone_self_update(&project, &standalone, &releases.url(), None);

    assert!(human.contains("Self-update refused"), "{human}");
    assert!(
        human.contains("shared-writable install directory"),
        "{human}"
    );
    assert!(!human.contains("cli.lpm.dev/install"), "{human}");
    assert_eq!(envelope["error_code"], "self_update", "{envelope}");
    assert!(envelope.get("next_steps").is_none(), "{envelope}");
}

/// A macOS standalone install updates only from the installer's app-bundle
/// layout, so a copy outside it names the installer, which puts LPM CLI there
/// and keeps the user's settings.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn standalone_install_outside_the_installer_layout_names_the_installer_for_its_channel() {
    let releases = support::mock_registry::MockRegistry::start().await;
    for (channel, installer) in [
        (
            None,
            "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable sh",
        ),
        (
            Some("nightly"),
            "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=nightly sh",
        ),
    ] {
        let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
        seed_newer_releases_on_both_channels(&project);
        let bin = project.home().join(".lpm").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let standalone = bin.join("lpm");
        std::fs::copy(support::lpm_binary(), &standalone).unwrap();

        let (human, envelope) =
            refused_standalone_self_update(&project, &standalone, &releases.url(), channel);

        assert!(human.contains("require execution from"), "{human}");
        assert_refusal_names(&human, &envelope, installer);
        if channel.is_none() {
            let mut snapshot = envelope;
            snapshot["error"] = serde_json::json!("<reason>");
            insta::assert_json_snapshot!(snapshot, @r#"
            {
              "schema_version": 1,
              "success": false,
              "error": "<reason>",
              "error_code": "self_update",
              "next_steps": [
                {
                  "description": "Reinstall LPM CLI with the official installer, which verifies the release itself and keeps your settings",
                  "command": "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable sh"
                }
              ],
              "remediation": {
                "actor": "human",
                "summary": "Reinstall LPM CLI with the official installer, which verifies the release itself and keeps your settings",
                "command": "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable sh"
              }
            }
            "#);
        }
    }
}

/// A release the updater couldn't verify is reinstalled only through a check
/// that authenticates its publisher: the app's Developer ID signature on
/// macOS, and on Linux the release's Sigstore signature, which the installer
/// checks only when told to require it.
#[cfg(unix)]
#[tokio::test]
async fn standalone_release_refused_by_verification_names_an_installer_that_authenticates_it() {
    let releases = support::mock_registry::MockRegistry::start().await;
    let project = TempProject::empty(r#"{"name":"su","version":"1.0.0"}"#);
    seed_newer_releases_on_both_channels(&project);
    let standalone = if cfg!(target_os = "macos") {
        project
            .home()
            .join(".lpm/libexec/LPM CLI.app/Contents/MacOS/lpm-rs")
    } else {
        project.home().join(".lpm/bin/lpm")
    };
    std::fs::create_dir_all(standalone.parent().unwrap()).unwrap();
    std::fs::copy(support::lpm_binary(), &standalone).unwrap();

    let (human, envelope) =
        refused_standalone_self_update(&project, &standalone, &releases.url(), None);

    let installer = if cfg!(target_os = "macos") {
        "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable sh"
    } else {
        "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable LPM_INSTALL_REQUIRE_SIGSTORE=1 sh"
    };
    assert_refusal_names(&human, &envelope, installer);
    // The manifest, its Sigstore bundle and the release are fetched together,
    // so whichever the mock refuses first names the reason.
    assert!(
        human.contains("no release at tag v99999.0.0")
            || human.contains("release v99999.0.0 does not ship SHA256SUMS.txt")
            || human.contains(
                "release v99999.0.0 ships SHA256SUMS.txt but not SHA256SUMS.txt.sigstore"
            ),
        "the refusal must come from verifying the release: {human}"
    );
    if cfg!(not(target_os = "macos")) {
        let mut snapshot = envelope;
        snapshot["error"] = serde_json::json!("<reason>");
        insta::assert_json_snapshot!(snapshot, @r#"
        {
          "schema_version": 1,
          "success": false,
          "error": "<reason>",
          "error_code": "self_update",
          "next_steps": [
            {
              "description": "If this release keeps failing verification, install cosign and reinstall LPM CLI with the official installer, which then checks the release's signature itself and keeps your settings",
              "command": "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable LPM_INSTALL_REQUIRE_SIGSTORE=1 sh"
            }
          ],
          "remediation": {
            "actor": "human",
            "summary": "If this release keeps failing verification, install cosign and reinstall LPM CLI with the official installer, which then checks the release's signature itself and keeps your settings",
            "command": "curl -fsSL https://cli.lpm.dev/install | LPM_INSTALL_CHANNEL=stable LPM_INSTALL_REQUIRE_SIGSTORE=1 sh"
          }
        }
        "#);
    }
}

// ─── release-workflow signing gate ────────────────────────────────────

const V0_84_0_SOURCE_COMMIT: &str = "35edeab28d25a6851519629e99e478c3cd810c3a";

/// The published v0.84.0 `SHA256SUMS.txt` and its Sigstore bundle,
/// signed by `release.yml` at `refs/heads/main`.
fn v0_84_0_release_assets() -> (std::path::PathBuf, std::path::PathBuf) {
    let cli_fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/lpm-cli/tests/fixtures");
    let sigstore_fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/lpm-sigstore/tests/fixtures");
    (
        cli_fixtures.join("release_manifests/lpm-v0.84.0-SHA256SUMS.txt"),
        sigstore_fixtures.join("sigstore_bundles/21-real-lpm-release-v0.84.0.json"),
    )
}

fn internal_verify_release(
    project: &TempProject,
    version: &str,
    manifest: &std::path::Path,
    release_commit: &str,
) -> std::process::Output {
    let (_, bundle) = v0_84_0_release_assets();
    lpm(project)
        .args(["--json", "internal-verify-release", version, "--manifest"])
        .arg(manifest)
        .arg("--bundle")
        .arg(bundle)
        .args([
            "--published-at",
            "2026-11-02T04:06:07Z",
            "--release-commit",
            release_commit,
        ])
        .output()
        .expect("failed to run lpm internal-verify-release")
}

#[test]
fn internal_verify_release_accepts_published_main_signed_stable_release() {
    let project = TempProject::empty(r#"{"name":"release-gate"}"#);
    let (manifest, _) = v0_84_0_release_assets();
    let output = internal_verify_release(&project, "0.84.0", &manifest, V0_84_0_SOURCE_COMMIT);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the published v0.84.0 assets must pass the self-update policy\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(output.stderr.is_empty(), "JSON mode must keep stderr empty");
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("internal-verify-release --json must be JSON: {e}\n{stdout}"));
    assert_eq!(envelope["workflow_ref"], "refs/heads/main");
    assert_eq!(envelope["source_commit"], V0_84_0_SOURCE_COMMIT);
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "success": true,
      "version": "0.84.0",
      "publisher": "github:lpm-dev/rust-client",
      "workflow_path": ".github/workflows/release.yml",
      "workflow_ref": "refs/heads/main",
      "source_commit": "35edeab28d25a6851519629e99e478c3cd810c3a",
      "integrated_time": "2026-11-02T04:04:45+00:00",
      "log_index": 3637620348,
      "log_id": "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=",
      "leaf_cert_sha256": "sha256-e4049a695828e873021454b01391d022dec03b3d4dcf4879a4e3fd946990ade8",
      "manifest_sha256": "f0375a712ab9651a59458c7847e8e8dbcff125ebac8b7c8c2be515cc1ce36a30",
      "assets": [
        {
          "name": "lpm-darwin-arm64.zip",
          "sha256": "bda4ed0a0ac94b7906fac74e4b43e353017a845cc75dcf35e6ac285c9e76e4c9"
        },
        {
          "name": "lpm-darwin-x64.zip",
          "sha256": "1ec90ef232d5028e5b8654351390cb2dfa2e35b41f35b9685aadbcf526e2ce60"
        },
        {
          "name": "lpm-linux-arm64",
          "sha256": "3b6fd404a9db119f4ca3925d40871ab1ae7ead8b91730e67cf80f20fdd1e0b7b"
        },
        {
          "name": "lpm-linux-x64",
          "sha256": "c6a40efa82e90de9fe1dd386cc144834287f74d3da62a0df1e2892dd93124eb3"
        },
        {
          "name": "lpm-linux-x64-musl",
          "sha256": "0aa7681ed5e1197bed9665f440bbefd04325150577b1f9fd9f695042848ccafd"
        },
        {
          "name": "lpm-sandbox-helper-win32-x64.exe",
          "sha256": "98231b59cf1419f5a7c7fc27fae2ba0ad06cb817bb84276b79c8c4c47c8a4a05"
        },
        {
          "name": "lpm-win32-x64.exe",
          "sha256": "4932f6babee63eb0c4b94a45e6443a24af81443a368b15f1fbd397e18397d703"
        }
      ]
    }
    "#);
}

#[test]
fn internal_verify_release_refuses_release_whose_tag_targets_another_commit() {
    let project = TempProject::empty(r#"{"name":"release-gate"}"#);
    let (manifest, _) = v0_84_0_release_assets();
    let output = internal_verify_release(
        &project,
        "0.84.0",
        &manifest,
        "1e98fb8efbcc00f620678fc8091b512ed503768f",
    );

    assert!(
        !output.status.success(),
        "a mismatched release commit must fail the gate"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("failure must still be a JSON envelope: {e}\n{stdout}"));
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "self_update");
    let error = envelope["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("targets `1e98fb8efbcc00f620678fc8091b512ed503768f`")
            && error.contains(V0_84_0_SOURCE_COMMIT),
        "error must name both commits, got: {error}"
    );
}

#[test]
fn internal_verify_release_refuses_manifest_that_differs_from_attestation() {
    let project = TempProject::empty(r#"{"name":"release-gate"}"#);
    let (manifest, _) = v0_84_0_release_assets();
    let mut tampered = std::fs::read(&manifest).expect("read v0.84.0 manifest fixture");
    tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
    let tampered_path = project.path().join("SHA256SUMS.txt");
    std::fs::write(&tampered_path, tampered).expect("write tampered manifest");

    let output = internal_verify_release(&project, "0.84.0", &tampered_path, V0_84_0_SOURCE_COMMIT);

    assert!(
        !output.status.success(),
        "a tampered manifest must fail the gate"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("failure must still be a JSON envelope");
    assert_eq!(envelope["error_code"], "self_update");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("may be tampered")),
        "{envelope}"
    );
}

#[test]
fn internal_verify_release_rejects_tag_prefixed_version() {
    let project = TempProject::empty(r#"{"name":"release-gate"}"#);
    let (manifest, _) = v0_84_0_release_assets();
    let output = internal_verify_release(&project, "v0.84.0", &manifest, V0_84_0_SOURCE_COMMIT);

    assert_eq!(
        output.status.code(),
        Some(2),
        "clap must reject the version"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("usage errors are JSON under --json");
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["value"], "v0.84.0");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("expected the canonical version `0.84.0`")),
        "{envelope}"
    );
}

#[test]
fn internal_verify_release_reports_human_summary_on_stderr() {
    let project = TempProject::empty(r#"{"name":"release-gate"}"#);
    let (manifest, bundle) = v0_84_0_release_assets();
    let output = lpm(&project)
        .args(["internal-verify-release", "0.84.0", "--manifest"])
        .arg(&manifest)
        .arg("--bundle")
        .arg(&bundle)
        .args([
            "--published-at",
            "2026-11-02T04:06:07Z",
            "--release-commit",
            V0_84_0_SOURCE_COMMIT,
        ])
        .output()
        .expect("failed to run lpm internal-verify-release");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(output.stdout.is_empty(), "human output belongs on stderr");
    assert!(
        stderr.contains("v0.84.0 satisfies the self-update signing policy")
            && stderr.contains(".github/workflows/release.yml@refs/heads/main")
            && stderr.contains(V0_84_0_SOURCE_COMMIT),
        "{stderr}"
    );
}
