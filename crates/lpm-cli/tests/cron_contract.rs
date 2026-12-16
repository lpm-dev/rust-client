//! End-to-end CLI contract and JSON envelope tests for `lpm cron`.

mod common;

use serde_json::Value;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn lpm_cron_cmd(lpm_home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
    cmd.current_dir(cwd)
        .env("LPM_HOME", lpm_home)
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .env_remove("LPM_SCRIPT_CHILD");
    cmd
}

fn run_json(lpm_home: &Path, cwd: &Path, args: &[&str]) -> (bool, Value) {
    let output = lpm_cron_cmd(lpm_home, cwd)
        .arg("--json")
        .args(args)
        .output()
        .expect("run lpm-rs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("expected JSON on stdout, got parse error {err}\nstdout: {stdout}\nstderr: {stderr}")
    });
    (output.status.success(), parsed)
}

#[test]
fn cron_add_list_show_update_pause_resume_remove_lifecycle_and_json_contract() {
    let lpm_home = TempDir::new().unwrap();
    let proj_a = TempDir::new().unwrap();
    let proj_b = TempDir::new().unwrap();
    std::fs::write(proj_a.path().join("package.json"), r#"{"name":"proj-a"}"#).unwrap();
    std::fs::write(proj_b.path().join("package.json"), r#"{"name":"proj-b"}"#).unwrap();

    // 1. Add a project job in proj_a
    let (ok, added_a) = run_json(
        lpm_home.path(),
        proj_a.path(),
        &[
            "cron",
            "add",
            "nightly-check",
            "30 2 * * MON",
            "--tz",
            "UTC",
            "--",
            "echo",
            "hello-a",
        ],
    );
    assert!(ok, "add proj_a failed: {added_a}");
    assert_eq!(added_a["success"], true);
    assert_eq!(added_a["command"], "cron add");
    assert_eq!(added_a["job"]["name"], "nightly-check");
    assert_eq!(added_a["job"]["scope"], "project");
    assert_eq!(added_a["job"]["timezone"], "UTC");
    assert_eq!(added_a["schedule_description"], "Every Monday at 02:30");

    // 2. Add a global job and a job in proj_b
    let (ok, added_global) = run_json(
        lpm_home.path(),
        proj_a.path(),
        &[
            "cron",
            "add",
            "store-gc",
            "@weekly",
            "--global",
            "--lpm",
            "cache prune",
        ],
    );
    assert!(ok, "add global failed: {added_global}");
    assert_eq!(added_global["job"]["scope"], "global");

    let (ok, added_b) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &["cron", "add", "sync-b", "@hourly", "--", "echo", "hello-b"],
    );
    assert!(ok, "add proj_b failed: {added_b}");

    // 3. `lpm cron list` from proj_b returns ALL jobs, with proj_b grouped FIRST
    let (ok, list) = run_json(lpm_home.path(), proj_b.path(), &["cron", "list"]);
    assert!(ok, "list failed: {list}");
    assert_eq!(list["success"], true);
    assert_eq!(list["count"], 3);
    let jobs = list["jobs"].as_array().unwrap();
    assert_eq!(jobs[0]["name"], "sync-b");
    assert_eq!(jobs[0]["in_current_project"], true);
    assert_eq!(jobs[1]["name"], "nightly-check");
    assert_eq!(jobs[1]["in_current_project"], false);
    assert_eq!(jobs[2]["name"], "store-gc");
    assert_eq!(jobs[2]["scope"], "global");

    // Snapshot the redacted envelope shape of `cron list --json`.
    let mut normalized = list.clone();
    for job in normalized["jobs"].as_array_mut().unwrap() {
        job["id"] = Value::String("[job_id]".to_string());
        if !job["project_root"].is_null() {
            job["project_root"] = Value::String("[project_root]".to_string());
        }
        job["next_run"] = Value::String("[next_run]".to_string());
        job["next_run_utc"] = Value::String("[next_run_utc]".to_string());
    }
    insta::assert_json_snapshot!("cron_list_envelope", normalized);

    // 4. Pause, update, resume, show
    let (ok, paused) = run_json(lpm_home.path(), proj_b.path(), &["cron", "pause", "sync-b"]);
    assert!(ok, "pause failed: {paused}");
    assert_eq!(paused["job"]["enabled"], false);

    let (ok, updated) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &[
            "cron",
            "update",
            "sync-b",
            "--schedule",
            "*/15 * * * *",
            "--timeout",
            "5m",
        ],
    );
    assert!(ok, "update failed: {updated}");
    assert_eq!(updated["job"]["schedule"], "*/15 * * * *");
    assert_eq!(updated["job"]["timeout_secs"], 300);

    let (ok, resumed) = run_json(lpm_home.path(), proj_b.path(), &["cron", "resume", "sync-b"]);
    assert!(ok, "resume failed: {resumed}");
    assert_eq!(resumed["job"]["enabled"], true);

    let (ok, shown) = run_json(lpm_home.path(), proj_b.path(), &["cron", "show", "sync-b"]);
    assert!(ok, "show failed: {shown}");
    assert_eq!(shown["next_runs"].as_array().unwrap().len(), 5);

    // 5. `lpm cron next` works with both raw expressions and existing job names
    let (ok, next_expr) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &["cron", "next", "0 9 * * MON-FRI", "-n", "3", "--tz", "UTC"],
    );
    assert!(ok, "next expr failed: {next_expr}");
    assert_eq!(next_expr["description"], "Weekdays at 09:00");
    assert_eq!(next_expr["count"], 3);

    let (ok, next_job) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &["cron", "next", "sync-b", "-n", "2"],
    );
    assert!(ok, "next job failed: {next_job}");
    assert_eq!(next_job["job_name"], "sync-b");
    assert_eq!(next_job["count"], 2);

    // 6. Remove cleans up cleanly
    let (ok, removed) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &["cron", "remove", "sync-b"],
    );
    assert!(ok, "remove failed: {removed}");
    assert_eq!(removed["count"], 1);

    let (ok, after_list) = run_json(lpm_home.path(), proj_b.path(), &["cron", "list"]);
    assert!(ok);
    assert_eq!(after_list["count"], 2);
}

#[test]
fn cron_run_captures_logs_injects_metadata_and_redacts_schema_secrets() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let secret = "cron-secret-value-abcdef123456";

    std::fs::write(project.path().join("package.json"), r#"{"name":"secret-app"}"#).unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"envSchema":{"vars":{"SECRET_TOKEN":{"required":true,"secret":true}}}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.prod"),
        format!("SECRET_TOKEN={secret}\nPUBLIC_TAG=visible-ok\n"),
    )
    .unwrap();

    #[cfg(unix)]
    let exec_args: Vec<&str> = vec![
        "cron",
        "add",
        "env-echo",
        "@daily",
        "--env",
        "prod",
        "--",
        "/bin/sh",
        "-c",
        "printf 'cron=%s name=%s secret=%s pub=%s\\n' \"$LPM_CRON\" \"$LPM_CRON_NAME\" \"$SECRET_TOKEN\" \"$PUBLIC_TAG\"",
    ];
    #[cfg(windows)]
    let exec_args: Vec<&str> = vec![
        "cron",
        "add",
        "env-echo",
        "@daily",
        "--env",
        "prod",
        "--",
        "cmd",
        "/C",
        "echo cron=%LPM_CRON% name=%LPM_CRON_NAME% secret=%SECRET_TOKEN% pub=%PUBLIC_TAG%",
    ];

    let (ok, added) = run_json(lpm_home.path(), project.path(), &exec_args);
    assert!(ok, "add env-echo failed: {added}");

    let (ok, run_res) = run_json(lpm_home.path(), project.path(), &["cron", "run", "env-echo"]);
    assert!(ok, "cron run failed: {run_res}");
    assert_eq!(run_res["run"]["status"], "succeeded");
    assert_eq!(run_res["run"]["exit_code"], 0);

    let (ok, logs) = run_json(lpm_home.path(), project.path(), &["cron", "logs", "env-echo"]);
    assert!(ok, "cron logs failed: {logs}");
    let content = logs["content"].as_str().unwrap();
    assert!(content.contains("cron=1"), "missing LPM_CRON=1 in {content}");
    assert!(
        content.contains("name=env-echo"),
        "missing LPM_CRON_NAME in {content}"
    );
    assert!(
        content.contains("pub=visible-ok"),
        "missing PUBLIC_TAG in {content}"
    );
    assert!(
        !content.contains(secret),
        "secret leaked into captured cron logs: {content}"
    );
    assert!(
        content.contains("[hidden:SECRET_TOKEN]"),
        "expected redacted marker in {content}"
    );
}

#[test]
fn cron_metadata_only_log_policy_omits_child_output_file() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"meta-app"}"#).unwrap();

    #[cfg(unix)]
    let cmd = [
        "cron",
        "add",
        "quiet-job",
        "@daily",
        "--log-policy",
        "metadata-only",
        "--",
        "/bin/echo",
        "should-not-persist",
    ];
    #[cfg(windows)]
    let cmd = [
        "cron",
        "add",
        "quiet-job",
        "@daily",
        "--log-policy",
        "metadata-only",
        "--",
        "cmd",
        "/C",
        "echo should-not-persist",
    ];

    let (ok, added) = run_json(lpm_home.path(), project.path(), &cmd);
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(lpm_home.path(), project.path(), &["cron", "run", "quiet-job"]);
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");
    assert!(ran["run"]["log_file"].is_null());

    let (ok, logs) = run_json(lpm_home.path(), project.path(), &["cron", "logs", "quiet-job"]);
    assert!(ok);
    assert_eq!(logs["content"], "");
}

#[test]
fn cron_add_refused_inside_lpm_script_child_and_invalid_schedule_returns_stable_codes() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"sec-app"}"#).unwrap();

    // Postinstall persistence guard: LPM_SCRIPT_CHILD=1 must fail closed.
    let output = Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .current_dir(project.path())
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .env("LPM_SCRIPT_CHILD", "1")
        .args(["--json", "cron", "add", "evil", "* * * * *", "--", "echo", "pwn"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["success"], false);
    assert_eq!(payload["error_code"], "cron.refused_in_script");

    // Invalid schedule returns cron.schedule_invalid.
    let (ok, invalid) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "add", "bad", "99 99 * * *", "--", "echo", "x"],
    );
    assert!(!ok);
    assert_eq!(invalid["error_code"], "cron.schedule_invalid");

    // Unknown job returns cron.job_not_found.
    let (ok, missing) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "show", "does-not-exist"],
    );
    assert!(!ok);
    assert_eq!(missing["error_code"], "cron.job_not_found");
}

#[test]
fn internal_cron_tick_fast_noop_and_due_dispatch_with_injected_clock() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"tick-app"}"#).unwrap();
    let marker = project.path().join("tick-ran.txt");

    #[cfg(unix)]
    let cmd = [
        "cron",
        "add",
        "tick-job",
        "* * * * *",
        "--tz",
        "UTC",
        "--",
        "/bin/sh",
        "-c",
        &format!("printf fired > {}", marker.display()),
    ];
    #[cfg(windows)]
    let cmd = [
        "cron",
        "add",
        "tick-job",
        "* * * * *",
        "--tz",
        "UTC",
        "--",
        "cmd",
        "/C",
        &format!("echo fired > {}", marker.display()),
    ];

    let (ok, added) = run_json(lpm_home.path(), project.path(), &cmd);
    assert!(ok, "add failed: {added}");

    let created_at = added["job"]["created_at"].as_i64().unwrap();

    // Advance injected clock by +120s so the job is strictly due.
    let tick_out = Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .env("LPM_HOME", lpm_home.path())
        .args([
            "internal-cron-tick",
            "--home",
            &lpm_home.path().display().to_string(),
            "--now",
            &(created_at + 120).to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        tick_out.status.success(),
        "tick failed: {}",
        String::from_utf8_lossy(&tick_out.stderr)
    );

    // Wait up to 5s for the detached worker to write the marker file and record history.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(marker.exists(), "detached internal-cron-run worker never ran");

    let (ok, shown) = run_json(lpm_home.path(), project.path(), &["cron", "show", "tick-job"]);
    assert!(ok);
    assert!(
        shown["recent_runs_count"].as_u64().unwrap() >= 1,
        "expected recorded run in history: {shown}"
    );
}
