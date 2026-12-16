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

    let (ok, resumed) = run_json(
        lpm_home.path(),
        proj_b.path(),
        &["cron", "resume", "sync-b"],
    );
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

    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"secret-app"}"#,
    )
    .unwrap();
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

    let (ok, run_res) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "env-echo"],
    );
    assert!(ok, "cron run failed: {run_res}");
    assert_eq!(run_res["run"]["status"], "succeeded");
    assert_eq!(run_res["run"]["exit_code"], 0);

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "env-echo"],
    );
    assert!(ok, "cron logs failed: {logs}");
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("cron=1"),
        "missing LPM_CRON=1 in {content}"
    );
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
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"meta-app"}"#,
    )
    .unwrap();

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

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "quiet-job"],
    );
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");
    assert!(ran["run"]["log_file"].is_null());

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "quiet-job"],
    );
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
        .args([
            "--json",
            "cron",
            "add",
            "evil",
            "* * * * *",
            "--",
            "echo",
            "pwn",
        ])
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
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"tick-app"}"#,
    )
    .unwrap();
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
    let job_id = added["job"]["id"].as_str().unwrap();
    let runs_file = lpm_home
        .path()
        .join("cron")
        .join("runs")
        .join(format!("{job_id}.jsonl"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while (!marker.exists() || !runs_file.exists()) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        marker.exists(),
        "detached internal-cron-run worker never ran"
    );
    assert!(
        runs_file.exists(),
        "detached internal-cron-run worker never recorded history"
    );

    let (ok, shown) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "show", "tick-job"],
    );
    assert!(ok);
    assert!(
        shown["recent_runs_count"].as_u64().unwrap() >= 1,
        "expected recorded run in history: {shown}"
    );
}

#[test]
fn cron_logs_handles_non_utf8_bytes_bulk_remove_requires_yes_and_next_preserves_ambiguity() {
    let lpm_home = TempDir::new().unwrap();
    let proj_a = TempDir::new().unwrap();
    let proj_b = TempDir::new().unwrap();
    let proj_c = TempDir::new().unwrap();
    std::fs::write(proj_a.path().join("package.json"), r#"{"name":"a"}"#).unwrap();
    std::fs::write(proj_b.path().join("package.json"), r#"{"name":"b"}"#).unwrap();
    std::fs::write(proj_c.path().join("package.json"), r#"{"name":"c"}"#).unwrap();

    // Add two jobs with the same name in different projects.
    #[cfg(unix)]
    let add_a_args = ["cron", "add", "dup", "@daily", "--", "/bin/echo", "a"];
    #[cfg(windows)]
    let add_a_args = ["cron", "add", "dup", "@daily", "--", "cmd", "/C", "echo a"];
    #[cfg(unix)]
    let add_b_args = ["cron", "add", "dup", "@hourly", "--", "/bin/echo", "b"];
    #[cfg(windows)]
    let add_b_args = ["cron", "add", "dup", "@hourly", "--", "cmd", "/C", "echo b"];

    let (ok, added_a) = run_json(lpm_home.path(), proj_a.path(), &add_a_args);
    assert!(ok, "add a failed: {added_a}");
    let (ok, added_b) = run_json(lpm_home.path(), proj_b.path(), &add_b_args);
    assert!(ok, "add b failed: {added_b}");

    // From unrelated proj_c, `cron next dup` must preserve `cron.name_ambiguous`.
    let (ok, next_amb) = run_json(lpm_home.path(), proj_c.path(), &["cron", "next", "dup"]);
    assert!(!ok);
    assert_eq!(next_amb["error_code"], "cron.name_ambiguous");

    // Moving `dup` from proj_a to proj_b via `update --cwd` must fail with `cron.job_exists`.
    let (ok, collide) = run_json(
        lpm_home.path(),
        proj_a.path(),
        &[
            "cron",
            "update",
            "dup",
            "--cwd",
            &proj_b.path().display().to_string(),
        ],
    );
    assert!(!ok);
    assert_eq!(collide["error_code"], "cron.job_exists");

    // Bulk remove without `--yes` in non-interactive JSON mode must fail with `cron.confirmation_required`.
    let id_a = added_a["job"]["id"].as_str().unwrap().to_string();
    let id_b = added_b["job"]["id"].as_str().unwrap().to_string();
    let (ok, bulk_no_yes) = run_json(
        lpm_home.path(),
        proj_c.path(),
        &["cron", "remove", &id_a, &id_b],
    );
    assert!(!ok);
    assert_eq!(bulk_no_yes["error_code"], "cron.confirmation_required");

    // Write invalid UTF-8 bytes to a job's log and ensure `cron logs` decodes lossily instead of failing.
    let (ok, ran) = run_json(lpm_home.path(), proj_a.path(), &["cron", "run", &id_a]);
    assert!(ok, "run failed: {ran}");
    let log_name = ran["run"]["log_file"].as_str().unwrap();
    let log_path = lpm_home
        .path()
        .join("cron")
        .join("logs")
        .join(&id_a)
        .join(log_name);
    std::fs::write(&log_path, b"prefix-\xff\xfe-suffix\n").unwrap();
    let (ok, logs) = run_json(lpm_home.path(), proj_a.path(), &["cron", "logs", &id_a]);
    assert!(ok, "logs failed on non-UTF-8: {logs}");
    let content = logs["content"].as_str().unwrap();
    assert!(content.contains("prefix-"));
    assert!(content.contains("-suffix"));

    // Bulk remove WITH `--yes` succeeds.
    let (ok, bulk_yes) = run_json(
        lpm_home.path(),
        proj_c.path(),
        &["cron", "remove", &id_a, &id_b, "--yes"],
    );
    assert!(ok, "bulk remove with --yes failed: {bulk_yes}");
    assert_eq!(bulk_yes["count"], 2);
}

#[test]
fn cron_doctor_reports_corrupt_registry_instead_of_silently_passing() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"doc-app"}"#).unwrap();

    let cron_dir = lpm_home.path().join("cron");
    std::fs::create_dir_all(&cron_dir).unwrap();
    std::fs::write(cron_dir.join("jobs.json"), "{ not valid json").unwrap();

    let (_, doc) = run_json(lpm_home.path(), project.path(), &["doctor", "--all"]);
    let checks = doc["checks"].as_array().expect("doctor checks array");
    assert!(
        checks
            .iter()
            .any(|c| c["code"] == "cron_registry_corrupt" && c["severity"] == "fail"),
        "expected cron_registry_corrupt fail check in doctor output: {checks:?}"
    );
}

#[test]
fn cron_json_contract_snapshots_cover_all_subcommands() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"snap-app"}"#,
    )
    .unwrap();

    fn redact_job(job: &mut Value) {
        if let Some(obj) = job.as_object_mut() {
            if obj.contains_key("id") {
                obj.insert("id".into(), Value::String("[job_id]".into()));
            }
            if obj.get("project_root").is_some_and(|v| !v.is_null()) {
                obj.insert(
                    "project_root".into(),
                    Value::String("[project_root]".into()),
                );
            }
            if obj.contains_key("created_at") {
                obj.insert("created_at".into(), Value::String("[ts]".into()));
            }
            if obj.contains_key("updated_at") {
                obj.insert("updated_at".into(), Value::String("[ts]".into()));
            }
        }
    }

    fn redact_run(run: &mut Value) {
        if let Some(obj) = run.as_object_mut() {
            for k in [
                "run_id",
                "job_id",
                "slot_utc",
                "started_at_utc",
                "ended_at_utc",
                "duration_ms",
                "log_file",
                "lpm_version",
            ] {
                if obj.get(k).is_some_and(|v| !v.is_null()) {
                    obj.insert(k.into(), Value::String(format!("[{k}]")));
                }
            }
        }
    }

    #[cfg(unix)]
    let add_args = [
        "cron",
        "add",
        "snap-job",
        "0 9 * * MON-FRI",
        "--tz",
        "UTC",
        "--",
        "/bin/echo",
        "hi",
    ];
    #[cfg(windows)]
    let add_args = [
        "cron",
        "add",
        "snap-job",
        "0 9 * * MON-FRI",
        "--tz",
        "UTC",
        "--",
        "cmd",
        "/C",
        "echo hi",
    ];

    let (ok, mut added) = run_json(lpm_home.path(), project.path(), &add_args);
    assert!(ok, "add failed: {added}");
    redact_job(&mut added["job"]);
    added["job"]["target_summary"] = Value::String("[cmd]".into());
    added["backend"] = Value::String("[backend]".into());
    added["next_runs"] = Value::Array(vec![Value::String("[next]".into())]);
    added["warnings"] = Value::Array(vec![]);
    insta::assert_json_snapshot!("cron_add_envelope", added);

    let (ok, mut paused) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "pause", "snap-job"],
    );
    assert!(ok);
    redact_job(&mut paused["job"]);
    paused["job"]["target_summary"] = Value::String("[cmd]".into());
    insta::assert_json_snapshot!("cron_pause_envelope", paused);

    let (ok, mut resumed) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "resume", "snap-job"],
    );
    assert!(ok);
    redact_job(&mut resumed["job"]);
    resumed["job"]["target_summary"] = Value::String("[cmd]".into());
    insta::assert_json_snapshot!("cron_resume_envelope", resumed);

    let (ok, mut updated) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "update", "snap-job", "--timeout", "10m"],
    );
    assert!(ok);
    redact_job(&mut updated["job"]);
    updated["job"]["target_summary"] = Value::String("[cmd]".into());
    insta::assert_json_snapshot!("cron_update_envelope", updated);

    let (ok, mut ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "snap-job"],
    );
    assert!(ok, "run failed: {ran}");
    redact_job(&mut ran["job"]);
    ran["job"]["target_summary"] = Value::String("[cmd]".into());
    redact_run(&mut ran["run"]);
    insta::assert_json_snapshot!("cron_run_envelope", ran);

    let (ok, mut shown) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "show", "snap-job"],
    );
    assert!(ok);
    redact_job(&mut shown["job"]);
    shown["job"]["target_summary"] = Value::String("[cmd]".into());
    shown["next_runs"] = Value::Array(vec![Value::String("[next]".into())]);
    for r in shown["recent_runs"].as_array_mut().unwrap() {
        redact_run(r);
    }
    insta::assert_json_snapshot!("cron_show_envelope", shown);

    let (ok, mut logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "snap-job"],
    );
    assert!(ok);
    logs["job_id"] = Value::String("[job_id]".into());
    redact_run(&mut logs["run"]);
    logs["content"] = Value::String(logs["content"].as_str().unwrap().trim().to_string());
    insta::assert_json_snapshot!("cron_logs_envelope", logs);

    let (ok, mut next) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "next", "snap-job", "-n", "2"],
    );
    assert!(ok);
    next["next_runs"] = Value::Array(vec![Value::String("[next]".into())]);
    next["next_runs_utc"] = Value::Array(vec![Value::String("[ts]".into())]);
    insta::assert_json_snapshot!("cron_next_envelope", next);

    let (ok, mut repaired) = run_json(lpm_home.path(), project.path(), &["cron", "repair"]);
    assert!(ok);
    repaired["backend"] = Value::String("[backend]".into());
    repaired["executable"] = Value::String("[exe]".into());
    insta::assert_json_snapshot!("cron_repair_envelope", repaired);

    let (ok, mut removed) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "remove", "snap-job"],
    );
    assert!(ok);
    for j in removed["removed"].as_array_mut().unwrap() {
        redact_job(j);
        j["target_summary"] = Value::String("[cmd]".into());
    }
    insta::assert_json_snapshot!("cron_remove_envelope", removed);
}

#[test]
fn cron_overlap_replace_records_replaced_status_and_message() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"rep-app"}"#).unwrap();

    let first_flag = project.path().join("first.flag");
    #[cfg(unix)]
    let script = format!(
        "if [ ! -f '{}' ]; then touch '{}'; sleep 30; fi; echo second-ok",
        first_flag.display(),
        first_flag.display()
    );
    #[cfg(unix)]
    let add_args: Vec<&str> = vec![
        "cron",
        "add",
        "rep-job",
        "@daily",
        "--overlap",
        "replace",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ];
    #[cfg(windows)]
    let script = format!(
        "if not exist \"{}\" (echo 1 > \"{}\" & ping -n 31 127.0.0.1 >nul) & echo second-ok",
        first_flag.display(),
        first_flag.display()
    );
    #[cfg(windows)]
    let add_args: Vec<&str> = vec![
        "cron",
        "add",
        "rep-job",
        "@daily",
        "--overlap",
        "replace",
        "--",
        "cmd",
        "/C",
        &script,
    ];

    let (ok, added) = run_json(lpm_home.path(), project.path(), &add_args);
    assert!(ok, "add rep-job failed: {added}");
    let job_id = added["job"]["id"].as_str().unwrap().to_string();
    let pid_file = lpm_home
        .path()
        .join("cron")
        .join("locks")
        .join(format!("{job_id}.pid"));

    // Start Run #1 in the background; it creates `first.flag` and sleeps 30s.
    let run1_child = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["--json", "cron", "run", "rep-job"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn run 1");

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while (!first_flag.exists() || !pid_file.exists()) && std::time::Instant::now() < wait_deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(first_flag.exists(), "run 1 never started its child");
    assert!(pid_file.exists(), "run 1 never wrote its pid file");

    // Start Run #2 synchronously: replaces Run #1 and completes immediately.
    let (ok2, run2) = run_json(lpm_home.path(), project.path(), &["cron", "run", "rep-job"]);
    assert!(ok2, "run 2 failed: {run2}");
    assert_eq!(run2["run"]["status"], "succeeded");
    let run2_id = run2["run"]["run_id"].as_str().unwrap();

    // Collect Run #1's JSON output.
    let run1_out = run1_child.wait_with_output().expect("wait run 1");
    let run1: Value = serde_json::from_slice(&run1_out.stdout).unwrap_or_else(|err| {
        panic!(
            "run 1 did not emit JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&run1_out.stdout),
            String::from_utf8_lossy(&run1_out.stderr),
        )
    });
    assert!(
        run1_out.status.success(),
        "replaced run should exit 0 (not failure): {run1}"
    );
    assert_eq!(run1["run"]["status"], "replaced", "run 1 json: {run1}");
    let msg = run1["run"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(run2_id),
        "expected replace message naming `{run2_id}`, got `{msg}`"
    );

    let (ok_show, shown) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "show", "rep-job"],
    );
    assert!(ok_show);
    let statuses: Vec<&str> = shown["recent_runs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["status"].as_str())
        .collect();
    assert!(
        statuses.contains(&"replaced") && statuses.contains(&"succeeded"),
        "expected both replaced and succeeded in history: {statuses:?}"
    );
}
