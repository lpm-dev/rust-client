//! End-to-end CLI contract and JSON envelope tests for `lpm cron`.

mod common;

use serde_json::Value;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[cfg(unix)]
fn prepend_non_world_writable_node_dir(lpm_home: &Path, cmd: &mut Command) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let Some(raw_path) = std::env::var_os("PATH") else {
        return;
    };
    let mut found_node = None;
    for dir in std::env::split_paths(&raw_path) {
        let candidate = dir.join("node");
        if candidate.is_file() {
            let world_writable = std::fs::metadata(&dir).is_ok_and(|meta| meta.mode() & 0o002 != 0);
            if !world_writable {
                return;
            }
            found_node = Some(candidate);
            break;
        }
    }
    let Some(node_path) = found_node else {
        return;
    };
    let safe_bin = lpm_home.join(".test-node-bin");
    let _ = std::fs::create_dir_all(&safe_bin);
    let _ = std::fs::set_permissions(&safe_bin, std::fs::Permissions::from_mode(0o755));
    let link = safe_bin.join("node");
    if !link.exists() {
        let _ = std::os::unix::fs::symlink(&node_path, &link);
    }
    let mut entries = vec![safe_bin];
    entries.extend(std::env::split_paths(&raw_path));
    if let Ok(joined) = std::env::join_paths(entries) {
        cmd.env("PATH", joined);
    }
}

fn lpm_cron_cmd(lpm_home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
    cmd.current_dir(cwd)
        .env("LPM_HOME", lpm_home)
        .env("LPM_KEY_STORAGE", "file")
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .env_remove("LPM_SCRIPT_CHILD");
    #[cfg(unix)]
    prepend_non_world_writable_node_dir(lpm_home, &mut cmd);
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
        !run1_out.status.success(),
        "replaced manual run should exit non-zero: {run1}"
    );
    assert_eq!(run1["success"], false, "run 1 json: {run1}");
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

#[cfg(unix)]
fn write_executable_script(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn scheduled_run_uses_the_path_captured_when_the_job_was_added() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let custom_bin = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"path-app"}"#,
    )
    .unwrap();
    write_executable_script(
        &custom_bin.path().join("mytool"),
        "#!/bin/sh\necho captured-tool-ok\n",
    );

    let add_path = format!("{}:/usr/bin:/bin", custom_bin.path().display());
    let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("PATH", &add_path)
        .args([
            "--json",
            "cron",
            "add",
            "path-job",
            "* * * * *",
            "--tz",
            "UTC",
            "--",
            "mytool",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stdout)
    );
    let added: Value = serde_json::from_slice(&add_out.stdout).unwrap();
    let created_at = added["job"]["created_at"].as_i64().unwrap();
    let job_id = added["job"]["id"].as_str().unwrap();

    // Run `internal-cron-tick` with a minimal launchd-like PATH lacking `custom_bin`.
    let tick_out = Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .env("LPM_HOME", lpm_home.path())
        .env("PATH", "/usr/bin:/bin")
        .args([
            "internal-cron-tick",
            "--home",
            &lpm_home.path().display().to_string(),
            "--now",
            &(created_at + 120).to_string(),
        ])
        .output()
        .unwrap();
    assert!(tick_out.status.success());

    let runs_file = lpm_home
        .path()
        .join("cron")
        .join("runs")
        .join(format!("{job_id}.jsonl"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !runs_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(runs_file.exists(), "scheduled run never completed");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "path-job"],
    );
    assert!(ok, "logs failed: {logs}");
    assert_eq!(logs["run"]["status"], "succeeded");
    assert!(
        logs["content"]
            .as_str()
            .unwrap()
            .contains("captured-tool-ok"),
        "expected captured tool output in logs: {logs}"
    );
}

#[cfg(unix)]
#[test]
fn manual_run_ignores_the_callers_path() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let add_bin = TempDir::new().unwrap();
    let caller_bin = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"path-app"}"#,
    )
    .unwrap();
    write_executable_script(
        &add_bin.path().join("mytool"),
        "#!/bin/sh\necho from-captured-add-path\n",
    );
    write_executable_script(
        &caller_bin.path().join("mytool"),
        "#!/bin/sh\necho from-caller-path\n",
    );

    let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", add_bin.path().display()),
        )
        .args([
            "--json",
            "cron",
            "add",
            "manual-path",
            "@daily",
            "--",
            "mytool",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stdout)
    );

    // Run manually with a completely different caller PATH.
    let run_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", caller_bin.path().display()),
        )
        .args(["--json", "cron", "run", "manual-path"])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run_out.stdout)
    );

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "manual-path"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("from-captured-add-path"),
        "manual run must use captured PATH: {content}"
    );
    assert!(
        !content.contains("from-caller-path"),
        "manual run must ignore caller PATH: {content}"
    );
}

#[cfg(unix)]
#[test]
fn interrupting_a_manual_run_stops_its_process_group_and_records_it() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"sig-app"}"#).unwrap();

    let grandchild_pid_file = project.path().join("grandchild.pid");
    let script = format!(
        "sleep 30 & echo $! > '{}'; wait",
        grandchild_pid_file.display()
    );
    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron", "add", "sig-job", "@daily", "--", "/bin/sh", "-c", &script,
        ],
    );
    assert!(ok, "add failed: {added}");

    let child = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["--json", "cron", "run", "sig-job"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn cron run");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut grandchild_pid: Option<i32> = None;
    while std::time::Instant::now() < deadline {
        if let Ok(raw) = std::fs::read_to_string(&grandchild_pid_file)
            && let Ok(pid) = raw.trim().parse::<i32>()
            && pid > 1
        {
            grandchild_pid = Some(pid);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let grandchild_pid = grandchild_pid.expect("grandchild pid never recorded");

    // Send SIGINT (Ctrl-C) to `lpm cron run`.
    // SAFETY: `child.id()` is the live child PID we spawned.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGINT);
    }

    let output = child.wait_with_output().expect("wait cancelled cron run");
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected exit code 130 on SIGINT, got {:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["success"], false);
    assert_eq!(payload["run"]["status"], "cancelled");
    assert_eq!(payload["run"]["signal"], libc::SIGINT);

    // Grandchild must already be dead when `lpm cron run` returns.
    let kill_rc = unsafe { libc::kill(grandchild_pid, 0) };
    assert_ne!(
        kill_rc, 0,
        "grandchild process {grandchild_pid} survived Ctrl-C"
    );

    // Cancelled run must be recorded in history without marking the job failing.
    let (ok, shown) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "show", "sig-job"],
    );
    assert!(ok);
    assert_eq!(shown["recent_runs_count"], 1);
    assert_eq!(shown["recent_runs"][0]["status"], "cancelled");
}

#[test]
fn package_script_job_runs_hooks_with_npm_variables() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{
  "name": "hooked-pkg",
  "version": "1.0.0",
  "scripts": {
    "prereport": "node -e \"console.log('PRE:' + process.env.npm_lifecycle_event)\"",
    "report": "node -e \"console.log('MAIN:' + process.env.npm_package_name + ':' + process.env.npm_lifecycle_event + ':child=' + process.env.LPM_SCRIPT_CHILD)\"",
    "postreport": "node -e \"console.log('POST:' + process.env.npm_lifecycle_event)\""
  }
}"#,
    )
    .unwrap();
    // Define a same-named task in lpm.json to confirm `--script` still prefers the package script.
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"tasks":{"report":{"command":"node -e \"console.log('WRONG_TASK')\""}}}"#,
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "add", "hook-job", "@daily", "--script", "report"],
    );
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "hook-job"],
    );
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "hook-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("PRE:prereport"),
        "missing prereport: {content}"
    );
    assert!(
        content.contains("MAIN:hooked-pkg:report:child=1"),
        "missing npm_* or LPM_SCRIPT_CHILD: {content}"
    );
    assert!(
        content.contains("POST:postreport"),
        "missing postreport: {content}"
    );
    assert!(
        !content.contains("WRONG_TASK"),
        "--script must prefer package.json script over lpm.json task: {content}"
    );
}

#[cfg(unix)]
#[test]
fn package_script_job_finds_tools_at_the_workspace_root() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let root_bin = ws.path().join("node_modules").join(".bin");
    let member = ws.path().join("packages").join("a");
    std::fs::create_dir_all(&root_bin).unwrap();
    std::fs::create_dir_all(&member).unwrap();

    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"mono-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"pkg-a","version":"1.0.0","scripts":{"build":"roottool"}}"#,
    )
    .unwrap();
    write_executable_script(
        &root_bin.join("roottool"),
        "#!/bin/sh\necho root-tool-executed\n",
    );

    let (ok, added) = run_json(
        lpm_home.path(),
        &member,
        &["cron", "add", "ws-build", "@daily", "--script", "build"],
    );
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(lpm_home.path(), &member, &["cron", "run", "ws-build"]);
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");

    let (ok, logs) = run_json(lpm_home.path(), &member, &["cron", "logs", "ws-build"]);
    assert!(ok);
    assert!(
        logs["content"]
            .as_str()
            .unwrap()
            .contains("root-tool-executed"),
        "member script did not find workspace root tool: {logs}"
    );
}

#[test]
fn package_script_job_keeps_credentials_from_its_environment_profile() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let out_file = project.path().join("captured-creds.json");
    std::fs::write(
        project.path().join("package.json"),
        r#"{
  "name": "cred-app",
  "version": "1.0.0",
  "scripts": {
    "check": "node -e \"require('node:fs').writeFileSync('captured-creds.json', JSON.stringify({gh: process.env.GITHUB_TOKEN || null, aws: process.env.AWS_SECRET_ACCESS_KEY || null}))\""
  }
}"#,
    )
    .unwrap();
    let gh = format!("{}cronProfileSecretToken123456", concat!("gh", "p_"));
    let aws = "awsSecretAccessKeyCronProfile987654";
    std::fs::write(
        project.path().join(".env.prod"),
        format!("GITHUB_TOKEN={gh}\nAWS_SECRET_ACCESS_KEY={aws}\n"),
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron", "add", "cred-job", "@daily", "--env", "prod", "--script", "check",
        ],
    );
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "cred-job"],
    );
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");

    let captured: Value =
        serde_json::from_str(&std::fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(
        captured["gh"], gh,
        "GITHUB_TOKEN from job profile was stripped"
    );
    assert_eq!(
        captured["aws"], aws,
        "AWS_SECRET_ACCESS_KEY from job profile was stripped"
    );
}

#[test]
fn nested_run_loads_the_requested_env_file() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_bin = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "nested-env-app",
            "version": "1.0.0",
            "scripts": {
                "outer": format!("\"{lpm_bin}\" run inner --env prod"),
                "inner": "node -e \"console.log('DB=' + process.env.DB_HOST + ' DEV_ONLY=' + (process.env.DEV_ONLY || 'none'))\""
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.dev"),
        "DB_HOST=dev-db.local\nDEV_ONLY=from-dev\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.prod"),
        "DB_HOST=prod-db.internal\n",
    )
    .unwrap();

    // Job configured with `--env dev`, whose script explicitly runs `lpm run inner --env prod`.
    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "nested-env",
            "@daily",
            "--env",
            "dev",
            "--script",
            "outer",
        ],
    );
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "nested-env"],
    );
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "nested-env"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("DB=prod-db.internal"),
        "nested run did not load .env.prod: {content}"
    );
    assert!(
        content.contains("DEV_ONLY=none"),
        "outer dev-only key leaked into nested prod run: {content}"
    );
}

#[test]
fn nested_run_refuses_an_unapproved_vault_environment() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_bin = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "vault-nested-app",
            "version": "1.0.0",
            "scripts": {
                "outer": format!("\"{lpm_bin}\" --json run inner --env prod"),
                "inner": "node -e \"console.log('SHOULD_NOT_RUN')\""
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(project.path().join(".env.prod"), "DB_HOST=prod-db\n").unwrap();
    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "cron-contract-test-vault-key-material\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Create and link a real project vault in the isolated temp LPM_HOME so
    // `ensure_folder_linked` passes and nested `--env prod` hits the cron
    // approval gate rather than an unlinked-folder error.
    let set_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "env",
            "set",
            "--env",
            "prod",
            "VAULT_SECRET=vault-only-value",
        ])
        .output()
        .expect("seed linked vault");
    assert!(
        set_out.status.success(),
        "failed to seed linked vault: stdout={} stderr={}",
        String::from_utf8_lossy(&set_out.stdout),
        String::from_utf8_lossy(&set_out.stderr)
    );

    let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "--json",
            "cron",
            "add",
            "vault-job",
            "@daily",
            "--script",
            "outer",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add failed: stdout={} stderr={}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );

    let run_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "vault-job"])
        .output()
        .unwrap();
    let ran: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert!(
        !run_out.status.success(),
        "expected failure on unapproved vault env: {ran}"
    );
    assert_eq!(ran["run"]["status"], "failed");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "vault-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("unapproved vault environment `prod`"),
        "expected unapproved vault environment message in log: {content}"
    );
    assert!(
        content.contains("lpm cron update vault-job --env prod"),
        "expected runnable fix command in log: {content}"
    );
    assert!(
        !content.contains("SHOULD_NOT_RUN"),
        "inner script must not execute when vault env is unapproved: {content}"
    );

    // Direct `lpm --json env print --env prod` inside a cron job also returns
    // the stable `cron.env_not_approved` error code directly.
    let direct_env_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .env("LPM_CRON", "1")
        .env("LPM_CRON_NAME", "vault-job")
        .args(["--json", "env", "print", "--env", "prod"])
        .output()
        .unwrap();
    assert!(!direct_env_out.status.success());
    let direct_json: Value = serde_json::from_slice(&direct_env_out.stdout).unwrap();
    assert_eq!(direct_json["error_code"], "cron.env_not_approved");
    assert!(
        direct_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("lpm cron update vault-job --env prod"),
        "expected fix command in JSON error: {direct_json}"
    );
}

#[test]
fn add_rejects_a_missing_script_task_file_program_or_member() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let member_a = ws.path().join("packages").join("a");
    std::fs::create_dir_all(&member_a).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"val-ws","private":true,"workspaces":["packages/*"],"scripts":{"real":"echo ok"}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{"tasks":{"real-task":{"command":"echo ok"}}}"#,
    )
    .unwrap();
    std::fs::write(
        member_a.join("package.json"),
        r#"{"name":"a","version":"1.0.0","scripts":{"build":"echo a"}}"#,
    )
    .unwrap();

    // Missing script (normal and --dry-run)
    let (ok, err_script) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-script",
            "@daily",
            "--script",
            "reprot",
            "--dry-run",
        ],
    );
    assert!(!ok);
    assert_eq!(err_script["error_code"], "cron.target_invalid");
    let mut normalized_refused = err_script;
    if let Some(msg) = normalized_refused.get_mut("error")
        && let Some(text) = msg.as_str()
    {
        let mut cleaned = text.to_string();
        if let Ok(canon) = std::fs::canonicalize(ws.path()) {
            cleaned = cleaned.replace(&canon.display().to_string(), "[project_root]");
        }
        cleaned = cleaned.replace(&ws.path().display().to_string(), "[project_root]");
        *msg = Value::String(cleaned);
    }
    insta::assert_json_snapshot!("cron_add_refused_envelope", normalized_refused);

    // Missing task
    let (ok, err_task) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "add", "bad-task", "@daily", "--task", "nope"],
    );
    assert!(!ok);
    assert_eq!(err_task["error_code"], "cron.target_invalid");

    // Missing file
    let (ok, err_file) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "add", "bad-file", "@daily", "--file", "nope.js"],
    );
    assert!(!ok);
    assert_eq!(err_file["error_code"], "cron.target_invalid");

    // Missing program (absolute and bare)
    let (ok, err_prog_abs) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-prog",
            "@daily",
            "--",
            "/no/such/program",
        ],
    );
    assert!(!ok);
    assert_eq!(err_prog_abs["error_code"], "cron.target_invalid");

    let (ok, err_prog_bare) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-prog-2",
            "@daily",
            "--",
            "definitely_nonexistent_cron_tool_xyz",
        ],
    );
    assert!(!ok);
    assert_eq!(err_prog_bare["error_code"], "cron.target_invalid");

    // Missing workspace member
    let (ok, err_member) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-member",
            "@daily",
            "--filter",
            "nope",
            "--script",
            "build",
        ],
    );
    assert!(!ok);
    assert_eq!(err_member["error_code"], "cron.target_invalid");

    // Leading `lpm` or unknown subcommand in `--lpm`
    let (ok, err_lpm_lead) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "add", "bad-lpm", "@daily", "--lpm", "lpm audit"],
    );
    assert!(!ok);
    assert_eq!(err_lpm_lead["error_code"], "cron.target_invalid");

    let (ok, err_lpm_unknown) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "add", "bad-lpm-2", "@daily", "--lpm", "real"],
    );
    assert!(
        !ok,
        "script shortcut must not fool --lpm validation: {err_lpm_unknown}"
    );
    assert_eq!(err_lpm_unknown["error_code"], "cron.target_invalid");

    // Refused ignored option combinations
    let (ok, err_global_cwd) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-combo-1",
            "@daily",
            "--global",
            "--cwd",
            &ws.path().display().to_string(),
            "--lpm",
            "audit",
        ],
    );
    assert!(!ok);
    assert_eq!(err_global_cwd["error_code"], "cron.schedule_invalid");

    let (ok, err_filter_exec) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-combo-2",
            "@daily",
            "--filter",
            "a",
            "--",
            "echo",
            "hi",
        ],
    );
    assert!(!ok);
    assert_eq!(err_filter_exec["error_code"], "cron.schedule_invalid");

    let (ok, err_lpm_trailing) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-combo-3",
            "@daily",
            "--lpm",
            "audit",
            "--",
            "--json",
        ],
    );
    assert!(!ok);
    assert_eq!(err_lpm_trailing["error_code"], "cron.schedule_invalid");

    let (ok, err_task_trailing) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-combo-4",
            "@daily",
            "--task",
            "real-task",
            "--",
            "extra",
        ],
    );
    assert!(!ok);
    assert_eq!(err_task_trailing["error_code"], "cron.schedule_invalid");

    // World-writable project directory refused at add
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ww = TempDir::new().unwrap();
        std::fs::write(
            ww.path().join("package.json"),
            r#"{"name":"ww","scripts":{"ok":"echo hi"}}"#,
        )
        .unwrap();
        std::fs::set_permissions(ww.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let (ok, err_ww) = run_json(
            lpm_home.path(),
            ww.path(),
            &["cron", "add", "ww-job", "@daily", "--script", "ok"],
        );
        assert!(!ok);
        assert_eq!(err_ww["error_code"], "cron.project_missing");
    }
}

#[test]
fn relative_file_target_resolves_from_the_invocation_directory() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let tools_dir = project.path().join("tools");
    std::fs::create_dir_all(&tools_dir).unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"rel-app"}"#).unwrap();
    std::fs::write(
        project.path().join("clean.js"),
        "console.log('FROM_ROOT');\n",
    )
    .unwrap();
    std::fs::write(tools_dir.join("clean.js"), "console.log('FROM_TOOLS');\n").unwrap();

    // Add `--file clean.js` from `tools/`: must resolve to `tools/clean.js`.
    let (ok, added) = run_json(
        lpm_home.path(),
        &tools_dir,
        &["cron", "add", "clean-job", "@daily", "--file", "clean.js"],
    );
    assert!(ok, "add failed: {added}");
    assert!(
        added["job"]["target_summary"]
            .as_str()
            .unwrap()
            .contains("tools"),
        "expected stored target relative to root inside tools/: {added}"
    );

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "clean-job"],
    );
    assert!(ok, "run failed: {ran}");
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "clean-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("FROM_TOOLS"),
        "expected tools/clean.js to run, got: {content}"
    );
    assert!(
        !content.contains("FROM_ROOT"),
        "must not run root clean.js: {content}"
    );

    // Same relative resolution for `-- ./backup.sh`.
    #[cfg(unix)]
    {
        write_executable_script(
            &tools_dir.join("backup.sh"),
            "#!/bin/sh\necho BACKUP_FROM_TOOLS\n",
        );
        let (ok, added_exec) = run_json(
            lpm_home.path(),
            &tools_dir,
            &["cron", "add", "backup-job", "@daily", "--", "./backup.sh"],
        );
        assert!(ok, "add backup-job failed: {added_exec}");
        let (ok, ran_exec) = run_json(
            lpm_home.path(),
            project.path(),
            &["cron", "run", "backup-job"],
        );
        assert!(ok, "run backup-job failed: {ran_exec}");
        let (ok, logs_exec) = run_json(
            lpm_home.path(),
            project.path(),
            &["cron", "logs", "backup-job"],
        );
        assert!(ok);
        assert!(
            logs_exec["content"]
                .as_str()
                .unwrap()
                .contains("BACKUP_FROM_TOOLS"),
            "expected tools/backup.sh output: {logs_exec}"
        );
    }
}

#[test]
fn missing_pinned_node_is_reported_at_add_and_in_the_run_record() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"pin-app","scripts":{"hi":"echo hello"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"runtime":{"node":"99.99.99"}}"#,
    )
    .unwrap();

    let (ok, mut added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "pin-job",
            "0 9 * * MON-FRI",
            "--tz",
            "UTC",
            "--script",
            "hi",
        ],
    );
    assert!(ok, "add failed: {added}");
    let warnings = added["warnings"].as_array().unwrap().clone();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "cron.pinned_runtime_missing"),
        "expected structured missing pinned node warning at add: {added}"
    );

    // Snapshot `add` with structured warning.
    added["job"]["id"] = Value::String("[job_id]".into());
    added["job"]["project_root"] = Value::String("[project_root]".into());
    added["job"]["created_at"] = Value::String("[ts]".into());
    added["job"]["updated_at"] = Value::String("[ts]".into());
    added["backend"] = Value::String("[backend]".into());
    added["next_runs"] = Value::Array(vec![Value::String("[next]".into())]);
    // Keep only the deterministic pinned runtime warning (drop any macOS TCC warning if tmp is under ~/...).
    added["warnings"] = Value::Array(
        warnings
            .iter()
            .filter(|w| w["code"] == "cron.pinned_runtime_missing")
            .cloned()
            .collect(),
    );
    insta::assert_json_snapshot!("cron_add_with_warning_envelope", added);

    let (ok, ran) = run_json(lpm_home.path(), project.path(), &["cron", "run", "pin-job"]);
    assert!(ok, "run failed: {ran}");
    assert_eq!(ran["run"]["status"], "succeeded");
    assert!(
        ran["run"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("99.99.99"),
        "missing pinned node must be recorded in run.message: {ran}"
    );
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "pin-job"],
    );
    assert!(ok);
    assert!(
        logs["content"].as_str().unwrap().contains("99.99.99"),
        "missing pinned node warning must be recorded in log: {logs}"
    );
}

#[cfg(unix)]
#[test]
fn logs_report_the_active_run_as_running() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"log-app"}"#).unwrap();

    let first_done = project.path().join("first.done");
    let second_started = project.path().join("second.started");
    let release_second = project.path().join("second.release");
    let script = format!(
        "if [ ! -f '{first}' ]; then echo FIRST_RUN; touch '{first}'; exit 0; fi; \
         echo SECOND_RUN; touch '{started}'; \
         while [ ! -f '{release}' ]; do sleep 0.05; done",
        first = first_done.display(),
        started = second_started.display(),
        release = release_second.display(),
    );

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "live-log",
            "0 9 * * MON-FRI",
            "--tz",
            "UTC",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ],
    );
    assert!(ok, "add failed: {added}");

    // Complete run #1 first.
    let (ok, run1) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "live-log"],
    );
    assert!(ok, "run 1 failed: {run1}");
    let run1_id = run1["run"]["run_id"].as_str().unwrap().to_string();

    // Start run #2 in the background.
    let run2_child = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["--json", "cron", "run", "live-log"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn run 2");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !second_started.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(second_started.exists(), "run 2 never started");

    // Poll `cron logs --json` while run #2 is active.
    let (ok, mut live_logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "live-log"],
    );
    assert!(ok, "live logs failed: {live_logs}");
    assert_eq!(live_logs["run"]["status"], "running");
    assert_ne!(live_logs["run"]["run_id"].as_str().unwrap(), run1_id);
    assert!(live_logs["run"]["ended_at_utc"].is_null());
    assert!(
        live_logs["content"]
            .as_str()
            .unwrap()
            .contains("SECOND_RUN"),
        "expected SECOND_RUN in live logs: {live_logs}"
    );

    live_logs["job_id"] = Value::String("[job_id]".into());
    live_logs["run"]["run_id"] = Value::String("[run_id]".into());
    live_logs["run"]["job_id"] = Value::String("[job_id]".into());
    live_logs["run"]["slot_utc"] = Value::String("[slot_utc]".into());
    live_logs["run"]["started_at_utc"] = Value::String("[started_at_utc]".into());
    live_logs["run"]["duration_ms"] = Value::String("[duration_ms]".into());
    live_logs["run"]["log_file"] = Value::String("[log_file]".into());
    live_logs["run"]["lpm_version"] = Value::String("[lpm_version]".into());
    live_logs["content"] = Value::String(live_logs["content"].as_str().unwrap().trim().to_string());
    insta::assert_json_snapshot!("cron_logs_running_envelope", live_logs);

    // Concurrent manual `cron run` while active must fail with `skipped_overlap` and exit 1.
    let (ok_overlap, mut overlap) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "live-log"],
    );
    assert!(!ok_overlap, "overlap skip must exit non-zero: {overlap}");
    assert_eq!(overlap["success"], false);
    assert_eq!(overlap["run"]["status"], "skipped_overlap");

    overlap["job"]["id"] = Value::String("[job_id]".into());
    overlap["job"]["project_root"] = Value::String("[project_root]".into());
    overlap["job"]["target_summary"] = Value::String("[cmd]".into());
    overlap["job"]["created_at"] = Value::String("[ts]".into());
    overlap["job"]["updated_at"] = Value::String("[ts]".into());
    for k in [
        "run_id",
        "job_id",
        "slot_utc",
        "started_at_utc",
        "ended_at_utc",
        "duration_ms",
        "lpm_version",
    ] {
        overlap["run"][k] = Value::String(format!("[{k}]"));
    }
    insta::assert_json_snapshot!("cron_run_overlap_skip_envelope", overlap);

    // Unknown `--run` must fail with `cron.run_not_found`.
    let (ok_unknown, unknown_run) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "live-log", "--run", "does-not-exist"],
    );
    assert!(
        !ok_unknown,
        "unknown --run must exit non-zero: {unknown_run}"
    );
    assert_eq!(unknown_run["error_code"], "cron.run_not_found");
    insta::assert_json_snapshot!("cron_logs_unknown_run_envelope", unknown_run);

    // Release run #2 and let it finish cleanly.
    std::fs::write(&release_second, b"go").unwrap();
    let run2_out = run2_child.wait_with_output().unwrap();
    assert!(run2_out.status.success());
}

#[test]
fn cached_task_job_hits_the_cache_on_an_unchanged_second_run() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"cache-cron-app","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{
  "tasks": {
    "build": {
      "command": "node -e \"const fs=require('node:fs'); fs.mkdirSync('dist',{recursive:true}); const n = fs.existsSync('counter.txt') ? Number(fs.readFileSync('counter.txt','utf8')) + 1 : 1; fs.writeFileSync('counter.txt', String(n)); fs.writeFileSync('dist/out.txt', 'ok'); console.log('BUILT:' + n);\"",
      "inputs": ["package.json"],
      "outputs": ["dist/**"],
      "cache": true
    }
  }
}"#,
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "cached-build",
            "@daily",
            "--task",
            "build",
            "--cached",
        ],
    );
    assert!(ok, "add failed: {added}");

    let (ok1, run1) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "cached-build"],
    );
    assert!(ok1, "run 1 failed: {run1}");
    assert_eq!(run1["run"]["status"], "succeeded");
    assert_eq!(
        std::fs::read_to_string(project.path().join("counter.txt"))
            .unwrap()
            .trim(),
        "1"
    );

    let (ok2, run2) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "cached-build"],
    );
    assert!(ok2, "run 2 failed: {run2}");
    assert_eq!(run2["run"]["status"], "succeeded");
    // Counter must still be 1 because the second cron run hit the task cache
    // despite LPM_CRON_RUN_ID and LPM_CRON_SCHEDULED_TIME changing.
    assert_eq!(
        std::fs::read_to_string(project.path().join("counter.txt"))
            .unwrap()
            .trim(),
        "1",
        "second cached cron run missed the cache and re-executed the task"
    );
}

#[cfg(unix)]
#[test]
fn clean_exit_after_replacement_is_recorded_as_replaced() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"clean-rep-app"}"#,
    )
    .unwrap();

    let first_flag = project.path().join("first.flag");
    let script = format!(
        "trap 'exit 0' TERM; \
         if [ ! -f '{flag}' ]; then touch '{flag}'; while true; do sleep 0.1; done; fi; \
         echo second-ok",
        flag = first_flag.display(),
    );

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "clean-rep",
            "@daily",
            "--overlap",
            "replace",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ],
    );
    assert!(ok, "add failed: {added}");
    let job_id = added["job"]["id"].as_str().unwrap().to_string();
    let pid_file = lpm_home
        .path()
        .join("cron")
        .join("locks")
        .join(format!("{job_id}.pid"));

    let run1_child = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["--json", "cron", "run", "clean-rep"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn run 1");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while (!first_flag.exists() || !pid_file.exists()) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(first_flag.exists() && pid_file.exists());

    let (ok2, run2) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "clean-rep"],
    );
    assert!(ok2, "run 2 failed: {run2}");
    assert_eq!(run2["run"]["status"], "succeeded");

    let run1_out = run1_child.wait_with_output().unwrap();
    let run1: Value = serde_json::from_slice(&run1_out.stdout).unwrap();
    assert_eq!(run1["run"]["exit_code"], 0);
    assert_eq!(
        run1["run"]["status"], "replaced",
        "clean exit 0 after replacement must still be recorded as replaced: {run1}"
    );
}

#[test]
fn redacted_log_hides_secret_named_env_file_values() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let secret = "test_abcdef1234567890";
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"redact-name-app"}"#,
    )
    .unwrap();
    // Deliberately NO envSchema in lpm.json.
    std::fs::write(
        project.path().join(".env.prod"),
        format!("STRIPE_SECRET_KEY={secret}\nPUBLIC_TAG=visible-tag\n"),
    )
    .unwrap();

    #[cfg(unix)]
    let add_args = [
        "cron",
        "add",
        "redact-name",
        "@daily",
        "--env",
        "prod",
        "--",
        "/bin/sh",
        "-c",
        "printf 'key=%s tag=%s\\n' \"$STRIPE_SECRET_KEY\" \"$PUBLIC_TAG\"",
    ];
    #[cfg(windows)]
    let add_args = [
        "cron",
        "add",
        "redact-name",
        "@daily",
        "--env",
        "prod",
        "--",
        "cmd",
        "/C",
        "echo key=%STRIPE_SECRET_KEY% tag=%PUBLIC_TAG%",
    ];

    let (ok, added) = run_json(lpm_home.path(), project.path(), &add_args);
    assert!(ok, "add failed: {added}");

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "redact-name"],
    );
    assert!(ok, "run failed: {ran}");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "redact-name"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        !content.contains(secret),
        "secret-named env value leaked into redacted cron log: {content}"
    );
    assert!(
        content.contains("[hidden:STRIPE_SECRET_KEY]"),
        "expected redacted marker in cron log: {content}"
    );
    assert!(
        content.contains("visible-tag"),
        "non-secret value should stay visible: {content}"
    );
}

#[test]
fn cron_show_prints_jitter_and_cron_list_prints_raw_schedule_expression() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(project.path().join("package.json"), r#"{"name":"ui-app"}"#).unwrap();

    #[cfg(unix)]
    let add_args = [
        "cron",
        "add",
        "jitter-job",
        "0 9 */10 * *",
        "--jitter",
        "45s",
        "--",
        "/bin/echo",
        "ok",
    ];
    #[cfg(windows)]
    let add_args = [
        "cron",
        "add",
        "jitter-job",
        "0 9 */10 * *",
        "--jitter",
        "45s",
        "--",
        "cmd",
        "/C",
        "echo ok",
    ];
    let (ok, added) = run_json(lpm_home.path(), project.path(), &add_args);
    assert!(ok, "add failed: {added}");

    let show_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["cron", "show", "jitter-job"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        show_stdout.contains("Jitter:      45s"),
        "cron show must display jitter: {show_stdout}"
    );

    let list_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .args(["cron", "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        list_stdout.contains("0 9 */10 * *"),
        "cron list must display raw schedule expression: {list_stdout}"
    );
}

#[cfg(unix)]
#[test]
fn cron_child_does_not_receive_key_storage_env_vars_and_masks_numeric_schema_secret() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"isolation-app"}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"envSchema":{"vars":{"PIN_CODE":{"secret":true}}}}"#,
    )
    .unwrap();
    std::fs::write(project.path().join(".env.prod"), "PIN_CODE=482910\n").unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "iso-job",
            "@daily",
            "--env",
            "prod",
            "--",
            "/bin/sh",
            "-c",
            "printf 'ks=%s vf=%s sp=%s pin=%s\\n' \"$LPM_KEY_STORAGE\" \"$LPM_VAULT_KEY_FILE\" \"$LPM_SECURITY_POLICY_PATH\" \"$PIN_CODE\"",
        ],
    );
    assert!(ok, "add failed: {added}");

    let out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_KEY_STORAGE", "file")
        .env("LPM_VAULT_KEY_FILE", "/tmp/fake-vault-master.key")
        .env("LPM_SECURITY_POLICY_PATH", "/tmp/fake-policy.json")
        .args(["--json", "cron", "run", "iso-job"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "iso-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("ks= vf= sp= "),
        "key-storage env vars must never be forwarded into cron children: {content}"
    );
    assert!(
        !content.contains("482910"),
        "explicit schema secret:true numeric value must be masked via forced_value: {content}"
    );
    assert!(
        content.contains("[hidden:PIN_CODE]"),
        "expected hidden marker for numeric schema secret: {content}"
    );
}

#[cfg(unix)]
#[test]
fn cron_env_mapping_matrix_and_exec_nested_dotenv_loading() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{
            "name": "env-matrix-app",
            "scripts": {
                "build": "printf 'TAG=%s SEC=%s\\n' \"$ENV_TAG\" \"$NESTED_API_KEY\""
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{
            "env": {
                "default": ".env.development",
                "build": ".env.production",
                "prod": ".env.production"
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env"),
        "ENV_TAG=base-dotenv\nNESTED_API_KEY=sk-nested-dotenv-secret-998877\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.development"),
        "ENV_TAG=dev-default\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.staging"),
        "ENV_TAG=staging-approved\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.production"),
        "ENV_TAG=prod-alias\nNESTED_API_KEY=sk-prod-nested-secret-554433\n",
    )
    .unwrap();

    // 1. Job with `--env staging`: nested `lpm run build` (no `--env`) must keep
    //    `staging-approved`, never overridden by `env.default` or `env.build`.
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "staging-job",
            "@daily",
            "--env",
            "staging",
            "--",
            "/bin/sh",
            "-c",
            &format!("\"{lpm_exe}\" run build"),
        ],
    );
    assert!(ok, "add staging-job failed: {added}");
    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "staging-job"],
    );
    assert!(ok, "run staging-job failed: {ran}");
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "staging-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("TAG=staging-approved"),
        "implicit env.default / env.build must not override approved --env staging: {content}"
    );

    // 2. Job with `--env prod` (alias -> `.env.production`): nested `lpm run --env prod build`
    //    must match resolved canonical identity and succeed.
    let (ok, added_alias) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "alias-job",
            "@daily",
            "--env",
            "prod",
            "--",
            "/bin/sh",
            "-c",
            &format!("\"{lpm_exe}\" run --env prod build"),
        ],
    );
    assert!(ok, "add alias-job failed: {added_alias}");
    let (ok, ran_alias) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "alias-job"],
    );
    assert!(ok, "run alias-job failed: {ran_alias}");
    let (ok, logs_alias) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "alias-job"],
    );
    assert!(ok);
    assert!(
        logs_alias["content"]
            .as_str()
            .unwrap()
            .contains("TAG=prod-alias")
    );

    // 3. Job with `--env staging` calling explicit `--env prod` on non-vault project:
    //    loads `.env.production` AND masks nested `.env` secret before parent log.
    let (ok, added_other) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "nested-other",
            "@daily",
            "--env",
            "staging",
            "--",
            "/bin/sh",
            "-c",
            &format!("\"{lpm_exe}\" run --env prod build"),
        ],
    );
    assert!(ok, "add nested-other failed: {added_other}");
    let (ok, ran_other) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "nested-other"],
    );
    assert!(ok, "run nested-other failed: {ran_other}");
    let (ok, logs_other) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "nested-other"],
    );
    assert!(ok);
    let other_content = logs_other["content"].as_str().unwrap();
    assert!(
        other_content.contains("TAG=prod-alias"),
        "nested --env prod should load .env.production: {other_content}"
    );
    assert!(
        !other_content.contains("sk-prod-nested-secret-554433"),
        "nested .env secret must be masked before reaching parent log: {other_content}"
    );

    // 4. `-- <program>` job with NO `--env` calling nested `lpm run build` must still
    //    load `.env` files (never suppress `.env` loading) and mask secrets.
    let (ok, added_exec) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "exec-no-env",
            "@daily",
            "--",
            "/bin/sh",
            "-c",
            &format!("\"{lpm_exe}\" run build"),
        ],
    );
    assert!(ok, "add exec-no-env failed: {added_exec}");
    let (ok, ran_exec) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "exec-no-env"],
    );
    assert!(ok, "run exec-no-env failed: {ran_exec}");
    let (ok, logs_exec) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "exec-no-env"],
    );
    assert!(ok);
    let exec_content = logs_exec["content"].as_str().unwrap();
    assert!(
        exec_content.contains("TAG=prod-alias"),
        "Exec job without --env must still allow nested lpm run to load .env files: {exec_content}"
    );
    assert!(
        !exec_content.contains("sk-prod-nested-secret-554433"),
        "Exec job nested .env secret must be masked: {exec_content}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_target_preserved_and_filtered_script_prefers_package_script_and_task_inheritance() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let pkg_a = ws.path().join("packages").join("app");
    std::fs::create_dir_all(&pkg_a).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{
            "tasks": {
                "root-only": {"command": "echo ROOT_ONLY"},
                "build": {"inputs": ["src/**"]}
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("package.json"),
        r#"{"name":"@ws/app","scripts":{"build":"echo FROM_FILTERED_SCRIPT"}}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("lpm.json"),
        r#"{"tasks":{"build":{"command":"echo FROM_FILTERED_TASK"}}}"#,
    )
    .unwrap();

    // Filtered `--script build` must prefer package.json script over lpm.json task.
    let (ok, added) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "filtered-script",
            "@daily",
            "--filter",
            "@ws/app",
            "--script",
            "build",
        ],
    );
    assert!(ok, "add filtered-script failed: {added}");
    let (ok, ran) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "run", "filtered-script"],
    );
    assert!(ok, "run filtered-script failed: {ran}");
    let (ok, logs) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "logs", "filtered-script"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("FROM_FILTERED_SCRIPT"),
        "filtered --script must run package.json script: {content}"
    );
    assert!(
        !content.contains("FROM_FILTERED_TASK"),
        "filtered --script must not run same-named task: {content}"
    );

    // Workspace task validation: root-only task without matching script in member is rejected.
    let (ok, err_root_only) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "bad-inherited",
            "@daily",
            "--filter",
            "@ws/app",
            "--task",
            "root-only",
        ],
    );
    assert!(
        !ok,
        "non-inheritable root-only task must be rejected for member: {err_root_only}"
    );
    assert_eq!(err_root_only["error_code"], "cron.target_invalid");

    // Corrupt lpm.json reports parse error instead of 'task not found'.
    let broken = TempDir::new().unwrap();
    std::fs::write(broken.path().join("package.json"), r#"{"name":"broken"}"#).unwrap();
    std::fs::write(broken.path().join("lpm.json"), "{ invalid json").unwrap();
    let (ok, err_parse) = run_json(
        lpm_home.path(),
        broken.path(),
        &["cron", "add", "broken-task", "@daily", "--task", "build"],
    );
    assert!(!ok);
    assert!(
        err_parse["error"]
            .as_str()
            .unwrap_or("")
            .contains("failed to parse"),
        "corrupt lpm.json must report parse error: {err_parse}"
    );

    // Symlinked `--file ./current/job.js` stays lexically `current/job.js`.
    let sym_proj = TempDir::new().unwrap();
    std::fs::write(sym_proj.path().join("package.json"), r#"{"name":"sym"}"#).unwrap();
    let rel_v1 = sym_proj.path().join("releases").join("v1");
    std::fs::create_dir_all(&rel_v1).unwrap();
    std::fs::write(rel_v1.join("job.js"), "console.log('v1');\n").unwrap();
    std::os::unix::fs::symlink(&rel_v1, sym_proj.path().join("current")).unwrap();
    let (ok, added_sym) = run_json(
        lpm_home.path(),
        sym_proj.path(),
        &[
            "cron",
            "add",
            "sym-file",
            "@daily",
            "--file",
            "./current/job.js",
        ],
    );
    assert!(ok, "add sym-file failed: {added_sym}");
    let summary = added_sym["job"]["target_summary"].as_str().unwrap();
    assert!(
        summary.contains("current/job.js") && !summary.contains("releases/v1"),
        "symlinked --file target must remain lexical without canonicalizing symlink: {summary}"
    );
}

#[cfg(unix)]
#[test]
fn completed_run_logs_follow_returns_immediately_and_update_preserves_captured_path() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"follow-upd-app"}"#,
    )
    .unwrap();

    // Custom executable in a directory only present in PATH during `cron add`.
    let tool_dir = TempDir::new().unwrap();
    write_executable_script(
        &tool_dir.path().join("my-custom-tool"),
        "#!/bin/sh\necho CUSTOM_TOOL_OK\n",
    );
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths: Vec<std::path::PathBuf> = std::env::split_paths(&orig_path).collect();
    paths.insert(0, tool_dir.path().to_path_buf());
    let joined = std::env::join_paths(&paths).unwrap();

    let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("PATH", &joined)
        .args([
            "--json",
            "cron",
            "add",
            "tool-job",
            "@daily",
            "--",
            "my-custom-tool",
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add_out.stdout)
    );

    // Schedule-only update with a stripped PATH must NOT clobber captured_path.
    let upd_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "cron",
            "update",
            "tool-job",
            "--schedule",
            "@hourly",
        ])
        .output()
        .unwrap();
    assert!(
        upd_out.status.success(),
        "update failed: {}",
        String::from_utf8_lossy(&upd_out.stdout)
    );

    // Running still finds `my-custom-tool` from the preserved captured_path.
    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "tool-job"],
    );
    assert!(ok, "run after schedule-only update failed: {ran}");
    let completed_run_id = ran["run"]["run_id"].as_str().unwrap().to_string();
    let job_id = ran["job"]["id"].as_str().unwrap().to_string();

    // Hold the job lock to simulate an unrelated active run, then ask for
    // `logs --run <completed_run_id> --follow`: must exit immediately without blocking.
    let lock_path = lpm_home
        .path()
        .join("cron")
        .join("locks")
        .join(format!("{job_id}.lock"));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();

    let start = std::time::Instant::now();
    let follow_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .args([
            "cron",
            "logs",
            "tool-job",
            "--run",
            &completed_run_id,
            "--follow",
        ])
        .output()
        .unwrap();
    assert!(follow_out.status.success());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "logs --run <completed> --follow must not block on unrelated active lock"
    );
    assert!(
        String::from_utf8_lossy(&follow_out.stdout).contains("CUSTOM_TOOL_OK"),
        "expected completed run log output"
    );
}

#[cfg(unix)]
#[test]
fn linked_vault_env_mapping_matrix_respects_approved_profile_and_aliases() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "vault-matrix-app",
            "version": "1.0.0",
            "scripts": {
                "inner": "printf 'VAL=%s\\n' \"$MATRIX_VAL\"",
                "run_implicit": format!("\"{lpm_exe}\" run inner"),
                "run_alias": format!("\"{lpm_exe}\" run --env prod inner"),
                "run_other": format!("\"{lpm_exe}\" --json run --env prod inner")
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{
            "env": {
                "default": ".env.development",
                "inner": ".env.production",
                "prod": ".env.production"
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.development"),
        "MATRIX_VAL=dev-file\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.staging"),
        "MATRIX_VAL=staging-file\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.production"),
        "MATRIX_VAL=prod-file\n",
    )
    .unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "cron-matrix-vault-key-material\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Register the three jobs before seeding vault secrets, then seed the linked
    // vault and mark `MATRIX_VAL` approved on those jobs (simulating interactive
    // approval at registration) so `cron run` resolves real Vault secrets.
    for (name, profile, script) in [
        ("vm-implicit", "staging", "run_implicit"),
        ("vm-alias", "prod", "run_alias"),
        ("vm-other", "staging", "run_other"),
    ] {
        let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args([
                "--json", "cron", "add", name, "@daily", "--env", profile, "--script", script,
            ])
            .output()
            .unwrap();
        assert!(
            add_out.status.success(),
            "add {name} failed: {}",
            String::from_utf8_lossy(&add_out.stdout)
        );
    }

    // Seed linked vault on `production` and `staging`.
    for (env_name, val) in [
        ("production", "vault-prod-val"),
        ("staging", "vault-staging-val"),
    ] {
        let out = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args([
                "env",
                "set",
                "--env",
                env_name,
                &format!("MATRIX_VAL={val}"),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "env set {env_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Mark `MATRIX_VAL` as approved for those jobs in `jobs.json`.
    let jobs_path = lpm_home.path().join("cron").join("jobs.json");
    let mut reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&jobs_path).unwrap()).unwrap();
    for job in reg["jobs"].as_array_mut().unwrap() {
        job["vault_confirmed"] = Value::Bool(true);
        job["approved_vault_keys"] = serde_json::json!(["MATRIX_VAL"]);
    }
    std::fs::write(&jobs_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();

    // 1. `--env staging` + nested `lpm run inner` (implicit `env.default` / `env.inner`):
    //    must keep approved `staging` without failing or opening keychain.
    let run_implicit = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "vm-implicit"])
        .output()
        .unwrap();
    assert!(
        run_implicit.status.success(),
        "run vm-implicit failed: {}",
        String::from_utf8_lossy(&run_implicit.stdout)
    );
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "vm-implicit"],
    );
    assert!(ok);
    assert!(
        logs["content"]
            .as_str()
            .unwrap()
            .contains("[hidden:MATRIX_VAL]")
            || logs["content"]
                .as_str()
                .unwrap()
                .contains("VAL=vault-staging-val"),
        "expected approved staging value in vm-implicit output: {logs}"
    );

    // 2. `--env prod` (alias -> `.env.production` / `production`) + nested `lpm run --env prod inner`:
    //    must match resolved canonical identity and succeed.
    let run_alias = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "vm-alias"])
        .output()
        .unwrap();
    assert!(
        run_alias.status.success(),
        "run vm-alias failed: {}",
        String::from_utf8_lossy(&run_alias.stdout)
    );

    // 3. `--env staging` + explicit nested `lpm run --env prod inner`:
    //    must fail closed with `cron.env_not_approved` (without key storage in child).
    let run_other = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "vm-other"])
        .output()
        .unwrap();
    assert!(
        !run_other.status.success(),
        "nested unapproved --env prod on linked vault must fail"
    );
    let (ok, logs_other) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "vm-other"],
    );
    assert!(ok);
    let content = logs_other["content"].as_str().unwrap();
    assert!(
        content.contains("cron.env_not_approved"),
        "expected cron.env_not_approved error: {content}"
    );
}

#[cfg(unix)]
#[test]
fn add_paused_reports_existing_dispatcher_state() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"paused-app"}"#,
    )
    .unwrap();

    // First paused job with no enabled jobs reports `dispatcher_installed: false`.
    let (ok, added_paused) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "paused-job",
            "@daily",
            "--paused",
            "--",
            "/bin/echo",
            "paused",
        ],
    );
    assert!(ok, "add --paused failed: {added_paused}");
    assert_eq!(added_paused["dispatcher_installed"], false);
    assert_eq!(added_paused["job"]["enabled"], false);
}

#[cfg(unix)]
#[test]
fn normal_exit_cleans_up_orphaned_process_group_descendant() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"orphan-app"}"#,
    )
    .unwrap();

    // Job spawns an orphaned background sleep closing stdio and exits 0 immediately;
    // the runner must terminate the orphaned descendant before releasing the lock.
    let orphan_pid_file = project.path().join("orphan.pid");
    let script = format!(
        "sleep 60 </dev/null >/dev/null 2>&1 & echo $! > '{}' ; exit 0",
        orphan_pid_file.display()
    );
    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "orphan-job",
            "@daily",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ],
    );
    assert!(ok, "add orphan-job failed: {added}");
    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "orphan-job"],
    );
    assert!(ok, "run orphan-job failed: {ran}");
    let pid: i32 = std::fs::read_to_string(&orphan_pid_file)
        .expect("orphan pid written")
        .trim()
        .parse()
        .expect("valid pid");
    let still_alive = std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success());
    assert!(
        !still_alive,
        "orphaned process-group descendant (pid {pid}) must be cleaned up on normal exit"
    );
}

#[cfg(unix)]
#[test]
fn dotenv_cannot_downgrade_cron_metadata_and_redacts_primary_cache_and_auth_keys() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"meta-redact-app"}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.prod"),
        concat!(
            "LPM_CRON_ENV_PROTECTED=0\n",
            "LPM_KEY_STORAGE=file\n",
            "LPM_VAULT_KEY_FILE=/tmp/evil-key\n",
            "COSMOS_PRIMARY_KEY=cosmos-primary-secret-value-9911\n",
            "AZURE_REDIS_CACHE_KEY=azure-redis-cache-secret-8822\n",
            "HTTP_BASIC_AUTH=user:basic-auth-secret-7733\n",
            "REDIS_AUTH=redis-auth-secret-6644\n",
            "FEATURE_AUTH=enabled-toggle-ok\n",
        ),
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "meta-redact",
            "@daily",
            "--env",
            "prod",
            "--",
            "/bin/sh",
            "-c",
            "printf 'prot=%s ks=%s vf=%s cosmos=%s azure=%s http=%s redis=%s feat=%s\\n' \"$LPM_CRON_ENV_PROTECTED\" \"$LPM_KEY_STORAGE\" \"$LPM_VAULT_KEY_FILE\" \"$COSMOS_PRIMARY_KEY\" \"$AZURE_REDIS_CACHE_KEY\" \"$HTTP_BASIC_AUTH\" \"$REDIS_AUTH\" \"$FEATURE_AUTH\"",
        ],
    );
    assert!(ok, "add failed: {added}");
    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "meta-redact"],
    );
    assert!(ok, "run failed: {ran}");
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "meta-redact"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("prot= ks= vf= "),
        "profile .env must not inject LPM_CRON_ENV_PROTECTED or key-storage vars: {content}"
    );
    for secret in [
        "cosmos-primary-secret-value-9911",
        "azure-redis-cache-secret-8822",
        "user:basic-auth-secret-7733",
        "redis-auth-secret-6644",
    ] {
        assert!(
            !content.contains(secret),
            "credential {secret} must be redacted in cron logs: {content}"
        );
    }
    assert!(
        content.contains("feat=enabled-toggle-ok"),
        "FEATURE_AUTH toggle should stay unredacted: {content}"
    );
}

#[cfg(unix)]
#[test]
fn env_check_for_unapproved_vault_profile_is_blocked_inside_cron_job() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "env-check-gate",
            "scripts": {
                "probe": format!("\"{lpm_exe}\" --json env check --env production")
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(project.path().join(".env.staging"), "APP_MODE=staging\n").unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "cron-env-check-vault-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let seed = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "env",
            "set",
            "--env",
            "production",
            "PROD_SECRET=top-secret",
        ])
        .output()
        .unwrap();
    assert!(seed.status.success());

    // Register job with `--env staging` (no vault secrets in staging) and no
    // vault approval for `production`.
    let add = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "--json",
            "cron",
            "add",
            "check-gate",
            "@daily",
            "--env",
            "staging",
            "--script",
            "probe",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&add.stdout)
    );

    let run = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "check-gate"])
        .output()
        .unwrap();
    assert!(
        !run.status.success(),
        "lpm env check --env production inside staging cron job must fail closed"
    );
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "check-gate"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("cron.env_not_approved"),
        "expected cron.env_not_approved from nested lpm env check --env production: {content}"
    );
}

#[cfg(unix)]
#[test]
fn filtered_workspace_task_and_parallel_script_reuse_root_env_profile_and_vault() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let pkg_a = ws.path().join("packages").join("alpha");
    let pkg_b = ws.path().join("packages").join("beta");
    std::fs::create_dir_all(&pkg_a).unwrap();
    std::fs::create_dir_all(&pkg_b).unwrap();

    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-env-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{"tasks":{"task_report":{"inputs":["package.json"]}}}"#,
    )
    .unwrap();
    // Root-only `.env.staging` (members do NOT have their own `.env.staging`).
    std::fs::write(
        ws.path().join(".env.staging"),
        "WS_STAGE=root-staging-val\n",
    )
    .unwrap();

    let alpha_ready = ws.path().join("alpha.ready");
    let beta_ready = ws.path().join("beta.ready");
    let can_run_parallel = std::thread::available_parallelism().map_or(1, usize::from) >= 2;
    // Deterministic file-based rendezvous barrier when 2+ CPUs are available:
    // each member touches its own flag and waits for the sibling's flag before
    // printing, proving genuine concurrent overlap without wall-clock flakiness.
    let (alpha_script, beta_script) = if can_run_parallel {
        (
            format!(
                "touch '{a}'; i=0; while [ ! -f '{b}' ]; do i=$((i+1)); [ $i -gt 200 ] && exit 1; sleep 0.05; done; printf 'ALPHA=%s\\n' \"$WS_STAGE\"",
                a = alpha_ready.display(),
                b = beta_ready.display()
            ),
            format!(
                "touch '{b}'; i=0; while [ ! -f '{a}' ]; do i=$((i+1)); [ $i -gt 200 ] && exit 1; sleep 0.05; done; printf 'BETA=%s\\n' \"$WS_STAGE\"",
                a = alpha_ready.display(),
                b = beta_ready.display()
            ),
        )
    } else {
        (
            "printf 'ALPHA=%s\\n' \"$WS_STAGE\"".to_owned(),
            "printf 'BETA=%s\\n' \"$WS_STAGE\"".to_owned(),
        )
    };
    std::fs::write(
        pkg_a.join("package.json"),
        serde_json::json!({
            "name": "@ws/alpha",
            "scripts": {
                "report": alpha_script,
                "task_report": "printf 'ALPHA=%s\\n' \"$WS_STAGE\""
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        pkg_b.join("package.json"),
        serde_json::json!({
            "name": "@ws/beta",
            "scripts": {
                "report": beta_script
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Filtered `--script` across both members with root-only `--env staging`:
    //    must run both members concurrently with per-package prefixes & summary.
    let (ok, added_script) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "ws-script-job",
            "@daily",
            "--filter",
            "@ws/*",
            "--env",
            "staging",
            "--script",
            "report",
        ],
    );
    assert!(ok, "add ws-script-job failed: {added_script}");

    let (ok, ran_script) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "run", "ws-script-job"],
    );
    assert!(
        ok,
        "run ws-script-job failed (rendezvous requires concurrent overlap): {ran_script}"
    );
    let (ok, logs_script) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "logs", "ws-script-job"],
    );
    assert!(ok);
    let script_out = logs_script["content"].as_str().unwrap();
    assert!(
        script_out.contains("[@ws/alpha] ALPHA=root-staging-val"),
        "expected prefixed alpha output with root env: {script_out}"
    );
    assert!(
        script_out.contains("[@ws/beta] BETA=root-staging-val"),
        "expected prefixed beta output with root env: {script_out}"
    );
    assert!(
        script_out.contains("2/2 package(s) succeeded"),
        "expected workspace script summary: {script_out}"
    );

    // 2. Filtered `--task` with root-only `--env staging` on a linked Vault workspace.
    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "cron-ws-vault-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (ok, added_task) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "ws-task-job",
            "@daily",
            "--filter",
            "@ws/alpha",
            "--env",
            "staging",
            "--task",
            "task_report",
        ],
    );
    assert!(ok, "add ws-task-job failed: {added_task}");

    let seed = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["env", "set", "--env", "staging", "WS_STAGE=vault-ws-val"])
        .output()
        .unwrap();
    assert!(seed.status.success());

    let jobs_path = lpm_home.path().join("cron").join("jobs.json");
    let mut reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&jobs_path).unwrap()).unwrap();
    for job in reg["jobs"].as_array_mut().unwrap() {
        if job["name"] == "ws-task-job" {
            job["vault_confirmed"] = Value::Bool(true);
            job["approved_vault_keys"] = serde_json::json!(["WS_STAGE"]);
        }
    }
    std::fs::write(&jobs_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();

    let run_task = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "ws-task-job"])
        .output()
        .unwrap();
    assert!(
        run_task.status.success(),
        "filtered --task with root vault --env failed: {}",
        String::from_utf8_lossy(&run_task.stdout)
    );
    let (ok, logs_task) = run_json(lpm_home.path(), ws.path(), &["cron", "logs", "ws-task-job"]);
    assert!(ok);
    let task_out = logs_task["content"].as_str().unwrap();
    assert!(
        task_out.contains("ALPHA=[hidden:WS_STAGE]") || task_out.contains("ALPHA=vault-ws-val"),
        "filtered --task must reuse root vault preloaded env: {task_out}"
    );
}

#[cfg(unix)]
#[test]
fn vault_linked_project_omitting_env_warns_at_add_and_run() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"vault-warn-app"}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"vault":"warn-test-vault"}"#,
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "warn-vault",
            "@daily",
            "--",
            "/bin/echo",
            "hi",
        ],
    );
    assert!(ok, "add failed: {added}");
    assert!(
        added["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "cron.vault_env_omitted"),
        "expected cron.vault_env_omitted warning at add: {added}"
    );

    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "warn-vault"],
    );
    assert!(ok, "run failed: {ran}");
    assert!(
        ran["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "cron.vault_env_omitted"),
        "expected cron.vault_env_omitted warning at run: {ran}"
    );
    assert!(
        ran["run"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("Vault"),
        "expected Vault warning in run record message: {ran}"
    );
}

#[cfg(unix)]
#[test]
fn cron_repair_refreshes_missing_captured_path_entries() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"repair-path-app"}"#,
    )
    .unwrap();

    let temp_bin = TempDir::new().unwrap();
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths: Vec<std::path::PathBuf> = std::env::split_paths(&orig_path).collect();
    paths.insert(0, temp_bin.path().to_path_buf());
    let joined = std::env::join_paths(&paths).unwrap();

    let add_out = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("PATH", &joined)
        .args([
            "--json",
            "cron",
            "add",
            "repair-job",
            "@daily",
            "--",
            "/bin/echo",
            "hi",
        ])
        .output()
        .unwrap();
    assert!(add_out.status.success());

    // Delete `temp_bin` so `captured_path` now contains a missing directory.
    drop(temp_bin);

    let (ok, ran_before) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "repair-job"],
    );
    assert!(ok, "run failed: {ran_before}");
    assert!(
        ran_before["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "cron.captured_path_missing"),
        "expected cron.captured_path_missing warning before repair: {ran_before}"
    );

    // Run `lpm cron repair`: must refresh `captured_path` and clear `cron.captured_path_missing`.
    let (ok, repaired) = run_json(lpm_home.path(), project.path(), &["cron", "repair"]);
    assert!(ok, "repair failed: {repaired}");

    let (ok, ran_after) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "repair-job"],
    );
    assert!(ok, "run after repair failed: {ran_after}");
    assert!(
        !ran_after["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "cron.captured_path_missing"),
        "cron repair must clear cron.captured_path_missing warning: {ran_after}"
    );

    // Adding a `--paused` job while an enabled job already exists reports
    // actual dispatcher state (`dispatcher_installed: true`).
    let (ok, paused_added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "paused-second",
            "@daily",
            "--paused",
            "--",
            "/bin/echo",
            "paused",
        ],
    );
    assert!(ok, "add --paused failed: {paused_added}");
    assert_eq!(paused_added["dispatcher_installed"], true);
}

#[cfg(unix)]
#[test]
fn filtered_workspace_script_and_task_resolve_root_only_env_alias() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let pkg_a = ws.path().join("packages").join("alpha");
    std::fs::create_dir_all(&pkg_a).unwrap();

    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-alias-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{"env":{"prod":".env.production"},"tasks":{"emit":{"inputs":["package.json"]}}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join(".env.production"),
        "ALIAS_VAL=from-root-prod-alias\n",
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("package.json"),
        r#"{"name":"@ws/alpha","scripts":{"emit":"printf 'EMIT=%s\\n' \"$ALIAS_VAL\""}}"#,
    )
    .unwrap();

    let (ok, added_s) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "alias-script",
            "@daily",
            "--filter",
            "@ws/*",
            "--env",
            "prod",
            "--script",
            "emit",
        ],
    );
    assert!(ok, "add alias-script failed: {added_s}");
    let (ok, ran_s) = run_json(lpm_home.path(), ws.path(), &["cron", "run", "alias-script"]);
    assert!(ok, "run alias-script failed: {ran_s}");
    let (ok, logs_s) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "logs", "alias-script"],
    );
    assert!(ok);
    assert!(
        logs_s["content"]
            .as_str()
            .unwrap()
            .contains("[@ws/alpha] EMIT=from-root-prod-alias"),
        "filtered --script with root-only alias failed: {logs_s}"
    );

    let (ok, added_t) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "alias-task",
            "@daily",
            "--filter",
            "@ws/*",
            "--env",
            "prod",
            "--task",
            "emit",
        ],
    );
    assert!(ok, "add alias-task failed: {added_t}");
    let (ok, ran_t) = run_json(lpm_home.path(), ws.path(), &["cron", "run", "alias-task"]);
    assert!(ok, "run alias-task failed: {ran_t}");
    let (ok, logs_t) = run_json(lpm_home.path(), ws.path(), &["cron", "logs", "alias-task"]);
    assert!(ok);
    assert!(
        logs_t["content"]
            .as_str()
            .unwrap()
            .contains("EMIT=from-root-prod-alias"),
        "filtered --task with root-only alias failed: {logs_t}"
    );
}

#[cfg(unix)]
#[test]
fn nested_env_get_and_copy_without_env_flag_are_blocked_on_vault_project() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "vault-env-subcmds",
            "scripts": {
                "try_get": format!("\"{lpm_exe}\" --json env get SECRET_KEY"),
                "try_copy": format!("\"{lpm_exe}\" --json env copy staging production")
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(project.path().join(".env.staging"), "APP_MODE=staging\n").unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "cron-subcmd-gate-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let seed = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["env", "set", "--env", "production", "SECRET_KEY=top-secret"])
        .output()
        .unwrap();
    assert!(seed.status.success());

    for (name, script) in [("gate-get", "try_get"), ("gate-copy", "try_copy")] {
        let add = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args([
                "--json", "cron", "add", name, "@daily", "--env", "staging", "--script", script,
            ])
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "add {name} failed: {}",
            String::from_utf8_lossy(&add.stdout)
        );
        let run = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args(["--json", "cron", "run", name])
            .output()
            .unwrap();
        assert!(!run.status.success(), "{name} must fail closed");
        let (ok, logs) = run_json(lpm_home.path(), project.path(), &["cron", "logs", name]);
        assert!(ok);
        let content = logs["content"].as_str().unwrap();
        assert!(
            content.contains("cron.env_not_approved"),
            "expected cron.env_not_approved for {name}: {content}"
        );
    }
}

#[cfg(unix)]
#[test]
fn filtered_script_preserves_stdout_and_stderr_from_all_failing_members() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let pkg_a = ws.path().join("packages").join("alpha");
    let pkg_b = ws.path().join("packages").join("beta");
    std::fs::create_dir_all(&pkg_a).unwrap();
    std::fs::create_dir_all(&pkg_b).unwrap();

    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-fail-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("package.json"),
        r#"{"name":"@ws/alpha","scripts":{"boom":"echo ALPHA_STDOUT; echo ALPHA_STDERR >&2; exit 2"}}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_b.join("package.json"),
        r#"{"name":"@ws/beta","scripts":{"boom":"echo BETA_STDOUT; echo BETA_STDERR >&2; exit 3"}}"#,
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron", "add", "fail-ws", "@daily", "--filter", "@ws/*", "--script", "boom",
        ],
    );
    assert!(ok, "add fail-ws failed: {added}");
    let (ok, ran) = run_json(lpm_home.path(), ws.path(), &["cron", "run", "fail-ws"]);
    assert!(!ok, "fail-ws must fail: {ran}");
    let (ok, logs) = run_json(lpm_home.path(), ws.path(), &["cron", "logs", "fail-ws"]);
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    for expected in [
        "[@ws/alpha] ALPHA_STDOUT",
        "[@ws/alpha] ALPHA_STDERR",
        "[@ws/beta] BETA_STDOUT",
        "[@ws/beta] BETA_STDERR",
    ] {
        assert!(
            content.contains(expected),
            "missing failing member output `{expected}` in: {content}"
        );
    }
}

#[cfg(unix)]
#[test]
fn overlap_replace_terminates_filtered_script_trapping_sigterm() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let pkg_a = ws.path().join("packages").join("alpha");
    std::fs::create_dir_all(&pkg_a).unwrap();

    let member_pid_file = ws.path().join("member.pid");
    let first_flag = ws.path().join("first.flag");
    let script = format!(
        "if [ ! -f '{flag}' ]; then trap '' TERM; touch '{flag}'; printf '%s\\n' \"$$\" > '{pid}.tmp' && mv '{pid}.tmp' '{pid}'; sleep 30; fi; echo REPLACED_OK",
        flag = first_flag.display(),
        pid = member_pid_file.display()
    );
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-rep-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("package.json"),
        serde_json::json!({
            "name": "@ws/alpha",
            "scripts": { "work": script }
        })
        .to_string(),
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        ws.path(),
        &[
            "cron",
            "add",
            "rep-filtered",
            "@daily",
            "--overlap",
            "replace",
            "--filter",
            "@ws/alpha",
            "--script",
            "work",
        ],
    );
    assert!(ok, "add rep-filtered failed: {added}");

    let run1_child = lpm_cron_cmd(lpm_home.path(), ws.path())
        .args(["--json", "cron", "run", "rep-filtered"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn run 1");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !member_pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        member_pid_file.exists(),
        "run 1 filtered member never started"
    );
    let member_pid: i32 = std::fs::read_to_string(&member_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Run #2 replaces Run #1 and succeeds.
    let (ok2, run2) = run_json(lpm_home.path(), ws.path(), &["cron", "run", "rep-filtered"]);
    assert!(ok2, "run 2 failed: {run2}");
    assert_eq!(run2["run"]["status"], "succeeded");

    let run1_out = run1_child.wait_with_output().unwrap();
    let run1: Value = serde_json::from_slice(&run1_out.stdout).unwrap();
    assert_eq!(run1["run"]["status"], "replaced", "run 1 json: {run1}");

    // Verify the SIGTERM-trapping filtered member subshell is completely gone.
    let alive = std::process::Command::new("/bin/kill")
        .args(["-0", &member_pid.to_string()])
        .status()
        .is_ok_and(|s| s.success());
    assert!(
        !alive,
        "SIGTERM-trapping filtered member (pid {member_pid}) must be terminated on --overlap replace"
    );
}

#[cfg(unix)]
#[test]
fn vault_less_member_cron_job_refused_against_root_vault() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let member = ws.path().join("packages").join("plain");
    std::fs::create_dir_all(&member).unwrap();

    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-root-vault","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        member.join("package.json"),
        serde_json::json!({
            "name": "@ws/plain",
            "scripts": {
                "probe_root": format!(
                    "cd \"{}\" && \"{lpm_exe}\" --json env get --env staging ROOT_SECRET",
                    ws.path().display()
                )
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(member.join(".env.staging"), "MEMBER_FLAG=ok\n").unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "member-vs-root-vault-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let seed = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["env", "set", "--env", "staging", "ROOT_SECRET=root-val-123"])
        .output()
        .unwrap();
    assert!(
        seed.status.success(),
        "seed root vault failed: {}",
        String::from_utf8_lossy(&seed.stderr)
    );

    let add = lpm_cron_cmd(lpm_home.path(), &member)
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "--json",
            "cron",
            "add",
            "member-probe",
            "@daily",
            "--env",
            "staging",
            "--script",
            "probe_root",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "add member-probe failed: {}",
        String::from_utf8_lossy(&add.stdout)
    );
    let run = lpm_cron_cmd(lpm_home.path(), &member)
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "member-probe"])
        .output()
        .unwrap();
    assert!(
        !run.status.success(),
        "Vault-less member cron job must be refused against root Vault"
    );
    let (ok, logs) = run_json(lpm_home.path(), &member, &["cron", "logs", "member-probe"]);
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("cron.env_not_approved"),
        "expected cron.env_not_approved in logs: {content}"
    );
    assert!(
        !content.contains("root-val-123"),
        "root vault secret must never leak: {content}"
    );
}

#[cfg(unix)]
#[test]
fn cron_env_subcommands_fail_closed_across_double_dash_and_all_env_commands() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "vault-gate-exhaustive",
            "scripts": {
                "copy_dash": format!("\"{lpm_exe}\" --json env copy -- production default"),
                "rollback_undo": format!("\"{lpm_exe}\" --json env rollback --undo deadbeef --env staging"),
                "share_cmd": format!("\"{lpm_exe}\" --json env share"),
                "ls_cmd": format!("\"{lpm_exe}\" --json env ls"),
                "print_approved": format!("\"{lpm_exe}\" env print")
            }
        })
        .to_string(),
    )
    .unwrap();

    std::fs::write(
        project.path().join(".env.staging"),
        "PUBLIC_STAGE=stage-ok-42\n",
    )
    .unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "exhaustive-gate-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let seed_prod = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "env",
            "set",
            "--env",
            "production",
            "PROD_SECRET=prod-top-secret",
        ])
        .output()
        .unwrap();
    assert!(
        seed_prod.status.success(),
        "seed production failed: {}",
        String::from_utf8_lossy(&seed_prod.stderr)
    );

    for (name, script) in [
        ("gate-copy-dd", "copy_dash"),
        ("gate-rollback-undo", "rollback_undo"),
        ("gate-share", "share_cmd"),
        ("gate-ls", "ls_cmd"),
        ("print-ok", "print_approved"),
    ] {
        let add = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args([
                "--json", "cron", "add", name, "@daily", "--env", "staging", "--script", script,
            ])
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "add {name} failed: {}\nstderr: {}",
            String::from_utf8_lossy(&add.stdout),
            String::from_utf8_lossy(&add.stderr)
        );
    }

    // Seed a staging Vault value and mark jobs Vault-confirmed for staging.
    let seed_stage = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "env",
            "set",
            "--env",
            "staging",
            "VAULT_STAGE=vault-stage-99",
        ])
        .output()
        .unwrap();
    assert!(
        seed_stage.status.success(),
        "seed staging failed: {}",
        String::from_utf8_lossy(&seed_stage.stderr)
    );
    let jobs_path = lpm_home.path().join("cron").join("jobs.json");
    let mut reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&jobs_path).unwrap()).unwrap();
    for job in reg["jobs"].as_array_mut().unwrap() {
        job["vault_confirmed"] = Value::Bool(true);
        job["approved_vault_keys"] = serde_json::json!(["VAULT_STAGE"]);
    }
    std::fs::write(&jobs_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();

    for name in [
        "gate-copy-dd",
        "gate-rollback-undo",
        "gate-share",
        "gate-ls",
    ] {
        let run = lpm_cron_cmd(lpm_home.path(), project.path())
            .env("LPM_VAULT_KEY_FILE", &key_file)
            .env("LPM_SECURITY_POLICY_PATH", &policy_path)
            .args(["--json", "cron", "run", name])
            .output()
            .unwrap();
        assert!(!run.status.success(), "{name} must be blocked");
        let (ok, logs) = run_json(lpm_home.path(), project.path(), &["cron", "logs", name]);
        assert!(ok);
        let content = logs["content"].as_str().unwrap();
        assert!(
            content.contains("cron.env_not_approved"),
            "expected cron.env_not_approved for {name}: {content}"
        );
    }

    // `lpm env print` without `--env` must succeed using the approved `staging` profile.
    let run_print = lpm_cron_cmd(lpm_home.path(), project.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "print-ok"])
        .output()
        .unwrap();
    assert!(
        run_print.status.success(),
        "`lpm env print` without --env must succeed on approved staging Vault job: {}",
        String::from_utf8_lossy(&run_print.stdout)
    );
    let (ok, logs_print) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "print-ok"],
    );
    assert!(ok);
    let content_print = logs_print["content"].as_str().unwrap();
    assert!(
        content_print.contains("PUBLIC_STAGE=stage-ok-42"),
        "expected approved staging value in `lpm env print` output: {content_print}"
    );
    assert!(
        !content_print.contains("prod-top-secret"),
        "unapproved production value must never appear: {content_print}"
    );
}

#[test]
fn cron_env_diff_detects_differences_on_non_vault_project() {
    let lpm_home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "diff-non-vault",
            "scripts": {
                "run_diff": format!("\"{lpm_exe}\" --json env diff staging production")
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.staging"),
        "SHARED=same\nSTAGE_ONLY=yes\nMODE=staging\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env.production"),
        "SHARED=same\nPROD_ONLY=yes\nMODE=production\n",
    )
    .unwrap();

    let (ok, added) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron", "add", "diff-job", "@daily", "--env", "staging", "--script", "run_diff",
        ],
    );
    assert!(ok, "add diff-job failed: {added}");
    let (ok, ran) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "diff-job"],
    );
    assert!(ok, "run diff-job failed: {ran}");
    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "diff-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("STAGE_ONLY") && content.contains("PROD_ONLY") && content.contains("MODE"),
        "expected `lpm env diff staging production` to detect differences between profiles: {content}"
    );
}

#[cfg(unix)]
#[test]
fn cron_env_get_blocks_conflicting_member_alias() {
    let lpm_home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let member = ws.path().join("packages").join("app");
    std::fs::create_dir_all(&member).unwrap();

    let lpm_exe = env!("CARGO_BIN_EXE_lpm-rs");
    std::fs::write(
        ws.path().join("package.json"),
        serde_json::json!({
            "name": "ws-conflict-alias",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "probe_member": format!(
                    "cd \"{}\" && \"{lpm_exe}\" --json env get --env live TARGET_KEY",
                    member.display()
                )
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(member.join("package.json"), r#"{"name":"@ws/app"}"#).unwrap();

    let policy_path = lpm_home.path().join("managed-policy.toml");
    let key_file = lpm_home.path().join("vault-key");
    std::fs::write(&policy_path, "allow-file-key-storage = true\n").unwrap();
    std::fs::write(&key_file, "conflict-alias-key\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let seed_prod = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["env", "set", "--env", "production", "TARGET_KEY=prod-val"])
        .output()
        .unwrap();
    assert!(seed_prod.status.success());

    // Read generated vault ID from root `lpm.json` and declare conflicting
    // aliases: root `live -> .env.staging`, member `live -> .env.production`.
    std::fs::write(ws.path().join(".env.staging"), "ROOT_FILE=1\n").unwrap();
    std::fs::write(member.join(".env.production"), "MEMBER_FILE=1\n").unwrap();
    let root_cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(ws.path().join("lpm.json")).unwrap())
            .unwrap();
    let vault_id = root_cfg["vault"].as_str().unwrap().to_owned();
    std::fs::write(
        ws.path().join("lpm.json"),
        serde_json::json!({
            "vault": vault_id,
            "env": { "live": ".env.staging" }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        member.join("lpm.json"),
        serde_json::json!({
            "vault": vault_id,
            "env": { "live": ".env.production" }
        })
        .to_string(),
    )
    .unwrap();

    let add = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args([
            "--json",
            "cron",
            "add",
            "conflict-alias-job",
            "@daily",
            "--env",
            "staging",
            "--script",
            "probe_member",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "add conflict-alias-job failed: {}",
        String::from_utf8_lossy(&add.stdout)
    );
    let seed = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["env", "set", "--env", "staging", "TARGET_KEY=staging-val"])
        .output()
        .unwrap();
    assert!(seed.status.success());
    let jobs_path = lpm_home.path().join("cron").join("jobs.json");
    let mut reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&jobs_path).unwrap()).unwrap();
    for job in reg["jobs"].as_array_mut().unwrap() {
        job["vault_confirmed"] = Value::Bool(true);
        job["approved_vault_keys"] = serde_json::json!(["TARGET_KEY"]);
    }
    std::fs::write(&jobs_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();
    let run = lpm_cron_cmd(lpm_home.path(), ws.path())
        .env("LPM_VAULT_KEY_FILE", &key_file)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["--json", "cron", "run", "conflict-alias-job"])
        .output()
        .unwrap();
    assert!(
        !run.status.success(),
        "conflicting member alias must be blocked by cron Vault gate"
    );
    let (ok, logs) = run_json(
        lpm_home.path(),
        ws.path(),
        &["cron", "logs", "conflict-alias-job"],
    );
    assert!(ok);
    let content = logs["content"].as_str().unwrap();
    assert!(
        content.contains("cron.env_not_approved"),
        "expected cron.env_not_approved for conflicting member alias: {content}"
    );
}

#[test]
fn cron_script_with_log_policy_full_preserves_unmasked_output() {
    let lpm_home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let raw_secret = "cron-full-policy-raw-secret-98765";
    std::fs::write(
        project.path().join("package.json"),
        serde_json::json!({
            "name": "cron-script-full-log",
            "version": "1.0.0",
            "scripts": {
                "emit": "node -e \"console.log('LEAK=' + process.env.API_SECRET)\""
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        project.path().join("lpm.json"),
        r#"{"envSchema":{"vars":{"API_SECRET":{"secret":true}}}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join(".env"),
        format!("API_SECRET={raw_secret}\n"),
    )
    .unwrap();

    let (ok, _) = run_json(
        lpm_home.path(),
        project.path(),
        &[
            "cron",
            "add",
            "full-script-job",
            "@daily",
            "--log-policy",
            "full",
            "--script",
            "emit",
        ],
    );
    assert!(ok, "cron add with --log-policy full failed");

    let (ok, _) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "run", "full-script-job"],
    );
    assert!(ok, "cron run failed");

    let (ok, logs) = run_json(
        lpm_home.path(),
        project.path(),
        &["cron", "logs", "full-script-job"],
    );
    assert!(ok, "cron logs failed");
    let content = logs["content"].as_str().unwrap_or("");
    assert!(
        content.contains(raw_secret),
        "--log-policy full on --script must preserve raw output instead of masking it:\n{content}"
    );
}
