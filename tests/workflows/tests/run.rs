//! Workflow tests for `lpm run`.
//!
//! These tests spawn the real `lpm-rs` binary against fixture projects
//! and verify exit codes, stdout/stderr, and task execution behavior.

#[allow(unused_imports)]
use crate::support;

use std::sync::{Arc, Mutex};
use support::auth_state::{SessionSeed, seed_sessions};
use support::mock_registry::MockRegistry;
use support::{
    TempProject, fallback_vault_file, lpm, lpm_spawnable, lpm_spawnable_from_path,
    write_repeated_file,
};
use wiremock::matchers::{header, method, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[test]
fn run_validates_every_requested_task_before_starting_any_task() {
    for flags in [&[][..], &["--parallel"][..], &["--stream"][..]] {
        let project =
            TempProject::empty(r#"{"name":"task-preflight","scripts":{"first":"node first.js"}}"#);
        project.write_file("first.js", "require('fs').writeFileSync('ran','yes');");
        let output = lpm(&project)
            .args(["run", "first", "missing"])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            !project.file_exists("ran"),
            "a task ran before all requested names were validated: {flags:?}"
        );
    }
}

#[test]
fn run_stops_before_lifecycle_hooks_when_linked_env_secrets_cannot_be_read() {
    let project = TempProject::empty(
        r#"{"name":"env-read-denial","scripts":{"prebuild":"node record.js pre","build":"node record.js main","postbuild":"node record.js post","second":"node record.js second"}}"#,
    );
    let project_id = "cli-approval-fixture";
    project.write_file(
        "lpm.json",
        &serde_json::json!({"vault":project_id}).to_string(),
    );
    project.write_file(
        "record.js",
        "require('fs').writeFileSync(process.argv[2] + '-ran', 'yes');",
    );
    let seed = lpm(&project)
        .args(["env", "set", "TOKEN=synthetic-fixture"])
        .output()
        .expect("create isolated env fixture");
    assert!(
        seed.status.success(),
        "fixture setup failed: {}",
        String::from_utf8_lossy(&seed.stderr)
    );
    std::fs::write(
        fallback_vault_file(project.home(), project_id),
        "invalid-encrypted-fixture",
    )
    .expect("make the isolated env record unreadable");
    for flags in [
        &[][..],
        &["--parallel"][..],
        &["--stream"][..],
        &["--no-env-check"][..],
    ] {
        let output = lpm(&project)
            .args(["run", "build", "second"])
            .args(flags)
            .output()
            .expect("run with unreadable secrets");
        assert!(
            !output.status.success(),
            "secret retrieval failure must stop execution: {flags:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("Run with --no-env-check to bypass"),
            "env access failure must not suggest bypassing approval: {stderr}"
        );
        if flags.is_empty() || flags.contains(&"--no-env-check") {
            assert!(
                stderr.contains("skips value checks and defaults"),
                "env access failure must explain the value-validation bypass: {stderr}"
            );
        }
        for phase in ["pre", "main", "post", "second"] {
            assert!(
                !project.file_exists(&format!("{phase}-ran")),
                "{phase} executed after secret retrieval failed: {flags:?}"
            );
        }
    }
}

#[test]
fn env_denial_emits_one_failed_json_envelope() {
    for flags in [&[][..], &["--parallel"][..], &["--stream"][..]] {
        let project = TempProject::empty(
            r#"{"name":"env-denial-json","scripts":{"first":"echo first","second":"echo second"}}"#,
        );
        project.write_file("lpm.json", r#"{"vault":"json-denied"}"#);
        assert!(
            lpm(&project)
                .args(["env", "set", "TOKEN=synthetic"])
                .output()
                .unwrap()
                .status
                .success()
        );
        std::fs::write(
            fallback_vault_file(project.home(), "json-denied"),
            "invalid-encrypted-fixture",
        )
        .unwrap();
        let output = lpm(&project)
            .args(["run", "first", "second", "--json", "--no-cache"])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "env denial emitted invalid JSON: {error}; {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            });
        assert_eq!(json["success"], false);
    }
}

#[test]
fn late_env_denial_during_cache_publication_never_reports_success() {
    for flags in [&[][..], &["--json"][..], &["--parallel", "--stream"][..]] {
        let project = TempProject::empty(
            r#"{"name":"cache-env-denial","scripts":{"build":"node build.js"}}"#,
        );
        project.write_file("lpm.json", r#"{"vault":"cache-denied","tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js"],"outputs":["dist/**"]}}}"#);
        let record = fallback_vault_file(project.home(), "cache-denied");
        project.write_file("build.js", &format!("const fs=require('fs');fs.mkdirSync('dist',{{recursive:true}});fs.writeFileSync('dist/result','ok');fs.writeFileSync({},'invalid-encrypted-fixture');",serde_json::to_string(&record.to_string_lossy()).unwrap()));
        assert!(
            lpm(&project)
                .args(["env", "set", "TOKEN=synthetic"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let output = lpm(&project)
            .args(["run", "build"])
            .args(flags)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "cache reread denial must fail the run"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains(" · success") && !stderr.contains("1 completed"),
            "success was reported after env denial: {stderr}"
        );
        if flags.contains(&"--json") {
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["success"], false);
        }
    }
}

#[cfg(unix)]
#[test]
fn run_keeps_the_inherited_path_when_an_entry_is_not_valid_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let project =
        TempProject::empty(r#"{"name":"non-utf8-path","scripts":{"probe":"lpm-probe-helper"}}"#);
    let tools = project.path().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let helper = tools.join("lpm-probe-helper");
    std::fs::write(&helper, "#!/bin/sh\necho helper-ran\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    // APFS refuses names that aren't UTF-8, so the odd entry needn't exist.
    let mut path = std::ffi::OsString::from(std::ffi::OsStr::from_bytes(b"/nonexistent-\xff"));
    path.push(":");
    path.push(&tools);
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap());

    let output = lpm(&project)
        .env("PATH", path)
        .args(["run", "probe"])
        .output()
        .unwrap();

    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("helper-ran"),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn run_keeps_a_quoted_inherited_path_entry_that_holds_a_semicolon() {
    let project =
        TempProject::empty(r#"{"name":"quoted-path","scripts":{"probe":"lpm-probe-helper"}}"#);
    let tools = project.path().join("tools;special");
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(
        tools.join("lpm-probe-helper.cmd"),
        "@echo off\r\necho helper-ran\r\n",
    )
    .unwrap();
    let mut path = std::ffi::OsString::from("\"");
    path.push(&tools);
    path.push("\";");
    path.push(std::env::var_os("PATH").unwrap());

    let output = lpm(&project)
        .env("PATH", path)
        .args(["run", "probe"])
        .output()
        .unwrap();

    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("helper-ran"),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn concurrent_workspace_members_label_every_output_line_with_their_member() {
    let project = TempProject::empty(r#"{"name":"concurrent-output","workspaces":["packages/*"]}"#);
    for name in ["alpha", "beta"] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &serde_json::json!({
                "name": name,
                "scripts": { "build": "node print.js" }
            })
            .to_string(),
        );
        // Each member prints in steps, so lines from the two interleave.
        project.write_file(
            &format!("packages/{name}/print.js"),
            &format!(
                "let i = 0; const t = setInterval(() => {{ console.log('{name}-line-' + i); \
                 if (++i === 4) clearInterval(t); }}, 40);"
            ),
        );
    }

    let output = lpm(&project)
        .args(["run", "build", "--all", "--workspace-concurrency", "2"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for name in ["alpha", "beta"] {
        let lines: Vec<&str> = printed
            .lines()
            .filter(|line| line.contains(&format!("{name}-line-")))
            .collect();
        assert_eq!(lines.len(), 4, "{printed}");
        for line in lines {
            assert!(
                line.contains(&format!("{name}:build")),
                "a concurrent member's line has no member label: {line:?}\n{printed}"
            );
        }
    }
}

#[test]
fn workspace_env_denial_stops_later_members_even_with_no_bail() {
    for flags in [&[][..], &["--parallel", "--stream"][..]] {
        let project =
            TempProject::empty(r#"{"name":"env-denial-workspace","workspaces":["packages/*"]}"#);
        for name in ["a", "b"] {
            project.write_file(&format!("packages/{name}/package.json"),
                &serde_json::json!({"name":name,"scripts":{"prebuild":"node record.js pre","build":"node record.js main","postbuild":"node record.js post"}}).to_string());
            project.write_file(
                &format!("packages/{name}/record.js"),
                "require('fs').writeFileSync(process.argv[2] + '-ran', 'yes');",
            );
        }
        project.write_file("packages/a/lpm.json", r#"{"vault":"workspace-denied"}"#);
        let denied_dir = project.path().join("packages/a");
        let seed = lpm(&project)
            .current_dir(&denied_dir)
            .args(["env", "set", "TOKEN=synthetic"])
            .output()
            .unwrap();
        assert!(
            seed.status.success(),
            "{}",
            String::from_utf8_lossy(&seed.stderr)
        );
        std::fs::write(
            fallback_vault_file(project.home(), "workspace-denied"),
            "invalid-encrypted-fixture",
        )
        .unwrap();
        let output = lpm(&project)
            .args([
                "run",
                "build",
                "--all",
                "--workspace-concurrency",
                "1",
                "--no-bail",
                "--no-cache",
            ])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        for name in ["a", "b"] {
            for phase in ["pre", "main", "post"] {
                assert!(
                    !project.file_exists(&format!("packages/{name}/{phase}-ran")),
                    "{name}/{phase} ran after env denial: {flags:?}"
                );
            }
        }
    }
}

#[test]
fn watch_exits_without_hooks_when_linked_env_retrieval_is_denied() {
    for task in ["build", "entry.js"] {
        let project = TempProject::empty(
            r#"{"name":"env-denial-watch","scripts":{"prebuild":"node record.js","build":"node record.js","postbuild":"node record.js"}}"#,
        );
        project.write_file("lpm.json", r#"{"vault":"watch-denied"}"#);
        project.write_file("record.js", "require('fs').writeFileSync('ran', 'yes');");
        project.write_file("entry.js", "require('fs').writeFileSync('ran', 'yes');");
        let seed = lpm(&project)
            .args(["env", "set", "TOKEN=synthetic"])
            .output()
            .unwrap();
        assert!(seed.status.success());
        std::fs::write(
            fallback_vault_file(project.home(), "watch-denied"),
            "invalid-encrypted-fixture",
        )
        .unwrap();
        let mut watcher = if task == "entry.js" {
            TaskWatcher::start_command(&project, &[task, "--watch"], &[])
        } else {
            TaskWatcher::start(&project, task, &["--no-bail"])
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            if let Some(status) = watcher.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "watch remained active after env denial: {}",
                std::fs::read_to_string(&watcher.diagnostics).unwrap_or_default()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(!status.success());
        assert!(!project.file_exists("ran"));
    }
}

#[test]
fn run_rejects_upstream_dependencies_without_workspace_selection() {
    for dependency in ["^", "^^build", "^build"] {
        for flags in [
            &[][..],
            &["--parallel"][..],
            &["--stream"][..],
            &["--json"][..],
        ] {
            let project = TempProject::empty(r#"{"name":"task-upstream-context"}"#);
            project.write_file("lpm.json", &serde_json::json!({"tasks":{"build":{"command":"node build.js","dependsOn":[dependency]}}}).to_string());
            project.write_file("build.js", "require('fs').writeFileSync('ran','yes');");
            let output = lpm(&project)
                .args(["run", "build"])
                .args(flags)
                .output()
                .unwrap();
            assert!(
                !output.status.success(),
                "ignored upstream dependency {dependency} with {flags:?}"
            );
            assert!(!project.file_exists("ran"));
        }
    }
}

#[test]
fn watch_rejects_upstream_dependencies_before_starting_tasks() {
    let project = TempProject::empty(r#"{"name":"watch-upstream-context"}"#);
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"command":"node build.js","dependsOn":["^build"]}}}"#,
    );
    project.write_file("build.js", "require('fs').writeFileSync('ran','yes');");
    let mut watcher = TaskWatcher::start(&project, "build", &[]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while watcher.child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!project.file_exists("ran"));
    assert!(
        watcher
            .child
            .try_wait()
            .unwrap()
            .is_some_and(|status| !status.success())
    );
}

#[test]
fn watch_rejects_invalid_tasks_even_when_an_import_is_missing() {
    for task in [
        serde_json::json!({"command":"node build.js", "dependsOn":["^build"]}),
        serde_json::json!({"command":"node build.js", "inputs":["["]}),
    ] {
        let project = TempProject::empty(r#"{"name":"watch-invalid-with-import"}"#);
        project.write_file(
            "lpm.json",
            &serde_json::json!({"envSchema":{"extends":["missing.json"]},"tasks":{"build":task}})
                .to_string(),
        );
        project.write_file("build.js", "require('fs').writeFileSync('ran','yes');");
        let mut watcher = TaskWatcher::start(&project, "build", &[]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while watcher.child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            watcher
                .child
                .try_wait()
                .unwrap()
                .is_some_and(|status| !status.success()),
            "invalid tasks were admitted to repair watch"
        );
        assert!(!project.file_exists("ran"));
    }
}

#[cfg(unix)]
#[test]
fn parallel_preparation_errors_wait_for_started_tasks() {
    if std::thread::available_parallelism().map_or(1, |n| n.get()) < 3 {
        return;
    }
    let project = TempProject::empty(r#"{"name":"parallel-worker-cleanup"}"#);
    project.write_file("lpm.json", r#"{"tasks":{
      "gate":{"command":"node gate.js"},
      "bad":{"command":"echo should-not-run","cache":true,"inputs":["src/**"],"outputs":["dist/**"]},
      "slow":{"command":"node slow.js"}
    }}"#);
    write_preparation_barriers(&project, "", "");
    let external = tempfile::tempdir().unwrap();
    std::fs::write(external.path().join("input"), "outside").unwrap();
    std::fs::create_dir(project.path().join("src")).unwrap();
    std::os::unix::fs::symlink(
        external.path().join("input"),
        project.path().join("src/input"),
    )
    .unwrap();
    assert_preparation_error_drains_tasks(
        &project,
        &["run", "gate", "bad", "slow", "--parallel"],
        "",
    );
}

#[cfg(unix)]
#[test]
fn workspace_preparation_errors_wait_for_started_members() {
    let project =
        TempProject::empty(r#"{"name":"workspace-worker-cleanup","workspaces":["packages/*"]}"#);
    for name in ["a", "b"] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &serde_json::json!({"name":name,"version":"1.0.0"}).to_string(),
        );
    }
    project.write_file(
        "packages/a/lpm.json",
        r#"{"tasks":{
      "gate":{"command":"node gate.js"},
      "bad":{"command":"echo should-not-run","cache":true,"inputs":["src/**"],"outputs":["dist/**"]}
    }}"#,
    );
    project.write_file(
        "packages/b/lpm.json",
        r#"{"tasks":{"gate":{"command":"node slow.js"},"bad":{"command":"echo done"}}}"#,
    );
    write_preparation_barriers(&project, "packages/a/", "packages/b/");
    let external = tempfile::tempdir().unwrap();
    std::fs::write(external.path().join("input"), "outside").unwrap();
    std::fs::create_dir(project.path().join("packages/a/src")).unwrap();
    std::os::unix::fs::symlink(
        external.path().join("input"),
        project.path().join("packages/a/src/input"),
    )
    .unwrap();
    assert_preparation_error_drains_tasks(
        &project,
        &[
            "run",
            "gate",
            "bad",
            "--all",
            "--workspace-concurrency",
            "2",
        ],
        "packages/b/",
    );
}

#[cfg(unix)]
fn write_preparation_barriers(project: &TempProject, gate_dir: &str, slow_dir: &str) {
    let ready = project.path().join(format!("{slow_dir}slow.ready"));
    project.write_file(&format!("{gate_dir}gate.js"), &format!(
        "const fs=require('fs'); const deadline=Date.now()+8000; const timer=setInterval(()=>{{if(fs.existsSync({})||Date.now()>deadline)clearInterval(timer);}},10);",
        serde_json::to_string(&ready).unwrap()
    ));
    project.write_file(&format!("{slow_dir}slow.js"), "const fs=require('fs');fs.writeFileSync('slow.ready','yes');const deadline=Date.now()+8000;const timer=setInterval(()=>{if(fs.existsSync('slow.release')||Date.now()>deadline){clearInterval(timer);fs.writeFileSync('slow.done','yes');}},10);");
}

#[cfg(unix)]
fn assert_preparation_error_drains_tasks(project: &TempProject, args: &[&str], slow_dir: &str) {
    let diagnostics = project.path().join("worker-error.log");
    let mut command = lpm_spawnable(project);
    command
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&diagnostics).unwrap());
    let mut child = command.spawn().unwrap();
    wait_for_task_marker(
        &mut child,
        &project.path().join(format!("{slow_dir}slow.ready")),
        "slow task startup",
    );
    std::thread::sleep(std::time::Duration::from_millis(400));
    let premature = child.try_wait().unwrap().is_some();
    project.write_file(&format!("{slow_dir}slow.release"), "go");
    let status = child.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !project.file_exists(&format!("{slow_dir}slow.done"))
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!status.success());
    assert!(
        std::fs::read_to_string(diagnostics)
            .unwrap()
            .contains("outside project")
    );
    assert!(
        !premature,
        "CLI returned while a started task was still active"
    );
    assert!(project.file_exists(&format!("{slow_dir}slow.done")));
}

#[test]
fn run_rejects_an_invalid_env_schema_regex_before_starting_the_script() {
    let project = TempProject::empty(
        r#"{
            "name":"invalid-env-regex",
            "version":"1.0.0",
            "scripts":{"should-not-run":"node should-not-run.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"TOKEN":{"pattern":"("}}}}"#,
    );
    project.write_file(
        "should-not-run.js",
        "require('fs').writeFileSync('spawned.txt', 'yes');\n",
    );

    let output = lpm(&project)
        .args(["run", "should-not-run"])
        .output()
        .expect("run a script with an invalid env schema regex");

    assert!(!output.status.success(), "invalid regex must fail");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("env.invalid_pattern at lpm.json/envSchema/vars/TOKEN"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project.file_exists("spawned.txt"),
        "script started before env schema validation"
    );
}

#[cfg(unix)]
#[test]
fn run_rejects_an_environment_file_symlink_outside_the_project() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{
            "name":"env-symlink-containment",
            "version":"1.0.0",
            "scripts":{"read-secret":"node -e \"require('fs').writeFileSync('leaked', process.env.EXTERNAL_SECRET || '<unset>')\""}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"environments":{"staging":{"file":"config/.env.staging"}}}"#,
    );
    let external = project.home().join("outside-secret.env");
    std::fs::write(&external, "EXTERNAL_SECRET=must-not-load\n")
        .expect("write external secret file");
    let configured = project.path().join("config/.env.staging");
    std::fs::create_dir_all(configured.parent().unwrap()).expect("create env directory");
    symlink(&external, &configured).expect("create external env symlink");

    let output = lpm(&project)
        .args(["run", "read-secret", "--env", "staging"])
        .output()
        .expect("run with an environment file symlink");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "external environment symlink was accepted:\n{combined}"
    );
    assert!(
        !project.file_exists("leaked"),
        "script ran after the environment containment failure"
    );
    assert!(
        combined.contains("outside the project"),
        "containment error was not actionable:\n{combined}"
    );
}

#[cfg(unix)]
#[test]
fn run_without_lpm_json_rejects_a_standard_env_symlink_outside_the_project() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{
            "name":"standard-env-symlink-containment",
            "version":"1.0.0",
            "scripts":{"read-secret":"node -e \"require('fs').writeFileSync('leaked', process.env.EXTERNAL_SECRET || '<unset>')\""}
        }"#,
    );
    let external = project.home().join("outside-standard.env");
    std::fs::write(&external, "EXTERNAL_SECRET=must-not-load\n")
        .expect("write external secret file");
    symlink(&external, project.path().join(".env")).expect("create external .env symlink");

    let output = lpm(&project)
        .args(["run", "read-secret"])
        .output()
        .expect("run without lpm.json through an external .env symlink");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        !output.status.success(),
        "external standard environment symlink was accepted:\n{combined}"
    );
    assert!(
        !project.file_exists("leaked"),
        "script ran after the standard environment containment failure"
    );
    assert!(
        combined.contains("outside the project"),
        "containment error was not actionable:\n{combined}"
    );
}

/// A project whose `capture` shim runs `record-args.js`, which records the
/// arguments it gets in `args.json`. The script must not be named after the
/// command: cmd.exe looks in the project first and, through `PATHEXT`, would
/// run a `capture.js` there with Windows Script Host instead of the shim.
#[cfg(windows)]
fn windows_argument_capture_project(scripts: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"windows-literal-args",
            "version":"1.0.0",
            "scripts":{scripts}
        }}"#
    ));
    project.write_file(
        "record-args.js",
        "require('fs').writeFileSync('args.json', JSON.stringify(process.argv.slice(2)));\n",
    );
    std::fs::create_dir_all(project.path().join("node_modules/.bin"))
        .expect("create local bin directory");
    project.write_file(
        "node_modules/.bin/capture.cmd",
        "@ECHO OFF\r\nnode \"%~dp0\\..\\..\\record-args.js\" %*\r\n",
    );
    project
}

/// The arguments `record-args.js` recorded last, or a failure that shows
/// what lpm printed.
#[cfg(windows)]
fn recorded_arguments(project: &TempProject, output: &std::process::Output) -> serde_json::Value {
    let recorded =
        std::fs::read_to_string(project.path().join("args.json")).unwrap_or_else(|error| {
            panic!(
                "no args.json in {} ({error}); lpm printed:\n{}{}",
                project.path().display(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    serde_json::from_str(&recorded).expect("parse recorded arguments")
}

/// Arguments reach the script's last command intact, whether that is the
/// `capture.cmd` shim, which has cmd.exe read them twice, or `node`, which
/// gets them after one reading — wherever the script's first word points.
#[cfg(windows)]
#[test]
fn run_passes_cmd_metacharacters_as_literal_arguments() {
    let project = windows_argument_capture_project(
        r#"{
            "capture":"capture",
            "chained":"node -e 0 && capture",
            "reverse":"capture && node record-args.js"
        }"#,
    );
    // The quote-escaping payload comes before `quoted"value`, whose odd
    // number of quotes would otherwise leave it inside a quoted stretch.
    let args = [
        "x\" & echo PWNED>injected-marker & \"",
        "",
        "two words",
        "tab\tvalue",
        "snowman-☃",
        "a&b",
        "c|d",
        "e<f",
        "g>h",
        "%PATH%",
        "!delayed!",
        "quoted\"value",
        "trail\\",
        "--flag=1",
        "& echo PWNED > injected-marker",
    ];

    for script in ["capture", "chained", "reverse"] {
        let _ = std::fs::remove_file(project.path().join("args.json"));
        let output = lpm(&project)
            .args(["run", script, "--"])
            .args(args)
            .output()
            .expect("run script with cmd.exe metacharacters");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(
            !project.file_exists("injected-marker"),
            "{script}: an argument ran as a command"
        );
        assert!(output.status.success(), "{script} failed:\n{combined}");
        assert_eq!(
            recorded_arguments(&project, &output),
            serde_json::json!(args),
            "{script}"
        );
    }
}

/// Through a pipe, cmd.exe reads the arguments again a number of times that
/// depends on what runs, so only words it gives no meaning to are passed.
#[cfg(windows)]
#[test]
fn run_refuses_arguments_cmd_would_read_again_on_the_way() {
    let project = windows_argument_capture_project(
        r#"{
            "piped":"node -e 0 | capture",
            "piped-if":"node -e 0 | if 1==1 node -e 0 & capture",
            "piped-escaped-if":"node -e 0 | i^f 1==1 node -e 0 & capture",
            "piped-if-paren":"node -e 0 | if(1)==(1) node -e 0 & capture",
            "piped-redirected-if":"node -e 0 | 2>nul if 1==1 node -e 0 & capture"
        }"#,
    );

    // cmd.exe refuses a line with a redirection before `if`, so that script
    // never runs, whatever its arguments.
    for (script, runs) in [
        ("piped", true),
        ("piped-if", true),
        ("piped-escaped-if", true),
        ("piped-if-paren", true),
        ("piped-redirected-if", false),
    ] {
        let _ = std::fs::remove_file(project.path().join("args.json"));
        let output = lpm(&project)
            .args([
                "run",
                script,
                "--",
                "--flag=1",
                "x\" & echo PWNED>injected-marker & \"",
            ])
            .output()
            .expect("run script with cmd.exe metacharacters");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{script} ran:\n{combined}");
        assert!(combined.contains("cannot pass"), "{combined}");
        assert!(!project.file_exists("args.json"), "{script} ran");
        assert!(!project.file_exists("injected-marker"));

        let output = lpm(&project)
            .args(["run", script, "--", "--flag=1", r"src\index.ts"])
            .output()
            .expect("run script with plain arguments");
        if !runs {
            assert!(!output.status.success(), "{script} ran");
            assert!(!project.file_exists("args.json"), "{script} ran");
            continue;
        }
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            recorded_arguments(&project, &output),
            serde_json::json!(["--flag=1", r"src\index.ts"]),
            "{script}"
        );
    }
}

/// After a trailing operator the arguments would be a command of their own,
/// and after a trailing redirection the file it writes, so none are passed.
/// Nor are they where cmd.exe would find either only after expanding a
/// variable, from the project's `.env` or from LPM's own environment; when
/// a pipe's cmd.exe reads the line again, with one level of `^` taken out
/// and variables expanded again; or to a nested cmd.exe, which reads its
/// command line again however it is written.
#[cfg(windows)]
#[test]
fn run_refuses_arguments_that_would_make_their_own_command() {
    let project = windows_argument_capture_project(
        r#"{
            "dangling":"node -e 0 &&",
            "redirected":"capture >",
            "conditional":"if 1==2 (node -e 0) else",
            "expanded":"node -e 0 %CHAIN%",
            "expanded-inherited":"node -e 0 %LPM_TEST_CHAIN%",
            "piped-escaped-operator":"node -e 0 | echo X ^&",
            "piped-expanded-again":"node -e 0 | capture %LPM_TEST_AGAIN%",
            "nested":"cmd/c capture",
            "nested-conditional":"cmd /d /c if 1==1",
            "nested-grouped":"cmd /d /c if 1==2 (echo a)",
            "nested-quoted":"cmd /d /c \"if 1==1\"",
            "nested-r":"cmd /d /r if 1==1",
            "nested-semicolon":"cmd; /d /c if 1==1",
            "nested-comspec":"\"%ComSpec%\" /d /c if 1==1",
            "nested-comspec-part":"\"%ComSpec:~0%\" /d /c \"node -e 0 &&\"",
            "closed-block":"if exist nonexistent (node -e 0 && capture)",
            "piped-closed-block":"node -e 0 | if 1==2 (echo a & capture)",
            "expanded-folded":"node -e 0 %ᾳ%",
            "expanded-colon":"node -e 0 %A:%"
        }"#,
    );
    // Windows takes `ᾳ` for `ᾼ`, though Rust upper-cases both to `ΑΙ`; and
    // a `:` that ends a reference is part of the name, as in `%=C:%`.
    project.write_file(".env", "CHAIN=\"&&\"\nᾼ=\"&&\"\nA:=\"&&\"\n");

    let mkdir: &[&str] = &["mkdir", "INJECTEDDIR"];
    for (script, args) in [
        ("dangling", mkdir),
        ("redirected", &["plain-target.txt", "--flag"]),
        ("conditional", mkdir),
        ("expanded", mkdir),
        ("expanded-inherited", mkdir),
        ("piped-escaped-operator", mkdir),
        ("piped-expanded-again", mkdir),
        ("nested", mkdir),
        ("nested-conditional", mkdir),
        ("nested-grouped", &["else", "mkdir", "INJECTEDDIR"]),
        ("nested-quoted", mkdir),
        ("nested-r", mkdir),
        ("nested-semicolon", mkdir),
        ("nested-comspec", mkdir),
        ("nested-comspec-part", mkdir),
        ("closed-block", &["else", "mkdir", "INJECTEDDIR"]),
        ("piped-closed-block", &["else", "mkdir", "INJECTEDDIR"]),
        ("expanded-folded", mkdir),
        ("expanded-colon", mkdir),
    ] {
        let output = lpm(&project)
            .args(["run", script, "--"])
            .args(args)
            .env("LPM_TEST_CHAIN", "&&")
            .env("LPM_TEST_AGAIN", "%LPM_TEST_CHAIN%")
            .output()
            .expect("run script ending without a command");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{script} ran:\n{combined}");
        assert!(combined.contains("ends in an operator"), "{combined}");
        assert!(!project.file_exists("INJECTEDDIR"));
        assert!(!project.file_exists("plain-target.txt"));
        assert!(!project.file_exists("args.json"), "{script} ran");
    }
}

/// Part of a variable holds nothing its value doesn't, so a script that uses
/// one in an argument still gets arguments; and a `)` that closes no block
/// is read as any other character, so it only keeps cmd.exe's readings of
/// the arguments from being known.
#[cfg(windows)]
#[test]
fn run_passes_arguments_past_part_of_a_variable_and_a_lone_parenthesis() {
    let project = windows_argument_capture_project(
        r#"{
            "tagged":"capture --tag=%TIME:~0,2%",
            "slashed":"capture %CD:\\=/%",
            "lone-parenthesis":"capture :) a b"
        }"#,
    );

    let watch: &[&str] = &["--watch", "two words"];
    for (script, args, recorded_tail) in [
        ("tagged", watch, watch),
        ("slashed", watch, watch),
        (
            "lone-parenthesis",
            &["--watch"],
            &[":)", "a", "b", "--watch"],
        ),
    ] {
        let _ = std::fs::remove_file(project.path().join("args.json"));
        let output = lpm(&project)
            .args(["run", script, "--"])
            .args(args)
            .output()
            .expect("run script with part of a variable");
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let recorded: Vec<String> = serde_json::from_value(recorded_arguments(&project, &output))
            .expect("recorded arguments are strings");
        assert!(
            recorded.len() >= recorded_tail.len()
                && recorded[recorded.len() - recorded_tail.len()..] == *recorded_tail,
            "{script}: {recorded:?}"
        );
    }

    let output = lpm(&project)
        .args(["run", "lone-parenthesis", "--", "two words"])
        .output()
        .expect("run script after a lone parenthesis");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot pass"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for cc in chars.by_ref() {
                let cb = cc as u32;
                if (0x40..=0x7e).contains(&cb) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Default)]
struct RemoteCacheState {
    artifact: Arc<Mutex<Option<Vec<u8>>>>,
    tag: Arc<Mutex<Option<String>>>,
    sha: Arc<Mutex<Option<String>>>,
}

struct RemoteCacheGetResponder {
    state: RemoteCacheState,
}

impl Respond for RemoteCacheGetResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let artifact = self
            .state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .clone();
        let Some(artifact) = artifact else {
            return ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": "Remote cache artifact not found"
            }));
        };

        let mut response = ResponseTemplate::new(200)
            .insert_header("Content-Type", "application/octet-stream")
            .insert_header("Content-Length", artifact.len().to_string())
            .set_body_bytes(artifact);
        if let Some(tag) = self
            .state
            .tag
            .lock()
            .expect("remote cache tag mutex poisoned")
            .clone()
        {
            response = response.insert_header("x-artifact-tag", tag);
        }
        if let Some(sha) = self
            .state
            .sha
            .lock()
            .expect("remote cache sha mutex poisoned")
            .clone()
        {
            response = response.insert_header("x-artifact-sha", sha);
        }
        response
    }
}

struct RemoteCachePutResponder {
    state: RemoteCacheState,
}

impl Respond for RemoteCachePutResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        *self
            .state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned") = Some(request.body.clone());
        *self
            .state
            .tag
            .lock()
            .expect("remote cache tag mutex poisoned") = request
            .headers
            .get("x-artifact-tag")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        *self
            .state
            .sha
            .lock()
            .expect("remote cache sha mutex poisoned") = request
            .headers
            .get("x-artifact-sha")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);

        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] }))
    }
}

async fn mount_stateful_remote_cache(server: &MockServer, state: RemoteCacheState) {
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RemoteCacheGetResponder {
            state: state.clone(),
        })
        .mount(server)
        .await;

    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RemoteCachePutResponder { state })
        .mount(server)
        .await;
}

/// Answers a lookup that asks for a redirect as the LPM.dev Registry does:
/// 302 to the artifact's storage path, with its headers on the redirect.
struct RedirectingGetResponder {
    state: RemoteCacheState,
    /// Where the redirect leads, in place of this server's storage.
    location: Option<String>,
}

impl Respond for RedirectingGetResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let asked = request
            .headers
            .get("x-lpm-download-redirect")
            .is_some_and(|value| value == "1");
        let stored = self
            .state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_some();
        if !asked || !stored {
            return RemoteCacheGetResponder {
                state: self.state.clone(),
            }
            .respond(request);
        }
        let hash = request.url.path().rsplit('/').next().unwrap_or_default();
        let location = self
            .location
            .clone()
            .unwrap_or_else(|| format!("/storage/{hash}"));
        let mut response = ResponseTemplate::new(302).insert_header("Location", location);
        if let Some(tag) = self
            .state
            .tag
            .lock()
            .expect("remote cache tag mutex poisoned")
            .clone()
        {
            response = response.insert_header("x-artifact-tag", tag);
        }
        if let Some(sha) = self
            .state
            .sha
            .lock()
            .expect("remote cache sha mutex poisoned")
            .clone()
        {
            response = response.insert_header("x-artifact-sha", sha);
        }
        response
    }
}

/// Serves stored artifacts from storage, refusing a request that carries a
/// token, which a redirect must not pass on.
struct StorageGetResponder {
    state: RemoteCacheState,
    present: bool,
}

impl Respond for StorageGetResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if request.headers.contains_key("authorization") {
            return ResponseTemplate::new(400).set_body_string("token sent to storage");
        }
        let artifact = self
            .state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .clone();
        match artifact {
            Some(artifact) if self.present => ResponseTemplate::new(200)
                .insert_header("Content-Length", artifact.len().to_string())
                .set_body_bytes(artifact),
            _ => ResponseTemplate::new(404).set_body_string("<Error>NoSuchKey</Error>"),
        }
    }
}

async fn mount_redirecting_remote_cache(
    server: &MockServer,
    state: RemoteCacheState,
    present: bool,
) {
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RedirectingGetResponder {
            state: state.clone(),
            location: None,
        })
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/storage/[a-fA-F0-9]+$"))
        .respond_with(StorageGetResponder {
            state: state.clone(),
            present,
        })
        .mount(server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RemoteCachePutResponder { state })
        .mount(server)
        .await;
}

fn remote_cache_project(server: &MockServer, extra_remote_config: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{
        "name": "remote-cache-test",
        "version": "1.0.0",
        "scripts": {
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','remote-hit'); fs.writeFileSync('executed-marker','ran'); console.log('remote-build-output')\""
        }
    }"#,
    );
    project.write_file(".gitignore", "executed-marker\n");

    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"{extra_remote_config}
            }},
            "tasks": {{
                "build": {{
                    "cache": true,
                    "outputs": ["dist/**"]
                }}
            }}
        }}"#,
            server.uri(),
        ),
    );
    project
}

fn project_remote_cache_url(project: &TempProject) -> String {
    let config: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json")).unwrap();
    config["remoteCache"]["url"]
        .as_str()
        .expect("lpm.json remoteCache.url")
        .to_owned()
}

fn run_build_with_remote_token(project: &TempProject) -> std::process::Output {
    lpm(project)
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm run build")
}

fn remove_local_task_cache(project: &TempProject) {
    let _ = std::fs::remove_dir_all(project.cache_dir().join("tasks"));
}

fn remove_project_file(project: &TempProject, rel_path: &str) {
    let path = project.path().join(rel_path);
    if path.is_dir() {
        let _ = std::fs::remove_dir_all(path);
    } else {
        let _ = std::fs::remove_file(path);
    }
}

// ─── Script Execution ────────────────────────────────────────────

#[test]
fn run_executes_script_and_succeeds() {
    let project = TempProject::from_fixture("with-scripts");

    lpm(&project).args(["run", "build"]).assert().success();
}

#[test]
fn run_script_output_reaches_stdout() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm");

    // The script is `echo 'built'` — it should appear somewhere in output
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("built"),
        "expected 'built' in output, got:\n{combined}"
    );
}

#[test]
fn run_manifest_task_name_cannot_forge_terminal_rows() {
    let task_name = "safe-task\nFORGED-TASK\rrewritten\u{8}\u{1b}[2J\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";
    let manifest = serde_json::json!({
        "name": "terminal-task-name",
        "version": "1.0.0",
        "scripts": {task_name: "node -e \"\""}
    });
    let project = TempProject::empty(&manifest.to_string());

    let output = lpm(&project)
        .args(["run", task_name])
        .output()
        .expect("failed to run task with terminal controls in its name");
    assert!(
        output.status.success(),
        "task must still run; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        rendered.contains("safe-task?FORGED-TASK?rewritten?end"),
        "task name must remain recognizable without injected rows; got:\n{rendered}"
    );
    for attacker_fragment in [
        "\u{1b}", "\u{7}", "\u{8}", "\r", "\u{007f}", "\u{0090}", "\u{009c}", "hidden",
    ] {
        assert!(
            !rendered.contains(attacker_fragment),
            "task output retained attacker fragment {attacker_fragment:?}:\n{rendered}"
        );
    }
}

#[test]
fn run_human_output_uses_slim_status_lines() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm run build");

    assert!(
        output.status.success(),
        "run build must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    ));
    assert!(
        combined.contains("› Running build"),
        "must show slim run phase; got:\n{combined}"
    );
    assert!(
        combined.contains("cache") && combined.contains("miss"),
        "must show cache metadata; got:\n{combined}"
    );
    assert!(
        combined.contains("command") && combined.contains("echo 'built'"),
        "must show command metadata; got:\n{combined}"
    );
    assert!(
        combined.contains("built"),
        "must preserve script output; got:\n{combined}"
    );
    assert!(
        combined.contains("✓ build · success in"),
        "must show slim success terminus with elapsed time; got:\n{combined}"
    );
    assert!(
        !combined.contains('│') && !combined.contains('◇'),
        "run output should not use bordered/cliclack glyphs; got:\n{combined}"
    );
}

#[test]
fn run_forwards_exit_code_from_failing_script() {
    let project = TempProject::empty(
        r#"{
        "name": "fail-test",
        "version": "1.0.0",
        "scripts": {
            "fail": "exit 42"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "fail"])
        .output()
        .expect("failed to run lpm");

    // The CLI should forward the script's exit code
    assert!(
        !output.status.success(),
        "expected non-zero exit code for failing script"
    );
    // On most systems, the exit code is forwarded directly
    if let Some(code) = output.status.code() {
        assert_eq!(code, 42, "expected exit code 42 from 'exit 42' script");
    }
}

// ─── Missing Script ──────────────────────────────────────────────

#[test]
fn run_missing_script_fails_with_error() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "nonexistent"])
        .output()
        .expect("failed to run lpm");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("nonexistent")
            || stderr.contains("not found")
            || stderr.contains("no script"),
        "expected error message mentioning the missing script, got:\n{stderr}"
    );
}

#[test]
fn run_hidden_script_cannot_be_invoked_directly() {
    let project = TempProject::empty(
        r#"{
        "name": "hidden-direct-test",
        "version": "1.0.0",
        "scripts": {
            ".build": "echo hidden"
        }
    }"#,
    );

    let output = lpm(&project)
        .env_remove("LPM_SCRIPT_CHILD")
        .args(["run", ".build"])
        .output()
        .expect("failed to run lpm run .build");

    assert_eq!(
        output.status.code(),
        Some(2),
        "direct hidden script must fail as a usage error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("hidden script") && stderr.contains("cannot be invoked directly"),
        "stderr must explain hidden direct invocation, got:\n{stderr}"
    );
}

#[test]
fn script_shortcut_hidden_script_cannot_be_invoked_directly() {
    let project = TempProject::empty(
        r#"{
        "name": "hidden-shortcut-test",
        "version": "1.0.0",
        "scripts": {
            ".build": "echo hidden"
        }
    }"#,
    );

    let output = lpm(&project)
        .env_remove("LPM_SCRIPT_CHILD")
        .args([".build"])
        .output()
        .expect("failed to run lpm .build");

    assert_eq!(
        output.status.code(),
        Some(2),
        "hidden shortcut must fail as a usage error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("hidden script") && stderr.contains("cannot be invoked directly"),
        "stderr must explain hidden direct invocation, got:\n{stderr}"
    );
}

#[test]
fn run_missing_script_suggestions_omit_hidden_package_json_scripts() {
    let project = TempProject::empty(
        r#"{
        "name": "hidden-suggestion-test",
        "version": "1.0.0",
        "scripts": {
            "build": "echo visible",
            ".build": "echo hidden"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "missing"])
        .output()
        .expect("failed to run lpm run missing");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("build"),
        "stderr must still suggest visible scripts, got:\n{stderr}"
    );
    assert!(
        !stderr.contains(".build"),
        "stderr must not reveal hidden scripts, got:\n{stderr}"
    );
}

#[test]
fn run_of_a_missing_script_is_not_found_and_points_at_lpm_run() {
    let project = TempProject::empty(
        r#"{"name":"missing-script","version":"1.0.0","scripts":{"build":"echo built"}}"#,
    );

    let output = lpm(&project)
        .args(["--json", "run", "missing"])
        .output()
        .expect("failed to run lpm run missing");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("Run `lpm run` to list scripts.")),
        "{envelope}"
    );
}

/// A project whose names cover every way `lpm run <name>` resolves one: a
/// package.json script, a name both manifests define (lpm.json's command
/// runs), an lpm.json task that only runs its `dependsOn`, hidden names in
/// both, and a command holding URL credentials.
fn project_with_every_kind_of_script(name: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{"name":"{name}","version":"1.0.0","scripts":{{"build":"tsup","lint":"oxlint .","test":"vitest",".internal":"node x.js","deploy":"curl https://deploy-user:deploy-secret@example.invalid/hook"}}}}"#
    ));
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"ci":{"dependsOn":["lint","test"]},".gen":{"command":"x"},"test":{"command":"vitest run"}}}"#,
    );
    project
}

#[test]
fn bare_run_lists_what_each_name_runs_without_hidden_names_or_url_credentials() {
    let project = project_with_every_kind_of_script("list-scripts");

    let output = lpm(&project).arg("run").output().expect("run bare lpm run");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let row = |name: &str| {
        stdout
            .lines()
            .map(str::split_whitespace)
            .find_map(|mut cells| {
                (cells.next() == Some(name)).then(|| cells.collect::<Vec<_>>().join(" "))
            })
            .unwrap_or_else(|| panic!("{name} missing from:\n{stdout}"))
    };
    assert_eq!(row("build"), "tsup", "{stdout}");
    assert_eq!(row("lint"), "oxlint .", "{stdout}");
    assert_eq!(row("test"), "vitest run", "{stdout}");
    assert_eq!(row("ci"), "", "{stdout}");
    assert_eq!(
        row("deploy"),
        "curl https://example.invalid/hook",
        "{stdout}"
    );
    for hidden in [".internal", ".gen", "deploy-user", "deploy-secret"] {
        assert!(!stdout.contains(hidden), "{hidden}:\n{stdout}");
    }
}

#[test]
fn bare_run_lists_a_multiline_command_with_each_line_redacted_on_its_own() {
    let project = TempProject::empty(
        r#"{"name":"list-multiline","version":"1.0.0","scripts":{"hook":"curl https://h.example.invalid/x?token=tok-s3cret\necho done","quoted":"curl 'https://h.example.invalid/y?sig=sig-s3cret'\nnext step"}}"#,
    );

    let output = lpm(&project).arg("run").output().expect("run bare lpm run");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for secret in ["tok-s3cret", "sig-s3cret"] {
        assert!(!stdout.contains(secret), "{secret}:\n{stdout}");
    }
    for kept in [
        "curl https://h.example.invalid/x",
        "echo done",
        "curl 'https://h.example.invalid/y'",
        "next step",
    ] {
        assert!(stdout.contains(kept), "{kept}:\n{stdout}");
    }
}

#[test]
fn bare_run_json_lists_each_name_and_its_source_without_commands() {
    let project = project_with_every_kind_of_script("list-scripts-json");

    let output = lpm(&project)
        .args(["--json", "run"])
        .output()
        .expect("run bare lpm run --json");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for command in ["tsup", "vitest", "deploy-secret"] {
        assert!(!stdout.contains(command), "{command}:\n{stdout}");
    }
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "success": true,
      "scripts": [
        {
          "name": "build",
          "source": "package.json"
        },
        {
          "name": "ci",
          "source": "lpm.json"
        },
        {
          "name": "deploy",
          "source": "package.json"
        },
        {
          "name": "lint",
          "source": "package.json"
        },
        {
          "name": "test",
          "source": "lpm.json"
        }
      ],
      "total": 5
    }
    "#);
}

#[test]
fn bare_run_in_a_project_without_scripts_is_not_found() {
    let project = TempProject::empty(r#"{"name":"no-scripts","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "run"])
        .output()
        .expect("run bare lpm run --json without scripts");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        !envelope["error"]
            .as_str()
            .unwrap_or_default()
            .contains("Run `lpm run`"),
        "{envelope}"
    );
}

#[test]
fn run_without_a_script_name_refuses_workspace_selection_and_allows_leading_dash_script_after_double_dash()
 {
    let project = TempProject::empty(
        r#"{"name":"needs-a-script","version":"1.0.0","scripts":{"-dash":"echo DASH_OK","--flag":"echo FLAG_OK"}}"#,
    );
    let output = lpm(&project).args(["run", "--all"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2), "run --all without a script");

    for (script, expected) in [("-dash", "DASH_OK"), ("--flag", "FLAG_OK")] {
        let out = lpm(&project).args(["run", "--", script]).output().unwrap();
        assert!(
            out.status.success(),
            "lpm run -- {script} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(expected),
            "expected {expected} for {script}"
        );
    }
}

#[test]
fn run_without_a_script_name_refuses_every_option_that_only_running_uses() {
    let project = TempProject::empty(
        r#"{"name":"needs-a-script","version":"1.0.0","scripts":{"build":"tsup"}}"#,
    );
    for option in [
        "--parallel",
        "--no-bail",
        "--stream",
        "--no-cache",
        "--env=staging",
        "--no-env-check",
        "--fail-if-no-match",
        "--base=develop",
        "--changed-files-ignore-pattern=*.md",
        "--test-pattern=*.test.ts",
    ] {
        let output = lpm(&project)
            .args(["--json", "run", option])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{option}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], "usage", "{option}: {envelope}");
    }
}

#[test]
fn run_of_a_missing_script_without_any_scripts_does_not_point_at_lpm_run() {
    let project = TempProject::empty(r#"{"name":"nothing-to-run","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "run", "missing"])
        .output()
        .expect("run a missing script in a project without scripts");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        !envelope["error"]
            .as_str()
            .unwrap_or_default()
            .contains("Run `lpm run`"),
        "{envelope}"
    );
}

#[test]
fn script_shortcut_with_a_malformed_package_json_reports_a_package_json_error() {
    let project = TempProject::empty(r#"{"name":"broken-manifest","scripts":{"build":"#);

    let output = lpm(&project)
        .args(["--json", "build"])
        .output()
        .expect("failed to run the lpm build shortcut with a malformed package.json");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "package_json", "{envelope}");
}

// ─── No package.json ─────────────────────────────────────────────

#[test]
fn run_without_package_json_fails() {
    let project = TempProject::without_package_json();
    let mut cmd = lpm(&project);

    let output = cmd
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm");

    assert!(!output.status.success());
}

// ─── Multiple Scripts ────────────────────────────────────────────

#[test]
fn run_multiple_scripts_executes_all() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "build", "lint"])
        .output()
        .expect("failed to run lpm");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Both scripts should have run
    assert!(
        combined.contains("built") || combined.contains("build"),
        "expected build output in:\n{combined}"
    );
    assert!(
        combined.contains("linted") || combined.contains("lint"),
        "expected lint output in:\n{combined}"
    );
}

// ─── Pre/Post Hooks ──────────────────────────────────────────────

#[test]
fn run_executes_pre_and_post_hooks() {
    let project = TempProject::empty(
        r#"{
        "name": "hooks-test",
        "version": "1.0.0",
        "scripts": {
            "prebuild": "echo 'pre-hook-ran'",
            "build": "echo 'main-ran'",
            "postbuild": "echo 'post-hook-ran'"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        combined.contains("pre-hook-ran"),
        "pre-hook should have executed, got:\n{combined}"
    );
    assert!(
        combined.contains("main-ran"),
        "main script should have executed, got:\n{combined}"
    );
    assert!(
        combined.contains("post-hook-ran"),
        "post-hook should have executed, got:\n{combined}"
    );
}

#[test]
fn run_aborts_if_pre_hook_fails() {
    let project = TempProject::empty(
        r#"{
        "name": "hook-fail-test",
        "version": "1.0.0",
        "scripts": {
            "prebuild": "exit 1",
            "build": "echo 'should-not-run'"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm");

    assert!(!output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Main script stdout should NOT appear since pre-hook failed. The
    // human metadata block may still name the command that would have run.
    assert!(
        !stdout.contains("should-not-run"),
        "main script should not run after pre-hook failure"
    );
}

// ─── Extra Arguments ─────────────────────────────────────────────

#[test]
fn run_passes_extra_args_after_separator() {
    let project = TempProject::empty(
        r#"{
        "name": "args-test",
        "version": "1.0.0",
        "scripts": {
            "echo-args": "echo"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "echo-args", "--", "hello", "world"])
        .output()
        .expect("failed to run lpm");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hello") && stdout.contains("world"),
        "extra args should be forwarded to the script, got:\n{stdout}"
    );
}

// ─── Task Dependencies ───────────────────────────────────────────

#[test]
fn run_respects_task_dependencies_from_lpm_json() {
    let project = TempProject::from_fixture("with-scripts");

    // `test` depends on `build` in the lpm.json fixture
    let output = lpm(&project)
        .args(["run", "test"])
        .output()
        .expect("failed to run lpm");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Both build (dependency) and test should have run
    assert!(
        combined.contains("built") || combined.contains("build"),
        "build (dependency of test) should have run, got:\n{combined}"
    );
    assert!(
        combined.contains("tested") || combined.contains("test"),
        "test should have run, got:\n{combined}"
    );
}

#[test]
fn run_visible_script_can_invoke_hidden_script() {
    let project = TempProject::empty(
        r#"{
        "name": "hidden-nested-test",
        "version": "1.0.0",
        "scripts": {
            "build": "node invoke-hidden.js",
            ".build": "node write-marker.js"
        }
    }"#,
    );
    project.write_file(
        "invoke-hidden.js",
        r#"const { spawnSync } = require('child_process');
const result = spawnSync(process.env.LPM_TEST_BIN, ['run', '.build'], { stdio: 'inherit' });
process.exit(result.status === null ? 1 : result.status);
"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('hidden-ran.txt', 'yes\\n');",
    );

    let output = lpm(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm run build");

    assert!(
        output.status.success(),
        "visible script must be allowed to invoke hidden script; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(project.read_file("hidden-ran.txt"), "yes\n");
}

#[test]
fn run_lpm_json_dependency_can_invoke_hidden_script() {
    let project = TempProject::empty(
        r#"{
        "name": "hidden-dependency-test",
        "version": "1.0.0",
        "scripts": {
            "build": "echo visible",
            ".build": "node write-marker.js"
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": [".build"]
                }
            }
        }"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('dependency-hidden-ran.txt', 'yes\\n');",
    );

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm run build");

    assert!(
        output.status.success(),
        "lpm.json dependency must be allowed to invoke hidden script; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(project.read_file("dependency-hidden-ran.txt"), "yes\n");
}

#[test]
fn script_shortcut_runs_lpm_json_meta_task_and_dependencies() {
    let project = TempProject::from_fixture("with-scripts");

    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"]
                },
                "test": {
                    "dependsOn": ["build"]
                },
                "verify": {
                    "dependsOn": ["lint", "check", "test"]
                }
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["verify"])
        .output()
        .expect("failed to run lpm verify");

    assert!(
        output.status.success(),
        "script shortcut must behave like 'lpm run verify'\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    for expected in ["built", "linted", "checked", "tested"] {
        assert!(
            combined.contains(expected),
            "script shortcut must run the full task graph; missing {expected} in:\n{combined}"
        );
    }
}

#[test]
fn run_prefers_an_lpm_task_command_over_the_same_named_package_script() {
    let project = TempProject::empty(
        r#"{
            "name": "task-command-precedence",
            "version": "1.0.0",
            "scripts": {
                "build": "node package-build.js"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "command": "node lpm-build.js"
                }
            }
        }"#,
    );
    project.write_file(
        "package-build.js",
        "require('fs').writeFileSync('package-command-ran.txt', 'yes');",
    );
    project.write_file(
        "lpm-build.js",
        "require('fs').writeFileSync('lpm-command-ran.txt', 'yes');",
    );

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run a task with both command sources");

    assert!(
        output.status.success(),
        "lpm task command must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        project.file_exists("lpm-command-ran.txt"),
        "lpm.json task command did not run"
    );
    assert!(
        !project.file_exists("package-command-ran.txt"),
        "same-named package.json script overrode the lpm.json task command"
    );
}

#[test]
fn sequential_run_preserves_the_requested_order_for_independent_scripts() {
    let project = TempProject::empty(
        r#"{
            "name": "requested-task-order",
            "version": "1.0.0",
            "scripts": {
                "z-prepare": "node prepare.js",
                "a-consume": "node consume.js"
            }
        }"#,
    );
    project.write_file(
        "prepare.js",
        "require('fs').writeFileSync('prepared.txt', 'yes');",
    );
    project.write_file(
        "consume.js",
        "if (!require('fs').existsSync('prepared.txt')) process.exit(23);",
    );

    let output = lpm(&project)
        .args(["run", "z-prepare", "a-consume"])
        .output()
        .expect("run independent scripts sequentially");

    assert!(
        output.status.success(),
        "sequential scripts ran out of request order\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn sequential_run_reports_environment_validation_details_before_spawn() {
    let project = TempProject::empty(
        r#"{
            "name": "sequential-env-validation",
            "version": "1.0.0"
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "environments": {
                "preview": {}
            },
            "tasks": {
                "deploy": {
                    "command": "node deploy.js"
                }
            },
            "envSchema": {
                "vars": {
                    "DATABASE_URL": { "required": true },
                    "STRIPE_KEY": { "required": true }
                }
            }
        }"#,
    );
    project.write_file(
        "deploy.js",
        "require('fs').writeFileSync('spawned.txt', 'yes');",
    );

    let output = lpm(&project)
        .args(["run", "--env=preview", "deploy"])
        .output()
        .expect("run a task blocked by environment validation");

    assert!(!output.status.success(), "missing required env must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("environment validation failed")
            && stderr.contains("DATABASE_URL: missing (required)")
            && stderr.contains("STRIPE_KEY: missing (required)"),
        "sequential task failure must preserve validation details:\n{stderr}"
    );
    assert!(
        !project.file_exists("spawned.txt"),
        "task spawned before environment validation completed"
    );
}

// ─── Env Loading ─────────────────────────────────────────────────

#[test]
fn run_loads_dotenv_file() {
    let project = TempProject::empty(
        r#"{
        "name": "env-test",
        "version": "1.0.0",
        "scripts": {
            "show-env": "node show.js"
        }
    }"#,
    );

    // Print the env var via a real .js file rather than `node -e` —
    // sidesteps cmd.exe ↔ sh quoting differences for the inline JS
    // source, which would otherwise need separate JSON literals per
    // platform.
    project.write_file("show.js", "console.log(process.env.MY_TEST_VAR || '')");
    // Create a .env file
    project.write_file(".env", "MY_TEST_VAR=hello-from-dotenv");

    let output = lpm(&project)
        .args(["run", "show-env"])
        .output()
        .expect("failed to run lpm");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm run show-env must exit 0; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("hello-from-dotenv"),
        "expected .env variable to be loaded, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn run_loads_env_mode_file() {
    let project = TempProject::empty(
        r#"{
        "name": "env-mode-test",
        "version": "1.0.0",
        "scripts": {
            "show-env": "node show.js"
        }
    }"#,
    );

    project.write_file("show.js", "console.log(process.env.STAGE_VAR || '')");
    // Create .env.staging file
    project.write_file(".env.staging", "STAGE_VAR=staging-value");

    let output = lpm(&project)
        .args(["run", "show-env", "--env", "staging"])
        .output()
        .expect("failed to run lpm");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm run show-env --env staging must exit 0; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("staging-value"),
        "expected .env.staging variable to be loaded, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn run_uses_task_environment_when_cli_mode_is_absent() {
    let project = TempProject::empty(
        r#"{
        "name": "task-env-mode",
        "version": "1.0.0"
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "show-env": {
                    "command": "node show.js",
                    "env": "staging"
                }
            }
        }"#,
    );
    project.write_file(".env.staging", "STAGE_VAR=task-staging\n");
    project.write_file("show.js", "console.log(process.env.STAGE_VAR || '<unset>')");

    let output = lpm(&project)
        .args(["run", "show-env"])
        .output()
        .expect("run task with its configured environment");

    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("task-staging"),
        "task environment was not loaded; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn run_cli_environment_overrides_task_environment() {
    let project = TempProject::empty(
        r#"{
        "name": "task-env-override",
        "version": "1.0.0"
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "show-env": {
                    "command": "node show.js",
                    "env": "staging"
                }
            }
        }"#,
    );
    project.write_file(".env.staging", "STAGE_VAR=task-staging\n");
    project.write_file(".env.production", "STAGE_VAR=cli-production\n");
    project.write_file("show.js", "console.log(process.env.STAGE_VAR || '<unset>')");

    let output = lpm(&project)
        .args(["run", "show-env", "--env", "production"])
        .output()
        .expect("run task with a CLI environment override");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("cli-production"));
}

#[test]
fn run_rejects_oversized_lpm_json_before_spawning_script() {
    let project = TempProject::empty(
        r#"{
        "name": "oversized-lpm-json",
        "version": "1.0.0",
        "scripts": {"probe": "node write-marker.js"}
    }"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('executed-marker', 'ran')",
    );
    let path = project.path().join("lpm.json");
    write_repeated_file(
        &path,
        br#"{"env":{},"padding":""#,
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        br#""}"#,
    );

    let output = lpm(&project)
        .args(["run", "probe"])
        .output()
        .expect("run script with oversized lpm.json");

    assert!(!output.status.success(), "oversized lpm.json must fail");
    assert!(
        !project.file_exists("executed-marker"),
        "script must not spawn after lpm.json failure"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify lpm.json and limit; got:\n{stderr}"
    );
}

#[test]
fn run_rejects_oversized_nvmrc_before_lower_precedence_pin_or_script_spawn() {
    let project = TempProject::empty(
        r#"{
        "name": "oversized-nvmrc",
        "version": "1.0.0",
        "scripts": {"probe": "node write-marker.js"}
    }"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('executed-marker', 'ran')",
    );
    project.write_file(".node-version", "20.18.0\n");
    let path = project.path().join(".nvmrc");
    write_repeated_file(
        &path,
        b"22\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm(&project)
        .env("LPM_NO_AUTO_INSTALL", "true")
        .args(["run", "probe"])
        .output()
        .expect("run script with oversized .nvmrc");

    assert!(!output.status.success(), "oversized .nvmrc must fail");
    assert!(
        !project.file_exists("executed-marker"),
        "script must not spawn after .nvmrc failure"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify .nvmrc and limit; got:\n{stderr}"
    );
}

#[test]
fn run_rejects_oversized_node_version_before_system_node_or_script_spawn() {
    let project = TempProject::empty(
        r#"{
        "name": "oversized-node-version",
        "version": "1.0.0",
        "scripts": {"probe": "node write-marker.js"}
    }"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('executed-marker', 'ran')",
    );
    let path = project.path().join(".node-version");
    write_repeated_file(
        &path,
        b"20.18.0\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm(&project)
        .args(["run", "probe"])
        .output()
        .expect("run script with oversized .node-version");

    assert!(
        !output.status.success(),
        "oversized .node-version must fail"
    );
    assert!(
        !project.file_exists("executed-marker"),
        "script must not spawn after .node-version failure"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify .node-version and limit; got:\n{stderr}"
    );
}

#[test]
fn run_rejects_oversized_dotenv_before_spawning_script() {
    let project = TempProject::empty(
        r#"{
        "name": "oversized-dotenv",
        "version": "1.0.0",
        "scripts": {"probe": "node write-marker.js"}
    }"#,
    );
    project.write_file(
        "write-marker.js",
        "require('fs').writeFileSync('executed-marker', 'ran')",
    );
    let path = project.path().join(".env");
    write_repeated_file(
        &path,
        b"SAFE=value\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm(&project)
        .args(["run", "probe"])
        .output()
        .expect("run script with oversized dotenv");

    assert!(!output.status.success(), "oversized dotenv must fail");
    assert!(
        !project.file_exists("executed-marker"),
        "script must not spawn after dotenv failure"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify dotenv and limit; got:\n{stderr}"
    );
}

// ─── Task Caching ────────────────────────────────────────────────

/// A workspace of `members` whose builds each write `bytes` that don't
/// compress, with its remote cache at `cache`.
fn workspace_uploading_to(cache: &str, members: usize, bytes: usize) -> TempProject {
    let remote = format!(
        r#"{{
        "remoteCache": {{ "enabled": true, "url": "{cache}/v8" }},
        "tasks": {{ "build": {{ "cache": true, "outputs": ["dist/**"] }} }}
    }}"#
    );
    let project =
        TempProject::empty(r#"{"name":"concurrent-uploads","workspaces":["packages/*"]}"#);
    project.write_file("lpm.json", &remote);
    for member in 0..members {
        project.write_file(
            &format!("packages/member-{member}/package.json"),
            &serde_json::json!({
                "name": format!("member-{member}"),
                "scripts": { "build": format!(
                    "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{{recursive:true}}); fs.writeFileSync('dist/out.bin', require('crypto').randomBytes({bytes}))\""
                ) }
            })
            .to_string(),
        );
        project.write_file(&format!("packages/member-{member}/lpm.json"), &remote);
    }
    project
}

/// Runs every member's build against a cache whose uploads `gate` holds,
/// and checks that no more than `at_once` were in flight.
async fn assert_uploads_at_once(bytes: usize, at_once: usize) {
    const MEMBERS: usize = 12;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })))
        .mount(&server)
        .await;
    let mut gate =
        support::request_gate::RequestGate::start(&server.uri(), |request| request.method == "PUT");
    let project = workspace_uploading_to(gate.url(), MEMBERS, bytes);
    let mut command = lpm_spawnable(&project);
    command
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", gate.url()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args([
            "run",
            "build",
            "--all",
            "--workspace-concurrency",
            &MEMBERS.to_string(),
        ]);

    let run =
        support::request_gate::run_while(command, gate.hold_a_bounded_pool(at_once, MEMBERS)).await;

    assert!(
        run.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    gate.assert_held(MEMBERS);
}

#[tokio::test]
async fn remote_cache_uploads_eight_small_artifacts_at_once() {
    assert_uploads_at_once(16 * 1024, 8).await;
}

#[tokio::test]
async fn remote_cache_uploads_four_large_artifacts_at_once() {
    assert_uploads_at_once(320 * 1024, 4).await;
}

fn populated_task_cache_entry(project: &TempProject) -> std::path::PathBuf {
    let task_cache = project.home().join(".lpm/cache/tasks");
    let entries: Vec<_> = std::fs::read_dir(&task_cache)
        .expect("read task cache")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.chars().all(|character| character.is_ascii_hexdigit()))
        })
        .collect();
    assert_eq!(entries.len(), 1, "expected one task cache entry");
    entries.into_iter().next().unwrap()
}

fn task_cache_restore_lock_path(project: &TempProject) -> std::path::PathBuf {
    use sha2::{Digest as _, Sha256};

    let canonical_project = std::fs::canonicalize(project.path()).unwrap();
    let mut hasher = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        hasher.update(canonical_project.as_os_str().as_bytes());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        for unit in canonical_project.as_os_str().encode_wide() {
            hasher.update(unit.to_le_bytes());
        }
    }
    project
        .home()
        .join(".lpm/cache/tasks/.locks")
        .join(format!("project-{}.lock", hex::encode(hasher.finalize())))
}

fn wait_for_task_marker(
    child: &mut std::process::Child,
    marker: &std::path::Path,
    description: &str,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            child
                .try_wait()
                .expect("inspect blocked task process")
                .is_none(),
            "task exited before {description}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "task did not reach {description}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn run_in_a_member_ignores_a_sibling_member_with_a_broken_manifest() {
    let project = TempProject::empty(
        r#"{"name":"broken-sibling-root","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","scripts":{"hello":"node -e \"console.log('hello-from-app')\""}}"#,
    );
    project.write_file("packages/broken/package.json", "{ not json");

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["run", "hello"])
        .output()
        .expect("run a member script");

    assert!(
        output.status.success(),
        "a sibling's broken manifest stopped an unrelated run\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("hello-from-app"));
}

#[cfg(unix)]
#[test]
fn run_forwards_sigterm_to_the_script_and_exits_143() {
    let project = TempProject::empty(
        r#"{"name":"run-sigterm","version":"1.0.0","scripts":{"serve":"node serve.js"}}"#,
    );
    project.write_file(
        "serve.js",
        r#"const fs = require('fs');
process.on('SIGTERM', () => { fs.writeFileSync('got-term', 'yes'); process.exit(0); });
fs.writeFileSync('ready', 'yes');
setInterval(() => {}, 1000);"#,
    );
    let mut child = lpm_spawnable(&project)
        .args(["run", "serve"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn lpm run serve");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !project.file_exists("ready") && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(project.file_exists("ready"), "the script never started");

    // SAFETY: the child is unreaped, so its PID is still ours.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let status = child.wait().expect("wait for lpm run");

    assert!(
        project.file_exists("got-term"),
        "SIGTERM never reached the script"
    );
    assert_eq!(status.code(), Some(143), "{status:?}");
}

fn counting_build_project(name: &str, outputs: &str, output_file: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{"name":"{name}","version":"1.0.0","scripts":{{"build":"node build.js"}}}}"#
    ));
    project.write_file(
        "lpm.json",
        &format!(r#"{{"tasks":{{"build":{{"cache":true,"outputs":{outputs}}}}}}}"#),
    );
    project.write_file(".gitignore", "runs.log\n");
    project.write_file("src/index.ts", "export const value = 1;\n");
    project.write_file(
        "build.js",
        &format!(
            r#"const fs = require('fs');
const path = require('path');
fs.mkdirSync(path.dirname('{output_file}'), {{recursive: true}});
fs.writeFileSync('{output_file}', 'built ' + Date.now());
fs.appendFileSync('runs.log', 'run\n');"#
        ),
    );
    project
}

fn run_build_task(project: &TempProject) -> String {
    let output = lpm(project)
        .args(["run", "build"])
        .output()
        .expect("run cached build task");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "build failed:\n{combined}");
    combined
}

#[test]
fn task_with_default_inputs_is_reused_from_cache_when_it_writes_to_a_default_input_tree() {
    let project =
        counting_build_project("default-input-output-tree", r#"["lib/**"]"#, "lib/index.js");

    run_build_task(&project);
    let second = run_build_task(&project);

    assert_eq!(
        project.read_file("runs.log"),
        "run\n",
        "second run must be restored from the cache:\n{second}"
    );
    assert!(project.read_file("lib/index.js").starts_with("built "));
}

#[test]
fn task_whose_outputs_overlap_its_inputs_names_the_overlapping_file() {
    let project = counting_build_project(
        "input-output-overlap",
        r#"["src/generated/**"],"inputs":["src/**"]"#,
        "src/generated/value.js",
    );

    let first = run_build_task(&project);

    assert!(
        first.contains("writes src/generated/value.js, which its cache inputs also match"),
        "overlap warning must name the generated file:\n{first}"
    );
}

#[test]
fn successful_task_remains_successful_when_cache_publication_fails() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-publication-failure",
            "version": "1.0.0",
            "scripts": {"build": "node build.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {"cache": true, "outputs": ["dist/**"]}
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/value.txt', 'built');"#,
    );
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(project.home().join(".lpm/cache"), "not a directory").unwrap();

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run a successful task with an unavailable cache");

    assert!(
        output.status.success(),
        "cache publication changed task success: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("dist/value.txt"), "built");
}

#[cfg(unix)]
#[test]
fn contained_input_symlink_retarget_invalidates_task_cache() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{
            "name": "cache-input-symlink",
            "version": "1.0.0",
            "scripts": {"build": "node build.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/current"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/value.txt', fs.readlinkSync('src/current'));"#,
    );
    project.write_file("src/a.txt", "same");
    project.write_file("src/b.txt", "same");
    symlink("a.txt", project.path().join("src/current")).unwrap();

    lpm(&project).args(["run", "build"]).assert().success();
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    std::fs::remove_file(project.path().join("src/current")).unwrap();
    symlink("b.txt", project.path().join("src/current")).unwrap();

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "b.txt");
}

fn corrupt_local_cache_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
            "name": "corrupt-local-cache",
            "version": "1.0.0",
            "scripts": {"build": "node build.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {"cache": true, "outputs": ["dist/**"]}
            }
        }"#,
    );
    project.write_file(".gitignore", "execution-count\n");
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
const count = fs.existsSync('execution-count') ? Number(fs.readFileSync('execution-count')) + 1 : 1;
fs.writeFileSync('execution-count', String(count));
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/value.txt', `fresh-${count}`);"#,
    );
    project
}

#[test]
fn run_missing_local_cache_archive_executes_task() {
    let project = corrupt_local_cache_project();
    lpm(&project).args(["run", "build"]).assert().success();
    let entry = populated_task_cache_entry(&project);
    std::fs::remove_file(entry.join("outputs.tar.zst")).expect("remove local cache archive");
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove built output");

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run task with missing local cache archive");

    assert!(
        output.status.success(),
        "task should recover from missing archive"
    );
    assert_eq!(project.read_file("execution-count"), "2");
    assert_eq!(project.read_file("dist/value.txt"), "fresh-2");
}

#[test]
fn run_corrupt_local_cache_archive_executes_task() {
    let project = corrupt_local_cache_project();
    lpm(&project).args(["run", "build"]).assert().success();
    let entry = populated_task_cache_entry(&project);
    std::fs::write(entry.join("outputs.tar.zst"), b"not a zstd archive")
        .expect("corrupt local cache archive");
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove built output");

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run task with corrupt local cache archive");

    assert!(
        output.status.success(),
        "task should recover from corrupt archive"
    );
    assert_eq!(project.read_file("execution-count"), "2");
    assert_eq!(project.read_file("dist/value.txt"), "fresh-2");
}

#[test]
fn run_cache_revalidates_inputs_after_waiting_for_the_restore_lock() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-restore-input-race",
            "version": "1.0.0",
            "scripts": {"build": "node build.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["src/**"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
const count = fs.existsSync('execution-count') ? Number(fs.readFileSync('execution-count')) + 1 : 1;
fs.writeFileSync('execution-count', String(count));
fs.mkdirSync('dist', {recursive: true});
fs.copyFileSync('src/value.txt', 'dist/value.txt');"#,
    );
    project.write_file("src/value.txt", "v1");
    lpm(&project).args(["run", "build"]).assert().success();
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();

    let lock_path = task_cache_restore_lock_path(&project);
    let restore_lock = lpm_common::acquire_single_file_exclusive_lock(&lock_path)
        .expect("hold the task cache project restore lock");
    let wait_log = project.home().join("task-cache-restore-wait.log");
    let mut command = lpm_spawnable(&project);
    command.stderr(std::process::Stdio::from(
        std::fs::File::create(&wait_log).unwrap(),
    ));
    command.args(["run", "build"]);
    let mut child = command.spawn().expect("start a blocked cache restore");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting = std::fs::read_to_string(&wait_log)
            .is_ok_and(|stderr| stderr.contains("Waiting for another lpm operation"));
        if waiting {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "cache restore exited before waiting for its project lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "cache restore did not wait for its project lock"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    project.write_file("src/value.txt", "v2");
    drop(restore_lock);
    let output = child
        .wait_with_output()
        .expect("finish the cache restore race");
    let stderr = std::fs::read_to_string(wait_log).unwrap();

    assert!(
        output.status.success(),
        "cache restore race failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        stderr
    );
    assert_eq!(project.read_file("execution-count"), "2");
    assert_eq!(project.read_file("dist/value.txt"), "v2");
}

#[test]
fn run_cache_hit_replays_output() {
    let project = TempProject::empty(
        r#"{
        "name": "cache-test",
        "version": "1.0.0",
        "scripts": {
            "build": "echo cache-test-output"
        }
    }"#,
    );

    // Enable caching for the build task via lpm.json
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );

    // First run: should execute and cache
    let output1 = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run first build");
    assert!(output1.status.success());

    let combined1 = format!(
        "{}{}",
        String::from_utf8_lossy(&output1.stdout),
        String::from_utf8_lossy(&output1.stderr),
    );
    assert!(
        combined1.contains("cache-test-output"),
        "first run should produce output, got:\n{combined1}"
    );

    // Second run: should hit cache and replay output
    let output2 = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("failed to run cached build");
    assert!(output2.status.success());

    let combined2 = format!(
        "{}{}",
        String::from_utf8_lossy(&output2.stdout),
        String::from_utf8_lossy(&output2.stderr),
    );

    // Should contain the cached output AND a "restored from cache" message
    assert!(
        combined2.contains("cache-test-output"),
        "cache hit should replay original output, got:\n{combined2}"
    );
    assert!(
        combined2.contains("cache") || combined2.contains("restored"),
        "cache hit should mention cache, got:\n{combined2}"
    );
}

#[test]
fn run_cache_restore_removes_files_absent_from_the_cached_output_set() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-exact-outputs",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js", "mode.txt"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.rmSync('dist', {recursive: true, force: true});
fs.mkdirSync('dist', {recursive: true});
const mode = fs.readFileSync('mode.txt', 'utf8').trim();
fs.writeFileSync('dist/current.txt', mode);
if (mode === 'expanded') fs.writeFileSync('dist/stale.txt', 'stale');
fs.appendFileSync('executions.txt', `${mode}\n`);"#,
    );

    project.write_file("mode.txt", "minimal\n");
    lpm(&project).args(["run", "build"]).assert().success();

    project.write_file("mode.txt", "expanded\n");
    lpm(&project).args(["run", "build"]).assert().success();
    assert!(project.file_exists("dist/stale.txt"));

    project.write_file("mode.txt", "minimal\n");
    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/current.txt"), "minimal");
    assert!(
        !project.file_exists("dist/stale.txt"),
        "cache restore retained an output absent from the cached result"
    );
    assert_eq!(project.read_file("executions.txt"), "minimal\nexpanded\n");
}

#[test]
fn run_rejects_invalid_task_cache_globs_before_starting_script() {
    for field in ["inputs", "outputs"] {
        let project = TempProject::empty(
            r#"{
                "name": "invalid-cache-glob",
                "version": "1.0.0",
                "scripts": {
                    "build": "node build.js"
                }
            }"#,
        );
        project.write_file(
            "build.js",
            "require('fs').writeFileSync('task-started.txt', 'yes');",
        );
        let mut task = serde_json::json!({
            "cache": true,
            "outputs": ["dist/**"]
        });
        task[field] = serde_json::json!(["["]);
        project.write_file(
            "lpm.json",
            &serde_json::json!({ "tasks": { "build": task } }).to_string(),
        );

        let output = lpm(&project)
            .args(["run", "build"])
            .output()
            .expect("run a task with an invalid cache glob");
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            !output.status.success(),
            "invalid task {field} glob was accepted\nstderr: {stderr}"
        );
        assert!(
            stderr.contains(field) && stderr.contains("invalid glob"),
            "invalid task {field} glob diagnostic was unclear: {stderr}"
        );
        assert!(
            !project.file_exists("task-started.txt"),
            "task started before its {field} glob was validated"
        );
    }
}

#[test]
fn run_cache_invalidates_when_a_default_top_level_script_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-top-level-script",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": { "cache": true, "outputs": ["dist/**"] }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','v1'); fs.appendFileSync('executions.txt','run\n');",
    );

    lpm(&project).args(["run", "build"]).assert().success();
    assert_eq!(project.read_file("dist/value.txt"), "v1");

    project.write_file(
        "build.js",
        r"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','v2'); fs.appendFileSync('executions.txt','run\n');",
    );
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove first build output");

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "v2");
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[test]
fn run_cache_invalidates_when_lockfile_resolution_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-lockfile-resolution",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/resolution.txt', fs.readFileSync('lpm.lock', 'utf8'));
fs.appendFileSync('executions.txt', 'run\n');"#,
    );

    project.write_file("lpm.lock", "resolution = \"1.0.0\"\n");
    lpm(&project).args(["run", "build"]).assert().success();

    project.write_file("lpm.lock", "resolution = \"2.0.0\"\n");
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove cached output");
    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(
        project.read_file("dist/resolution.txt"),
        "resolution = \"2.0.0\"\n"
    );
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[test]
fn run_cache_invalidates_when_a_development_dependency_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-development-dependency",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" },
            "devDependencies": { "compiler": "1.0.0" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/compiler.txt', pkg.devDependencies.compiler);
fs.appendFileSync('executions.txt', 'run\n');"#,
    );

    lpm(&project).args(["run", "build"]).assert().success();

    project.write_file(
        "package.json",
        r#"{
            "name": "cache-development-dependency",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" },
            "devDependencies": { "compiler": "2.0.0" }
        }"#,
    );
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove cached output");
    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/compiler.txt"), "2.0.0");
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[test]
fn run_cache_invalidates_when_a_lifecycle_hook_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-lifecycle-command",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js",
                "postbuild": "node post-v1.js"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('dist',{recursive:true});",
    );
    project.write_file(
        "post-v1.js",
        "require('fs').writeFileSync('dist/value.txt','v1');",
    );
    project.write_file(
        "post-v2.js",
        "require('fs').writeFileSync('dist/value.txt','v2');",
    );

    lpm(&project).args(["run", "build"]).assert().success();
    project.write_file(
        "package.json",
        r#"{
            "name": "cache-lifecycle-command",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js",
                "postbuild": "node post-v2.js"
            }
        }"#,
    );
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "v2");
}

#[test]
fn run_cache_invalidates_when_an_indirect_package_script_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-indirect-script",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js",
                "helper": "node helper-v1.js"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["source.txt"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("source.txt", "stable");
    project.write_file(
        "build.js",
        "const fs=require('fs'); const helper=JSON.parse(fs.readFileSync('package.json')).scripts.helper; fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',helper.includes('v2')?'v2':'v1'); fs.appendFileSync('executions.txt','run\\n');",
    );

    lpm(&project).args(["run", "build"]).assert().success();
    project.write_file(
        "package.json",
        r#"{
            "name": "cache-indirect-script",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js",
                "helper": "node helper-v2.js"
            }
        }"#,
    );
    std::fs::remove_dir_all(project.path().join("dist")).expect("remove cached output");

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "v2");
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[cfg(unix)]
#[test]
fn run_rejects_cache_input_symlinks_that_escape_the_project() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{
            "name": "cache-external-input",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/**"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',fs.readFileSync('src/value.txt'));",
    );
    std::fs::create_dir(project.path().join("src")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("value.txt"), "outside").unwrap();
    symlink(
        outside.path().join("value.txt"),
        project.path().join("src/value.txt"),
    )
    .unwrap();

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run task with an external cache input");

    assert!(
        !output.status.success(),
        "external cache input was accepted"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("outside project"),
        "external cache input diagnostic was unclear: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!project.file_exists("dist/value.txt"));
}

#[test]
fn run_cache_invalidates_a_dependent_when_dependency_inputs_change() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-task-dependency",
            "version": "1.0.0",
            "scripts": {
                "generate": "node generate.js",
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "generate": {
                    "cache": true,
                    "inputs": ["generate.js"],
                    "outputs": ["generated/**"]
                },
                "build": {
                    "dependsOn": ["generate"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "generate.js",
        r"const fs=require('fs'); fs.mkdirSync('generated',{recursive:true}); fs.writeFileSync('generated/value.txt','v1'); fs.appendFileSync('generate-executions.txt','run\n');",
    );
    project.write_file(
        "build.js",
        r"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',fs.readFileSync('generated/value.txt')); fs.appendFileSync('build-executions.txt','run\n');",
    );

    lpm(&project).args(["run", "build"]).assert().success();
    assert_eq!(project.read_file("dist/value.txt"), "v1");

    project.write_file(
        "generate.js",
        r"const fs=require('fs'); fs.mkdirSync('generated',{recursive:true}); fs.writeFileSync('generated/value.txt','v2'); fs.appendFileSync('generate-executions.txt','run\n');",
    );
    std::fs::remove_dir_all(project.path().join("generated")).unwrap();
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "v2");
    assert_eq!(project.read_file("generate-executions.txt"), "run\nrun\n");
    assert_eq!(project.read_file("build-executions.txt"), "run\nrun\n");
}

#[test]
fn run_cache_invalidates_a_dependent_when_its_dependency_command_changes() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-dependency-command",
            "version": "1.0.0",
            "scripts": {
                "generate": "node generate-v1.js",
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "generate": {
                    "inputs": ["generate-*.js"]
                },
                "build": {
                    "dependsOn": ["generate"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "generate-v1.js",
        "require('fs').mkdirSync('generated',{recursive:true}); require('fs').writeFileSync('generated/value.txt','v1');",
    );
    project.write_file(
        "generate-v2.js",
        "require('fs').mkdirSync('generated',{recursive:true}); require('fs').writeFileSync('generated/value.txt','v2');",
    );
    project.write_file(
        "build.js",
        "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',fs.readFileSync('generated/value.txt')); fs.appendFileSync('build-executions.txt','run\\n');",
    );

    lpm(&project).args(["run", "build"]).assert().success();
    assert_eq!(project.read_file("dist/value.txt"), "v1");

    project.write_file(
        "package.json",
        r#"{
            "name": "cache-dependency-command",
            "version": "1.0.0",
            "scripts": {
                "generate": "node generate-v2.js",
                "build": "node build.js"
            }
        }"#,
    );
    std::fs::remove_dir_all(project.path().join("generated")).unwrap();
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();

    lpm(&project).args(["run", "build"]).assert().success();

    assert_eq!(project.read_file("dist/value.txt"), "v2");
    assert_eq!(project.read_file("build-executions.txt"), "run\nrun\n");
}

#[test]
fn run_cache_invalidates_when_mapped_environment_changes() {
    let project = TempProject::empty(
        r#"{
        "name": "cache-mapped-env",
        "version": "1.0.0",
        "scripts": {
            "build": "node build.js"
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "env": {"build": ".env.development"},
            "tasks": {
                "build": {
                    "cache": true,
                    "cacheEnv": [],
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/value.txt', process.env.BUILD_VALUE || '<unset>');
console.log(process.env.BUILD_VALUE || '<unset>');"#,
    );
    project.write_file(".env.development", "BUILD_VALUE=first\n");

    lpm(&project).args(["run", "build"]).assert().success();
    project.write_file(".env.development", "BUILD_VALUE=second\n");

    let output = lpm(&project)
        .args(["run", "build"])
        .output()
        .expect("run cached task after mapped env changed");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(output.status.success(), "second build failed:\n{combined}");
    assert_eq!(project.read_file("dist/value.txt"), "second");
    assert!(
        !combined.contains("restored from cache"),
        "changed mapped env restored stale output:\n{combined}"
    );
}

#[test]
fn run_cache_env_reuses_outputs_across_ci_jobs_but_tracks_declared_inputs() {
    let project = TempProject::empty(
        r#"{"name":"portable-cache","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"build":{"cache":true,"cacheEnv":["BUILD_VALUE"],"inputs":["build.js"],"outputs":["dist/**"]}}}"#);
    project.write_file("build.js", r"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt', process.env.BUILD_VALUE || 'unset'); fs.appendFileSync('executions.txt','run\n');");
    lpm(&project)
        .env("BUILD_VALUE", "first")
        .env("CI", "false")
        .env("GITHUB_RUN_ID", "100")
        .args(["run", "build"])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    lpm(&project)
        .env("BUILD_VALUE", "first")
        .env("CI", "true")
        .env("GITHUB_RUN_ID", "200")
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(project.read_file("dist/value.txt"), "first");
    assert_eq!(project.read_file("executions.txt"), "run\n");
    lpm(&project)
        .env("BUILD_VALUE", "second")
        .env("CI", "true")
        .env("GITHUB_RUN_ID", "200")
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(project.read_file("dist/value.txt"), "second");
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[cfg(unix)]
#[test]
fn run_cache_distinguishes_inherited_values_that_are_not_valid_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    for cache_env in ["", r#","cacheEnv":["BUILD_VALUE"]"#] {
        let project = TempProject::empty(
            r#"{"name":"non-utf8-cache-env","version":"1.0.0","scripts":{"build":"mkdir -p dist && printf %s \"$BUILD_VALUE\" | od -An -tx1 | tr -d ' \\n' > dist/value.txt && echo run >> executions.txt"}}"#,
        );
        project.write_file(
            "lpm.json",
            &format!(
                r#"{{"tasks":{{"build":{{"cache":true,"outputs":["dist/**"]{cache_env}}}}}}}"#
            ),
        );
        for (value, expected, executions) in
            [(b"\xff", "ff", "run\n"), (b"\xfe", "fe", "run\nrun\n")]
        {
            let _ = std::fs::remove_dir_all(project.path().join("dist"));
            lpm(&project)
                .env("BUILD_VALUE", OsStr::from_bytes(value))
                .args(["run", "build"])
                .assert()
                .success();
            assert_eq!(
                project.read_file("dist/value.txt"),
                expected,
                "cacheEnv selection: {cache_env:?}"
            );
            assert_eq!(
                project.read_file("executions.txt"),
                executions,
                "cacheEnv selection: {cache_env:?}"
            );
        }
    }
}

#[test]
fn run_cache_tracks_inherited_environment_by_default() {
    let project = TempProject::empty(
        r#"{"name":"default-cache-env","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["build.js"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file("build.js", "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',process.env.BUILD_VALUE);");
    lpm(&project)
        .env("BUILD_VALUE", "first")
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(project.read_file("dist/value.txt"), "first");
    lpm(&project)
        .env("BUILD_VALUE", "second")
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(project.read_file("dist/value.txt"), "second");
}

#[test]
fn run_cache_keys_never_hold_where_a_nested_lpm_reports_personal_overrides() {
    let project = TempProject::empty(
        r#"{"name":"nested-cache-key","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["build.js"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "build.js",
        "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','built'); console.log('built');",
    );
    let marker = |name: &str| project.path().join(name);
    lpm(&project)
        .env("LPM_PERSONAL_OVERRIDES_MARKER", marker("first-run"))
        .args(["run", "build"])
        .assert()
        .success();

    let second = lpm(&project)
        .env("LPM_PERSONAL_OVERRIDES_MARKER", marker("second-run"))
        .args(["run", "build"])
        .output()
        .expect("run the build again");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(second.status.success(), "{combined}");
    assert!(
        combined.contains("restored from cache"),
        "an outer lpm's marker path changes no cache key:\n{combined}"
    );
}

#[test]
fn run_cache_invalidates_when_cli_arguments_change() {
    let project = TempProject::empty(
        r#"{
        "name": "cache-cli-arguments",
        "version": "1.0.0",
        "scripts": {
            "build": "node build.js"
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', {recursive: true});
fs.writeFileSync('dist/value.txt', process.argv.slice(2).join('|'));
console.log(process.argv.slice(2).join('|'));"#,
    );

    lpm(&project)
        .args(["run", "build", "--", "--target", "node"])
        .assert()
        .success();
    let output = lpm(&project)
        .args(["run", "build", "--", "--target", "browser"])
        .output()
        .expect("run cached task with different arguments");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(output.status.success(), "second build failed:\n{combined}");
    assert_eq!(
        project.read_file("dist/value.txt"),
        "--target|browser",
        "second run output:\n{combined}"
    );
    assert!(
        !combined.contains("restored from cache"),
        "different arguments restored stale output:\n{combined}"
    );
}

#[test]
fn run_cached_output_is_sanitized_during_capture_and_replay() {
    let project = TempProject::empty(
        r#"{
        "name": "terminal-cache-output",
        "version": "1.0.0",
        "scripts": {
            "build": "node -e \"process.stdout.write('safe\\x1b]52;c;AAAA\\x07end\\u0090hidden\\u009c\\b\\rrewritten\\n')\""
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );

    for run_number in 1..=2 {
        let output = lpm(&project)
            .args(["run", "build"])
            .output()
            .unwrap_or_else(|error| panic!("failed to run cached build {run_number}: {error}"));
        assert!(
            output.status.success(),
            "cached build {run_number} must pass"
        );
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            rendered.contains("safeend??rewritten"),
            "captured output must remain visible after sanitization on run {run_number}; got:\n{rendered}"
        );
        for attacker_fragment in ["\u{1b}", "\u{7}", "\u{8}", "\r", "\u{0090}", "\u{009c}"] {
            assert!(
                !rendered.contains(attacker_fragment),
                "cached output retained attacker fragment {attacker_fragment:?} on run {run_number}:\n{rendered}"
            );
        }
    }
}

#[test]
fn run_no_cache_flag_skips_cache() {
    let project = TempProject::empty(
        r#"{
        "name": "no-cache-test",
        "version": "1.0.0",
        "scripts": {
            "build": "echo no-cache-output"
        }
    }"#,
    );

    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );

    // First run to populate cache
    lpm(&project).args(["run", "build"]).assert().success();

    // Second run with --no-cache should re-execute, not use cache
    let output = lpm(&project)
        .args(["run", "build", "--no-cache"])
        .output()
        .expect("failed to run with --no-cache");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Should produce fresh output (not say "restored from cache")
    assert!(
        combined.contains("no-cache-output"),
        "should re-execute script, got:\n{combined}"
    );
}

#[cfg(unix)]
#[test]
fn run_workspace_no_cache_does_not_read_cache_contract_files() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node -e \"console.log('ran')\"" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file("real.lock", "resolution = 1\n");
    std::os::unix::fs::symlink("real.lock", project.path().join("lpm.lock")).unwrap();

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app", "--no-cache"])
        .output()
        .expect("run workspace task without cache");

    assert!(
        output.status.success(),
        "--no-cache inspected cache contract files:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn a_task_run_with_personal_overrides_never_uses_the_remote_cache() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = remote_cache_project(&server, "");
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "override", "set", "API_URL=mine"])
        .assert()
        .success();

    let run = run_build_with_remote_token(&project);
    assert!(
        run.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert!(project.file_exists("executed-marker"));
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_none(),
        "outputs built with this computer's overrides are never uploaded"
    );
    let asked = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path().starts_with("/v8/artifacts"))
        .count();
    assert_eq!(asked, 0, "the remote cache isn't asked either");
}

#[tokio::test]
async fn a_task_whose_nested_lpm_applies_personal_overrides_never_uploads_to_the_remote_cache() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = TempProject::empty(
        r#"{
        "name": "remote-cache-nested",
        "version": "1.0.0",
        "scripts": { "build": "node print-staging.js" }
    }"#,
    );
    project.write_file(
        "print-staging.js",
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], { encoding: 'utf8' });
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/staging.env', printed.stdout);
process.exit(printed.status === null ? 1 : printed.status);
"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{"remoteCache":{{"enabled":true,"url":"{}/v8"}},"tasks":{{"build":{{"cache":true,"outputs":["dist/**"]}}}}}}"#,
            server.uri()
        ),
    );
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-mine",
        ])
        .assert()
        .success();

    let run = lpm(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("run the build");

    assert!(
        run.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert!(
        project
            .read_file("dist/staging.env")
            .contains("fixture-mine")
    );
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_none(),
        "outputs a nested lpm built with this computer's overrides are never uploaded"
    );
}

#[tokio::test]
async fn a_task_after_one_run_with_personal_overrides_never_uses_the_remote_cache() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = TempProject::from_fixture("workspace-monorepo");
    let config = format!(
        r#"{{"remoteCache":{{"enabled":true,"url":"{}/v8"}},"tasks":{{"build":{{"cache":true,"outputs":["dist/**"],"dependsOn":["^build"]}}}}}}"#,
        server.uri()
    );
    project.write_file("lpm.json", &config);
    for member in ["app", "core", "utils"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path)).expect("member package.json");
        package["scripts"] = serde_json::json!({
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/out.txt', process.env.API_URL || 'none')\""
        });
        project.write_file(&package_path, &package.to_string());
        project.write_file(&format!("packages/{member}/lpm.json"), &config);
    }
    let utils = project.path().join("packages/utils");
    lpm(&project)
        .current_dir(&utils)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .current_dir(&utils)
        .args(["env", "override", "set", "API_URL=mine"])
        .assert()
        .success();

    let run = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run the workspace build");

    assert!(
        run.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert_eq!(project.read_file("packages/utils/dist/out.txt"), "mine");
    assert!(project.file_exists("packages/app/dist/out.txt"));
    let asked = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path().starts_with("/v8/artifacts"))
        .count();
    assert_eq!(
        asked, 0,
        "a task after one built with this computer's overrides neither asks the remote cache nor uploads to it"
    );
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_none()
    );
}

#[tokio::test]
async fn run_remote_cache_miss_uploads_and_later_restores_outputs() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = remote_cache_project(&server, "");

    let first = run_build_with_remote_token(&project);
    assert!(
        first.status.success(),
        "first run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_some(),
        "remote miss should upload an artifact",
    );

    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);
    assert!(
        second.status.success(),
        "remote hit run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
    assert!(
        !project.file_exists("executed-marker"),
        "remote hit must restore outputs without re-running the script",
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        combined.contains("remote-build-output") && combined.contains("cache"),
        "remote hit should replay cached output and mention cache, got:\n{combined}",
    );
}

/// Accepts every upload after `delay`, noting when each one arrived.
struct SlowUploadResponder {
    arrived_ms: Arc<Mutex<Vec<u128>>>,
    delay: std::time::Duration,
}

impl Respond for SlowUploadResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        self.arrived_ms
            .lock()
            .expect("upload arrival mutex poisoned")
            .push(unix_millis());
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "urls": [] }))
            .set_delay(self.delay)
    }
}

fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_millis()
}

#[tokio::test]
async fn a_slow_remote_cache_upload_does_not_hold_up_the_next_task() {
    let upload_delay = std::time::Duration::from_secs(3);
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let arrived_ms = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(SlowUploadResponder {
            arrived_ms: Arc::clone(&arrived_ms),
            delay: upload_delay,
        })
        .mount(&server)
        .await;
    let project = TempProject::empty(
        r#"{
        "name": "slow-upload",
        "version": "1.0.0",
        "scripts": {
            "first": "node -e \"require('fs').mkdirSync('dist',{recursive:true}); require('fs').writeFileSync('dist/first.txt','built')\"",
            "second": "node -e \"require('fs').writeFileSync('second-started', String(Date.now()))\""
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{ "enabled": true, "url": "{}/v8" }},
            "tasks": {{ "first": {{ "cache": true, "outputs": ["dist/**"] }} }}
        }}"#,
            server.uri(),
        ),
    );

    let started = std::time::Instant::now();
    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "first", "second"])
        .output()
        .expect("failed to run lpm run first second");
    let elapsed = started.elapsed();

    assert!(
        output.status.success(),
        "run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let upload_arrived = *arrived_ms
        .lock()
        .expect("upload arrival mutex poisoned")
        .first()
        .unwrap_or_else(|| {
            panic!(
                "the first task's outputs were not uploaded:\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let second_started: u128 = project.read_file("second-started").trim().parse().unwrap();
    assert!(
        second_started < upload_arrived + upload_delay.as_millis() - 1000,
        "the second task waited for the first task's upload: it started {} ms after the upload arrived",
        second_started.saturating_sub(upload_arrived),
    );
    assert!(
        elapsed >= upload_delay,
        "the run exited after {elapsed:?}, before its upload finished",
    );
}

#[tokio::test]
async fn run_remote_cache_restores_from_the_storage_a_lookup_is_redirected_to_without_the_token() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_redirecting_remote_cache(&server, state.clone(), true).await;
    let project = remote_cache_project(&server, "");

    let first = run_build_with_remote_token(&project);
    assert!(first.status.success());
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_some(),
        "the first run should upload its artifact:\nstderr: {}",
        String::from_utf8_lossy(&first.stderr),
    );
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);

    assert!(
        second.status.success(),
        "redirected hit run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
    assert!(
        !project.file_exists("executed-marker"),
        "a redirected hit must restore outputs without re-running the script:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    let storage_reads = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/storage/"))
        .count();
    assert_eq!(storage_reads, 1);
}

#[tokio::test]
async fn run_remote_cache_leaves_the_signed_url_out_of_a_failed_download_s_warning() {
    const CREDENTIAL: &str = "signed-download-credential-7f3a";
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    // A port nothing listens on, so the download fails to connect.
    let storage = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let location = format!("http://{storage}/storage/artifact?verify={CREDENTIAL}");
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RedirectingGetResponder {
            state: state.clone(),
            location: Some(location),
        })
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RemoteCachePutResponder {
            state: state.clone(),
        })
        .mount(&server)
        .await;
    let project = remote_cache_project(&server, "");

    assert!(run_build_with_remote_token(&project).status.success());
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);

    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(second.status.success(), "{output}");
    assert!(project.file_exists("executed-marker"), "{output}");
    assert!(
        output.contains("remote cache download failed"),
        "the download should have been tried:\n{output}"
    );
    assert!(!output.contains(CREDENTIAL), "{output}");
    assert!(!output.contains("/storage/artifact"), "{output}");
}

#[tokio::test]
async fn run_remote_cache_says_a_refused_download_is_the_download_host_s_not_the_token_s() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RedirectingGetResponder {
            state: state.clone(),
            location: Some("/expired-download".to_owned()),
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/expired-download$"))
        .respond_with(ResponseTemplate::new(403).set_body_string("<html>Forbidden</html>"))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(RemoteCachePutResponder {
            state: state.clone(),
        })
        .mount(&server)
        .await;
    let project = remote_cache_project(&server, "");

    assert!(run_build_with_remote_token(&project).status.success());
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);

    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(second.status.success(), "{output}");
    assert!(project.file_exists("executed-marker"), "{output}");
    assert!(
        output.contains("remote cache download returned HTTP 403"),
        "{output}"
    );
    assert!(!output.contains("token permissions"), "{output}");
}

#[tokio::test]
async fn run_remote_cache_treats_a_redirect_to_a_missing_artifact_as_a_miss() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_redirecting_remote_cache(&server, state.clone(), false).await;
    let project = remote_cache_project(&server, "");

    assert!(run_build_with_remote_token(&project).status.success());
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);

    assert!(second.status.success());
    assert!(
        project.file_exists("executed-marker"),
        "a redirect to a missing artifact must rebuild",
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("remote cache download"),
        "a missing artifact is a plain miss, not a failed download:\n{stderr}",
    );
}

#[tokio::test]
async fn run_remote_cache_doesnt_fetch_storage_for_a_redirect_without_the_artifacts_hash() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_redirecting_remote_cache(&server, state.clone(), true).await;
    let project = remote_cache_project(&server, "");

    assert!(run_build_with_remote_token(&project).status.success());
    // As for an artifact Turborepo uploaded, which carries no hash.
    *state.sha.lock().expect("remote cache sha mutex poisoned") = None;
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);

    assert!(second.status.success());
    assert!(
        project.file_exists("executed-marker"),
        "an artifact that can't be verified must rebuild",
    );
    let storage_reads = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/storage/"))
        .count();
    assert_eq!(storage_reads, 0);
}

#[tokio::test]
async fn run_remote_cache_doesnt_fetch_storage_for_a_redirect_without_the_tag_a_signing_key_needs()
{
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_redirecting_remote_cache(&server, state.clone(), true).await;
    let project = remote_cache_project(&server, r#", "signature": true"#);
    let signed_build = || {
        lpm(&project)
            .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
            .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
            .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
            .args(["run", "build"])
            .output()
            .expect("failed to run signed remote build")
    };

    assert!(signed_build().status.success());
    *state.tag.lock().expect("remote cache tag mutex poisoned") = None;
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = signed_build();

    assert!(second.status.success());
    assert!(
        project.file_exists("executed-marker"),
        "an artifact without its tag must rebuild",
    );
    let storage_reads = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/storage/"))
        .count();
    assert_eq!(storage_reads, 0);
}

#[tokio::test]
async fn run_remote_cache_accepts_http_ipv6_loopback() {
    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let registry =
        MockRegistry::from_server(MockServer::builder().listener(listener).start().await);
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(registry.server(), state.clone()).await;
    let project = remote_cache_project(registry.server(), "");

    let output = run_build_with_remote_token(&project);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        state.artifact.lock().unwrap().is_some(),
        "IPv6 loopback cache was not used: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn run_task_cache_stores_and_restores_zstd_local_and_remote_archives() {
    const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];

    let registry = MockRegistry::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(registry.server(), state.clone()).await;
    let project = remote_cache_project(registry.server(), "");

    let first = run_build_with_remote_token(&project);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let local_entry = populated_task_cache_entry(&project);
    let local_archive = std::fs::read(local_entry.join("outputs.tar.zst"))
        .expect("local task cache should store outputs.tar.zst");
    assert!(
        local_archive.starts_with(ZSTD_MAGIC),
        "local task cache archive should be zstd-compressed"
    );

    let remote_artifact = state
        .artifact
        .lock()
        .unwrap()
        .clone()
        .expect("remote cache should have received uploaded artifact");
    assert!(
        remote_artifact.starts_with(ZSTD_MAGIC),
        "remote task cache artifact should be zstd-compressed"
    );

    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        !project.file_exists("executed-marker"),
        "second run should restore from the zstd remote cache artifact without re-executing"
    );
    assert!(project.file_exists("dist/value.txt"));
}

#[tokio::test]
async fn run_remote_cache_rejects_signed_undeclared_outputs_and_runs_the_task() {
    use base64::Engine as _;
    use hmac::{KeyInit as _, Mac as _};
    use sha2::Digest as _;
    use std::io::Read as _;

    let registry = MockRegistry::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(registry.server(), state.clone()).await;
    let project = remote_cache_project(registry.server(), "");
    project.write_file("source.txt", "original");
    let first = run_build_with_remote_token(&project);
    assert!(first.status.success());

    let artifact = state.artifact.lock().unwrap().take().unwrap();
    let mut original =
        tar::Archive::new(zstd::stream::read::Decoder::new(artifact.as_slice()).unwrap());
    let encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    let mut modified = tar::Builder::new(encoder);
    for entry in original.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).unwrap();
        if path == std::path::Path::new(".lpm-cache/meta.json") {
            let mut meta: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            meta["output_file_count"] =
                serde_json::json!(meta["output_file_count"].as_u64().unwrap() + 1);
            bytes = serde_json::to_vec(&meta).unwrap();
        }
        let mut header = entry.header().clone();
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        modified
            .append_data(&mut header, path, bytes.as_slice())
            .unwrap();
    }
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_size(6);
    header.set_cksum();
    modified
        .append_data(&mut header, "outputs/source.txt", b"cached".as_slice())
        .unwrap();
    let artifact = modified.into_inner().unwrap().finish().unwrap();
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(b"signing-key").unwrap();
    mac.update(&artifact);
    *state.tag.lock().unwrap() = Some(format!(
        "sha256={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ));
    *state.sha.lock().unwrap() = Some(hex::encode(sha2::Sha256::digest(&artifact)));
    *state.artifact.lock().unwrap() = Some(artifact);

    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");
    let second = run_build_with_remote_token(&project);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(project.read_file("source.txt"), "original");
    assert!(
        project.file_exists("executed-marker"),
        "an undeclared artifact was treated as a cache hit"
    );
    assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
}

#[tokio::test]
async fn run_local_cache_hit_does_not_refresh_an_expired_remote_session() {
    let registry = MockRegistry::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(registry.server(), state).await;
    let project = remote_cache_project(registry.server(), "");
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("local-hit-access"),
            refresh_token: Some("local-hit-refresh"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let first = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["run", "build"])
        .output()
        .expect("populate the local task cache");
    assert!(
        first.status.success(),
        "initial run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    registry.server().reset().await;
    registry
        .with_refresh_expected(
            "local-hit-refresh",
            "unused-rotated-access",
            "unused-rotated-refresh",
            "2099-01-01T00:00:00Z",
            0,
        )
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(registry.server())
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(registry.server())
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("local-hit-access"),
            refresh_token: Some("local-hit-refresh"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );
    remove_project_file(&project, "executed-marker");

    let second = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["run", "build"])
        .output()
        .expect("restore the task from the local cache");
    assert!(
        second.status.success(),
        "local cache hit should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        !project.file_exists("executed-marker"),
        "a local cache hit must not re-run the script",
    );
    registry.server().verify().await;
}

#[tokio::test]
async fn run_remote_cache_restore_refreshes_an_expired_same_origin_session() {
    let registry = MockRegistry::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(registry.server(), state.clone()).await;
    let project = remote_cache_project(registry.server(), "");
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("restore-initial-access"),
            refresh_token: Some("restore-refresh"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let first = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["run", "build"])
        .output()
        .expect("populate the remote task cache");
    assert!(first.status.success());

    registry.server().reset().await;
    registry
        .with_refresh_expected(
            "restore-refresh",
            "restore-rotated-access",
            "restore-rotated-refresh",
            "2099-01-01T00:00:00Z",
            1,
        )
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .and(header("authorization", "Bearer restore-initial-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(0)
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .and(header("authorization", "Bearer restore-rotated-access"))
        .respond_with(RemoteCacheGetResponder { state })
        .expect(1)
        .mount(registry.server())
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(registry.server())
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("restore-initial-access"),
            refresh_token: Some("restore-refresh"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["run", "build"])
        .output()
        .expect("restore from the remote task cache");
    assert!(
        second.status.success(),
        "remote restore should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
    assert!(!project.file_exists("executed-marker"));
    registry.server().verify().await;
}

#[tokio::test]
async fn run_remote_cache_upload_rebuilds_the_body_after_reactive_session_refresh() {
    let registry = MockRegistry::start().await;
    let state = RemoteCacheState::default();
    registry
        .with_refresh_expected(
            "upload-refresh",
            "upload-rotated-access",
            "upload-rotated-refresh",
            "2099-01-01T00:00:00Z",
            1,
        )
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .and(header("authorization", "Bearer upload-stale-access"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(registry.server())
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .and(header("authorization", "Bearer upload-stale-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(registry.server())
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .and(header("authorization", "Bearer upload-rotated-access"))
        .respond_with(RemoteCachePutResponder {
            state: state.clone(),
        })
        .expect(1)
        .mount(registry.server())
        .await;

    let project = remote_cache_project(registry.server(), "");
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("upload-stale-access"),
            refresh_token: Some("upload-refresh"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["run", "build"])
        .output()
        .expect("upload a task artifact with a refreshed session");
    assert!(
        output.status.success(),
        "remote upload should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .as_ref()
            .is_some_and(|artifact| !artifact.is_empty()),
        "the retried upload must resend the complete artifact body",
    );
    registry.server().verify().await;
}

/// Two cached tasks, the second depending on the first, so one run makes two
/// remote-cache lookups and two uploads. The first task takes at least
/// `assets_ms` to build.
fn two_task_remote_cache_project(server: &MockServer, assets_ms: u64) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{
        "name": "remote-cache-limits",
        "version": "1.0.0",
        "scripts": {{
            "assets": "node -e \"setTimeout(() => {{ const fs=require('fs'); fs.mkdirSync('assets',{{recursive:true}}); fs.writeFileSync('assets/a.txt','a') }}, {assets_ms})\"",
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{{recursive:true}}); fs.writeFileSync('dist/value.txt','built')\""
        }}
    }}"#
    ));
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{ "enabled": true, "url": "{}/v8" }},
            "tasks": {{
                "assets": {{ "cache": true, "outputs": ["assets/**"] }},
                "build": {{ "cache": true, "outputs": ["dist/**"], "dependsOn": ["assets"] }}
            }}
        }}"#,
            server.uri(),
        ),
    );
    project
}

fn limit_reached(limit: &str, retry_after: u64) -> ResponseTemplate {
    ResponseTemplate::new(429)
        .insert_header("retry-after", retry_after.to_string().as_str())
        .set_body_json(serde_json::json!({
            "error": format!("Remote cache limit reached: {limit}"),
            "retryAfter": retry_after,
        }))
}

fn successful_build_stderr(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "a remote cache limit must not fail the build:\n{stderr}"
    );
    stderr
}

fn parallel_remote_cache_project(server: &MockServer) -> TempProject {
    let project = TempProject::empty(
        r#"{
        "name": "remote-cache-parallel",
        "version": "1.0.0",
        "scripts": {
            "one": "node -e \"const fs=require('fs'); fs.mkdirSync('one',{recursive:true}); fs.writeFileSync('one/a.txt','1')\"",
            "two": "node -e \"const fs=require('fs'); fs.mkdirSync('two',{recursive:true}); fs.writeFileSync('two/a.txt','2')\""
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{ "enabled": true, "url": "{}/v8" }},
            "tasks": {{
                "one": {{ "cache": true, "outputs": ["one/**"] }},
                "two": {{ "cache": true, "outputs": ["two/**"] }}
            }}
        }}"#,
            server.uri(),
        ),
    );
    project
}

fn run_parallel_with_remote_token(project: &TempProject) -> std::process::Output {
    lpm(project)
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "one", "two", "--parallel"])
        .output()
        .expect("failed to run lpm run one two --parallel")
}

fn refused(error: &str) -> ResponseTemplate {
    ResponseTemplate::new(403)
        .set_body_json(serde_json::json!({ "error": error }))
        .set_delay(std::time::Duration::from_millis(400))
}

#[tokio::test]
async fn run_remote_cache_says_once_that_it_stops_uploads_refused_at_once() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(refused(
            "Token does not have remote cache write permissions",
        ))
        .expect(2)
        .mount(&server)
        .await;
    let project = parallel_remote_cache_project(&server);

    let stderr = successful_build_stderr(&run_parallel_with_remote_token(&project));

    assert_eq!(
        stderr
            .matches("skipping remote cache uploads for this run")
            .count(),
        1,
        "two uploads refused at once must say so once:\n{stderr}",
    );
    server.verify().await;
}

#[tokio::test]
async fn run_remote_cache_says_once_that_it_stops_lookups_refused_at_once() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(refused("Token does not have remote cache read permissions"))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })))
        .expect(0)
        .mount(&server)
        .await;
    let project = parallel_remote_cache_project(&server);

    let stderr = successful_build_stderr(&run_parallel_with_remote_token(&project));

    assert_eq!(
        stderr
            .matches("skipping the remote cache for this run")
            .count(),
        1,
        "two lookups refused at once must say so once:\n{stderr}",
    );
    server.verify().await;
}

#[tokio::test]
async fn run_remote_cache_skips_lookups_and_uploads_while_a_lookup_limit_lasts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(limit_reached("2,000 cache hits a minute", 42))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })))
        .expect(0)
        .mount(&server)
        .await;
    let project = two_task_remote_cache_project(&server, 0);

    let stderr = successful_build_stderr(&run_build_with_remote_token(&project));

    assert_eq!(project.read_file("dist/value.txt"), "built");
    assert!(
        stderr.contains(
            "Remote cache limit reached: 2,000 cache hits a minute; skipping remote cache lookups and uploads for 42 seconds"
        ),
        "the warning should name the limit and the pause:\n{stderr}",
    );
    server.verify().await;
}

#[tokio::test]
async fn run_remote_cache_skips_uploads_while_an_upload_limit_lasts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(limit_reached("300 uploads a minute", 42))
        .expect(1)
        .mount(&server)
        .await;
    let project = two_task_remote_cache_project(&server, 0);

    let stderr = successful_build_stderr(&run_build_with_remote_token(&project));

    assert!(
        stderr.contains(
            "Remote cache limit reached: 300 uploads a minute; skipping remote cache uploads for 42 seconds"
        ),
        "the warning should name the limit and the pause:\n{stderr}",
    );
    server.verify().await;
}

#[tokio::test]
async fn run_remote_cache_looks_up_again_after_a_refusal_of_a_second_and_goes_on() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(limit_reached("2,000 cache hits a minute", 1))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    // The refused lookup, looked up again after its second, and the second
    // task's.
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })))
        .expect(2)
        .mount(&server)
        .await;
    let project = two_task_remote_cache_project(&server, 0);

    successful_build_stderr(&run_build_with_remote_token(&project));

    server.verify().await;
}

#[tokio::test]
async fn run_remote_cache_warns_about_a_limit_after_another_remote_cache_warning() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(limit_reached("300 uploads a minute", 42))
        .expect(1)
        .mount(&server)
        .await;
    let project = two_task_remote_cache_project(&server, 0);

    let stderr = successful_build_stderr(&run_build_with_remote_token(&project));

    assert!(
        stderr.contains("remote cache lookup returned HTTP 500"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Remote cache limit reached: 300 uploads a minute; skipping remote cache uploads for 42 seconds"
        ),
        "an earlier warning must not hide the limit's:\n{stderr}",
    );
    server.verify().await;
}

/// A cache server that advertises every artifact at `advertised_bytes` but
/// sends only a few of them, so a test can reach the CLI's size limit without
/// moving that much data. Returns the server's base URL.
fn oversized_artifact_server(advertised_bytes: u64) -> String {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let response = if head.starts_with(b"GET /v8/artifacts/") {
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {advertised_bytes}\r\nx-artifact-sha: {}\r\nconnection: close\r\n\r\npartial",
                    "0".repeat(64),
                )
            } else {
                "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into()
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    url
}

fn run_read_only_build(project: &TempProject, registry_url: Option<&str>) -> String {
    let mut command = lpm(project);
    command
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_READ_ONLY", "1")
        .args(["run", "build"]);
    match registry_url {
        Some(url) => command.env("LPM_REGISTRY_URL", url),
        None => command
            .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(project))
            .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key"),
    };
    let output = command.output().expect("failed to run lpm run build");
    let stderr = successful_build_stderr(&output);
    assert_eq!(project.read_file("dist/value.txt"), "built");
    stderr
}

fn remote_cache_project_at(url: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{
        "name": "remote-cache-size",
        "version": "1.0.0",
        "scripts": {
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','built')\""
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{ "enabled": true, "url": "{url}/v8" }},
            "tasks": {{ "build": {{ "cache": true, "outputs": ["dist/**"] }} }}
        }}"#
        ),
    );
    project
}

const MIB: u64 = 1024 * 1024;

#[test]
fn run_remote_cache_skips_artifacts_over_100_mib_from_the_registry() {
    let url = oversized_artifact_server(150 * MIB);
    let project = remote_cache_project_at(&url);

    let stderr = run_read_only_build(&project, Some(&url));

    assert!(
        stderr.contains("remote cache artifact exceeds the 100 MiB limit; treating it as a miss"),
        "{stderr}"
    );
}

#[test]
fn run_remote_cache_reads_artifacts_up_to_500_mib_from_another_cache_server() {
    let within = oversized_artifact_server(150 * MIB);
    let stderr = run_read_only_build(&remote_cache_project_at(&within), None);
    assert!(
        stderr.contains("failed to read remote cache artifact") && !stderr.contains("exceeds"),
        "a 150 MiB artifact is within another server's limit, so the CLI reads it:\n{stderr}"
    );

    let over = oversized_artifact_server(600 * MIB);
    let stderr = run_read_only_build(&remote_cache_project_at(&over), None);
    assert!(
        stderr.contains("remote cache artifact exceeds the 500 MiB limit; treating it as a miss"),
        "{stderr}"
    );
}

#[tokio::test]
async fn run_remote_cache_outage_does_not_fail_successful_local_build() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(500).set_body_string("temporary outage"))
        .mount(&server)
        .await;
    let project = remote_cache_project(&server, "");

    let output = run_build_with_remote_token(&project);

    assert!(
        output.status.success(),
        "remote outage must not fail local build:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
}

#[tokio::test]
async fn run_remote_cache_corrupt_artifact_is_treated_as_miss() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/octet-stream")
                .set_body_bytes(b"not a gzip artifact".to_vec()),
        )
        .mount(&server)
        .await;
    let project = remote_cache_project(&server, "");

    let output = run_build_with_remote_token(&project);

    assert!(
        output.status.success(),
        "corrupt remote artifact must fall back to local build:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        project.file_exists("executed-marker"),
        "corrupt remote artifact should be a miss and execute the script",
    );
}

#[tokio::test]
async fn run_remote_cache_artifact_failing_content_hash_is_rejected() {
    // A remote cache hit must not be trusted unless the downloaded bytes match
    // the advertised `x-artifact-sha`. Without that check the client extracts
    // whatever the server returns under a valid key: the cache-poisoning path.
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = remote_cache_project(&server, "");

    // First run: real miss uploads a genuine artifact and its content hash.
    let first = run_build_with_remote_token(&project);
    assert!(
        first.status.success(),
        "first run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    // Tamper with the advertised hash so the served bytes no longer match it,
    // simulating a corrupted/poisoned object served under a legitimate key.
    *state.sha.lock().expect("remote cache sha mutex poisoned") = Some("0".repeat(64));

    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = run_build_with_remote_token(&project);
    assert!(
        second.status.success(),
        "mismatched-hash artifact must fall back to local build:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        project.file_exists("executed-marker"),
        "artifact failing content-hash verification must be a miss and re-run the script",
    );
    assert_eq!(
        project.read_file("dist/value.txt"),
        "remote-hit",
        "outputs must come from the real local build, not the unverified remote artifact",
    );
}

#[tokio::test]
async fn run_remote_cache_bad_signature_is_treated_as_miss() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = remote_cache_project(&server, r#", "signature": true"#);

    let first = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run first signed remote build");
    assert!(first.status.success());

    *state.tag.lock().expect("remote cache tag mutex poisoned") =
        Some("sha256=bad-signature".into());
    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run second signed remote build");

    assert!(
        second.status.success(),
        "bad remote signature must fall back to local build:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        project.file_exists("executed-marker"),
        "bad remote signature should be a miss and execute the script",
    );
}

#[tokio::test]
async fn run_remote_cache_disabled_does_not_contact_remote_server() {
    let server = MockServer::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "remote-cache-disabled",
        "version": "1.0.0",
        "scripts": {
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','local')\""
        }
    }"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": false,
                "url": "{}/v8"
            }},
            "tasks": {{
                "build": {{ "cache": true, "outputs": ["dist/**"] }}
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = run_build_with_remote_token(&project);
    assert!(output.status.success());

    let requests = server
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "disabled remote cache must not contact server, got {} requests",
        requests.len(),
    );
}

// ─── Multi-Task JSON ─────────────────────────────────────────────

#[test]
fn run_single_task_json_output() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "build", "--json"])
        .output()
        .expect("failed to run lpm run build --json");

    assert!(
        output.status.success(),
        "run build --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = support::assertions::parse_json_output(&output.stdout);

    assert_eq!(json["success"], true);
    assert_eq!(json["total"], 1);
    assert_eq!(json["passed"], 1);
    assert_eq!(json["failed"], 0);
    let tasks = json["tasks"].as_array().expect("tasks should be an array");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0]["name"], "build");
    assert_eq!(tasks[0]["success"], true);
}

#[test]
fn run_multi_task_json_output() {
    // This is tested in json_output.rs but we verify the shape here too
    let project = TempProject::from_fixture("with-scripts");

    // Run "ci" which depends on lint, check, test (which depends on build)
    let output = lpm(&project)
        .args(["run", "ci", "--json"])
        .output()
        .expect("failed to run lpm run ci --json");

    assert!(
        output.status.success(),
        "run ci --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = support::assertions::parse_json_output(&output.stdout);

    assert_eq!(json["success"], true);

    let tasks = json["tasks"].as_array().expect("tasks should be an array");
    // ci depends on lint, check, test; test depends on build
    // So we expect at least 4 tasks: build, lint, check, test
    assert!(
        tasks.len() >= 4,
        "expected at least 4 tasks (build, lint, check, test), got {}",
        tasks.len()
    );

    // All tasks should have succeeded
    for task in tasks {
        assert_eq!(
            task["success"], true,
            "task {} should have succeeded",
            task["name"]
        );
    }
}

#[test]
fn run_watch_rejects_multiple_scripts() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "build", "lint", "--watch"])
        .output()
        .expect("failed to run lpm run --watch with multiple scripts");

    assert!(
        !output.status.success(),
        "watch with multiple scripts must fail fast"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--watch") && stderr.contains("exactly one script"),
        "expected a watch single-script error, got:\n{stderr}"
    );
}

#[test]
fn run_watch_rejects_workspace_selection_flags() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["run", "echo", "--watch", "--filter", "@test/utils"])
        .output()
        .expect("failed to run lpm run --watch --filter");

    assert!(
        !output.status.success(),
        "watch with workspace selection flags must fail fast"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--watch") && stderr.contains("--filter"),
        "expected a watch/workspace-flag error, got:\n{stderr}"
    );
}

#[test]
fn run_watch_rejects_invalid_task_globs_without_starting_the_watcher() {
    let project = TempProject::empty(
        r#"{
            "name": "watch-invalid-glob",
            "version": "1.0.0",
            "scripts": { "build": "node build.js" }
        }"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"build":{"inputs":["["]}}}"#);
    project.write_file(
        "build.js",
        "require('fs').writeFileSync('task-started.txt','yes');",
    );
    let mut command = lpm_spawnable(&project);
    command.args(["run", "build", "--watch"]);
    let mut child = command.spawn().expect("spawn invalid watch configuration");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

    let status = loop {
        if let Some(status) = child.try_wait().expect("poll invalid watch configuration") {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("watch mode did not reject the invalid task glob promptly");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };

    assert!(!status.success(), "invalid watch configuration succeeded");
    assert!(
        !project.file_exists("task-started.txt"),
        "watch mode started the task before validating its input glob"
    );
}

// ─── Parallel Execution ──────────────────────────────────────────

#[test]
fn run_parallel_executes_independent_tasks() {
    let project = TempProject::from_fixture("with-scripts");

    let output = lpm(&project)
        .args(["run", "lint", "check", "--parallel"])
        .output()
        .expect("failed to run parallel tasks");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Both tasks should have executed
    assert!(
        combined.contains("linted") || combined.contains("lint"),
        "lint should have run in parallel, got:\n{combined}"
    );
    assert!(
        combined.contains("checked") || combined.contains("check"),
        "check should have run in parallel, got:\n{combined}"
    );
}

#[test]
fn run_parallel_stream_sanitizes_child_output_before_prefixing() {
    let manifest = serde_json::json!({
        "name": "terminal-prefixed-output",
        "version": "1.0.0",
        "scripts": {
            "hostile": r#"node -e "process.stdout.write('safe\x1b]52;c;AAAA\x07end\u0090hidden\u009c\b\rrewritten\n')""#,
            "clean": "node -e \"process.stdout.write('clean\\n')\""
        }
    });
    let project = TempProject::empty(&manifest.to_string());

    let output = lpm(&project)
        .args(["run", "hostile", "clean", "--parallel", "--stream"])
        .output()
        .expect("failed to run streamed parallel tasks");
    assert!(
        output.status.success(),
        "parallel streamed tasks must pass; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        rendered.contains("safeend??rewritten"),
        "prefixed child output must remain visible after sanitization; got:\n{rendered}"
    );
    for attacker_fragment in [
        "\u{1b}]52;c;AAAA",
        "\u{7}",
        "\u{8}",
        "\r",
        "\u{0090}",
        "\u{009c}",
        "hidden",
    ] {
        assert!(
            !rendered.contains(attacker_fragment),
            "prefixed child output retained attacker fragment {attacker_fragment:?}:\n{rendered}"
        );
    }
}

// ─── Workspace dispatch: --filter / --all / --affected ─────────────
//
// Seeds each member's package.json with a unique script that writes a
// sentinel file. The test then asserts which members ran the script
// based on dispatch selection. Sentinels are cleaner than parsing
// streamed task output across N members.

fn seed_workspace_with_unique_scripts(project: &TempProject) {
    for member in ["app", "core", "utils"] {
        let pkg_path = format!("packages/{member}/package.json");
        let pkg_content = project.read_file(&pkg_path);
        let mut pkg: serde_json::Value =
            serde_json::from_str(&pkg_content).expect("parse member package.json");
        pkg["scripts"] = serde_json::json!({
            "echo": format!("node -e \"require('fs').writeFileSync('ran-{member}.txt','ok')\""),
        });
        project.write_file(&pkg_path, &serde_json::to_string_pretty(&pkg).unwrap());
    }
}

fn member_ran(project: &TempProject, member: &str) -> bool {
    project.file_exists(&format!("packages/{member}/ran-{member}.txt"))
}

fn seed_workspace_with_upstream_build_tasks(project: &TempProject) {
    for member in ["app", "core", "utils"] {
        let pkg_path = format!("packages/{member}/package.json");
        let pkg_content = project.read_file(&pkg_path);
        let mut pkg: serde_json::Value =
            serde_json::from_str(&pkg_content).expect("parse member package.json");
        pkg["scripts"] = serde_json::json!({
            "build": format!("node -e \"require('fs').writeFileSync('ran-{member}.txt','ok')\""),
        });
        project.write_file(&pkg_path, &serde_json::to_string_pretty(&pkg).unwrap());
        project.write_file(
            &format!("packages/{member}/lpm.json"),
            r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
        );
    }
}

#[test]
fn run_filter_executes_upstream_task_dependencies_before_the_selected_member() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_upstream_build_tasks(&project);

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run a filtered task with upstream task dependencies");

    assert!(
        output.status.success(),
        "filtered upstream task graph must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    for member in ["utils", "core", "app"] {
        assert!(
            member_ran(&project, member),
            "{member} build must execute for app's ^build dependency"
        );
    }
}

#[test]
fn run_filter_expands_one_caret_task_through_the_full_workspace_dependency_chain() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["app", "core", "utils"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path))
                .expect("parse workspace package.json");
        package["scripts"] = serde_json::json!({
            "build": format!("node -e \"require('fs').writeFileSync('ran-{member}.txt','ok')\"")
        });
        project.write_file(
            &package_path,
            &serde_json::to_string_pretty(&package).unwrap(),
        );
    }
    project.write_file(
        "packages/app/lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    );

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    for member in ["utils", "core", "app"] {
        assert!(
            member_ran(&project, member),
            "{member} build must execute for the selected app's ^build dependency"
        );
    }
}

#[test]
fn run_filter_json_counts_selected_and_upstream_task_members() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_upstream_build_tasks(&project);

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app", "--json"])
        .output()
        .expect("run a filtered upstream task graph as JSON");

    assert!(
        output.status.success(),
        "filtered JSON task graph must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = support::assertions::parse_json_output(&output.stdout);
    assert_eq!(json["packages"], 3);
    assert_eq!(json["succeeded"], 3);
    let mut normalized = json;
    normalized["duration_ms"] = serde_json::json!(0);
    insta::assert_json_snapshot!(normalized, @r###"
    {
      "success": true,
      "packages": 3,
      "succeeded": 3,
      "duration_ms": 0
    }
    "###);
}

#[test]
fn run_filter_accepts_an_upstream_meta_task_that_only_has_upstream_dependencies() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["app", "utils"] {
        let pkg_path = format!("packages/{member}/package.json");
        let mut pkg: serde_json::Value =
            serde_json::from_str(&project.read_file(&pkg_path)).expect("parse member package.json");
        pkg["scripts"] = serde_json::json!({
            "build": format!("node -e \"require('fs').writeFileSync('ran-{member}.txt','ok')\""),
        });
        project.write_file(&pkg_path, &serde_json::to_string_pretty(&pkg).unwrap());
    }
    project.write_file(
        "packages/app/lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    );
    project.write_file(
        "packages/core/lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    );

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run an upstream caret-only meta-task");

    assert!(
        output.status.success(),
        "caret-only meta-task must succeed after its upstream task\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(member_ran(&project, "utils"), "upstream build did not run");
    assert!(member_ran(&project, "app"), "selected build did not run");
}

#[test]
fn run_filter_rejects_a_missing_upstream_workspace_task_before_execution() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let app_package_path = "packages/app/package.json";
    let mut app_package: serde_json::Value =
        serde_json::from_str(&project.read_file(app_package_path)).expect("parse app package.json");
    app_package["scripts"] = serde_json::json!({
        "build": "node -e \"require('fs').writeFileSync('app-ran.txt','yes')\"",
    });
    project.write_file(
        app_package_path,
        &serde_json::to_string_pretty(&app_package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    );

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run a missing upstream workspace task");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "missing upstream task was accepted\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("does not define task 'build'"),
        "missing upstream task diagnostic was unclear: {stderr}"
    );
    assert!(
        !project.file_exists("packages/app/app-ran.txt"),
        "selected task ran before its upstream graph was validated"
    );
}

#[test]
fn run_filter_rejects_a_workspace_task_cycle_before_execution() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_upstream_build_tasks(&project);
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": { "dependsOn": ["^build", "cycle"] },
                "cycle": { "dependsOn": ["build"] }
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run a cyclic workspace task graph");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "cyclic workspace task graph was accepted"
    );
    assert!(
        stderr.contains("circular dependency"),
        "cycle diagnostic was unclear: {stderr}"
    );
    for member in ["utils", "core", "app"] {
        assert!(
            !member_ran(&project, member),
            "{member} ran before the workspace task graph was validated"
        );
    }
}

#[test]
fn run_filter_rejects_malformed_upstream_task_dependencies_before_execution() {
    for malformed_dependency in ["^", "^^build"] {
        let project = TempProject::from_fixture("workspace-monorepo");
        let app_package_path = "packages/app/package.json";
        let mut app_package: serde_json::Value =
            serde_json::from_str(&project.read_file(app_package_path))
                .expect("parse app package.json");
        app_package["scripts"] = serde_json::json!({
            "build": "node -e \"require('fs').writeFileSync('app-ran.txt','yes')\"",
        });
        project.write_file(
            app_package_path,
            &serde_json::to_string_pretty(&app_package).unwrap(),
        );
        project.write_file(
            "packages/app/lpm.json",
            &serde_json::json!({
                "tasks": {
                    "build": { "dependsOn": [malformed_dependency] }
                }
            })
            .to_string(),
        );

        let output = lpm(&project)
            .args(["run", "build", "--filter", "@test/app"])
            .output()
            .expect("run a malformed upstream task dependency");
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            !output.status.success(),
            "malformed upstream dependency '{malformed_dependency}' was accepted"
        );
        assert!(
            stderr.contains("invalid upstream dependency"),
            "malformed upstream diagnostic was unclear: {stderr}"
        );
        assert!(
            !project.file_exists("packages/app/app-ran.txt"),
            "task ran before malformed upstream dependency was rejected"
        );
    }
}

#[test]
fn run_workspace_cache_invalidates_when_the_root_lockfile_changes() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node build.js" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["source.txt"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/source.txt", "stable");
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); const lock=fs.readFileSync('../../lpm.lock','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',lock); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file("lpm.lock", "root-resolution-v1\n");

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove cached workspace output");
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\n",
        "unchanged root contract did not restore the workspace task"
    );

    project.write_file("lpm.lock", "root-resolution-v2\n");
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove cached workspace output");
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "root-resolution-v2\n"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_revalidates_the_root_contract_before_a_later_cache_hit() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({
        "wait": "node wait.js",
        "build": "node build.js"
    });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/wait.js",
        "const fs=require('fs'); fs.writeFileSync('wait.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2);",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); const lock=fs.readFileSync('../../lpm.lock','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',lock); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file("lpm.lock", "root-resolution-v1\n");

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("packages/app/dist")).unwrap();

    let binary = support::lpm_binary();
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "wait", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start a blocked workspace run");
    wait_for_task_marker(
        &mut child,
        &project.path().join("packages/app/wait.marker"),
        "the independent predecessor",
    );
    project.write_file("lpm.lock", "root-resolution-v2\n");
    project.write_file("packages/app/release.marker", "release");
    let output = child.wait_with_output().expect("finish workspace run");

    assert!(
        output.status.success(),
        "workspace run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "root-resolution-v2\n"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_does_not_publish_with_a_stale_member_output_contract() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({
        "wait": "node wait.js",
        "build": "node build.js"
    });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["old/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/wait.js",
        "const fs=require('fs'); fs.writeFileSync('wait.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2);",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); fs.mkdirSync('old',{recursive:true}); fs.mkdirSync('new',{recursive:true}); fs.writeFileSync('old/value.txt','old'); fs.writeFileSync('new/value.txt','new'); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = support::lpm_binary();
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "wait", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start a blocked workspace run");
    wait_for_task_marker(
        &mut child,
        &project.path().join("packages/app/wait.marker"),
        "the stale member configuration",
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["old/**", "new/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/release.marker", "release");
    let first = child.wait_with_output().expect("finish workspace run");
    assert!(
        first.status.success(),
        "first workspace run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/app/old")).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/app/new")).unwrap();

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run with the updated output contract");
    assert!(
        second.status.success(),
        "second workspace run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(project.read_file("packages/app/old/value.txt"), "old");
    assert_eq!(project.read_file("packages/app/new/value.txt"), "new");
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_does_not_publish_output_under_a_changed_root_contract() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node build.js" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); fs.writeFileSync('read.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); const lock=fs.readFileSync('../../lpm.lock','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',lock); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file("lpm.lock", "root-resolution-v1\n");

    let binary = std::env::var_os("LPM_CACHE_RACE_TEST_BINARY")
        .map_or_else(support::lpm_binary, std::path::PathBuf::from);
    support::warm_binary(&binary);
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start the blocked workspace task");
    let marker = project.path().join("packages/app/read.marker");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            child
                .try_wait()
                .expect("inspect blocked workspace task")
                .is_none(),
            "workspace task exited before it read the root contract"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "workspace task did not read the root contract"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    project.write_file("lpm.lock", "root-resolution-v2\n");
    project.write_file("packages/app/release.marker", "release");
    let first = child
        .wait_with_output()
        .expect("finish the blocked workspace task");
    assert!(
        first.status.success(),
        "first workspace run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove the first output");
    project.write_file("lpm.lock", "root-resolution-v1\n");

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run the task with the changed root contract");
    assert!(
        second.status.success(),
        "second workspace run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "root-resolution-v1\n"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_does_not_publish_output_when_member_inputs_change_during_execution() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node build.js" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["source.txt", "build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/source.txt", "source-v1");
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); const source=fs.readFileSync('source.txt','utf8'); fs.writeFileSync('read.marker',source); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',source); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = std::env::var_os("LPM_CACHE_RACE_TEST_BINARY")
        .map_or_else(support::lpm_binary, std::path::PathBuf::from);
    support::warm_binary(&binary);
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start the blocked workspace task");
    let marker = project.path().join("packages/app/read.marker");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            child
                .try_wait()
                .expect("inspect blocked workspace task")
                .is_none(),
            "workspace task exited before it read the member input"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "workspace task did not read the member input"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    project.write_file("packages/app/source.txt", "source-v2");
    project.write_file("packages/app/release.marker", "release");
    let first = child
        .wait_with_output()
        .expect("finish the blocked workspace task");
    assert!(
        first.status.success(),
        "first workspace run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove the first output");

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run the task with the changed member input");
    assert!(
        second.status.success(),
        "second workspace run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "source-v2"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_does_not_publish_output_when_a_local_dependency_output_changes() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({
        "generate": "node generate.js",
        "build": "node build.js"
    });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "generate": {
                    "cache": true,
                    "inputs": ["source.txt", "generate.js"],
                    "outputs": ["generated/**"]
                },
                "build": {
                    "dependsOn": ["generate"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/source.txt", "source-v1");
    project.write_file(
        "packages/app/generate.js",
        "const fs=require('fs'); const value=fs.readFileSync('source.txt','utf8'); fs.mkdirSync('generated',{recursive:true}); fs.writeFileSync('generated/value.txt',value);",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); fs.writeFileSync('read.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); const value=fs.readFileSync('generated/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = support::lpm_binary();
    support::warm_binary(&binary);
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start the blocked dependent task");
    let marker = project.path().join("packages/app/read.marker");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            child
                .try_wait()
                .expect("inspect blocked dependent task")
                .is_none(),
            "dependent task exited before it signalled readiness"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "dependent task did not signal readiness"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    project.write_file("packages/app/generated/value.txt", "source-v2");
    project.write_file("packages/app/release.marker", "release");
    let first = child.wait_with_output().expect("finish the dependent task");
    assert!(
        first.status.success(),
        "first dependent run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove the first dependent output");

    let second = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run the dependent task after restoring its dependency");
    assert!(
        second.status.success(),
        "second dependent run failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "source-v1"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_rechecks_transitive_local_dependency_outputs_before_publication() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({
        "generate": "node generate.js",
        "build": "node build.js"
    });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "generate": {
                    "cache": true,
                    "inputs": ["source.txt", "generate.js"],
                    "outputs": ["generated/**"]
                },
                "meta": {"dependsOn": ["generate"]},
                "build": {
                    "dependsOn": ["meta"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/source.txt", "source-v1");
    project.write_file(
        "packages/app/generate.js",
        "const fs=require('fs'); const value=fs.readFileSync('source.txt','utf8'); fs.mkdirSync('generated',{recursive:true}); fs.writeFileSync('generated/value.txt',value);",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); fs.writeFileSync('read.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); const value=fs.readFileSync('generated/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = support::lpm_binary();
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build", "--filter", "@test/app"]);
    let mut child = command.spawn().expect("start the blocked dependent task");
    wait_for_task_marker(
        &mut child,
        &project.path().join("packages/app/read.marker"),
        "the transitive dependent task",
    );
    project.write_file("packages/app/generated/value.txt", "source-v2");
    project.write_file("packages/app/release.marker", "release");
    let first = child.wait_with_output().expect("finish the dependent task");
    assert!(
        first.status.success(),
        "first dependent run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/app/dist")).unwrap();

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("rerun the transitive dependent task");
    assert!(
        second.status.success(),
        "second dependent run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(
        project.read_file("packages/app/generated/value.txt"),
        "source-v1"
    );
    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "source-v1"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_rechecks_upstream_outputs_before_downstream_publication() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["utils", "core"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path))
                .expect("parse workspace package.json");
        package["scripts"] = serde_json::json!({"build": "node build.js"});
        project.write_file(
            &package_path,
            &serde_json::to_string_pretty(&package).unwrap(),
        );
        project.write_file(
            &format!("packages/{member}/lpm.json"),
            &serde_json::json!({
                "tasks": {
                    "build": {
                        "dependsOn": if member == "core" { serde_json::json!(["^build"]) } else { serde_json::json!([]) },
                        "cache": true,
                        "inputs": ["build.js", "source.txt"],
                        "outputs": ["dist/**"]
                    }
                }
            })
            .to_string(),
        );
        project.write_file(&format!("packages/{member}/source.txt"), "stable");
    }
    project.write_file(
        "packages/utils/build.js",
        "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','upstream-v1');",
    );
    project.write_file(
        "packages/core/build.js",
        "const fs=require('fs'); fs.writeFileSync('read.marker','ready'); const deadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); const value=fs.readFileSync('../utils/dist/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = support::lpm_binary();
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build", "--filter", "@test/core"]);
    let mut child = command.spawn().expect("start the blocked workspace task");
    wait_for_task_marker(
        &mut child,
        &project.path().join("packages/core/read.marker"),
        "the downstream workspace task",
    );
    project.write_file("packages/utils/dist/value.txt", "upstream-v2");
    project.write_file("packages/core/release.marker", "release");
    let first = child.wait_with_output().expect("finish workspace task");
    assert!(
        first.status.success(),
        "first workspace run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("packages/core/dist")).unwrap();

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build", "--filter", "@test/core"])
        .output()
        .expect("rerun the downstream workspace task");
    assert!(
        second.status.success(),
        "second workspace run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(
        project.read_file("packages/utils/dist/value.txt"),
        "upstream-v1"
    );
    assert_eq!(
        project.read_file("packages/core/dist/value.txt"),
        "upstream-v1"
    );
    assert_eq!(
        project.read_file("packages/core/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn task_cache_rejects_an_input_aba_change_during_execution() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-input-aba",
            "version": "1.0.0",
            "scripts": {"build": "node build.js"}
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["source.txt", "build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("source.txt", "source-a");
    project.write_file("coordinate.marker", "coordinate");
    project.write_file(
        "build.js",
        "const fs=require('fs'); let value; if(fs.existsSync('coordinate.marker')) { fs.writeFileSync('ready.marker','ready'); const changeDeadline=Date.now()+10000; while(fs.readFileSync('source.txt','utf8')!=='source-b'&&Date.now()<changeDeadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); value=fs.readFileSync('source.txt','utf8'); fs.writeFileSync('read.marker','read'); const releaseDeadline=Date.now()+10000; while(!fs.existsSync('release.marker')&&Date.now()<releaseDeadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10); if(!fs.existsSync('release.marker')) process.exit(2); } else { value=fs.readFileSync('source.txt','utf8'); } fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    let binary = support::lpm_binary();
    let mut command = lpm_spawnable_from_path(&project, &binary);
    command.args(["run", "build"]);
    let mut child = command.spawn().expect("start the ABA task");
    wait_for_task_marker(
        &mut child,
        &project.path().join("ready.marker"),
        "the pre-execution input snapshot",
    );
    project.write_file("source.txt", "source-b");
    wait_for_task_marker(
        &mut child,
        &project.path().join("read.marker"),
        "the transient input read",
    );
    project.write_file("source.txt", "source-a");
    project.write_file("release.marker", "release");
    let first = child.wait_with_output().expect("finish the ABA task");
    assert!(
        first.status.success(),
        "first ABA run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    std::fs::remove_file(project.path().join("coordinate.marker")).unwrap();

    let second = lpm_spawnable_from_path(&project, &binary)
        .args(["run", "build"])
        .output()
        .expect("rerun the ABA task");
    assert!(
        second.status.success(),
        "second ABA run failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(project.read_file("dist/value.txt"), "source-a");
    assert_eq!(project.read_file("executions.txt"), "run\nrun\n");
}

#[test]
fn run_workspace_single_task_uses_configured_cache() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node build.js" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["source.txt", "build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/source.txt", "stable");
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','built'); fs.appendFileSync('executions.txt','run\\n');",
    );

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove cached workspace output");
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    assert_eq!(project.read_file("packages/app/dist/value.txt"), "built");
    assert_eq!(project.read_file("packages/app/executions.txt"), "run\n");
}

#[test]
fn run_workspace_cache_invalidates_downstream_tasks_after_upstream_output_changes() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["utils", "core", "app"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path))
                .expect("parse workspace package.json");
        package["scripts"] = serde_json::json!({ "build": "node build.js" });
        project.write_file(
            &package_path,
            &serde_json::to_string_pretty(&package).unwrap(),
        );

        let depends_on = if member == "utils" {
            serde_json::json!([])
        } else {
            serde_json::json!(["^build"])
        };
        project.write_file(
            &format!("packages/{member}/lpm.json"),
            &serde_json::json!({
                "tasks": {
                    "build": {
                        "dependsOn": depends_on,
                        "cache": true,
                        "inputs": ["build.js", "source.txt"],
                        "outputs": ["dist/**"]
                    }
                }
            })
            .to_string(),
        );
        project.write_file(&format!("packages/{member}/source.txt"), "stable");
    }
    project.write_file(
        "packages/utils/build.js",
        "const fs=require('fs'); const value=fs.readFileSync('source.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file(
        "packages/core/build.js",
        "const fs=require('fs'); const value=fs.readFileSync('../utils/dist/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); const value=fs.readFileSync('../core/dist/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );
    project.write_file("packages/utils/source.txt", "upstream-v1");

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    for member in ["utils", "core", "app"] {
        std::fs::remove_dir_all(project.path().join(format!("packages/{member}/dist")))
            .expect("remove cached workspace output");
    }
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();
    for member in ["utils", "core", "app"] {
        assert_eq!(
            project.read_file(&format!("packages/{member}/executions.txt")),
            "run\n",
            "unchanged {member} task did not restore from cache"
        );
    }

    project.write_file("packages/utils/source.txt", "upstream-v2");
    for member in ["utils", "core", "app"] {
        std::fs::remove_dir_all(project.path().join(format!("packages/{member}/dist")))
            .expect("remove cached workspace output");
    }
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "upstream-v2"
    );
    for member in ["utils", "core", "app"] {
        assert_eq!(
            project.read_file(&format!("packages/{member}/executions.txt")),
            "run\nrun\n",
            "{member} cache key did not include the upstream task result"
        );
    }
}

#[test]
fn run_workspace_does_not_cache_dependents_of_non_cacheable_upstream_tasks() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["utils", "core"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path))
                .expect("parse workspace package.json");
        package["scripts"] = serde_json::json!({ "build": "node build.js" });
        project.write_file(
            &package_path,
            &serde_json::to_string_pretty(&package).unwrap(),
        );
    }
    project.write_file(
        "packages/utils/lpm.json",
        r#"{"tasks":{"build":{"cache":false,"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "packages/core/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/utils/build.js",
        "const fs=require('fs'); const count=fs.existsSync('run-count.txt')?Number(fs.readFileSync('run-count.txt','utf8'))+1:1; fs.writeFileSync('run-count.txt',String(count)); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',String(count));",
    );
    project.write_file(
        "packages/core/build.js",
        "const fs=require('fs'); const value=fs.readFileSync('../utils/dist/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    lpm(&project)
        .args(["run", "build", "--filter", "@test/core"])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("packages/core/dist"))
        .expect("remove downstream output");
    lpm(&project)
        .args(["run", "build", "--filter", "@test/core"])
        .assert()
        .success();

    assert_eq!(project.read_file("packages/utils/dist/value.txt"), "2");
    assert_eq!(project.read_file("packages/core/dist/value.txt"), "2");
    assert_eq!(
        project.read_file("packages/core/executions.txt"),
        "run\nrun\n"
    );
}

#[test]
fn run_workspace_does_not_restore_when_package_script_dependency_has_no_cache_contract() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({
        "generate": "node generate.js",
        "build": "node build.js"
    });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["generate"],
                    "cache": true,
                    "inputs": ["build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/app/schema.txt", "schema-v1");
    project.write_file(
        "packages/app/generate.js",
        "const fs=require('fs'); const value=fs.readFileSync('schema.txt','utf8'); fs.mkdirSync('generated',{recursive:true}); fs.writeFileSync('generated/value.txt',value);",
    );
    project.write_file(
        "packages/app/build.js",
        "const fs=require('fs'); const value=fs.readFileSync('generated/value.txt','utf8'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt',value); fs.appendFileSync('executions.txt','run\\n');",
    );

    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    project.write_file("packages/app/schema.txt", "schema-v2");
    std::fs::remove_dir_all(project.path().join("packages/app/generated"))
        .expect("remove generated input");
    std::fs::remove_dir_all(project.path().join("packages/app/dist"))
        .expect("remove cached output");
    lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("packages/app/dist/value.txt"),
        "schema-v2"
    );
    assert_eq!(
        project.read_file("packages/app/executions.txt"),
        "run\nrun\n"
    );
}

#[cfg(unix)]
#[test]
fn run_workspace_rejects_cache_input_symlinks_that_escape_the_member() {
    use std::os::unix::fs::symlink;

    let project = TempProject::from_fixture("workspace-monorepo");
    let package_path = "packages/app/package.json";
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file(package_path)).expect("parse app package.json");
    package["scripts"] = serde_json::json!({ "build": "node build.js" });
    project.write_file(
        package_path,
        &serde_json::to_string_pretty(&package).unwrap(),
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/**"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/build.js",
        "require('fs').writeFileSync('task-started.txt','yes');",
    );
    std::fs::create_dir(project.path().join("packages/app/src")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("value.txt"), "outside").unwrap();
    symlink(
        outside.path().join("value.txt"),
        project.path().join("packages/app/src/escape"),
    )
    .unwrap();

    let output = lpm(&project)
        .args(["run", "build", "--filter", "@test/app"])
        .output()
        .expect("run a workspace task with an external cache input");

    assert!(
        !output.status.success(),
        "external cache input was accepted"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("outside project"),
        "external cache input diagnostic was unclear: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project.file_exists("packages/app/task-started.txt"),
        "workspace task ran after cache-key validation failed"
    );
}

#[test]
fn run_filter_executes_only_matched_members() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    let output = lpm(&project)
        .args(["run", "echo", "--filter", "@test/utils"])
        .output()
        .expect("failed to run lpm run --filter");

    assert!(
        output.status.success(),
        "run --filter must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        member_ran(&project, "utils"),
        "utils must have executed echo"
    );
    assert!(
        !member_ran(&project, "core"),
        "core must NOT have executed echo (not in filter)"
    );
    assert!(
        !member_ran(&project, "app"),
        "app must NOT have executed echo (not in filter)"
    );
}

fn seed_workspace_with_failing_leaf_script(project: &TempProject) {
    for member in ["app", "core", "utils"] {
        let pkg_path = format!("packages/{member}/package.json");
        let pkg_content = project.read_file(&pkg_path);
        let mut pkg: serde_json::Value =
            serde_json::from_str(&pkg_content).expect("parse member package.json");

        let command = if member == "utils" {
            format!(
                "node -e \"require('fs').writeFileSync('ran-{member}.txt','failed'); process.exit(1)\""
            )
        } else {
            format!("node -e \"require('fs').writeFileSync('ran-{member}.txt','ok')\"")
        };

        pkg["scripts"] = serde_json::json!({
            "check": command,
        });
        project.write_file(&pkg_path, &serde_json::to_string_pretty(&pkg).unwrap());
    }
}

#[test]
fn run_filter_bails_after_first_failed_workspace_member_by_default() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_failing_leaf_script(&project);

    let output = lpm(&project)
        .args(["run", "check", "--filter", "@test/*"])
        .output()
        .expect("failed to run lpm run --filter");

    assert!(
        !output.status.success(),
        "filtered workspace run must fail when a selected member script fails"
    );
    assert!(
        member_ran(&project, "utils"),
        "utils must run before the filtered batch bails"
    );
    assert!(
        !member_ran(&project, "core"),
        "core must not run after an earlier selected package fails by default"
    );
    assert!(
        !member_ran(&project, "app"),
        "app must not run after an earlier selected package fails by default"
    );
}

#[test]
fn run_no_bail_skips_workspace_caret_dependents_after_an_upstream_task_fails() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_failing_leaf_script(&project);
    for member in ["app", "core", "utils"] {
        project.write_file(
            &format!("packages/{member}/lpm.json"),
            r#"{"tasks":{"check":{"dependsOn":["^check"]}}}"#,
        );
    }

    let output = lpm(&project)
        .args(["run", "check", "--all", "--no-bail"])
        .output()
        .expect("run a failing workspace graph with no-bail");

    assert!(
        !output.status.success(),
        "workspace run must report the failed dependency"
    );
    assert!(
        member_ran(&project, "utils"),
        "the failing dependency did not run"
    );
    assert!(
        !member_ran(&project, "core"),
        "core ran even though its utils dependency failed"
    );
    assert!(
        !member_ran(&project, "app"),
        "app ran even though its transitive dependency failed"
    );
}

#[test]
fn run_no_bail_runs_workspace_tasks_whose_caret_dependencies_succeeded() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["app", "core", "utils"] {
        let package_path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&package_path))
                .expect("parse workspace package.json");
        let lint_command = if member == "utils" {
            "node -e \"process.exit(1)\"".to_string()
        } else {
            format!("node -e \"require('fs').writeFileSync('ran-lint-{member}.txt','ok')\"")
        };
        package["scripts"] = serde_json::json!({
            "build": format!("node -e \"require('fs').writeFileSync('ran-build-{member}.txt','ok')\""),
            "lint": lint_command
        });
        project.write_file(
            &package_path,
            &serde_json::to_string_pretty(&package).unwrap(),
        );
        project.write_file(
            &format!("packages/{member}/lpm.json"),
            r#"{
                "tasks": {
                    "build": { "dependsOn": ["^build"] },
                    "lint": { "dependsOn": ["^lint"] }
                }
            }"#,
        );
    }

    let output = lpm(&project)
        .args(["run", "build", "lint", "--filter", "@test/app", "--no-bail"])
        .output()
        .expect("run independent caret task chains with no-bail");

    assert!(!output.status.success(), "the failed lint task was ignored");
    for member in ["utils", "core", "app"] {
        assert!(
            project.file_exists(&format!("packages/{member}/ran-build-{member}.txt")),
            "{member} build was skipped because an unrelated lint task failed"
        );
    }
    for member in ["core", "app"] {
        assert!(
            !project.file_exists(&format!("packages/{member}/ran-lint-{member}.txt")),
            "{member} lint ran after its caret dependency failed"
        );
    }
}

#[test]
fn run_all_executes_in_every_member() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    let output = lpm(&project)
        .args(["run", "echo", "--all"])
        .output()
        .expect("failed to run lpm run --all");

    assert!(
        output.status.success(),
        "run --all must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    for member in ["app", "core", "utils"] {
        assert!(
            member_ran(&project, member),
            "{member} must have executed echo under --all"
        );
    }
}

#[test]
fn run_affected_with_no_changes_executes_in_zero_members() {
    use std::process::Command;
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    // Seed a clean git history so --affected vs HEAD diff is empty.
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(project.path())
        .status()
        .expect("git init failed");
    Command::new("git")
        .args(["add", "-A"])
        .current_dir(project.path())
        .status()
        .expect("git add failed");
    Command::new("git")
        .args([
            "-c",
            "user.email=t@t.t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .current_dir(project.path())
        .status()
        .expect("git commit failed");

    let output = lpm(&project)
        .args(["run", "echo", "--affected", "--base", "HEAD"])
        .output()
        .expect("failed to run lpm run --affected");

    assert!(
        output.status.success(),
        "run --affected with no diff must exit 0"
    );

    for member in ["app", "core", "utils"] {
        assert!(
            !member_ran(&project, member),
            "{member} must NOT execute when nothing changed since HEAD"
        );
    }
}

#[test]
fn run_filter_typo_without_fail_flag_exits_zero() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    let output = lpm(&project)
        .args(["run", "echo", "--filter", "this-does-not-exist"])
        .output()
        .expect("failed to run lpm run --filter");

    assert!(
        output.status.success(),
        "empty-match without --fail-if-no-match must exit 0\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    for member in ["app", "core", "utils"] {
        assert!(
            !member_ran(&project, member),
            "{member} must NOT execute on empty-match filter"
        );
    }
}

#[test]
fn run_filter_typo_json_outputs_zero_package_summary() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    let output = lpm(&project)
        .args(["run", "echo", "--filter", "this-does-not-exist", "--json"])
        .output()
        .expect("failed to run lpm run --filter --json");

    assert!(
        output.status.success(),
        "empty-match JSON run must exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = support::assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["packages"], 0);
    assert_eq!(json["succeeded"], 0);
}

#[test]
fn run_filter_typo_with_fail_flag_exits_nonzero() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_unique_scripts(&project);

    let output = lpm(&project)
        .args([
            "run",
            "echo",
            "--filter",
            "this-does-not-exist",
            "--fail-if-no-match",
        ])
        .output()
        .expect("failed to run lpm run --filter --fail-if-no-match");

    assert!(
        !output.status.success(),
        "empty-match with --fail-if-no-match must exit non-zero"
    );
}

#[tokio::test]
async fn run_remote_cache_explains_access_states_without_failing_local_tasks() {
    assert_remote_cache_access_messages(false).await;
}

#[tokio::test]
async fn run_remote_cache_upload_explains_access_states_without_failing_local_tasks() {
    assert_remote_cache_access_messages(true).await;
}

async fn assert_remote_cache_access_messages(upload_only: bool) {
    for (status, body, message) in [
        (
            403,
            serde_json::json!({ "status": "paused" }),
            "remote cache is paused",
        ),
        (
            403,
            serde_json::json!({ "status": "disabled" }),
            "remote cache is disabled",
        ),
        (
            402,
            serde_json::json!({ "code": "ORG_BILLING_LAPSED", "status": "paused" }),
            "organization billing requires attention",
        ),
        (
            403,
            serde_json::json!({ "error": "permission denied" }),
            "remote cache authorization failed",
        ),
        (
            403,
            serde_json::json!({ "status": "paused\u{1b}[31m", "error": "unsafe-server-text" }),
            "remote cache authorization failed",
        ),
    ] {
        let registry = MockRegistry::start().await;
        if upload_only {
            Mock::given(method("GET"))
                .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
                .respond_with(ResponseTemplate::new(404))
                .mount(registry.server())
                .await;
        }
        Mock::given(method(if upload_only { "PUT" } else { "GET" }))
            .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(registry.server())
            .await;
        let project = remote_cache_project(registry.server(), "");
        let output = run_build_with_remote_token(&project);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(message), "expected {message}: {stderr}");
        assert!(!stderr.contains("unsafe-server-text"));
        if status == 402 || message.contains("paused") || message.contains("disabled") {
            assert!(!stderr.contains("authorization failed"), "{stderr}");
            assert!(!stderr.contains("was not authorized"), "{stderr}");
        }
        assert_eq!(project.read_file("dist/value.txt"), "remote-hit");
    }
}

#[test]
fn inherited_schema_values_keep_their_cache_env_selection() {
    let project = TempProject::empty(r#"{"name":"schema-cache-env","version":"1.0.0"}"#);
    project.write_file("lpm.json",r#"{"tasks":{"build":{"command":"node build.js","cache":true,"outputs":["dist/**"],"cacheEnv":[]}},"envSchema":{"vars":{"APPLICATION_PORT":{"format":"port"}}}}"#);
    project.write_file("build.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/result.txt','output');fs.appendFileSync('runs.txt','run\\n');");
    project.write_file(".gitignore", "runs.txt\n");
    for port in ["4000", "5000"] {
        let output = lpm(&project)
            .env("APPLICATION_PORT", port)
            .args(["run", "build"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        project.read_file("runs.txt").lines().count(),
        1,
        "excluded inherited schema value invalidated task cache"
    );
}

struct TaskWatcher {
    child: std::process::Child,
    diagnostics: std::path::PathBuf,
}

impl TaskWatcher {
    fn start(project: &TempProject, task: &str, flags: &[&str]) -> Self {
        Self::start_command(project, &["run", task, "--watch"], flags)
    }

    fn start_command(project: &TempProject, args: &[&str], flags: &[&str]) -> Self {
        project.write_file(".lpm/watch.log", "");
        let diagnostics = project.path().join(".lpm/watch.log");
        let mut command = lpm_spawnable(project);
        command.args(args).args(flags);
        command.stdout(std::process::Stdio::null());
        command.stderr(std::fs::File::create(&diagnostics).unwrap());
        Self {
            child: command.spawn().unwrap(),
            diagnostics,
        }
    }

    #[track_caller]
    fn wait_until(&mut self, ready: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready() {
            assert!(
                self.child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
                "watch did not complete the expected cycle: {}",
                std::fs::read_to_string(&self.diagnostics).unwrap_or_default()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

impl Drop for TaskWatcher {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = lpm_runner::ports::terminate_child_process_tree(&mut self.child);
        }
    }
}

#[test]
fn watch_runs_meta_task_dependencies_hooks_and_overrides_on_each_cycle() {
    let project = TempProject::empty(
        r#"{"name":"watch-graph","version":"1.0.0","scripts":{"preprepare":"node record.js pre","prepare":"node record.js prepare","postprepare":"node record.js post","prebuild":"node record.js wrong-hook","build":"node record.js wrong-command"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"build":{"command":"node record.js build","dependsOn":["prepare"],"inputs":["src/**"]},"verify":{"dependsOn":["build"]}}}"#);
    project.write_file(
        "record.js",
        "const fs=require('fs');fs.appendFileSync('.lpm/events.txt',fs.readFileSync('src/input.txt','utf8')+':'+process.argv[2]+'\\n');",
    );
    project.write_file_and_sync("src/input.txt", "first");
    let events = project.path().join(".lpm/events.txt");
    let records = || std::fs::read_to_string(&events).unwrap_or_default();
    let mut watcher = TaskWatcher::start(&project, "verify", &[]);
    watcher.wait_until(|| records().contains("first:build\n"));
    project.write_file_and_sync("src/input.txt", "second");
    watcher.wait_until(|| records().contains("second:build\n"));
    let stages = ["pre", "prepare", "post", "build"];
    for (index, record) in records().lines().enumerate() {
        assert_eq!(
            record.split_once(':').unwrap().1,
            stages[index % stages.len()]
        );
    }
}

#[test]
fn watch_rebuilds_declared_outputs_from_changed_inputs() {
    let project = TempProject::empty(
        r#"{"name":"watch-output","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file_and_sync(
        "lpm.json",
        r#"{"tasks":{"build":{"inputs":["**/*.txt"],"outputs":["generated/**"]}}}"#,
    );
    project.write_file_and_sync("src/input.txt", "first");
    project.write_file_and_sync("build.js", "const fs=require('fs');fs.mkdirSync('generated',{recursive:true});fs.writeFileSync('generated/result.txt',fs.readFileSync('src/input.txt'));");
    let result =
        || std::fs::read_to_string(project.path().join("generated/result.txt")).unwrap_or_default();
    let mut watcher = TaskWatcher::start(&project, "build", &[]);
    watcher.wait_until(|| result() == "first");
    project.write_file_and_sync("src/input.txt", "watch-ready");
    watcher.wait_until(|| result() == "watch-ready");
    project.write_file_and_sync("generated/result.txt", "external output edit");
    project.write_file_and_sync("src/input.txt", "second");
    watcher.wait_until(|| result() == "second");
}

#[test]
fn watch_with_json_is_a_usage_error_exiting_two_before_runtime_checks_or_child_execution() {
    let project = TempProject::empty(
        r#"{"name":"watch-json","version":"1.0.0","engines":{"node":">=999.0.0"},"scripts":{"build":"node build.js"}}"#,
    );
    project.write_file("build.js", "require('fs').writeFileSync('ran.txt','yes');");
    let output = lpm(&project)
        .args(["run", "build", "--watch", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!project.file_exists("ran.txt"));
    let actual: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(actual, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "usage",
      "kind": "argument_conflict",
      "error": "--watch cannot be combined with --json; run without --watch for one JSON result",
      "hint": "Run `lpm run --help` for command usage."
    }
    "#);
}

#[test]
fn stream_prefixes_single_tasks_sequential_tasks_and_single_task_levels() {
    for flags in [vec![], vec!["--parallel"]] {
        for graph in [false, true] {
            let project = TempProject::empty(
                r#"{"name":"stream-tasks","version":"1.0.0","scripts":{"first":"node first.js","second":"node second.js"}}"#,
            );
            project.write_file("first.js", "console.log('FIRST_MARKER');");
            project.write_file("second.js", "console.log('SECOND_MARKER');");
            if graph {
                project.write_file(
                    "lpm.json",
                    r#"{"tasks":{"second":{"dependsOn":["first"]}}}"#,
                );
            }
            let output = lpm(&project)
                .args(["run", "second", "--stream", "--no-cache"])
                .args(&flags)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let rendered = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                rendered.contains("[second] SECOND_MARKER"),
                "flags={flags:?}, graph={graph}: {rendered}"
            );
            if graph {
                assert!(rendered.contains("[first] FIRST_MARKER"), "{rendered}");
            }
        }
    }
}

#[test]
fn parallel_bail_does_not_start_a_waiting_task_after_a_failure() {
    let project = TempProject::empty(
        r#"{"name":"parallel-bail","version":"1.0.0","scripts":{"bad":"node wait.js bad slow --fail","slow":"node wait.js slow bad.failed","late":"node wait.js late"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"late":{"dependsOn":["slow"]}}}"#);
    // `slow` outlasts the failure of `bad`, so `late` becomes ready after it.
    project.write_file(
        "wait.js",
        "const fs=require('fs');const [name,other,fail]=process.argv.slice(2);fs.mkdirSync('.lpm/started',{recursive:true});fs.writeFileSync('.lpm/started/'+name,'');const end=()=>{if(fail){fs.writeFileSync('.lpm/started/bad.failed','');process.exit(1)}else if(other)setTimeout(()=>{},500)};const poll=()=>!other||fs.existsSync('.lpm/started/'+other)?end():setTimeout(poll,20);poll();",
    );

    let output = lpm(&project)
        .args(["run", "bad", "late", "--parallel", "--json", "--no-cache"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(
        !project.file_exists(".lpm/started/late"),
        "a task became ready after the failure and still ran"
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["failed"], 1);
    assert_eq!(result["skipped"], 1);
}

#[test]
fn watch_reloads_task_commands_and_inputs_after_configuration_changes() {
    let project = TempProject::empty(r#"{"name":"watch-reconfigure","version":"1.0.0"}"#);
    project.write_file_and_sync(
        "lpm.json",
        r#"{"tasks":{"build":{"command":"node record.js old","inputs":["old/**"]}}}"#,
    );
    project.write_file_and_sync(
        "record.js",
        "const fs=require('fs');const scope=process.argv[2];fs.writeFileSync('.lpm/result.txt',scope+':'+fs.readFileSync(scope+'/input.txt','utf8'));",
    );
    project.write_file_and_sync("old/input.txt", "first");
    project.write_file_and_sync("new/input.txt", "first");
    let result =
        || std::fs::read_to_string(project.path().join(".lpm/result.txt")).unwrap_or_default();
    let mut watcher = TaskWatcher::start(&project, "build", &[]);
    watcher.wait_until(|| result() == "old:first");
    project.write_file_and_sync("old/input.txt", "watch-ready");
    watcher.wait_until(|| result() == "old:watch-ready");
    project.write_file_and_sync("lpm.json", r#"{"tasks":{"build":{"command":"node record.js new","inputs":["new/**"],"outputs":["new/generated/**"]}}}"#);
    watcher.wait_until(|| result() == "new:first");
    project.write_file_and_sync("new/generated/output.txt", "ignored");
    project.write_file_and_sync("old/input.txt", "ignored");
    project.write_file_and_sync("new/input.txt", "changed");
    watcher.wait_until(|| result() == "new:changed");
}

#[test]
fn watch_finishes_current_task_before_running_changed_input() {
    let project = TempProject::empty(
        r#"{"name":"watch-finite","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"build":{"inputs":["src/**"]}}}"#);
    project.write_file_and_sync("src/input.txt", "first");
    project.write_file("build.js", r#"
const fs=require('fs');
const first=!fs.existsSync('.lpm/started');
const input=fs.readFileSync('src/input.txt','utf8');
fs.appendFileSync('.lpm/started','run\n');
if(first) {
  const timer=setInterval(()=>{
    if(fs.existsSync('.lpm/release')) {clearInterval(timer);fs.appendFileSync('.lpm/completed',input+'\n');}
  },20);
} else fs.appendFileSync('.lpm/completed',input+'\n');
"#);
    let started = project.path().join(".lpm/started");
    let completed = project.path().join(".lpm/completed");
    let mut watcher = TaskWatcher::start(&project, "build", &[]);
    watcher.wait_until(|| started.exists());
    for value in 0..20 {
        project.write_file_and_sync("src/input.txt", &value.to_string());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        std::fs::read_to_string(&started).unwrap(),
        "run\n",
        "watch overlapped a running task"
    );
    project.write_file(".lpm/release", "yes");
    watcher.wait_until(|| {
        std::fs::read_to_string(&completed).is_ok_and(|s| s.lines().any(|line| line == "19"))
    });
    assert!(
        std::fs::read_to_string(&completed)
            .unwrap()
            .starts_with("first\n")
    );
}

#[test]
fn watch_recovers_after_a_failed_prerequisite_without_running_its_dependent() {
    let project = TempProject::empty(
        r#"{"name":"watch-recovery","version":"1.0.0","scripts":{"check":"node check.js","build":"node build.js"}}"#,
    );
    project.write_file_and_sync("lpm.json", r#"{"tasks":{"check":{"inputs":["src/**"]},"build":{"dependsOn":["check"],"inputs":["src/**"]}}}"#);
    project.write_file_and_sync("src/state.txt", "fail");
    project.write_file_and_sync("check.js", "const fs=require('fs');fs.appendFileSync('.lpm/checked','yes\\n');if(fs.readFileSync('src/state.txt','utf8')==='fail')process.exit(1);");
    project.write_file_and_sync(
        "build.js",
        "require('fs').writeFileSync('.lpm/built','yes');",
    );
    let mut watcher =
        TaskWatcher::start(&project, "build", &["--parallel", "--no-bail", "--stream"]);
    watcher.wait_until(|| project.file_exists(".lpm/checked"));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        !project.file_exists(".lpm/built"),
        "dependent ran after its prerequisite failed"
    );
    project.write_file_and_sync("src/state.txt", "pass");
    watcher.wait_until(|| project.file_exists(".lpm/built"));
}

#[test]
fn stream_prefixes_cached_output_and_respects_disabled_color() {
    let project = TempProject::empty(
        r#"{"name":"stream-cache","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js"],"outputs":["dist/**"]}}}"#);
    project.write_file("build.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/result.txt','ok');console.log('CACHE_STDOUT');console.error('CACHE_STDERR');");
    for cached in [false, true] {
        let output = lpm(&project)
            .args(["run", "build", "--stream", "--color=never"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(rendered.contains("cached"), cached, "{rendered}");
        assert!(rendered.contains("[build] CACHE_STDOUT"), "{rendered:?}");
        assert!(rendered.contains("[build] CACHE_STDERR"), "{rendered:?}");
        assert!(
            !rendered.contains('\x1b'),
            "disabled color emitted escapes: {rendered:?}"
        );
    }
}

#[test]
fn shared_upstream_tasks_keep_each_dependent_task_blocked_after_failure() {
    let project = TempProject::from_fixture("workspace-monorepo");
    for member in ["app", "core", "utils"] {
        let path = format!("packages/{member}/package.json");
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(&path)).unwrap();
        package["scripts"] =
            serde_json::json!({"compile": if member == "utils" {"exit 1"} else {"exit 0"}});
        project.write_file(&path, &serde_json::to_string(&package).unwrap());
    }
    project.write_file("packages/app/lpm.json", r#"{"tasks":{"build":{"command":"echo wrong > build.txt","dependsOn":["^compile"]},"deploy":{"command":"echo wrong > deploy.txt","dependsOn":["^compile"]}}}"#);
    let output = lpm(&project)
        .args([
            "run",
            "build",
            "deploy",
            "--filter",
            "@test/app",
            "--no-bail",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    for name in ["build", "deploy"] {
        assert!(
            !project.file_exists(&format!("packages/app/{name}.txt")),
            "{name} lost its shared failed prerequisite"
        );
    }
}

#[test]
fn run_rejects_a_missing_environment_ancestor_before_spawning() {
    let project = TempProject::empty(r#"{"name":"env-chain","scripts":{"show":"node show.js"}}"#);
    project.write_file(
        "lpm.json",
        r#"{"environments":{"production":{"extends":"missing"}}}"#,
    );
    project.write_file(
        "show.js",
        "require('fs').writeFileSync('spawned.txt', 'yes');",
    );
    let output = lpm(&project)
        .args(["run", "show", "--env", "production"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "broken inheritance was accepted: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("environment 'missing' not found"),
        "{output:?}"
    );
    assert!(!project.file_exists("spawned.txt"));
}

#[test]
fn run_uses_dotenv_fallback_for_an_undeclared_environment() {
    let project =
        TempProject::empty(r#"{"name":"env-fallback","scripts":{"show":"node show.js"}}"#);
    project.write_file("lpm.json", r#"{"environments":{"base":".env"}}"#);
    project.write_file(".env.preview", "REFERENCE_ENV_FALLBACK=preview-value");
    project.write_file(
        "show.js",
        "console.log(process.env.REFERENCE_ENV_FALLBACK);",
    );
    let output = lpm(&project)
        .args(["run", "show", "--env", "preview"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("preview-value"),
        "{output:?}"
    );
}

#[test]
fn run_resolves_a_long_environment_chain_without_stack_overflow() {
    let project =
        TempProject::empty(r#"{"name":"long-env-chain","scripts":{"show":"node show.js"}}"#);
    let mut environments = serde_json::Map::new();
    environments.insert("e0".to_owned(), serde_json::json!(".env.base"));
    for i in 1..100000 {
        environments.insert(
            format!("e{i}"),
            serde_json::json!({"extends":format!("e{}", i-1)}),
        );
    }
    environments.insert(
        "production".to_owned(),
        serde_json::json!({"extends":"e99999", "file":".env.production"}),
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({"environments":environments}).to_string(),
    );
    project.write_file(
        ".env.base",
        "REFERENCE_CHAIN_BASE=base\nREFERENCE_CHAIN_OVERRIDE=base",
    );
    project.write_file(".env.production", "REFERENCE_CHAIN_OVERRIDE=production");
    project.write_file(
        "show.js",
        "console.log(process.env.REFERENCE_CHAIN_BASE, process.env.REFERENCE_CHAIN_OVERRIDE);",
    );
    let output = lpm(&project)
        .args(["run", "show", "--env", "production"])
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("base production"),
        "{output:?}"
    );
}

#[test]
fn run_reads_tasks_and_environment_policy_from_bom_prefixed_lpm_json() {
    let project = TempProject::empty(r#"{"name":"bom-project","scripts":{"show":"node show.js"}}"#);
    project.write_file("lpm.json", "\u{feff}{\"tasks\":{\"show\":{\"env\":\"production\"}},\"environments\":{\"production\":\".env.production\"},\"envSchema\":{\"vars\":{\"BOM_PROJECT_VALUE\":{\"required\":true}}}}");
    project.write_file(".env.production", "BOM_PROJECT_VALUE=from-bom-config");
    project.write_file("show.js", "console.log(process.env.BOM_PROJECT_VALUE);");
    let output = lpm(&project).args(["run", "show"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("from-bom-config"),
        "{output:?}"
    );
}

#[test]
fn two_hundred_fifty_six_failed_tasks_never_report_process_success() {
    let scripts = (0..256)
        .map(|index| (format!("fail-{index}"), serde_json::json!("exit 1")))
        .collect::<serde_json::Map<_, _>>();
    let names: Vec<_> = scripts.keys().cloned().collect();
    let project = TempProject::empty(
        &serde_json::json!({"name":"aggregate-failures","scripts":scripts}).to_string(),
    );
    let output = lpm(&project)
        .args(["run", "--json", "--no-bail", "--no-cache"])
        .args(&names)
        .output()
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["failed"], 256);
    assert_eq!(
        output.status.code(),
        Some(255),
        "256 failures must not wrap to success"
    );
}

#[cfg(unix)]
#[test]
fn scripts_inherit_a_raised_open_file_limit_when_lpm_starts_with_256() {
    use std::os::unix::process::CommandExt;

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit initializes this valid out pointer on success.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_max <= 256 {
        return;
    }

    let project = TempProject::empty(
        r#"{"name":"open-file-limit","version":"1.0.0","scripts":{"limit":"ulimit -n"}}"#,
    );
    let mut command = lpm_spawnable(&project);
    command.args(["run", "limit"]);
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            let mut current = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) == 0 {
                let low = libc::rlimit {
                    rlim_cur: 256,
                    rlim_max: current.rlim_max,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &low) == 0 {
                    return Ok(());
                }
            }
            Err(std::io::Error::last_os_error())
        });
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let seen = stdout
        .lines()
        .rev()
        .find_map(|line| match line.trim() {
            "unlimited" => Some(u64::MAX),
            value => value.parse::<u64>().ok(),
        })
        .unwrap_or_else(|| panic!("no limit printed: {stdout}"));
    assert!(seen > 256, "the script saw a soft limit of {seen}");
}

#[test]
fn watch_reloads_canonical_scoped_defaults_after_schema_changes() {
    let project =
        TempProject::empty(r#"{"name":"watch-scoped-env","scripts":{"build":"node record.cjs"}}"#);
    project.write_file("record.cjs","require('node:fs').writeFileSync('.lpm/value',process.env.WATCH_SCOPED_VALUE || 'missing');");
    let config = |value: &str| {
        serde_json::json!({"env":{"release":".env.production"},"tasks":{"build":{"env":"release","inputs":["src/**"]}},"envSchema":{"vars":{"WATCH_SCOPED_VALUE":{"requiredIn":[{"environment":["production"],"stage":["build"]}],"defaultsIn":[{"when":{"environment":["production"],"stage":["build"]},"value":value}]}}}}).to_string()
    };
    project.write_file_and_sync("lpm.json", &config("first"));
    project.write_file(".env.production", "");
    project.write_file("src/input", "fixture");
    let mut watcher = TaskWatcher::start(&project, "build", &["--no-cache"]);
    let value = || std::fs::read_to_string(project.path().join(".lpm/value")).unwrap_or_default();
    watcher.wait_until(|| value() == "first");
    project.write_file_and_sync("lpm.json", &config("second"));
    watcher.wait_until(|| value() == "second");
}

#[cfg(unix)]
#[test]
fn task_cache_ignores_unselected_path_tails_with_unchanged_executables() {
    for (selected, declared) in [(false, false), (false, true), (true, false)] {
        let project =
            TempProject::empty(r#"{"name":"cache-path-tail","scripts":{"build":"node build.js"}}"#);
        project.write_file("lpm.json", &serde_json::json!({"tasks":{"build":{"cache":true,"cacheEnv":if selected {vec!["PATH"]} else {vec![]},"inputs":["build.js"],"outputs":["dist/**"]}},"envSchema":if declared {serde_json::json!({"vars":{"PATH":{}}})} else {serde_json::json!(null)}}).to_string());
        project.write_file("build.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out','ok');fs.appendFileSync('executions','run\\n');");
        let original = std::env::var("PATH").unwrap();
        for tail in ["empty-a", "empty-b"] {
            let path = format!("{original}:{}", project.path().join(tail).display());
            lpm(&project)
                .env("PATH", path)
                .args(["run", "build"])
                .assert()
                .success();
        }
        assert_eq!(
            project.read_file("executions"),
            if selected { "run\nrun\n" } else { "run\n" }
        );
    }
}

#[cfg(unix)]
#[test]
fn task_cache_invalidates_when_a_node_launcher_selects_a_different_helper() {
    use std::os::unix::fs::PermissionsExt;
    let project =
        TempProject::empty(r#"{"name":"launcher-cache","scripts":{"build":"node build.js"}}"#);
    project.write_file("lpm.json", r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js"],"outputs":["dist/**"]}}}"#);
    project.write_file("build.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out',process.env.HELPER_MARKER);fs.appendFileSync('executions','run\\n');");
    project.write_file(
        "node_modules/.bin/node",
        "#!/bin/sh\nexec helper-node \"$@\"\n",
    );
    let real_node = std::process::Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .unwrap();
    let real_node = String::from_utf8(real_node.stdout).unwrap();
    for helper in ["a", "b"] {
        project.write_file(
            &format!("{helper}/helper-node"),
            &format!(
                "#!/bin/sh\nexport HELPER_MARKER={helper}\nexec '{}' \"$@\"\n",
                real_node.trim()
            ),
        );
        for path in [
            "node_modules/.bin/node".to_owned(),
            format!("{helper}/helper-node"),
        ] {
            std::fs::set_permissions(
                project.path().join(path),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let path = format!(
            "{}:{}",
            project.path().join(helper).display(),
            std::env::var("PATH").unwrap()
        );
        lpm(&project)
            .env("PATH", path)
            .args(["run", "build"])
            .assert()
            .success();
        assert_eq!(project.read_file("dist/out"), helper);
    }
    assert_eq!(project.read_file("executions"), "run\nrun\n");
}

#[cfg(unix)]
#[test]
fn task_cache_invalidates_when_a_bun_launcher_selects_a_different_helper() {
    use std::os::unix::fs::PermissionsExt;
    let project =
        TempProject::empty(r#"{"name":"launcher-cache","scripts":{"build":"bun build.js"}}"#);
    project.write_file("lpm.json", r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js"],"outputs":["dist/**"]}}}"#);
    project.write_file("build.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out',process.env.HELPER_MARKER);fs.appendFileSync('executions','run\\n');");
    project.write_file(
        "node_modules/.bin/bun",
        "#!/bin/sh\nexec helper-bun \"$@\"\n",
    );
    let real_node = std::process::Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .unwrap();
    let real_node = String::from_utf8(real_node.stdout).unwrap();
    for helper in ["a", "b"] {
        project.write_file(
            &format!("{helper}/helper-bun"),
            &format!(
                "#!/bin/sh\nexport HELPER_MARKER={helper}\nexec '{}' \"$@\"\n",
                real_node.trim()
            ),
        );
        for path in [
            "node_modules/.bin/bun".to_owned(),
            format!("{helper}/helper-bun"),
        ] {
            std::fs::set_permissions(
                project.path().join(path),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let path = format!(
            "{}:{}",
            project.path().join(helper).display(),
            std::env::var("PATH").unwrap()
        );
        lpm(&project)
            .env("PATH", path)
            .args(["run", "build"])
            .assert()
            .success();
        assert_eq!(project.read_file("dist/out"), helper);
    }
    assert_eq!(project.read_file("executions"), "run\nrun\n");
}

#[test]
fn imported_schema_changes_invalidate_cache_with_empty_cache_env() {
    let project = TempProject::empty(r#"{"name":"import-cache"}"#);
    project.write_file("lpm.json", r#"{"tasks":{"build":{"command":"node record.cjs","cache":true,"cacheEnv":[],"inputs":["src/**"],"outputs":["dist/**"]}},"envSchema":{"extends":["schemas/base.json"]}}"#);
    project.write_file("record.cjs", "const fs=require('node:fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/value',process.env.IMPORTED_VALUE);fs.appendFileSync('.lpm/executions','run\\n');");
    project.write_file("src/input", "fixture");
    project.write_file(".lpm/executions", "");
    project.write_file(
        "schemas/base.json",
        r#"{"vars":{"IMPORTED_VALUE":{"default":"first"}}}"#,
    );
    for _ in 0..2 {
        let output = lpm(&project).args(["run", "build"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        std::fs::read_to_string(project.path().join(".lpm/executions")).unwrap(),
        "run\n"
    );
    project.write_file(
        "schemas/base.json",
        r#"{"vars":{"IMPORTED_VALUE":{"default":"second"}}}"#,
    );
    let output = lpm(&project).args(["run", "build"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("dist/value")).unwrap(),
        "second"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join(".lpm/executions")).unwrap(),
        "run\nrun\n"
    );
}

#[test]
fn watch_repairs_missing_literal_imports_and_reloads_after_directory_replacement() {
    for direct in [false, true] {
        let project = TempProject::empty(r#"{"name":"import-watch"}"#);
        project.write_file("lpm.json", r#"{"tasks":{"build":{"command":"node record.cjs","inputs":["src/**"],"outputs":["schemas/**"]}},"envSchema":{"extends":["schemas/literal[1].json"]}}"#);
        project.write_file(
            "record.cjs",
            "require('node:fs').writeFileSync('.lpm/value',process.env.IMPORTED_VALUE);",
        );
        project.write_file("src/input", "fixture");
        project.write_file_and_sync(
            "schemas/literal[1].json",
            r#"{"vars":{"IMPORTED_VALUE":{"default":"first"}}}"#,
        );
        let mut watcher = if direct {
            TaskWatcher::start_command(&project, &["record.cjs", "--watch"], &[])
        } else {
            TaskWatcher::start(&project, "build", &["--no-cache"])
        };
        let value =
            || std::fs::read_to_string(project.path().join(".lpm/value")).unwrap_or_default();
        watcher.wait_until(|| value() == "first");
        std::fs::rename(
            project.path().join("schemas"),
            project.path().join("previous"),
        )
        .unwrap();
        let diagnostics = watcher.diagnostics.clone();
        watcher.wait_until(|| {
            std::fs::read_to_string(&diagnostics)
                .unwrap_or_default()
                .contains("env.import_unreadable")
        });
        project.write_file_and_sync(
            "schemas/literal[1].json",
            r#"{"vars":{"IMPORTED_VALUE":{"default":"second"}}}"#,
        );
        watcher.wait_until(|| value() == "second");
        project.write_file_and_sync(
            "schemas/literal[1].json",
            r#"{"vars":{"IMPORTED_VALUE":{"default":"third"}}}"#,
        );
        watcher.wait_until(|| value() == "third");
    }
}

#[test]
fn direct_file_watch_reloads_imported_schema_outside_script_inputs() {
    let project = TempProject::empty(r#"{"name":"file-import-watch"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"extends":["schemas/base.json"]}}"#,
    );
    project.write_file(
        "record.cjs",
        "require('node:fs').writeFileSync('.lpm/value',process.env.IMPORTED_VALUE);",
    );
    project.write_file_and_sync(
        "schemas/base.json",
        r#"{"vars":{"IMPORTED_VALUE":{"default":"first"}}}"#,
    );
    let mut watcher = TaskWatcher::start_command(&project, &["record.cjs", "--watch"], &[]);
    let value = || std::fs::read_to_string(project.path().join(".lpm/value")).unwrap_or_default();
    watcher.wait_until(|| value() == "first");
    project.write_file_and_sync(
        "schemas/base.json",
        r#"{"vars":{"IMPORTED_VALUE":{"default":"second"}}}"#,
    );
    watcher.wait_until(|| value() == "second");
}

#[test]
fn direct_file_watch_recovers_after_entrypoint_directory_recreation() {
    let project = TempProject::empty(r#"{"name":"entrypoint-repair"}"#);
    project.write_file("lpm.json", "{}");
    project.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','first');",
    );
    let mut watcher = TaskWatcher::start_command(&project, &["src/entry.cjs", "--watch"], &[]);
    let value = || std::fs::read_to_string(project.path().join(".lpm/value")).unwrap_or_default();
    watcher.wait_until(|| value() == "first");
    std::fs::rename(project.path().join("src"), project.path().join("old-src")).unwrap();
    let diagnostics = watcher.diagnostics.clone();
    watcher.wait_until(|| {
        std::fs::read_to_string(&diagnostics)
            .unwrap_or_default()
            .contains("MODULE_NOT_FOUND")
    });
    project.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','second');",
    );
    watcher.wait_until(|| value() == "second");
    project.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','third');",
    );
    watcher.wait_until(|| value() == "third");
}

#[cfg(unix)]
#[test]
fn direct_file_watch_recovers_when_an_external_symlink_target_directory_returns() {
    let project = TempProject::empty(r#"{"name":"external-entrypoint-repair"}"#);
    let outside = TempProject::empty(r#"{"name":"external-entrypoint"}"#);
    project.write_file("lpm.json", "{}");
    outside.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','first');",
    );
    std::os::unix::fs::symlink(
        outside.path().join("src/entry.cjs"),
        project.path().join("entry.cjs"),
    )
    .unwrap();
    let mut watcher = TaskWatcher::start_command(&project, &["entry.cjs", "--watch"], &[]);
    let value = || std::fs::read_to_string(project.path().join(".lpm/value")).unwrap_or_default();
    watcher.wait_until(|| value() == "first");
    std::fs::rename(outside.path().join("src"), outside.path().join("old-src")).unwrap();
    let diagnostics = watcher.diagnostics.clone();
    watcher.wait_until(|| {
        std::fs::read_to_string(&diagnostics)
            .unwrap_or_default()
            .contains("MODULE_NOT_FOUND")
    });
    outside.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','second');",
    );
    watcher.wait_until(|| value() == "second");
    outside.write_file_and_sync(
        "src/entry.cjs",
        "require('node:fs').writeFileSync('.lpm/value','third');",
    );
    watcher.wait_until(|| value() == "third");
}

#[tokio::test]
async fn run_env_enabled_remote_cache_uploads_before_process_exit() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;

    let project = TempProject::empty(
        r#"{
  "name": "env-only-remote-cache",
  "version": "1.0.0",
  "scripts": {
    "build": "node build.js"
  }
}"#,
    );
    // Deliberately omit `remoteCache` from `lpm.json` so only `LPM_REMOTE_CACHE=1` enables it.
    project.write_file(
        "lpm.json",
        r#"{
  "tasks": {
    "build": {
      "command": "node build.js",
      "cache": true,
      "inputs": ["src/**"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );
    project.write_file("src/input.txt", "hello");
    project.write_file(
        "build.js",
        r#"
const fs = require('node:fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/value.txt', 'env-remote-hit');
fs.writeFileSync('executed-marker', 'ran');
console.log('env-remote-build-output');
"#,
    );

    let first = lpm(&project)
        .env("LPM_REMOTE_CACHE", "1")
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run env-enabled remote cache build");
    assert!(
        first.status.success(),
        "first run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assert!(
        state
            .artifact
            .lock()
            .expect("remote cache artifact mutex poisoned")
            .is_some(),
        "env-enabled remote cache must upload the artifact before process exit",
    );

    remove_local_task_cache(&project);
    remove_project_file(&project, "dist");
    remove_project_file(&project, "executed-marker");

    let second = lpm(&project)
        .env("LPM_REMOTE_CACHE", "1")
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run env-enabled remote cache restore");
    assert!(
        second.status.success(),
        "second run should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert_eq!(project.read_file("dist/value.txt"), "env-remote-hit");
    assert!(
        !project.file_exists("executed-marker"),
        "remote cache hit must restore outputs without re-running the script",
    );
}

#[cfg(unix)]
#[test]
fn run_unlinked_project_refuses_folder_before_probing_local_node_bin() {
    use std::os::unix::fs::PermissionsExt as _;

    let linked = TempProject::empty(
        r#"{"name":"linked-proj","version":"1.0.0","scripts":{"dev":"echo ok"}}"#,
    );
    lpm(&linked)
        .args(["env", "set", "A_SECRET=MARKER_SECRET_VALUE"])
        .assert()
        .success();

    let unlinked = linked.path().join("unlinked-copy");
    std::fs::create_dir_all(unlinked.join("node_modules/.bin")).unwrap();
    std::fs::write(
        unlinked.join("package.json"),
        r#"{"name":"unlinked-copy","version":"1.0.0","engines":{"node":">=20.0.0"},"scripts":{"dev":"echo ok"}}"#,
    )
    .unwrap();
    std::fs::copy(linked.path().join("lpm.json"), unlinked.join("lpm.json")).unwrap();

    let probe_marker = unlinked.join("node-bin-probed.txt");
    let fake_node = unlinked.join("node_modules/.bin/node");
    std::fs::write(
        &fake_node,
        format!(
            "#!/bin/sh\necho probed > '{}'\necho v22.0.0\n",
            probe_marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_node, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = lpm(&linked)
        .current_dir(&unlinked)
        .args(["run", "dev"])
        .output()
        .expect("failed to run lpm in unlinked copy");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success(),
        "unlinked folder must be refused:\n{combined}"
    );
    assert!(
        combined.contains("lpm env link"),
        "unlinked folder refusal must instruct the user to run lpm env link:\n{combined}"
    );
    assert!(
        !probe_marker.exists(),
        "unlinked folder must fail folder authorization before executing local node_modules/.bin/node"
    );
}

/// Add `fields` to the project's `lpm.json`, keeping what `env set` wrote.
fn extend_lpm_json(project: &TempProject, fields: serde_json::Value) {
    let mut config: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .unwrap_or_else(|_| serde_json::json!({}));
    for (key, value) in fields.as_object().expect("fields are an object") {
        config[key] = value.clone();
    }
    project.write_file("lpm.json", &config.to_string());
}

/// A project with one stored value and no personal overrides, at `dir`,
/// sharing `home`'s LPM home.
fn team_project(home: &TempProject, dir: &std::path::Path, name: &str) {
    std::fs::create_dir_all(dir).expect("project folder");
    std::fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
    )
    .expect("package.json");
    lpm(home)
        .current_dir(dir)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
}

/// Override the `staging` value of the project at `dir` on this computer.
fn override_staging(home: &TempProject, dir: &std::path::Path) {
    lpm(home)
        .current_dir(dir)
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-mine",
        ])
        .assert()
        .success();
}

/// A project with one stored value whose `staging` environment this computer
/// overrides, at `dir`, sharing `home`'s LPM home.
fn overridden_project(home: &TempProject, dir: &std::path::Path, name: &str) {
    team_project(home, dir, name);
    override_staging(home, dir);
}

/// How many times stderr says `notice`.
fn times_said(output: &std::process::Output, notice: &str) -> usize {
    String::from_utf8_lossy(&output.stderr)
        .matches(notice)
        .count()
}

/// A script that runs `lpm` with `args` in `dir`, counts its runs in
/// `runs.txt`, and writes what it printed to `dist/<name>.txt`.
fn nested_lpm_script(name: &str, dir: &str, args: &[&str]) -> String {
    format!(
        r#"const fs = require('fs');
const {{ spawnSync }} = require('child_process');
fs.appendFileSync('runs.txt', '{name}\n');
const printed = spawnSync(process.env.LPM_TEST_BIN, {args}, {{ cwd: {dir}, encoding: 'utf8' }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/{name}.txt', printed.stdout + printed.stderr);
process.exit(printed.status === null ? 1 : printed.status);
"#,
        args = serde_json::to_string(args).expect("arguments"),
        dir = serde_json::to_string(dir).expect("folder"),
    )
}

fn runs(project: &TempProject, name: &str) -> usize {
    project
        .read_file("runs.txt")
        .lines()
        .filter(|line| *line == name)
        .count()
}

async fn artifact_requests(server: &MockServer, verb: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| {
            request.url.path().starts_with("/v8/artifacts") && request.method.as_str() == verb
        })
        .count()
}

/// The remote cache URL the project's `lpm.json` names, if it names one.
fn configured_remote_cache_url(project: &TempProject) -> Option<String> {
    let config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(project.path().join("lpm.json")).ok()?)
            .ok()?;
    config["remoteCache"]["url"].as_str().map(str::to_owned)
}

fn run_with_remote_cache_in_sibling_checkout(
    project: &TempProject,
    files: &[&str],
    args: &[&str],
) -> std::process::Output {
    let sibling = tempfile::tempdir().expect("create sibling checkout");
    for rel in files {
        let dst = sibling.path().join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).expect("create sibling parent");
        }
        std::fs::copy(project.path().join(rel), &dst).expect("copy file to sibling checkout");
    }
    let mut command = lpm(project);
    command.current_dir(sibling.path());
    if let Some(url) = configured_remote_cache_url(project) {
        command.env("LPM_REMOTE_CACHE_URL", url);
    }
    let output = command
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(args)
        .output()
        .expect("run lpm in sibling checkout");
    assert!(
        output.status.success(),
        "{args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn run_with_remote_cache(project: &TempProject, args: &[&str]) -> std::process::Output {
    let mut command = lpm(project);
    // LPM sends the token only to the host LPM_REMOTE_CACHE_URL names.
    if let Some(url) = configured_remote_cache_url(project) {
        command.env("LPM_REMOTE_CACHE_URL", url);
    }
    let output = command
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(args)
        .output()
        .expect("run lpm");
    assert!(
        output.status.success(),
        "{args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

#[tokio::test]
async fn a_project_with_personal_overrides_keeps_every_task_and_its_dependents_off_the_remote_cache()
 {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = TempProject::empty(
        r#"{"name":"overrides-off-remote","version":"1.0.0","scripts":{"gen":"node gen.js","build":"node build.js"}}"#,
    );
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", ".", &["env", "print", "--env", "staging"]),
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-mine",
        ])
        .assert()
        .success();
    extend_lpm_json(
        &project,
        serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {
                "gen": {"cache": true, "outputs": ["dist/**"]},
                "build": {"cache": true, "dependsOn": ["gen"], "inputs": ["build.js"], "outputs": ["out/**"]}
            }
        }),
    );

    for _ in 0..2 {
        let output = run_with_remote_cache(&project, &["run", "build"]);
        assert_eq!(
            times_said(
                &output,
                "the remote cache is off for tasks of a project with personal overrides"
            ),
            1,
            "said once a command: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        project.write_file("build.js", &format!("{}\n", project.read_file("build.js")));
    }

    assert!(project.read_file("out/app.txt").contains("fixture-mine"));
    assert_eq!(
        artifact_requests(&server, "GET").await + artifact_requests(&server, "PUT").await,
        0,
        "a task can read any environment's overrides through lpm, so none of the project's tasks uses the remote cache"
    );
}

#[test]
fn a_changed_override_of_any_environment_runs_the_project_s_tasks_again() {
    let project = TempProject::empty(
        r#"{"name":"overrides-key","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file("gen.js", &nested_lpm_script("gen", ".", &["env", "print"]));
    project.write_file(".gitignore", "runs.txt\n");
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-first",
        ])
        .assert()
        .success();
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"gen": {"cache": true, "outputs": ["dist/**"]}}}),
    );
    let run = || {
        lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", "gen"])
            .assert()
            .success();
    };

    run();
    run();
    assert_eq!(
        runs(&project, "gen"),
        1,
        "the nested lpm read the task's own environment, whose values and overrides the key holds, so the second run is a local hit"
    );
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-second",
        ])
        .assert()
        .success();
    run();

    assert_eq!(
        runs(&project, "gen"),
        2,
        "another environment's override changed, which the key holds"
    );
    assert!(project.read_file("dist/gen.txt").contains("API_URL=team"));
}

#[tokio::test]
async fn another_project_read_through_lpm_keeps_the_task_out_of_every_cache_before_it_has_overrides()
 {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        &nested_lpm_script(
            "gen",
            "other",
            &["env", "print", "--env", "staging", "--allow-missing-env"],
        ),
    );
    let other = project.path().join("other");
    team_project(&project, &other, "other");

    for _ in 0..2 {
        let output = run_with_remote_cache(&project, &["run", "gen"]);
        assert_eq!(
            times_said(&output, "task 'gen' isn't cached"),
            1,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the task's key doesn't hold the other project, whose overrides can change"
    );
    assert_eq!(artifact_requests(&server, "PUT").await, 0);

    override_staging(&project, &other);
    run_with_remote_cache(&project, &["run", "gen"]);

    assert_eq!(runs(&project, "gen"), 3);
    assert!(
        project.read_file("dist/gen.txt").contains("fixture-mine"),
        "the other project's first override applies"
    );
    assert_eq!(artifact_requests(&server, "PUT").await, 0);
}

#[tokio::test]
async fn another_project_s_overrides_read_through_lpm_keep_the_task_out_of_every_cache() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = TempProject::empty(
        r#"{"name":"nested-other","version":"1.0.0","scripts":{"fmt":"node fmt.js","gen":"node gen.js","list":"node list.js","lint":"node lint.js","build":"node build.js"}}"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "other", &["env", "print", "--env", "staging"]),
    );
    project.write_file(
        "list.js",
        &nested_lpm_script(
            "list",
            "other",
            &["env", "override", "list", "--env", "staging", "--reveal"],
        ),
    );
    for name in ["fmt", "lint"] {
        project.write_file(
            &format!("{name}.js"),
            &format!(
                "require('fs').mkdirSync('{name}',{{recursive:true}});require('fs').writeFileSync('{name}/out.txt','{name}');"
            ),
        );
    }
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    let tasks = serde_json::json!({
        "fmt": {"cache": true, "inputs": ["fmt.js"], "outputs": ["fmt/**"]},
        "gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/gen.txt"]},
        "list": {"cache": true, "inputs": ["list.js"], "outputs": ["dist/list.txt"]},
        "lint": {"cache": true, "inputs": ["lint.js"], "outputs": ["lint/**"]},
        "build": {"cache": true, "dependsOn": ["gen"], "inputs": ["build.js"], "outputs": ["out/**"]}
    });
    // The first runs have no remote cache, as offline or in another
    // workspace, and the same key, so a stored entry would be reused.
    project.write_file("lpm.json", &serde_json::json!({"tasks": tasks}).to_string());
    for _ in 0..2 {
        run_with_remote_cache(&project, &["run", "fmt", "gen", "list", "lint", "build"]);
    }
    assert_eq!(
        runs(&project, "gen"),
        2,
        "gen's local entry would hold the overrides' value"
    );
    assert_eq!(runs(&project, "list"), 2);
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": tasks
        })
        .to_string(),
    );
    run_with_remote_cache(&project, &["run", "fmt", "gen", "list", "lint", "build"]);

    assert_eq!(runs(&project, "gen"), 3);
    assert!(project.read_file("dist/list.txt").contains("fixture-mine"));
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        2,
        "fmt and lint, which read no overrides, are shared; gen, list and build aren't"
    );
}

#[test]
fn an_lpm_started_after_its_task_ended_runs_without_the_marker_that_task_had() {
    let project = TempProject::empty(r#"{"name":"outlived-marker","version":"1.0.0"}"#);
    overridden_project(&project, project.path(), "outlived-marker");
    project.write_file(
        "package.json",
        r#"{"name":"outlived-marker","version":"1.0.0","scripts":{"show":"node -e 0"}}"#,
    );

    let output = lpm(&project)
        .env(
            "LPM_PERSONAL_OVERRIDES_MARKER",
            project.path().join("ended-task-marker"),
        )
        .args(["run", "show", "--no-cache"])
        .output()
        .expect("run");

    assert!(
        output.status.success(),
        "the lpm that made the marker decided about its task already: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_nested_lpm_that_can_t_report_the_overrides_it_read_fails() {
    let project = TempProject::empty(r#"{"name":"report-fails","version":"1.0.0"}"#);
    overridden_project(&project, project.path(), "report-fails");

    let output = lpm(&project)
        .env("LPM_PERSONAL_OVERRIDES_MARKER", not_a_marker(&project))
        .args(["env", "print", "--env", "staging"])
        .output()
        .expect("print");

    assert!(!output.status.success());
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("fixture-mine"),
        "nothing it read is printed"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LPM_PERSONAL_OVERRIDES_MARKER names")
            && stderr.contains("couldn't be told which env project this one uses"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("--no-env-check"),
        "no env check failed: {stderr}"
    );

    let json = lpm(&project)
        .env("LPM_PERSONAL_OVERRIDES_MARKER", not_a_marker(&project))
        .args(["--json", "env", "print", "--env", "staging"])
        .output()
        .expect("print");
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout).expect("a JSON failure");
    assert_eq!(
        envelope["error_code"], "personal_overrides_unreported",
        "{envelope}"
    );
}

#[test]
fn an_override_write_that_can_t_be_reported_changes_nothing() {
    let project = TempProject::empty(r#"{"name":"report-before-write","version":"1.0.0"}"#);
    overridden_project(&project, project.path(), "report-before-write");

    let output = lpm(&project)
        .env("LPM_PERSONAL_OVERRIDES_MARKER", not_a_marker(&project))
        .args([
            "env",
            "override",
            "set",
            "--env",
            "staging",
            "API_URL=fixture-new",
        ])
        .output()
        .expect("override set");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("LPM_PERSONAL_OVERRIDES_MARKER names"),
        "refused for the report, not anything earlier: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed = lpm(&project)
        .args([
            "--json", "env", "override", "list", "--env", "staging", "--reveal",
        ])
        .output()
        .expect("override list");
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.contains("fixture-mine"), "{listed}");
    assert!(!listed.contains("fixture-new"), "{listed}");
}

#[tokio::test]
async fn a_script_run_by_its_name_leaves_no_marker_behind() {
    let server = MockServer::start().await;
    let state = RemoteCacheState::default();
    mount_stateful_remote_cache(&server, state.clone()).await;
    let project = TempProject::empty(
        r#"{"name":"marker-cleanup","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "other", &["env", "print", "--env", "staging"]),
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/gen.txt"]}}
        })
        .to_string(),
    );
    let temp = project.path().join("tmp");
    std::fs::create_dir_all(&temp).expect("temporary folder");

    let output = lpm(&project)
        .env("TMPDIR", &temp)
        .env("TMP", &temp)
        .env("TEMP", &temp)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["gen"])
        .output()
        .expect("run the script");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("dist/gen.txt").contains("fixture-mine"));
    let left: Vec<_> = std::fs::read_dir(&temp)
        .expect("temporary folder")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().contains("personal-overrides"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_task_is_cached_here_under_every_environment_s_overrides() {
    let project = TempProject::empty(
        r#"{"name":"overrides-keyed","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "build.js",
        "const fs=require('fs');fs.appendFileSync('runs.txt','build\\n');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt',process.env.API_URL);",
    );
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    let set_staging = |value: &str| {
        lpm(&project)
            .args([
                "env",
                "override",
                "set",
                "--env",
                "staging",
                &format!("API_URL={value}"),
            ])
            .assert()
            .success();
    };
    set_staging("fixture-first");
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"build": {"cache": true, "inputs": ["build.js"], "outputs": ["dist/**"]}}}),
    );
    let build = || lpm(&project).args(["run", "build"]).assert().success();

    build();
    build();
    assert_eq!(runs(&project, "build"), 1, "the second run is a local hit");
    set_staging("fixture-second");
    build();
    assert_eq!(
        runs(&project, "build"),
        2,
        "another environment's override changed, which a command could read"
    );
    assert_eq!(project.read_file("dist/out.txt"), "team");
}

/// A project whose cached `gen` task runs `script`, with the remote cache
/// at `server`.
fn cached_gen_project(server: &MockServer, script: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"nested-gen","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file("gen.js", script);
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/**"]}}
        })
        .to_string(),
    );
    project
}

#[tokio::test]
async fn a_failed_inner_task_still_keeps_an_outer_task_that_used_its_output_off_the_remote_cache() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
spawnSync(process.env.LPM_TEST_BIN, ['run', 'inner'], { cwd: 'inner', stdio: 'inherit' });
fs.mkdirSync('dist', { recursive: true });
fs.copyFileSync('inner/dist/inner.txt', 'dist/gen.txt');
"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    let inner = project.path().join("inner");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::write(
        inner.join("package.json"),
        r#"{"name":"inner","version":"1.0.0","scripts":{"inner":"node inner.js"}}"#,
    )
    .unwrap();
    std::fs::write(
        inner.join("lpm.json"),
        r#"{"tasks":{"inner":{"cache":true,"inputs":["inner.js"],"outputs":["dist/**"]}}}"#,
    )
    .unwrap();
    std::fs::write(
        inner.join("inner.js"),
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], { cwd: '../other', encoding: 'utf8' });
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/inner.txt', printed.stdout);
process.exit(1);
"#,
    )
    .unwrap();

    run_with_remote_cache(&project, &["run", "gen"]);

    assert!(project.read_file("dist/gen.txt").contains("fixture-mine"));
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        0,
        "the inner task failed after its lpm read the overrides, and the outer one kept what it wrote"
    );
}

#[tokio::test]
async fn a_relative_temporary_directory_still_reports_to_the_task_s_marker() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        &nested_lpm_script(
            "gen",
            "other",
            &["env", "print", "--env", "staging", "--allow-missing-env"],
        ),
    );
    overridden_project(&project, &project.path().join("other"), "other");
    for folder in ["tmp", "other/tmp"] {
        std::fs::create_dir_all(project.path().join(folder)).unwrap();
    }

    let output = lpm(&project)
        .env("TMPDIR", "tmp")
        .env("TMP", "tmp")
        .env("TEMP", "tmp")
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "gen"])
        .output()
        .expect("run gen");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("dist/gen.txt").contains("fixture-mine"));
    assert_eq!(artifact_requests(&server, "PUT").await, 0);
}

#[tokio::test]
async fn a_stored_value_can_t_take_the_place_of_the_marker_a_task_reports_to() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
const ran = spawnSync(process.env.LPM_TEST_BIN, ['exec', 'print-staging'], { cwd: 'middle', encoding: 'utf8' });
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', ran.stdout + ran.stderr);
"#,
    );
    project.write_file(
        "middle/node_modules/.bin/print-staging",
        r#"#!/usr/bin/env node
const { spawnSync } = require('child_process');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], { cwd: '../other', encoding: 'utf8' });
process.stdout.write(printed.stdout);
"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    let middle = project.path().join("middle");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let bin = middle.join("node_modules/.bin/print-staging");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        middle.join("package.json"),
        r#"{"name":"middle","version":"1.0.0"}"#,
    )
    .unwrap();
    let elsewhere = project.path().join("elsewhere-marker");
    std::fs::create_dir_all(&elsewhere).expect("a folder a nested lpm could report to");
    lpm(&project)
        .current_dir(&middle)
        .args([
            "env",
            "set",
            &format!("LPM_PERSONAL_OVERRIDES_MARKER={}", elsewhere.display()),
        ])
        .assert()
        .success();

    run_with_remote_cache(&project, &["run", "gen"]);

    let shown = project.read_file("dist/gen.txt");
    assert!(shown.contains("fixture-mine"), "{shown}");
    assert_eq!(
        std::fs::read_dir(&elsewhere).expect("folder").count(),
        0,
        "the project's value named the marker"
    );
    assert_eq!(artifact_requests(&server, "PUT").await, 0);
}

#[test]
fn a_stored_value_never_names_the_marker_an_uncached_script_gets() {
    let project = TempProject::empty(
        r#"{"name":"stored-marker","version":"1.0.0","scripts":{"show":"node show.js"}}"#,
    );
    project.write_file(
        "show.js",
        "console.log('marker=' + (process.env.LPM_PERSONAL_OVERRIDES_MARKER ?? 'none'));",
    );
    let elsewhere = project.path().join("elsewhere-marker");
    lpm(&project)
        .args([
            "env",
            "set",
            &format!("LPM_PERSONAL_OVERRIDES_MARKER={}", elsewhere.display()),
        ])
        .assert()
        .success();
    let inherited = project.path().join("outer-marker");
    std::fs::create_dir_all(&inherited).expect("an outer lpm's marker");
    let shown = |marker: Option<&std::path::Path>| {
        let mut command = lpm(&project);
        command.env_remove("LPM_PERSONAL_OVERRIDES_MARKER");
        if let Some(marker) = marker {
            command.env("LPM_PERSONAL_OVERRIDES_MARKER", marker);
        }
        let output = command.args(["run", "show"]).output().expect("run show");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    assert!(
        shown(Some(&inherited)).contains(&format!("marker={}", inherited.display())),
        "the script reports where the lpm above it watches"
    );
    assert!(
        shown(None).contains("marker=none"),
        "without an lpm above, the project's value doesn't name one"
    );
}

/// Wait for `path`, which a script creates, failing after a minute.
fn wait_for_path(path: &std::path::Path) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// JavaScript that waits for a file to appear, failing after a minute.
const WAIT_FOR_FILE_JS: &str = r#"const waitFor = (path) => {
  const deadline = Date.now() + 60000;
  while (!require('fs').existsSync(path)) {
    if (Date.now() > deadline) process.exit(3);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
};
"#;

#[test]
fn a_task_whose_nested_lpm_reads_another_environment_runs_again_after_its_values_change() {
    let project = TempProject::empty(
        r#"{"name":"other-environment","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", ".", &["env", "print", "--env", "staging"]),
    );
    for args in [
        &["env", "set", "API_URL=team"][..],
        &["env", "set", "--env", "staging", "API_URL=fixture-first"],
    ] {
        lpm(&project).args(args).assert().success();
    }
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/**"]}}}),
    );
    let run = || {
        lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", "gen"])
            .assert()
            .success();
    };

    run();
    run();
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the key holds the default environment's values, not staging's"
    );
    lpm(&project)
        .args(["env", "set", "--env", "staging", "API_URL=fixture-second"])
        .assert()
        .success();
    run();

    assert!(project.read_file("dist/gen.txt").contains("fixture-second"));
}

#[test]
fn a_task_whose_nested_lpm_checks_every_environment_says_so_and_one_that_checks_its_own_is_cached()
{
    let project = TempProject::empty(
        r#"{"name":"every-environment","version":"1.0.0","scripts":{"every":"node every.js","own":"node own.js"}}"#,
    );
    project.write_file(
        "every.js",
        &nested_lpm_script("every", ".", &["env", "check"]),
    );
    project.write_file(
        "own.js",
        &nested_lpm_script("own", ".", &["env", "check", "--env", "default"]),
    );
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    extend_lpm_json(
        &project,
        serde_json::json!({
            "envSchema": {"vars": {"API_URL": {"required": true}}},
            "tasks": {
                "every": {"cache": true, "inputs": ["every.js"], "outputs": ["dist/every.txt"]},
                "own": {"cache": true, "inputs": ["own.js"], "outputs": ["dist/own.txt"]}
            }
        }),
    );
    let run = |task: &str| {
        let output = lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", task])
            .output()
            .expect("run the task");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    let said = run("every");
    run("every");
    run("own");
    run("own");

    assert!(
        said.contains("read every environment") && said.contains("`lpm env check --env`"),
        "{said}"
    );
    assert_eq!(runs(&project, "every"), 2, "never cached");
    assert_eq!(
        runs(&project, "own"),
        1,
        "its own environment is what its key holds"
    );
}

#[test]
fn a_task_cached_while_a_folder_its_lpm_ran_in_had_no_env_project_runs_again_once_it_has_one() {
    let project = TempProject::empty(
        r#"{"name":"folder-without-project","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file(
        "other/package.json",
        r#"{"name":"other","version":"1.0.0","scripts":{"show":"node -e \"console.log('API_URL=' + (process.env.API_URL || 'none'))\""}}"#,
    );
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "other", &["run", "show"]),
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );
    let run = || {
        let output = lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", "gen"])
            .output()
            .expect("run the task");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    run();
    run();
    assert_eq!(
        runs(&project, "gen"),
        1,
        "cached while other has no env project"
    );
    assert!(project.read_file("dist/gen.txt").contains("API_URL=none"));

    let other = project.path().join("other");
    lpm(&project)
        .current_dir(&other)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    lpm(&project)
        .current_dir(&other)
        .args(["env", "override", "set", "API_URL=mine"])
        .assert()
        .success();
    run();
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the cached run never saw other's env project or its override"
    );
    assert!(
        project.read_file("dist/gen.txt").contains("API_URL=mine"),
        "{}",
        project.read_file("dist/gen.txt")
    );
}

#[tokio::test]
async fn a_remote_entry_built_while_a_folder_had_no_env_project_is_reused_only_while_it_still_has_none()
 {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        &nested_lpm_script("gen", "other", &["run", "show"]),
    );
    project.write_file(
        "other/package.json",
        r#"{"name":"other","version":"1.0.0","scripts":{"show":"node -e \"console.log('API_URL=' + (process.env.API_URL || 'none'))\""}}"#,
    );
    let from_the_remote_cache_only = || {
        remove_local_task_cache(&project);
        remove_project_file(&project, "dist");
        remove_project_file(&project, "runs.txt");
        run_with_remote_cache(&project, &["run", "gen"]);
        if project.file_exists("runs.txt") {
            runs(&project, "gen")
        } else {
            0
        }
    };

    run_with_remote_cache(&project, &["run", "gen"]);
    assert_eq!(artifact_requests(&server, "PUT").await, 1);
    assert_eq!(
        from_the_remote_cache_only(),
        0,
        "a remote hit while other still has no env project"
    );
    assert!(project.read_file("dist/gen.txt").contains("API_URL=none"));

    let other = project.path().join("other");
    for args in [
        &["env", "set", "API_URL=team"][..],
        &["env", "override", "set", "API_URL=mine"],
    ] {
        lpm(&project)
            .current_dir(&other)
            .args(args)
            .assert()
            .success();
    }
    assert_eq!(
        from_the_remote_cache_only(),
        1,
        "other has an env project now, which the remote entry was built without"
    );
    assert!(
        project.read_file("dist/gen.txt").contains("API_URL=mine"),
        "{}",
        project.read_file("dist/gen.txt")
    );

    let downloads = artifact_requests(&server, "GET").await;
    run_with_remote_cache(&project, &["run", "gen"]);
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the task still reads other's project"
    );
    assert_eq!(
        artifact_requests(&server, "GET").await,
        downloads,
        "the local cache kept the entry it turned down, which it turns down again without a download"
    );
}

/// What `show` prints: the `API_URL` a run gets.
const SHOW_API_URL: &str =
    r#"node -e \"console.log('API_URL=' + (process.env.API_URL || 'none'))\""#;

/// Run `script` in `project`, which must succeed.
fn run_script(project: &TempProject, script: &str) -> std::process::Output {
    let output = lpm(project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .args(["run", script])
        .output()
        .expect("run the task");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Give `dir` in `project` an env project with `API_URL=team` and this
/// computer's override `API_URL=mine`.
fn give_an_env_project_with_an_override(project: &TempProject, dir: &str) {
    for args in [
        &["env", "set", "API_URL=team"][..],
        &["env", "override", "set", "API_URL=mine"],
    ] {
        lpm(project)
            .current_dir(project.path().join(dir))
            .args(args)
            .assert()
            .success();
    }
}

#[test]
fn a_task_whose_lpm_found_its_project_from_a_folder_below_runs_again_once_that_folder_is_one() {
    let project = TempProject::empty(&format!(
        r#"{{"name":"found-from-below","version":"1.0.0","scripts":{{"gen":"node gen.js","show":"{SHOW_API_URL}"}}}}"#
    ));
    project.write_file("tools/gen/.keep", "");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "tools/gen", &["run", "show"]),
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );

    run_script(&project, "gen");
    run_script(&project, "gen");
    assert_eq!(
        runs(&project, "gen"),
        1,
        "the nested lpm found the task's own folder, which has no env project"
    );

    project.write_file(
        "tools/gen/package.json",
        &format!(
            r#"{{"name":"gen-tools","version":"1.0.0","scripts":{{"show":"{SHOW_API_URL}"}}}}"#
        ),
    );
    run_script(&project, "gen");
    assert_eq!(
        runs(&project, "gen"),
        2,
        "a look from where the nested lpm started ends at tools/gen now"
    );
    run_script(&project, "gen");
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the run that found tools/gen replaced the entry it turned down"
    );

    give_an_env_project_with_an_override(&project, "tools/gen");
    run_script(&project, "gen");
    assert_eq!(runs(&project, "gen"), 3);
    assert!(
        project.read_file("dist/gen.txt").contains("API_URL=mine"),
        "{}",
        project.read_file("dist/gen.txt")
    );
}

#[test]
fn a_cached_task_reused_inside_another_tells_it_the_folders_its_entry_names() {
    let project = TempProject::empty(
        r#"{"name":"reused-inside","version":"1.0.0","scripts":{"outer":"node outer.js","inner":"node inner.js"}}"#,
    );
    project.write_file(
        "other/package.json",
        &format!(r#"{{"name":"other","version":"1.0.0","scripts":{{"show":"{SHOW_API_URL}"}}}}"#),
    );
    project.write_file(
        "inner.js",
        &nested_lpm_script("inner", "other", &["run", "show"]),
    );
    project.write_file(
        "outer.js",
        &nested_lpm_script("outer", ".", &["run", "inner"]),
    );
    project.write_file(
        "lpm.json",
        // Without `cacheEnv`, what the outer run sets in the inner run's
        // environment would key inner apart from a run of its own.
        r#"{"tasks":{
            "inner":{"cache":true,"cacheEnv":[],"inputs":["inner.js"],"outputs":["dist/inner.txt"]},
            "outer":{"cache":true,"cacheEnv":[],"inputs":["outer.js"],"outputs":["dist/outer.txt"]}
        }}"#,
    );

    run_script(&project, "inner");
    run_script(&project, "outer");
    run_script(&project, "outer");
    assert_eq!(
        runs(&project, "inner"),
        1,
        "outer's lpm reused inner's entry"
    );
    assert_eq!(runs(&project, "outer"), 1);

    give_an_env_project_with_an_override(&project, "other");
    run_script(&project, "outer");
    assert_eq!(
        runs(&project, "outer"),
        2,
        "outer's entry names other, which inner's reused entry named"
    );
    assert_eq!(runs(&project, "inner"), 2);
    assert!(
        project.read_file("dist/inner.txt").contains("API_URL=mine"),
        "{}",
        project.read_file("dist/inner.txt")
    );
}

#[test]
fn every_command_that_reads_or_changes_overrides_where_there_s_no_env_project_names_that_folder() {
    for command in [
        &["env", "ls", "--json"][..],
        &["env", "override", "list", "--json"],
        &["env", "override", "clear", "--all", "--yes", "--json"],
        &["env", "override", "remove", "API_URL", "--json"],
        &["env", "override", "set", "API_URL=mine"],
        &["env", "override", "unset", "API_URL"],
        &["env", "repair", "--json"],
    ] {
        let project = TempProject::empty(
            r#"{"name":"no-project-commands","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
        );
        project.write_file(
            "other/package.json",
            r#"{"name":"other","version":"1.0.0"}"#,
        );
        // A task may go on whatever the command says, as one that tries
        // `lpm env override set` and falls back without a project does.
        project.write_file(
            "gen.js",
            &format!(
                r#"const fs = require('fs');
const {{ spawnSync }} = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
const printed = spawnSync(process.env.LPM_TEST_BIN, {args}, {{ cwd: 'other', encoding: 'utf8' }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/gen.txt', String(printed.status));
"#,
                args = serde_json::to_string(command).expect("arguments"),
            ),
        );
        project.write_file(
            "lpm.json",
            r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
        );

        run_script(&project, "gen");
        run_script(&project, "gen");
        assert_eq!(runs(&project, "gen"), 1, "{command:?}");
        give_an_env_project_with_an_override(&project, "other");
        run_script(&project, "gen");
        assert_eq!(
            runs(&project, "gen"),
            2,
            "{command:?} found no env project in other, which has one now"
        );
    }
}

#[tokio::test]
async fn a_task_whose_lpm_found_no_env_project_outside_its_project_is_cached_here_alone() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let outside = tempfile::tempdir().expect("a folder outside the project");
    let outside = std::fs::canonicalize(outside.path()).expect("canonical");
    let project = cached_gen_project(
        &server,
        &nested_lpm_script("gen", outside.to_str().expect("UTF-8"), &["env", "print"]),
    );

    let first = run_with_remote_cache(&project, &["run", "gen"]);
    assert_eq!(
        times_said(
            &first,
            " only: an lpm it started found no env project for a folder outside the project or its workspace"
        ),
        1,
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        0,
        "its entry names a folder outside the workspace"
    );
    run_with_remote_cache(&project, &["run", "gen"]);
    assert_eq!(runs(&project, "gen"), 1, "cached on this computer");
}

#[tokio::test]
async fn a_folder_without_an_env_project_reported_while_a_task_s_outputs_are_taken_keeps_them_out()
{
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        r#"const fs = require('fs');
const { spawn } = require('child_process');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'built');
spawn(process.execPath, ['late.js'], { detached: true, stdio: 'ignore' }).unref();
"#,
    );
    project.write_file("bare/package.json", r#"{"name":"bare","version":"1.0.0"}"#);
    let pause = project.path().join("staging-pause");
    project.write_file(
        "late.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const {{ spawnSync }} = require('child_process');
const fs = require('fs');
const pause = {pause};
waitFor(pause + '.staging');
spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], {{ cwd: 'bare', encoding: 'utf8' }});
fs.writeFileSync(pause + '.go', '');
"#,
            pause = serde_json::to_string(&pause).expect("pause path"),
        ),
    );

    let output = lpm(&project)
        .env(
            "LPM_TEST_TASK_CACHE_PAUSE",
            format!("staging:{}", pause.display()),
        )
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "gen"])
        .output()
        .expect("run gen");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        times_said(
            &output,
            "found no env project for one more folder once the cache had taken its outputs"
        ),
        1,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(artifact_requests(&server, "PUT").await, 0);
}

#[tokio::test]
async fn a_kept_entry_is_checked_for_a_folder_reported_late_before_a_dependent_builds_on_it() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let scripts = r#"{"name":"kept-late-folder","version":"1.0.0","scripts":{"gen":"node gen.js","build":"node build.js"}}"#;
    let project = TempProject::empty(scripts);
    project.write_file("bare/package.json", r#"{"name":"bare","version":"1.0.0"}"#);
    let pause = project.path().join("storing-pause");
    let go = project.path().join("late-go");
    let done = project.path().join("late-done");
    project.write_file(
        "gen.js",
        r#"const fs = require('fs');
const { spawn } = require('child_process');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'built');
if (fs.existsSync('arm-late')) {
  fs.unlinkSync('arm-late');
  spawn(process.execPath, ['late.js'], { detached: true, stdio: 'ignore' }).unref();
}
"#,
    );
    project.write_file(
        "late.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
waitFor({go});
spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], {{ cwd: 'bare', encoding: 'utf8' }});
fs.writeFileSync({done}, '');
"#,
            go = serde_json::to_string(&go).expect("go path"),
            done = serde_json::to_string(&done).expect("done path"),
        ),
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {
                "gen": {"cache": true, "cacheEnv": [], "inputs": ["gen.js", "late.js"], "outputs": ["dist/gen.txt"]},
                "build": {"cache": true, "cacheEnv": [], "dependsOn": ["gen"], "inputs": ["build.js"], "outputs": ["out/**"]}
            }
        })
        .to_string(),
    );
    project.write_file("arm-late", "");
    let held = lpm_spawnable(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .env(
            "LPM_TEST_TASK_CACHE_PAUSE",
            format!("storing:{}", pause.display()),
        )
        .args(["run", "build"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start the held run");
    wait_for_path(&project.path().join("storing-pause.storing"));

    run_with_remote_cache_in_sibling_checkout(
        &project,
        &["package.json", "lpm.json", "gen.js", "late.js", "build.js"],
        &["run", "gen"],
    );
    std::fs::write(&go, "").expect("let the late lpm run");
    wait_for_path(&done);
    std::fs::write(project.path().join("storing-pause.go"), "").expect("release the held run");
    let held = held.wait_with_output().expect("the held run ends");

    assert!(
        held.status.success(),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        1,
        "only the first run's gen is shared; the held run's names a folder its kept entry doesn't, so build isn't cached either"
    );
}

#[test]
fn a_task_whose_lpm_test_found_its_project_past_a_folder_with_an_lpm_json_runs_again_once_that_folder_is_a_package()
 {
    let project = TempProject::empty(&format!(
        r#"{{"name":"test-from-below","version":"1.0.0","scripts":{{"gen":"node gen.js","test":"{SHOW_API_URL}"}}}}"#
    ));
    // `lpm test` looks for a package.json alone, so it passes this folder.
    project.write_file("tools/gen/lpm.json", r#"{"tasks":{}}"#);
    project.write_file("gen.js", &nested_lpm_script("gen", "tools/gen", &["test"]));
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );

    run_script(&project, "gen");
    run_script(&project, "gen");
    assert_eq!(runs(&project, "gen"), 1);

    project.write_file(
        "tools/gen/package.json",
        &format!(
            r#"{{"name":"gen-tools","version":"1.0.0","scripts":{{"test":"{SHOW_API_URL}"}}}}"#
        ),
    );
    give_an_env_project_with_an_override(&project, "tools/gen");
    run_script(&project, "gen");
    assert_eq!(
        runs(&project, "gen"),
        2,
        "a fresh lpm test from tools/gen uses tools/gen now"
    );
    assert!(
        project.read_file("dist/gen.txt").contains("API_URL=mine"),
        "{}",
        project.read_file("dist/gen.txt")
    );
}

#[test]
fn a_task_whose_folder_without_an_env_project_got_one_while_it_ran_isn_t_cached() {
    let project = TempProject::empty(
        r#"{"name":"changed-while-running","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file(
        "other/package.json",
        r#"{"name":"other","version":"1.0.0"}"#,
    );
    project.write_file(
        "gen.js",
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], { cwd: 'other', encoding: 'utf8' });
const set = spawnSync(process.env.LPM_TEST_BIN, ['env', 'set', 'API_URL=team'], { cwd: 'other', env: { ...process.env, LPM_PERSONAL_OVERRIDES_MARKER: '' }, encoding: 'utf8' });
if (set.status !== 0) { process.stderr.write(set.stderr); process.exit(1); }
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'built');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );

    let output = run_script(&project, "gen");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("task 'gen' isn't cached") && stderr.contains("which has one now"),
        "{stderr}"
    );
}

#[test]
fn a_task_whose_lpm_ran_in_a_folder_it_then_removed_stays_cached() {
    let project = TempProject::empty(
        r#"{"name":"scratch-folder","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file(
        "gen.js",
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
fs.mkdirSync('scratch', { recursive: true });
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], { cwd: 'scratch', encoding: 'utf8' });
fs.rmSync('scratch', { recursive: true });
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', printed.stdout + printed.stderr);
process.exit(printed.status === null ? 1 : printed.status);
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );

    for _ in 0..3 {
        run_script(&project, "gen");
    }

    assert_eq!(runs(&project, "gen"), 1);
}

#[test]
fn a_task_that_depends_on_one_rebuilt_for_a_folder_runs_again_with_what_it_built() {
    let project = TempProject::empty(
        r#"{"name":"dependent","version":"1.0.0","scripts":{"gen":"node gen.js","show":"node -e \"console.log('v1')\"","build":"node build.js"}}"#,
    );
    project.write_file("tools/gen/.keep", "");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "tools/gen", &["run", "show"]),
    );
    project.write_file(
        "build.js",
        "require('fs').appendFileSync('runs.txt','build\\n');require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{
            "gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]},
            "meta":{"dependsOn":["gen"]},
            "build":{"cache":true,"dependsOn":["meta"],"inputs":["build.js"],"outputs":["out/**"]}
        }}"#,
    );

    run_script(&project, "build");
    run_script(&project, "build");
    assert!(project.read_file("out/app.txt").contains("v1"));
    assert_eq!(runs(&project, "build"), 1, "build is cached");

    project.write_file(
        "tools/gen/package.json",
        r#"{"name":"gen-tools","version":"1.0.0","scripts":{"show":"node -e \"console.log('v2')\""}}"#,
    );
    run_script(&project, "build");

    assert_eq!(
        runs(&project, "gen"),
        2,
        "tools/gen is the nested lpm's project now"
    );
    assert_eq!(
        runs(&project, "build"),
        2,
        "what gen built is not what build used"
    );
    assert!(
        project.read_file("out/app.txt").contains("v2"),
        "{}",
        project.read_file("out/app.txt")
    );
}

#[test]
fn an_entry_a_hit_turns_down_once_its_folders_were_checked_tells_the_outer_task_nothing() {
    let project = TempProject::empty(
        r#"{"name":"refused-inner","version":"1.0.0","scripts":{"outer":"node outer.js","inner":"node inner.js"}}"#,
    );
    project.write_file(
        "other/package.json",
        r#"{"name":"other","version":"1.0.0"}"#,
    );
    // What inner does depends on a file its key doesn't hold, so one run
    // reads other and a later one, under the same key, doesn't.
    project.write_file(
        "inner.js",
        r#"const fs = require('fs');
const { spawnSync } = require('child_process');
fs.appendFileSync('runs.txt', 'inner\n');
if (fs.readFileSync('mode.txt', 'utf8').trim() === 'other') {
  spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], { cwd: 'other', encoding: 'utf8' });
}
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/inner.txt', 'inner');
"#,
    );
    project.write_file(
        "outer.js",
        &nested_lpm_script("outer", ".", &["run", "inner"]),
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{
            "inner":{"cache":true,"cacheEnv":[],"inputs":["inner.js"],"outputs":["dist/inner.txt"]},
            "outer":{"cache":true,"cacheEnv":[],"inputs":["outer.js"],"outputs":["dist/outer.txt"]}
        }}"#,
    );
    project.write_file("mode.txt", "other");
    run_script(&project, "inner");
    let archives: Vec<std::path::PathBuf> = walkdir_files(&project.cache_dir().join("tasks"))
        .into_iter()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name == "outputs.tar.zst")
        })
        .collect();
    assert_eq!(archives.len(), 1, "{archives:?}");
    std::fs::write(&archives[0], b"not an archive").expect("break inner's entry");
    project.write_file("mode.txt", "alone");

    run_script(&project, "outer");
    assert_eq!(runs(&project, "inner"), 2, "inner's broken entry is a miss");
    give_an_env_project_with_an_override(&project, "other");
    run_script(&project, "outer");

    assert_eq!(
        runs(&project, "outer"),
        1,
        "outer's entry names no folder: the inner run it used read none"
    );
}

/// Every file below `root`.
fn walkdir_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut folders = vec![root.to_owned()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => folders.push(path),
                Ok(kind) if kind.is_file() => files.push(path),
                _ => {}
            }
        }
    }
    files
}

#[cfg(unix)]
#[test]
fn a_task_whose_lpm_started_in_a_folder_an_entry_can_t_name_isn_t_cached() {
    let project = TempProject::empty(
        r#"{"name":"unnamed-folder","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file("odd:name/.keep", "");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "odd:name", &["env", "print"]),
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/gen.txt"]}}}"#,
    );

    let first = run_script(&project, "gen");
    run_script(&project, "gen");

    assert_eq!(runs(&project, "gen"), 2);
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert!(
        stderr.contains("task 'gen' isn't cached")
            && stderr.contains("started in ")
            && stderr.contains("odd:name")
            && stderr.contains("which a cache entry can't name from the task's own folder"),
        "{stderr}"
    );
}

#[test]
fn a_task_whose_nested_lpm_read_overrides_changed_and_put_back_while_it_ran_isn_t_cached() {
    let project = TempProject::empty(
        r#"{"name":"put-back","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file(
        "gen.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
fs.writeFileSync('started', '');
waitFor('replaced');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], {{ encoding: 'utf8' }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/gen.txt', printed.stdout);
fs.writeFileSync('printed', '');
waitFor('restored');
"#
        ),
    );
    for args in [
        &["env", "set", "API_URL=team"][..],
        &["env", "override", "set", "API_URL=fixture-first"],
    ] {
        lpm(&project).args(args).assert().success();
    }
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/**"]}}}),
    );
    let held = lpm_spawnable(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .args(["run", "gen"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start gen");
    wait_for_path(&project.path().join("started"));
    lpm(&project)
        .args(["env", "override", "set", "API_URL=fixture-second"])
        .assert()
        .success();
    project.write_file("replaced", "");
    wait_for_path(&project.path().join("printed"));
    lpm(&project)
        .args(["env", "override", "set", "API_URL=fixture-first"])
        .assert()
        .success();
    project.write_file("restored", "");
    let held = held.wait_with_output().expect("gen ends");
    assert!(
        held.status.success(),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
    assert!(project.read_file("dist/gen.txt").contains("fixture-second"));
    let again = lpm(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .args(["run", "gen"])
        .output()
        .expect("run gen again");

    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(
        runs(&project, "gen"),
        2,
        "what the nested lpm read isn't what the key holds"
    );
    assert!(project.read_file("dist/gen.txt").contains("fixture-first"));
}

#[test]
fn a_task_whose_nested_lpm_reads_a_team_value_its_run_replaces_runs_again_after_it_changes() {
    let project = TempProject::empty(
        r#"{"name":"replaced-value","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    project.write_file("gen.js", &nested_lpm_script("gen", ".", &["env", "print"]));
    lpm(&project)
        .args(["env", "set", "npm_lifecycle_event=fixture-first"])
        .assert()
        .success();
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/**"]}}}),
    );
    let run = || {
        lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", "gen"])
            .assert()
            .success();
    };

    run();
    assert!(
        project.read_file("dist/gen.txt").contains("fixture-first"),
        "the nested lpm prints the stored value the run replaced"
    );
    run();
    assert_eq!(runs(&project, "gen"), 1, "the same values hit the cache");
    lpm(&project)
        .args(["env", "set", "npm_lifecycle_event=fixture-second"])
        .assert()
        .success();
    run();

    assert_eq!(runs(&project, "gen"), 2);
    assert!(project.read_file("dist/gen.txt").contains("fixture-second"));
}

#[test]
fn a_task_whose_nested_lpm_reads_the_project_from_another_lpm_home_isn_t_cached() {
    let project = TempProject::empty(
        r#"{"name":"other-home","version":"1.0.0","scripts":{"gen":"node gen.js"}}"#,
    );
    let other_home = tempfile::tempdir().expect("another LPM home");
    project.write_file(
        "gen.js",
        &format!(
            r#"const fs = require('fs');
const {{ spawnSync }} = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], {{ encoding: 'utf8', env: {{ ...process.env, LPM_HOME: {home} }} }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/gen.txt', printed.stdout + printed.stderr);
"#,
            home = serde_json::to_string(&other_home.path()).expect("home"),
        ),
    );
    for home in [None, Some(other_home.path())] {
        let with_home = |args: &[&str]| {
            let mut command = lpm(&project);
            if let Some(home) = home {
                command.env("LPM_HOME", home);
            }
            command.args(args).assert().success();
        };
        with_home(&["env", "set", "API_URL=team"]);
        with_home(&[
            "env",
            "override",
            "set",
            if home.is_some() {
                "API_URL=fixture-other-home"
            } else {
                "API_URL=fixture-this-home"
            },
        ]);
    }
    extend_lpm_json(
        &project,
        serde_json::json!({"tasks": {"gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/**"]}}}),
    );
    let run = || {
        lpm(&project)
            .env("LPM_TEST_BIN", support::lpm_binary())
            .args(["run", "gen"])
            .assert()
            .success();
    };

    run();
    run();

    assert!(
        project
            .read_file("dist/gen.txt")
            .contains("fixture-other-home")
    );
    assert_eq!(
        runs(&project, "gen"),
        2,
        "the project in another LPM home is another store's, which the key doesn't hold"
    );
}

#[tokio::test]
async fn an_override_that_came_and_went_while_a_task_ran_keeps_its_output_off_every_cache() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
fs.appendFileSync('runs.txt', 'gen\n');
fs.writeFileSync('ready', '');
waitFor('read');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print'], {{ encoding: 'utf8' }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/gen.txt', printed.stdout);
fs.writeFileSync('printed', '');
waitFor('finish');
"#
        ),
    );
    lpm(&project)
        .args(["env", "set", "API_URL=team"])
        .assert()
        .success();
    let gate = |name: &str| project.path().join(name);
    let mut running = support::lpm_spawnable(&project);
    running
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "gen"]);
    let running = running.spawn().expect("run gen");

    wait_for_path(&gate("ready"));
    lpm(&project)
        .env_remove("LPM_PERSONAL_OVERRIDES_MARKER")
        .args(["env", "override", "set", "API_URL=fixture-transient"])
        .assert()
        .success();
    std::fs::write(gate("read"), "").expect("let gen read");
    wait_for_path(&gate("printed"));
    lpm(&project)
        .env_remove("LPM_PERSONAL_OVERRIDES_MARKER")
        .args(["env", "override", "remove", "API_URL"])
        .assert()
        .success();
    std::fs::write(gate("finish"), "").expect("let gen finish");
    let output = running.wait_with_output().expect("gen ended");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .read_file("dist/gen.txt")
            .contains("fixture-transient")
    );
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        0,
        "the read saw an override neither key holds"
    );
    lpm(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "gen"])
        .assert()
        .success();
    assert_eq!(runs(&project, "gen"), 2, "nor is it in the local cache");
    assert!(
        !project
            .read_file("dist/gen.txt")
            .contains("fixture-transient")
    );
}

#[tokio::test]
async fn a_use_reported_while_a_task_s_outputs_are_taken_keeps_them_off_every_cache() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = cached_gen_project(
        &server,
        r#"const fs = require('fs');
const { spawn } = require('child_process');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'team');
spawn(process.execPath, ['late.js'], { detached: true, stdio: 'ignore' }).unref();
"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    let pause = project.path().join("staging-pause");
    project.write_file(
        "late.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
const pause = {pause};
waitFor(pause + '.staging');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], {{ cwd: 'other', encoding: 'utf8' }});
fs.writeFileSync('dist/gen.txt', printed.stdout);
fs.writeFileSync(pause + '.go', '');
"#,
            pause = serde_json::to_string(&pause).expect("pause path"),
        ),
    );

    let output = lpm(&project)
        .env(
            "LPM_TEST_TASK_CACHE_PAUSE",
            format!("staging:{}", pause.display()),
        )
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "gen"])
        .output()
        .expect("run gen");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("dist/gen.txt").contains("fixture-mine"));
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        0,
        "the outputs taken held what a late lpm read"
    );
    assert_eq!(times_said(&output, "task 'gen' isn't cached"), 1);
}

#[test]
fn tasks_kept_out_of_the_cache_for_different_reasons_are_said_once() {
    let project = TempProject::empty(
        r#"{"name":"two-reasons","version":"1.0.0","scripts":{"gen":"node gen.js","list":"node list.js"}}"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    project.write_file(
        "gen.js",
        &nested_lpm_script("gen", "other", &["env", "print", "--env", "staging"]),
    );
    // A temporary folder that's gone, where the nested lpm can make no
    // marker for its own task, so what that task uses can't be told.
    let gone = project.path().join("gone-temporary-folder");
    std::fs::create_dir_all(project.path().join("inner")).expect("inner project");
    std::fs::write(
        project.path().join("inner/package.json"),
        r#"{"name":"inner","version":"1.0.0","scripts":{"inner":"node -e 0"}}"#,
    )
    .expect("inner package.json");
    std::fs::write(
        project.path().join("inner/lpm.json"),
        r#"{"tasks":{"inner":{"cache":true,"outputs":["dist/**"]}}}"#,
    )
    .expect("inner lpm.json");
    project.write_file(
        "list.js",
        &format!(
            r#"const fs = require('fs');
const {{ spawnSync }} = require('child_process');
spawnSync(process.env.LPM_TEST_BIN, ['run', 'inner'], {{ cwd: 'inner', env: {{ ...process.env, TMPDIR: {tmp}, TMP: {tmp}, TEMP: {tmp} }} }});
fs.mkdirSync('dist', {{ recursive: true }});
fs.writeFileSync('dist/list.txt', 'list');
"#,
            tmp = serde_json::to_string(&gone).expect("folder"),
        ),
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({"tasks": {
            "gen": {"cache": true, "inputs": ["gen.js"], "outputs": ["dist/gen.txt"]},
            "list": {"cache": true, "inputs": ["list.js"], "outputs": ["dist/list.txt"]}
        }})
        .to_string(),
    );

    let output = lpm(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .args(["--verbose", "run", "gen", "list"])
        .output()
        .expect("run both");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    for (task, reason) in [
        ("gen", "used another env project"),
        ("list", "can't be told"),
    ] {
        assert!(
            stderr
                .lines()
                .any(|line| line.contains(&format!("task '{task}' isn't cached"))
                    && line.contains(reason)),
            "{task}: {stderr}"
        );
    }
    assert_eq!(
        times_said(&output, "names each task this keeps out of the cache"),
        1,
        "{stderr}"
    );
}

/// A regular file where a marker would be, which no entry can be added to.
fn not_a_marker(project: &TempProject) -> std::path::PathBuf {
    let path = project.path().join("not-a-marker");
    std::fs::write(&path, "").expect("a file where a marker would be");
    path
}

#[test]
fn a_task_whose_marker_can_t_be_made_says_why_it_isn_t_cached() {
    let project = TempProject::empty(
        r#"{"name":"no-marker","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('dist',{recursive:true});require('fs').writeFileSync('dist/out.txt','built');",
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["build.js"],"outputs":["dist/**"]}}}"#,
    );
    let gone = project.path().join("gone-temporary-folder");

    let output = lpm(&project)
        .env("TMPDIR", &gone)
        .env("TMP", &gone)
        .env("TEMP", &gone)
        .args(["run", "build"])
        .output()
        .expect("run build");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("couldn't make the marker") && stderr.contains("gone-temporary-folder"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_task_whose_key_another_lpm_stored_first_is_checked_before_a_dependent_builds_on_it() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let scripts = r#"{"name":"kept-entry","version":"1.0.0","scripts":{"gen":"node gen.js","build":"node build.js"}}"#;
    let project = TempProject::empty(scripts);
    overridden_project(&project, &project.path().join("other"), "other");
    project.write_file("package.json", scripts);
    let pause = project.path().join("storing-pause");
    let go = project.path().join("late-go");
    let done = project.path().join("late-done");
    project.write_file(
        "gen.js",
        r#"const fs = require('fs');
const { spawn } = require('child_process');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'team');
if (fs.existsSync('arm-late')) {
  fs.unlinkSync('arm-late');
  spawn(process.execPath, ['late.js'], { detached: true, stdio: 'ignore' }).unref();
}
"#,
    );
    project.write_file(
        "late.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
waitFor({go});
spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], {{ cwd: 'other', encoding: 'utf8' }});
fs.writeFileSync({done}, '');
"#,
            go = serde_json::to_string(&go).expect("go path"),
            done = serde_json::to_string(&done).expect("done path"),
        ),
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {
                "gen": {"cache": true, "cacheEnv": [], "inputs": ["gen.js", "late.js"], "outputs": ["dist/gen.txt"]},
                "build": {"cache": true, "cacheEnv": [], "dependsOn": ["gen"], "inputs": ["build.js"], "outputs": ["out/**"]}
            }
        })
        .to_string(),
    );
    project.write_file("arm-late", "");
    let held = lpm_spawnable(&project)
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .env(
            "LPM_TEST_TASK_CACHE_PAUSE",
            format!("storing:{}", pause.display()),
        )
        .args(["run", "build"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start the held run");
    wait_for_path(&project.path().join("storing-pause.storing"));

    run_with_remote_cache_in_sibling_checkout(
        &project,
        &["package.json", "lpm.json", "gen.js", "late.js", "build.js"],
        &["run", "gen"],
    );
    std::fs::write(&go, "").expect("let the late lpm run");
    wait_for_path(&done);
    std::fs::write(project.path().join("storing-pause.go"), "").expect("release the held run");
    let held = held.wait_with_output().expect("the held run ends");

    assert!(
        held.status.success(),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        1,
        "only the first run's gen is shared; the held run's isn't cached, so build isn't either"
    );
}

#[tokio::test]
async fn outputs_a_late_lpm_changes_once_they_re_stored_reach_no_dependent_s_upload() {
    let server = MockServer::start().await;
    mount_stateful_remote_cache(&server, RemoteCacheState::default()).await;
    let project = TempProject::empty(
        r#"{"name":"late-change","version":"1.0.0","scripts":{"gen":"node gen.js","build":"node build.js"}}"#,
    );
    overridden_project(&project, &project.path().join("other"), "other");
    project.write_file(
        "package.json",
        r#"{"name":"late-change","version":"1.0.0","scripts":{"gen":"node gen.js","build":"node build.js"}}"#,
    );
    project.write_file(
        "gen.js",
        r#"const fs = require('fs');
const { spawn } = require('child_process');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/gen.txt', 'team');
spawn(process.execPath, ['late.js'], { detached: true, stdio: 'ignore' }).unref();
"#,
    );
    let pause = project.path().join("stored-pause");
    project.write_file(
        "late.js",
        &format!(
            r#"{WAIT_FOR_FILE_JS}const fs = require('fs');
const {{ spawnSync }} = require('child_process');
const pause = {pause};
waitFor(pause + '.stored');
const printed = spawnSync(process.env.LPM_TEST_BIN, ['env', 'print', '--env', 'staging'], {{ cwd: 'other', encoding: 'utf8' }});
fs.writeFileSync('dist/gen.txt', printed.stdout);
fs.writeFileSync(pause + '.go', '');
"#,
            pause = serde_json::to_string(&pause).expect("pause path"),
        ),
    );
    project.write_file(
        "build.js",
        "require('fs').mkdirSync('out',{recursive:true});require('fs').copyFileSync('dist/gen.txt','out/app.txt');",
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({
            "remoteCache": {"enabled": true, "url": format!("{}/v8", server.uri())},
            "tasks": {
                "gen": {"cache": true, "inputs": ["gen.js", "late.js"], "outputs": ["dist/gen.txt"]},
                "build": {"cache": true, "dependsOn": ["gen"], "inputs": ["build.js"], "outputs": ["out/**"]}
            }
        })
        .to_string(),
    );

    let output = lpm(&project)
        .env(
            "LPM_TEST_TASK_CACHE_PAUSE",
            format!("stored:{}", pause.display()),
        )
        .env("LPM_TEST_BIN", support::lpm_binary())
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("run build");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("out/app.txt").contains("fixture-mine"));
    assert_eq!(
        artifact_requests(&server, "PUT").await,
        1,
        "gen's outputs as stored are shared; build used what a late lpm wrote after"
    );
}

/// signal-hook and tokio never give Ctrl+C its default action back once a
/// script run has handled it, so a run waiting on its uploads afterwards
/// must still end on Ctrl+C rather than wait for them.
#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_ends_a_run_waiting_on_its_uploads_after_the_script_finished() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::time::{Duration, Instant};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/v8/artifacts/[a-fA-F0-9]+$"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
        .mount(&server)
        .await;
    let project = remote_cache_project(&server, "");

    let mut child = lpm_spawnable(&project)
        .env("LPM_REMOTE_CACHE_URL", project_remote_cache_url(&project))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .spawn()
        .expect("failed to spawn lpm run build");
    let deadline = Instant::now() + Duration::from_secs(30);
    while artifact_requests(&server, "PUT").await == 0 {
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "the run never started its upload: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(project.path().join("executed-marker").exists());

    assert!(
        std::process::Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let interrupted = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if interrupted.elapsed() >= Duration::from_secs(5) {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "Ctrl+C didn't end the run within 5 seconds: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?}");
}

/// A project whose cached `build` gathers every file it can see but its own
/// results into `dist/all.txt`.
fn gathering_project() -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"gathering","version":"1.0.0","scripts":{"build":"node src/build.js"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "src/build.js",
        r#"const fs = require('fs'), path = require('path');
const read = (dir) => fs.readdirSync(dir).sort().flatMap((name) => {
  const file = path.join(dir, name);
  if (['node_modules', 'dist', '.lpm', '.git'].includes(name)) return [];
  return fs.statSync(file).isDirectory() ? read(file) : [fs.readFileSync(file, 'utf8')];
});
const all = read('.').join('\n');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/all.txt', all);
"#,
    );
    project
}

fn run_build(project: &TempProject) -> String {
    let output = lpm(project)
        .args(["run", "build"])
        .output()
        .expect("run the cached build");
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(output.status.success(), "{printed}");
    printed
}

#[test]
fn cached_build_without_inputs_reruns_when_any_file_git_does_not_ignore_changes() {
    for file in [
        "index.html",
        "public/robots.txt",
        "tests/app.test.js",
        "content/post.md",
        "styles.css",
    ] {
        let project = gathering_project();
        project.write_file(file, "before");
        run_build(&project);
        assert!(
            run_build(&project).contains("restored from cache"),
            "{file}"
        );

        project.write_file(file, "after!");
        run_build(&project);

        let built = project.read_file("dist/all.txt");
        assert!(built.contains("after!"), "{file}: {built}");
    }
}

#[test]
fn cached_build_reruns_when_another_task_s_output_among_the_sources_changes() {
    let project = gathering_project();
    project.write_file(".gitignore", "src/generated/\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"]},"codegen":{"cache":true,"outputs":["src/generated/**","reports/**"]}}}"#,
    );
    project.write_file("src/generated/api.txt", "before");
    project.write_file("reports/lint.txt", "first");
    run_build(&project);
    project.write_file("reports/lint.txt", "second");
    assert!(run_build(&project).contains("restored from cache"));

    project.write_file("src/generated/api.txt", "after!");
    run_build(&project);

    let built = project.read_file("dist/all.txt");
    assert!(built.contains("after!"), "{built}");
}

#[test]
fn a_build_of_files_saved_on_a_whole_second_is_cached() {
    let project = gathering_project();
    project.write_file("index.html", "page");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::File::options()
        .write(true)
        .open(project.path().join("index.html"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(now))
        .unwrap();

    run_build(&project);

    assert!(run_build(&project).contains("restored from cache"));
}

#[test]
fn cached_build_reruns_when_an_env_file_lpm_did_not_load_changes() {
    for config in [
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"]}}}"#,
        r#"{"tasks":{"build":{"cache":true,"inputs":["src/**"],"outputs":["dist/**"]}}}"#,
    ] {
        let project = gathering_project();
        project.write_file("lpm.json", config);
        project.write_file(".gitignore", ".env*\n");
        project.write_file(".env.production", "MODE=first");
        run_build(&project);
        assert!(run_build(&project).contains("restored from cache"));

        project.write_file(".env.production", "MODE=second");
        run_build(&project);

        let built = project.read_file("dist/all.txt");
        assert!(built.contains("MODE=second"), "{config}: {built}");
    }
}

#[test]
fn cached_build_is_reused_when_only_files_git_ignores_change() {
    let project = gathering_project();
    project.write_file(".gitignore", "coverage/\n*.log\n");
    project.write_file("coverage/index.html", "before");
    run_build(&project);

    project.write_file("coverage/index.html", "after");
    project.write_file("debug.log", "noise");
    project.write_file("node_modules/.cache/x", "noise");

    assert!(run_build(&project).contains("restored from cache"));
}

#[test]
fn cached_build_is_reused_in_an_installed_project() {
    let project = gathering_project();
    lpm(&project).arg("install").assert().success();
    assert!(project.file_exists(".lpm/install-hash"));
    run_build(&project);

    assert!(run_build(&project).contains("restored from cache"));
}

#[test]
fn cached_build_reruns_when_code_generated_into_a_source_folder_changes() {
    let project = gathering_project();
    project.write_file(".gitignore", "src/generated/\n");
    project.write_file("src/generated/client.js", "client one");
    run_build(&project);

    project.write_file("src/generated/client.js", "client two");
    run_build(&project);

    let built = project.read_file("dist/all.txt");
    assert!(built.contains("client two"), "{built}");
}

#[test]
fn a_package_without_the_task_reruns_its_dependents_when_files_git_ignores_change() {
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(".git/HEAD", "ref: refs/heads/main\n");
    project.write_file(".gitignore", "dist/\n.env*\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"dependsOn":["^build"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","scripts":{"build":"node build.js"},"dependencies":{"lib":"workspace:*"}}"#,
    );
    project.write_file(
        "packages/app/build.js",
        "const fs = require('fs'); fs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/out.txt', fs.readFileSync('../lib/dist/index.js', 'utf8') + fs.readFileSync('../lib/.env.production', 'utf8'));\n",
    );
    let build = |library: &str, mode: &str| {
        project.write_file("packages/lib/dist/index.js", library);
        project.write_file("packages/lib/.env.production", mode);
        lpm(&project)
            .args(["run", "build", "--filter", "app"])
            .assert()
            .success();
        project.read_file("packages/app/dist/out.txt")
    };

    assert_eq!(build("v=1;", "MODE=one"), "v=1;MODE=one");
    assert_eq!(build("v=2;", "MODE=one"), "v=2;MODE=one");
    assert_eq!(build("v=2;", "MODE=two"), "v=2;MODE=two");
}

#[test]
fn the_contents_of_env_files_leave_no_digest_in_the_cache_folder() {
    use sha2::Digest as _;
    let project = gathering_project();
    project.write_file(".env.production", "SECRET=guessable");
    project.write_file(".ENV.staging", "SECRET=shouted");
    project.write_file(".npmrc", "//registry.example.com/:_authToken=dummy");
    project.write_file("secrets.conf", "SECRET=named");
    project.write_file(
        "package.json",
        r#"{"name":"gathering","version":"1.0.0","scripts":{"build":"node --env-file=secrets.conf src/build.js"}}"#,
    );
    project.write_file("src/other.txt", "ordinary");
    // Only files unchanged for a while have their digest kept.
    std::thread::sleep(std::time::Duration::from_millis(2_200));
    run_build(&project);

    let kept = |content: &str| {
        let digest = sha2::Sha256::digest(content);
        let mut folders = vec![project.home().join(".lpm")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if std::fs::read(&path)
                    .unwrap()
                    .windows(digest.len())
                    .any(|window| window == digest.as_slice())
                {
                    return true;
                }
            }
        }
        false
    };
    assert!(kept("ordinary"), "digests of other inputs are kept");
    assert!(!kept("SECRET=guessable"));
    assert!(!kept("SECRET=shouted"));
    assert!(!kept("SECRET=named"));
    assert!(!kept("//registry.example.com/:_authToken=dummy"));
}

#[test]
fn an_env_file_too_large_to_be_one_does_not_stop_a_cached_task() {
    let project = gathering_project();
    let file = std::fs::File::create(project.path().join(".env.backup")).unwrap();
    file.set_len(17 * 1024 * 1024).unwrap();
    project.write_file(
        "src/build.js",
        "require('fs').mkdirSync('dist');require('fs').writeFileSync('dist/a','')",
    );

    run_build(&project);
}

#[test]
fn a_task_that_changes_a_tracked_file_is_told_which_one_keeps_it_out_of_the_cache() {
    let project = gathering_project();
    project.write_file(
        "src/build.js",
        "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/a.txt','x');fs.mkdirSync('reports',{recursive:true});fs.writeFileSync('reports/size.json',String(Math.random()));",
    );

    let printed = run_build(&project);

    assert!(
        printed.contains("reports/size.json changed while task 'build' ran"),
        "{printed}"
    );
}

#[cfg(unix)]
#[test]
fn cached_build_without_inputs_accepts_links_that_leave_the_package() {
    let project = gathering_project();
    let shared = tempfile::tempdir().unwrap();
    std::fs::write(shared.path().join("one.txt"), "before").unwrap();
    std::os::unix::fs::symlink(shared.path(), project.path().join("shared")).unwrap();
    run_build(&project);
    assert!(run_build(&project).contains("restored from cache"));

    std::fs::write(shared.path().join("one.txt"), "after!").unwrap();
    run_build(&project);

    assert!(project.read_file("dist/all.txt").contains("after!"));
}

#[test]
fn watch_without_inputs_follows_tracked_and_env_files_but_not_ignored_ones() {
    let project = TempProject::empty(
        r#"{"name":"watch-tracked","version":"1.0.0","scripts":{"build":"node src/record.js"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"environments":{"development":{}},"tasks":{"build":{"env":"development"}}}"#,
    );
    project.write_file(".gitignore", "tmp/\n.env.production\n");
    project.write_file(
        "src/record.js",
        "const fs=require('fs');const r=f=>{try{return fs.readFileSync(f,'utf8')}catch{return ''}};fs.appendFileSync('.lpm/events.txt',[r('index.html'),r('.env.production'),r('tmp/x')].join('|')+'\\n');",
    );
    project.write_file_and_sync("index.html", "one");
    let events = project.path().join(".lpm/events.txt");
    let last = || {
        std::fs::read_to_string(&events)
            .unwrap_or_default()
            .lines()
            .last()
            .unwrap_or_default()
            .to_owned()
    };
    let mut watcher = TaskWatcher::start(&project, "build", &[]);
    watcher.wait_until(|| last() == "one||");

    project.write_file_and_sync("index.html", "two");
    watcher.wait_until(|| last() == "two||");
    project.write_file_and_sync(".env.production", "A=1");
    watcher.wait_until(|| last() == "two|A=1|");
    let runs = std::fs::read_to_string(&events).unwrap().lines().count();
    project.write_file_and_sync("tmp/x", "ignored");
    std::thread::sleep(std::time::Duration::from_millis(1500));

    assert_eq!(
        std::fs::read_to_string(&events).unwrap().lines().count(),
        runs,
        "an ignored file must not start a run"
    );
}

/// `wait.js <name> <other>...` marks `name` as started, then waits until
/// every other name is marked.
const WAIT_FOR_OTHERS: &str = r#"const fs = require('fs');
const [name, ...others] = process.argv.slice(2);
fs.mkdirSync('.lpm/started', { recursive: true });
fs.writeFileSync('.lpm/started/' + name, '');
const deadline = Date.now() + 20000;
const poll = () => {
  if (others.every((other) => fs.existsSync('.lpm/started/' + other))) return;
  if (Date.now() > deadline) { console.error(name + ' waited in vain'); process.exit(1); }
  setTimeout(poll, 25);
};
poll();
"#;

#[test]
fn parallel_starts_every_requested_task_even_with_more_tasks_than_processors() {
    let count = std::thread::available_parallelism().unwrap().get() + 2;
    let names: Vec<String> = (0..count).map(|index| format!("server{index}")).collect();
    let scripts: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| {
            let command = format!("node wait.js {name} {}", names.join(" "));
            (name.clone(), command.into())
        })
        .collect();
    let project = TempProject::empty(
        &serde_json::json!({"name": "many-servers", "version": "1.0.0", "scripts": scripts})
            .to_string(),
    );
    project.write_file("wait.js", WAIT_FOR_OTHERS);

    let output = lpm(&project)
        .arg("run")
        .args(&names)
        .arg("--parallel")
        .output()
        .expect("run more long-lived tasks than processors");

    assert!(output.status.success(), "{output:?}");
}

#[test]
fn parallel_starts_the_tasks_a_requested_group_lists_even_past_the_processors() {
    let count = std::thread::available_parallelism().unwrap().get() + 2;
    let names: Vec<String> = (0..count).map(|index| format!("server{index}")).collect();
    let mut tasks: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| {
            let command = format!("node wait.js {name} {}", names.join(" "));
            (name.clone(), serde_json::json!({ "command": command }))
        })
        .collect();
    tasks.insert("dev".into(), serde_json::json!({ "dependsOn": names }));
    let project = TempProject::empty(r#"{"name":"server-group","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &serde_json::json!({ "tasks": tasks }).to_string(),
    );
    project.write_file("wait.js", WAIT_FOR_OTHERS);

    let output = lpm(&project)
        .args(["run", "dev", "--parallel"])
        .output()
        .expect("run a group of long-lived tasks");

    assert!(output.status.success(), "{output:?}");
}

#[test]
fn parallel_starts_a_task_once_its_own_prerequisites_finish() {
    let project = TempProject::empty(
        r#"{"name":"independent-chain","version":"1.0.0","scripts":{"server":"node wait.js server test","build":"node wait.js build","test":"node wait.js test"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"test":{"dependsOn":["build"]}}}"#);
    project.write_file("wait.js", WAIT_FOR_OTHERS);

    let output = lpm(&project)
        .args(["run", "server", "test", "--parallel", "--json"])
        .output()
        .expect("run a server beside a task with a prerequisite");

    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_str(&printed).unwrap();
    let names: Vec<_> = report["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 3, "{report:#}");
    assert_eq!(
        names.last(),
        Some(&"test"),
        "reports list tasks in plan order: {report:#}"
    );
}

#[cfg(unix)]
#[test]
fn watch_stops_on_the_first_stop_signal_while_a_task_runs() {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let project = TempProject::empty(
            r#"{"name":"watch-stop","version":"1.0.0","scripts":{"serve":"node serve.js"}}"#,
        );
        project.write_file(
            "serve.js",
            "require('fs').writeFileSync('.lpm/up','');setInterval(()=>{},1000);",
        );
        let mut watcher = TaskWatcher::start(&project, "serve", &[]);
        let up = project.path().join(".lpm/up");
        watcher.wait_until(|| up.exists());

        // SAFETY: the watcher is this test's own child and still running.
        assert_eq!(unsafe { libc::kill(watcher.child.id() as i32, signal) }, 0);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            if let Some(status) = watcher.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "signal {signal} must end the watch, not only its task"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(128 + signal), "{status:?}");
        let log = std::fs::read_to_string(&watcher.diagnostics).unwrap();
        assert!(!log.contains("Waiting for changes"), "{log}");
    }
}

#[cfg(unix)]
#[test]
fn a_stop_signal_ends_a_watched_group_before_its_next_task() {
    for options in [&[][..], &["--stream"][..]] {
        let project = TempProject::empty(
            r#"{"name":"watch-group","version":"1.0.0","scripts":{"first":"node first.js","second":"node second.js"}}"#,
        );
        project.write_file(
            "lpm.json",
            r#"{"tasks":{"all":{"dependsOn":["first","second"]}}}"#,
        );
        project.write_file(
            "first.js",
            "require('fs').writeFileSync('.lpm/up','');setInterval(()=>{},1000);",
        );
        project.write_file(
            "second.js",
            "require('fs').writeFileSync('.lpm/second','');",
        );
        let mut options = options.to_vec();
        options.push("--no-bail");
        let mut watcher = TaskWatcher::start(&project, "all", &options);
        let up = project.path().join(".lpm/up");
        watcher.wait_until(|| up.exists());

        // SAFETY: the watcher is this test's own child and still running.
        assert_eq!(
            unsafe { libc::kill(watcher.child.id() as i32, libc::SIGTERM) },
            0
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while watcher.child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "{options:?}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        assert!(!project.file_exists(".lpm/second"), "{options:?}");
    }
}

#[cfg(unix)]
#[test]
fn bail_counts_a_failure_that_ended_while_another_tasks_output_was_printed() {
    let project = TempProject::empty(
        r#"{"name":"bail","version":"1.0.0","scripts":{"bad":"node bad.js","fast":"node fast.js","late":"node late.js"}}"#,
    );
    project.write_file("lpm.json", r#"{"tasks":{"late":{"dependsOn":["fast"]}}}"#);
    project.write_file(".lpm/.keep", "");
    project.write_file(
        "fast.js",
        "process.stdout.write('x'.repeat(512 * 1024), () => require('fs').writeFileSync('.lpm/fast', ''));",
    );
    project.write_file(
        "bad.js",
        "const fs = require('fs');const i = setInterval(() => { if (fs.existsSync('.lpm/fast')) { clearInterval(i); setTimeout(() => { fs.writeFileSync('.lpm/bad', ''); process.exit(1); }, 500); } }, 20);",
    );
    project.write_file("late.js", "require('fs').writeFileSync('.lpm/late', '');");
    let mut run = support::lpm_spawnable(&project)
        .args(["run", "-p", "bad", "late"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !project.file_exists(".lpm/bad") {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let mut printed = Vec::new();
    std::io::Read::read_to_end(run.stdout.as_mut().unwrap(), &mut printed).unwrap();

    assert!(!run.wait().unwrap().success());
    assert!(!project.file_exists(".lpm/late"));
}

#[cfg(unix)]
fn write_script_shell(directory: &std::path::Path, name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(directory).unwrap();
    let shell = directory.join(name);
    std::fs::write(
        &shell,
        "#!/bin/sh\nCHOSEN_SHELL=\"$0\"\nexport CHOSEN_SHELL\nexec /bin/sh \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    shell
}

#[cfg(unix)]
#[test]
fn cached_build_reruns_when_the_script_shell_changes_in_place() {
    let project = gathering_project();
    let folder = tempfile::tempdir().unwrap();
    let shell = write_script_shell(folder.path(), "chosen");
    project.write_file(".npmrc", &format!("script-shell={}\n", shell.display()));
    run_build(&project);
    assert!(run_build(&project).contains("restored from cache"));

    let changed = std::fs::read_to_string(&shell).unwrap() + "# changed\n";
    std::fs::write(&shell, changed).unwrap();

    assert!(!run_build(&project).contains("restored from cache"));
}

#[cfg(unix)]
#[test]
fn scripts_run_in_the_shell_npmrc_names() {
    let project = TempProject::empty(
        r#"{"name":"script-shell","version":"1.0.0","scripts":{"show":"echo \"shell=$CHOSEN_SHELL\"","simple":"node show.js"}}"#,
    );
    project.write_file("show.js", "console.log('shell='+process.env.CHOSEN_SHELL)");
    let shell = write_script_shell(&project.path().join("tools"), "chosen");
    project.write_file(".npmrc", &format!("script-shell={}\n", shell.display()));

    for script in ["show", "simple"] {
        let output = lpm(&project).args(["run", script]).output().unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(
            printed.contains(&format!("shell={}", shell.display())),
            "{script}: {output:?}"
        );
    }

    project.write_file(".npmrc", "script-shell=no-such-shell-anywhere\n");
    let output = lpm(&project).args(["run", "show"]).output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no-such-shell-anywhere"),
        "{output:?}"
    );

    project.write_file(".npmrc", "script-shell=${A_TOKEN}\n");
    for script in ["show", "simple"] {
        let output = lpm(&project)
            .args(["run", script])
            .env("A_TOKEN", "npm_a1b2c3d4e5")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let printed = [output.stdout, output.stderr].concat();
        let printed = String::from_utf8_lossy(&printed);
        assert!(!printed.contains("npm_a1b2c3d4e5"), "{printed}");
        assert!(printed.contains("${A_TOKEN}"), "{printed}");
    }
}

#[cfg(unix)]
#[test]
fn a_cached_task_needs_a_shell_that_can_run() {
    use std::os::unix::fs::PermissionsExt as _;
    let project = gathering_project();
    let shell = project.home().join("my-sh");
    std::fs::write(&shell, "#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
    let set_mode = |mode| {
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o755);
    project.write_file(".npmrc", &format!("script-shell={}\n", shell.display()));
    run_build(&project);

    set_mode(0o644);
    let output = lpm(&project).args(["run", "build"]).output().unwrap();

    assert!(!output.status.success(), "{output:?}");
}

#[cfg(unix)]
#[test]
fn a_dependency_cannot_supply_the_shell_npmrc_names() {
    let project = TempProject::empty(
        r#"{"name":"script-shell-bin","version":"1.0.0","scripts":{"show":"echo ran"}}"#,
    );
    write_script_shell(&project.path().join("node_modules/.bin"), "planted-shell");
    project.write_file(".npmrc", "script-shell=planted-shell\n");

    let output = lpm(&project).args(["run", "show"]).output().unwrap();

    assert!(!output.status.success(), "{output:?}");
}

#[test]
fn a_build_that_read_an_input_before_it_was_put_back_is_not_cached() {
    let project = gathering_project();
    project.write_file("src/in.txt", "first");
    project.write_file(
        "src/build.js",
        "const fs = require('fs');fs.writeFileSync('src/in.txt', 'temporary');fs.mkdirSync('dist', { recursive: true });fs.writeFileSync('dist/out.txt', fs.readFileSync('src/in.txt'));fs.writeFileSync('src/in.txt', 'first');",
    );

    let printed = run_build(&project);

    assert!(printed.contains("src/in.txt changed while"), "{printed}");
    assert!(!run_build(&project).contains("restored from cache"));
}

/// Loads `.env`, `.env.local` and `.env.<mode>` as Vite, Next and Vitest do:
/// never replacing a variable it was started with, and Vite and Vitest only
/// names that start with `VITE_`. Records the values it ends up with, and the
/// names it was started with.
const ENV_FILE_TOOL: &str = r#"const fs = require('fs');
const tool = require('path').basename(__filename, '.js');
const words = process.argv.slice(2);
const mode = words.includes('--mode') ? words[words.indexOf('--mode') + 1]
  : words.includes('build') ? 'production'
  : tool === 'vitest' ? 'test' : 'development';
const files = ['.env', '.env.local', `.env.${mode}`].filter((file) => fs.existsSync(file));
const loaded = {};
for (const file of files)
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const at = line.indexOf('=');
    if (at > 0 && (tool === 'next' || line.startsWith('VITE_'))) loaded[line.slice(0, at)] = line.slice(at + 1);
  }
const names = ['VITE_API', 'VITE_URL', 'VITE_ONLY', 'SECRET'];
const values = Object.fromEntries(names.map((name) => [name, process.env[name] ?? loaded[name]]));
fs.mkdirSync('.lpm', { recursive: true });
fs.writeFileSync('.lpm/seen.json', JSON.stringify({ ...values, given: names.filter((name) => name in process.env) }));
"#;

fn env_file_project(scripts: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{"name":"env-files","version":"1.0.0","scripts":{scripts}}}"#
    ));
    for tool in ["vite", "vitest", "next"] {
        project.write_file(
            &format!("tools/node_modules/{tool}/{tool}.js"),
            ENV_FILE_TOOL,
        );
    }
    project.write_file(
        ".env",
        "VITE_API=base\nVITE_URL=https://${HOST}/v1\nVITE_ONLY=base\nSECRET=base\n",
    );
    project.write_file(
        ".env.production",
        "VITE_API=production\nSECRET=production\n",
    );
    project.write_file(".env.test", "VITE_API=test\nSECRET=test\n");
    project
}

fn seen(project: &TempProject) -> serde_json::Value {
    serde_json::from_str(&project.read_file(".lpm/seen.json")).unwrap()
}

const VITE_BUILD: &str = r#"{"go":"node tools/node_modules/vite/vite.js build"}"#;

#[test]
fn a_tool_that_loads_env_files_by_mode_gets_the_value_of_its_own_mode() {
    for (case, script, expected) in [
        (
            "Vite builds for production, and doesn't load the secret",
            "node tools/node_modules/vite/vite.js build",
            serde_json::json!({"VITE_API": "production", "SECRET": "base", "given": ["VITE_ONLY", "SECRET"]}),
        ),
        (
            "Next loads every name",
            "node -e 0 && node tools/node_modules/next/next.js build",
            serde_json::json!({"VITE_API": "production", "SECRET": "production", "given": ["VITE_ONLY"]}),
        ),
        (
            "Vitest runs in the test mode",
            "node tools/node_modules/vitest/vitest.js run",
            serde_json::json!({"VITE_API": "test", "SECRET": "base", "given": ["VITE_ONLY", "SECRET"]}),
        ),
        (
            "a folder change of a subshell ends with it",
            "(cd tools && node -e 0) && node tools/node_modules/next/next.js build",
            serde_json::json!({"VITE_API": "production", "SECRET": "production", "given": ["VITE_ONLY"]}),
        ),
        (
            "a mode without a file",
            "node tools/node_modules/vite/vite.js build --mode staging",
            serde_json::json!({"VITE_API": "base", "SECRET": "base", "given": ["VITE_API", "VITE_ONLY", "SECRET"]}),
        ),
    ] {
        for flags in [&[][..], &["--stream"][..], &["--json"][..]] {
            let project = env_file_project(&serde_json::json!({ "go": script }).to_string());

            let output = lpm(&project)
                .args(["run", "go"])
                .args(flags)
                .output()
                .unwrap();

            assert!(output.status.success(), "{case}: {output:?}");
            let seen = seen(&project);
            for name in ["VITE_API", "SECRET", "given"] {
                assert_eq!(
                    seen[name], expected[name],
                    "{case} {flags:?}, {name}: {seen}"
                );
            }
            assert_eq!(
                seen["VITE_URL"], "https://${HOST}/v1",
                "the tool expands it: {seen}"
            );
        }
    }
}

#[test]
fn a_task_command_and_its_hooks_leave_env_files_to_their_tool() {
    let project = env_file_project("{}");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"go":{"command":"node tools/node_modules/vite/vite.js build"}}}"#,
    );
    lpm(&project).args(["run", "go"]).assert().success();
    assert_eq!(seen(&project)["VITE_API"], "production");

    let project = env_file_project(
        r#"{"prego":"node tools/node_modules/vite/vite.js build","go":"node -e \"process.exit(process.env.VITE_API==='base'?0:1)\""}"#,
    );
    lpm(&project).args(["run", "go"]).assert().success();
    assert_eq!(seen(&project)["VITE_API"], "production");
}

#[test]
fn a_config_that_loads_every_name_gets_the_secret_of_its_mode() {
    let project = env_file_project(VITE_BUILD);
    project.write_file(
        "vite.config.ts",
        "import { defineConfig, loadEnv } from 'vite'\nexport default defineConfig(({ mode }) => ({ define: loadEnv(mode, process.cwd(), '') }))\n",
    );

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(seen(&project)["given"], serde_json::json!(["VITE_ONLY"]));
}

#[test]
fn a_cached_build_reruns_when_an_env_file_its_tool_loads_elsewhere_changes() {
    let outside = tempfile::tempdir().unwrap();
    let outside_name = outside.path().file_name().unwrap().to_str().unwrap();
    for (script, config) in [
        (
            "node tools/node_modules/vite/vite.js build",
            "export default { envDir: '../OUTSIDE' }",
        ),
        (
            "node tools/node_modules/vite/vite.js build",
            "export default { envDir: 'hidden' }",
        ),
        ("node --env-file=../OUTSIDE/.env.production show.js", ""),
    ] {
        let [script, config] = [script, config].map(|text| text.replace("OUTSIDE", outside_name));
        for inputs in [r#""inputs":["vite.config.ts"],"#, ""] {
            let project = env_file_project(&serde_json::json!({ "go": script }).to_string());
            let show = "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out',process.env.VITE_API??'')";
            project.write_file("show.js", show);
            project.write_file(
                "lpm.json",
                &format!(
                    r#"{{"tasks":{{"go":{{"cache":true,{inputs}"outputs":["dist/**",".lpm/seen.json"]}}}}}}"#
                ),
            );
            project.write_file("vite.config.ts", &config);
            project.write_file(".gitignore", "hidden/\n");
            let folders = [outside.path().to_path_buf(), project.path().join("hidden")];
            let set = |value: &str| {
                for folder in &folders {
                    std::fs::create_dir_all(folder).unwrap();
                    std::fs::write(
                        folder.join(".env.production"),
                        format!("VITE_API={value}\n"),
                    )
                    .unwrap();
                }
            };
            let run = || {
                let output = lpm(&project).args(["run", "go"]).output().unwrap();
                assert!(output.status.success(), "{output:?}");
                [output.stdout, output.stderr].concat()
            };
            let is_restored =
                |output: Vec<u8>| String::from_utf8_lossy(&output).contains("restored from cache");
            set("first");
            run();
            assert!(is_restored(run()), "{script} {config} {inputs}");

            set("second");

            assert!(!is_restored(run()), "{script} {config} {inputs}");
        }
    }
}

#[test]
fn a_cached_build_reruns_when_a_config_elsewhere_leaves_other_names_to_its_tool() {
    let outside = tempfile::tempdir().unwrap();
    let config = outside.path().join("custom.js");
    let script = format!(
        "node tools/node_modules/vite/vite.js build --config ../{}/custom.js",
        outside.path().file_name().unwrap().to_str().unwrap()
    );
    let project = env_file_project(&serde_json::json!({ "go": script }).to_string());
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"go":{"cache":true,"outputs":[".lpm/seen.json"]}}}"#,
    );
    let run = || {
        lpm(&project).args(["run", "go"]).assert().success();
        seen(&project)["SECRET"].clone()
    };
    std::fs::write(&config, "export default { envPrefix: 'VITE_' }").unwrap();
    assert_eq!(run(), "base");

    std::fs::write(&config, "export default { envPrefix: 'SEC' }").unwrap();

    assert!(run().is_null(), "the tool sets the name itself");
}

#[cfg(unix)]
#[test]
fn a_cached_task_reruns_when_an_env_file_reached_back_out_of_a_link_changes() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir(outside.path().join("x")).unwrap();
    let project = env_file_project(r#"{"go":"node --env-file=link/../prod.env show.js"}"#);
    std::os::unix::fs::symlink(outside.path().join("x"), project.path().join("link")).unwrap();
    project.write_file("show.js", "const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out',process.env.A)");
    project.write_file(".gitignore", "link\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"go":{"cache":true,"outputs":["dist/**"]}}}"#,
    );
    let run = |value: &str| {
        std::fs::write(outside.path().join("prod.env"), format!("A={value}\n")).unwrap();
        lpm(&project).args(["run", "go"]).assert().success();
        project.read_file("dist/out")
    };

    assert_eq!(run("first"), "first");
    assert_eq!(run("second"), "second");
}

#[test]
fn an_env_file_lpm_cannot_read_does_not_stop_a_run() {
    let project = env_file_project(VITE_BUILD);
    std::fs::write(
        project.path().join(".env.production.gpg"),
        [0xff, 0xfe, 0x00],
    )
    .unwrap();
    std::fs::write(project.path().join(".env.staging"), [0xff, 0xfe, 0x00]).unwrap();

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(seen(&project)["VITE_API"], "production");
}

#[test]
fn a_quote_nothing_closes_leaves_the_variables_after_it() {
    let project = env_file_project(r#"{"go":"node show.js"}"#);
    project.write_file(
        "show.js",
        "require('fs').writeFileSync('seen.txt', [process.env.NOTE, process.env.HINT, process.env.API].join('|'))",
    );
    project.write_file(".env", "NOTE=`unclosed\nHINT=\"open\nAPI=base\n");

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(project.read_file("seen.txt"), "`unclosed|\"open|base");
}

#[test]
fn an_environment_the_user_chose_reaches_a_tool_that_loads_env_files() {
    let project = env_file_project(VITE_BUILD);
    project.write_file(".env.staging", "VITE_API=staging\n");

    lpm(&project)
        .args(["run", "go", "--env", "staging"])
        .assert()
        .success();
    assert_eq!(seen(&project)["VITE_API"], "staging");

    project.write_file("lpm.json", r#"{"tasks":{"go":{"env":"staging"}}}"#);
    lpm(&project).args(["run", "go"]).assert().success();
    assert_eq!(seen(&project)["VITE_API"], "staging");
}

#[test]
fn stored_and_service_values_reach_a_tool_that_loads_env_files() {
    let project = env_file_project(VITE_BUILD);
    lpm(&project)
        .args(["env", "set", "VITE_API=stored"])
        .assert()
        .success();

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(seen(&project)["VITE_API"], "stored");
}

#[test]
fn a_schema_default_does_not_replace_a_value_from_the_tool_s_own_env_file() {
    let project = env_file_project(VITE_BUILD);
    project.write_file(".env", "VITE_ONLY=base\n");
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"VITE_API":{"client":true,"default":"from-schema"}}}}"#,
    );

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(seen(&project)["VITE_API"], "production");
}

#[test]
fn a_required_value_that_env_provides_is_still_checked_for_a_tool() {
    let project = env_file_project(VITE_BUILD);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"VITE_API":{"client":true,"required":true}}}}"#,
    );
    lpm(&project).args(["run", "go"]).assert().success();

    project.write_file(".env", "VITE_ONLY=base\n");
    let output = lpm(&project).args(["run", "go"]).output().unwrap();
    assert!(!output.status.success(), "{output:?}");
}

#[test]
fn a_plain_script_still_gets_every_value_from_env() {
    let project = env_file_project(r#"{"go":"node show.js"}"#);
    project.write_file(
        "show.js",
        "require('fs').writeFileSync('seen.txt', process.env.API + ' ' + process.env.PORT)",
    );
    project.write_file(".env", "API=base\nPORT=3000 # dev port\n");

    lpm(&project).args(["run", "go"]).assert().success();

    assert_eq!(project.read_file("seen.txt"), "base 3000");
}

#[test]
fn a_file_node_is_told_to_load_wins_over_env() {
    for (case, script, forwarded) in [
        (
            "in the script",
            "node --env-file=prod.conf show.cjs",
            &[][..],
        ),
        (
            "in arguments passed on",
            "node",
            &["--", "--env-file=prod.conf", "show.cjs"][..],
        ),
    ] {
        let project = env_file_project(&serde_json::json!({ "go": script }).to_string());
        project.write_file("prod.conf", "SECRET=production\n");
        project.write_file(
            "show.cjs",
            "require('fs').writeFileSync('seen.txt', process.env.SECRET + ' ' + process.env.VITE_ONLY)",
        );

        lpm(&project)
            .args(["run", "go"])
            .args(forwarded)
            .assert()
            .success();

        assert_eq!(project.read_file("seen.txt"), "production base", "{case}");
    }
}

#[test]
fn lpm_dev_leaves_env_files_to_the_server_that_loads_them() {
    for (case, scripts, config) in [
        (
            "a dev script",
            r#"{"dev":"node tools/node_modules/vite/vite.js && node wait.js"}"#,
            "{}",
        ),
        (
            "a service",
            "{}",
            r#"{"services":{"web":{"command":"node tools/node_modules/vite/vite.js && node wait.js"},"other":{"command":"node wait.js"}}}"#,
        ),
    ] {
        let project = env_file_project(scripts);
        project.write_file("wait.js", "setInterval(() => {}, 1000)");
        project.write_file(".env.development", "VITE_API=development\n");
        project.write_file("lpm.json", config);
        let file = project.path().join(".lpm/seen.json");

        let mut session = TaskWatcher::start_command(&project, &["dev", "--no-open"], &[]);
        session.wait_until(|| file.exists() && !std::fs::read(&file).unwrap().is_empty());

        assert_eq!(seen(&project)["VITE_API"], "development", "{case}");
    }
}

#[test]
fn a_service_with_its_own_folder_gets_the_values_of_that_folder() {
    let project = env_file_project("{}");
    project.write_file("wait.js", "setInterval(() => {}, 1000)");
    project.write_file("web/.env.development", "VITE_API=web\n");
    project.write_file(
        "lpm.json",
        r#"{"services":{"web":{"command":"node ../tools/node_modules/vite/vite.js && node ../wait.js","cwd":"web"},"other":{"command":"node wait.js"}}}"#,
    );
    let file = project.path().join("web/.lpm/seen.json");

    let mut session = TaskWatcher::start_command(&project, &["dev", "--no-open"], &[]);
    session.wait_until(|| file.exists() && !std::fs::read(&file).unwrap().is_empty());

    let seen: serde_json::Value =
        serde_json::from_str(&project.read_file("web/.lpm/seen.json")).unwrap();
    assert_eq!(seen["VITE_API"], "web", "{seen}");
    assert_eq!(seen["VITE_ONLY"], "base", "{seen}");
}

#[test]
fn run_passes_app_vars_and_node_options_by_default_strips_publish_tokens_and_supports_scrub_env() {
    let project = TempProject::empty(
        r#"{
            "name": "env-boundary-test",
            "version": "1.0.0",
            "scripts": {
                "dump": "node dump.js"
            }
        }"#,
    );
    project.write_file(
        "dump.js",
        r#"
const fs = require('fs');
fs.writeFileSync('out.json', JSON.stringify({
  vite: process.env.VITE_MAPS_KEY || null,
  next: process.env.NEXT_PUBLIC_API_KEY || null,
  nodeOptions: process.env.NODE_OPTIONS || null,
  lpmToken: process.env.LPM_TOKEN || null,
  githubToken: process.env.GITHUB_TOKEN || null,
  npmToken: process.env.NPM_TOKEN || null,
}));
"#,
    );

    let default_out = lpm(&project)
        .env("VITE_MAPS_KEY", "maps-public-123")
        .env("NEXT_PUBLIC_API_KEY", "next-public-456")
        .env("NODE_OPTIONS", "--max-old-space-size=4096")
        .env("LPM_TOKEN", "lpm-secret-value-never-print")
        .env("GITHUB_TOKEN", "ghp-secret-value-never-print")
        .env("NPM_TOKEN", "npm-secret-value-never-print")
        .args(["run", "dump"])
        .output()
        .expect("run lpm run dump");
    assert!(
        default_out.status.success(),
        "default lpm run must succeed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&default_out.stdout),
        String::from_utf8_lossy(&default_out.stderr),
    );
    let dumped: serde_json::Value =
        serde_json::from_str(&project.read_file("out.json")).expect("parse out.json");
    assert_eq!(dumped["vite"], serde_json::json!("maps-public-123"));
    assert_eq!(dumped["next"], serde_json::json!("next-public-456"));
    assert_eq!(
        dumped["nodeOptions"],
        serde_json::json!("--max-old-space-size=4096")
    );
    assert_eq!(dumped["lpmToken"], serde_json::Value::Null);
    assert_eq!(dumped["githubToken"], serde_json::Value::Null);
    assert_eq!(dumped["npmToken"], serde_json::Value::Null);

    let stderr = String::from_utf8_lossy(&default_out.stderr);
    assert!(
        stderr.contains("LPM_TOKEN")
            && stderr.contains("GITHUB_TOKEN")
            && stderr.contains("NPM_TOKEN"),
        "stderr must name stripped credentials:\n{stderr}"
    );
    assert!(
        !stderr.contains("lpm-secret-value-never-print")
            && !stderr.contains("ghp-secret-value-never-print")
            && !stderr.contains("npm-secret-value-never-print"),
        "stderr must never leak stripped credential values:\n{stderr}"
    );

    // --json reports stripped_env names (never values).
    let json_out = lpm(&project)
        .env("VITE_MAPS_KEY", "maps-public-123")
        .env("LPM_TOKEN", "lpm-secret-value-never-print")
        .args(["--json", "run", "dump"])
        .output()
        .expect("run lpm --json run dump");
    assert!(json_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid run JSON");
    assert_eq!(json["stripped_env"], serde_json::json!(["LPM_TOKEN"]));
    insta::assert_json_snapshot!(
        json,
        {
            ".duration_ms" => "[duration]",
            ".tasks[0].duration_ms" => "[duration]",
        },
        @r#"
    {
      "success": true,
      "tasks": [
        {
          "name": "dump",
          "success": true,
          "cached": false,
          "skipped": false,
          "duration_ms": "[duration]"
        }
      ],
      "total": 1,
      "passed": 1,
      "failed": 0,
      "skipped": 0,
      "cached": 0,
      "duration_ms": "[duration]",
      "stripped_env": [
        "LPM_TOKEN"
      ]
    }
    "#
    );

    // --scrub-env enables strict scrubbing of app *_KEY vars and NODE_OPTIONS too.
    let scrub_out = lpm(&project)
        .env("VITE_MAPS_KEY", "maps-public-123")
        .env("NODE_OPTIONS", "--max-old-space-size=4096")
        .env("LPM_TOKEN", "lpm-secret-value-never-print")
        .args(["run", "--scrub-env", "dump"])
        .output()
        .expect("run lpm run --scrub-env dump");
    assert!(
        scrub_out.status.success(),
        "--scrub-env must succeed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&scrub_out.stdout),
        String::from_utf8_lossy(&scrub_out.stderr),
    );
    let scrubbed: serde_json::Value =
        serde_json::from_str(&project.read_file("out.json")).expect("parse scrubbed out.json");
    assert_eq!(scrubbed["vite"], serde_json::Value::Null);
    assert_eq!(scrubbed["nodeOptions"], serde_json::Value::Null);
    assert_eq!(scrubbed["lpmToken"], serde_json::Value::Null);
}

#[test]
fn run_task_cache_splits_on_passed_app_env_var_value() {
    let project = TempProject::empty(
        r#"{"name":"env-cache-split","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["build.js","package.json"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/key.txt', process.env.VITE_MAPS_KEY || 'missing');
"#,
    );

    let first = lpm(&project)
        .env("VITE_MAPS_KEY", "key-alpha")
        .args(["run", "build"])
        .output()
        .expect("first cached build");
    assert!(first.status.success());
    assert_eq!(project.read_file("dist/key.txt"), "key-alpha");

    // Different passed app var must miss the task cache and rebuild.
    let second = lpm(&project)
        .env("VITE_MAPS_KEY", "key-beta")
        .args(["run", "build"])
        .output()
        .expect("second build with changed VITE_MAPS_KEY");
    assert!(second.status.success());
    assert!(
        !String::from_utf8_lossy(&second.stderr).contains("restored from cache"),
        "changed VITE_MAPS_KEY must split cache key:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(project.read_file("dist/key.txt"), "key-beta");

    // Repeating with the first value restores the first cached output.
    let third = lpm(&project)
        .env("VITE_MAPS_KEY", "key-alpha")
        .args(["run", "build"])
        .output()
        .expect("third build repeating key-alpha");
    assert!(third.status.success());
    assert!(
        String::from_utf8_lossy(&third.stderr).contains("restored from cache"),
        "repeating VITE_MAPS_KEY=key-alpha must hit cache:\n{}",
        String::from_utf8_lossy(&third.stderr)
    );
    assert_eq!(project.read_file("dist/key.txt"), "key-alpha");

    // --scrub-env must not reuse an output built without scrubbing even when cacheEnv is [].
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js","package.json"],"outputs":["dist/**"]}}}"#,
    );
    let unscrubbed = lpm(&project)
        .env("VITE_MAPS_KEY", "key-secret-in-output")
        .args(["run", "build"])
        .output()
        .expect("build with cacheEnv [] and VITE_MAPS_KEY");
    assert!(unscrubbed.status.success());
    assert_eq!(project.read_file("dist/key.txt"), "key-secret-in-output");

    let scrubbed = lpm(&project)
        .env("VITE_MAPS_KEY", "key-secret-in-output")
        .args(["run", "--scrub-env", "build"])
        .output()
        .expect("build with --scrub-env");
    assert!(scrubbed.status.success());
    assert_eq!(
        project.read_file("dist/key.txt"),
        "missing",
        "--scrub-env must not restore a cached output built under ProjectCommand"
    );
}

#[test]
fn nested_lpm_run_inside_typescript_file_does_not_crash_on_inherited_ts_loader() {
    let project = TempProject::empty(
        r#"{"name":"nested-ts-run","version":"1.0.0","scripts":{"show":"node -e \"console.log('nested-ok')\""}}"#,
    );
    project.write_file(
        "orchestrate.ts",
        r#"
import { execFileSync } from 'node:child_process';
const lpmBin: string = process.env.TEST_LPM_BIN!;
const out = execFileSync(lpmBin, ['run', 'show'], { encoding: 'utf8' });
console.log('outer:' + out.trim());
"#,
    );

    let bin_path = lpm(&project).get_program().to_os_string();
    let output = lpm(&project)
        .env("TEST_LPM_BIN", bin_path)
        .args(["orchestrate.ts"])
        .output()
        .expect("run orchestrate.ts invoking nested lpm run");
    assert!(
        output.status.success(),
        "nested lpm run inside a TS script must succeed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("outer:nested-ok"),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn run_forwards_unknown_flags_after_script_and_rejects_unknown_flags_before_script() {
    let project = TempProject::empty(
        r#"{
            "name": "run-smart-forwarding",
            "version": "1.0.0",
            "scripts": {
                "build.types": "node print-args.js"
            }
        }"#,
    );
    project.write_file(
        "print-args.js",
        "console.log(JSON.stringify({env: process.env.APP_MODE || '', argv: process.argv.slice(2)}));\n",
    );
    project.write_file(".env.staging", "APP_MODE=from-staging\n");

    let forwarded = lpm(&project)
        .args([
            "run",
            "build.types",
            "--env",
            "staging",
            "--pretty",
            "--env",
            "script-arg",
        ])
        .output()
        .expect("run script with mixed LPM and script flags");
    assert!(
        forwarded.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&forwarded.stderr)
    );
    let stdout = String::from_utf8_lossy(&forwarded.stdout);
    let parsed: serde_json::Value = serde_json::from_str(
        stdout
            .lines()
            .rev()
            .find(|line| line.trim_start().starts_with('{'))
            .expect("script should print JSON line"),
    )
    .expect("valid JSON");
    assert_eq!(parsed["env"], "from-staging");
    assert_eq!(
        parsed["argv"],
        serde_json::json!(["--pretty", "--env", "script-arg"])
    );

    let before_script = lpm(&project)
        .args(["run", "--pretty", "build.types"])
        .output()
        .expect("run with unknown flag before script");
    assert_eq!(
        before_script.status.code(),
        Some(2),
        "unknown flag before script must exit with usage code 2"
    );
    let stderr = String::from_utf8_lossy(&before_script.stderr);
    assert!(
        !stderr.contains("suggestion"),
        "unrelated flag suggestion must not appear:\n{stderr}"
    );
    assert!(
        stderr.contains("lpm run <script> --pretty"),
        "hint must explain how to forward the flag:\n{stderr}"
    );
}

#[test]
fn run_fails_closed_on_missing_env_or_configured_env_file_with_escape_hatch() {
    let project = TempProject::empty(
        r#"{
            "name": "missing-env-fail-closed",
            "version": "1.0.0",
            "scripts": {
                "show": "node -e \"console.log('DB=' + (process.env.DB || 'unset'))\""
            }
        }"#,
    );
    project.write_file(".env", "DB=dev-database\n");
    project.write_file(".env.staging", "DB=staging-database\n");

    let typo = lpm(&project)
        .args(["run", "show", "--env", "stagng", "--json"])
        .output()
        .expect("run with misspelled --env");
    assert!(!typo.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&typo.stdout).expect("json error envelope");
    assert_eq!(envelope["error_code"], "env_not_found");
    assert_eq!(envelope["did_you_mean"], "staging");
    assert!(
        envelope["available"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == "staging")),
        "available should include staging: {envelope}"
    );

    let allowed = lpm(&project)
        .args(["run", "show", "--env", "stagng", "--allow-missing-env"])
        .output()
        .expect("run with --allow-missing-env");
    assert!(
        allowed.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(String::from_utf8_lossy(&allowed.stdout).contains("DB=dev-database"));

    project.write_file("lpm.json", r#"{"env":{"migrate":".env.stagng"}}"#);
    let missing_file = lpm(&project)
        .args([
            "run",
            "show",
            "--env",
            "migrate",
            "--allow-missing-env",
            "--json",
        ])
        .output()
        .expect("run with missing configured file");
    assert!(!missing_file.status.success());
    let configured_envelope: serde_json::Value =
        serde_json::from_slice(&missing_file.stdout).expect("json error envelope");
    assert_eq!(configured_envelope["error_code"], "env_not_found");
    assert_eq!(configured_envelope["missing_file"], ".env.stagng");
}

#[test]
fn nested_lpm_run_reloads_inner_env_and_preserves_explicit_inline_overrides() {
    let project = TempProject::empty(
        r#"{
            "name": "nested-env-reload",
            "version": "1.0.0",
            "scripts": {
                "deploy": "node invoke.js --env production",
                "deploy-override": "node invoke.js --override --env production",
                "migrate": "node -e \"console.log('MIGRATE=' + (process.env.DATABASE_URL || '') + '|' + (process.env.DEV_ONLY || 'none'))\""
            }
        }"#,
    );
    project.write_file(
        ".env.development",
        "DATABASE_URL=db-of-dev\nDEV_ONLY=dev-secret\n",
    );
    project.write_file(".env.production", "DATABASE_URL=db-of-production\n");
    project.write_file(
        "invoke.js",
        r#"
const { execFileSync } = require('node:child_process');
const args = process.argv.slice(2);
const env = { ...process.env };
if (args[0] === '--override') {
  args.shift();
  env.DATABASE_URL = 'inline-override';
}
const out = execFileSync(process.env.TEST_LPM_BIN, ['run', 'migrate', ...args], {
  encoding: 'utf8',
  env,
});
process.stdout.write(out);
"#,
    );

    let bin_path = lpm(&project).get_program().to_os_string();
    let nested = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "deploy", "--env", "development"])
        .output()
        .expect("run nested deploy");
    assert!(
        nested.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&nested.stderr)
    );
    let nested_stdout = String::from_utf8_lossy(&nested.stdout);
    assert!(
        nested_stdout.contains("MIGRATE=db-of-production|none"),
        "nested lpm run must use production env and drop outer DEV_ONLY:\n{nested_stdout}"
    );

    let overridden = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "deploy-override", "--env", "development"])
        .output()
        .expect("run nested deploy with inline override");
    assert!(
        overridden.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&overridden.stderr)
    );
    let overridden_stdout = String::from_utf8_lossy(&overridden.stdout);
    assert!(
        overridden_stdout.contains("MIGRATE=inline-override|none"),
        "explicit script override must still win over inner .env:\n{overridden_stdout}"
    );
}

#[test]
fn nested_lpm_run_inherits_outer_env_when_inner_has_no_env_flag_and_keeps_cache_hits() {
    let project = TempProject::empty(
        r#"{
            "name": "nested-env-inherit-and-cache",
            "version": "1.0.0",
            "scripts": {
                "deploy": "node call-inner.js migrate",
                "migrate": "node -e \"console.log('INHERITED=' + (process.env.DATABASE_URL || 'unset'))\"",
                "plain": "node -e \"console.log('MANIFEST=' + (process.env.LPM_INJECTED_ENV || 'absent'))\"",
                "outer-build": "node call-inner.js cached-step",
                "cached-step": "node step.js"
            }
        }"#,
    );
    project.write_file(
        "call-inner.js",
        r#"
const { execFileSync } = require('node:child_process');
const out = execFileSync(process.env.TEST_LPM_BIN, ['run', ...process.argv.slice(2)], {
  encoding: 'utf8',
});
process.stdout.write(out);
"#,
    );
    project.write_file(
        "step.js",
        "const fs=require('node:fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','ok');fs.appendFileSync('runs.log','hit\\n');",
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"cached-step":{"cache":true,"inputs":["step.js"],"outputs":["dist/**"]}}}"#,
    );
    project.write_file(".env", "DATABASE_URL=db-of-default\n");
    project.write_file(".env.production", "DATABASE_URL=db-of-production\n");

    let bin_path = lpm(&project).get_program().to_os_string();
    let inherited = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "deploy", "--env", "production"])
        .output()
        .expect("run outer deploy --env production calling inner migrate without --env");
    assert!(
        inherited.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&inherited.stderr)
    );
    assert!(
        String::from_utf8_lossy(&inherited.stdout).contains("INHERITED=db-of-production"),
        "inner lpm run without --env must inherit outer --env production:\n{}",
        String::from_utf8_lossy(&inherited.stdout)
    );

    // Nested cached runs across two outer runs must reuse the local cache (LPM_INJECTED_ENV
    // must not split cache keys).
    for _ in 0..2 {
        let out = lpm(&project)
            .env("TEST_LPM_BIN", &bin_path)
            .args(["run", "outer-build"])
            .output()
            .expect("run outer-build invoking cached-step");
        assert!(
            out.status.success(),
            "stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        project.read_file("runs.log").lines().count(),
        1,
        "second nested cached-step run must hit the cache"
    );

    // Ordinary project with no .env/vault and no --env must not inject LPM_INJECTED_ENV.
    let plain_proj = TempProject::empty(
        r#"{"name":"plain-no-dotenv","version":"1.0.0","scripts":{"plain":"node -e \"console.log('MANIFEST=' + (process.env.LPM_INJECTED_ENV || 'absent'))\""}}"#,
    );
    let plain = lpm(&plain_proj)
        .args(["run", "plain"])
        .output()
        .expect("run plain script with no dotenv");
    assert!(plain.status.success());
    assert!(
        String::from_utf8_lossy(&plain.stdout).contains("MANIFEST=absent"),
        "ordinary run without .env/vault must not inject LPM_INJECTED_ENV:\n{}",
        String::from_utf8_lossy(&plain.stdout)
    );
}

#[test]
fn multi_task_and_workspace_runs_prevalidate_missing_env_before_running_any_task() {
    let project = TempProject::empty(
        r#"{
            "name": "multi-task-env-prevalidate",
            "version": "1.0.0",
            "scripts": {
                "a": "node -e \"require('node:fs').writeFileSync('ran-a.txt','1')\"",
                "b": "node -e \"require('node:fs').writeFileSync('ran-b.txt','1')\""
            }
        }"#,
    );
    project.write_file(".env.staging", "STAGE=1\n");

    for args in [
        vec!["run", "--parallel", "a", "b", "--env", "stagng", "--json"],
        vec![
            "run",
            "--stream",
            "--no-cache",
            "a",
            "b",
            "--env",
            "stagng",
            "--json",
        ],
    ] {
        let out = lpm(&project)
            .args(&args)
            .output()
            .expect("run multi-task with misspelled env");
        assert!(!out.status.success(), "{args:?} must fail");
        let envelope: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("json error envelope");
        assert_eq!(
            envelope["error_code"], "env_not_found",
            "{args:?}: {envelope}"
        );
        assert_eq!(envelope["did_you_mean"], "staging");
        assert!(!project.file_exists("ran-a.txt"), "task a must not run");
        assert!(!project.file_exists("ran-b.txt"), "task b must not run");
    }

    let ws = TempProject::empty(
        r#"{"name":"ws-prevalidate","private":true,"workspaces":["packages/*"]}"#,
    );
    ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('ran-web.txt','1')\""}}"#,
    );
    ws.write_file("packages/web/.env.staging", "STAGE=1\n");

    let ws_out = lpm(&ws)
        .args([
            "run", "--filter", "web", "build", "--env", "stagng", "--json",
        ])
        .output()
        .expect("run filtered workspace task with misspelled env");
    assert!(!ws_out.status.success());
    let ws_env: serde_json::Value =
        serde_json::from_slice(&ws_out.stdout).expect("workspace json error envelope");
    assert_eq!(ws_env["error_code"], "env_not_found", "{ws_env}");
    assert_eq!(ws_env["did_you_mean"], "staging");
    assert!(
        !ws.file_exists("packages/web/ran-web.txt"),
        "workspace task must not run when --env is missing"
    );
}

#[test]
fn cached_task_calling_env_print_with_allow_missing_env_stays_cacheable() {
    let project = TempProject::empty(
        r#"{
            "name": "cached-allow-missing-env",
            "version": "1.0.0",
            "scripts": {
                "gen": "node gen.js"
            }
        }"#,
    );
    project.write_file(
        "gen.js",
        r#"
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const printed = execFileSync(
  process.env.TEST_LPM_BIN,
  ['env', 'print', '--env', 'staging', '--allow-missing-env', '--format=json'],
  { encoding: 'utf8' }
);
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/env.json', printed);
fs.appendFileSync('runs.log', 'run\n');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"gen":{"cache":true,"inputs":["gen.js"],"outputs":["dist/**"]}}}"#,
    );
    lpm(&project)
        .args(["env", "set", "API_URL=https://default.example"])
        .assert()
        .success();

    let bin_path = lpm(&project).get_program().to_os_string();
    for _ in 0..2 {
        let out = lpm(&project)
            .env("TEST_LPM_BIN", &bin_path)
            .args(["run", "gen", "--env", "staging", "--allow-missing-env"])
            .output()
            .expect("run cached gen calling env print --allow-missing-env");
        assert!(
            out.status.success(),
            "stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        project.read_file("runs.log").lines().count(),
        1,
        "allow_missing_env must not poison task cache via AllProjectEnvironments access"
    );
}

#[test]
fn three_level_nested_runs_exec_print_schema_and_ci_export_keep_canonical_env_scoping() {
    let project = TempProject::empty(
        r#"{
            "name": "three-level-nested-env",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "outer-to-staging": "node hop.js run mid-to-staging",
                "mid-to-staging": "node hop.js run inner --env staging",
                "outer-to-default": "node hop.js run mid-to-default",
                "mid-to-default": "node hop.js run inner --env default",
                "outer-via-exec": "node hop.js exec -- mid-exec",
                "outer-via-run-file": "node hop.js hop.js run inner --env staging",
                "outer-mid-override": "node hop.js run mid-override",
                "mid-override": "node hop.js --set PROD_ONLY=from-middle run inner --env staging",
                "outer-to-member": "node hop.js run mid-to-member",
                "mid-to-member": "node hop.js run --filter web build",
                "outer-print": "node hop.js env print --format=json",
                "outer-export-ci": "node hop.js env export out.env --ci --json",
                "inner": "node -e \"console.log(JSON.stringify({SHARED:process.env.SHARED||null,PROD_ONLY:process.env.PROD_ONLY||null,STAGING_ONLY:process.env.STAGING_ONLY||null,DEFAULT_ONLY:process.env.DEFAULT_ONLY||null}))\""
            }
        }"#,
    );
    project.write_file(
        "hop.js",
        r#"
const { execFileSync } = require('node:child_process');
let args = process.argv.slice(2);
const env = { ...process.env };
while (args[0] === '--set') {
  const [k, v] = args[1].split('=');
  env[k] = v;
  args = args.slice(2);
}
const out = execFileSync(process.env.TEST_LPM_BIN, args, { encoding: 'utf8', env });
process.stdout.write(out);
"#,
    );
    project.write_file(".env", "SHARED=default\nDEFAULT_ONLY=def\n");
    project.write_file(".env.production", "SHARED=prod\nPROD_ONLY=secret-prod\n");
    project.write_file(".env.staging", "SHARED=staging\nSTAGING_ONLY=st\n");
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"console.log('WEB_PROD_ONLY=' + (process.env.PROD_ONLY || 'unset'))\""}}"#,
    );
    project.write_file(
        "node_modules/.bin/mid-exec",
        "#!/bin/sh\nexec node hop.js run inner --env staging\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let bin_file = project.path().join("node_modules/.bin/mid-exec");
        let mut perms = std::fs::metadata(&bin_file).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin_file, perms).unwrap();
    }

    let bin_path = lpm(&project).get_program().to_os_string();

    // 1. outer --env production -> middle (no --env) -> inner --env staging strips PROD_ONLY.
    let to_staging = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-to-staging", "--env", "production"])
        .output()
        .expect("3-level production -> middle -> staging");
    assert!(
        to_staging.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&to_staging.stderr)
    );
    let staging_json: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&to_staging.stdout)
            .lines()
            .last()
            .unwrap(),
    )
    .expect("json output from inner");
    assert_eq!(staging_json["SHARED"], "staging");
    assert_eq!(staging_json["STAGING_ONLY"], "st");
    assert_eq!(
        staging_json["PROD_ONLY"],
        serde_json::Value::Null,
        "3rd-level --env staging must not leak outer production keys: {staging_json}"
    );

    // 2. outer --env production -> middle (no --env) -> inner --env default strips PROD_ONLY.
    let to_default = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-to-default", "--env", "production"])
        .output()
        .expect("3-level production -> middle -> default");
    assert!(
        to_default.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&to_default.stderr)
    );
    let default_json: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&to_default.stdout)
            .lines()
            .last()
            .unwrap(),
    )
    .expect("json output from inner default");
    assert_eq!(default_json["SHARED"], "default");
    assert_eq!(default_json["DEFAULT_ONLY"], "def");
    assert_eq!(default_json["PROD_ONLY"], serde_json::Value::Null);

    // 3. outer --env production -> lpm exec -> inner --env staging strips PROD_ONLY.
    #[cfg(unix)]
    {
        let via_exec = lpm(&project)
            .env("TEST_LPM_BIN", &bin_path)
            .args(["run", "outer-via-exec", "--env", "production"])
            .output()
            .expect("3-level production -> exec -> staging");
        assert!(
            via_exec.status.success(),
            "stderr:\n{}",
            String::from_utf8_lossy(&via_exec.stderr)
        );
        let exec_json: serde_json::Value = serde_json::from_str(
            String::from_utf8_lossy(&via_exec.stdout)
                .lines()
                .last()
                .unwrap(),
        )
        .expect("json output from exec inner");
        assert_eq!(exec_json["SHARED"], "staging");
        assert_eq!(exec_json["PROD_ONLY"], serde_json::Value::Null);
    }

    // 3b. outer --env production -> lpm <file.js> (run-file) -> inner --env staging strips PROD_ONLY.
    let via_run_file = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-via-run-file", "--env", "production"])
        .output()
        .expect("3-level production -> run-file -> staging");
    assert!(
        via_run_file.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&via_run_file.stderr)
    );
    let run_file_json: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&via_run_file.stdout)
            .lines()
            .last()
            .unwrap(),
    )
    .expect("json output from run-file inner");
    assert_eq!(run_file_json["SHARED"], "staging");
    assert_eq!(run_file_json["PROD_ONLY"], serde_json::Value::Null);

    // 4. Inline override at middle level is preserved into level 3.
    let mid_override = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-mid-override", "--env", "production"])
        .output()
        .expect("3-level with middle inline override");
    assert!(
        mid_override.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&mid_override.stderr)
    );
    let override_json: serde_json::Value = serde_json::from_str(
        String::from_utf8_lossy(&mid_override.stdout)
            .lines()
            .last()
            .unwrap(),
    )
    .expect("json output from mid override");
    assert_eq!(override_json["SHARED"], "staging");
    assert_eq!(override_json["PROD_ONLY"], "from-middle");

    // 5. Cross-project 3-level: root outer --env production -> root middle -> --filter web strips PROD_ONLY.
    let to_member = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-to-member", "--env", "production"])
        .output()
        .expect("3-level root -> root -> workspace member");
    assert!(
        to_member.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&to_member.stderr)
    );
    assert!(
        String::from_utf8_lossy(&to_member.stdout).contains("WEB_PROD_ONLY=unset"),
        "workspace member must not receive outer root production keys:\n{}",
        String::from_utf8_lossy(&to_member.stdout)
    );

    // 6. Nested `lpm env print` inside outer `--env production` prints production values (not {}).
    let printed = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-print", "--env", "production"])
        .output()
        .expect("nested env print inside --env production");
    assert!(
        printed.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let printed_json: serde_json::Value =
        serde_json::from_slice(&printed.stdout).expect("json from nested env print");
    assert_eq!(printed_json["SHARED"], "prod");
    assert_eq!(printed_json["PROD_ONLY"], "secret-prod");

    // 7. Non-execution `lpm env export out.env --ci --json` inside outer `--env production`
    // stays bound to `default` (distinct default vs production vault values).
    lpm(&project)
        .args(["env", "set", "VAULT_TOKEN=default-vault-val"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "set",
            "--env",
            "production",
            "VAULT_TOKEN=prod-vault-val",
        ])
        .assert()
        .success();
    let exported = lpm(&project)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-export-ci", "--env", "production"])
        .output()
        .expect("nested env export --ci inside --env production");
    assert!(
        exported.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let export_json: serde_json::Value =
        serde_json::from_slice(&exported.stdout).expect("json from env export --ci");
    assert_eq!(export_json["env"], "default");
    let exported_file = project.read_file("out.env");
    assert!(
        exported_file.contains("VAULT_TOKEN=default-vault-val"),
        "env export --ci without --env must export default vault values, got:\n{exported_file}"
    );
    assert!(
        !exported_file.contains("prod-vault-val"),
        "env export --ci must not inherit outer production vault values:\n{exported_file}"
    );

    // 8. Production-only `requiredIn` schema check is enforced through inherited outer `--env production`,
    // and a configured default does not displace inherited `--env production`.
    let schema_proj = TempProject::empty(
        r#"{
            "name": "inherited-required-in",
            "version": "1.0.0",
            "scripts": {
                "outer": "node hop.js run middle",
                "middle": "echo should-fail-without-prod-secret"
            }
        }"#,
    );
    schema_proj.write_file(
        "hop.js",
        r#"
const { spawnSync } = require('node:child_process');
const res = spawnSync(process.env.TEST_LPM_BIN, process.argv.slice(2), { stdio: 'inherit' });
process.exit(res.status ?? 1);
"#,
    );
    schema_proj.write_file(".env.dev", "SHARED=from-dev-default\n");
    schema_proj.write_file(".env.production", "SHARED=from-prod\n");
    schema_proj.write_file(
        "lpm.json",
        r#"{
            "env": { "default": ".env.dev" },
            "envSchema": {
                "vars": {
                    "PROD_MUST_EXIST": { "requiredIn": ["production"] }
                }
            }
        }"#,
    );
    let schema_fail = lpm(&schema_proj)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer", "--env", "production", "--no-env-check"])
        .output()
        .expect("outer --no-env-check calling middle which checks inherited production schema");
    assert!(
        !schema_fail.status.success(),
        "middle must enforce requiredIn:['production'] for inherited outer --env production"
    );
    let schema_stderr = String::from_utf8_lossy(&schema_fail.stderr);
    assert!(
        schema_stderr.contains("PROD_MUST_EXIST"),
        "expected PROD_MUST_EXIST schema error, got:\n{schema_stderr}"
    );
}

#[test]
fn nested_runs_preserve_inline_vault_overrides_and_strip_unchanged_vault_values() {
    let ws = TempProject::empty(
        r#"{
            "name": "vault-inline-override-ws",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "outer-strip": "node call.js run show --env staging",
                "outer-override": "node call.js --set K=inline run show --env staging",
                "show": "node -e \"console.log('K=' + (process.env.K || 'unset') + ' ST=' + (process.env.STAGING_ONLY || 'unset'))\"",
                "root-to-web-strip": "node call.js run --filter web build",
                "root-to-web-override": "node call.js --set RK=inline run --filter web build"
            }
        }"#,
    );
    ws.write_file(
        "call.js",
        r#"
const { execFileSync } = require('node:child_process');
let args = process.argv.slice(2);
const env = { ...process.env };
while (args[0] === '--set') {
  const [k, v] = args[1].split('=');
  env[k] = v;
  args = args.slice(2);
}
process.stdout.write(execFileSync(process.env.TEST_LPM_BIN, args, { encoding: 'utf8', env }));
"#,
    );
    ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"console.log('RK=' + (process.env.RK || 'unset'))\""}}"#,
    );

    lpm(&ws)
        .args(["env", "set", "K=from-default-vault", "RK=from-root-vault"])
        .assert()
        .success();
    lpm(&ws)
        .args([
            "env",
            "set",
            "--env",
            "staging",
            "STAGING_ONLY=from-staging-vault",
        ])
        .assert()
        .success();

    let bin_path = lpm(&ws).get_program().to_os_string();

    // Unchanged default vault key K is stripped when inner switches to --env staging.
    let strip_out = lpm(&ws)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-strip"])
        .output()
        .expect("run outer-strip");
    assert!(
        strip_out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&strip_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&strip_out.stdout).contains("K=unset ST=from-staging-vault"),
        "unchanged vault key K must be stripped:\n{}",
        String::from_utf8_lossy(&strip_out.stdout)
    );

    // Explicit inline override K=inline is preserved when inner switches to --env staging.
    let override_out = lpm(&ws)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer-override"])
        .output()
        .expect("run outer-override");
    assert!(
        override_out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&override_out.stdout).contains("K=inline ST=from-staging-vault"),
        "inline override K=inline must survive vault manifest stripping:\n{}",
        String::from_utf8_lossy(&override_out.stdout)
    );

    // Cross-project: unchanged root vault RK is stripped in workspace member.
    let member_strip = lpm(&ws)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "root-to-web-strip"])
        .output()
        .expect("run root-to-web-strip");
    assert!(
        member_strip.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&member_strip.stderr)
    );
    assert!(
        String::from_utf8_lossy(&member_strip.stdout).contains("RK=unset"),
        "unchanged root vault RK must be stripped for member:\n{}",
        String::from_utf8_lossy(&member_strip.stdout)
    );

    // Cross-project: inline override RK=inline is preserved in workspace member.
    let member_override = lpm(&ws)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "root-to-web-override"])
        .output()
        .expect("run root-to-web-override");
    assert!(
        member_override.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&member_override.stderr)
    );
    assert!(
        String::from_utf8_lossy(&member_override.stdout).contains("RK=inline"),
        "inline override RK=inline must be preserved for workspace member:\n{}",
        String::from_utf8_lossy(&member_override.stdout)
    );
}

#[test]
fn workspace_allows_mixed_member_envs_while_failing_closed_on_missing_script_mappings_unless_cron_preloaded()
 {
    // 1. Mixed monorepo: packages/web has .env.staging, packages/utils has no env files.
    let ws =
        TempProject::empty(r#"{"name":"mixed-env-ws","private":true,"workspaces":["packages/*"]}"#);
    ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('web.out', process.env.WEB_MODE || 'unset')\""}}"#,
    );
    ws.write_file("packages/web/.env.staging", "WEB_MODE=staging\n");
    ws.write_file(
        "packages/utils/package.json",
        r#"{"name":"utils","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('utils.out', 'ok')\""}}"#,
    );

    let ok_out = lpm(&ws)
        .args(["run", "--all", "build", "--env", "staging"])
        .output()
        .expect("workspace --all with --env staging on mixed members");
    assert!(
        ok_out.status.success(),
        "mixed monorepo members must succeed when at least one member knows --env staging:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(ws.read_file("packages/web/web.out"), "staging");
    assert_eq!(ws.read_file("packages/utils/utils.out"), "ok");

    // Misspelled --env stagng still fails closed before any member runs.
    std::fs::remove_file(ws.path().join("packages/web/web.out")).unwrap();
    std::fs::remove_file(ws.path().join("packages/utils/utils.out")).unwrap();
    let bad_out = lpm(&ws)
        .args(["run", "--all", "build", "--env", "stagng", "--json"])
        .output()
        .expect("workspace --all with misspelled --env stagng");
    assert!(!bad_out.status.success());
    let bad_json: serde_json::Value =
        serde_json::from_slice(&bad_out.stdout).expect("workspace env_not_found json");
    assert_eq!(bad_json["error_code"], "env_not_found");
    assert_eq!(bad_json["did_you_mean"], "staging");
    assert!(!ws.file_exists("packages/web/web.out"));
    assert!(!ws.file_exists("packages/utils/utils.out"));

    // 2. Single-package `env.b = ".env.absent"` where `b` dependsOn `a` fails BEFORE `a` runs.
    let dep_proj = TempProject::empty(
        r#"{
            "name": "env-script-dep-prevalidate",
            "version": "1.0.0",
            "scripts": {
                "a": "node -e \"require('node:fs').writeFileSync('a-ran.txt', '1')\"",
                "b": "node -e \"require('node:fs').writeFileSync('b-ran.txt', '1')\""
            }
        }"#,
    );
    dep_proj.write_file(
        "lpm.json",
        r#"{
            "env": { "b": ".env.absent" },
            "tasks": { "b": { "dependsOn": ["a"] } }
        }"#,
    );
    let dep_out = lpm(&dep_proj)
        .args(["run", "b", "--json"])
        .output()
        .expect("run b with missing env.b file and prerequisite a");
    assert!(!dep_out.status.success());
    let dep_json: serde_json::Value =
        serde_json::from_slice(&dep_out.stdout).expect("env_not_found json for env.b");
    assert_eq!(dep_json["error_code"], "env_not_found");
    assert_eq!(dep_json["missing_file"], ".env.absent");
    assert_eq!(dep_json["config_key"], "env.b");
    assert_eq!(dep_json["requested"], "b");
    assert!(
        !dep_proj.file_exists("a-ran.txt"),
        "prerequisite task a must not execute when dependent task b has a missing configured env file"
    );

    // 3. Cron preloaded task with dependsOn skips missing-env pre-validation.
    let cron_proj = TempProject::empty(
        r#"{
            "name": "cron-preloaded-deps",
            "version": "1.0.0",
            "scripts": {
                "a": "node -e \"require('node:fs').writeFileSync('cron-a.txt', '1')\"",
                "b": "node -e \"require('node:fs').writeFileSync('cron-b.txt', '1')\""
            }
        }"#,
    );
    cron_proj.write_file("lpm.json", r#"{"tasks": { "b": { "dependsOn": ["a"] } }}"#);
    let cron_out = lpm(&cron_proj)
        .env("LPM_CRON", "1")
        .env("LPM_CRON_ENV_PRELOADED", "preloaded-env")
        .args(["run", "b", "--env", "preloaded-env"])
        .output()
        .expect("run cron preloaded task with dependsOn");
    assert!(
        cron_out.status.success(),
        "cron preloaded task with dependsOn must succeed:\nstderr:\n{}",
        String::from_utf8_lossy(&cron_out.stderr)
    );
    assert!(cron_proj.file_exists("cron-a.txt"));
    assert!(cron_proj.file_exists("cron-b.txt"));
}

#[test]
fn workspace_runs_enforce_root_env_mappings_allow_unaffected_member_envs_and_inherit_root_task_envs()
 {
    // 1. Root broken mapping (`env.staging = ".env.stagng"` missing) with no member knowing
    //    `staging` must fail with `env_not_found` before ANY task runs.
    let broken_root = TempProject::empty(
        r#"{"name":"ws-broken-root-env","private":true,"workspaces":["packages/*"]}"#,
    );
    broken_root.write_file("lpm.json", r#"{"env":{"staging":".env.stagng"}}"#);
    broken_root.write_file(
        "packages/utils/package.json",
        r#"{"name":"utils","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('ran.txt','1')\""}}"#,
    );
    let broken_out = lpm(&broken_root)
        .args(["run", "--all", "build", "--env", "staging", "--json"])
        .output()
        .expect("workspace run with broken root env mapping");
    assert!(!broken_out.status.success());
    let broken_json: serde_json::Value =
        serde_json::from_slice(&broken_out.stdout).expect("json error for broken root mapping");
    assert_eq!(broken_json["error_code"], "env_not_found");
    assert_eq!(broken_json["missing_file"], ".env.stagng");
    assert_eq!(broken_json["config_key"], "env.staging");
    assert!(
        !broken_root.file_exists("packages/utils/ran.txt"),
        "zero tasks must run when root mapping is broken and no member knows --env"
    );

    // 2. Root-inherited `tasks.build.env = "staging"` succeeds across mixed members (`web` has
    //    `.env.staging`, `utils` does not), while member-own `tasks.deploy.env = "typo"` still
    //    fails closed before any task runs.
    let root_task_ws = TempProject::empty(
        r#"{"name":"ws-root-task-env","private":true,"workspaces":["packages/*"]}"#,
    );
    root_task_ws.write_file("lpm.json", r#"{"tasks":{"build":{"env":"staging"}}}"#);
    root_task_ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('web.out', process.env.WEB_STAGE || 'unset')\""}}"#,
    );
    root_task_ws.write_file("packages/web/.env.staging", "WEB_STAGE=from-staging\n");
    root_task_ws.write_file(
        "packages/utils/package.json",
        r#"{"name":"utils","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('utils.out','ok')\"","deploy":"node -e \"require('node:fs').writeFileSync('deploy.out','ok')\""}}"#,
    );
    root_task_ws.write_file(
        "packages/utils/lpm.json",
        r#"{"tasks":{"deploy":{"env":"typo"}}}"#,
    );

    let inherited_ok = lpm(&root_task_ws)
        .args(["run", "--all", "build"])
        .output()
        .expect("workspace build with root-inherited tasks.build.env");
    assert!(
        inherited_ok.status.success(),
        "root-inherited tasks.build.env must succeed on mixed members:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&inherited_ok.stdout),
        String::from_utf8_lossy(&inherited_ok.stderr)
    );
    assert_eq!(
        root_task_ws.read_file("packages/web/web.out"),
        "from-staging"
    );
    assert_eq!(root_task_ws.read_file("packages/utils/utils.out"), "ok");

    let member_own_bad = lpm(&root_task_ws)
        .args(["run", "--all", "deploy", "--json"])
        .output()
        .expect("workspace deploy with member-own missing task env");
    assert!(!member_own_bad.status.success());
    let own_err: serde_json::Value =
        serde_json::from_slice(&member_own_bad.stdout).expect("json error for member-own env");
    assert_eq!(own_err["error_code"], "env_not_found");
    assert!(!root_task_ws.file_exists("packages/utils/deploy.out"));

    // 3. `--affected` with 0 affected packages exits 0 even with `--env staging`;
    //    `--affected` with only `utils` changed succeeds for `--env staging` (known by unaffected
    //    `web`) and still fails closed for `--env stagng` with `did_you_mean: "staging"`.
    let aff_ws = TempProject::empty(
        r#"{"name":"ws-affected-env","private":true,"workspaces":["packages/*"]}"#,
    );
    aff_ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('web.out','ok')\""}}"#,
    );
    aff_ws.write_file("packages/web/.env.staging", "WEB=1\n");
    aff_ws.write_file(
        "packages/utils/package.json",
        r#"{"name":"utils","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('utils.out','ok')\""}}"#,
    );
    aff_ws.write_file("packages/utils/index.js", "export const v = 1;\n");

    let run_git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(aff_ws.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git command");
        assert!(status.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);

    // 0 affected packages -> exits 0 cleanly.
    let zero_aff = lpm(&aff_ws)
        .args(["run", "--affected", "build", "--env", "staging"])
        .output()
        .expect("run --affected with 0 changed packages");
    assert!(
        zero_aff.status.success(),
        "0 affected packages must exit 0:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&zero_aff.stdout),
        String::from_utf8_lossy(&zero_aff.stderr)
    );

    // Only `utils` changed; unaffected `web` has `.env.staging`.
    aff_ws.write_file("packages/utils/index.js", "export const v = 2;\n");
    let utils_ok = lpm(&aff_ws)
        .args(["run", "--affected", "build", "--env", "staging"])
        .output()
        .expect("run --affected with only utils changed and --env staging");
    assert!(
        utils_ok.status.success(),
        "--affected build --env staging must succeed when unaffected web knows staging:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&utils_ok.stdout),
        String::from_utf8_lossy(&utils_ok.stderr)
    );
    assert_eq!(aff_ws.read_file("packages/utils/utils.out"), "ok");

    std::fs::remove_file(aff_ws.path().join("packages/utils/utils.out")).unwrap();
    let utils_typo = lpm(&aff_ws)
        .args(["run", "--affected", "build", "--env", "stagng", "--json"])
        .output()
        .expect("run --affected with typo --env stagng");
    assert!(!utils_typo.status.success());
    let typo_json: serde_json::Value =
        serde_json::from_slice(&utils_typo.stdout).expect("json error for affected typo");
    assert_eq!(typo_json["error_code"], "env_not_found");
    assert_eq!(typo_json["did_you_mean"], "staging");
    assert!(!aff_ws.file_exists("packages/utils/utils.out"));

    // 4. Root missing configured file fails closed even when `--allow-missing-env` is passed.
    let broken_root_allow = lpm(&broken_root)
        .args([
            "run",
            "--all",
            "build",
            "--env",
            "staging",
            "--allow-missing-env",
            "--json",
        ])
        .output()
        .expect("workspace run with broken root env mapping and --allow-missing-env");
    assert!(!broken_root_allow.status.success());
    let allow_json: serde_json::Value = serde_json::from_slice(&broken_root_allow.stdout)
        .expect("json error for broken root mapping under --allow-missing-env");
    assert_eq!(allow_json["error_code"], "env_not_found");
    assert_eq!(allow_json["missing_file"], ".env.stagng");
    assert_eq!(allow_json["config_key"], "env.staging");
    assert!(!broken_root.file_exists("packages/utils/ran.txt"));

    // 5. Member configured-file failure surfaces regardless of member sort order
    //    (env-less `a-utils` sorted ahead of `web` whose `env.staging` points to a missing file).
    let order_ws = TempProject::empty(
        r#"{"name":"ws-member-order-env","private":true,"workspaces":["packages/*"]}"#,
    );
    order_ws.write_file(
        "packages/a-utils/package.json",
        r#"{"name":"a-utils","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('ran.txt','1')\""}}"#,
    );
    order_ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('ran.txt','1')\""}}"#,
    );
    order_ws.write_file(
        "packages/web/lpm.json",
        r#"{"env":{"staging":".env.stagng"}}"#,
    );
    let order_out = lpm(&order_ws)
        .args(["run", "--all", "build", "--env", "staging", "--json"])
        .output()
        .expect(
            "workspace run with env-less a-utils sorted before web with missing configured file",
        );
    assert!(!order_out.status.success());
    let order_json: serde_json::Value =
        serde_json::from_slice(&order_out.stdout).expect("json error for member configured file");
    assert_eq!(order_json["error_code"], "env_not_found");
    assert_eq!(order_json["missing_file"], ".env.stagng");
    assert_eq!(order_json["config_key"], "env.staging");
    assert!(
        order_json["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("web")),
        "error message must name member `web`: {order_json}"
    );
    assert!(!order_ws.file_exists("packages/a-utils/ran.txt"));
    assert!(!order_ws.file_exists("packages/web/ran.txt"));
}

#[test]
fn direct_member_and_nested_runs_honor_root_inherited_task_env_when_another_member_knows_it() {
    let ws = TempProject::empty(
        r#"{"name":"ws-direct-member-root-env","private":true,"workspaces":["packages/*"]}"#,
    );
    ws.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"env":"staging"},"inner":{"env":"staging"}}}"#,
    );
    ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"echo web"}}"#,
    );
    ws.write_file("packages/web/.env.staging", "WEB_STAGE=1\n");
    ws.write_file(
        "packages/utils/package.json",
        r#"{
            "name": "utils",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"require('node:fs').writeFileSync('direct-build.out','ok')\"",
                "outer": "node call-inner.js",
                "inner": "node -e \"require('node:fs').writeFileSync('nested-inner.out','ok')\"",
                "deploy": "node -e \"require('node:fs').writeFileSync('deploy.out','ok')\""
            }
        }"#,
    );
    ws.write_file(
        "packages/utils/call-inner.js",
        r#"
const { execFileSync } = require('node:child_process');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'inner'], { stdio: 'inherit' });
"#,
    );
    ws.write_file(
        "packages/utils/lpm.json",
        r#"{"tasks":{"deploy":{"env":"staging"}}}"#,
    );

    let bin_path = lpm(&ws).get_program().to_os_string();
    let utils_dir = ws.path().join("packages/utils");

    // Direct member run (`cd packages/utils && lpm run build`) honors root-inherited `tasks.build.env`.
    let direct_out = lpm(&ws)
        .current_dir(&utils_dir)
        .args(["run", "build"])
        .output()
        .expect("direct member run build with root-inherited staging env");
    assert!(
        direct_out.status.success(),
        "direct member run must succeed when another workspace member knows root-inherited env:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&direct_out.stdout),
        String::from_utf8_lossy(&direct_out.stderr)
    );
    assert_eq!(ws.read_file("packages/utils/direct-build.out"), "ok");

    // Nested run (`cd packages/utils && lpm run outer` -> `lpm run inner`) honors root-inherited `tasks.inner.env`.
    let nested_out = lpm(&ws)
        .current_dir(&utils_dir)
        .env("TEST_LPM_BIN", &bin_path)
        .args(["run", "outer"])
        .output()
        .expect("nested run outer -> inner with root-inherited staging env");
    assert!(
        nested_out.status.success(),
        "nested member run must succeed when another workspace member knows root-inherited env:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&nested_out.stdout),
        String::from_utf8_lossy(&nested_out.stderr)
    );
    assert_eq!(ws.read_file("packages/utils/nested-inner.out"), "ok");

    // Member-own `tasks.deploy.env = "staging"` stays strict when `packages/utils` itself has no staging env.
    let own_out = lpm(&ws)
        .current_dir(&utils_dir)
        .args(["run", "deploy", "--json"])
        .output()
        .expect("direct member run deploy with member-own missing env");
    assert!(!own_out.status.success());
    let own_json: serde_json::Value =
        serde_json::from_slice(&own_out.stdout).expect("json error for member-own task env");
    assert_eq!(own_json["error_code"], "env_not_found");
    assert!(!ws.file_exists("packages/utils/deploy.out"));

    // Multi-task `lpm run build deploy` (root-inherited `build` + member-own `deploy`) must
    // fail closed BEFORE activating the root-inherited allowance, running neither task.
    std::fs::remove_file(ws.path().join("packages/utils/direct-build.out")).unwrap();
    let combined_out = lpm(&ws)
        .current_dir(&utils_dir)
        .args(["run", "build", "deploy", "--json"])
        .output()
        .expect("multi-task run mixing root-inherited build and member-own deploy");
    assert!(!combined_out.status.success());
    let combined_json: serde_json::Value =
        serde_json::from_slice(&combined_out.stdout).expect("json error for mixed build deploy");
    assert_eq!(combined_json["error_code"], "env_not_found");
    assert!(
        !ws.file_exists("packages/utils/direct-build.out"),
        "build must not execute when member-own deploy fails pre-validation"
    );
    assert!(!ws.file_exists("packages/utils/deploy.out"));

    // Dependent task `deploy` (member-own `env: "staging"`, `dependsOn: ["build"]` where
    // `build` has root-inherited `env: "staging"`) must fail closed before running `build`.
    ws.write_file(
        "packages/utils/lpm.json",
        r#"{"tasks":{"deploy":{"env":"staging","dependsOn":["build"]}}}"#,
    );
    let dep_out = lpm(&ws)
        .current_dir(&utils_dir)
        .args(["run", "deploy", "--json"])
        .output()
        .expect("member-own deploy depending on root-inherited build");
    assert!(!dep_out.status.success());
    let dep_json: serde_json::Value =
        serde_json::from_slice(&dep_out.stdout).expect("json error for dependent deploy");
    assert_eq!(dep_json["error_code"], "env_not_found");
    assert!(
        !ws.file_exists("packages/utils/direct-build.out"),
        "prerequisite root-inherited build must not execute when member-own deploy fails"
    );
    assert!(!ws.file_exists("packages/utils/deploy.out"));

    // `lpm run build --watch` in a member without `.env.staging` executes when another
    // workspace member knows `staging`.
    ws.write_file(
        "packages/utils/package.json",
        r#"{
            "name": "utils",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"require('node:fs').writeFileSync('watch-build.out','ok')\""
            }
        }"#,
    );
    ws.write_file("packages/utils/lpm.json", "{}");
    let mut watch_child = lpm_spawnable(&ws)
        .current_dir(&utils_dir)
        .args(["run", "build", "--watch"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lpm run build --watch");
    let watch_marker = utils_dir.join("watch-build.out");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !watch_marker.is_file() {
        if let Some(status) = watch_child.try_wait().expect("poll watch child") {
            let output = watch_child
                .wait_with_output()
                .expect("collect exited watch output");
            panic!(
                "lpm run build --watch exited early ({status}) before creating marker:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for lpm run build --watch to execute build"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = watch_child.kill();
    let _ = watch_child.wait();
    assert_eq!(ws.read_file("packages/utils/watch-build.out"), "ok");

    // When the running member already knows the root-inherited env (`.env.staging`),
    // `lpm run build` must succeed without scanning unrelated siblings (even one with
    // a malformed `package.json`).
    let malformed_sibling_ws = TempProject::empty(
        r#"{"name":"ws-skip-sibling-scan","private":true,"workspaces":["packages/*"]}"#,
    );
    malformed_sibling_ws.write_file("lpm.json", r#"{"tasks":{"build":{"env":"staging"}}}"#);
    malformed_sibling_ws.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"build":"node -e \"require('node:fs').writeFileSync('web.out', process.env.WEB_STAGE || 'unset')\""}}"#,
    );
    malformed_sibling_ws.write_file("packages/web/.env.staging", "WEB_STAGE=local-staging\n");
    malformed_sibling_ws.write_file("packages/broken/package.json", "{ not valid json");

    let local_out = lpm(&malformed_sibling_ws)
        .current_dir(malformed_sibling_ws.path().join("packages/web"))
        .args(["run", "build"])
        .output()
        .expect("run build in member that already has .env.staging alongside malformed sibling");
    assert!(
        local_out.status.success(),
        "member that already knows root-inherited env must not fail scanning malformed sibling:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&local_out.stdout),
        String::from_utf8_lossy(&local_out.stderr)
    );
    assert_eq!(
        malformed_sibling_ws.read_file("packages/web/web.out"),
        "local-staging"
    );
}

#[test]
fn exec_run_file_and_bin_shortcut_from_subdir_enforce_verify_deps_error_mode() {
    let write_fake_bin = |dir: &std::path::Path, name: &str| {
        let bin_dir = dir.join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let bin = bin_dir.join(name);
            std::fs::write(&bin, "#!/bin/sh\necho ran-bin\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            std::fs::write(bin_dir.join(format!("{name}.cmd")), "@echo ran-bin\r\n").unwrap();
        }
    };

    // 1. Standalone project with stale deps and `verifyDepsBeforeRun: "error"`, invoked from `src/`.
    let standalone = TempProject::empty(
        r#"{"name":"subdir-verify-standalone","version":"1.0.0","dependencies":{"alpha":"^1.0.0"},"lpm":{"verifyDepsBeforeRun":"error"}}"#,
    );
    write_fake_bin(standalone.path(), "mytool");
    standalone.write_file("src/hello.js", "console.log('ran-file');\n");
    let src_dir = standalone.path().join("src");

    for args in [vec!["exec", "mytool"], vec!["hello.js"], vec!["mytool"]] {
        let out = lpm(&standalone)
            .current_dir(&src_dir)
            .args(&args)
            .output()
            .expect("run command from standalone subdir");
        assert!(
            !out.status.success(),
            "standalone subdir {args:?} must fail with verifyDepsBeforeRun=error:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("out of date"),
            "expected out-of-date error for standalone subdir {args:?}, got: {stderr}"
        );
    }

    // 2. Workspace member with stale deps and root `verifyDepsBeforeRun: "error"`, invoked from `packages/app/src/`.
    let ws = TempProject::empty(
        r#"{"name":"subdir-verify-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"alpha":"^1.0.0"}}"#,
    );
    let member_dir = ws.path().join("packages/app");
    write_fake_bin(&member_dir, "mytool");
    ws.write_file("packages/app/src/hello.js", "console.log('ran-file');\n");
    let member_src = member_dir.join("src");

    for args in [vec!["exec", "mytool"], vec!["hello.js"], vec!["mytool"]] {
        let out = lpm(&ws)
            .current_dir(&member_src)
            .args(&args)
            .output()
            .expect("run command from workspace member subdir");
        assert!(
            !out.status.success(),
            "workspace member subdir {args:?} must fail with verifyDepsBeforeRun=error:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("out of date"),
            "expected out-of-date error for workspace member subdir {args:?}, got: {stderr}"
        );
    }
}
