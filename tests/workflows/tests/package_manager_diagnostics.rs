mod support;

use support::{TempProject, lpm};

fn current_cli_version(project: &TempProject) -> String {
    let out = lpm(project)
        .arg("--version")
        .output()
        .expect("spawn lpm --version");
    assert!(out.status.success(), "lpm --version must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("unexpected lpm --version output: {stdout}"))
        .to_string()
}

#[test]
fn package_manager_exact_current_lpm_version_runs_silently_without_warning() {
    let project = TempProject::empty(r#"{"name":"pm-exact-match","version":"1.0.0"}"#);
    let version = current_cli_version(&project);
    project.write_file(
        "package.json",
        &format!(
            r#"{{
                "name": "pm-exact-match",
                "version": "1.0.0",
                "packageManager": "lpm@{version}",
                "scripts": {{ "check": "echo matched-ok" }}
            }}"#
        ),
    );

    let out = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        out.status.success(),
        "matching packageManager must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("matched-ok"), "stdout={stdout}");
    assert!(
        !stderr.contains("packageManager"),
        "matching packageManager must not warn: stderr={stderr}"
    );
}

#[test]
fn package_manager_foreign_pm_warns_by_default_and_never_execs_foreign_binary() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-foreign-warn",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0+sha512.deadbeef",
            "scripts": { "check": "echo ran-under-lpm" }
        }"#,
    );

    // Place a poisoned `pnpm` stub on PATH; LPM must never execute it.
    let sentinel = project.path().join("pnpm-was-executed");
    let bin_dir = project.path().join("fake-bin");
    std::fs::create_dir_all(&bin_dir).expect("create fake-bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pnpm_stub = bin_dir.join("pnpm");
        std::fs::write(
            &pnpm_stub,
            format!("#!/bin/sh\ntouch '{}'\nexit 99\n", sentinel.display()),
        )
        .expect("write pnpm stub");
        let mut perms = std::fs::metadata(&pnpm_stub).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&pnpm_stub, perms).unwrap();
    }
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.display());

    let out = lpm(&project)
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        out.status.success(),
        "default pm-on-fail=warn must not block foreign packageManager: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sentinel.exists(),
        "LPM must never hijack or execute foreign package managers"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pnpm@9.15.0+sha512.deadbeef") && stderr.contains("lpm migrate"),
        "expected foreign packageManager warning with migrate hint, got: {stderr}"
    );
}

#[test]
fn package_manager_pm_on_fail_error_blocks_via_env_lpm_toml_and_global_config_with_json_envelope() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-on-fail-error",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "scripts": { "check": "echo should-not-run" }
        }"#,
    );

    // 1. Environment variable override -> error + structured JSON error envelope.
    let env_err = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["--json", "run", "check"])
        .output()
        .expect("spawn lpm run with LPM_PM_ON_FAIL=error");
    assert!(!env_err.status.success(), "LPM_PM_ON_FAIL=error must fail");
    let stdout = String::from_utf8_lossy(&env_err.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("expected JSON error envelope on stdout, got `{stdout}`: {e}"));
    assert_eq!(parsed["success"], serde_json::json!(false));
    assert_eq!(parsed["error_code"], serde_json::json!("package_json"));
    assert!(
        parsed["error"]
            .as_str()
            .unwrap_or("")
            .contains("pnpm@9.15.0"),
        "expected packageManager detail in JSON error: {parsed}"
    );

    // 2. Project lpm.toml -> error, overridden by LPM_PM_ON_FAIL=ignore.
    project.write_file("lpm.toml", "pm-on-fail = \"error\"\n");
    let toml_err = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with lpm.toml");
    assert!(
        !toml_err.status.success(),
        "lpm.toml pm-on-fail=error must fail"
    );
    let env_ignore = lpm(&project)
        .env("LPM_PM_ON_FAIL", "ignore")
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with LPM_PM_ON_FAIL=ignore");
    assert!(
        env_ignore.status.success(),
        "LPM_PM_ON_FAIL=ignore must override lpm.toml error: stderr={}",
        String::from_utf8_lossy(&env_ignore.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&env_ignore.stderr).contains("packageManager"),
        "ignore mode must stay silent"
    );

    // 3. Global config via `lpm config set pm-on-fail error` (config command itself is bypassed!).
    std::fs::remove_file(project.path().join("lpm.toml")).expect("remove lpm.toml");
    let set_out = lpm(&project)
        .args(["config", "set", "pm-on-fail", "error", "--json"])
        .output()
        .expect("spawn lpm config set pm-on-fail");
    assert!(
        set_out.status.success(),
        "config set must bypass packageManager check: stderr={}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_json: serde_json::Value =
        serde_json::from_slice(&set_out.stdout).expect("parse config set json");
    assert_eq!(set_json["value"], serde_json::json!("error"));

    let global_err = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with global pm-on-fail=error");
    assert!(
        !global_err.status.success(),
        "global pm-on-fail=error must block mismatched packageManager"
    );
}

#[test]
fn dev_engines_package_manager_enforces_on_fail_or_semantics_and_caps_download_at_warn() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-pm",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "packageManager": "pnpm@9.15.0",
            "devEngines": {
                "packageManager": [
                    { "name": "pnpm", "version": "^9.0.0" },
                    { "name": "lpm", "version": ">=0.1.0" }
                ]
            }
        }"#,
    );

    // Dual-PM array accepting lpm passes silently even with packageManager=pnpm and pm-on-fail=error.
    let dual_ok = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn dual-PM lpm run");
    assert!(
        dual_ok.status.success(),
        "devEngines.packageManager matching lpm must pass: stderr={}",
        String::from_utf8_lossy(&dual_ok.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&dual_ok.stderr).contains("packageManager"),
        "satisfied devEngines.packageManager must not warn"
    );

    // Default onFail on devEngines.packageManager is error.
    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-pm",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "packageManager": { "name": "lpm", "version": ">=99.0.0" }
            }
        }"#,
    );
    let err_out = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn devEngines.packageManager error");
    assert!(!err_out.status.success(), "default onFail=error must fail");
    assert!(
        String::from_utf8_lossy(&err_out.stderr).contains("devEngines.packageManager"),
        "stderr={}",
        String::from_utf8_lossy(&err_out.stderr)
    );

    // Repo onFail: "download" caps safely at warn (no silent auto-download).
    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-pm",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "packageManager": { "name": "lpm", "version": ">=99.0.0", "onFail": "download" }
            }
        }"#,
    );
    let dl_out = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn devEngines.packageManager download");
    assert!(
        dl_out.status.success(),
        "repo onFail=download must degrade to warn: stderr={}",
        String::from_utf8_lossy(&dl_out.stderr)
    );
    let dl_stderr = String::from_utf8_lossy(&dl_out.stderr);
    assert!(
        dl_stderr.contains("onFail=\"download\"") && dl_stderr.contains("warning"),
        "expected capped download warning, got: {dl_stderr}"
    );

    // onFail: "ignore" stays silent.
    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-pm",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "packageManager": { "name": "pnpm", "version": "^9.0.0", "onFail": "ignore" }
            }
        }"#,
    );
    let ign_out = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn devEngines.packageManager ignore");
    assert!(ign_out.status.success());
    assert!(
        !String::from_utf8_lossy(&ign_out.stderr).contains("packageManager"),
        "onFail=ignore must stay silent"
    );
}

#[test]
fn package_manager_check_bypasses_recovery_and_admin_commands_even_under_error_mode() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-bypass-test",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "devEngines": {
                "packageManager": { "name": "lpm", "version": ">=99.0.0", "onFail": "error" }
            }
        }"#,
    );

    project.write_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\n",
    );

    for args in [
        vec!["config", "list", "--json"],
        vec!["migrate", "--dry-run"],
        vec!["--version"],
        vec!["--help"],
    ] {
        let out = lpm(&project)
            .env("LPM_PM_ON_FAIL", "error")
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("spawn lpm {:?}: {e}", args));
        assert!(
            out.status.success(),
            "bypassed command {:?} must succeed despite mismatched devEngines.packageManager: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // `lpm doctor --json` also bypasses packageManager enforcement and emits its check report
    // (it exits non-zero only for project health failures like missing node_modules).
    let doctor_out = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["doctor", "--json"])
        .output()
        .expect("spawn lpm doctor --json");
    let doctor_json: serde_json::Value = serde_json::from_slice(&doctor_out.stdout)
        .unwrap_or_else(|e| {
            panic!(
                "doctor --json must bypass packageManager and emit check JSON: stdout={} stderr={} err={e}",
                String::from_utf8_lossy(&doctor_out.stdout),
                String::from_utf8_lossy(&doctor_out.stderr)
            )
        });
    assert_eq!(doctor_json["success"], serde_json::json!(true));
    assert!(doctor_json["checks"].is_array());
}

#[test]
fn workspace_member_inherits_root_package_manager_while_undeclared_subproject_does_not() {
    let ws = TempProject::empty(
        r#"{
            "name": "pm-ws-root",
            "private": true,
            "workspaces": ["packages/*"],
            "packageManager": "pnpm@9.15.0"
        }"#,
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "scripts": { "check": "echo app-ok" }
        }"#,
    );
    let version = current_cli_version(&ws);
    ws.write_file(
        "packages/override-app/package.json",
        &format!(
            r#"{{
                "name": "override-app",
                "version": "1.0.0",
                "packageManager": "lpm@{version}",
                "scripts": {{ "check": "echo override-ok" }}
            }}"#,
        ),
    );
    ws.write_file(
        "scratch/unowned/package.json",
        r#"{
            "name": "unowned",
            "version": "1.0.0",
            "scripts": { "check": "echo unowned-ok" }
        }"#,
    );

    // Declared member inherits root packageManager and fails under error mode.
    let member_err = lpm(&ws)
        .current_dir(ws.path().join("packages/app"))
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn member lpm run");
    assert!(
        !member_err.status.success(),
        "declared workspace member must inherit workspace root packageManager"
    );

    // Member declaring its own matching packageManager overrides workspace root.
    let override_ok = lpm(&ws)
        .current_dir(ws.path().join("packages/override-app"))
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn override member lpm run");
    assert!(
        override_ok.status.success(),
        "member packageManager must override workspace root: stderr={}",
        String::from_utf8_lossy(&override_ok.stderr)
    );

    // Undeclared subproject must NOT inherit an unowning ancestor workspace's packageManager.
    let unowned_ok = lpm(&ws)
        .current_dir(ws.path().join("scratch/unowned"))
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn undeclared subproject lpm run");
    assert!(
        unowned_ok.status.success(),
        "undeclared subproject must not inherit ancestor workspace packageManager: stderr={}",
        String::from_utf8_lossy(&unowned_ok.stderr)
    );
}

#[test]
fn fast_lane_install_enforces_package_manager_without_duplicate_warnings_and_catches_unicode_escapes()
 {
    let project = TempProject::empty(
        r#"{
            "name": "pm-fast-lane",
            "version": "1.0.0",
            "\u0070ackageManager": "pnpm@9.15.0"
        }"#,
    );

    // First install falls through fast lane to full install: must warn ONCE, not twice.
    let cold = lpm(&project)
        .args(["install"])
        .output()
        .expect("spawn cold lpm install");
    assert!(
        cold.status.success(),
        "cold install under warn mode must succeed: stderr={}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_stderr = String::from_utf8_lossy(&cold.stderr);
    assert_eq!(
        cold_stderr.matches("declares packageManager").count(),
        1,
        "fallthrough from fast lane to full install must emit exactly one warning, got:\n{cold_stderr}"
    );

    // Second install hits the sync fast lane with --json: stdout must stay clean JSON, stderr warns once.
    let warm_json = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("spawn warm lpm install --json");
    assert!(
        warm_json.status.success(),
        "warm fast-lane install must succeed under warn mode: stderr={}",
        String::from_utf8_lossy(&warm_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&warm_json.stdout).unwrap_or_else(|e| {
        panic!(
            "warm fast-lane --json stdout must remain valid JSON: stdout={} err={e}",
            String::from_utf8_lossy(&warm_json.stdout)
        )
    });
    assert_eq!(parsed["up_to_date"], serde_json::json!(true));
    assert_eq!(
        String::from_utf8_lossy(&warm_json.stderr)
            .matches("declares packageManager")
            .count(),
        1,
        "warm fast-lane install must emit exactly one warning"
    );

    // Under error mode, the warm fast lane MUST block rather than reporting up to date!
    let warm_err = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["install"])
        .output()
        .expect("spawn warm lpm install under error mode");
    assert!(
        !warm_err.status.success(),
        "warm fast-lane install must fail when pm-on-fail=error"
    );
}

#[test]
fn invalid_pm_on_fail_env_and_malformed_dev_engines_package_manager_fail_closed() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-invalid-test",
            "version": "1.0.0",
            "scripts": { "check": "echo ok" }
        }"#,
    );

    let bad_env = lpm(&project)
        .env("LPM_PM_ON_FAIL", "bogus")
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with invalid LPM_PM_ON_FAIL");
    assert!(
        !bad_env.status.success(),
        "invalid LPM_PM_ON_FAIL must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&bad_env.stderr).contains("LPM_PM_ON_FAIL"),
        "stderr={}",
        String::from_utf8_lossy(&bad_env.stderr)
    );

    // Malformed devEngines.packageManager fails closed.
    project.write_file(
        "package.json",
        r#"{
            "name": "pm-invalid-test",
            "version": "1.0.0",
            "scripts": { "check": "echo ok" },
            "devEngines": { "packageManager": 123 }
        }"#,
    );
    let bad_dev = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with malformed devEngines.packageManager");
    assert!(
        !bad_dev.status.success(),
        "malformed devEngines.packageManager must fail closed"
    );

    // Malformed devEngines.runtime alone must NOT trigger a packageManager error;
    // `lpm install` rejects it through PackageJson's own devEngines.runtime validation.
    project.write_file(
        "package.json",
        r#"{
            "name": "pm-invalid-test",
            "version": "1.0.0",
            "devEngines": { "runtime": 123 }
        }"#,
    );
    let runtime_only = lpm(&project)
        .args(["install"])
        .output()
        .expect("spawn lpm install with malformed devEngines.runtime");
    let runtime_stderr = String::from_utf8_lossy(&runtime_only.stderr);
    assert!(
        !runtime_stderr.contains("packageManager"),
        "malformed devEngines.runtime must not emit a packageManager error: stderr={runtime_stderr}"
    );
}
