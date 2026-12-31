#[allow(unused_imports)]
use crate::support;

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
    project.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");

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
    #[cfg(windows)]
    {
        let pnpm_stub = bin_dir.join("pnpm.cmd");
        std::fs::write(
            &pnpm_stub,
            format!(
                "@echo off\r\necho ran > \"{}\"\r\nexit /b 99\r\n",
                sentinel.display()
            ),
        )
        .expect("write pnpm.cmd stub");
    }

    let mut path_entries = vec![bin_dir];
    if let Some(orig) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&orig));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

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
fn package_manager_pm_on_fail_error_blocks_via_env_lpm_toml_and_global_config_with_json_snapshot() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-on-fail-error",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "scripts": { "check": "echo should-not-run" }
        }"#,
    );
    let version = current_cli_version(&project);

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

    let canonical_project =
        std::fs::canonicalize(project.path()).unwrap_or_else(|_| project.path().to_path_buf());
    let mut normalized = parsed;
    if let Some(cleaned) = normalized
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(|msg| {
            msg.replace(&canonical_project.display().to_string(), "<PROJECT>")
                .replace(&project.path().display().to_string(), "<PROJECT>")
                .replace("<PROJECT>\\package.json", "<PROJECT>/package.json")
                .replace(&format!("lpm {version}"), "lpm <VERSION>")
        })
    {
        normalized["error"] = serde_json::Value::String(cleaned);
    }
    insta::assert_json_snapshot!("package_manager_error_json_envelope", normalized);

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
fn dev_engines_package_manager_enforces_on_fail_or_semantics_caps_download_and_honors_explicit_overrides()
 {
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

    // Explicit LPM_PM_ON_FAIL=warn softens devEngines.packageManager error to a warning.
    let softened = lpm(&project)
        .env("LPM_PM_ON_FAIL", "warn")
        .args(["run", "check"])
        .output()
        .expect("spawn devEngines.packageManager softened by LPM_PM_ON_FAIL=warn");
    assert!(
        softened.status.success(),
        "explicit LPM_PM_ON_FAIL=warn must soften devEngines error to warn: stderr={}",
        String::from_utf8_lossy(&softened.stderr)
    );
    assert!(
        String::from_utf8_lossy(&softened.stderr).contains("devEngines.packageManager"),
        "softened warn must still emit diagnostic"
    );

    // Explicit LPM_PM_ON_FAIL=error escalates devEngines.packageManager warn to an error.
    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-pm",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "packageManager": { "name": "lpm", "version": ">=99.0.0", "onFail": "warn" }
            }
        }"#,
    );
    let escalated = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn devEngines.packageManager escalated by LPM_PM_ON_FAIL=error");
    assert!(
        !escalated.status.success(),
        "explicit LPM_PM_ON_FAIL=error must escalate devEngines warn to error"
    );

    // Repo onFail: "download" caps safely at warn.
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

    // onFail: "ignore" suppresses mismatches silently.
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
fn non_project_account_network_global_and_admin_commands_are_never_blocked_by_repo_pm_policy() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-bypass-test",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "devEngines": {
                "packageManager": { "name": "pnpm", "version": "^9.0.0", "onFail": "error" }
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
        vec!["cache", "path"],
        vec!["store", "path"],
        vec!["cron", "list", "--json"],
        vec!["sessions", "list", "--json"],
        vec!["approve-scripts", "--global", "--list", "--json"],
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
            "non-project/admin command {:?} must succeed despite mismatched devEngines.packageManager: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("packageManager"),
            "non-project/admin command {:?} must not emit packageManager diagnostics",
            args
        );
    }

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
fn pnpm_workspace_yaml_member_inherits_root_package_manager_and_root_lpm_toml() {
    let ws = TempProject::empty(
        r#"{
            "name": "pnpm-ws-root",
            "private": true,
            "packageManager": "pnpm@9.15.0"
        }"#,
    );
    ws.write_file("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");
    ws.write_file("lpm.toml", "pm-on-fail = \"error\"\n");
    ws.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "description": "mentions \"workspaces\" in prose",
            "scripts": { "check": "echo app-ok" }
        }"#,
    );

    let run_err = lpm(&ws)
        .current_dir(ws.path().join("packages/app"))
        .args(["run", "check"])
        .output()
        .expect("spawn pnpm-workspace member lpm run");
    assert!(
        !run_err.status.success(),
        "pnpm-workspace.yaml member must inherit root packageManager and root lpm.toml pm-on-fail=error: stdout={} stderr={}",
        String::from_utf8_lossy(&run_err.stdout),
        String::from_utf8_lossy(&run_err.stderr)
    );

    let install_err = lpm(&ws)
        .current_dir(ws.path().join("packages/app"))
        .args(["install"])
        .output()
        .expect("spawn pnpm-workspace member lpm install");
    assert!(
        !install_err.status.success(),
        "pnpm-workspace.yaml member install must enforce root packageManager under error mode"
    );

    // A member with a settings-only pnpm-workspace.yaml (no `packages:`) and an empty
    // `workspaces: []` array is still a member, not a root, and must still inherit root policy.
    ws.write_file(
        "packages/settings-member/package.json",
        r#"{
            "name": "settings-member",
            "version": "1.0.0",
            "workspaces": [],
            "scripts": { "check": "echo settings-ok" }
        }"#,
    );
    ws.write_file(
        "packages/settings-member/pnpm-workspace.yaml",
        "onlyBuiltDependencies:\n  - esbuild\n",
    );
    let settings_member_err = lpm(&ws)
        .current_dir(ws.path().join("packages/settings-member"))
        .args(["run", "check"])
        .output()
        .expect("spawn settings-only pnpm-workspace.yaml member");
    assert!(
        !settings_member_err.status.success(),
        "member with settings-only pnpm-workspace.yaml and empty workspaces must still inherit root policy: stderr={}",
        String::from_utf8_lossy(&settings_member_err.stderr)
    );
    assert!(
        String::from_utf8_lossy(&settings_member_err.stderr).contains("pnpm@9.15.0"),
        "expected root packageManager mismatch for settings-only member, got: {}",
        String::from_utf8_lossy(&settings_member_err.stderr)
    );
}

#[test]
fn workspace_member_inherits_root_package_manager_while_undeclared_subproject_and_config_list_do_not()
 {
    let ws = TempProject::empty(
        r#"{
            "name": "pm-ws-root",
            "private": true,
            "workspaces": ["packages/*"],
            "packageManager": "pnpm@9.15.0"
        }"#,
    );
    ws.write_file("lpm.toml", "pm-on-fail = \"error\"\n");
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

    let member_err = lpm(&ws)
        .current_dir(ws.path().join("packages/app"))
        .args(["run", "check"])
        .output()
        .expect("spawn member lpm run");
    assert!(
        !member_err.status.success(),
        "declared workspace member must inherit root packageManager and root lpm.toml"
    );

    let override_ok = lpm(&ws)
        .current_dir(ws.path().join("packages/override-app"))
        .args(["run", "check"])
        .output()
        .expect("spawn override member lpm run");
    assert!(
        override_ok.status.success(),
        "member packageManager must override workspace root: stderr={}",
        String::from_utf8_lossy(&override_ok.stderr)
    );

    let unowned_ok = lpm(&ws)
        .current_dir(ws.path().join("scratch/unowned"))
        .args(["run", "check"])
        .output()
        .expect("spawn undeclared subproject lpm run");
    assert!(
        unowned_ok.status.success(),
        "undeclared subproject must not inherit ancestor workspace packageManager: stderr={}",
        String::from_utf8_lossy(&unowned_ok.stderr)
    );

    // `lpm config list --json` in undeclared subproject must agree with runtime enforcement.
    let unowned_cfg = lpm(&ws)
        .current_dir(ws.path().join("scratch/unowned"))
        .args(["config", "list", "--json"])
        .output()
        .expect("spawn config list in undeclared subproject");
    assert!(unowned_cfg.status.success());
    let cfg_json: serde_json::Value =
        serde_json::from_slice(&unowned_cfg.stdout).expect("parse config list json");
    let pm_entry = cfg_json["entries"]
        .as_array()
        .expect("entries array")
        .iter()
        .find(|e| e["key"] == "pm-on-fail")
        .expect("pm-on-fail entry");
    assert_eq!(
        pm_entry["value"],
        serde_json::json!("warn"),
        "undeclared subproject must not inherit unowning workspace lpm.toml pm-on-fail: {pm_entry}"
    );
}

#[test]
fn lpm_json_only_subdirectory_still_enforces_ancestor_package_json_package_manager() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-parent-root",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0"
        }"#,
    );
    project.write_file("subdir/lpm.json", r#"{}"#);

    let err = lpm(&project)
        .current_dir(project.path().join("subdir"))
        .env("LPM_PM_ON_FAIL", "error")
        .args(["install"])
        .output()
        .expect("spawn lpm install from lpm.json-only subdir");
    assert!(
        !err.status.success(),
        "install from lpm.json-only subdir must enforce ancestor package.json packageManager"
    );
}

#[test]
fn duplicate_package_manager_keys_and_contradictory_dev_engine_ranges_are_rejected() {
    let project = TempProject::empty(
        r#"{
            "name": "pm-hardening",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "\u0070ackageManager": "pnpm@9.16.0",
            "scripts": { "check": "echo ok" }
        }"#,
    );

    let dup_err = lpm(&project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["run", "check"])
        .output()
        .expect("spawn duplicate-key check");
    assert!(
        !dup_err.status.success(),
        "duplicate packageManager JSON keys must not bypass enforcement"
    );

    project.write_file(
        "package.json",
        r#"{
            "name": "pm-hardening",
            "version": "1.0.0",
            "devEngines": {
                "packageManager": { "name": "lpm", "version": ">=99 <20" }
            },
            "scripts": { "check": "echo ok" }
        }"#,
    );
    let contra_err = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn contradictory range check");
    assert!(
        !contra_err.status.success(),
        "contradictory semver range >=99 <20 must not pass"
    );
}

#[test]
fn nested_lpm_run_deduplicates_warnings_and_strips_nested_pm_translation_marker() {
    let exe = support::lpm_binary();
    let exe_escaped = exe.display().to_string().replace('\\', "\\\\");
    let project = TempProject::empty(&format!(
        r#"{{
            "name": "pm-nested-warn",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "scripts": {{
                "leaf": "echo leaf-ok",
                "mid": "\"{exe_escaped}\" run leaf",
                "top": "\"{exe_escaped}\" run mid"
            }}
        }}"#
    ));

    let nested_out = lpm(&project)
        .args(["run", "top"])
        .output()
        .expect("spawn nested lpm run");
    assert!(
        nested_out.status.success(),
        "nested lpm run under warn mode must succeed: stderr={}",
        String::from_utf8_lossy(&nested_out.stderr)
    );
    let nested_stderr = String::from_utf8_lossy(&nested_out.stderr);
    assert_eq!(
        nested_stderr.matches("declares packageManager").count(),
        1,
        "nested lpm run must not spam duplicate packageManager warnings, got:\n{nested_stderr}"
    );

    // An outer LPM_INTERNAL_NESTED_PM_TRANSLATED=1 marker must be stripped before
    // spawning child scripts so nested lpm invocations in error-mode projects still fail.
    let error_project = TempProject::empty(
        r#"{
            "name": "pm-nested-error-target",
            "version": "1.0.0",
            "packageManager": "pnpm@9.15.0",
            "scripts": { "check": "echo should-not-run" }
        }"#,
    );
    error_project.write_file("lpm.toml", "pm-on-fail = \"error\"\n");
    let target_dir = error_project
        .path()
        .display()
        .to_string()
        .replace('\\', "\\\\");
    let outer = TempProject::empty(&format!(
        r#"{{
            "name": "pm-nested-outer",
            "version": "1.0.0",
            "scripts": {{
                "call-other": "cd \"{target_dir}\" && \"{exe_escaped}\" run check"
            }}
        }}"#
    ));

    let leak_check = lpm(&outer)
        .env("LPM_INTERNAL_NESTED_PM_TRANSLATED", "1")
        .args(["run", "call-other"])
        .output()
        .expect("spawn outer lpm run with nested translation marker");
    assert!(
        !leak_check.status.success(),
        "LPM_INTERNAL_NESTED_PM_TRANSLATED must be stripped from child scripts so nested error-mode project fails: stdout={} stderr={}",
        String::from_utf8_lossy(&leak_check.stdout),
        String::from_utf8_lossy(&leak_check.stderr)
    );
    assert!(
        String::from_utf8_lossy(&leak_check.stderr).contains("pnpm@9.15.0"),
        "expected packageManager error from nested project, got: {}",
        String::from_utf8_lossy(&leak_check.stderr)
    );

    // Project `.env` cannot inject LPM_INTERNAL_NESTED_PM_TRANSLATED=1 into child scripts.
    outer.write_file(".env", "LPM_INTERNAL_NESTED_PM_TRANSLATED=1\n");
    let dotenv_leak_check = lpm(&outer)
        .args(["run", "call-other"])
        .output()
        .expect("spawn outer lpm run with .env attempting marker injection");
    assert!(
        !dotenv_leak_check.status.success(),
        "project .env must not be able to inject LPM_INTERNAL_NESTED_PM_TRANSLATED=1: stdout={} stderr={}",
        String::from_utf8_lossy(&dotenv_leak_check.stdout),
        String::from_utf8_lossy(&dotenv_leak_check.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dotenv_leak_check.stderr).contains("pnpm@9.15.0"),
        "expected packageManager error despite .env injection attempt, got: {}",
        String::from_utf8_lossy(&dotenv_leak_check.stderr)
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

#[cfg(unix)]
#[test]
fn pm_on_fail_download_executes_verified_cached_version_and_blocks_repo_opt_in_and_tampering() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::time::UNIX_EPOCH;

    let project = TempProject::empty(
        r#"{
            "name": "pm-auto-switch-test",
            "version": "1.0.0",
            "packageManager": "lpm@0.99.0",
            "scripts": { "check": "echo host-ran" }
        }"#,
    );

    // 1. Repository lpm.toml CANNOT opt into `pm-on-fail = "download"`.
    project.write_file("lpm.toml", "pm-on-fail = \"download\"\n");
    let repo_download_err = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run with repo lpm.toml download");
    assert!(
        !repo_download_err.status.success(),
        "repo lpm.toml must not be allowed to enable pm-on-fail = download"
    );
    assert!(
        String::from_utf8_lossy(&repo_download_err.stderr).contains("machine-global opt-in"),
        "stderr={}",
        String::from_utf8_lossy(&repo_download_err.stderr)
    );
    std::fs::remove_file(project.path().join("lpm.toml")).unwrap();

    // 2. Global `lpm config set pm-on-fail download` succeeds.
    let set_global = lpm(&project)
        .args(["config", "set", "pm-on-fail", "download"])
        .output()
        .expect("spawn config set pm-on-fail download");
    assert!(
        set_global.status.success(),
        "global config set pm-on-fail download must succeed: stderr={}",
        String::from_utf8_lossy(&set_global.stderr)
    );

    // 3. Populate a valid verified cached version at <LPM_HOME>/versions/0.99.0/.
    let lpm_root = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_root).unwrap();
    std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let versions_dir = lpm_root.join("versions");
    let ver_dir = versions_dir.join("0.99.0");
    #[cfg(target_os = "macos")]
    let relpath = "LPM CLI.app/Contents/MacOS/lpm-rs";
    #[cfg(not(target_os = "macos"))]
    let relpath = "lpm";
    let exe_path = ver_dir.join(relpath);
    std::fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
    std::fs::set_permissions(&versions_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&ver_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        &exe_path,
        b"#!/bin/sh\necho \"SWITCHED_TO_0_99_0:$LPM_PM_SWITCHED:$*\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o555)).unwrap();

    let meta = std::fs::symlink_metadata(&exe_path).unwrap();
    let mtime = meta.modified().unwrap().duration_since(UNIX_EPOCH).unwrap();
    let manifest_json = serde_json::json!({
        "schema_version": 1,
        "version": "0.99.0",
        "executable_relpath": relpath,
        "manifest_sha256": "a".repeat(64),
        "asset_sha256": "b".repeat(64),
        "signed_at": "2026-12-01T00:00:00Z",
        "size": meta.len(),
        "mtime_secs": mtime.as_secs() as i64,
        "mtime_nanos": mtime.subsec_nanos(),
        "inode": meta.ino(),
    });
    std::fs::write(
        ver_dir.join("verified-manifest.json"),
        serde_json::to_vec_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    // 4. Running `lpm run check` executes the verified cached binary with LPM_PM_SWITCHED=0.99.0.
    let switched = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn switched lpm run");
    assert!(
        switched.status.success(),
        "cached verified auto-switch must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&switched.stdout),
        String::from_utf8_lossy(&switched.stderr)
    );
    let stdout = String::from_utf8_lossy(&switched.stdout);
    assert!(
        stdout.contains("SWITCHED_TO_0_99_0:0.99.0:run check"),
        "expected switched binary output with LPM_PM_SWITCHED and forwarded args, got: {stdout}"
    );

    // 5. Recursion guard refuses switching again when LPM_PM_SWITCHED is already set.
    let recursive_err = lpm(&project)
        .env("LPM_PM_SWITCHED", "0.99.0")
        .args(["run", "check"])
        .output()
        .expect("spawn recursive switch check");
    assert!(
        !recursive_err.status.success(),
        "LPM_PM_SWITCHED recursion guard must refuse re-switching"
    );
    assert!(
        String::from_utf8_lossy(&recursive_err.stderr).contains("recursive"),
        "stderr={}",
        String::from_utf8_lossy(&recursive_err.stderr)
    );

    // 6. Tampering with mode (0755 instead of 0555) under --offline refuses execution!
    std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let tampered_err = lpm(&project)
        .args(["install", "--offline"])
        .output()
        .expect("spawn tampered cached binary check");
    assert!(
        !tampered_err.status.success(),
        "tampered cached binary must fail closed under --offline"
    );
    let tampered_stdout = String::from_utf8_lossy(&tampered_err.stdout);
    assert!(
        !tampered_stdout.contains("SWITCHED_TO_0_99_0"),
        "tampered binary must NEVER be executed: stdout={tampered_stdout}"
    );
    assert!(
        String::from_utf8_lossy(&tampered_err.stderr).contains("0555"),
        "stderr={}",
        String::from_utf8_lossy(&tampered_err.stderr)
    );

    // 7. Downgrade below 0.91.0 minimum security floor fails closed!
    project.write_file(
        "package.json",
        r#"{
            "name": "pm-auto-switch-test",
            "version": "1.0.0",
            "packageManager": "lpm@0.89.0",
            "scripts": { "check": "echo host-ran" }
        }"#,
    );
    let floor_err = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn below-floor auto-switch check");
    assert!(
        !floor_err.status.success(),
        "auto-switch below 0.91.0 minimum security floor must fail closed"
    );
    let floor_stderr = String::from_utf8_lossy(&floor_err.stderr);
    assert!(
        floor_stderr.contains("minimum security floor (0.91.0)"),
        "stderr={floor_stderr}"
    );
}

#[test]
fn install_with_foreign_package_manager_tailors_migrate_hint_to_lockfile_presence() {
    // Without a foreign lockfile, `lpm install` must advise updating `packageManager`
    // rather than suggesting `lpm migrate` (which would fail with no lockfile found).
    let no_lock_project = TempProject::empty(
        r#"{
            "name": "pm-no-lock",
            "version": "1.0.0",
            "packageManager": "pnpm@9.0.0"
        }"#,
    );
    let out_no_lock = lpm(&no_lock_project)
        .args(["install"])
        .output()
        .expect("run lpm install without foreign lockfile");
    assert!(
        out_no_lock.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out_no_lock.stderr)
    );
    let stderr_no_lock = String::from_utf8_lossy(&out_no_lock.stderr);
    assert!(
        stderr_no_lock.contains("Update `packageManager`"),
        "expected update hint without foreign lockfile, got: {stderr_no_lock}"
    );
    assert!(
        !stderr_no_lock.contains("lpm migrate"),
        "must not suggest lpm migrate without foreign lockfile: {stderr_no_lock}"
    );

    // With a foreign lockfile, `lpm install` is about to write `lpm.lock`, so its hint
    // must tell the user to pass `--force` to `lpm migrate`.
    let with_lock_project = TempProject::empty(
        r#"{
            "name": "pm-with-lock",
            "version": "1.0.0",
            "packageManager": "pnpm@9.0.0"
        }"#,
    );
    with_lock_project.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    let out_with_lock = lpm(&with_lock_project)
        .args(["install"])
        .output()
        .expect("run lpm install with foreign lockfile");
    assert!(
        out_with_lock.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out_with_lock.stderr)
    );
    let stderr_with_lock = String::from_utf8_lossy(&out_with_lock.stderr);
    assert!(
        stderr_with_lock.contains("lpm migrate --force"),
        "expected `lpm migrate --force` hint when install writes lpm.lock alongside pnpm-lock.yaml, got: {stderr_with_lock}"
    );

    // When `pm-on-fail = error` blocks `lpm install` before writing `lpm.lock`, the
    // error hint must suggest `lpm migrate` without `--force`.
    let blocked_project = TempProject::empty(
        r#"{
            "name": "pm-blocked-error",
            "version": "1.0.0",
            "packageManager": "pnpm@9.0.0"
        }"#,
    );
    blocked_project.write_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    let out_blocked = lpm(&blocked_project)
        .env("LPM_PM_ON_FAIL", "error")
        .args(["install"])
        .output()
        .expect("run blocked lpm install under error mode");
    assert!(
        !out_blocked.status.success(),
        "install must fail when LPM_PM_ON_FAIL=error"
    );
    let stderr_blocked = String::from_utf8_lossy(&out_blocked.stderr);
    assert!(
        stderr_blocked.contains("lpm migrate") && !stderr_blocked.contains("lpm migrate --force"),
        "blocked install that never wrote lpm.lock must suggest `lpm migrate` without `--force`, got: {stderr_blocked}"
    );
}
