#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm, lpm_binary, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_simple_pkg(
    mock: &MockRegistry,
    name: &str,
    version: &str,
    postinstall: Option<&str>,
) {
    let mut pkg_json = serde_json::json!({
        "name": name,
        "version": version,
        "main": "index.js",
    });
    if let Some(script) = postinstall {
        pkg_json["scripts"] = serde_json::json!({ "postinstall": script });
    }
    let tarball = make_tarball_from_pkg_json(
        pkg_json,
        &[(
            "index.js",
            format!("module.exports = '{name}@{version}';\n").as_bytes(),
        )],
    );
    let mut packument = mock.package_metadata(name, version, &tarball);
    if let Some(script) = postinstall {
        packument["versions"][version]["scripts"] = serde_json::json!({ "postinstall": script });
        packument["versions"][version]["hasInstallScript"] = serde_json::json!(true);
    }
    Mock::given(method("GET"))
        .and(path(format!("/{name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(name, version)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
}

#[tokio::test]
async fn verify_deps_default_silent_on_non_lpm_repo_and_warns_to_stderr_when_lpm_install_is_stale()
{
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "verify-a", "1.0.0", None).await;
    mount_simple_pkg(&mock, "verify-b", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "verify-warn-fixture",
            "scripts": { "hello": "node -e \"console.log('hi')\"" },
            "dependencies": { "verify-a": "^1.0.0" }
        }"#,
    );

    // Non-LPM repo (never installed by LPM): default mode stays silent.
    let before_install = lpm(&project).args(["run", "hello"]).output().unwrap();
    assert!(before_install.status.success());
    let before_stderr = String::from_utf8_lossy(&before_install.stderr);
    assert!(
        !before_stderr.contains("Dependencies are out of date"),
        "non-LPM repo should not emit stale warning, got stderr:\n{before_stderr}"
    );

    // Install with LPM so `.lpm/install-hash` exists and is fresh.
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let fresh_run = lpm(&project).args(["run", "hello"]).output().unwrap();
    assert!(fresh_run.status.success());
    let fresh_stderr = String::from_utf8_lossy(&fresh_run.stderr);
    assert!(
        !fresh_stderr.contains("Dependencies are out of date"),
        "fresh LPM repo should not warn, got stderr:\n{fresh_stderr}"
    );

    // Mutate package.json to make the LPM install stale.
    project.write_file(
        "package.json",
        r#"{
            "name": "verify-warn-fixture",
            "scripts": { "hello": "node -e \"console.log('hi')\"" },
            "dependencies": { "verify-a": "^1.0.0", "verify-b": "^1.0.0" }
        }"#,
    );

    let stale_json = lpm(&project)
        .args(["--json", "run", "hello"])
        .output()
        .unwrap();
    assert!(stale_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&stale_json.stdout)
        .expect("stdout must remain pure JSON even when stale warning is emitted to stderr");
    assert_eq!(parsed["success"], true);
    let stale_stderr = String::from_utf8_lossy(&stale_json.stderr);
    assert!(
        stale_stderr.contains("Dependencies are out of date"),
        "expected stale warning on stderr, got:\n{stale_stderr}"
    );

    // `--no-verify-deps` suppresses the warning.
    let skipped = lpm(&project)
        .args(["run", "--no-verify-deps", "hello"])
        .output()
        .unwrap();
    assert!(skipped.status.success());
    let skipped_stderr = String::from_utf8_lossy(&skipped.stderr);
    assert!(
        !skipped_stderr.contains("Dependencies are out of date"),
        "`--no-verify-deps` should suppress stale warning, got:\n{skipped_stderr}"
    );
}

#[test]
fn verify_deps_error_mode_blocks_script_execution_and_no_verify_deps_bypasses() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-error-fixture",
            "scripts": { "write": "node write.js" },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file("write.js", "require('fs').writeFileSync('ran', 'yes');");

    let blocked = lpm(&project)
        .args(["--json", "run", "write"])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(
        !project.file_exists("ran"),
        "script must not execute when verifyDepsBeforeRun=error fails"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&blocked.stdout).expect("error output must be valid JSON");
    assert_eq!(payload["success"], false);
    assert_eq!(payload["error_code"], "install_policy");

    let bypassed = lpm(&project)
        .args(["run", "--no-verify-deps", "write"])
        .output()
        .unwrap();
    assert!(
        bypassed.status.success(),
        "`--no-verify-deps` should bypass error mode: {}",
        String::from_utf8_lossy(&bypassed.stderr)
    );
    assert!(project.file_exists("ran"));
}

#[test]
fn verify_deps_prompt_mode_degrades_to_error_in_non_tty_and_ci() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-prompt-fixture",
            "scripts": { "write": "node write.js" },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "prompt" }
        }"#,
    );
    project.write_file("write.js", "require('fs').writeFileSync('ran', 'yes');");

    let output = lpm(&project)
        .env("CI", "true")
        .args(["--json", "run", "write"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!project.file_exists("ran"));
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("error output must be valid JSON");
    assert_eq!(payload["error_code"], "install_policy");
}

#[tokio::test]
async fn verify_deps_install_mode_auto_installs_with_scripts_denied_and_keeps_json_stdout_pure() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(
        &mock,
        "auto-verify-pkg",
        "1.0.0",
        Some("node -e \"require('fs').writeFileSync('postinstall-ran', 'yes')\""),
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "verify-install-fixture",
            "scripts": { "use": "node use.js" },
            "dependencies": { "auto-verify-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "install" }
        }"#,
    );
    project.write_file(
        "use.js",
        "const v = require('auto-verify-pkg'); require('fs').writeFileSync('used', v);",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "run", "use"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "auto-install mode failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("auto-install must keep `lpm --json run` stdout pure JSON");
    assert_eq!(parsed["success"], true);
    assert_eq!(
        std::fs::read_to_string(project.path().join("used")).unwrap(),
        "auto-verify-pkg@1.0.0"
    );
    assert!(
        project.file_exists(".lpm/install-hash"),
        "auto-install should write .lpm/install-hash"
    );
    assert!(
        !project.file_exists("postinstall-ran")
            && !project.file_exists("node_modules/auto-verify-pkg/postinstall-ran"),
        "verifyDepsBeforeRun=install must enforce ScriptPolicy::Deny on nested install"
    );
}

#[test]
fn verify_deps_recursion_guard_prevents_nested_lpm_run_from_reverifying() {
    let lpm_path = lpm_binary();
    let project = TempProject::empty(
        r#"{
            "name": "verify-recursion-fixture",
            "scripts": {
                "outer": "node outer.js",
                "inner": "node inner.js"
            },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "warn" }
        }"#,
    );
    project.write_file(
        "outer.js",
        r#"
const { execFileSync } = require('child_process');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'inner'], { stdio: 'inherit' });
"#,
    );
    project.write_file(
        "inner.js",
        "require('fs').writeFileSync('verified-env', process.env.LPM_DEPS_VERIFIED || '');",
    );

    let output = lpm(&project)
        .env("TEST_LPM_BIN", &lpm_path)
        .args(["run", "outer"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "nested run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let warning_count = stderr.matches("Dependencies are out of date").count();
    assert_eq!(
        warning_count, 1,
        "nested lpm run must not emit a second stale warning; stderr:\n{stderr}"
    );
    let marker = std::fs::read_to_string(project.path().join("verified-env")).unwrap();
    assert!(
        !marker.is_empty(),
        "nested script should receive LPM_DEPS_VERIFIED"
    );
}

#[tokio::test]
async fn verify_deps_workspace_fast_check_catches_stale_member_and_respects_pnpm_workspace_yaml() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-pkg-a", "1.0.0", None).await;
    mount_simple_pkg(&mock, "ws-pkg-b", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-verify-root",
            "private": true
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ws-pkg-a": "^1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(project.file_exists(".lpm/workspace-sync-noop.json"));

    let member_dir = project.path().join("packages/app");
    let fresh = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        fresh.status.success(),
        "fresh workspace member run should succeed: {}",
        String::from_utf8_lossy(&fresh.stderr)
    );

    // Edit member package.json to make the workspace stale.
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ws-pkg-a": "^1.0.0", "ws-pkg-b": "^1.0.0" }
        }"#,
    );

    let stale = lpm(&project)
        .current_dir(&member_dir)
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !stale.status.success(),
        "stale workspace member must fail under pnpm-workspace.yaml verifyDepsBeforeRun: error"
    );
    let payload: serde_json::Value = serde_json::from_slice(&stale.stdout).unwrap();
    assert_eq!(payload["error_code"], "install_policy");

    // Env override disables verification cleanly.
    let env_off = lpm(&project)
        .current_dir(&member_dir)
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "off")
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(env_off.status.success());
}

#[test]
fn verify_deps_config_set_canonicalizes_false_and_config_list_reports_effective_source() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-config-fixture",
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );

    let set_off = lpm(&project)
        .args(["--json", "config", "set", "verify-deps-before-run", "false"])
        .output()
        .unwrap();
    assert!(
        set_off.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&set_off.stderr)
    );
    let set_json: serde_json::Value = serde_json::from_slice(&set_off.stdout).unwrap();
    assert_eq!(set_json["value"], "off");

    let set_bad = lpm(&project)
        .args(["config", "set", "verify-deps-before-run", "always"])
        .output()
        .unwrap();
    assert!(!set_bad.status.success());

    let listed = lpm(&project)
        .args(["--json", "config", "list"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listed_json: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let entry = listed_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "verify-deps-before-run")
        .expect("verify-deps-before-run entry must exist in config list");
    assert_eq!(entry["value"], "error");
    assert_eq!(entry["source"], "package.json > lpm");
}

#[test]
fn verify_deps_exec_and_test_enforce_error_mode_and_bypass_with_no_verify_deps() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-exec-test-fixture",
            "scripts": {
                "test": "node -e \"console.log('tested')\""
            },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );

    let exec_blocked = lpm(&project)
        .args(["--json", "exec", "nonexistent-bin"])
        .output()
        .unwrap();
    assert!(!exec_blocked.status.success());
    let exec_json: serde_json::Value = serde_json::from_slice(&exec_blocked.stdout).unwrap();
    assert_eq!(exec_json["error_code"], "install_policy");

    let test_blocked = lpm(&project).args(["--json", "test"]).output().unwrap();
    assert!(!test_blocked.status.success());
    let test_json: serde_json::Value = serde_json::from_slice(&test_blocked.stdout).unwrap();
    assert_eq!(test_json["error_code"], "install_policy");

    let test_bypassed = lpm(&project)
        .args(["test", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(
        test_bypassed.status.success(),
        "`lpm test --no-verify-deps` should succeed: {}",
        String::from_utf8_lossy(&test_bypassed.stderr)
    );
}

#[test]
fn verify_deps_dev_honors_error_mode_on_stale_project() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-dev-fixture",
            "scripts": {
                "dev": "node -e \"console.log('dev')\""
            },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );

    let dev_blocked = lpm(&project).args(["--json", "dev"]).output().unwrap();
    assert!(!dev_blocked.status.success());
    let dev_json: serde_json::Value = serde_json::from_slice(&dev_blocked.stdout).unwrap();
    assert_eq!(dev_json["error_code"], "install_policy");
}

#[tokio::test]
async fn verify_deps_workspace_postinstall_invoking_lpm_run_succeeds_under_error_and_install_modes()
{
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-hook-pkg", "1.0.0", None).await;
    let lpm_path = lpm_binary();

    for mode in ["error", "install"] {
        let project = TempProject::empty(&format!(
            r#"{{
                "name": "ws-postinstall-{mode}",
                "private": true,
                "scripts": {{
                    "gen": "node -e \"require('fs').writeFileSync('generated', 'ok')\"",
                    "postinstall": "node call_gen.js"
                }}
            }}"#
        ));
        project.write_file(
            "pnpm-workspace.yaml",
            &format!("packages:\n  - packages/*\nverifyDepsBeforeRun: {mode}\n"),
        );
        project.write_file(
            "call_gen.js",
            r#"
const { execFileSync } = require('child_process');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'gen'], { stdio: 'inherit' });
"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
                "name": "@ws/app",
                "dependencies": { "ws-hook-pkg": "^1.0.0" }
            }"#,
        );

        let install = lpm_with_registry(&project, &mock.url())
            .env("TEST_LPM_BIN", &lpm_path)
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .unwrap();
        assert!(
            install.status.success(),
            "workspace install with postinstall->lpm run failed in mode={mode}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&install.stdout),
            String::from_utf8_lossy(&install.stderr),
        );
        assert!(project.file_exists("generated"));
    }
}

#[tokio::test]
async fn verify_deps_workspace_script_only_edit_and_subdir_exec_stay_fresh() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-fresh-pkg", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-fresh-root",
            "private": true
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ws-fresh-pkg": "^1.0.0" }
        }"#,
    );
    project.write_file("packages/app/src/index.js", "console.log('from-src');\n");

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let sub_dir = project.path().join("packages/app/src");
    let sub_run_file = lpm(&project)
        .current_dir(&sub_dir)
        .args(["index.js"])
        .output()
        .unwrap();
    assert!(
        sub_run_file.status.success(),
        "run-file from workspace member subdir should stay fresh: {}",
        String::from_utf8_lossy(&sub_run_file.stderr)
    );

    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": {
                "check": "node -e \"console.log('ok')\"",
                "extra": "node -e \"console.log('extra')\""
            },
            "dependencies": { "ws-fresh-pkg": "^1.0.0" }
        }"#,
    );
    let member_dir = project.path().join("packages/app");
    let script_edit_run = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "extra"])
        .output()
        .unwrap();
    assert!(
        script_edit_run.status.success(),
        "script-only package.json edit in workspace must not fail verifyDepsBeforeRun=error: {}",
        String::from_utf8_lossy(&script_edit_run.stderr)
    );
}

#[tokio::test]
async fn verify_deps_workspace_auto_install_skips_member_lifecycle_hooks_and_catches_sibling_dep_edit()
 {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-auto-a", "1.0.0", None).await;
    mount_simple_pkg(&mock, "ws-auto-b", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-auto-root",
            "private": true,
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('root-hook-ran', 'yes')\""
            }
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: install\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"require('fs').writeFileSync('app-ran', 'yes')\"" },
            "dependencies": { "ws-auto-a": "^1.0.0" }
        }"#,
    );
    project.write_file(
        "packages/other/package.json",
        r#"{
            "name": "@ws/other",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('other-hook-ran', 'yes')\""
            },
            "dependencies": { "ws-auto-a": "^1.0.0" }
        }"#,
    );

    let app_dir = project.path().join("packages/app");
    let auto_run = lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        auto_run.status.success(),
        "workspace auto-install run failed: {}",
        String::from_utf8_lossy(&auto_run.stderr)
    );
    assert!(project.file_exists("packages/app/app-ran"));
    assert!(
        !project.file_exists("root-hook-ran")
            && !project.file_exists("packages/other/other-hook-ran"),
        "workspace verifyDepsBeforeRun=install must not silently run root or sibling lifecycle hooks"
    );

    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\n",
    );
    project.write_file(
        "packages/other/package.json",
        r#"{
            "name": "@ws/other",
            "dependencies": { "ws-auto-a": "^1.0.0", "ws-auto-b": "^1.0.0" }
        }"#,
    );
    let sibling_stale = lpm(&project)
        .current_dir(&app_dir)
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !sibling_stale.status.success(),
        "editing sibling workspace member dependencies must be detected from packages/app"
    );
    let payload: serde_json::Value = serde_json::from_slice(&sibling_stale.stdout).unwrap();
    assert_eq!(payload["error_code"], "install_policy");
}

#[test]
fn verify_deps_no_verify_deps_propagates_to_nested_run_and_supports_leading_run_file_flag() {
    let lpm_path = lpm_binary();
    let project = TempProject::empty(
        r#"{
            "name": "verify-propagate-skip",
            "scripts": {
                "outer": "node outer.js",
                "inner": "node -e \"require('fs').writeFileSync('inner-ran', 'yes')\""
            },
            "dependencies": { "some-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "outer.js",
        r#"
const { execFileSync } = require('child_process');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'inner'], { stdio: 'inherit' });
"#,
    );
    project.write_file("seed.js", "require('fs').writeFileSync('seed-ran', 'yes');");

    let nested = lpm(&project)
        .env("TEST_LPM_BIN", &lpm_path)
        .args(["run", "--no-verify-deps", "outer"])
        .output()
        .unwrap();
    assert!(
        nested.status.success(),
        "`--no-verify-deps` must propagate to nested `lpm run`: {}",
        String::from_utf8_lossy(&nested.stderr)
    );
    assert!(project.file_exists("inner-ran"));

    let naked = lpm(&project)
        .args(["--no-verify-deps", "seed.js"])
        .output()
        .unwrap();
    assert!(
        naked.status.success(),
        "`lpm --no-verify-deps seed.js` should work: {}",
        String::from_utf8_lossy(&naked.stderr)
    );
    assert!(project.file_exists("seed-ran"));
}

#[tokio::test]
async fn verify_deps_prod_install_remains_fresh_under_explicit_error_mode() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "prod-dep", "1.0.0", None).await;
    mount_simple_pkg(&mock, "dev-only-dep", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "verify-prod-fixture",
            "scripts": { "start": "node -e \"console.log(require('prod-dep'))\"" },
            "dependencies": { "prod-dep": "^1.0.0" },
            "devDependencies": { "dev-only-dep": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );

    let prod_install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--prod", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        prod_install.status.success(),
        "prod install failed: {}",
        String::from_utf8_lossy(&prod_install.stderr)
    );
    assert!(!project.file_exists(".lpm/install-hash"));
    assert!(project.file_exists(".lpm/install-omit-state.json"));

    let start = lpm(&project).args(["run", "start"]).output().unwrap();
    assert!(
        start.status.success(),
        "lpm run start after `lpm install --prod` must stay fresh under error mode: {}",
        String::from_utf8_lossy(&start.stderr)
    );
}

#[tokio::test]
async fn verify_deps_workspace_dist_and_vite_cache_and_lockfile_touch_stay_fresh() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-tool-pkg", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-tool-root",
            "private": true
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ws-tool-pkg": "^1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // Build output inside member dir + tool cache inside node_modules + touched lpm.lock.
    std::fs::create_dir_all(project.path().join("packages/app/dist")).unwrap();
    std::fs::create_dir_all(project.path().join("packages/app/node_modules/.vite")).unwrap();
    let lock_path = project.path().join("lpm.lock");
    let lock_bytes = std::fs::read(&lock_path).unwrap();
    std::fs::write(&lock_path, &lock_bytes).unwrap();

    let member_dir = project.path().join("packages/app");
    let run = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "workspace with dist/, node_modules/.vite, and touched lpm.lock must stay fresh: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[tokio::test]
async fn verify_deps_single_project_postinstall_invoking_lpm_run_succeeds() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "hook-dep", "1.0.0", None).await;
    let lpm_path = lpm_binary();

    let project = TempProject::empty(
        r#"{
            "name": "single-hook-fixture",
            "scripts": {
                "gen": "node -e \"require('fs').writeFileSync('single-gen', 'ok')\"",
                "preinstall": "node call_gen.js"
            },
            "dependencies": { "hook-dep": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "call_gen.js",
        r#"
const { execFileSync } = require('child_process');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'gen'], { stdio: 'inherit' });
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .env("TEST_LPM_BIN", &lpm_path)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "single-project preinstall invoking lpm run must not fail under error mode: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(project.file_exists("single-gen"));
}

#[test]
fn verify_deps_warn_parent_does_not_suppress_stricter_child_error_mode() {
    let lpm_path = lpm_binary();
    let project = TempProject::empty(
        r#"{
            "name": "warn-parent-root",
            "private": true,
            "scripts": { "outer": "node outer.js" },
            "workspaces": ["packages/*"],
            "lpm": { "verifyDepsBeforeRun": "warn" }
        }"#,
    );
    project.write_file(
        "packages/strict/package.json",
        r#"{
            "name": "@ws/strict",
            "scripts": { "inner": "node -e \"require('fs').writeFileSync('strict-ran', 'yes')\"" },
            "dependencies": { "missing-pkg": "^1.0.0" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "outer.js",
        r#"
const { execFileSync } = require('child_process');
const path = require('path');
execFileSync(process.env.TEST_LPM_BIN, ['run', 'inner'], {
    cwd: path.join(process.cwd(), 'packages', 'strict'),
    stdio: 'inherit'
});
"#,
    );

    let output = lpm(&project)
        .env("TEST_LPM_BIN", &lpm_path)
        .args(["run", "outer"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "warn-mode parent must not bypass member's stricter verifyDepsBeforeRun=error"
    );
    assert!(!project.file_exists("packages/strict/strict-ran"));
}

#[tokio::test]
async fn verify_deps_pnpm_workspace_yaml_catalog_bump_is_stale_and_does_not_poison_install() {
    let mock = MockRegistry::start().await;
    let tarball_1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "cat-pkg", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let tarball_2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "cat-pkg", "version": "2.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = '2.0.0';\n")],
    );
    let mut packument = mock.package_metadata("cat-pkg", "1.0.0", &tarball_1);
    let packument_2 = mock.package_metadata("cat-pkg", "2.0.0", &tarball_2);
    packument["dist-tags"]["latest"] = serde_json::json!("2.0.0");
    packument["versions"]["2.0.0"] = packument_2["versions"]["2.0.0"].clone();
    Mock::given(method("GET"))
        .and(path("/cat-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("cat-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_1)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("cat-pkg", "2.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_2)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-cat-root",
            "private": true
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\ncatalog:\n  cat-pkg: 1.0.0\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log(require('cat-pkg'))\"" },
            "dependencies": { "cat-pkg": "catalog:" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial catalog install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\ncatalog:\n  cat-pkg: 2.0.0\n",
    );

    let member_dir = project.path().join("packages/app");
    let blocked = lpm(&project)
        .current_dir(&member_dir)
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !blocked.status.success(),
        "bumping catalog version in pnpm-workspace.yaml must be reported stale"
    );
    let blocked_json: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked_json["error_code"], "install_policy");

    let reinstall = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        reinstall.status.success(),
        "reinstall after catalog bump failed: {}",
        String::from_utf8_lossy(&reinstall.stderr)
    );

    let run = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "run after reinstall should succeed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("2.0.0"),
        "reinstall must resolve bumped catalog 2.0.0, got: {}",
        String::from_utf8_lossy(&run.stdout)
    );
}

#[tokio::test]
async fn verify_deps_new_empty_member_dir_followed_by_manifest_is_caught_as_stale() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ws-newdir-pkg", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-newdir-root",
            "private": true
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - packages/*\nverifyDepsBeforeRun: error\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ws-newdir-pkg": "^1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // Create an empty directory under packages/ and run verification (which restamps watch dirs).
    std::fs::create_dir_all(project.path().join("packages/new")).unwrap();
    let member_dir = project.path().join("packages/app");
    let still_fresh = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        still_fresh.status.success(),
        "empty dir under packages/ must stay fresh: {}",
        String::from_utf8_lossy(&still_fresh.stderr)
    );

    // Now add a manifest inside packages/new: must be detected as stale!
    project.write_file(
        "packages/new/package.json",
        r#"{
            "name": "@ws/new",
            "dependencies": { "ws-newdir-pkg": "^1.0.0" }
        }"#,
    );
    let blocked = lpm(&project)
        .current_dir(&member_dir)
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !blocked.status.success(),
        "adding packages/new/package.json after restamp must be detected as stale"
    );
    let blocked_json: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked_json["error_code"], "install_policy");

    let reinstall = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        reinstall.status.success(),
        "reinstall must pick up packages/new: {}",
        String::from_utf8_lossy(&reinstall.stderr)
    );
    assert!(
        project.path().join("packages/new/node_modules").is_dir(),
        "packages/new must have node_modules installed"
    );
}

#[tokio::test]
async fn verify_passes_after_filtered_workspace_mutations_and_standalone_version_bump() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "fresh-a", "1.0.0", None).await;
    mount_simple_pkg(&mock, "fresh-b", "1.0.0", None).await;
    mount_simple_pkg(&mock, "fresh-c", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-fresh-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
            "name": "@ws/a",
            "version": "1.0.0",
            "scripts": { "check": "node -e \"console.log('a-ok')\"" },
            "dependencies": { "fresh-a": "^1.0.0" }
        }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
            "name": "@ws/b",
            "version": "1.0.0",
            "scripts": { "check": "node -e \"console.log('b-ok')\"" },
            "dependencies": { "fresh-b": "^1.0.0" }
        }"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        initial.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );

    let member_b = project.path().join("packages/b");

    // Filtered add to @ws/a must keep @ws/b and whole workspace verify fresh.
    let filtered_add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "fresh-c@1.0.0",
            "--filter",
            "@ws/a",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        filtered_add.status.success(),
        "filtered add failed: {}",
        String::from_utf8_lossy(&filtered_add.stderr)
    );
    let verify_after_add = lpm(&project).args(["verify"]).output().unwrap();
    assert!(
        verify_after_add.status.success(),
        "lpm verify must pass after filtered add:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_after_add.stdout),
        String::from_utf8_lossy(&verify_after_add.stderr)
    );
    let run_b = lpm(&project)
        .current_dir(&member_b)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        run_b.status.success(),
        "unrelated member @ws/b must stay fresh after filtered add to @ws/a: {}",
        String::from_utf8_lossy(&run_b.stderr)
    );

    // Filtered uninstall from @ws/a must also keep @ws/b fresh.
    let filtered_rm = lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "fresh-c", "--filter", "@ws/a"])
        .output()
        .unwrap();
    assert!(
        filtered_rm.status.success(),
        "filtered uninstall failed: {}",
        String::from_utf8_lossy(&filtered_rm.stderr)
    );
    let run_b_after_rm = lpm(&project)
        .current_dir(&member_b)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        run_b_after_rm.status.success(),
        "unrelated member @ws/b must stay fresh after filtered uninstall on @ws/a: {}",
        String::from_utf8_lossy(&run_b_after_rm.stderr)
    );

    // Adding a root dependency with `-w` must keep @ws/b fresh (when no `$` override references it).
    let root_add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "fresh-c@1.0.0",
            "-w",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        root_add.status.success(),
        "install -w failed: {}",
        String::from_utf8_lossy(&root_add.stderr)
    );
    let run_b_after_root = lpm(&project)
        .current_dir(&member_b)
        .args(["run", "check"])
        .output()
        .unwrap();
    assert!(
        run_b_after_root.status.success(),
        "unrelated member @ws/b must stay fresh after install -w: {}",
        String::from_utf8_lossy(&run_b_after_root.stderr)
    );

    // Standalone version bump must leave `lpm verify` passing.
    let standalone = TempProject::empty(
        r#"{
            "name": "standalone-version-bump",
            "version": "1.0.0",
            "description": "initial",
            "dependencies": { "fresh-a": "^1.0.0" }
        }"#,
    );
    let standalone_install = lpm_with_registry(&standalone, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(standalone_install.status.success());
    standalone.write_file(
        "package.json",
        r#"{
            "name": "standalone-version-bump",
            "version": "1.0.1",
            "description": "updated description",
            "dependencies": { "fresh-a": "^1.0.0" }
        }"#,
    );
    let verify_standalone = lpm(&standalone).args(["verify"]).output().unwrap();
    assert!(
        verify_standalone.status.success(),
        "standalone version/description bump must keep `lpm verify` passing:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_standalone.stdout),
        String::from_utf8_lossy(&verify_standalone.stderr)
    );
}

#[tokio::test]
async fn verify_fails_when_a_member_version_leaves_a_dependents_range() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "fresh-leaf", "1.0.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-range-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "@ws/lib",
            "version": "1.0.0",
            "dependencies": { "fresh-leaf": "^1.0.0" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "@ws/lib": "^1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Bump @ws/lib to 2.0.0 so @ws/app's `^1.0.0` range is no longer satisfied by the workspace member.
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "@ws/lib",
            "version": "2.0.0",
            "dependencies": { "fresh-leaf": "^1.0.0" }
        }"#,
    );

    let blocked = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !blocked.status.success(),
        "bumping a member referenced by a version-sensitive range must invalidate freshness"
    );
}

#[tokio::test]
async fn members_turn_stale_when_a_root_dependency_used_by_an_override_reference_changes() {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "ref-dep", "1.0.0", None).await;
    mount_simple_pkg(&mock, "ref-dep", "1.1.0", None).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-override-ref-root",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "ref-dep": "1.0.0" },
            "overrides": { "ref-dep": "$ref-dep" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": { "check": "node -e \"console.log('ok')\"" },
            "dependencies": { "ref-dep": "^1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Change root's ref-dep spec, which `$ref-dep` override references.
    project.write_file(
        "package.json",
        r#"{
            "name": "ws-override-ref-root",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "ref-dep": "1.1.0" },
            "overrides": { "ref-dep": "$ref-dep" },
            "lpm": { "verifyDepsBeforeRun": "error" }
        }"#,
    );

    let blocked = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["--json", "run", "check"])
        .output()
        .unwrap();
    assert!(
        !blocked.status.success(),
        "changing a root dependency referenced by a `$` override must invalidate member freshness"
    );
}

#[tokio::test]
async fn fresh_install_with_root_peer_provider_passes_immediate_verify_and_member_install_up_to_date()
 {
    let mock = MockRegistry::start().await;
    mount_simple_pkg(&mock, "react", "18.2.0", None).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "react-dom",
            "version": "18.2.0",
            "main": "index.js",
            "peerDependencies": { "react": "^18.2.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('react');\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-root-peer-fresh",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "react": "18.2.0" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": { "react-dom": "18.2.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "fresh workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let verify = lpm(&project)
        .args(["verify", "--filter", "@ws/app"])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "immediate lpm verify --filter @ws/app after fresh install must pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr),
    );

    let member_reinstall = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        member_reinstall.status.success(),
        "member lpm install after fresh workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&member_reinstall.stdout),
        String::from_utf8_lossy(&member_reinstall.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&member_reinstall.stdout),
        String::from_utf8_lossy(&member_reinstall.stderr),
    );
    assert!(
        combined.to_ascii_lowercase().contains("up to date"),
        "immediate member lpm install must report up to date, got:\n{combined}"
    );
}
