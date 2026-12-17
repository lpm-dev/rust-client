mod support;

use support::{TempProject, lpm};

#[test]
fn dev_engines_runtime_on_fail_error_blocks_mismatched_node_and_accepts_matching_node() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-node-error",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=99.0.0" }
            }
        }"#,
    );

    let fail = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        !fail.status.success(),
        "default onFail=error must reject mismatched node: stdout={} stderr={}",
        String::from_utf8_lossy(&fail.stdout),
        String::from_utf8_lossy(&fail.stderr)
    );
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(
        stderr.contains("devEngines.runtime") && stderr.contains(">=99.0.0"),
        "expected devEngines.runtime diagnostic, got: {stderr}"
    );

    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-node-ok",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ok" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=1.0.0", "onFail": "error" }
            }
        }"#,
    );
    let ok = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        ok.status.success(),
        "matching system node must satisfy devEngines.runtime: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("ran-ok"));
}

#[test]
fn dev_engines_runtime_on_fail_warn_and_ignore_allow_mismatched_node() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-node-warn",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-warn" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=99.0.0", "onFail": "warn" }
            }
        }"#,
    );

    let warn = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        warn.status.success(),
        "onFail=warn must allow execution: stderr={}",
        String::from_utf8_lossy(&warn.stderr)
    );
    assert!(String::from_utf8_lossy(&warn.stdout).contains("ran-warn"));
    assert!(
        String::from_utf8_lossy(&warn.stderr).contains("devEngines.runtime"),
        "onFail=warn must emit a warning: {}",
        String::from_utf8_lossy(&warn.stderr)
    );

    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-node-ignore",
            "version": "1.0.0",
            "scripts": { "check": "echo ran-ignore" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=99.0.0", "onFail": "ignore" }
            }
        }"#,
    );
    let ignore = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(ignore.status.success());
    assert!(String::from_utf8_lossy(&ignore.stdout).contains("ran-ignore"));
    assert!(
        !String::from_utf8_lossy(&ignore.stderr).contains("devEngines.runtime"),
        "onFail=ignore must stay silent: {}",
        String::from_utf8_lossy(&ignore.stderr)
    );
}

#[test]
fn dev_engines_runtime_on_fail_download_fails_closed_when_auto_download_disabled() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-node-download-disabled",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run" },
            "devEngines": {
                "runtime": { "name": "node", "version": "99.0.0", "onFail": "download" }
            }
        }"#,
    );
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "runtime-auto-download = false\n",
    )
    .unwrap();

    let out = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        !out.status.success(),
        "onFail=download must fail closed when runtime-auto-download is false"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("runtime-auto-download") || stderr.contains("auto-download failed"),
        "expected fail-closed auto-download diagnostic, got: {stderr}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("should-not-run"));
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_bun_checks_system_path_and_enforces_on_fail() {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = tempfile::tempdir().unwrap();
    let fake_bun = bin_dir.path().join("bun");
    std::fs::write(&fake_bun, "#!/bin/sh\necho 1.3.5\n").unwrap();
    std::fs::set_permissions(&fake_bun, std::fs::Permissions::from_mode(0o755)).unwrap();

    let base_path = std::env::var_os("PATH").unwrap_or_default();
    let mut joined_paths = vec![bin_dir.path().to_path_buf()];
    joined_paths.extend(std::env::split_paths(&base_path));
    let test_path = std::env::join_paths(joined_paths).unwrap();

    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-bun",
            "version": "1.0.0",
            "scripts": { "check": "echo bun-ok" },
            "devEngines": {
                "runtime": { "name": "bun", "version": "^1.3.0", "onFail": "error" }
            }
        }"#,
    );

    let ok = lpm(&project)
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        ok.status.success(),
        "matching bun on PATH must satisfy devEngines.runtime: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );

    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-bun",
            "version": "1.0.0",
            "scripts": { "check": "echo bun-ok" },
            "devEngines": {
                "runtime": { "name": "bun", "version": "^2.0.0", "onFail": "error" }
            }
        }"#,
    );
    let fail = lpm(&project)
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        !fail.status.success(),
        "mismatched bun on PATH must fail on onFail=error"
    );
    assert!(
        String::from_utf8_lossy(&fail.stderr).contains("1.3.5"),
        "diagnostic should report discovered bun version: {}",
        String::from_utf8_lossy(&fail.stderr)
    );
}

#[test]
fn dev_engines_runtime_array_uses_alternative_or_semantics() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-alternatives",
            "version": "1.0.0",
            "scripts": { "check": "echo alt-ok" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=99.0.0", "onFail": "error" },
                    { "name": "node", "version": ">=1.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );

    let ok = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        ok.status.success(),
        "second alternative in devEngines.runtime array must satisfy requirement: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("alt-ok"));

    // Mixed node + missing bun alternative must also pass when node matches.
    project.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-alternatives-mixed",
            "version": "1.0.0",
            "scripts": { "check": "echo alt-mixed-ok" },
            "devEngines": {
                "runtime": [
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" },
                    { "name": "node", "version": ">=1.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let ok_mixed = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        ok_mixed.status.success(),
        "matching node alternative must satisfy mixed node/bun array: stderr={}",
        String::from_utf8_lossy(&ok_mixed.stderr)
    );
}

#[test]
fn dev_engines_runtime_workspace_run_and_tools_enforce_on_fail_error() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-dev-engines",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": { "test": "echo should-not-run-test" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=99.0.0", "onFail": "error" }
            }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run-ws" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=99.0.0", "onFail": "error" }
            }
        }"#,
    );

    let ws_run = lpm(&project)
        .args(["run", "check", "--all"])
        .output()
        .expect("spawn lpm run --all");
    assert!(
        !ws_run.status.success(),
        "workspace lpm run --all must enforce member devEngines.runtime onFail=error"
    );
    assert!(!String::from_utf8_lossy(&ws_run.stdout).contains("should-not-run-ws"));

    let test_run = lpm(&project)
        .args(["test"])
        .output()
        .expect("spawn lpm test");
    assert!(
        !test_run.status.success(),
        "lpm test must enforce devEngines.runtime onFail=error"
    );
    assert!(!String::from_utf8_lossy(&test_run.stdout).contains("should-not-run-test"));
}

#[test]
fn dev_engines_runtime_invalid_auto_download_config_fails_closed_and_set_json_emits_bool() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-bad-config",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run" },
            "devEngines": {
                "runtime": { "name": "node", "version": "99.0.0", "onFail": "download" }
            }
        }"#,
    );

    let set_out = lpm(&project)
        .args(["--json", "config", "set", "runtime-auto-download", "false"])
        .output()
        .expect("spawn lpm config set");
    assert!(
        set_out.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_json: serde_json::Value = serde_json::from_slice(&set_out.stdout).unwrap();
    assert_eq!(
        set_json["value"],
        serde_json::Value::Bool(false),
        "config set --json must return boolean false, got: {set_json}"
    );

    // Corrupt config.toml must fail closed rather than silently enabling downloads.
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "runtime-auto-download = 0\n",
    )
    .unwrap();
    let bad = lpm(&project)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run");
    assert!(
        !bad.status.success(),
        "invalid runtime-auto-download value must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("runtime-auto-download"),
        "expected config error naming runtime-auto-download, got: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn dev_engines_runtime_root_lifecycle_postinstall_fails_closed_when_auto_download_disabled() {
    let project = TempProject::empty(
        r#"{
            "name": "dev-engines-postinstall",
            "version": "1.0.0",
            "scripts": { "postinstall": "echo postinstall-should-not-run" },
            "devEngines": {
                "runtime": { "name": "node", "version": "99.0.0", "onFail": "download" }
            }
        }"#,
    );
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "runtime-auto-download = false\n",
    )
    .unwrap();

    let out = lpm(&project)
        .args(["install", "--no-skills", "--no-audit-after-install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "lpm install root postinstall must fail closed when devEngines.runtime onFail=download is disabled"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("postinstall-should-not-run"));
}
