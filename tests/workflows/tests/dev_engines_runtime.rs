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
