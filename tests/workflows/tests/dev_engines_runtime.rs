#[allow(unused_imports)]
use crate::support;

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
        stderr.contains("runtime-auto-download"),
        "expected fail-closed auto-download diagnostic naming runtime-auto-download, got: {stderr}"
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

#[test]
fn dev_engines_runtime_array_honors_ignore_and_last_on_fail_and_skips_download_when_satisfied() {
    let dir = TempProject::empty(
        r#"{
            "name": "dev-engines-npm-array-semantics",
            "version": "1.0.0",
            "scripts": { "check": "echo ok-array" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=1.0.0", "onFail": "error" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "download" }
                ]
            }
        }"#,
    );
    let out = lpm(&dir)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check");
    assert!(
        out.status.success(),
        "satisfied Node alternative must skip Bun download even with LPM_NO_AUTO_INSTALL=1: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Array ending in `onFail: "warn"` warns instead of failing (npm checkDevEngines semantics).
    dir.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-npm-array-semantics",
            "version": "1.0.0",
            "scripts": { "check": "echo ok-warn-last" },
            "devEngines": {
                "runtime": [
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" },
                    { "name": "node", "version": ">=99.0.0", "onFail": "warn" }
                ]
            }
        }"#,
    );
    let warn_out = lpm(&dir)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check warn");
    assert!(
        warn_out.status.success(),
        "array whose last failing entry is onFail=warn must warn and succeed: {}",
        String::from_utf8_lossy(&warn_out.stderr)
    );

    // Array containing an `onFail: "ignore"` alternative passes (npm checkDevEngines semantics).
    dir.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-npm-array-semantics",
            "version": "1.0.0",
            "scripts": { "check": "echo ok-ignore" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=99.0.0", "onFail": "error" },
                    { "name": "node", "version": ">=98.0.0", "onFail": "ignore" }
                ]
            }
        }"#,
    );
    let ignore_out = lpm(&dir)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check ignore");
    assert!(
        ignore_out.status.success(),
        "array whose last entry is onFail=ignore must pass: {}",
        String::from_utf8_lossy(&ignore_out.stderr)
    );

    // Array where `onFail: "ignore"` is NOT last must still apply the last
    // failing entry's policy (`error`) — matching npm's `checkDevEngines`.
    dir.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-npm-array-semantics",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run-ignore-first" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=99.0.0", "onFail": "ignore" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let ignore_first_out = lpm(&dir)
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check ignore-first");
    assert!(
        !ignore_first_out.status.success(),
        "array with onFail=ignore before a failing onFail=error entry must fail: stdout={} stderr={}",
        String::from_utf8_lossy(&ignore_first_out.stdout),
        String::from_utf8_lossy(&ignore_first_out.stderr)
    );
    let ignore_first_stderr = String::from_utf8_lossy(&ignore_first_out.stderr);
    assert!(
        ignore_first_stderr.contains("devEngines.runtime") && ignore_first_stderr.contains("Bun"),
        "expected Bun devEngines.runtime error, got: {ignore_first_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&ignore_first_out.stdout).contains("should-not-run-ignore-first")
    );

    // Array ending in `onFail: "warn"` after an unsatisfied `download` entry
    // must warn and continue rather than aborting when auto-download is disabled.
    dir.write_file(
        "package.json",
        r#"{
            "name": "dev-engines-npm-array-semantics",
            "version": "1.0.0",
            "scripts": { "check": "echo ok-download-then-warn" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=99.0.0", "onFail": "ignore" },
                    { "name": "bun", "version": "99.0.0", "onFail": "download" },
                    { "name": "node", "version": ">=99.0.0", "onFail": "warn" }
                ]
            }
        }"#,
    );
    let download_then_warn = lpm(&dir)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check download-then-warn");
    assert!(
        download_then_warn.status.success(),
        "unsatisfied [ignore, download, warn] array must warn and proceed under LPM_NO_AUTO_INSTALL=1: {}",
        String::from_utf8_lossy(&download_then_warn.stderr)
    );
    assert!(String::from_utf8_lossy(&download_then_warn.stdout).contains("ok-download-then-warn"));
}

#[test]
fn dev_engines_runtime_workspace_run_skips_redundant_bun_download_when_node_satisfies_array() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-dev-engines-redundant-download",
            "private": true,
            "workspaces": ["packages/*"],
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=1.0.0", "onFail": "error" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "download" }
                ]
            }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "echo ws-member-ok" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=1.0.0", "onFail": "error" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "download" }
                ]
            }
        }"#,
    );

    let ws_run = lpm(&project)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check", "--all"])
        .output()
        .expect("spawn lpm run check --all");
    assert!(
        ws_run.status.success(),
        "workspace run must skip redundant Bun download when Node satisfies devEngines.runtime array: stderr={}",
        String::from_utf8_lossy(&ws_run.stderr)
    );
    assert!(String::from_utf8_lossy(&ws_run.stdout).contains("ws-member-ok"));
}

#[test]
fn dev_engines_runtime_locked_checksum_conflict_refuses_overwrite_and_missing_sidecar_fails_closed()
{
    let lpm_home = tempfile::tempdir().unwrap();
    let version = "22.14.0";
    let version_dir = lpm_home.path().join("runtimes/node").join(version);
    let bin_dir = if cfg!(windows) {
        version_dir.clone()
    } else {
        version_dir.join("bin")
    };
    std::fs::create_dir_all(&bin_dir).unwrap();
    let node_bin = if cfg!(windows) {
        bin_dir.join("node.exe")
    } else {
        bin_dir.join("node")
    };
    std::fs::write(&node_bin, "#!/bin/sh\necho v22.14.0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let project = TempProject::empty(
        r#"{
            "name": "locked-checksum-integrity",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run" }
        }"#,
    );
    project.write_file(".nvmrc", "22\n");
    let locked_sha = format!("sha256-{}", "a".repeat(64));
    let lock_text = format!(
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
    );
    project.write_file("lpm.lock", &lock_text);

    // 1. Missing .lpm-archive.json sidecar must fail closed on `lpm run` with
    // a real remediation command (never a nonexistent `--force` flag).
    let missing_sidecar = lpm(&project)
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run missing sidecar");
    assert!(
        !missing_sidecar.status.success(),
        "missing .lpm-archive.json sidecar must fail closed when lockfile pins checksums"
    );
    let missing_stderr = String::from_utf8_lossy(&missing_sidecar.stderr);
    assert!(
        missing_stderr.contains(".lpm-archive.json") && missing_stderr.contains("lpm use --remove"),
        "expected missing-sidecar diagnostic with `lpm use --remove` hint, got: {missing_stderr}"
    );
    assert!(
        !missing_stderr.contains("--force"),
        "diagnostic must not suggest nonexistent `--force` flag: {missing_stderr}"
    );

    // 1b. Mixed and escaped TOML header styles (`["runtimes".node.checksums]`
    // and `["runt\u0069mes".node.checksums]`) must still enforce the locked
    // checksums rather than silently skipping them.
    for header in [
        "[\"runtimes\".node.checksums]",
        "[\"runt\\u0069mes\".node.checksums]",
    ] {
        let mixed_lock_text = format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n{header}\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        );
        project.write_file("lpm.lock", &mixed_lock_text);
        let mixed_missing = lpm(&project)
            .env("LPM_HOME", lpm_home.path())
            .args(["run", "check"])
            .output()
            .expect("spawn lpm run mixed toml headers");
        assert!(
            !mixed_missing.status.success(),
            "non-canonical TOML header `{header}` in lpm.lock must still enforce runtime checksums"
        );
        assert!(
            String::from_utf8_lossy(&mixed_missing.stderr).contains(".lpm-archive.json"),
            "expected missing sidecar diagnostic for header `{header}`, got: {}",
            String::from_utf8_lossy(&mixed_missing.stderr)
        );
    }
    project.write_file("lpm.lock", &lock_text);

    // 2. Conflicting sidecar must NOT be silently overwritten by `lpm install`.
    let wrong_hex = "b".repeat(64);
    let sidecar_json = serde_json::json!({
        "filename": format!("node-v{version}-darwin-arm64.tar.gz"),
        "sha256": wrong_hex,
        "platform_checksums": {
            format!("node-v{version}-darwin-arm64.tar.gz"): format!("sha256-{wrong_hex}")
        }
    });
    std::fs::write(
        version_dir.join(".lpm-archive.json"),
        serde_json::to_string(&sidecar_json).unwrap(),
    )
    .unwrap();

    let install_out = lpm(&project)
        .env("LPM_HOME", lpm_home.path())
        .args(["install"])
        .output()
        .expect("spawn lpm install with conflicting sidecar");
    assert!(
        !install_out.status.success(),
        "lpm install must refuse to silently overwrite committed runtime checksums with conflicting local sidecar"
    );
    let install_stderr = String::from_utf8_lossy(&install_out.stderr);
    assert!(
        install_stderr.contains("conflicts with lpm.lock")
            && install_stderr.contains("lpm use --remove")
            && !install_stderr.contains("--force"),
        "expected checksum conflict diagnostic with `lpm use --remove` and without `--force`, got: {install_stderr}"
    );
    let lock_after = project.read_file("lpm.lock");
    assert!(
        lock_after.contains(&locked_sha),
        "lpm.lock committed checksum must remain unchanged after rejected install"
    );

    // 3. Equivalent bare hex in `lpm.lock` vs `sha256-` in sidecar must NOT
    // trigger a false checksum conflict on `lpm install`.
    let bare_hex = "a".repeat(64);
    let matching_sidecar = serde_json::json!({
        "filename": format!("node-v{version}-darwin-arm64.tar.gz"),
        "sha256": bare_hex,
        "platform_checksums": {
            format!("node-v{version}-darwin-arm64.tar.gz"): format!("sha256-{bare_hex}")
        }
    });
    std::fs::write(
        version_dir.join(".lpm-archive.json"),
        serde_json::to_string(&matching_sidecar).unwrap(),
    )
    .unwrap();
    let bare_lock_text = format!(
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{bare_hex}\"\n"
    );
    project.write_file("lpm.lock", &bare_lock_text);
    let matching_install = lpm(&project)
        .env("LPM_HOME", lpm_home.path())
        .args(["install", "--no-skills", "--no-audit-after-install"])
        .output()
        .expect("spawn lpm install with matching bare hex");
    assert!(
        matching_install.status.success(),
        "equivalent bare hex and sha256- prefixed checksum must not conflict: stderr={}",
        String::from_utf8_lossy(&matching_install.stderr)
    );
}

#[test]
fn dev_engines_runtime_ignores_unrelated_broken_ancestor_lockfile() {
    let outer = tempfile::tempdir().unwrap();
    std::fs::write(outer.path().join("lpm.lock"), "<<< not valid toml >>>\n").unwrap();
    let child_dir = outer.path().join("standalone-app");
    std::fs::create_dir_all(&child_dir).unwrap();
    std::fs::write(
        child_dir.join("package.json"),
        r#"{
            "name": "standalone-app",
            "version": "1.0.0",
            "scripts": { "check": "echo ok-child" }
        }"#,
    )
    .unwrap();
    std::fs::write(child_dir.join(".nvmrc"), "22\n").unwrap();

    let harness = TempProject::empty(r#"{"name":"harness","version":"1.0.0"}"#);
    let out = lpm(&harness)
        .current_dir(&child_dir)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run check in child");
    assert!(
        out.status.success(),
        "unrelated broken ancestor lpm.lock must not break standalone lpm run: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dev_engines_runtime_empty_workspace_lockfile_does_not_override_member_local_runtime_pin() {
    let lpm_home = tempfile::tempdir().unwrap();
    let version = "22.14.0";
    let version_dir = lpm_home.path().join("runtimes/node").join(version);
    let bin_dir = if cfg!(windows) {
        version_dir
    } else {
        version_dir.join("bin")
    };
    std::fs::create_dir_all(&bin_dir).unwrap();
    let node_bin = if cfg!(windows) {
        bin_dir.join("node.exe")
    } else {
        bin_dir.join("node")
    };
    std::fs::write(&node_bin, "#!/bin/sh\necho v22.14.0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let ws = TempProject::empty(
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    // Workspace root lockfile has no matching importer for packages/a (only a
    // commented header, which must never count as a declared importer).
    ws.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n# [importers.\"packages/a\"]\n",
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run" }
        }"#,
    );
    ws.write_file("packages/a/.nvmrc", "22\n");
    let locked_sha = format!("sha256-{}", "a".repeat(64));
    ws.write_file(
        "packages/a/lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );

    let out = lpm(&ws)
        .current_dir(ws.path().join("packages/a"))
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run in workspace member");
    assert!(
        !out.status.success(),
        "empty workspace lockfile with commented importer header must not shadow member local lpm.lock runtime checksums"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar failure from member local lockfile, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ws_all = lpm(&ws)
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check", "--all"])
        .output()
        .expect("spawn lpm run --all");
    assert!(
        !ws_all.status.success(),
        "workspace `lpm run --all` must also enforce member-local lpm.lock runtime checksums"
    );
    assert!(
        String::from_utf8_lossy(&ws_all.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar failure from member local lockfile under --all, got: {}",
        String::from_utf8_lossy(&ws_all.stderr)
    );

    // Conversely, a newly added member WITHOUT its own local lpm.lock must
    // still inherit root `[runtimes]` pins from the workspace lockfile.
    ws.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );
    ws.write_file(
        "packages/c/package.json",
        r#"{
            "name": "pkg-c",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run-c" }
        }"#,
    );
    ws.write_file("packages/c/.nvmrc", "22\n");
    let member_c = lpm(&ws)
        .current_dir(ws.path().join("packages/c"))
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run in unlisted member without local lockfile");
    assert!(
        !member_c.status.success(),
        "workspace member without local lpm.lock must inherit workspace root [runtimes] checksums"
    );
    assert!(
        String::from_utf8_lossy(&member_c.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar diagnostic for unlisted member without local lockfile, got: {}",
        String::from_utf8_lossy(&member_c.stderr)
    );
    // Also verify a member path containing `#` (`packages/c#`) and non-canonical
    // importer headers (single quotes, spaces, and parent `[importers]` table)
    // still enforce workspace `[runtimes]` checksums over an empty local lockfile.
    ws.write_file(
        "packages/c#/package.json",
        r#"{
            "name": "pkg-c-hash",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run-c-hash" }
        }"#,
    );
    ws.write_file("packages/c#/.nvmrc", "22\n");
    ws.write_file(
        "packages/c#/lpm.lock",
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n",
    );
    ws.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[importers.\"packages/c#\"] # trailing comment [ignored]\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );
    let member_c_hash = lpm(&ws)
        .current_dir(ws.path().join("packages/c#"))
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check"])
        .output()
        .expect("spawn lpm run in member path containing #");
    assert!(
        !member_c_hash.status.success(),
        "workspace lockfile with `[importers.\"packages/c#\"]` must enforce root checksums over empty member local lock"
    );
    assert!(
        String::from_utf8_lossy(&member_c_hash.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar diagnostic for packages/c#, got: {}",
        String::from_utf8_lossy(&member_c_hash.stderr)
    );

    ws.write_file(
        "packages/a/lpm.lock",
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n",
    );
    for importer_block in [
        "[importers.'packages/a']\n",
        "[ importers . \"packages/a\" ]\n",
        "[importers]\n\"packages/a\" = {}\n",
    ] {
        ws.write_file(
            "lpm.lock",
            &format!(
                "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n{importer_block}\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
            ),
        );
        let non_canon = lpm(&ws)
            .current_dir(ws.path().join("packages/a"))
            .env("LPM_HOME", lpm_home.path())
            .args(["run", "check"])
            .output()
            .expect("spawn lpm run non-canonical importer header");
        assert!(
            !non_canon.status.success(),
            "workspace lockfile with non-canonical importer `{importer_block}` must enforce root checksums over empty member local lock"
        );
        assert!(
            String::from_utf8_lossy(&non_canon.stderr).contains(".lpm-archive.json"),
            "expected missing sidecar diagnostic for `{importer_block}`, got: {}",
            String::from_utf8_lossy(&non_canon.stderr)
        );
    }

    // Inherited root runtime (`ws/.nvmrc`) with member-local `lpm.lock`
    // checksums (and NO member `.nvmrc`) must still fail closed under `--all`.
    ws.write_file(".nvmrc", "22\n");
    ws.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n",
    );
    ws.write_file(
        "packages/d/package.json",
        r#"{
            "name": "pkg-d",
            "version": "1.0.0",
            "scripts": { "check": "echo should-not-run-d" }
        }"#,
    );
    ws.write_file(
        "packages/d/lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{version}\"\n\n[runtimes.node.checksums]\n\"node-v{version}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );
    let inherited_member_lock = lpm(&ws)
        .env("LPM_HOME", lpm_home.path())
        .args(["run", "check", "--filter", "pkg-d"])
        .output()
        .expect("spawn lpm run --filter pkg-d");
    assert!(
        !inherited_member_lock.status.success(),
        "inherited root runtime must still be verified against member-local lpm.lock checksums"
    );
    assert!(
        String::from_utf8_lossy(&inherited_member_lock.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar diagnostic for inherited root runtime against member local lockfile, got: {}",
        String::from_utf8_lossy(&inherited_member_lock.stderr)
    );

    // Stale member-local runtime pin (pins Node 20.11.0 while root `.nvmrc` is
    // 22) must be ignored consistently with `matching_locked_pin` on direct runs.
    ws.write_file(
        "packages/d/lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"20.11.0\"\n\n[runtimes.node.checksums]\n\"node-v20.11.0-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );
    let stale_member_lock = lpm(&ws)
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check", "--filter", "pkg-d"])
        .output()
        .expect("spawn lpm run --filter pkg-d with stale local pin");
    assert!(
        stale_member_lock.status.success(),
        "stale member-local runtime pin that no longer satisfies root .nvmrc must not block workspace run: {}",
        String::from_utf8_lossy(&stale_member_lock.stderr)
    );
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_workspace_root_pin_preserved_when_member_download_selector_filtered() {
    use std::os::unix::fs::PermissionsExt;

    let lpm_home = tempfile::tempdir().unwrap();
    let version = "22.14.0";
    let bin_dir = lpm_home
        .path()
        .join("runtimes/node")
        .join(version)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let node_bin = bin_dir.join("node");
    std::fs::write(&node_bin, "#!/bin/sh\necho v22.14.0\n").unwrap();
    std::fs::set_permissions(&node_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ws = TempProject::empty(
        r#"{
            "name": "ws-root-pin-preserve",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(".nvmrc", "22\n");
    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": "^22.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );

    let direct = lpm(&ws)
        .current_dir(ws.path().join("packages/a"))
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check"])
        .output()
        .expect("spawn direct member lpm run");
    assert!(
        direct.status.success(),
        "direct member run must keep inherited root Node 22.14.0 on PATH when download alternative is satisfied: {}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert!(
        String::from_utf8_lossy(&direct.stdout).contains("v22.14.0"),
        "expected managed v22.14.0 output, got: {}",
        String::from_utf8_lossy(&direct.stdout)
    );

    let ws_all = lpm(&ws)
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "check", "--all"])
        .output()
        .expect("spawn workspace lpm run --all");
    assert!(
        ws_all.status.success(),
        "workspace `lpm run --all` must keep inherited root Node 22.14.0 on PATH: {}",
        String::from_utf8_lossy(&ws_all.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ws_all.stdout).contains("v22.14.0"),
        "expected managed v22.14.0 output under --all, got: {}",
        String::from_utf8_lossy(&ws_all.stdout)
    );

    // When the root pin is NOT installed locally and system PATH holds an
    // older Node 20.11.0:
    // 1. If the member's `devEngines.runtime` array is satisfied by system
    //    Node 20 (`>=20.0.0`), the redundant `devEngines` download selector is
    //    dropped while preserving the root `.nvmrc` ("22") warning (not a
    //    misleading `devEngines` failure).
    // 2. If the member requires `>=22.0.0` (NOT satisfied by system Node 20),
    //    the download selector is kept and fails closed under
    //    `LPM_NO_AUTO_INSTALL=1`.
    let empty_lpm_home = tempfile::tempdir().unwrap();
    let fake_bin = tempfile::tempdir().unwrap();
    let sys_node = fake_bin.path().join("node");
    std::fs::write(&sys_node, "#!/bin/sh\necho v20.11.0\n").unwrap();
    std::fs::set_permissions(&sys_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    let test_path = format!(
        "{}:{}",
        fake_bin.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=20.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let cold_satisfied = lpm(&ws)
        .current_dir(ws.path().join("packages/a"))
        .env("LPM_HOME", empty_lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct member lpm run with satisfied >=20 and uninstalled root pin");
    assert!(
        cold_satisfied.status.success(),
        "when system Node 20 satisfies >=20.0.0, dropping redundant devEngines download selector must warn on .nvmrc and succeed: {}",
        String::from_utf8_lossy(&cold_satisfied.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cold_satisfied.stderr).contains(".nvmrc"),
        "expected inherited .nvmrc warning when root pin is not installed, got: {}",
        String::from_utf8_lossy(&cold_satisfied.stderr)
    );

    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=22.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let cold_unsatisfied = lpm(&ws)
        .current_dir(ws.path().join("packages/a"))
        .env("LPM_HOME", empty_lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct member lpm run with unsatisfied >=22 and uninstalled root pin");
    assert!(
        !cold_unsatisfied.status.success(),
        "when system Node 20 does NOT satisfy >=22.0.0, devEngines download selector must remain active and fail closed; stdout={} stderr={}",
        String::from_utf8_lossy(&cold_unsatisfied.stdout),
        String::from_utf8_lossy(&cold_unsatisfied.stderr)
    );
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_workspace_member_override_succeeds_when_root_lockfile_pins_different_version()
 {
    use std::os::unix::fs::PermissionsExt;

    let lpm_home = tempfile::tempdir().unwrap();
    let root_ver = "22.14.0";
    let member_ver = "20.11.0";
    let root_sha = "a".repeat(64);
    for (ver, sha) in [(root_ver, Some(root_sha.as_str())), (member_ver, None)] {
        let ver_dir = lpm_home.path().join("runtimes/node").join(ver);
        let bin_dir = ver_dir.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let node_bin = bin_dir.join("node");
        std::fs::write(&node_bin, format!("#!/bin/sh\necho v{ver}\n")).unwrap();
        std::fs::set_permissions(&node_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Some(sha) = sha {
            let archive_name = format!("node-v{ver}-darwin-arm64.tar.gz");
            std::fs::write(
                ver_dir.join(".lpm-archive.json"),
                format!("{{\"filename\":\"{archive_name}\",\"sha256\":\"{sha}\"}}"),
            )
            .unwrap();
        }
    }

    let ws = TempProject::empty(
        r#"{
            "name": "ws-member-override",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(".nvmrc", "22\n");
    ws.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{root_ver}\"\n\n[runtimes.node.checksums]\n\"node-v{root_ver}-darwin-arm64.tar.gz\" = \"sha256-{root_sha}\"\n"
        ),
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" }
        }"#,
    );
    ws.write_file("packages/a/.nvmrc", "20\n");

    for args in [
        vec!["run", "check", "--all"],
        vec!["run", "check", "--filter", "pkg-a"],
    ] {
        let out = lpm(&ws)
            .env("LPM_HOME", lpm_home.path())
            .env("LPM_NO_AUTO_INSTALL", "1")
            .args(&args)
            .output()
            .expect("spawn workspace member override run");
        assert!(
            out.status.success(),
            "`lpm {}` must allow member `.nvmrc` override when root lpm.lock pins a different version: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("v20.11.0"),
            "expected member override v20.11.0 for `lpm {}`, got: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Member overriding the root via a `devEngines.runtime` download selector
    // with its own matching local `lpm.lock` must also succeed under `--filter`
    // and `--all` (never falsely rejected against the root's resolved version).
    let override_ver = "22.16.0";
    let override_sha = "b".repeat(64);
    let override_dir = lpm_home.path().join("runtimes/node").join(override_ver);
    let override_bin_dir = override_dir.join("bin");
    std::fs::create_dir_all(&override_bin_dir).unwrap();
    let override_node = override_bin_dir.join("node");
    std::fs::write(&override_node, format!("#!/bin/sh\necho v{override_ver}\n")).unwrap();
    std::fs::set_permissions(&override_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        override_dir.join(".lpm-archive.json"),
        format!(
            "{{\"filename\":\"node-v{override_ver}-darwin-arm64.tar.gz\",\"sha256\":\"{override_sha}\"}}"
        ),
    )
    .unwrap();
    ws.write_file(
        "packages/b/package.json",
        r#"{
            "name": "pkg-b",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": { "name": "node", "version": ">=22.16.0", "onFail": "download" }
            }
        }"#,
    );
    ws.write_file(
        "packages/b/lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{override_ver}\"\n\n[runtimes.node.checksums]\n\"node-v{override_ver}-darwin-arm64.tar.gz\" = \"sha256-{override_sha}\"\n"
        ),
    );
    for args in [
        vec!["run", "check", "--filter", "pkg-b"],
        vec!["run", "check", "--all"],
    ] {
        let dev_engine_out = lpm(&ws)
            .env("LPM_HOME", lpm_home.path())
            .env("LPM_NO_AUTO_INSTALL", "1")
            .args(&args)
            .output()
            .expect("spawn workspace run for devEngines override member");
        assert!(
            dev_engine_out.status.success(),
            "`lpm {}` must allow member `devEngines.runtime` override with matching local lock: {}",
            args.join(" "),
            String::from_utf8_lossy(&dev_engine_out.stderr)
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&dev_engine_out.stdout),
            String::from_utf8_lossy(&dev_engine_out.stderr)
        );
        assert!(
            combined.contains("v22.16.0"),
            "expected v22.16.0 for `lpm {}`, got: {combined}",
            args.join(" "),
        );
    }
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_direct_sync_warn_fallback_inherits_workspace_root_pin() {
    use std::os::unix::fs::PermissionsExt;

    let lpm_home = tempfile::tempdir().unwrap();
    let root_ver = "22.14.0";
    let ver_dir = lpm_home.path().join("runtimes/node").join(root_ver);
    let bin_dir = ver_dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let node_bin = bin_dir.join("node");
    std::fs::write(&node_bin, format!("#!/bin/sh\necho v{root_ver}\n")).unwrap();
    std::fs::set_permissions(&node_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ws = TempProject::empty(
        r#"{
            "name": "ws-warn-fallback",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(".nvmrc", "22\n");
    ws.write_file(
        "packages/w/package.json",
        r#"{
            "name": "pkg-w",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=99.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "warn" }
                ]
            }
        }"#,
    );

    let fake_sys_bin = tempfile::tempdir().unwrap();
    let sys_node = fake_sys_bin.path().join("node");
    std::fs::write(&sys_node, "#!/bin/sh\necho v18.19.0\n").unwrap();
    std::fs::set_permissions(&sys_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    let test_path = format!(
        "{}:{}",
        fake_sys_bin.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let warn_direct = lpm(&ws)
        .current_dir(ws.path().join("packages/w"))
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct run with warn fallback");
    assert!(
        warn_direct.status.success(),
        "direct warn-fallback run must succeed: {}",
        String::from_utf8_lossy(&warn_direct.stderr)
    );
    assert!(
        String::from_utf8_lossy(&warn_direct.stdout).contains("v22.14.0"),
        "direct sync run with warn-skipped download selector must inherit root Node 22.14.0 instead of system Node 18.19.0, got stdout={} stderr={}",
        String::from_utf8_lossy(&warn_direct.stdout),
        String::from_utf8_lossy(&warn_direct.stderr)
    );

    // Sync-to-async warn fallback must not emit duplicate "Using Node.js" lines
    // when a sibling runtime is already ready on the initial sync pass.
    ws.write_file(
        "packages/w2/package.json",
        r#"{
            "name": "pkg-w2",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "bun", "version": ">=99.0.0", "onFail": "download" },
                    { "name": "node", "version": ">=99.0.0", "onFail": "warn" }
                ]
            }
        }"#,
    );
    ws.write_file("packages/w2/.nvmrc", "22\n");
    let single_using = lpm(&ws)
        .current_dir(ws.path().join("packages/w2"))
        .env("LPM_HOME", lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct warn fallback with ready sibling");
    assert!(
        single_using.status.success(),
        "warn fallback with ready sibling must succeed: {}",
        String::from_utf8_lossy(&single_using.stderr)
    );
    let using_count = String::from_utf8_lossy(&single_using.stderr)
        .matches("Using Node.js")
        .count();
    assert_eq!(
        using_count,
        1,
        "sync-to-async warn fallback must print `Using Node.js` exactly once, got stderr: {}",
        String::from_utf8_lossy(&single_using.stderr)
    );
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_cold_incompatible_root_pin_keeps_member_download_when_auto_install_enabled()
{
    use std::os::unix::fs::PermissionsExt;

    let lpm_home = tempfile::tempdir().unwrap();
    let managed_ver = "22.16.0";
    let bin_dir = lpm_home
        .path()
        .join("runtimes/node")
        .join(managed_ver)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let managed_node = bin_dir.join("node");
    std::fs::write(&managed_node, format!("#!/bin/sh\necho v{managed_ver}\n")).unwrap();
    std::fs::set_permissions(&managed_node, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cold_ws = TempProject::empty(
        r#"{
            "name": "ws-cold-enabled",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    cold_ws.write_file(".nvmrc", "18\n");
    cold_ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=22.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let fake_sys = tempfile::tempdir().unwrap();
    let sys_node = fake_sys.path().join("node");
    std::fs::write(&sys_node, "#!/bin/sh\necho v22.0.0\n").unwrap();
    std::fs::set_permissions(&sys_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    let test_path = format!(
        "{}:{}",
        fake_sys.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let out = lpm(&cold_ws)
        .current_dir(cold_ws.path().join("packages/a"))
        .env("LPM_HOME", lpm_home.path())
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct run with auto-install enabled and cold incompatible root pin");
    assert!(
        out.status.success(),
        "cold incompatible root .nvmrc must keep member >=22 selector and use managed 22.16.0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("v22.16.0"),
        "expected managed v22.16.0 instead of system v22.0.0 or incompatible root 18, got stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn dev_engines_runtime_cold_root_pin_respects_disabled_auto_install_and_security_errors() {
    use std::os::unix::fs::PermissionsExt;

    // 1. With auto-install disabled (`LPM_NO_AUTO_INSTALL=1`), a cold root
    //    `.nvmrc` (`18`) cannot be downloaded; when system Node 22 already
    //    satisfies the member's `[node >=22 download, bun >=99 error]` array
    //    and no managed Node is installed, direct `lpm run` must succeed with
    //    system Node 22 (matching `lpm run --filter`).
    let empty_lpm_home = tempfile::tempdir().unwrap();
    let cold_ws = TempProject::empty(
        r#"{
            "name": "ws-cold-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    cold_ws.write_file(".nvmrc", "18\n");
    cold_ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=22.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=99.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let fake_sys = tempfile::tempdir().unwrap();
    let sys_node = fake_sys.path().join("node");
    std::fs::write(&sys_node, "#!/bin/sh\necho v22.0.0\n").unwrap();
    std::fs::set_permissions(&sys_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sys_bun = fake_sys.path().join("bun");
    std::fs::write(&sys_bun, "#!/bin/sh\necho 1.3.0\n").unwrap();
    std::fs::set_permissions(&sys_bun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let test_path = format!(
        "{}:{}",
        fake_sys.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let cold_disabled = lpm(&cold_ws)
        .current_dir(cold_ws.path().join("packages/a"))
        .env("LPM_HOME", empty_lpm_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct run with cold root pin and disabled auto-install");
    assert!(
        cold_disabled.status.success(),
        "cold root pin with auto-install disabled must not reject satisfied system Node 22: {}",
        String::from_utf8_lossy(&cold_disabled.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cold_disabled.stdout).contains("v22.0.0"),
        "expected system Node v22.0.0, got stdout={} stderr={}",
        String::from_utf8_lossy(&cold_disabled.stdout),
        String::from_utf8_lossy(&cold_disabled.stderr)
    );

    // 2. When an inherited root runtime IS installed and pinned in lpm.lock
    //    with checksums, a missing `.lpm-archive.json` sidecar MUST fail closed
    //    even if a different alternative (`bun >=1.0.0`) satisfies the array.
    let tampered_home = tempfile::tempdir().unwrap();
    let ver = "18.20.0";
    let bin_dir = tampered_home
        .path()
        .join("runtimes/node")
        .join(ver)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let installed_node = bin_dir.join("node");
    std::fs::write(&installed_node, format!("#!/bin/sh\necho v{ver}\n")).unwrap();
    std::fs::set_permissions(&installed_node, std::fs::Permissions::from_mode(0o755)).unwrap();
    let locked_sha = format!("sha256-{}", "c".repeat(64));
    cold_ws.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 15\ngenerated-by = \"lpm 0.90.0\"\n\n[runtimes.node]\nversion = \"{ver}\"\n\n[runtimes.node.checksums]\n\"node-v{ver}-darwin-arm64.tar.gz\" = \"{locked_sha}\"\n"
        ),
    );
    cold_ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "pkg-a",
            "version": "1.0.0",
            "scripts": { "check": "node -v" },
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": ">=22.0.0", "onFail": "download" },
                    { "name": "bun", "version": ">=1.0.0", "onFail": "error" }
                ]
            }
        }"#,
    );
    let security_fail = lpm(&cold_ws)
        .current_dir(cold_ws.path().join("packages/a"))
        .env("LPM_HOME", tampered_home.path())
        .env("LPM_NO_AUTO_INSTALL", "1")
        .env("PATH", &test_path)
        .args(["run", "check"])
        .output()
        .expect("spawn direct run with missing checksum sidecar and satisfied bun alternative");
    assert!(
        !security_fail.status.success(),
        "missing checksum sidecar on inherited root runtime must fail closed even when bun alternative satisfies array; stdout={} stderr={}",
        String::from_utf8_lossy(&security_fail.stdout),
        String::from_utf8_lossy(&security_fail.stderr)
    );
    assert!(
        String::from_utf8_lossy(&security_fail.stderr).contains(".lpm-archive.json"),
        "expected missing sidecar diagnostic, got: {}",
        String::from_utf8_lossy(&security_fail.stderr)
    );
}
