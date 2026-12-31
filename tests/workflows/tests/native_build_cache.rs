//! Workflow coverage for dependency lifecycle-build artifact reuse.

#![cfg(any(target_os = "macos", target_os = "linux"))]

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm_spawnable_with_registry, lpm_with_registry};

const PACKAGE_NAME: &str = "esbuild";
const PACKAGE_VERSION: &str = "1.0.0";
const BUILD_SCRIPT: &str = r#"
const fs = require('fs');
fs.writeFileSync('native-output.txt', process.hrtime.bigint().toString());
"#;

fn node_available() -> bool {
    std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn project_manifest() -> String {
    format!(
        r#"{{
  "name": "native-build-cache-workflow",
  "version": "1.0.0",
  "dependencies": {{
    "{PACKAGE_NAME}": "{PACKAGE_VERSION}"
  }}
}}"#
    )
}

fn installed_package_dir(project: &TempProject) -> std::path::PathBuf {
    std::fs::canonicalize(project.path().join("node_modules").join(PACKAGE_NAME))
        .expect("installed dependency must resolve into the v2 link entry")
}

#[tokio::test]
async fn native_lifecycle_output_is_restored_after_pristine_rematerialization() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install.js"
                }
            }),
            &[("install.js", BUILD_SCRIPT.as_bytes())],
        )
        .await;
    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(
        install.status.success(),
        "initial install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let first_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("first native rebuild");
    assert!(
        first_rebuild.status.success(),
        "first rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first_rebuild.stdout),
        String::from_utf8_lossy(&first_rebuild.stderr)
    );
    let first_output =
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("first build must produce native-output.txt");
    let builds_root = project.store_dir().join("v2/builds");
    assert!(
        builds_root.is_dir(),
        "first rebuild did not create the build cache:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first_rebuild.stdout),
        String::from_utf8_lossy(&first_rebuild.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&builds_root)
            .expect("build artifact root")
            .count(),
        1,
        "first rebuild must publish exactly one artifact"
    );

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove project materialization");
    let reinstall = lpm_with_registry(&project, &registry.url())
        .args(["install", "--force"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("pristine reinstall");
    assert!(
        reinstall.status.success(),
        "reinstall failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&reinstall.stdout),
        String::from_utf8_lossy(&reinstall.stderr)
    );
    assert!(
        !installed_package_dir(&project)
            .join("native-output.txt")
            .exists(),
        "reinstall must rematerialize pristine source bytes before cache restore"
    );

    let second_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .output()
        .expect("cached native rebuild");
    assert!(
        second_rebuild.status.success(),
        "cached rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second_rebuild.stdout),
        String::from_utf8_lossy(&second_rebuild.stderr)
    );
    let mut envelope: serde_json::Value = serde_json::from_slice(&second_rebuild.stdout)
        .expect("cached rebuild stdout must be a JSON envelope");
    assert_eq!(envelope["build_cache"]["hits"], 1);
    assert_eq!(envelope["build_cache"]["misses"], 0);
    assert_eq!(envelope["build_cache"]["scripts_avoided"], 1);
    envelope["build_cache"]["restored_bytes"] = serde_json::json!("<bytes>");
    envelope["build_cache"]["lifecycle_ms_avoided"] = serde_json::json!("<ms>");
    for field in [
        "preparation",
        "key",
        "lookup",
        "restore",
        "rematerialize",
        "publish",
    ] {
        envelope["build_cache"]["timings_ms"][field] = serde_json::json!("<ms>");
    }
    if let Some(built) = envelope["built_packages"].as_array_mut() {
        for entry in built {
            if entry.get("instance_id").is_some() {
                entry["instance_id"] = serde_json::json!("<instance_id>");
            }
        }
    }
    insta::assert_json_snapshot!("native_build_cache_hit_metrics", envelope);
    assert_eq!(
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("cached output must be restored"),
        first_output,
        "cache hit must restore the first build output instead of executing the script again"
    );

    let invalidated_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .env("CFLAGS", "-DLPM_BUILD_CACHE_INVALIDATION=1")
        .output()
        .expect("rebuild with changed build environment");
    assert!(
        invalidated_rebuild.status.success(),
        "invalidated rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&invalidated_rebuild.stdout),
        String::from_utf8_lossy(&invalidated_rebuild.stderr)
    );
    let invalidated_envelope: serde_json::Value =
        serde_json::from_slice(&invalidated_rebuild.stdout)
            .expect("invalidated rebuild stdout must be JSON");
    assert_eq!(invalidated_envelope["build_cache"]["hits"], 0);
    assert_eq!(invalidated_envelope["build_cache"]["misses"], 0);
    assert_eq!(invalidated_envelope["build_cache"]["local_state_hits"], 1);
    assert_eq!(
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("invalidated rebuild must produce native-output.txt"),
        first_output,
        "an undeclared environment value must not change the script environment or cache key"
    );
}

#[tokio::test]
async fn approved_lifecycle_environment_bypasses_shared_build_cache() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    let script = br#"
const fs = require('fs');
fs.writeFileSync('native-output.txt', process.env.LPM_NATIVE_TEST_INPUT);
"#;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install.js"
                }
            }),
            &[("install.js", script)],
        )
        .await;
    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let mut manifest: serde_json::Value = serde_json::from_str(&project_manifest()).unwrap();
    manifest["lpm"] = serde_json::json!({"scripts":{"passEnv":["LPM_NATIVE_TEST_INPUT"]}});
    project.write_file("package.json", &manifest.to_string());
    support::write_signed_unlock(
        &project,
        &["capability-widen", "trust-bulk-approve", "scripts-allow"],
    );

    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(install.status.success());

    for value in ["first", "second"] {
        let rebuild = lpm_with_registry(&project, &registry.url())
            .args(["--json", "rebuild", "--all", "--force", "--strict-sandbox"])
            .env("LPM_STORE_VERSION", "v2")
            .env("LPM_NATIVE_TEST_INPUT", value)
            .output()
            .expect("native rebuild");
        assert!(
            rebuild.status.success(),
            "rebuild failed for {value}: {}",
            String::from_utf8_lossy(&rebuild.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_slice(&rebuild.stdout).expect("native rebuild stdout must be JSON");
        assert_eq!(
            envelope["build_cache"]["bypassed"],
            1,
            "{value} must bypass shared cache with widened capabilities; envelope: {envelope}; stderr: {}",
            String::from_utf8_lossy(&rebuild.stderr)
        );
    }

    assert_eq!(
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("second build output"),
        "second"
    );
    assert!(!project.store_dir().join("v2/builds").exists());
}

#[tokio::test]
async fn native_toolchain_snapshot_persists_across_rebuild_processes() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "sharp",
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install/check"
                }
            }),
            &[(
                "install/check",
                b"require('fs').writeFileSync('native-output.txt', 'built');",
            )],
        )
        .await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "native-toolchain-snapshot-workflow",
  "version": "1.0.0",
  "dependencies": {{
    "sharp": "{PACKAGE_VERSION}"
  }}
}}"#
    ));
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let first_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("first native rebuild");
    assert!(
        first_rebuild.status.success(),
        "first rebuild failed: {}",
        String::from_utf8_lossy(&first_rebuild.stderr)
    );

    let snapshot_dir = project.cache_dir().join("metadata/native-toolchains/v1");
    let snapshots = std::fs::read_dir(&snapshot_dir)
        .expect("native toolchain snapshot directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    assert_eq!(snapshots.len(), 1);
    let first_snapshot: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&snapshots[0]).expect("persisted native toolchain snapshot"),
    )
    .expect("native toolchain snapshot must be valid JSON");
    assert_eq!(first_snapshot["schema"], 1);

    let second_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("second native rebuild");
    assert!(
        second_rebuild.status.success(),
        "second rebuild failed: {}",
        String::from_utf8_lossy(&second_rebuild.stderr)
    );

    let second_snapshot: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&snapshots[0]).expect("native toolchain snapshot after second rebuild"),
    )
    .expect("native toolchain snapshot must remain valid JSON");
    assert_eq!(second_snapshot["schema"], 1);
    assert_eq!(second_snapshot["base_key"], first_snapshot["base_key"]);
}

#[tokio::test]
async fn concurrent_native_rebuilds_execute_one_lifecycle_build_per_key() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    let script = br#"
const fs = require('fs');
fs.appendFileSync('executions.txt', `${process.pid}\n`);
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
"#;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install.js"
                }
            }),
            &[("install.js", script)],
        )
        .await;
    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(install.status.success());

    let mut first_command = lpm_spawnable_with_registry(&project, &registry.url());
    first_command
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2");
    let mut second_command = lpm_spawnable_with_registry(&project, &registry.url());
    second_command
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2");

    let first = first_command.spawn().expect("spawn first rebuild");
    let second = second_command.spawn().expect("spawn second rebuild");
    let first_output = first.wait_with_output().expect("wait for first rebuild");
    let second_output = second.wait_with_output().expect("wait for second rebuild");
    assert!(
        first_output.status.success() && second_output.status.success(),
        "concurrent rebuild failed:\nfirst stderr:\n{}\nsecond stderr:\n{}",
        String::from_utf8_lossy(&first_output.stderr),
        String::from_utf8_lossy(&second_output.stderr)
    );

    let executions =
        std::fs::read_to_string(installed_package_dir(&project).join("executions.txt"))
            .expect("the winning lifecycle build must produce executions.txt");
    assert_eq!(
        executions.lines().count(),
        1,
        "the per-key lock must prevent duplicate lifecycle execution"
    );
    let envelopes = [&first_output.stdout, &second_output.stdout]
        .into_iter()
        .map(|stdout| serde_json::from_slice::<serde_json::Value>(stdout).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        envelopes
            .iter()
            .map(|value| {
                value["build_cache"]["hits"].as_u64().unwrap()
                    + value["build_cache"]["local_state_hits"].as_u64().unwrap()
            })
            .sum::<u64>(),
        1,
        "one contender must build and the other must reuse its keyed result"
    );
}

#[tokio::test]
async fn concurrent_native_rebuilds_with_different_keys_serialize_shared_package_mutation() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    let script = br#"
const fs = require('fs');
const label = process.env.LANG;
fs.writeFileSync('active-build.txt', label);
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 6000);
const active = fs.existsSync('active-build.txt')
  ? fs.readFileSync('active-build.txt', 'utf8')
  : '<missing>';
if (active !== label) {
  throw new Error(`shared package tree was mutated by ${active} while ${label} was building`);
}
fs.rmSync('active-build.txt');
fs.writeFileSync('native-output.txt', label);
"#;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install.js"
                }
            }),
            &[("install.js", script)],
        )
        .await;
    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(install.status.success());

    let mut first_command = lpm_spawnable_with_registry(&project, &registry.url());
    first_command
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .env("LANG", "C");
    let first = first_command.spawn().expect("spawn first rebuild");
    let active_path = installed_package_dir(&project).join("active-build.txt");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !active_path.is_file() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        active_path.is_file(),
        "first build did not enter its lifecycle script"
    );
    let mut second_command = lpm_spawnable_with_registry(&project, &registry.url());
    second_command
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .env("LANG", "POSIX");
    let second = second_command.spawn().expect("spawn second rebuild");
    let first_output = first.wait_with_output().expect("wait for first rebuild");
    let second_output = second.wait_with_output().expect("wait for second rebuild");

    assert!(
        first_output.status.success() && second_output.status.success(),
        "different-key rebuilds raced on one package tree:\nfirst stderr:\n{}\nsecond stderr:\n{}",
        String::from_utf8_lossy(&first_output.stderr),
        String::from_utf8_lossy(&second_output.stderr)
    );
    let mut artifact_outputs = std::fs::read_dir(project.store_dir().join("v2/builds"))
        .expect("build artifacts")
        .map(|entry| {
            std::fs::read_to_string(
                entry
                    .expect("build artifact entry")
                    .path()
                    .join("package/native-output.txt"),
            )
            .expect("each key must preserve its own native output")
        })
        .collect::<Vec<_>>();
    artifact_outputs.sort_unstable();
    assert_eq!(artifact_outputs, ["C", "POSIX"]);
}

#[tokio::test]
async fn native_cache_scratch_failure_records_a_lifecycle_fingerprint() {
    use std::os::unix::fs::PermissionsExt;
    let registry = MockRegistry::start().await;
    registry.with_manifest_package(
        serde_json::json!({"name":PACKAGE_NAME,"version":PACKAGE_VERSION,"scripts":{"postinstall":"node install.js"}}),
        &[("install.js",BUILD_SCRIPT.as_bytes())],
    ).await;
    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .unwrap();
    assert!(install.status.success());
    let package = installed_package_dir(&project);
    let scratch = package
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(".lpm-build-tmp");
    std::fs::create_dir(&scratch).unwrap();
    std::fs::write(scratch.join("keep"), "occupied").unwrap();
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o000)).unwrap();
    let output = lpm_with_registry(&project, &registry.url())
        .args(["rebuild", "--all", "--strict-sandbox", "--json"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .unwrap();
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["built"], 1);
    let marker = std::fs::read_to_string(package.join(".lpm-built")).unwrap();
    let binds_script = marker.starts_with("sha256-")
        || serde_json::from_str::<serde_json::Value>(&marker)
            .ok()
            .and_then(|v| v["script_hash"].as_str().map(str::to_owned))
            .is_some_and(|s| s.starts_with("sha256-"));
    assert!(
        binds_script,
        "fallback marker must bind script input: {marker:?}"
    );
}

#[tokio::test]
async fn unrelated_dependency_addition_preserves_native_build_cache_hit() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "scripts": {
                    "postinstall": "node install.js"
                }
            }),
            &[("install.js", BUILD_SCRIPT.as_bytes())],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "unrelated-helper",
                "version": "1.0.0"
            }),
            &[("index.js", b"module.exports = 42;\n")],
        )
        .await;

    let project = TempProject::empty(&project_manifest());
    support::write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("initial install");
    assert!(install.status.success());

    let first_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("first native rebuild");
    assert!(first_rebuild.status.success());
    let first_output =
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("first build must produce native-output.txt");

    // Add an unrelated package and rematerialize cleanly — esbuild's cache key must still hit.
    project.write_file(
        "package.json",
        &format!(
            r#"{{
  "name": "native-build-cache-workflow",
  "version": "1.0.0",
  "dependencies": {{
    "{PACKAGE_NAME}": "{PACKAGE_VERSION}",
    "unrelated-helper": "1.0.0"
  }}
}}"#
        ),
    );
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let reinstall = lpm_with_registry(&project, &registry.url())
        .args(["install", "--force"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("reinstall with unrelated dep");
    assert!(
        reinstall.status.success(),
        "reinstall failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&reinstall.stdout),
        String::from_utf8_lossy(&reinstall.stderr)
    );

    let second_rebuild = lpm_with_registry(&project, &registry.url())
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("cached rebuild after adding unrelated dep");
    assert!(
        second_rebuild.status.success(),
        "second rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second_rebuild.stdout),
        String::from_utf8_lossy(&second_rebuild.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&second_rebuild.stdout).expect("second rebuild stdout must be JSON");
    assert_eq!(envelope["build_cache"]["hits"], 1);
    assert_eq!(envelope["build_cache"]["misses"], 0);
    assert_eq!(
        std::fs::read_to_string(installed_package_dir(&project).join("native-output.txt"))
            .expect("restored native output"),
        first_output
    );
}

/// A build the cache can keep reads its own link entry, where its
/// dependencies are linked, and those dependencies, but no other package in
/// LPM's store.
#[tokio::test]
async fn a_cacheable_native_build_reads_its_dependencies_and_no_other_store_entry() {
    if !node_available() {
        eprintln!("skipping: node is required for the native build-cache workflow");
        return;
    }

    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE_NAME,
                "version": PACKAGE_VERSION,
                "dependencies": {"build-helper": "1.0.0"},
                "scripts": {"postinstall": "node install.js"}
            }),
            &[(
                "install.js",
                br#"
const fs = require('fs');
const path = require('path');
const reads = [];
const attempt = (label, read) => {
  try { read(); reads.push('read ' + label); } catch { reads.push('refused ' + label); }
};
attempt('its link entry', () => fs.readdirSync('..'));
attempt('its dependency', () => require('build-helper'));
attempt('the store', () => fs.readdirSync('../../..'));
const unrelated = fs.realpathSync(path.join(process.env.INIT_CWD, 'node_modules', 'unrelated-helper'));
attempt('an unrelated package', () => fs.readFileSync(path.join(unrelated, 'index.js')));
fs.writeFileSync('reads.txt', reads.join('\n') + '\n');
"#,
            )],
        )
        .await;
    for name in ["build-helper", "unrelated-helper"] {
        registry
            .with_manifest_package(
                serde_json::json!({"name": name, "version": "1.0.0", "main": "index.js"}),
                &[("index.js", b"module.exports = 42;\n")],
            )
            .await;
    }
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "native-build-cache-workflow",
  "version": "1.0.0",
  "dependencies": {{
    "{PACKAGE_NAME}": "{PACKAGE_VERSION}",
    "unrelated-helper": "1.0.0"
  }}
}}"#
    ));
    support::write_signed_unlock(&project, &["scripts-allow"]);
    let install = lpm_with_registry(&project, &registry.url())
        .arg("install")
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let rebuild = lpm_with_registry(&project, &registry.url())
        .args(["--json", "rebuild", "--all", "--strict-sandbox"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("native rebuild");
    let envelope: serde_json::Value =
        serde_json::from_slice(&rebuild.stdout).unwrap_or_else(|_| {
            panic!(
                "rebuild stdout must be a JSON envelope:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&rebuild.stdout),
                String::from_utf8_lossy(&rebuild.stderr)
            )
        });
    assert_eq!(
        envelope["build_cache"]["eligible"], 1,
        "the build must run under the cache's isolation: {envelope}"
    );
    assert_eq!(
        std::fs::read_to_string(installed_package_dir(&project).join("reads.txt"))
            .unwrap_or_default(),
        "read its link entry\n\
         read its dependency\n\
         refused the store\n\
         refused an unrelated package\n",
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
}
