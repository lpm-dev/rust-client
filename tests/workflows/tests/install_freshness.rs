//! Workflow coverage for runtime validation during otherwise unchanged installs.

#![cfg(unix)]

#[allow(unused_imports)]
use crate::support;

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball, make_tarball_from_pkg_json,
};
use support::{TempProject, lpm, lpm_with_registry};

fn bare_install(project: &TempProject) -> assert_cmd::Command {
    let mut command = lpm(project);
    command.args(["--json", "install"]);
    with_node_shim(project, &mut command);
    command
}

fn with_node_shim(project: &TempProject, command: &mut assert_cmd::Command) {
    command.env(
        "PATH",
        std::env::join_paths(std::iter::once(project.home().join("node-shim-bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap(),
    );
}

fn install(project: &TempProject, registry: &str) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, registry);
    command.args(["--json", "install", "--no-skills", "--no-security-summary"]);
    with_node_shim(project, &mut command);
    command
}

fn write_node_shim(project: &TempProject) {
    let quote =
        |path: std::path::PathBuf| format!("'{}'", path.to_str().unwrap().replace('\'', "'\\''"));
    project.write_file("node-version", "v20.0.0\n");
    let bin = project.home().join("node-shim-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        bin.join("node"),
        format!(
            "#!/bin/sh\nprintf 'probe\\n' >> {}\n/bin/cat {}\n",
            quote(project.path().join("node-probes")),
            quote(project.path().join("node-version")),
        ),
    )
    .unwrap();
    std::fs::set_permissions(bin.join("node"), std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn probe_count(project: &TempProject) -> usize {
    std::fs::read_to_string(project.path().join("node-probes"))
        .unwrap_or_default()
        .lines()
        .count()
}

#[tokio::test]
async fn bare_unchanged_install_rejects_changed_root_node_engine() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","engines":{"node":">=20 <21"},"dependencies":{"engine-free":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();
    assert!(project.read_file(".lpm/install-hash").contains("e:none"));
    bare_install(&project).assert().success();
    project.write_file("node-version", "v22.0.0\n");
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("engine_mismatch"), "{result}");
}

#[tokio::test]
async fn bare_unchanged_install_rejects_root_lpm_engine_mismatch() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","engines":{"lpm":">=9999"},"dependencies":{"engine-free":"1.0.0"}}"#,
    );
    install(&project, &mock.url())
        .arg("--no-engine-strict")
        .assert()
        .success();
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("engine_mismatch"), "{result}");
}

#[tokio::test]
async fn bare_unchanged_install_checks_strict_dependency_source_edits() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "declared", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","dependencies":{"declared":"1.0.0"},"lpm":{"strictDeps":"strict"}}"#,
    );
    project.write_file("src/index.js", "import value from 'declared';\n");
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    project.write_file(
        "src/index.js",
        "import value from 'undeclared-dependency';\n",
    );
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        result.to_string().contains("undeclared-dependency"),
        "{result}"
    );
}

#[tokio::test]
async fn bare_unchanged_install_obeys_new_managed_source_analysis_requirement() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    std::fs::write(
        project.home().join(".lpm/security-policy.toml"),
        "install-time-source-analysis = true\n",
    )
    .unwrap();
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("managed"), "{result}");
}

#[tokio::test]
async fn bare_unchanged_install_rebuilds_missing_source_analysis_cache() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "analysis-dep", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mock.with_package("analysis-dep", "1.0.0", &tarball).await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"analysis-dep":"1.0.0"}}"#);
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "install-time-source-analysis = true\n",
    )
    .unwrap();
    install(&project, &mock.url()).assert().success();
    let store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let cache = store
        .paths()
        .object_dir(&compute_integrity(&tarball))
        .unwrap()
        .join(".lpm-security.json");
    assert!(cache.exists());
    std::fs::remove_file(&cache).unwrap();
    bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .success();
    assert!(
        cache.exists(),
        "bare install must regenerate missing analysis"
    );
}

#[tokio::test]
async fn bare_unchanged_install_obeys_new_strict_peer_policy() {
    assert_replayed_strict_peer_policy(&[]).await;
}

#[tokio::test]
async fn frozen_install_obeys_new_strict_peer_policy() {
    assert_replayed_strict_peer_policy(&["--frozen-lockfile"]).await;
}

#[tokio::test]
async fn offline_install_obeys_new_strict_peer_policy() {
    assert_replayed_strict_peer_policy(&["--offline"]).await;
}

async fn assert_replayed_strict_peer_policy(args: &[&str]) {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "peer-host", "version": "1.0.0", "peerDependencies": {"missing-peer": "^1.0.0"}}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","dependencies":{"peer-host":"1.0.0"},"lpm":{"autoInstallPeers":false}}"#,
    );
    let installed = install(&project, &mock.url())
        .assert()
        .success()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&installed.stdout).unwrap();
    assert_eq!(result["peer_issues"]["missing_count"], 1, "{result}");
    bare_install(&project).assert().success();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "strict-peer-dependencies = true\n",
    )
    .unwrap();
    let output = bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(args)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        result
            .to_string()
            .contains("strict-peer-dependencies failed"),
        "{result}"
    );
}

#[tokio::test]
async fn bare_unchanged_install_refuses_pending_release_transaction() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    project.write_file(
        ".lpm/release-apply/journal.json",
        &serde_json::json!({
            "schema_version": 1,
            "transaction_id": "0".repeat(32),
            "operation": {"kind": "release_apply", "fingerprint": "0".repeat(64)},
            "state": "applying",
            "path_encoding": "unix-bytes-v1",
            "entries": [{
                "path": "cGFja2FnZS5qc29u",
                "original_sha256": "0".repeat(64),
                "original_base64": "e30=",
                "updated_sha256": "0".repeat(64)
            }]
        })
        .to_string(),
    );
    std::fs::set_permissions(
        project.path().join(".lpm/release-apply"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(
        project.path().join(".lpm/release-apply/journal.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        result
            .to_string()
            .contains("interrupted release manifest transaction"),
        "{result}"
    );
}

#[tokio::test]
async fn bare_unchanged_install_runs_root_lifecycle_scripts() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"engine-free":"1.0.0"},"scripts":{"pnpm:devPreinstall":"echo before >> before.log","postinstall":"echo after >> after.log"}}"#,
    );
    install(&project, &mock.url()).assert().success();
    assert_eq!(project.read_file("before.log").lines().count(), 1);
    assert_eq!(project.read_file("after.log").lines().count(), 1);
    bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .success();
    assert_eq!(project.read_file("before.log").lines().count(), 2);
    assert_eq!(project.read_file("after.log").lines().count(), 2);
}

#[tokio::test]
async fn bare_unchanged_install_obeys_managed_typosquat_policy() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "typosquat-guard = \"off\"\n",
    )
    .unwrap();
    std::fs::write(
        project.home().join(".lpm/security-policy.toml"),
        "typosquat-guard = \"on\"\n",
    )
    .unwrap();
    let output = bare_install(&project)
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("managed"), "{result}");
}

#[tokio::test]
async fn bare_unchanged_install_validates_security_config() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    for config in [
        "fetch-lpm-security-insights = \"sometimes\"\n",
        "[firewall.npm.policies]\nunknown-check = \"deny\"\n",
    ] {
        let project =
            TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
        install(&project, &mock.url()).assert().success();
        std::fs::write(project.home().join(".lpm/config.toml"), config).unwrap();
        let expected = install(&project, &mock.url())
            .assert()
            .failure()
            .get_output()
            .clone();
        let actual = bare_install(&project)
            .assert()
            .failure()
            .get_output()
            .clone();
        let expected: serde_json::Value = serde_json::from_slice(&expected.stdout).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&actual.stdout).unwrap();
        assert_eq!(actual["error"], expected["error"]);
        assert_eq!(actual["error_code"], expected["error_code"]);
    }
}

#[tokio::test]
async fn bare_unchanged_install_probes_dependency_node_once() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();
    assert_eq!(probe_count(&project), 1);
    for count in 2..=3 {
        let output = bare_install(&project)
            .assert()
            .success()
            .get_output()
            .clone();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["up_to_date"], true);
        assert_eq!(probe_count(&project), count);
    }
    project.write_file("node-version", "v22.0.0\n");
    let output = bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("engine_mismatch"), "{result}");
}

#[tokio::test]
async fn unchanged_install_probes_once_and_rejects_changed_shim_output() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
        }),
        &[],
    )
    .await;
    for root_engine in [false, true] {
        let mut manifest = serde_json::json!({
            "name": "consumer", "version": "1.0.0", "lpm": {"engineStrict": true}, "dependencies": {"engine-dep": "1.0.0"}
        });
        if root_engine {
            manifest["engines"] = serde_json::json!({"node": ">=20 <21"});
        }
        let project = TempProject::empty(&manifest.to_string());
        write_node_shim(&project);
        install(&project, &mock.url()).assert().success();
        assert_eq!(probe_count(&project), 1);
        let state = std::fs::read(project.path().join(".lpm/install-hash")).unwrap();
        for count in 2..=3 {
            let output = install(&project, &mock.url())
                .assert()
                .success()
                .get_output()
                .clone();
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["up_to_date"], true);
            assert_eq!(probe_count(&project), count);
        }
        let shim = project.home().join("node-shim-bin/node");
        let before = std::fs::metadata(&shim).unwrap();
        project.write_file("node-version", "v22.0.0\n");
        let after = std::fs::metadata(shim).unwrap();
        assert_eq!(
            (
                before.ino(),
                before.len(),
                before.modified().unwrap(),
                before.mode()
            ),
            (
                after.ino(),
                after.len(),
                after.modified().unwrap(),
                after.mode()
            )
        );
        let output = install(&project, &mock.url())
            .assert()
            .failure()
            .get_output()
            .clone();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(result.to_string().contains("engine_mismatch"), "{result}");
        assert_eq!(probe_count(&project), 4);
        assert_eq!(
            std::fs::read(project.path().join(".lpm/install-hash")).unwrap(),
            state
        );
        project.write_file("package.json", r#"{"name":"consumer","version":"1.0.0"}"#);
        install(&project, &mock.url()).assert().success();
        assert_eq!(probe_count(&project), 4);
    }
}

/// Treat the counting shim as a real Node binary, whose version can change
/// only when the executable itself changes.
fn as_node_binary(project: &TempProject, mut command: assert_cmd::Command) -> assert_cmd::Command {
    command.env(
        "LPM_TEST_NODE_BINARY",
        project.home().join("node-shim-bin/node"),
    );
    command
}

fn replace_node_binary(project: &TempProject) {
    let binary = project.home().join("node-shim-bin/node");
    let contents = std::fs::read(&binary).unwrap();
    std::fs::remove_file(&binary).unwrap();
    std::fs::write(&binary, contents).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn assert_up_to_date(mut command: assert_cmd::Command) {
    let output = command.assert().success().get_output().clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["up_to_date"], true, "{result}");
}

#[tokio::test]
async fn unchanged_installs_reuse_the_recorded_version_of_an_unchanged_node_binary() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .success();
    assert_eq!(probe_count(&project), 1);

    assert_up_to_date(as_node_binary(&project, bare_install(&project)));
    assert_up_to_date(as_node_binary(&project, install(&project, &mock.url())));
    assert_eq!(probe_count(&project), 1);

    as_node_binary(&project, install(&project, &mock.url()))
        .arg("--force")
        .assert()
        .success();
    assert_eq!(probe_count(&project), 2);

    for mut refresh in [bare_install(&project), install(&project, &mock.url())] {
        replace_node_binary(&project);
        refresh = as_node_binary(&project, refresh);
        assert_up_to_date(refresh);
        let probes = probe_count(&project);
        assert_up_to_date(as_node_binary(&project, bare_install(&project)));
        assert_eq!(
            probe_count(&project),
            probes,
            "the refreshed fingerprint was not reused"
        );
    }
    assert_eq!(probe_count(&project), 4);

    replace_node_binary(&project);
    project.write_file("node-version", "v22.0.0\n");
    let output = as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .failure()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result.to_string().contains("engine_mismatch"), "{result}");
    assert_eq!(probe_count(&project), 5);
}

#[tokio::test]
async fn new_checkouts_reuse_the_version_recorded_for_an_unchanged_node_binary() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    let check_out_again = || {
        for state in [
            project.path().join("node_modules"),
            project.path().join(".lpm"),
        ] {
            std::fs::remove_dir_all(state).unwrap();
        }
    };
    write_node_shim(&project);
    as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .success();
    assert_eq!(probe_count(&project), 1);

    check_out_again();
    as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .success();
    assert_eq!(probe_count(&project), 1, "a new checkout probed Node again");

    as_node_binary(&project, install(&project, &mock.url()))
        .arg("--force")
        .assert()
        .success();
    assert_eq!(
        probe_count(&project),
        2,
        "--force reused a recorded version"
    );
    check_out_again();
    as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .success();
    assert_eq!(probe_count(&project), 2, "--force did not record its probe");

    replace_node_binary(&project);
    check_out_again();
    as_node_binary(&project, install(&project, &mock.url()))
        .assert()
        .success();
    assert_eq!(
        probe_count(&project),
        3,
        "a replaced Node binary was not probed"
    );
}

#[tokio::test]
async fn engine_free_installs_do_not_execute_node() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "engine-free", "version": "1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"engine-free":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();
    install(&project, &mock.url()).assert().success();
    assert_eq!(probe_count(&project), 0);
    project.write_file("lpm.lock", "invalid = [");
    install(&project, &mock.url())
        .arg("--frozen-lockfile")
        .assert()
        .failure();
    assert_eq!(probe_count(&project), 0);
}

#[tokio::test]
async fn strict_replay_accepts_exact_local_peer_providers() {
    let mock = MockRegistry::start().await;
    for protocol in [
        "workspace:*",
        "file:../provider",
        "link:../provider",
        "catalog:",
    ] {
        let project = TempProject::empty(
            r#"{"name":"root","private":true,"workspaces":["packages/*"],"catalogs":{"default":{"provider":"workspace:*"}},"dependencies":{"host":"workspace:*","provider":"workspace:*"}}"#,
        );
        project.write_file(
            "packages/provider/package.json",
            r#"{"name":"provider","version":"1.0.0"}"#,
        );
        project.write_file(
            "packages/host/package.json",
            &serde_json::json!({
                "name":"host", "version":"1.0.0", "peerDependencies":{"provider":protocol}
            })
            .to_string(),
        );
        install(&project, &mock.url())
            .arg("--strict-peer-dependencies")
            .assert()
            .success();
        let lockfile = project.read_file("lpm.lock");
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            install(&project, &mock.url())
                .arg("--strict-peer-dependencies")
                .args(args)
                .assert()
                .success();
            assert_eq!(project.read_file("lpm.lock"), lockfile);
        }
    }
}

#[tokio::test]
async fn strict_replay_accepts_matching_tagged_peer_without_changing_lockfile() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name":"provider", "version":"1.0.0"}),
        &[],
    );
    let mut metadata = mock.package_metadata("provider", "1.0.0", &tarball);
    metadata["dist-tags"]["stable"] = serde_json::json!("1.0.0");
    mock.with_package_metadata("provider", "1.0.0", &tarball, metadata)
        .await;
    for tag in ["latest", "stable"] {
        let host = format!("host-{tag}");
        mock.with_manifest_package(
            serde_json::json!({
                "name":host,"version":"1.0.0","peerDependencies":{"provider":tag}
            }),
            &[],
        )
        .await;
        let project = TempProject::empty(
            &serde_json::json!({
                "name":"consumer","dependencies":{host:"1.0.0","provider":"1.0.0"}
            })
            .to_string(),
        );
        install(&project, &mock.url())
            .arg("--strict-peer-dependencies")
            .assert()
            .success();
        let lockfile = project.read_file("lpm.lock");
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            install(&project, &mock.url())
                .arg("--strict-peer-dependencies")
                .args(args)
                .assert()
                .success();
            assert_eq!(project.read_file("lpm.lock"), lockfile);
        }
        std::fs::remove_dir_all(project.home().join(".lpm/cache")).unwrap();
        let output = install(&project, &mock.url())
            .args(["--strict-peer-dependencies", "--offline"])
            .assert()
            .failure()
            .get_output()
            .clone();
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("fresh registry metadata is unavailable")
        );
        install(&project, &mock.url())
            .args(["--strict-peer-dependencies", "--frozen-lockfile"])
            .assert()
            .success();
        assert_eq!(project.read_file("lpm.lock"), lockfile);
    }
}

#[tokio::test]
async fn strict_replay_rejects_malformed_peer_manifests() {
    let mock = MockRegistry::start().await;
    for (index, mut malformed) in [
        serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":[]}),
        serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":{"provider":{"range":"^1"}}}),
        serde_json::json!({"name":"host","version":"1.0.0","peerDependenciesMeta":{"provider":{"optional":"yes"}}}),
    ].into_iter().enumerate() {
        let name = format!("malformed-host-{index}");
        malformed["name"] = serde_json::json!(name);
        let tarball = make_tarball_from_pkg_json(malformed, &[]);
        let metadata = mock.package_metadata(&name, "1.0.0", &tarball);
        mock.with_package_metadata(&name, "1.0.0", &tarball, metadata).await;
        let project = TempProject::empty(&serde_json::json!({"name":"consumer","dependencies":{name:"1.0.0"}}).to_string());
        install(&project, &mock.url()).assert().success();
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let output = install(&project, &mock.url()).arg("--strict-peer-dependencies").args(args).assert().failure().get_output().clone();
            assert!(String::from_utf8_lossy(&output.stdout).contains("cannot validate peers from"));
        }
    }
}

#[tokio::test]
async fn strict_replay_failure_preserves_v1_project_links() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":{"missing":"^1"}}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","dependencies":{"host":"1.0.0"},"lpm":{"autoInstallPeers":false}}"#,
    );
    install(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .args(["--linker", "isolated"])
        .assert()
        .success();
    project.write_file(
        "previous/package.json",
        r#"{"name":"previous","version":"1.0.0"}"#,
    );
    let target = std::fs::read_link(project.path().join("node_modules/host")).unwrap();
    std::os::unix::fs::symlink(&target, project.path().join("node_modules/previous")).unwrap();
    let output = install(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .args(["--linker", "isolated"])
        .arg("--strict-peer-dependencies")
        .assert()
        .failure()
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&output.stdout).contains("strict-peer-dependencies failed"));
    assert_eq!(
        std::fs::read_link(project.path().join("node_modules/previous")).unwrap(),
        target
    );
}

#[tokio::test]
async fn strict_replay_rejects_substituted_local_peer_source() {
    let mock = MockRegistry::start().await;
    // A `workspace:` peer links the member's directory and records no row a
    // lockfile could substitute.
    for protocol in ["file:", "link:"] {
        let peer_slot = "peer-alias";
        // The project declares the peer's folder by the same protocol: a link
        // and a copy of one folder are different packages.
        let project = TempProject::empty(&format!(
            r#"{{"name":"consumer","dependencies":{{"host":"file:./packages/host","other":"file:./packages/other","expected":"{protocol}./packages/expected"}}}}"#
        ));
        project.write_file(
            "packages/expected/package.json",
            r#"{"name":"expected","version":"1.0.0"}"#,
        );
        project.write_file(
            "packages/other/package.json",
            r#"{"name":"other","version":"1.0.0"}"#,
        );
        project.write_file(
            "packages/host/package.json",
            &serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":{peer_slot:format!("{protocol}../expected")}}).to_string(),
        );
        install(&project, &mock.url())
            .arg("--strict-peer-dependencies")
            .assert()
            .success();
        install(&project, &mock.url())
            .arg("--strict-peer-dependencies")
            .arg("--offline")
            .assert()
            .success();
        let mut union =
            lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
        let mut lockfile = union.project_importer(".").unwrap();
        let other = lockfile
            .packages
            .iter()
            .find(|package| {
                package
                    .source
                    .as_deref()
                    .is_some_and(|source| source.ends_with("/other"))
            })
            .unwrap_or_else(|| panic!("missing other source: {}", project.read_file("lpm.lock")))
            .clone();
        let host = lockfile
            .packages
            .iter_mut()
            .find(|package| package.name == "host")
            .unwrap();
        host.peer_targets
            .insert(peer_slot.into(), other.instance_id.unwrap());
        let peer = host
            .peer_edges
            .iter_mut()
            .find(|peer| peer.local_name == peer_slot)
            .unwrap();
        peer.target_name = other.name.clone();
        peer.target_version = other.version.clone();
        peer.target_wrapper_id = Some(other.source_kind().unwrap().unwrap().source_id());
        union.replace_importer(".", lockfile).unwrap();
        union
            .write_to_file(&project.path().join("lpm.lock"))
            .unwrap();
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let output = install(&project, &mock.url())
                .arg("--strict-peer-dependencies")
                .args(args)
                .assert()
                .failure()
                .get_output()
                .clone();
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("different source"),
                "{protocol}: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}

#[tokio::test]
async fn strict_replay_preserves_missing_latest_tag_resolution_semantics() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name":"provider", "version":"1.0.0"}),
        &[],
    );
    let mut metadata = mock.package_metadata("provider", "1.0.0", &tarball);
    metadata["dist-tags"] = serde_json::json!({});
    mock.with_package_metadata("provider", "1.0.0", &tarball, metadata)
        .await;
    mock.with_manifest_package(serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":{"provider":"latest"}}), &[]).await;
    let project = TempProject::empty(
        r#"{"name":"consumer","dependencies":{"host":"1.0.0","provider":"1.0.0"},"lpm":{"autoInstallPeers":false}}"#,
    );
    install(&project, &mock.url())
        .arg("--strict-peer-dependencies")
        .assert()
        .success();
    for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
        install(&project, &mock.url())
            .arg("--strict-peer-dependencies")
            .args(args)
            .assert()
            .success();
    }
}

#[tokio::test]
async fn strict_replay_rejects_incompatible_tagged_providers() {
    for (tag, tagged_version) in [("stable", "2.0.0"), ("latest", "0.5.0")] {
        let mock = MockRegistry::start().await;
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({"name":"provider", "version":"1.0.0"}),
            &[],
        );
        let tagged_tarball = make_tarball_from_pkg_json(
            serde_json::json!({"name":"provider", "version":tagged_version}),
            &[],
        );
        let mut metadata = mock.package_metadata("provider", "1.0.0", &tarball);
        let tagged_metadata = mock.package_metadata("provider", tagged_version, &tagged_tarball);
        metadata["versions"][tagged_version] = tagged_metadata["versions"][tagged_version].clone();
        metadata["dist-tags"][tag] = serde_json::json!(tagged_version);
        mock.with_package_metadata_and_tarballs(
            "provider",
            metadata,
            &[("1.0.0", tarball), (tagged_version, tagged_tarball)],
        )
        .await;
        mock.with_manifest_package(serde_json::json!({"name":"host","version":"1.0.0","peerDependencies":{"provider":tag}}), &[]).await;
        let project = TempProject::empty(
            r#"{"name":"consumer","dependencies":{"host":"1.0.0","provider":"1.0.0"},"lpm":{"autoInstallPeers":false}}"#,
        );
        install(&project, &mock.url()).assert().success();
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let output = install(&project, &mock.url())
                .arg("--strict-peer-dependencies")
                .args(args)
                .assert()
                .failure()
                .get_output()
                .clone();
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("strict-peer-dependencies failed")
            );
        }
    }
}

#[tokio::test]
async fn bare_unchanged_install_validates_current_npmrc() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-dep","version":"1.0.0","engines":{"node":">=20"}}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    project.write_file(
        ".npmrc",
        "strict-npmrc=true\nregistri=https://typo.example/\n",
    );
    bare_install(&project)
        .env_remove("LPM_TEST_UNSET_REGISTRY")
        .assert()
        .failure();
}

#[tokio::test]
async fn bare_unchanged_install_rechecks_changed_registry_route() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-dep","version":"1.0.0","engines":{"node":">=20"}}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    project.write_file(
        ".npmrc",
        &format!("registry={}/changed-registry\n", mock.url()),
    );
    bare_install(&project).assert().failure();
}

#[tokio::test]
async fn bare_install_repairs_unexpected_sidecars_after_manifest_mtime_changes() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-free","version":"1.0.0"}),
        &[],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    bare_install(&project).assert().success();
    let original_hash = project.read_file(".lpm/install-hash");
    assert!(!original_hash.lines().any(|line| line.starts_with("b:")));
    project.write_file(
        "package.json",
        r#"{"name":"consumer","description":"changed","dependencies":{"engine-free":"1.0.0"}}"#,
    );
    bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .success();
    assert_ne!(project.read_file(".lpm/install-hash"), original_hash);
    project.write_file("lpm.lockb", "invalid sidecar");
    bare_install(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .success();
    assert!(!project.path().join("lpm.lockb").exists());
    assert!(
        project
            .path()
            .join("node_modules/engine-free/package.json")
            .exists()
    );
}

#[tokio::test]
async fn bare_install_keeps_compact_noop_after_semantically_unchanged_edits() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-free","version":"1.0.0"}),
        &[],
    )
    .await;
    let project =
        TempProject::empty(r#"{"name":"consumer","dependencies":{"engine-free":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    let manifest = std::fs::File::open(project.path().join("package.json")).unwrap();
    let modified = manifest.metadata().unwrap().modified().unwrap();
    manifest
        .set_modified(modified + std::time::Duration::from_secs(1))
        .unwrap();
    let output = bare_install(&project)
        .assert()
        .success()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["up_to_date"], true);
    assert!(
        result.get("counts").is_none(),
        "expected compact no-op response: {result}"
    );
    let lockfile = project.read_file("lpm.lock");
    project.write_file(
        "lpm.lock",
        &format!("{lockfile}\n# unchanged dependency graph\n"),
    );
    let output = bare_install(&project)
        .assert()
        .success()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["up_to_date"], true);
    assert!(
        result.get("counts").is_none(),
        "expected normalized lockfile hash: {result}"
    );
}

struct ArrivalRecorder {
    body: Vec<u8>,
    arrivals: std::sync::Arc<std::sync::Mutex<Vec<std::time::SystemTime>>>,
    delay: std::time::Duration,
}

impl wiremock::Respond for ArrivalRecorder {
    fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
        self.arrivals
            .lock()
            .unwrap()
            .push(std::time::SystemTime::now());
        wiremock::ResponseTemplate::new(200)
            .set_body_bytes(self.body.clone())
            .set_delay(self.delay)
    }
}

#[tokio::test]
async fn lockfile_install_downloads_while_node_is_probed() {
    let mock = MockRegistry::start().await;
    let manifest = serde_json::json!({
        "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
    });
    mock.with_manifest_package(manifest.clone(), &[]).await;
    let arrivals = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(MockRegistry::tarball_path(
            "engine-dep",
            "1.0.0",
        )))
        .respond_with(ArrivalRecorder {
            body: make_tarball_from_pkg_json(manifest, &[]),
            arrivals: std::sync::Arc::clone(&arrivals),
            delay: std::time::Duration::ZERO,
        })
        .with_priority(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();

    let probe_finished = project.path().join("probe-finished");
    std::fs::write(
        project.home().join("node-shim-bin/node"),
        format!(
            "#!/bin/sh\nsleep 1\n: > '{}'\n/bin/cat '{}'\n",
            probe_finished.display(),
            project.path().join("node-version").display(),
        ),
    )
    .unwrap();
    for state in [
        project.path().join("node_modules"),
        project.path().join(".lpm"),
        project.store_dir(),
        project.cache_dir(),
    ] {
        let _ = std::fs::remove_dir_all(state);
    }
    arrivals.lock().unwrap().clear();

    install(&project, &mock.url()).assert().success();

    let finished = std::fs::metadata(&probe_finished)
        .expect("the reinstall probes Node")
        .modified()
        .unwrap();
    let requested = *arrivals
        .lock()
        .unwrap()
        .first()
        .expect("the reinstall downloads the tarball");
    assert!(
        requested < finished,
        "the tarball download waited {:?} for the Node probe",
        requested.duration_since(finished).unwrap_or_default()
    );
}

#[tokio::test]
async fn lockfile_install_with_optional_engines_downloads_while_node_is_probed() {
    let mock = MockRegistry::start().await;
    let plain = serde_json::json!({"name": "plain-dep", "version": "1.0.0"});
    let optional_lib = serde_json::json!({"name": "optional-lib", "version": "1.0.0"});
    mock.with_manifest_package(plain.clone(), &[]).await;
    mock.with_manifest_package(optional_lib.clone(), &[]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-engine", "version": "1.0.0", "engines": {"node": ">=20 <21"}
        }),
        &[],
    )
    .await;
    let arrivals = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for (name, manifest) in [("plain-dep", plain), ("optional-lib", optional_lib)] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(MockRegistry::tarball_path(
                name, "1.0.0",
            )))
            .respond_with(ArrivalRecorder {
                body: make_tarball_from_pkg_json(manifest, &[]),
                arrivals: std::sync::Arc::clone(&arrivals),
                delay: std::time::Duration::ZERO,
            })
            .with_priority(1)
            .mount(mock.server())
            .await;
    }
    let project = TempProject::empty(
        r#"{"name":"consumer","dependencies":{"plain-dep":"1.0.0"},"optionalDependencies":{"optional-engine":"1.0.0","optional-lib":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();

    let probe_finished = project.path().join("probe-finished");
    std::fs::write(
        project.home().join("node-shim-bin/node"),
        format!(
            "#!/bin/sh\nsleep 1\n: > '{}'\n/bin/cat '{}'\n",
            probe_finished.display(),
            project.path().join("node-version").display(),
        ),
    )
    .unwrap();
    for state in [
        project.path().join("node_modules"),
        project.path().join(".lpm"),
        project.store_dir(),
        project.cache_dir(),
    ] {
        let _ = std::fs::remove_dir_all(state);
    }
    arrivals.lock().unwrap().clear();

    install(&project, &mock.url()).assert().success();

    assert!(
        project
            .path()
            .join("node_modules/optional-engine/package.json")
            .exists(),
        "Node 20 satisfies the optional dependency's engines"
    );
    let finished = std::fs::metadata(&probe_finished)
        .expect("the reinstall probes Node")
        .modified()
        .unwrap();
    let arrivals = arrivals.lock().unwrap().clone();
    assert_eq!(arrivals.len(), 2, "the reinstall downloads both tarballs");
    let last = *arrivals.iter().max().unwrap();
    assert!(
        last < finished,
        "a tarball download waited {:?} for the Node probe",
        last.duration_since(finished).unwrap_or_default()
    );
}

#[tokio::test]
async fn strict_engine_mismatch_fails_without_waiting_for_downloads() {
    let mock = MockRegistry::start().await;
    let manifest = serde_json::json!({
        "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
    });
    mock.with_manifest_package(manifest.clone(), &[]).await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url()).assert().success();

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(MockRegistry::tarball_path(
            "engine-dep",
            "1.0.0",
        )))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(make_tarball_from_pkg_json(manifest, &[]))
                .set_delay(std::time::Duration::from_secs(60)),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;
    project.write_file("node-version", "v18.0.0\n");
    for state in [
        project.path().join("node_modules"),
        project.path().join(".lpm"),
        project.store_dir(),
        project.cache_dir(),
    ] {
        let _ = std::fs::remove_dir_all(state);
    }

    let started = std::time::Instant::now();
    let output = install(&project, &mock.url()).output().unwrap();
    let elapsed = started.elapsed();

    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success(),
        "Node 18 must fail engines >=20 <21:\n{report}"
    );
    assert!(
        report.contains("engine-dep@1.0.0") && report.contains(">=20 <21"),
        "the failure must name the dependency's engine range:\n{report}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "the engine mismatch waited {elapsed:?} for the tarball download"
    );
    assert!(
        !project.path().join("node_modules").exists(),
        "a failed engine check must not change the project"
    );
}

#[tokio::test]
async fn strict_engine_mismatch_on_the_legacy_store_fails_before_linking() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "plain-dep", "version": "1.0.0"}),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-dep", "version": "1.0.0", "engines": {"node": ">=20 <21"}
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","lpm":{"engineStrict":true},"dependencies":{"engine-dep":"1.0.0","plain-dep":"1.0.0"}}"#,
    );
    write_node_shim(&project);
    install(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .args(["--linker", "isolated"])
        .assert()
        .success();

    project.write_file("node-version", "v18.0.0\n");
    std::fs::write(
        project.home().join("node-shim-bin/node"),
        format!(
            "#!/bin/sh\nsleep 1\n/bin/cat '{}'\n",
            project.path().join("node-version").display(),
        ),
    )
    .unwrap();
    for state in [
        project.path().join("node_modules"),
        project.path().join(".lpm"),
    ] {
        let _ = std::fs::remove_dir_all(state);
    }

    let output = install(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v1")
        .args(["--linker", "isolated"])
        .output()
        .unwrap();

    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success() && report.contains("engine-dep@1.0.0"),
        "Node 18 must fail engines >=20 <21:\n{report}"
    );
    assert!(
        !project.path().join("node_modules").exists()
            && !project.path().join(".lpm/wrappers").exists(),
        "a failed engine check must not change the project"
    );
}

#[tokio::test]
async fn first_install_creates_the_signing_secret_while_it_downloads() {
    let mock = MockRegistry::start().await;
    let manifest = serde_json::json!({"name": "plain-dep", "version": "1.0.0"});
    mock.with_manifest_package(manifest.clone(), &[]).await;
    let delay = std::time::Duration::from_secs(1);
    let arrivals = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(MockRegistry::tarball_path(
            "plain-dep",
            "1.0.0",
        )))
        .respond_with(ArrivalRecorder {
            body: make_tarball_from_pkg_json(manifest, &[]),
            arrivals: std::sync::Arc::clone(&arrivals),
            delay,
        })
        .with_priority(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","dependencies":{"plain-dep":"1.0.0"}}"#);
    let secret = project.home().join(".lpm/security/build-state-secret.hex");
    let _ = std::fs::remove_file(&secret);

    install(&project, &mock.url()).assert().success();

    let created = std::fs::metadata(&secret)
        .expect("the install signs its build state")
        .modified()
        .unwrap();
    let served = *arrivals
        .lock()
        .unwrap()
        .first()
        .expect("the install downloads the tarball")
        + delay;
    assert!(
        created < served,
        "the signing secret was created {:?} after the download finished",
        created.duration_since(served).unwrap_or_default()
    );
}

#[tokio::test]
async fn bare_install_answers_from_the_fast_lane_for_a_manifest_that_starts_with_a_byte_order_mark()
{
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-free","version":"1.0.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        "\u{feff}{\"name\":\"consumer\",\"dependencies\":{\"engine-free\":\"1.0.0\"}}",
    );
    install(&project, &mock.url()).assert().success();
    let output = bare_install(&project)
        .assert()
        .success()
        .get_output()
        .clone();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["up_to_date"], true, "{result}");
    assert!(
        result.get("counts").is_none(),
        "the fast lane must answer a manifest that starts with a byte order mark: {result}"
    );
}

#[tokio::test]
async fn unchanged_workspace_member_install_that_sends_nothing_warns_about_no_npmrc_setting() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "leaf", "version": "1.0.0"}), &[])
        .await;
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"dependencies":{"leaf":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"leaf":"1.0.0"}}"#,
    );
    install(&project, &mock.url()).assert().success();
    std::fs::write(project.home().join(".npmrc"), "strict-ssl=false\n").unwrap();

    let mut unchanged = bare_install(&project);
    unchanged
        .current_dir(project.path().join("packages/app"))
        .env("LPM_REGISTRY_URL", mock.url());
    let output = unchanged.output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["up_to_date"], true, "{result}");
    assert!(
        !stderr.contains("TLS certificate verification is DISABLED"),
        "an install that sends nothing has no verification to disable: {stderr}"
    );
}

async fn installed_leaf_project() -> (MockRegistry, TempProject) {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "leaf", "version": "1.0.0"}), &[])
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","dependencies":{"leaf":"1.0.0"}}"#);
    install(&project, &mock.url()).assert().success();
    (mock, project)
}

#[tokio::test]
async fn unchanged_ci_and_unsummarized_installs_answer_from_the_quick_check() {
    let (_mock, project) = installed_leaf_project().await;

    for (ci, args) in [
        (true, &[][..]),
        (true, &["--frozen-lockfile"][..]),
        (false, &["--frozen-lockfile"][..]),
        (false, &["--no-frozen-lockfile"][..]),
        (false, &["--no-skills", "--no-security-summary"][..]),
    ] {
        let mut command = bare_install(&project);
        if ci {
            command.env("CI", "1");
        }
        let output = command.args(args).assert().success().get_output().clone();
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut keys: Vec<&str> = result
            .as_object()
            .expect("an install answers with a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["duration_ms", "schema_version", "success", "up_to_date"],
            "CI={ci} {args:?} must take the quick check: {result}"
        );
        assert_eq!(result["up_to_date"], true, "{result}");
    }
}

#[tokio::test]
async fn unchanged_frozen_install_refuses_a_lockfile_a_frozen_install_would_refuse() {
    let (_mock, project) = installed_leaf_project().await;
    // The lockfile recorded peers installed automatically; a frozen install
    // now asked not to install them must refuse it, up to date or not.
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "auto-install-peers = false\n",
    )
    .unwrap();

    for (ci, args) in [(true, &[][..]), (false, &["--frozen-lockfile"][..])] {
        let mut command = bare_install(&project);
        if ci {
            command.env("CI", "1");
        }
        let output = command.args(args).assert().failure().get_output().clone();
        let result = String::from_utf8_lossy(&output.stdout);
        assert!(
            result.contains("Frozen lockfile mismatch") && result.contains("auto install peers"),
            "CI={ci} {args:?}: {result}"
        );
    }
}

#[tokio::test]
async fn unchanged_frozen_workspace_member_install_refuses_a_lockfile_a_frozen_install_would_refuse()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "leaf", "version": "1.0.0"}), &[])
        .await;
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"dependencies":{"leaf":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"leaf":"1.0.0"}}"#,
    );
    install(&project, &mock.url()).assert().success();

    let member = project.path().join("packages/app");
    let mut unchanged = bare_install(&project);
    unchanged
        .current_dir(&member)
        .env("CI", "1")
        .env("LPM_REGISTRY_URL", mock.url());
    assert_up_to_date(unchanged);
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "auto-install-peers = false\n",
    )
    .unwrap();

    let output = bare_install(&project)
        .current_dir(&member)
        .env("CI", "1")
        .env("LPM_REGISTRY_URL", mock.url())
        .assert()
        .failure()
        .get_output()
        .clone();
    let result = String::from_utf8_lossy(&output.stdout);
    assert!(
        result.contains("Frozen lockfile mismatch") && result.contains("auto install peers"),
        "{result}"
    );
}

#[tokio::test]
async fn unchanged_workspace_installs_with_catalog_dependencies_answer_up_to_date() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "leaf", "version": "1.0.0"}), &[])
        .await;
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"catalogs":{"default":{"leaf":"1.0.0"}},"dependencies":{"leaf":"catalog:"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"leaf":"catalog:"}}"#,
    );
    install(&project, &mock.url()).assert().success();

    for dir in [
        project.path().to_path_buf(),
        project.path().join("packages/app"),
    ] {
        let mut unchanged = bare_install(&project);
        unchanged
            .current_dir(&dir)
            .env("LPM_REGISTRY_URL", mock.url());
        assert_up_to_date(unchanged);
    }
}

#[tokio::test]
async fn unchanged_member_install_whose_only_catalog_reference_is_an_override_answers_up_to_date() {
    let mock = MockRegistry::start().await;
    serve_leaf_1_0_0_and_1_1_0(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"catalogs":{"default":{"leaf":"1.0.0"}}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"leaf":"^1.0.0"},"overrides":{"leaf":"catalog:"}}"#,
    );
    install(&project, &mock.url()).assert().success();
    assert_override_pinned_leaf_to_its_catalog_entry(&project);

    let mut unchanged = bare_install(&project);
    unchanged
        .current_dir(project.path().join("packages/app"))
        .env("LPM_REGISTRY_URL", mock.url());
    assert_up_to_date(unchanged);
}

#[tokio::test]
async fn unchanged_member_install_under_a_root_catalog_override_answers_up_to_date() {
    // Catalogs only in pnpm-workspace.yaml, named only by the root's
    // override: a member of a package.json workspace installs on its own; a
    // member of a pnpm-workspace.yaml one installs recursively.
    for (root_manifest, workspace_yaml) in [
        (
            r#"{"name":"root","private":true,"workspaces":["packages/*"],"overrides":{"leaf":"catalog:"}}"#,
            "catalog:\n  leaf: 1.0.0\n",
        ),
        (
            r#"{"name":"root","private":true,"overrides":{"leaf":"catalog:"}}"#,
            "packages:\n  - packages/*\ncatalog:\n  leaf: 1.0.0\n",
        ),
    ] {
        let mock = MockRegistry::start().await;
        serve_leaf_1_0_0_and_1_1_0(&mock).await;
        mock.with_manifest_package(
            serde_json::json!({"name": "parent", "version": "1.0.0", "dependencies": {"leaf": "^1.0.0"}}),
            &[],
        )
        .await;
        let project = TempProject::empty(root_manifest);
        project.write_file("pnpm-workspace.yaml", workspace_yaml);
        project.write_file(
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"parent":"1.0.0"}}"#,
        );
        install(&project, &mock.url()).assert().success();
        assert_override_pinned_leaf_to_its_catalog_entry(&project);

        let mut unchanged = bare_install(&project);
        unchanged
            .current_dir(project.path().join("packages/app"))
            .env("LPM_REGISTRY_URL", mock.url());
        assert_up_to_date(unchanged);
    }
}

#[tokio::test]
async fn unchanged_non_recursive_root_install_with_a_catalog_only_in_pnpm_workspace_yaml_answers_up_to_date()
 {
    let mock = MockRegistry::start().await;
    serve_leaf_1_0_0_and_1_1_0(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["packages/*"],"dependencies":{"leaf":"catalog:"}}"#,
    );
    project.write_file("pnpm-workspace.yaml", "catalog:\n  leaf: 1.0.0\n");
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );
    install(&project, &mock.url())
        .arg("--no-recursive")
        .assert()
        .success();

    let mut unchanged = bare_install(&project);
    unchanged
        .arg("--no-recursive")
        .env("LPM_REGISTRY_URL", mock.url());
    assert_up_to_date(unchanged);
}

#[tokio::test]
async fn unchanged_install_of_a_project_a_workspace_glob_covers_but_doesnt_own_uses_its_own_catalogs()
 {
    let mock = MockRegistry::start().await;
    serve_leaf_1_0_0_and_1_1_0(&mock).await;
    // Discovery skips node_modules, so the workspace doesn't own this
    // project although its glob covers the path.
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"workspaces":["sandbox/**"],"catalogs":{"default":{"leaf":"1.1.0"}}}"#,
    );
    project.write_file(
        "sandbox/node_modules/app/package.json",
        r#"{"name":"app","version":"1.0.0","catalogs":{"default":{"leaf":"1.0.0"}},"dependencies":{"leaf":"catalog:"}}"#,
    );
    let app = project.path().join("sandbox/node_modules/app");
    install(&project, &mock.url())
        .current_dir(&app)
        .arg("--no-recursive")
        .assert()
        .success();

    let mut unchanged = bare_install(&project);
    unchanged
        .current_dir(&app)
        .arg("--no-recursive")
        .env("LPM_REGISTRY_URL", mock.url());
    assert_up_to_date(unchanged);
}

/// `leaf` 1.0.0 and 1.1.0, so an override to 1.0.0 changes what `^1.0.0`
/// selects.
async fn serve_leaf_1_0_0_and_1_1_0(mock: &MockRegistry) {
    mock.with_full_package_metadata(
        "leaf",
        "1.1.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("leaf", "1.0.0")),
            ),
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball("leaf", "1.1.0")),
            ),
        ],
    )
    .await;
}

fn assert_override_pinned_leaf_to_its_catalog_entry(project: &TempProject) {
    let member = lpm_lockfile::Lockfile::read_for_project(&project.path().join("packages/app"))
        .expect("the member's lockfile")
        .lockfile;
    let snapshot = member
        .catalogs
        .get("default")
        .and_then(|catalog| catalog.get("leaf"));
    assert_eq!(
        snapshot.map(|entry| entry.version.as_str()),
        Some("1.0.0"),
        "the applied override records its catalog snapshot\n{}",
        project.read_file("lpm.lock")
    );
}

#[tokio::test]
async fn a_new_node_binary_at_the_same_version_cannot_hide_a_missing_dependency() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name":"engine-dep","version":"1.0.0","engines":{"node":">=20"}}),
        &[],
    )
    .await;
    for dev in [true, false] {
        let project = TempProject::empty(
            r#"{"name":"consumer","scripts":{"dev":"echo ok"},"dependencies":{"engine-dep":"1.0.0"}}"#,
        );
        write_node_shim(&project);
        as_node_binary(&project, install(&project, &mock.url()))
            .assert()
            .success();
        let dependency = project.path().join("node_modules/engine-dep");
        let state = project.path().join(".lpm/install-hash");
        let installed = std::fs::metadata(&state).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::rename(&dependency, project.path().join("removed")).unwrap();
        assert!(
            std::fs::metadata(project.path().join("node_modules"))
                .unwrap()
                .modified()
                .unwrap()
                > installed
        );
        replace_node_binary(&project);
        if dev {
            let mut command = lpm_with_registry(&project, &mock.url());
            with_node_shim(&project, &mut command);
            let output = as_node_binary(&project, command)
                .args(["dev", "--no-open", "--no-dashboard"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("Dependencies out of date"), "{stderr}");
        } else {
            as_node_binary(&project, install(&project, &mock.url()))
                .assert()
                .success();
        }
        assert!(dependency.join("package.json").exists(), "dev={dev}");
    }
}
