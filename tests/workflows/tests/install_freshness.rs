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

fn remove_installed_package_entry(path: &std::path::Path) {
    let meta = std::fs::symlink_metadata(path).expect("installed package entry metadata");
    if lpm_common::is_symlink_or_junction(&meta) {
        if cfg!(windows) && meta.is_dir() {
            std::fs::remove_dir(path).expect("remove package junction");
        } else {
            std::fs::remove_file(path).expect("remove package symlink");
        }
    } else if meta.is_dir() {
        std::fs::remove_dir_all(path).expect("remove package directory");
    } else {
        std::fs::remove_file(path).expect("remove package file");
    }
}

#[tokio::test]
async fn workspace_foreign_node_modules_and_deleted_entries_invalidate_install_ci_and_verify() {
    let mock = MockRegistry::start().await;
    let ms_a = make_tarball("ms-a", "2.1.2");
    let ms_b = make_tarball("ms-b", "2.1.3");
    mock.with_package("ms-a", "2.1.2", &ms_a).await;
    mock.with_package("ms-b", "2.1.3", &ms_b).await;

    for linker in ["linked", "hoisted"] {
        let project = TempProject::empty(&format!(
            r#"{{"name":"ws-foreign-{linker}","private":true,"workspaces":["packages/*"],"lpm":{{"linker":"{linker}"}}}}"#
        ));
        project.write_file(
            "packages/a/package.json",
            r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ms-a":"2.1.2"}}"#,
        );
        project.write_file(
            "packages/b/package.json",
            r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"ms-b":"2.1.3"}}"#,
        );
        lpm_with_registry(&project, &mock.url())
            .args(["install", "--no-skills", "--no-security-summary"])
            .assert()
            .success();

        let verify_ok = lpm_with_registry(&project, &mock.url())
            .args(["verify", "--json"])
            .output()
            .expect("verify intact workspace");
        assert!(
            verify_ok.status.success(),
            "intact {linker} workspace must pass verify: {}",
            String::from_utf8_lossy(&verify_ok.stdout)
        );

        // Simulate a foreign package manager taking over root `node_modules/`
        // and removing member A's `ms-a`.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let member_a_ms = project.path().join("packages/a/node_modules/ms-a");
        if member_a_ms.symlink_metadata().is_ok() {
            remove_installed_package_entry(&member_a_ms);
        }
        project.write_file(
            "node_modules/.package-lock.json",
            r#"{"lockfileVersion":3}"#,
        );

        let verify_stale = lpm_with_registry(&project, &mock.url())
            .args(["verify", "--json"])
            .output()
            .expect("verify foreign workspace");
        assert!(
            !verify_stale.status.success(),
            "verify must fail after foreign manager replaced {linker} workspace node_modules: {}",
            String::from_utf8_lossy(&verify_stale.stdout)
        );

        // `lpm ci` must detect the foreign tree and restore LPM's layout.
        lpm_with_registry(&project, &mock.url())
            .args(["ci", "--no-skills", "--no-security-summary"])
            .assert()
            .success();
        assert!(
            !project
                .path()
                .join("node_modules/.package-lock.json")
                .exists(),
            "lpm ci must purge foreign marker in {linker} workspace"
        );
        assert!(
            member_a_ms.join("package.json").is_file()
                || project
                    .path()
                    .join("node_modules/ms-a/package.json")
                    .is_file(),
            "lpm ci must restore member dependency in {linker} workspace"
        );

        // Deleting a member's direct entry (without any foreign marker) must
        // also invalidate `lpm verify` and be restored by `lpm install`.
        if member_a_ms.symlink_metadata().is_ok() {
            std::thread::sleep(std::time::Duration::from_millis(20));
            remove_installed_package_entry(&member_a_ms);
            let verify_missing = lpm_with_registry(&project, &mock.url())
                .args(["verify", "--json"])
                .output()
                .expect("verify after deleting member dep");
            assert!(
                !verify_missing.status.success(),
                "verify must fail after deleting packages/a/node_modules/ms-a in {linker} workspace"
            );
            lpm_with_registry(&project, &mock.url())
                .args(["install", "--no-skills", "--no-security-summary"])
                .assert()
                .success();
            assert!(
                member_a_ms.join("package.json").is_file(),
                "lpm install must restore deleted member dependency in {linker} workspace"
            );
        }
    }
}

#[tokio::test]
async fn standalone_deleted_virtual_store_entry_and_direct_symlink_invalidate_verify_install_and_ci()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "qs-leaf", "version": "1.0.0"}),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "express-like",
            "version": "1.0.0",
            "dependencies": { "qs-leaf": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('qs-leaf');\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"standalone-intact","version":"1.0.0","dependencies":{"express-like":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // 1. Delete transitive package inside `node_modules/.lpm/`.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let lpm_store_dir = project.path().join("node_modules/.lpm");
    let leaf_dir = std::fs::read_dir(&lpm_store_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("qs-leaf@"))
        })
        .expect("qs-leaf store dir");
    std::fs::remove_dir_all(&leaf_dir).unwrap();

    let verify_after_store_del = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify after store deletion");
    assert!(
        !verify_after_store_del.status.success(),
        "verify must fail when a transitive virtual-store package is deleted"
    );

    lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        leaf_dir.join("node_modules/qs-leaf/package.json").is_file(),
        "lpm ci must restore the deleted virtual-store package"
    );

    // 2. Delete direct dependency symlink `node_modules/express-like`.
    std::thread::sleep(std::time::Duration::from_millis(20));
    remove_installed_package_entry(&project.path().join("node_modules/express-like"));

    let verify_after_direct_del = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify after direct symlink deletion");
    assert!(
        !verify_after_direct_del.status.success(),
        "verify must fail when a direct dependency symlink is deleted"
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        project
            .path()
            .join("node_modules/express-like/package.json")
            .is_file(),
        "lpm install must restore the deleted direct dependency symlink"
    );
}

#[cfg(not(windows))]
// Windows workspace member links are absolute NTFS junctions that cannot survive directory renames.
#[tokio::test]
async fn moved_workspace_remains_fresh_for_lpm_verify_and_lpm_run() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("lpm-home");
    std::fs::create_dir_all(&home).unwrap();
    let ws_orig = tmp.path().join("ws-orig");
    std::fs::create_dir_all(ws_orig.join("packages/lib")).unwrap();
    std::fs::create_dir_all(ws_orig.join("packages/app")).unwrap();
    std::fs::write(
        ws_orig.join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"scripts":{"ping":"echo ok"}}"#,
    )
    .unwrap();
    std::fs::write(
        ws_orig.join("packages/lib/package.json"),
        r#"{"name":"@ws/lib","version":"1.0.0","main":"index.js"}"#,
    )
    .unwrap();
    std::fs::write(
        ws_orig.join("packages/lib/index.js"),
        "module.exports = { v: 1 };\n",
    )
    .unwrap();
    std::fs::write(
        ws_orig.join("packages/app/package.json"),
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"@ws/lib":"workspace:*"}}"#,
    )
    .unwrap();

    let run_lpm = |dir: &std::path::Path, args: &[&str]| {
        let mut cmd = assert_cmd::Command::new(support::lpm_binary());
        cmd.current_dir(dir)
            .env("LPM_HOME", &home)
            .env("LPM_KEY_STORAGE", "file")
            .env("LPM_NO_TELEMETRY", "1")
            .env("NO_COLOR", "1")
            .args(args);
        cmd.output().expect("execute lpm")
    };

    let inst = run_lpm(
        &ws_orig,
        &["install", "--no-skills", "--no-security-summary"],
    );
    assert!(
        inst.status.success(),
        "initial workspace install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let verify_before = run_lpm(&ws_orig, &["verify", "--json"]);
    assert!(verify_before.status.success());

    let ws_moved = tmp.path().join("ws-moved");
    std::fs::rename(&ws_orig, &ws_moved).unwrap();

    let verify_after = run_lpm(&ws_moved, &["verify", "--json"]);
    assert!(
        verify_after.status.success(),
        "moved workspace must pass lpm verify: {}",
        String::from_utf8_lossy(&verify_after.stdout)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_after.stdout).unwrap();
    assert_eq!(verify_json["success"], true);

    let run_after = run_lpm(&ws_moved, &["run", "ping"]);
    assert!(run_after.status.success());
    let run_stderr = String::from_utf8_lossy(&run_after.stderr);
    assert!(
        !run_stderr.contains("Dependencies are out of date"),
        "moved intact workspace must not warn stale on lpm run: {run_stderr}"
    );
}

#[tokio::test]
async fn interrupted_force_install_invalidates_freshness_records_and_sweeps_temp_backups() {
    let mock = MockRegistry::start().await;
    let ms_tgz = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &ms_tgz).await;

    let project = TempProject::empty(
        r#"{"name":"force-cleanup","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Plant an abandoned `.tmp-old-*` leftover and simulate a broken install
    // where `node_modules/.lpm/ms@*` was moved aside mid-`--force`.
    let lpm_store_dir = project.path().join("node_modules/.lpm");
    let ms_entry = std::fs::read_dir(&lpm_store_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("ms@"))
        })
        .expect("ms store dir");
    let backup = lpm_store_dir.join(".tmp-old-424242-1");
    std::fs::rename(&ms_entry, &backup).unwrap();

    // A regular `lpm install` must repair the missing package AND sweep `.tmp-old-*`.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        ms_entry.join("node_modules/ms/package.json").is_file(),
        "lpm install must restore package moved aside during interrupted --force"
    );
    assert!(
        !backup.exists(),
        "lpm install finalize must sweep leftover .tmp-old-* backup directories"
    );
}

#[tokio::test]
async fn warm_and_workspace_installs_run_audit_after_install_and_emit_human_and_json_summary() {
    let mock = MockRegistry::start().await;
    let pkg_tgz = make_tarball("pkg-mit", "1.0.0");
    mock.with_package("pkg-mit", "1.0.0", &pkg_tgz).await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let osv_url = format!("{}/v1/querybatch", mock.url());

    // 1. Standalone cold + warm `--audit-after-install --json` and human output.
    let standalone = TempProject::empty(
        r#"{"name":"audit-warm","version":"1.0.0","dependencies":{"pkg-mit":"1.0.0"}}"#,
    );
    let cold_out = lpm_with_registry(&standalone, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("cold standalone audit install");
    assert!(cold_out.status.success());
    let cold_json: serde_json::Value = serde_json::from_slice(&cold_out.stdout).unwrap();
    assert!(cold_json.get("audit_summary").is_some(), "{cold_json}");

    let warm_out = lpm_with_registry(&standalone, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("warm standalone audit install");
    assert!(warm_out.status.success());
    let warm_json: serde_json::Value = serde_json::from_slice(&warm_out.stdout).unwrap();
    assert_eq!(warm_json["up_to_date"], true, "{warm_json}");
    let warm_summary = warm_json
        .get("audit_summary")
        .expect("warm up-to-date install --audit-after-install must still attach audit_summary");
    insta::assert_json_snapshot!("warm_standalone_audit_after_install_summary", warm_summary, {
        ".elapsed_ms" => "[DURATION]",
    });

    // Env var `LPM_AUDIT_AFTER_INSTALL=1` on a warm standalone install must also print human summary.
    let warm_human = lpm_with_registry(&standalone, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .env("LPM_AUDIT_AFTER_INSTALL", "1")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("warm standalone env audit install");
    assert!(warm_human.status.success());
    let warm_human_stderr = String::from_utf8_lossy(&warm_human.stderr);
    assert!(
        warm_human_stderr.contains("Audited"),
        "warm install with LPM_AUDIT_AFTER_INSTALL=1 must print human audit summary: {warm_human_stderr}"
    );

    // 2. Fresh workspace install (no lpm.lock yet) + warm workspace install.
    let ws =
        TempProject::empty(r#"{"name":"audit-ws","private":true,"workspaces":["packages/*"]}"#);
    ws.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"pkg-mit":"1.0.0"}}"#,
    );

    let ws_fresh = lpm_with_registry(&ws, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args([
            "install",
            "--audit-after-install",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("fresh workspace audit install");
    assert!(ws_fresh.status.success());
    let ws_fresh_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&ws_fresh.stdout),
        String::from_utf8_lossy(&ws_fresh.stderr)
    );
    assert!(
        !ws_fresh_combined.contains("audit-after-install failed"),
        "fresh workspace audit must run after root lpm.lock is committed: {ws_fresh_combined}"
    );
    assert!(
        ws_fresh_combined.contains("Audited"),
        "fresh workspace install --audit-after-install must print human audit summary: {ws_fresh_combined}"
    );

    let ws_warm_json_out = lpm_with_registry(&ws, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args([
            "--json",
            "ci",
            "--audit-after-install",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("warm workspace ci audit install json");
    assert!(ws_warm_json_out.status.success());
    let ws_warm_json: serde_json::Value = serde_json::from_slice(&ws_warm_json_out.stdout).unwrap();
    let ws_summary = ws_warm_json.get("audit_summary").expect(
        "warm workspace ci --audit-after-install --json must attach top-level audit_summary",
    );
    insta::assert_json_snapshot!("warm_workspace_audit_after_install_summary", ws_summary, {
        ".elapsed_ms" => "[DURATION]",
    });
}

#[tokio::test]
async fn up_to_date_project_executes_requested_script_flags_without_modifying_frozen_lockfile() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "okpost",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 1;\n"),
            (
                "build.js",
                b"require('fs').writeFileSync('built.txt', 'ran');\n",
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"script-app","version":"1.0.0","dependencies":{"okpost":"1.0.0"}}"#,
    );
    // Initial default install blocks okpost's postinstall.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let built_marker = project.path().join("node_modules/okpost/built.txt");
    assert!(
        !built_marker.exists(),
        "default deny install must block postinstall"
    );
    let lock_before = project.read_file("lpm.lock");

    // Unlock scripts-allow for this project and verify `lpm ci --yolo` runs
    // the blocked script on the already-installed tree without mutating `lpm.lock`.
    support::write_signed_unlock(&project, &["scripts-allow"]);
    lpm_with_registry(&project, &mock.url())
        .args(["ci", "--yolo", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        built_marker.is_file(),
        "lpm ci --yolo on an already-installed project must execute blocked lifecycle scripts"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "lpm ci --yolo must never modify lpm.lock"
    );

    // Once built, a follow-up `lpm ci --policy=allow --json` has no pending
    // blocked scripts and can report up_to_date cleanly.
    let followup = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "ci",
            "--policy=allow",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("followup ci --policy=allow");
    assert!(followup.status.success());
    let followup_json: serde_json::Value = serde_json::from_slice(&followup.stdout).unwrap();
    assert_eq!(
        followup_json["up_to_date"], true,
        "once blocked scripts have been built, subsequent --policy=allow should hit Up to date: {followup_json}"
    );
}

#[tokio::test]
async fn editing_or_deleting_declared_patch_file_invalidates_up_to_date_on_lpm_install() {
    let mock = MockRegistry::start().await;
    let pkg_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "patch-target", "version": "1.0.0"}),
        &[("index.js", b"module.exports = { fix: 'BASE' };\n")],
    );
    let orig_sri = compute_integrity(&pkg_tgz);
    mock.with_package("patch-target", "1.0.0", &pkg_tgz).await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"patched-proj","version":"1.0.0","dependencies":{{"patch-target":"1.0.0"}},"lpm":{{"patchedDependencies":{{"patch-target@1.0.0":{{"path":"patches/patch-target@1.0.0.patch","originalIntegrity":"{orig_sri}"}}}}}}}}"#
    ));
    let patch_one = "\
--- a/index.js
+++ b/index.js
@@ -1 +1 @@
-module.exports = { fix: 'BASE' };
+module.exports = { fix: 'ONE' };
";
    project.write_file("patches/patch-target@1.0.0.patch", patch_one);

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        project
            .read_file("node_modules/patch-target/index.js")
            .contains("ONE")
    );

    // An untouched patched project must hit `Up to date` on both bare `lpm install` /
    // `lpm ci` (compact sync fast lane) and flagged installs without re-running full install.
    let bare_warm_out = lpm(&project)
        .args(["--json", "install", "--no-skills"])
        .output()
        .expect("bare warm lpm install on untouched patched project");
    assert!(
        bare_warm_out.status.success(),
        "bare warm install on untouched patched project failed: {}",
        String::from_utf8_lossy(&bare_warm_out.stderr)
    );
    let bare_warm_json: serde_json::Value = serde_json::from_slice(&bare_warm_out.stdout).unwrap();
    assert_eq!(
        bare_warm_json["up_to_date"], true,
        "untouched patched project must hit sync fast-lane up_to_date: true: {bare_warm_json}"
    );
    assert!(
        bare_warm_json.get("counts").is_none(),
        "untouched patched project bare install must hit compact sync fast lane: {bare_warm_json}"
    );
    let warm_json_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("warm lpm install on untouched patched project");
    assert!(
        warm_json_out.status.success(),
        "warm install on untouched patched project failed: {}",
        String::from_utf8_lossy(&warm_json_out.stderr)
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm_json_out.stdout).unwrap();
    assert_eq!(
        warm_json["up_to_date"], true,
        "untouched patched project must report up_to_date: true: {warm_json}"
    );
    let warm_frozen_out = lpm(&project)
        .args(["--json", "install", "--frozen-lockfile", "--no-skills"])
        .output()
        .expect("warm frozen lpm install on untouched patched project");
    assert!(
        warm_frozen_out.status.success(),
        "warm frozen install on untouched patched project failed: {}",
        String::from_utf8_lossy(&warm_frozen_out.stderr)
    );
    let warm_frozen_json: serde_json::Value =
        serde_json::from_slice(&warm_frozen_out.stdout).unwrap();
    assert_eq!(
        warm_frozen_json["up_to_date"], true,
        "untouched patched project must hit sync fast-lane up_to_date: true on --frozen-lockfile: {warm_frozen_json}"
    );
    assert!(
        warm_frozen_json.get("counts").is_none(),
        "untouched patched project --frozen-lockfile must hit compact sync fast lane: {warm_frozen_json}"
    );
    let warm_ci_out = lpm(&project)
        .args(["--json", "ci"])
        .output()
        .expect("warm lpm ci on untouched patched project");
    assert!(
        warm_ci_out.status.success(),
        "warm ci on untouched patched project failed: {}",
        String::from_utf8_lossy(&warm_ci_out.stderr)
    );
    let warm_ci_json: serde_json::Value = serde_json::from_slice(&warm_ci_out.stdout).unwrap();
    assert_eq!(
        warm_ci_json["up_to_date"], true,
        "untouched patched project must report up_to_date: true on lpm ci: {warm_ci_json}"
    );
    assert!(
        project
            .read_file("node_modules/patch-target/index.js")
            .contains("ONE")
    );

    // Edit the patch file on disk: `lpm install` must NOT report "Up to date".
    let patch_two = patch_one.replace("ONE", "TWO");
    project.write_file("patches/patch-target@1.0.0.patch", &patch_two);
    let edit_out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("lpm install after editing patch file");
    let edit_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&edit_out.stdout),
        String::from_utf8_lossy(&edit_out.stderr)
    );
    assert!(
        !edit_combined.to_lowercase().contains("up to date"),
        "lpm install must not report up to date after editing patches/*.patch: {edit_combined}"
    );
    assert!(
        !edit_out.status.success(),
        "lpm install must fail on patch checksum mismatch against lpm.lock: {edit_combined}"
    );

    // Delete `patches/` entirely: `lpm install --json` must fail instead of saying `up_to_date: true`.
    std::fs::remove_dir_all(project.path().join("patches")).unwrap();
    let del_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("lpm install after deleting patches dir");
    assert!(
        !del_out.status.success(),
        "lpm install must fail when patches/ is deleted: {}",
        String::from_utf8_lossy(&del_out.stdout)
    );
}

#[tokio::test]
async fn auto_build_under_deny_stays_up_to_date_when_no_blocked_package_is_trusted() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "untrusted-post",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 1;\n"),
            (
                "build.js",
                b"require('fs').writeFileSync('built.txt', 'ran');\n",
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"deny-autobuild","version":"1.0.0","dependencies":{"untrusted-post":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Under default deny with zero trusted packages, `--auto-build` cannot build
    // anything and must remain on the warm `Up to date` path.
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("warm install --auto-build under deny");
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        json["up_to_date"], true,
        "deny + --auto-build with no trusted packages must stay Up to date: {json}"
    );
    assert!(
        !project
            .path()
            .join("node_modules/untrusted-post/built.txt")
            .exists()
    );
}

#[tokio::test]
async fn omit_dev_install_verify_detects_foreign_marker_deleted_entry_and_edited_patch() {
    let mock = MockRegistry::start().await;
    let pkg_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "prod-pkg", "version": "1.0.0"}),
        &[("index.js", b"module.exports = { v: 'BASE' };\n")],
    );
    let orig_sri = compute_integrity(&pkg_tgz);
    mock.with_package("prod-pkg", "1.0.0", &pkg_tgz).await;
    mock.with_manifest_package(
        serde_json::json!({"name": "dev-only", "version": "1.0.0"}),
        &[],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"omit-verify","version":"1.0.0","dependencies":{{"prod-pkg":"1.0.0"}},"devDependencies":{{"dev-only":"1.0.0"}},"lpm":{{"patchedDependencies":{{"prod-pkg@1.0.0":{{"path":"patches/prod-pkg@1.0.0.patch","originalIntegrity":"{orig_sri}"}}}}}}}}"#
    ));
    let patch_one = "\
--- a/index.js
+++ b/index.js
@@ -1 +1 @@
-module.exports = { v: 'BASE' };
+module.exports = { v: 'PATCHED' };
";
    project.write_file("patches/prod-pkg@1.0.0.patch", patch_one);

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--prod", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let verify_ok = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify intact --prod install");
    assert!(
        verify_ok.status.success(),
        "intact --prod install must pass verify: {}",
        String::from_utf8_lossy(&verify_ok.stdout)
    );

    // 1. Foreign marker invalidates `--prod` verify.
    project.write_file("node_modules/.package-lock.json", "{}");
    let verify_foreign = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify --prod with foreign marker");
    assert!(
        !verify_foreign.status.success(),
        "--prod verify must fail when foreign marker is planted"
    );
    std::fs::remove_file(project.path().join("node_modules/.package-lock.json")).unwrap();

    // 2. Editing the patch file invalidates `--prod` verify.
    project.write_file(
        "patches/prod-pkg@1.0.0.patch",
        &patch_one.replace("PATCHED", "DRIFTED"),
    );
    let verify_patch_drift = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify --prod after patch edit");
    assert!(
        !verify_patch_drift.status.success(),
        "--prod verify must fail when declared patch file is edited"
    );
    project.write_file("patches/prod-pkg@1.0.0.patch", patch_one);

    // 3. Deleting an owned package entry invalidates `--prod` verify.
    remove_installed_package_entry(&project.path().join("node_modules/prod-pkg"));
    let verify_deleted = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify --prod after deleting owned entry");
    assert!(
        !verify_deleted.status.success(),
        "--prod verify must fail when owned entry is deleted"
    );

    // 4. Deleting `node_modules/.lpm` leaving an empty `node_modules/` invalidates `--prod` verify.
    std::fs::remove_dir_all(project.path().join("node_modules/.lpm")).unwrap();
    let verify_empty_nm = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify --prod after deleting node_modules/.lpm");
    assert!(
        !verify_empty_nm.status.success(),
        "--prod verify must fail when ownership store is deleted leaving an empty node_modules"
    );
}

#[tokio::test]
async fn non_recursive_member_force_install_invalidates_root_workspace_sync_noop() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "leaf-pkg", "version": "1.0.0"}),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ws-member-force","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"leaf-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let sync_noop_path = project.path().join(".lpm/workspace-sync-noop.json");
    assert!(
        sync_noop_path.is_file(),
        "initial workspace install must write .lpm/workspace-sync-noop.json"
    );

    // Running non-recursive `lpm install --force` inside `packages/a` must clear
    // root `.lpm/workspace-sync-noop.json` before mutating member `node_modules`.
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/a"))
        .args(["install", "--force", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert!(
        !sync_noop_path.exists(),
        "non-recursive member --force must remove root .lpm/workspace-sync-noop.json"
    );
}

#[tokio::test]
async fn full_pipeline_under_install_lock_self_heals_install_hash_after_vite_cache_write() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "leaf-pkg", "version": "1.0.0"}),
        &[],
    )
    .await;

    // A root `prepare` script forces `lpm install` off the sync no-op fast lane
    // and into `run_install_freshness_phase` while `with_project_install_lock`
    // is already held by the current task.
    let project = TempProject::empty(
        r#"{"name":"prepare-self-heal","version":"1.0.0","scripts":{"prepare":"true"},"dependencies":{"leaf-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let hash_path = project.path().join(".lpm/install-hash");
    let before = std::fs::read_to_string(&hash_path).unwrap();
    let d_before = before
        .lines()
        .find(|line| line.starts_with("d:"))
        .expect("install-hash must record d: stamp")
        .to_string();

    // Simulate a harmless bundler cache directory written under `node_modules/`.
    std::thread::sleep(std::time::Duration::from_millis(25));
    std::fs::create_dir_all(project.path().join("node_modules/.vite")).unwrap();

    // First warm install under the held lock must still report Up to date AND
    // self-heal `.lpm/install-hash`'s `d:` stamp without lock self-contention.
    let warm_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("warm install under install lock after .vite cache write");
    assert!(
        warm_out.status.success(),
        "warm install failed: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm_out.stdout).unwrap();
    assert_eq!(warm_json["up_to_date"], true, "{warm_json}");

    let after = std::fs::read_to_string(&hash_path).unwrap();
    let d_after = after
        .lines()
        .find(|line| line.starts_with("d:"))
        .expect("install-hash must preserve d: stamp")
        .to_string();
    assert_ne!(
        d_before, d_after,
        "full pipeline under held install lock must self-heal d: stamp after harmless .vite write"
    );
}

#[tokio::test]
async fn hoisted_transitive_bin_and_skipped_non_executable_bin_stay_up_to_date_while_deleted_emitted_bin_invalidates()
 {
    let mock = MockRegistry::start().await;
    // Transitive dep declaring a bin (like `react` -> `loose-envify`).
    mock.with_manifest_package(
        serde_json::json!({
            "name": "transitive-cli",
            "version": "1.0.0",
            "bin": { "trans-cli": "bin/cli.js" }
        }),
        &[("bin/cli.js", b"#!/usr/bin/env node\nconsole.log('hi');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "direct-lib",
            "version": "1.0.0",
            "dependencies": { "transitive-cli": "1.0.0" }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;
    // Direct dep with one valid executable bin, one non-executable/no-shebang bin
    // (`index.js` is packed at 0o644 with no shebang, skipped on Unix), and one missing
    // bin target (skipped on all platforms).
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mixed-bin-pkg",
            "version": "1.0.0",
            "bin": {
                "good-bin": "bin/good.js",
                "plain-txt": "index.js",
                "missing-bin": "bin/does-not-exist.js"
            }
        }),
        &[("bin/good.js", b"#!/usr/bin/env node\nconsole.log('ok');\n")],
    )
    .await;

    // 1. Flat hoisted project with a transitive bin passes `lpm install --prod && lpm verify`
    //    and stays `Up to date` after `mkdir node_modules/.vite`.
    let hoisted = TempProject::empty(
        r#"{"name":"hoisted-trans-bin","version":"1.0.0","dependencies":{"direct-lib":"1.0.0"},"lpm":{"linker":"hoisted"}}"#,
    );
    lpm_with_registry(&hoisted, &mock.url())
        .args(["install", "--prod", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let verify_prod = lpm_with_registry(&hoisted, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify hoisted --prod install with transitive bin");
    assert!(
        verify_prod.status.success(),
        "hoisted --prod install with transitive bin must pass verify: {}",
        String::from_utf8_lossy(&verify_prod.stdout)
    );

    lpm_with_registry(&hoisted, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(hoisted.path().join("node_modules/.vite")).unwrap();
    let hoisted_warm = lpm_with_registry(&hoisted, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("warm hoisted install after .vite cache write");
    assert!(hoisted_warm.status.success());
    let hoisted_warm_json: serde_json::Value =
        serde_json::from_slice(&hoisted_warm.stdout).unwrap();
    assert_eq!(
        hoisted_warm_json["up_to_date"], true,
        "hoisted project with transitive bin must stay Up to date after .vite write: {hoisted_warm_json}"
    );

    // 2. Linked project with a non-executable/no-shebang bin target stays Up to date after
    //    `.vite`, while deleting the actually-emitted `.bin/good-bin` shim invalidates freshness.
    let linked = TempProject::empty(
        r#"{"name":"linked-mixed-bin","version":"1.0.0","dependencies":{"mixed-bin-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&linked, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let good_bin_path = support::project_bin_path(&linked, "good-bin");
    assert!(good_bin_path.symlink_metadata().is_ok());
    #[cfg(unix)]
    assert!(
        linked
            .path()
            .join("node_modules/.bin/plain-txt")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        support::project_bin_path(&linked, "missing-bin")
            .symlink_metadata()
            .is_err()
    );

    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(linked.path().join("node_modules/.vite")).unwrap();
    let linked_warm = lpm_with_registry(&linked, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("warm linked install after .vite");
    assert!(linked_warm.status.success());
    let linked_warm_json: serde_json::Value = serde_json::from_slice(&linked_warm.stdout).unwrap();
    assert_eq!(
        linked_warm_json["up_to_date"], true,
        "skipped non-executable/no-shebang bin must not invalidate Up to date: {linked_warm_json}"
    );

    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_file(&good_bin_path).unwrap();
    let verify_missing_bin = lpm_with_registry(&linked, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify after deleting emitted .bin shim");
    assert!(
        !verify_missing_bin.status.success(),
        "deleting an emitted .bin shim must invalidate verify"
    );
    lpm_with_registry(&linked, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        good_bin_path.symlink_metadata().is_ok(),
        "lpm install must restore deleted emitted .bin shim"
    );
}

#[tokio::test]
async fn auto_build_builds_trusted_unbuilt_package_then_stays_up_to_date_while_untrusted_remains_blocked()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "trusted-probe",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 'trusted';\n"),
            (
                "build.js",
                b"require('fs').writeFileSync('built.txt', 'trusted-ran');\n",
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "blocked-probe",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 'blocked';\n"),
            (
                "build.js",
                b"require('fs').writeFileSync('built.txt', 'blocked-ran');\n",
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"mixed-trust","version":"1.0.0","dependencies":{"trusted-probe":"1.0.0","blocked-probe":"1.0.0"},"lpm":{"trustedDependencies":["trusted-probe"]}}"#,
    );
    support::write_signed_unlock(&project, &["trust-bulk-approve"]);

    // 1. Default deny install without `--auto-build` builds neither because an untrusted
    //    scripted package is also present.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let trusted_marker = project.path().join("node_modules/trusted-probe/built.txt");
    let blocked_marker = project.path().join("node_modules/blocked-probe/built.txt");
    assert!(
        !trusted_marker.exists(),
        "default deny install without --auto-build should not run scripts when untrusted scripts exist"
    );
    assert!(!blocked_marker.exists());

    // 2. `lpm install --auto-build` must NOT return Up to date; it must build `trusted-probe`
    //    while keeping `blocked-probe` blocked.
    let autobuild_1 = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("first install --auto-build");
    assert!(
        autobuild_1.status.success(),
        "first --auto-build failed: {}",
        String::from_utf8_lossy(&autobuild_1.stderr)
    );
    let autobuild_1_json: serde_json::Value = serde_json::from_slice(&autobuild_1.stdout).unwrap();
    assert_ne!(
        autobuild_1_json["up_to_date"], true,
        "first --auto-build must execute unbuilt trusted package instead of reporting Up to date: {autobuild_1_json}"
    );
    assert!(
        trusted_marker.is_file(),
        "first --auto-build must build trusted-probe"
    );
    assert!(
        !blocked_marker.exists(),
        "first --auto-build must not build untrusted blocked-probe"
    );

    // 3. Second `lpm install --auto-build` has no remaining trusted unbuilt packages and
    //    must hit `up_to_date: true` instead of looping full installs for untrusted `blocked-probe`.
    let autobuild_2 = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("second install --auto-build");
    assert!(autobuild_2.status.success());
    let autobuild_2_json: serde_json::Value = serde_json::from_slice(&autobuild_2.stdout).unwrap();
    assert_eq!(
        autobuild_2_json["up_to_date"], true,
        "second --auto-build must stay Up to date once all trusted packages are built: {autobuild_2_json}"
    );
    assert!(!blocked_marker.exists());
}

#[tokio::test]
async fn copied_project_and_whole_second_manifest_mtime_stay_up_to_date_on_install_and_verify() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "copy-dep", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'ok';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"copy-app","version":"1.0.0","dependencies":{"copy-dep":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // 1. Truncating `.manifest.json` mtime to whole seconds (Docker/tar layer simulation)
    //    must keep the project Up to date on read-only `lpm verify` AND `lpm install`,
    //    and `lpm install` must self-heal `om:`.
    let manifest_path = project.path().join("node_modules/.lpm/.manifest.json");
    let whole_sec =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::File::options()
        .write(true)
        .open(&manifest_path)
        .unwrap()
        .set_modified(whole_sec)
        .unwrap();

    let verify_truncated = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify after whole-second manifest mtime truncation");
    assert!(
        verify_truncated.status.success(),
        "read-only verify must accept whole-second truncated manifest mtime: {}",
        String::from_utf8_lossy(&verify_truncated.stdout)
    );

    let warm_truncated = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("install after whole-second manifest mtime truncation");
    assert!(warm_truncated.status.success());
    let warm_truncated_json: serde_json::Value =
        serde_json::from_slice(&warm_truncated.stdout).unwrap();
    assert_eq!(
        warm_truncated_json["up_to_date"], true,
        "whole-second truncated manifest mtime must stay Up to date: {warm_truncated_json}"
    );

    // 2. Copying the installed project (`cp -R`) shifts all mtimes without changing manifest
    //    content; both `lpm verify` and `lpm install` on the copy must report Up to date.
    #[cfg(unix)]
    {
        let copy_parent = tempfile::tempdir().unwrap();
        let copy_dir = copy_parent.path().join("copied-app");
        let cp_status = std::process::Command::new("cp")
            .args([
                "-R",
                project.path().to_str().unwrap(),
                copy_dir.to_str().unwrap(),
            ])
            .status()
            .expect("run cp -R");
        assert!(cp_status.success(), "cp -R must succeed");

        let verify_copy = lpm_with_registry(&project, &mock.url())
            .current_dir(&copy_dir)
            .args(["verify", "--json"])
            .output()
            .expect("verify on cp -R copy");
        assert!(
            verify_copy.status.success(),
            "read-only verify on cp -R project copy must succeed: {}",
            String::from_utf8_lossy(&verify_copy.stdout)
        );

        let install_copy = lpm_with_registry(&project, &mock.url())
            .current_dir(&copy_dir)
            .args(["--json", "install", "--no-skills", "--no-security-summary"])
            .output()
            .expect("install on cp -R copy");
        assert!(install_copy.status.success());
        let install_copy_json: serde_json::Value =
            serde_json::from_slice(&install_copy.stdout).unwrap();
        assert_eq!(
            install_copy_json["up_to_date"], true,
            "cp -R project copy must hit Up to date: {install_copy_json}"
        );
    }

    // 3. Modifying `.manifest.json` content (not just mtime) must immediately invalidate
    //    both `lpm verify` and `lpm install`.
    let mut manifest_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest_json["root_entries"] = serde_json::json!([]);
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest_json).unwrap(),
    )
    .unwrap();
    let verify_tampered = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify after manifest content tamper");
    assert!(
        !verify_tampered.status.success(),
        "tampering ownership manifest content must fail verify"
    );
}

#[tokio::test]
async fn filtered_and_recursive_workspace_installs_self_heal_member_stamps_under_lock() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "dep-a", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'a';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({"name": "dep-b", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'b';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ws-self-heal","private":true,"workspaces":["packages/*"],"scripts":{"prepare":"node -e \"\""}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@w/a","version":"1.0.0","dependencies":{"dep-a":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@w/b","version":"1.0.0","dependencies":{"dep-b":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let read_d_line = |member: &str| {
        std::fs::read_to_string(project.path().join(member).join(".lpm/install-hash"))
            .expect("member install-hash")
            .lines()
            .find(|line| line.starts_with("d:"))
            .expect("d: line in member install-hash")
            .to_string()
    };

    // 1. Filtered workspace install (`--filter @w/b`) must self-heal @w/b's `d:` stamp
    //    inside the spawned member task without lock self-contention.
    let b_d_before = read_d_line("packages/b");
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(project.path().join("packages/b/node_modules/.vite")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--filter",
            "@w/b",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let b_d_after = read_d_line("packages/b");
    assert_ne!(
        b_d_before, b_d_after,
        "filtered workspace install must self-heal @w/b's d: stamp on the first warm run"
    );

    // 2. Recursive workspace install (with root `prepare` forcing the full pipeline)
    //    must self-heal @w/a's `d:` stamp inside the spawned member task.
    let a_d_before = read_d_line("packages/a");
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(project.path().join("packages/a/node_modules/.vite")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let a_d_after = read_d_line("packages/a");
    assert_ne!(
        a_d_before, a_d_after,
        "recursive workspace install must self-heal @w/a's d: stamp on the first warm run"
    );
}

#[tokio::test]
async fn cleaning_dist_in_link_dep_and_workspace_member_preserves_bin_shims_and_verify() {
    let mock = MockRegistry::start().await;

    // 1. Standalone project with a `link:` dependency whose `dist/` is cleaned and restored.
    let project = TempProject::empty(
        r#"{"name":"link-bin-app","version":"1.0.0","dependencies":{"local-cli":"link:./local-cli"}}"#,
    );
    project.write_file(
        "local-cli/package.json",
        r#"{"name":"local-cli","version":"1.0.0","bin":{"local-cli":"dist/cli.js","dir-bin":"dist"}}"#,
    );
    project.write_file(
        "local-cli/dist/cli.js",
        "#!/usr/bin/env node\nconsole.log('local');\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            project.path().join("local-cli/dist/cli.js"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let local_bin_shim = support::project_bin_path(&project, "local-cli");
    assert!(
        local_bin_shim.symlink_metadata().is_ok(),
        "local-cli bin shim must be emitted"
    );
    #[cfg(unix)]
    assert!(
        project
            .path()
            .join("node_modules/.bin/dir-bin")
            .symlink_metadata()
            .is_err(),
        "directory bin entry must not emit a shim on Unix"
    );

    // Clean `dist/`, write a harmless `.cache` dir in `node_modules/`, and run install + verify.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_dir_all(project.path().join("local-cli/dist")).unwrap();
    std::fs::create_dir_all(project.path().join("node_modules/.cache")).unwrap();

    let warm_after_clean = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("install after cleaning link: dist/");
    assert!(warm_after_clean.status.success());
    let warm_json: serde_json::Value = serde_json::from_slice(&warm_after_clean.stdout).unwrap();
    assert_eq!(
        warm_json["up_to_date"], true,
        "cleaning dist/ in a link: dep must not invalidate Up to date: {warm_json}"
    );
    assert!(
        local_bin_shim.symlink_metadata().is_ok(),
        "local-cli bin shim must be preserved while dist/ is cleaned"
    );

    let verify_while_cleaned = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("verify while link: dist/ is cleaned");
    assert!(
        verify_while_cleaned.status.success(),
        "verify must pass while link: dist/ is temporarily cleaned: {}",
        String::from_utf8_lossy(&verify_while_cleaned.stdout)
    );

    // Restore `dist/cli.js` and confirm shim resolves again and verify passes.
    project.write_file(
        "local-cli/dist/cli.js",
        "#!/usr/bin/env node\nconsole.log('local-restored');\n",
    );
    assert!(
        std::fs::metadata(&local_bin_shim).is_ok_and(|m| m.is_file()),
        "restored dist/cli.js must make local-cli shim resolve to a regular file"
    );
    lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .assert()
        .success();

    // 2. Workspace member bin shim preserved across `rm -rf packages/cli/dist`.
    let ws = TempProject::empty(
        r#"{"name":"ws-dist-clean","private":true,"workspaces":["packages/*"]}"#,
    );
    ws.write_file(
        "packages/cli/package.json",
        r#"{"name":"@w/cli","version":"1.0.0","bin":{"ws-cli":"dist/cli.js"}}"#,
    );
    ws.write_file(
        "packages/cli/dist/cli.js",
        "#!/usr/bin/env node\nconsole.log('ws-cli');\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            ws.path().join("packages/cli/dist/cli.js"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    ws.write_file(
        "packages/app/package.json",
        r#"{"name":"@w/app","version":"1.0.0","dependencies":{"@w/cli":"workspace:*"}}"#,
    );

    lpm_with_registry(&ws, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    #[cfg(windows)]
    let ws_bin_shim = ws.path().join("packages/app/node_modules/.bin/ws-cli.cmd");
    #[cfg(not(windows))]
    let ws_bin_shim = ws.path().join("packages/app/node_modules/.bin/ws-cli");
    assert!(
        ws_bin_shim.symlink_metadata().is_ok(),
        "workspace member bin shim must be emitted"
    );

    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_dir_all(ws.path().join("packages/cli/dist")).unwrap();
    std::fs::create_dir_all(ws.path().join("packages/app/node_modules/.cache")).unwrap();

    let ws_warm = lpm_with_registry(&ws, &mock.url())
        .args(["--json", "install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("workspace install after cleaning member dist/");
    assert!(ws_warm.status.success());
    let ws_warm_json: serde_json::Value = serde_json::from_slice(&ws_warm.stdout).unwrap();
    assert_eq!(
        ws_warm_json["up_to_date"], true,
        "cleaning member dist/ must keep workspace install Up to date: {ws_warm_json}"
    );
    assert!(
        ws_bin_shim.symlink_metadata().is_ok(),
        "workspace member bin shim must be preserved while dist/ is cleaned"
    );

    let ws_verify_cleaned = lpm_with_registry(&ws, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("workspace verify while member dist/ is cleaned");
    assert!(
        ws_verify_cleaned.status.success(),
        "workspace verify must pass while member dist/ is temporarily cleaned: {}",
        String::from_utf8_lossy(&ws_verify_cleaned.stdout)
    );

    ws.write_file(
        "packages/cli/dist/cli.js",
        "#!/usr/bin/env node\nconsole.log('ws-cli-restored');\n",
    );
    assert!(std::fs::metadata(&ws_bin_shim).is_ok_and(|m| m.is_file()));
    lpm_with_registry(&ws, &mock.url())
        .args(["verify", "--json"])
        .assert()
        .success();
}

#[tokio::test]
async fn zero_dep_project_with_legacy_v1_build_state_converges_to_up_to_date() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{"name":"zero-dep-v1","version":"1.0.0","lpm":{"trustedDependencies":["esbuild"]}}"#,
    );
    support::write_signed_unlock(&project, &["trust-bulk-approve"]);

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Seed a legacy v1 `.lpm/build-state.json` on the 0-dependency project.
    project.write_file(
        ".lpm/build-state.json",
        r#"{"state_version":1,"blocked_set_fingerprint":"sha256-empty","captured_at":"2026-01-01T00:00:00Z","blocked_packages":[]}"#,
    );

    // Run #1: upgrades stale v1 build-state to an empty authenticated v2 build-state.
    let run1 = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("first --auto-build on 0-dep project with v1 build-state");
    assert!(
        run1.status.success(),
        "run #1 failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let upgraded_state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join(".lpm/build-state.json"))
            .expect("0-dep default install must preserve empty v2 build-state.json"),
    )
    .unwrap();
    assert_eq!(
        upgraded_state["state_version"], 2,
        "0-dep default install must rewrite legacy v1 build-state.json to v2: {upgraded_state}"
    );
    assert_eq!(upgraded_state["blocked_packages"], serde_json::json!([]));

    // Run #2: converges to `up_to_date: true`.
    let run2 = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("second --auto-build on 0-dep project");
    assert!(run2.status.success());
    let run2_json: serde_json::Value = serde_json::from_slice(&run2.stdout).unwrap();
    assert_eq!(
        run2_json["up_to_date"], true,
        "0-dep project must converge to Up to date on run #2: {run2_json}"
    );
}

#[tokio::test]
async fn already_built_trusted_package_stays_up_to_date_on_auto_build_after_plain_install() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "trusted-probe",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 'trusted';\n"),
            (
                "build.js",
                b"const fs=require('fs');const n=fs.existsSync('count.txt')?Number(fs.readFileSync('count.txt','utf8')):0;fs.writeFileSync('count.txt',String(n+1));\n",
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "blocked-probe",
            "version": "1.0.0",
            "scripts": { "postinstall": "node build.js" }
        }),
        &[
            ("index.js", b"module.exports = 'blocked';\n"),
            (
                "build.js",
                b"require('fs').writeFileSync('built.txt','1');\n",
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({"name": "plain-extra", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'plain';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"already-built-trust","version":"1.0.0","dependencies":{"trusted-probe":"1.0.0","blocked-probe":"1.0.0"},"lpm":{"trustedDependencies":["trusted-probe"]}}"#,
    );
    support::write_signed_unlock(&project, &["trust-bulk-approve"]);

    // 1. Build `trusted-probe` with `--auto-build` (writes `.lpm-built` script-hash marker).
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let count_file = project.path().join("node_modules/trusted-probe/count.txt");
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "1");

    // 2. Add an unrelated plain dependency and run a plain install (no `--auto-build`).
    //    `trusted-probe` already has a valid `.lpm-built` marker, so it must NOT be
    //    re-recorded as pending trusted.
    project.write_file(
        "package.json",
        r#"{"name":"already-built-trust","version":"1.0.0","dependencies":{"trusted-probe":"1.0.0","blocked-probe":"1.0.0","plain-extra":"1.0.0"},"lpm":{"trustedDependencies":["trusted-probe"]}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // 3. Running `lpm install --auto-build` now must hit `up_to_date: true` without
    //    re-running `trusted-probe`.
    let warm_auto = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--auto-build",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("install --auto-build after unrelated plain install");
    assert!(warm_auto.status.success());
    let warm_auto_json: serde_json::Value = serde_json::from_slice(&warm_auto.stdout).unwrap();
    assert_eq!(
        warm_auto_json["up_to_date"], true,
        "already-built trusted package must stay Up to date on --auto-build after plain install: {warm_auto_json}"
    );
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "1");
}

#[tokio::test]
async fn removing_last_dependency_preserves_empty_build_state_for_approve_scripts_list() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "solo-dep", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 1;\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"zero-dep-approve","version":"1.0.0","dependencies":{"solo-dep":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Remove the last dependency and reinstall.
    project.write_file(
        "package.json",
        r#"{"name":"zero-dep-approve","version":"1.0.0"}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // `lpm approve-scripts --list` must exit 0 with "Nothing to approve" rather than `not_found`.
    let approve_list = lpm_with_registry(&project, &mock.url())
        .args(["approve-scripts", "--list"])
        .output()
        .expect("run approve-scripts --list after removing last dependency");
    assert!(
        approve_list.status.success(),
        "approve-scripts --list must exit 0 after removing last dep; stdout={}, stderr={}",
        String::from_utf8_lossy(&approve_list.stdout),
        String::from_utf8_lossy(&approve_list.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&approve_list.stdout),
        String::from_utf8_lossy(&approve_list.stderr)
    );
    assert!(
        combined.contains("Nothing to approve"),
        "expected 'Nothing to approve' output, got: {combined}"
    );
}
