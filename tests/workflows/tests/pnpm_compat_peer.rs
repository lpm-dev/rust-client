//! Workflow tests for pnpm-sourced peer-dependency compatibility scenarios.

#[allow(unused_imports)]
use crate::support;

use std::process::Output;
use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm_with_registry};

const INSTALL_ARGS: &[&str] = &["install", "--no-security-summary", "--no-skills"];

#[tokio::test]
async fn optional_peer_dependency_missing_does_not_warn_or_install_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-peer-host",
            "version": "1.0.0",
            "peerDependencies": {
                "ghost-peer": "^1.0.0"
            },
            "peerDependenciesMeta": {
                "ghost-peer": {
                    "optional": true
                }
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "optional-peer-host": "^1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "install with missing optional peer must succeed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let node_modules = project.path().join("node_modules");
    assert!(
        node_modules
            .join("optional-peer-host")
            .join("package.json")
            .exists(),
        "the package declaring the optional peer must be installed"
    );
    assert!(
        !node_modules.join("ghost-peer").exists(),
        "missing optional peer must not be auto-installed"
    );
    assert!(
        !stdout.contains("requires peer ghost-peer")
            && !stderr.contains("requires peer ghost-peer"),
        "missing optional peer must not produce a peer warning\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[tokio::test]
async fn required_peer_dependency_missing_warns_and_succeeds_without_strict_mode() {
    let mock = MockRegistry::start().await;
    mount_required_peer_host(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "required-peer-host": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        output.status.success(),
        "missing required peer must remain non-fatal by default\n{text}"
    );
    assert!(
        text.contains("peer dep: required-peer-host@1.0.0 requires peer missing-peer (^1.0.0)"),
        "missing required peer must still warn by default\n{text}"
    );
}

#[tokio::test]
async fn aliased_peer_uses_canonical_provider_and_survives_warm_reinstall() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "react",
            "version": "18.2.0"
        }),
        &[("index.js", b"module.exports = 'canonical-react';\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "aliased-peer-host",
            "version": "1.0.0",
            "peerDependencies": {
                "react-compat": "npm:react@^18.0.0"
            }
        }),
        &[("index.js", b"module.exports = require('react-compat');\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "aliased-peer-host": "1.0.0",
                "react": "18.2.0"
            }
        }"#,
    );

    for pass in 0..2 {
        if pass == 1 {
            std::fs::remove_dir_all(project.path().join("node_modules"))
                .expect("remove node_modules before warm reinstall");
        }
        let output = lpm_with_registry(&project, &mock.url())
            .args(INSTALL_ARGS)
            .env("LPM_STORE_VERSION", "v2")
            .output()
            .expect("run aliased peer install");
        assert!(
            output.status.success(),
            "aliased peer install pass {pass} must succeed\n{}",
            output_text(&output)
        );
        let runtime = std::process::Command::new("node")
            .args(["-e", "process.stdout.write(require('aliased-peer-host'))"])
            .current_dir(project.path())
            .output()
            .expect("run package through its aliased peer slot");
        assert!(
            runtime.status.success(),
            "aliased peer must resolve on pass {pass}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&runtime.stdout),
            String::from_utf8_lossy(&runtime.stderr),
        );
        assert_eq!(String::from_utf8_lossy(&runtime.stdout), "canonical-react");
    }

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("aliased peer lockfile parses");
    let host = lockfile
        .packages
        .iter()
        .find(|package| package.name == "aliased-peer-host")
        .expect("aliased peer host is locked");
    assert_eq!(
        host.peer_edges,
        [lpm_common::PeerEdge::registry(
            "react-compat",
            "react",
            "18.2.0",
        )]
    );
    assert!(host.peers.is_empty());
}

#[tokio::test]
async fn aliased_missing_peer_json_reports_local_and_canonical_names() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "aliased-peer-host",
            "version": "1.0.0",
            "peerDependencies": {
                "react-compat": "npm:react@^18.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": { "aliased-peer-host": "1.0.0" },
            "lpm": { "autoInstallPeers": false }
        }"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .arg("--json")
        .args(INSTALL_ARGS)
        .output()
        .expect("run aliased missing-peer JSON install");
    let json = json_output(&output, "aliased missing peer install --json");

    assert_eq!(json["peer_issues"]["missing"][0]["peer"], "react-compat");
    assert_eq!(json["peer_issues"]["missing"][0]["target"], "react");
}

#[tokio::test]
async fn peer_top_dependency_satisfies_peer_without_missing_warning() {
    let mock = MockRegistry::start().await;
    mount_top_dependency_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0"
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["ajv@4.10.4", "ajv-keywords@1.5.0"])
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        output.status.success(),
        "install must succeed when the peer is also a top dependency\n{text}"
    );
    assert!(
        !text.contains("requires peer ajv") && !text.contains("none was installed"),
        "top-level peer install must suppress the missing-peer warning\n{text}"
    );

    let node_modules = project.path().join("node_modules");
    assert!(
        node_modules.join("ajv").join("package.json").exists(),
        "top dependency ajv must be installed"
    );
    assert!(
        node_modules
            .join("ajv-keywords")
            .join("package.json")
            .exists(),
        "peer-dependent ajv-keywords must be installed"
    );

    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");
}

#[tokio::test]
async fn transitive_peer_host_satisfies_peer_and_survives_warm_reinstall() {
    let mock = MockRegistry::start().await;
    mount_transitive_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0"
        }"#,
    );

    let first_output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("@pnpm.e2e/using-ajv")
        .output()
        .expect("failed to run initial lpm install");
    let first_text = output_text(&first_output);

    assert!(
        first_output.status.success(),
        "installing the transitive peer-host graph must succeed\n{first_text}"
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join("@pnpm.e2e")
            .join("using-ajv")
            .join("package.json")
            .exists(),
        "top-level transitive peer host must be installed"
    );
    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before warm reinstall");

    let second_output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to rerun lpm install after removing node_modules");
    let second_text = output_text(&second_output);

    assert!(
        second_output.status.success(),
        "warm reinstall from the saved manifest and lockfile must succeed\n{second_text}"
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join("@pnpm.e2e")
            .join("using-ajv")
            .join("package.json")
            .exists(),
        "warm reinstall must restore the top-level package after node_modules is removed"
    );
    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");
}

#[tokio::test]
async fn repeated_writable_peer_resolution_keeps_lockfile_bytes_and_transitive_nodes_stable() {
    let mock = MockRegistry::start().await;
    mount_transitive_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "@pnpm.e2e/using-ajv": "1.0.0"
            }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run initial writable install");
    assert!(
        first.status.success(),
        "initial peer resolution must succeed\n{}",
        output_text(&first)
    );
    let first_lockfile = project.read_file("lpm.lock");

    let second = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--force")
        .output()
        .expect("failed to rerun writable peer resolution");
    assert!(
        second.status.success(),
        "repeated writable peer resolution must succeed\n{}",
        output_text(&second)
    );
    let second_lockfile = project.read_file("lpm.lock");
    assert_eq!(
        second_lockfile, first_lockfile,
        "re-resolving an unchanged peer graph must keep lpm.lock byte-stable"
    );

    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");
    let node_modules = project.path().join("node_modules");
    assert!(
        node_modules
            .join("@pnpm.e2e")
            .join("using-ajv")
            .join("package.json")
            .exists()
    );
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("stable lockfile must remain readable");
    let host = lockfile
        .packages
        .iter()
        .find(|package| package.name == "@pnpm.e2e/using-ajv")
        .expect("transitive host must remain in the lockfile");
    assert!(
        host.dependencies.contains(&"ajv@4.10.4".to_string())
            && host
                .dependencies
                .contains(&"ajv-keywords@1.5.0".to_string()),
        "the repeated resolve must keep both transitive peer graph edges reachable"
    );
}

#[tokio::test]
async fn uninstalling_direct_peer_copy_keeps_transitive_peer_bound_package() {
    let mock = MockRegistry::start().await;
    mount_transitive_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0"
        }"#,
    );

    let install_output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["@pnpm.e2e/using-ajv", "ajv-keywords@1.5.0"])
        .output()
        .expect("failed to run initial lpm install");
    let install_text = output_text(&install_output);

    assert!(
        install_output.status.success(),
        "installing direct and transitive peer consumers must succeed\n{install_text}"
    );
    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");

    let uninstall_output = lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "ajv-keywords"])
        .output()
        .expect("failed to uninstall direct ajv-keywords dependency");
    let uninstall_text = output_text(&uninstall_output);

    assert!(
        uninstall_output.status.success(),
        "uninstalling the direct peer-dependent copy must succeed\n{uninstall_text}"
    );

    let manifest: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("package.json remains valid JSON after uninstall");
    assert_eq!(
        manifest["dependencies"],
        serde_json::json!({
            "@pnpm.e2e/using-ajv": "^1.0.0"
        }),
        "uninstall must remove only the direct ajv-keywords dependency from package.json"
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join("@pnpm.e2e")
            .join("using-ajv")
            .join("package.json")
            .exists(),
        "uninstalling the direct copy must keep the transitive parent installed"
    );
    assert_lockfile_has_peer_binding(&project, "ajv-keywords", "1.5.0", "ajv@4.10.4");
}

#[tokio::test]
async fn install_json_reports_missing_peer_issue() {
    let mock = MockRegistry::start().await;
    mount_required_peer_host(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "required-peer-host": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("--json")
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install --json");
    let json = json_output(&output, "missing peer install --json");

    assert_eq!(json["success"], serde_json::json!(true));
    assert_eq!(json["peer_issues"]["total_count"], serde_json::json!(1));
    assert_eq!(json["peer_issues"]["missing_count"], serde_json::json!(1));
    assert_eq!(json["peer_issues"]["bad_count"], serde_json::json!(0));
    assert_eq!(json["peer_issues"]["conflicts_count"], serde_json::json!(0));
    assert_eq!(
        json["peer_issues"]["missing"][0],
        serde_json::json!({
            "type": "missing",
            "package": "required-peer-host",
            "version": "1.0.0",
            "peer": "missing-peer",
            "required_range": "^1.0.0",
            "resolved_version": null,
        })
    );
}

#[tokio::test]
async fn install_json_reports_peer_conflict_issue() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "peer-consumer-a": "^1.0.0",
                "peer-consumer-b": "^1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("--json")
        .args(INSTALL_ARGS)
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("failed to run lpm install --json");
    let json = json_output(&output, "peer conflict install --json");

    assert_eq!(json["success"], serde_json::json!(true));
    assert_eq!(json["peer_issues"]["total_count"], serde_json::json!(2));
    assert_eq!(json["peer_issues"]["missing_count"], serde_json::json!(0));
    assert_eq!(json["peer_issues"]["bad_count"], serde_json::json!(1));
    assert_eq!(json["peer_issues"]["conflicts_count"], serde_json::json!(1));
    assert_eq!(
        json["peer_issues"]["bad"][0],
        serde_json::json!({
            "type": "bad",
            "package": "peer-consumer-a",
            "version": "1.0.0",
            "peer": "shared-peer",
            "required_range": "^1.0.0",
            "resolved_version": "2.0.0",
        })
    );
    assert_eq!(
        json["peer_issues"]["conflicts"][0],
        serde_json::json!({
            "canonical": "shared-peer",
            "chosen_version": "2.0.0",
            "unsatisfied_consumers": [
                {
                    "consumer": "peer-consumer-a",
                    "range": "^1.0.0"
                }
            ],
        })
    );
    assert_eq!(
        json["peer_conflicts"], json["peer_issues"]["conflicts"],
        "legacy peer_conflicts array must stay in sync with structured peer_issues.conflicts"
    );
}

#[tokio::test]
async fn incompatible_peer_consumers_bind_to_matching_existing_versions() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "legacy-peer-carrier",
            "version": "1.0.0",
            "dependencies": {
                "shared-peer": "1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "legacy-peer-carrier": "1.0.0",
                "peer-consumer-a": "1.0.0",
                "peer-consumer-b": "1.0.0",
                "shared-peer": "2.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to install peer consumers with both peer versions available");
    assert!(
        output.status.success(),
        "peer-isolated install must succeed\n{}",
        output_text(&output)
    );

    assert_lockfile_has_peer_binding(&project, "peer-consumer-a", "1.0.0", "shared-peer@1.0.0");
    assert_lockfile_has_peer_binding(&project, "peer-consumer-b", "1.0.0", "shared-peer@2.0.0");
}

#[tokio::test]
async fn strict_peer_dependencies_cli_fails_when_required_peer_is_missing() {
    let mock = MockRegistry::start().await;
    mount_required_peer_host(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "required-peer-host": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--strict-peer-dependencies")
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        !output.status.success(),
        "strict mode must fail when a required peer is missing\n{text}"
    );
    assert!(
        text.contains("strict-peer-dependencies failed")
            && text.contains("required-peer-host@1.0.0 requires peer missing-peer (^1.0.0)"),
        "strict missing-peer failure must name the peer issue\n{text}"
    );
}

#[tokio::test]
async fn strict_peer_dependencies_global_config_fails_when_required_peer_is_missing() {
    let mock = MockRegistry::start().await;
    mount_required_peer_host(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "required-peer-host": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );
    let config_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&config_dir).expect("failed to create isolated lpm config dir");
    std::fs::write(
        config_dir.join("config.toml"),
        "strict-peer-dependencies = true\n",
    )
    .expect("failed to write isolated lpm config");

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        !output.status.success(),
        "strict global config must fail when a required peer is missing\n{text}"
    );
    assert!(
        text.contains("strict-peer-dependencies failed")
            && text.contains("required-peer-host@1.0.0 requires peer missing-peer (^1.0.0)"),
        "strict global-config failure must name the peer issue\n{text}"
    );
}

#[tokio::test]
async fn strict_peer_dependencies_config_fails_when_peer_ranges_conflict() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "peer-consumer-a": "^1.0.0",
                "peer-consumer-b": "^1.0.0"
            },
            "lpm": {
                "strictPeerDependencies": true
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        !output.status.success(),
        "strict config must fail when peer ranges conflict\n{text}"
    );
    assert!(
        text.contains("strict-peer-dependencies failed")
            && text.contains("peer conflict: shared-peer pinned to")
            && text.contains("peer-consumer-"),
        "strict conflict failure must name the chosen peer and unsatisfied consumer\n{text}"
    );
}

#[tokio::test]
async fn peer_conflict_auto_isolates_default_linker_and_stays_up_to_date() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "peer-consumer-a": "^1.0.0",
                "peer-consumer-b": "^1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        output.status.success(),
        "peer conflict must stay warn-only by default while auto-isolating the layout\n{text}"
    );
    assert!(
        text.contains("peer shared-peer pinned to"),
        "peer conflict must still warn in default mode\n{text}"
    );
    assert_install_hash_linker(project.path(), "isolated");
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock"))
        .expect("failed to read generated lockfile");
    assert!(
        lockfile.contains("auto-isolated-peer-conflicts = true"),
        "lockfile must persist the peer-conflict auto-isolated layout decision\n{lockfile}"
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("failed to rerun lpm install");
    let text = output_text(&output);

    assert!(
        output.status.success(),
        "warm install after peer-conflict auto-isolation must succeed\n{text}"
    );
    assert!(
        text.contains("Up to date"),
        "persisted auto-isolated linker mode should keep the second install on the fast path\n{text}"
    );
    assert_install_hash_linker(project.path(), "isolated");
}

#[tokio::test]
async fn peer_conflict_respects_explicit_hoisted_linker() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-compat-peer",
            "version": "1.0.0",
            "dependencies": {
                "peer-consumer-a": "^1.0.0",
                "peer-consumer-b": "^1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "hoisted"])
        .env("LPM_STORE_VERSION", "v2")
        .output()
        .expect("failed to run lpm install");
    let text = output_text(&output);

    assert!(
        output.status.success(),
        "explicit hoisted linker must remain an opt-out from peer-conflict auto-isolation\n{text}"
    );
    assert_install_hash_linker(project.path(), "hoisted");
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock"))
        .expect("failed to read generated lockfile");
    assert!(
        !lockfile.contains("auto-isolated-peer-conflicts = true"),
        "explicit hoisted linker must not persist auto-isolation metadata\n{lockfile}"
    );
}

async fn mount_required_peer_host(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "required-peer-host",
            "version": "1.0.0",
            "peerDependencies": {
                "missing-peer": "^1.0.0"
            }
        }),
        &[],
    )
    .await;
}

async fn mount_top_dependency_peer_graph(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "ajv",
            "version": "4.10.4"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "ajv-keywords",
            "version": "1.5.0",
            "peerDependencies": {
                "ajv": ">=4.10.0"
            }
        }),
        &[],
    )
    .await;
}

async fn mount_transitive_peer_graph(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@pnpm.e2e/using-ajv",
            "version": "1.0.0",
            "dependencies": {
                "ajv": "4.10.4",
                "ajv-keywords": "1.5.0"
            }
        }),
        &[],
    )
    .await;
    mount_top_dependency_peer_graph(mock).await;
}

async fn mount_conflicting_peer_graph(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer-a",
            "version": "1.0.0",
            "peerDependencies": {
                "shared-peer": "^1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer-b",
            "version": "1.0.0",
            "peerDependencies": {
                "shared-peer": "^2.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_full_package_metadata(
        "shared-peer",
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("shared-peer", "1.0.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball("shared-peer", "2.0.0")),
            ),
        ],
    )
    .await;
}

fn output_text(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json_output(output: &Output, context: &str) -> serde_json::Value {
    let text = output_text(output);
    assert!(output.status.success(), "{context} must succeed\n{text}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("{context} must emit valid JSON: {err}\n{text}"))
}

fn assert_lockfile_has_peer_binding(
    project: &TempProject,
    package_name: &str,
    version: &str,
    peer_binding: &str,
) {
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("lpm.lock parses");
    let package = lockfile
        .packages
        .iter()
        .find(|pkg| pkg.name == package_name && pkg.version == version)
        .unwrap_or_else(|| panic!("expected {package_name}@{version} in lpm.lock"));
    let (peer_name, peer_version) = peer_binding
        .rfind('@')
        .map(|at| (&peer_binding[..at], &peer_binding[at + 1..]))
        .expect("peer binding uses name@version format");
    assert!(
        package.peers.contains(&peer_binding.to_string())
            || package.peer_edges.iter().any(|peer| {
                peer.local_name == peer_name
                    && peer.target_name == peer_name
                    && peer.target_version == peer_version
                    && peer.target_wrapper_id.is_none()
            }),
        "lockfile must retain peer binding {peer_binding} for {package_name}@{version}\n{}",
        project.read_file("lpm.lock")
    );
}

fn assert_install_hash_linker(project_dir: &std::path::Path, expected: &str) {
    let install_hash = std::fs::read_to_string(project_dir.join(".lpm").join("install-hash"))
        .expect("failed to read .lpm/install-hash");
    assert!(
        install_hash
            .lines()
            .any(|line| line == format!("l:{expected}")),
        "expected install hash to record linker {expected:?}\n{install_hash}"
    );
}

/// `rx` and `rx-dom` 1.0.0 and 2.0.0, with `latest` at 2.0.0; each
/// `rx-dom` peers on the `rx` of its own version, as `react-dom` does on
/// `react`. `rx-host` peers on both, and `rx-dom-host` on `rx-dom` alone.
async fn mount_versioned_peer_pair(mock: &MockRegistry) {
    let rx = mock
        .mount_package_manifest_routes(
            "rx",
            "2.0.0",
            &[
                (
                    "1.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("rx", "1.0.0")),
                ),
                (
                    "2.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("rx", "2.0.0")),
                ),
            ],
        )
        .await;
    let rx_dom = mock
        .mount_package_manifest_routes(
            "rx-dom",
            "2.0.0",
            &[
                (
                    "1.0.0",
                    serde_json::json!({ "peerDependencies": { "rx": "1.0.0" } }),
                    Some(make_tarball("rx-dom", "1.0.0")),
                ),
                (
                    "2.0.0",
                    serde_json::json!({ "peerDependencies": { "rx": "2.0.0" } }),
                    Some(make_tarball("rx-dom", "2.0.0")),
                ),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![rx, rx_dom]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-host",
            "version": "1.0.0",
            "peerDependencies": { "rx": "*", "rx-dom": "*" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-dom-host",
            "version": "1.0.0",
            "peerDependencies": { "rx-dom": "*" }
        }),
        &[],
    )
    .await;
}

/// Every version of `name` the lockfile records, whatever its layout.
fn locked_versions(project: &TempProject, name: &str) -> std::collections::BTreeSet<String> {
    let lockfile = project.read_file("lpm.lock");
    let name_line = format!("name = \"{name}\"");
    let mut lines = lockfile.lines().peekable();
    let mut versions = std::collections::BTreeSet::new();
    while let Some(line) = lines.next() {
        if line.trim() == name_line
            && let Some(version) = lines
                .peek()
                .and_then(|next| next.trim().strip_prefix("version = \""))
                .and_then(|rest| rest.strip_suffix('"'))
        {
            versions.insert(version.to_owned());
        }
    }
    versions
}

/// The version of `peer` that `package`, installed under `dir`, loads.
fn peer_version_seen_by(project: &TempProject, dir: &str, package: &str, peer: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join(dir))
        .arg("-e")
        .arg(format!(
            "const fs = require('fs');\
             const from = fs.realpathSync('node_modules/{package}');\
             process.stdout.write(require(require.resolve('{peer}/package.json', {{ paths: [from] }})).version)"
        ))
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "{peer} from {package} in {dir:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn peer_workspace(member_b_dependencies: serde_json::Value) -> TempProject {
    let project = TempProject::empty(
        r#"{
            "name": "peer-version-workspace",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "rx": "1.0.0", "rx-dom": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        &serde_json::json!({
            "name": "b",
            "version": "1.0.0",
            "dependencies": member_b_dependencies,
        })
        .to_string(),
    );
    project
}

#[tokio::test]
async fn a_workspace_member_reuses_the_workspace_version_of_an_auto_installed_peer() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    for (label, dir, args) in [
        ("recursive", "", &["--recursive"][..]),
        ("member only", "packages/b", &[][..]),
    ] {
        let project = peer_workspace(serde_json::json!({ "rx-host": "1.0.0" }));
        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join(dir))
            .args(INSTALL_ARGS)
            .args(args)
            .output()
            .expect("failed to run lpm install");
        assert!(output.status.success(), "{label}\n{}", output_text(&output));

        assert_eq!(
            peer_version_seen_by(&project, "packages/b", "rx-host", "rx"),
            "1.0.0",
            "{label}: the auto-installed peer is the version member a uses",
        );
        assert_eq!(
            peer_version_seen_by(&project, "packages/b", "rx-host", "rx-dom"),
            "1.0.0",
            "{label}",
        );
        assert_eq!(
            locked_versions(&project, "rx"),
            ["1.0.0".to_owned()].into(),
            "{label}"
        );
        assert_eq!(
            locked_versions(&project, "rx-dom"),
            ["1.0.0".to_owned()].into(),
            "{label}",
        );
    }
}

#[tokio::test]
async fn an_auto_installed_peer_takes_the_newest_version_that_works_with_what_the_project_declares()
{
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    let project = TempProject::empty(
        r#"{
            "name": "declared-peer-provider",
            "version": "1.0.0",
            "dependencies": { "rx": "1.0.0", "rx-dom-host": "1.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("--json")
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install --json");
    let json = json_output(&output, "install with a declared peer provider");

    assert_eq!(
        peer_version_seen_by(&project, "", "rx-dom-host", "rx-dom"),
        "1.0.0",
        "rx-dom 2.0.0 would need rx 2.0.0; 1.0.0 works with the rx the project declares",
    );
    assert_eq!(locked_versions(&project, "rx"), ["1.0.0".to_owned()].into());
    assert_eq!(
        locked_versions(&project, "rx-dom"),
        ["1.0.0".to_owned()].into()
    );
    assert_eq!(
        json["peer_issues"]["total_count"],
        serde_json::json!(0),
        "{}",
        json["peer_issues"]
    );
}

#[tokio::test]
async fn a_dependency_whose_peer_the_project_declares_out_of_range_shares_the_projects_copy() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-legacy-plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "^1.0.0" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "declared-mismatch",
            "version": "1.0.0",
            "dependencies": { "rx": "2.0.0", "rx-legacy-plugin": "1.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("--json")
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install --json");
    let json = json_output(&output, "install with a declared peer mismatch");
    assert_eq!(
        peer_version_seen_by(&project, "", "rx-legacy-plugin", "rx"),
        "2.0.0",
        "the plugin shares the project's rx instead of getting a second copy",
    );
    assert_eq!(locked_versions(&project, "rx"), ["2.0.0".to_owned()].into());
    assert_eq!(
        json["peer_issues"]["bad"][0]["peer"],
        serde_json::json!("rx")
    );
    assert_eq!(
        json["peer_issues"]["total_count"],
        serde_json::json!(1),
        "the mismatch is reported once\n{}",
        json["peer_issues"]
    );
    assert_install_hash_linker(project.path(), "hoisted");
    assert!(
        !project
            .read_file("lpm.lock")
            .contains("auto-isolated-peer-conflicts"),
        "one shared copy needs no isolated layout\n{}",
        project.read_file("lpm.lock")
    );

    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    let strict = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--strict-peer-dependencies")
        .output()
        .expect("failed to run strict lpm install");
    let strict_text = output_text(&strict);
    assert!(
        !strict.status.success()
            && strict_text.contains("strict-peer-dependencies failed with 1 issue(s)")
            && strict_text.contains(
                "rx-legacy-plugin@1.0.0 requires peer rx (^1.0.0), but rx@2.0.0 was resolved"
            ),
        "strict mode fails once on the mismatch\n{strict_text}"
    );
}

#[tokio::test]
async fn a_workspace_members_auto_installed_peer_uses_the_version_the_member_declares() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    let project = TempProject::empty(
        r#"{
            "name": "declared-peer-provider-workspace",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "rx": "1.0.0", "rx-dom-host": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/c/package.json",
        r#"{ "name": "c", "version": "1.0.0", "dependencies": { "rx": "1.0.0" } }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--recursive")
        .output()
        .expect("failed to run lpm install");
    assert!(output.status.success(), "{}", output_text(&output));

    assert_eq!(
        locked_versions(&project, "rx"),
        ["1.0.0".to_owned()].into(),
        "the members' own rx stays the only one",
    );
    assert_eq!(
        peer_version_seen_by(&project, "packages/a", "rx-dom-host", "rx-dom"),
        "1.0.0",
        "the auto-installed rx-dom works with the rx member a declares",
    );
}

async fn mount_rx_legacy_plugin(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-legacy-plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "^1.0.0" }
        }),
        &[],
    )
    .await;
}

#[tokio::test]
async fn peer_dependency_rules_accept_a_declared_peer_mismatch_in_strict_mode() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mount_rx_legacy_plugin(&mock).await;
    for (label, rules) in [
        ("allowAny", serde_json::json!({ "allowAny": ["rx"] })),
        (
            "allowedVersions",
            serde_json::json!({ "allowedVersions": { "rx": "2" } }),
        ),
    ] {
        let project = TempProject::empty(
            &serde_json::json!({
                "name": "declared-mismatch-allowed",
                "version": "1.0.0",
                "dependencies": { "rx": "2.0.0", "rx-legacy-plugin": "1.0.0" },
                "lpm": { "peerDependencyRules": rules }
            })
            .to_string(),
        );

        let output = lpm_with_registry(&project, &mock.url())
            .arg("--json")
            .args(INSTALL_ARGS)
            .arg("--strict-peer-dependencies")
            .output()
            .expect("failed to run strict lpm install --json");
        let json = json_output(&output, label);
        assert_eq!(
            json["peer_issues"]["total_count"],
            serde_json::json!(0),
            "{label}: {}",
            json["peer_issues"]
        );
        assert_eq!(
            peer_version_seen_by(&project, "", "rx-legacy-plugin", "rx"),
            "2.0.0",
            "{label}"
        );
    }
}

#[tokio::test]
async fn a_scoped_peer_override_wins_over_the_version_the_project_declares() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-any-plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "*" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "scoped-peer-override",
            "version": "1.0.0",
            "dependencies": { "rx": "1.0.0", "rx-any-plugin": "1.0.0" },
            "lpm": { "overrides": { "rx-any-plugin>rx": "2.0.0" } }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("failed to run lpm install");
    assert!(output.status.success(), "{}", output_text(&output));

    assert_lockfile_has_peer_binding(&project, "rx-any-plugin", "1.0.0", "rx@2.0.0");
    assert_eq!(
        peer_version_seen_by(&project, "", "rx-any-plugin", "rx"),
        "2.0.0",
        "the override decides the plugin's rx, not the project's declaration",
    );
}

#[tokio::test]
async fn a_members_own_declaration_keeps_its_peer_when_the_workspace_root_declares_another_version()
{
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-modern-plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "^2.0.0" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "root-declares-newer",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "rx": "2.0.0" }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "rx": "1.0.0", "rx-modern-plugin": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/c/package.json",
        r#"{ "name": "c", "version": "1.0.0", "dependencies": { "rx": "1.0.0" } }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--recursive")
        .output()
        .expect("failed to run lpm install --recursive");
    assert!(output.status.success(), "{}", output_text(&output));

    assert_eq!(
        peer_version_seen_by(&project, "packages/a", "rx-modern-plugin", "rx"),
        "1.0.0",
        "the plugin shares member a's own rx, not a copy of the root's",
    );
}

/// `native-rt@1.0.0` runs on no platform; `native-rt@2.0.0` runs anywhere.
/// `native-plugin` peers on `native-rt@^2.0.0`.
async fn mount_platform_split_peer(mock: &MockRegistry) {
    let no_platform: Vec<String> = [
        "darwin", "linux", "win32", "freebsd", "openbsd", "netbsd", "aix", "sunos", "android",
    ]
    .iter()
    .map(|os| format!("!{os}"))
    .collect();
    let native = mock
        .mount_package_manifest_routes(
            "native-rt",
            "2.0.0",
            &[
                (
                    "1.0.0",
                    serde_json::json!({ "os": no_platform }),
                    Some(make_tarball("native-rt", "1.0.0")),
                ),
                (
                    "2.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("native-rt", "2.0.0")),
                ),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![native]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "native-plugin",
            "version": "1.0.0",
            "peerDependencies": { "native-rt": "^2.0.0" }
        }),
        &[],
    )
    .await;
}

#[tokio::test]
async fn an_optional_dependency_the_platform_skips_leaves_its_peer_to_be_installed() {
    let mock = MockRegistry::start().await;
    mount_platform_split_peer(&mock).await;
    for (label, args) in [
        ("default", &[][..]),
        ("omit optional", &["--omit", "optional"][..]),
    ] {
        let project = TempProject::empty(
            r#"{
                "name": "platform-skipped-optional-peer",
                "version": "1.0.0",
                "dependencies": { "native-plugin": "1.0.0" },
                "optionalDependencies": { "native-rt": "1.0.0" }
            }"#,
        );

        let output = lpm_with_registry(&project, &mock.url())
            .args(INSTALL_ARGS)
            .args(args)
            .output()
            .expect("failed to run lpm install");
        assert!(output.status.success(), "{label}\n{}", output_text(&output));
        assert_eq!(
            peer_version_seen_by(&project, "", "native-plugin", "native-rt"),
            "2.0.0",
            "{label}: the skipped optional native-rt provides nothing, so the peer is installed",
        );
    }
}

#[tokio::test]
async fn a_recursive_install_and_a_members_own_install_pick_the_same_auto_installed_peer() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    for (label, dir, args) in [
        ("recursive", "", &["--recursive"][..]),
        ("member only", "packages/a", &[][..]),
    ] {
        let project = TempProject::empty(
            r#"{
                "name": "partial-peer-metadata",
                "version": "1.0.0",
                "private": true,
                "workspaces": ["packages/*"]
            }"#,
        );
        project.write_file(
            "packages/a/package.json",
            r#"{ "name": "a", "version": "1.0.0", "dependencies": { "rx": "1.0.0", "rx-dom-host": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/b/package.json",
            r#"{ "name": "b", "version": "1.0.0", "dependencies": { "rx": "2.0.0", "rx-dom": "^2.0.0" } }"#,
        );

        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join(dir))
            .args(INSTALL_ARGS)
            .args(args)
            .output()
            .expect("failed to run lpm install");
        let text = output_text(&output);
        assert!(output.status.success(), "{label}\n{text}");
        assert_eq!(
            peer_version_seen_by(&project, "packages/a", "rx-dom-host", "rx-dom"),
            "1.0.0",
            "{label}: rx-dom 2.0.0, which member b uses, needs the rx 2.0.0 member a doesn't declare",
        );
        assert!(
            !text.contains("peer rx") && !text.contains("peer dep:"),
            "{label}: no peer issue\n{text}"
        );
    }
}

#[tokio::test]
async fn a_recursive_install_downloads_no_copy_of_a_peer_the_members_declare_out_of_range() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mount_rx_legacy_plugin(&mock).await;
    let project = TempProject::empty(
        r#"{
            "name": "declared-mismatch-workspace",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "a", "version": "1.0.0", "dependencies": { "rx": "2.0.0", "rx-legacy-plugin": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/c/package.json",
        r#"{ "name": "c", "version": "1.0.0", "dependencies": { "rx": "2.0.0" } }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--recursive")
        .output()
        .expect("failed to run lpm install --recursive");
    assert!(output.status.success(), "{}", output_text(&output));

    assert_eq!(
        peer_version_seen_by(&project, "packages/a", "rx-legacy-plugin", "rx"),
        "2.0.0"
    );
    assert_eq!(locked_versions(&project, "rx"), ["2.0.0".to_owned()].into());
    assert_eq!(
        mock.tarball_request_count("rx", "1.0.0").await,
        0,
        "the workspace-wide resolution fetches no rx@1.0.0 that no member installs"
    );
}

async fn mount_rx_modern_plugin(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-modern-plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "^2.0.0" }
        }),
        &[],
    )
    .await;
}

#[tokio::test]
async fn a_members_plugin_takes_the_workspace_roots_copy_when_the_member_declares_none() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mount_rx_legacy_plugin(&mock).await;
    mount_rx_modern_plugin(&mock).await;
    for (label, args) in [
        (
            "member resolves on its own",
            &["--recursive", "--force"][..],
        ),
        ("workspace-wide resolution", &["--recursive"][..]),
    ] {
        let project = TempProject::empty(
            r#"{
                "name": "root-provides-a-peer",
                "version": "1.0.0",
                "private": true,
                "workspaces": ["packages/*"],
                "dependencies": { "rx": "1.0.0" }
            }"#,
        );
        project.write_file(
            "packages/m/package.json",
            r#"{ "name": "m", "version": "1.0.0", "dependencies": { "rx-legacy-plugin": "1.0.0", "rx-modern-plugin": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/c/package.json",
            r#"{ "name": "c", "version": "1.0.0", "dependencies": { "rx": "1.0.0" } }"#,
        );

        let output = lpm_with_registry(&project, &mock.url())
            .args(INSTALL_ARGS)
            .args(args)
            .output()
            .expect("failed to run lpm install --recursive");
        let text = output_text(&output);
        assert!(output.status.success(), "{label}\n{text}");
        assert_eq!(
            peer_version_seen_by(&project, "packages/m", "rx-legacy-plugin", "rx"),
            "1.0.0",
            "{label}: the legacy plugin gets the root's rx, as the member declares none"
        );
        assert!(
            !text.contains("peer dep: rx-legacy-plugin") && !text.contains("peer rx pinned to"),
            "{label}: no issue reported for the satisfied legacy plugin\n{text}"
        );
    }
}

#[tokio::test]
async fn a_members_plugin_takes_its_own_peer_rather_than_a_workspace_dependencys() {
    let mock = MockRegistry::start().await;
    mount_versioned_peer_pair(&mock).await;
    mount_rx_modern_plugin(&mock).await;
    for (label, dir, args) in [
        ("member only", "packages/a", &[][..]),
        ("recursive", "", &["--recursive"][..]),
    ] {
        let project = TempProject::empty(
            r#"{
                "name": "sibling-declares-the-peer",
                "version": "1.0.0",
                "private": true,
                "workspaces": ["packages/*"]
            }"#,
        );
        project.write_file(
            "packages/a/package.json",
            r#"{ "name": "a", "version": "1.0.0", "dependencies": { "b": "workspace:*", "rx-modern-plugin": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/b/package.json",
            r#"{ "name": "b", "version": "1.0.0", "dependencies": { "rx": "1.0.0" } }"#,
        );

        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join(dir))
            .args(INSTALL_ARGS)
            .args(args)
            .output()
            .expect("failed to run lpm install");
        let text = output_text(&output);
        assert!(output.status.success(), "{label}\n{text}");
        assert_eq!(
            peer_version_seen_by(&project, "packages/a", "rx-modern-plugin", "rx"),
            "2.0.0",
            "{label}: member b's rx is b's own, not a declaration of member a's"
        );
        let root_rx = || {
            let manifest: serde_json::Value =
                serde_json::from_str(&project.read_file("packages/a/node_modules/rx/package.json"))
                    .expect("parse member a's rx manifest");
            manifest["version"].as_str().unwrap_or_default().to_string()
        };
        assert_eq!(
            (
                root_rx(),
                peer_version_seen_by(&project, "packages/a", "b", "rx")
            ),
            ("2.0.0".to_string(), "1.0.0".to_string()),
            "{label}: member a's root holds the plugin's automatic peer, member b keeps its own"
        );

        let _ = std::fs::remove_dir_all(project.path().join("packages/a/node_modules"));
        let output = lpm_with_registry(&project, &mock.url())
            .current_dir(project.path().join(dir))
            .args(INSTALL_ARGS)
            .args(args)
            .arg("--frozen-lockfile")
            .output()
            .expect("failed to run lpm install");
        assert!(
            output.status.success(),
            "{label} frozen\n{}",
            output_text(&output)
        );
        assert_eq!(root_rx(), "2.0.0", "{label}: frozen replay");
    }
}
