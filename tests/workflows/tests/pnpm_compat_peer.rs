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
    assert_install_hash_linker(project.path(), "linked");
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
    assert_install_hash_linker(project.path(), "linked");
}

#[tokio::test]
async fn peer_conflict_may_isolate_a_v1_install_that_asked_for_hoisting() {
    let mock = MockRegistry::start().await;
    mount_conflicting_peer_graph(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","dependencies":{"peer-consumer-a":"^1.0.0","peer-consumer-b":"^1.0.0"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--no-strict-hoist")
        .env("LPM_STORE_VERSION", "v1")
        .output()
        .expect("failed to run lpm install");
    assert!(output.status.success(), "{}", output_text(&output));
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
    assert_install_hash_linker(project.path(), "linked");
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

#[tokio::test]
async fn project_own_required_peer_dependencies_auto_install_and_respect_optional_meta_and_opt_out()
{
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-react",
            "version": "18.3.1",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = '18.3.1';\n".as_slice())],
    )
    .await;

    // 1. Project with ONLY peerDependencies (no dependencies/devDependencies) auto-installs required peer.
    let project = TempProject::empty(
        r#"{
            "name": "my-lib",
            "version": "1.0.0",
            "peerDependencies": {
                "peer-react": "^18.0.0"
            }
        }"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("run lpm install on peer-only project");
    assert!(
        out.status.success(),
        "peer-only install must succeed\n{}",
        output_text(&out)
    );
    assert!(
        project
            .path()
            .join("node_modules/peer-react/package.json")
            .is_file(),
        "own required peer must be auto-installed into node_modules"
    );

    // `lpm ci` must reproduce node_modules/peer-react from the lockfile.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let ci = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run lpm ci on peer-only project");
    assert!(
        ci.status.success(),
        "lpm ci must replay own required peer\n{}",
        output_text(&ci)
    );
    assert!(
        project
            .path()
            .join("node_modules/peer-react/package.json")
            .is_file(),
        "lpm ci must keep own required peer linked"
    );

    // 1b. `--omit=optional` (both `lpm install` and `lpm ci`) must retain own required peers.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let omit_opt_install = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--omit", "optional"])
        .output()
        .expect("run install --omit=optional");
    assert!(
        omit_opt_install.status.success(),
        "{}",
        output_text(&omit_opt_install)
    );
    assert!(
        project
            .path()
            .join("node_modules/peer-react/package.json")
            .is_file(),
        "lpm install --omit=optional must keep own required peer linked"
    );
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let omit_opt_ci = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--omit",
            "optional",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run ci --omit=optional");
    assert!(
        omit_opt_ci.status.success(),
        "{}",
        output_text(&omit_opt_ci)
    );
    assert!(
        project
            .path()
            .join("node_modules/peer-react/package.json")
            .is_file(),
        "lpm ci --omit=optional must keep own required peer linked"
    );

    // 2. Flipping peerDependenciesMeta.peer-react.optional = true must fail --frozen-lockfile and uninstall on fresh install.
    project.write_file(
        "package.json",
        r#"{
            "name": "my-lib",
            "version": "1.0.0",
            "peerDependencies": {
                "peer-react": "^18.0.0"
            },
            "peerDependenciesMeta": {
                "peer-react": { "optional": true }
            }
        }"#,
    );
    let frozen = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--frozen-lockfile")
        .output()
        .expect("run frozen install after optional meta flip");
    assert!(
        !frozen.status.success(),
        "flipping peerDependenciesMeta.optional must fail --frozen-lockfile\n{}",
        output_text(&frozen)
    );

    let after_opt = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("run install after marking own peer optional");
    assert!(after_opt.status.success(), "{}", output_text(&after_opt));
    assert!(
        !project.path().join("node_modules/peer-react").exists(),
        "optional own peer must not be auto-installed"
    );

    // 3. With autoInstallPeers: false, missing own required peer is NOT installed, reported in JSON, and fails --strict-peer-dependencies.
    let opt_out = TempProject::empty(
        r#"{
            "name": "my-strict-lib",
            "version": "1.0.0",
            "peerDependencies": {
                "peer-react": "^18.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );
    let opt_out_json = lpm_with_registry(&opt_out, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--json")
        .output()
        .expect("run install with autoInstallPeers=false");
    assert!(
        opt_out_json.status.success(),
        "warn-only install with autoInstallPeers=false must succeed\n{}",
        output_text(&opt_out_json)
    );
    assert!(
        !opt_out.path().join("node_modules/peer-react").exists(),
        "autoInstallPeers=false must not install own required peer"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&opt_out_json.stdout).expect("parse json output");
    assert_eq!(
        parsed["peer_issues"]["missing_count"],
        serde_json::json!(1),
        "missing own required peer must be reported in peer_issues: {parsed}"
    );
    assert_eq!(parsed["peer_issues"]["missing"][0]["peer"], "peer-react");

    let strict = lpm_with_registry(&opt_out, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--strict-peer-dependencies", "--force"])
        .output()
        .expect("run strict peer check with autoInstallPeers=false");
    assert!(
        !strict.status.success(),
        "strict-peer-dependencies must fail when own required peer is missing\n{}",
        output_text(&strict)
    );
}

#[tokio::test]
async fn workspace_dedupes_runtime_optional_peer_dependents_by_default_and_honors_opt_out() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-react",
            "version": "19.1.0",
            "main": "index.js"
        }),
        &[(
            "index.js",
            b"module.exports = { version: '19.1.0' };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-react-dom",
            "version": "19.1.0",
            "main": "index.js",
            "peerDependencies": { "mini-react": "^19.1.0" }
        }),
        &[(
            "index.js",
            b"module.exports = { react: require('mini-react') };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-router",
            "version": "7.6.2",
            "main": "index.js",
            "peerDependencies": {
                "mini-react": "^19.0.0",
                "mini-react-dom": "^19.0.0"
            },
            "peerDependenciesMeta": {
                "mini-react-dom": { "optional": true }
            }
        }),
        &[(
            "index.js",
            b"module.exports = { token: Symbol('router-context') };\n".as_slice(),
        )],
    )
    .await;

    let make_workspace = |extra_root_npmrc: Option<&str>| {
        let project = TempProject::empty(
            r#"{
                "name": "dedupe-ws",
                "version": "1.0.0",
                "private": true,
                "workspaces": ["packages/*"]
            }"#,
        );
        if let Some(npmrc) = extra_root_npmrc {
            project.write_file(".npmrc", npmrc);
        }
        project.write_file(
            "packages/lib/package.json",
            r#"{
                "name": "lib",
                "version": "1.0.0",
                "main": "index.js",
                "peerDependencies": {
                    "mini-react": "*",
                    "mini-router": "^7.0.0"
                },
                "devDependencies": {
                    "mini-react": "19.1.0",
                    "mini-router": "7.6.2"
                }
            }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('mini-router');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {
                    "lib": "workspace:*",
                    "mini-react": "19.1.0",
                    "mini-react-dom": "19.1.0",
                    "mini-router": "7.6.2"
                }
            }"#,
        );
        project.write_file(
            "packages/app/check.js",
            "const a = require('mini-router'); const b = require('lib'); console.log(a === b ? 'SAME' : 'SPLIT');\n",
        );
        project
    };

    // 1. Default (`dedupePeerDependents = true`): app and lib share ONE mini-router instance.
    let ws = make_workspace(None);
    let out = lpm_with_registry(&ws, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--recursive")
        .output()
        .expect("run recursive install");
    assert!(out.status.success(), "{}", output_text(&out));

    let router_copies: Vec<String> = std::fs::read_dir(ws.path().join("node_modules/.lpm"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("mini-router@7.6.2+"))
        .collect();
    assert_eq!(
        router_copies.len(),
        1,
        "default dedupePeerDependents must unify mini-router into 1 virtual store entry, got: {router_copies:?}"
    );
    let check_out = std::process::Command::new("node")
        .current_dir(ws.path().join("packages/app"))
        .arg("check.js")
        .output()
        .expect("run node check");
    assert_eq!(
        String::from_utf8_lossy(&check_out.stdout).trim(),
        "SAME",
        "app and lib must load the exact same mini-router module instance"
    );
    assert!(
        !ws.path()
            .join("packages/lib/node_modules/mini-react-dom")
            .exists(),
        "borrowed optional peer must not leak into lib's top-level node_modules"
    );

    // `lpm ci` must preserve the single unified copy deterministically.
    std::fs::remove_dir_all(ws.path().join("node_modules")).unwrap();
    let _ = std::fs::remove_dir_all(ws.path().join("packages/app/node_modules"));
    let _ = std::fs::remove_dir_all(ws.path().join("packages/lib/node_modules"));
    let ci = lpm_with_registry(&ws, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run lpm ci on deduped workspace");
    assert!(ci.status.success(), "{}", output_text(&ci));
    let ci_check = std::process::Command::new("node")
        .current_dir(ws.path().join("packages/app"))
        .arg("check.js")
        .output()
        .expect("run node check after ci");
    assert_eq!(
        String::from_utf8_lossy(&ci_check.stdout).trim(),
        "SAME",
        "lpm ci must keep app and lib on the exact same mini-router instance"
    );

    // 2. `.npmrc` `dedupe-peer-dependents=false` opts out and splits into two instances.
    let ws_opt_out = make_workspace(Some("dedupe-peer-dependents=false\n"));
    let out_opt = lpm_with_registry(&ws_opt_out, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--recursive")
        .output()
        .expect("run recursive install with dedupe-peer-dependents=false");
    assert!(out_opt.status.success(), "{}", output_text(&out_opt));
    let opt_out_copies: Vec<String> =
        std::fs::read_dir(ws_opt_out.path().join("node_modules/.lpm"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("mini-router@7.6.2+"))
            .collect();
    assert_eq!(
        opt_out_copies.len(),
        2,
        "dedupe-peer-dependents=false must keep separate mini-router entries: {opt_out_copies:?}"
    );
}

#[tokio::test]
async fn peer_loads_project_and_ancestor_copy_instead_of_unrelated_newer_version() {
    let mock = MockRegistry::start().await;
    let react_18 = support::mock_registry::make_tarball_with_files(
        "mini-react",
        "18.3.1",
        &[(
            "index.js",
            b"module.exports = { version: '18.3.1', id: Symbol('react-18') };\n".as_slice(),
        )],
    );
    let react_19 = support::mock_registry::make_tarball_with_files(
        "mini-react",
        "19.1.0",
        &[(
            "index.js",
            b"module.exports = { version: '19.1.0', id: Symbol('react-19') };\n".as_slice(),
        )],
    );
    let react_meta = serde_json::json!({
        "name": "mini-react",
        "dist-tags": { "latest": "19.1.0" },
        "versions": {
            "18.3.1": {
                "name": "mini-react",
                "version": "18.3.1",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-react/-/mini-react-18.3.1.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&react_18)
                }
            },
            "19.1.0": {
                "name": "mini-react",
                "version": "19.1.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-react/-/mini-react-19.1.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&react_19)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "mini-react",
        react_meta,
        &[("18.3.1", react_18), ("19.1.0", react_19)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-hooks",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-react": ">=18.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = { react: require('mini-react') };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "unrelated-widget",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "mini-react": "19.1.0" }
        }),
        &[(
            "index.js",
            b"module.exports = { react: require('mini-react') };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "legacy-bundle",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "mini-react": "18.3.1",
                "mini-hooks": "1.0.0"
            }
        }),
        &[(
            "index.js",
            b"module.exports = { ownReact: require('mini-react'), hooksReact: require('mini-hooks').react };\n".as_slice(),
        )],
    )
    .await;

    // Case A: project declares mini-react@18.3.1; unrelated-widget brings 19.1.0.
    // mini-hooks must bind project's 18.3.1 (exact same instance), not unrelated 19.1.0.
    let project_a = TempProject::empty(
        r#"{
            "name": "app-with-react-18",
            "version": "1.0.0",
            "dependencies": {
                "mini-react": "18.3.1",
                "mini-hooks": "1.0.0",
                "unrelated-widget": "1.0.0"
            }
        }"#,
    );
    project_a.write_file(
        "check.js",
        r#"
        const rootReact = require('mini-react');
        const hooks = require('mini-hooks');
        const widget = require('unrelated-widget');
        if (hooks.react !== rootReact || hooks.react.version !== '18.3.1') {
          console.error('WRONG_HOOKS_REACT', hooks.react.version);
          process.exit(1);
        }
        if (widget.react.version !== '19.1.0') {
          console.error('WRONG_WIDGET_REACT', widget.react.version);
          process.exit(1);
        }
        console.log('OK_A');
        "#,
    );
    let out_a = lpm_with_registry(&project_a, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install project A");
    assert!(out_a.status.success(), "{}", output_text(&out_a));
    let node_a = std::process::Command::new("node")
        .current_dir(project_a.path())
        .arg("check.js")
        .output()
        .expect("run node check A");
    assert!(
        node_a.status.success() && String::from_utf8_lossy(&node_a.stdout).trim() == "OK_A",
        "project A check failed:\n{}",
        output_text(&node_a)
    );

    // `lpm ci` must replay the exact same binding.
    std::fs::remove_dir_all(project_a.path().join("node_modules")).unwrap();
    let ci_a = lpm_with_registry(&project_a, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("lpm ci project A");
    assert!(ci_a.status.success(), "{}", output_text(&ci_a));
    let node_a_ci = std::process::Command::new("node")
        .current_dir(project_a.path())
        .arg("check.js")
        .output()
        .expect("run node check A after ci");
    assert!(
        node_a_ci.status.success() && String::from_utf8_lossy(&node_a_ci.stdout).trim() == "OK_A",
        "project A ci check failed:\n{}",
        output_text(&node_a_ci)
    );

    // Case B: project declares mini-react@19.1.0 + mini-hooks + legacy-bundle (which carries
    // mini-react@18.3.1 + mini-hooks). Context splitting must give project's mini-hooks 19.1.0
    // and legacy-bundle's mini-hooks 18.3.1.
    let project_b = TempProject::empty(
        r#"{
            "name": "app-with-split-contexts",
            "version": "1.0.0",
            "dependencies": {
                "mini-react": "19.1.0",
                "mini-hooks": "1.0.0",
                "legacy-bundle": "1.0.0"
            }
        }"#,
    );
    project_b.write_file(
        "check.js",
        r#"
        const rootReact = require('mini-react');
        const rootHooks = require('mini-hooks');
        const bundle = require('legacy-bundle');
        if (rootHooks.react !== rootReact || rootHooks.react.version !== '19.1.0') {
          console.error('WRONG_ROOT_HOOKS', rootHooks.react.version);
          process.exit(1);
        }
        if (bundle.hooksReact !== bundle.ownReact || bundle.hooksReact.version !== '18.3.1') {
          console.error('WRONG_BUNDLE_HOOKS', bundle.hooksReact.version);
          process.exit(1);
        }
        console.log('OK_B');
        "#,
    );
    let out_b = lpm_with_registry(&project_b, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install project B");
    assert!(out_b.status.success(), "{}", output_text(&out_b));
    let node_b = std::process::Command::new("node")
        .current_dir(project_b.path())
        .arg("check.js")
        .output()
        .expect("run node check B");
    assert!(
        node_b.status.success() && String::from_utf8_lossy(&node_b.stdout).trim() == "OK_B",
        "project B split-context check failed:\n{}",
        output_text(&node_b)
    );
}

#[tokio::test]
async fn deferred_optional_peer_installed_via_peer_subdep_binds_and_loads_at_runtime() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-jest-util",
            "version": "29.7.0",
            "main": "index.js"
        }),
        &[(
            "index.js",
            b"module.exports = { ok: true, version: '29.7.0' };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-jest",
            "version": "29.7.0",
            "main": "index.js",
            "dependencies": { "mini-jest-util": "^29.7.0" }
        }),
        &[(
            "index.js",
            b"module.exports = { util: require('mini-jest-util') };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-ts-jest",
            "version": "29.2.0",
            "main": "index.js",
            "peerDependencies": {
                "mini-jest": "^29.0.0",
                "mini-jest-util": "^29.0.0"
            },
            "peerDependenciesMeta": {
                "mini-jest-util": { "optional": true }
            }
        }),
        &[(
            "index.js",
            b"module.exports = { jest: require('mini-jest'), util: require('mini-jest-util') };\n"
                .as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ts-jest-app",
            "version": "1.0.0",
            "devDependencies": {
                "mini-ts-jest": "29.2.0"
            }
        }"#,
    );
    project.write_file(
        "check.js",
        r#"
        const tsJest = require('mini-ts-jest');
        if (!tsJest.util || tsJest.util.version !== '29.7.0') {
          console.error('MISSING_UTIL');
          process.exit(1);
        }
        console.log('OK_UTIL');
        "#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install ts-jest project");
    assert!(out.status.success(), "{}", output_text(&out));
    let check = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("check.js")
        .output()
        .expect("run node check");
    assert!(
        check.status.success() && String::from_utf8_lossy(&check.stdout).trim() == "OK_UTIL",
        "deferred optional peer must bind and load cleanly:\n{}",
        output_text(&check)
    );

    // `lpm ci` must replay identically.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let ci = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run lpm ci");
    assert!(ci.status.success(), "{}", output_text(&ci));
    let ci_check = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("check.js")
        .output()
        .expect("run node check after ci");
    assert!(
        ci_check.status.success() && String::from_utf8_lossy(&ci_check.stdout).trim() == "OK_UTIL",
        "lpm ci must preserve deferred optional peer binding:\n{}",
        output_text(&ci_check)
    );
}

#[tokio::test]
async fn aliased_optional_peer_outside_range_remains_unbound() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-ts",
            "version": "5.9.3",
            "main": "index.js"
        }),
        &[(
            "index.js",
            b"module.exports = { version: '5.9.3' };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-estree",
            "version": "8.0.0",
            "main": "index.js",
            "peerDependencies": {
                "mini-ts": ">=4.8.4 <6.0.0",
                "@mini-ts/native": "npm:mini-ts@>=7.1.2 <7.2.0"
            },
            "peerDependenciesMeta": {
                "@mini-ts/native": { "optional": true }
            }
        }),
        &[(
            "index.js",
            b"let hasNative = false; try { require('@mini-ts/native'); hasNative = true; } catch {} module.exports = { ts: require('mini-ts').version, hasNative };\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "estree-app",
            "version": "1.0.0",
            "dependencies": {
                "mini-ts": "5.9.3",
                "mini-estree": "8.0.0"
            }
        }"#,
    );
    project.write_file(
        "check.js",
        r#"
        const estree = require('mini-estree');
        if (estree.ts !== '5.9.3' || estree.hasNative !== false) {
          console.error('UNEXPECTED', estree);
          process.exit(1);
        }
        console.log('OK_ESTREE');
        "#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install estree app");
    assert!(out.status.success(), "{}", output_text(&out));
    let check = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("check.js")
        .output()
        .expect("run node check");
    assert!(
        check.status.success() && String::from_utf8_lossy(&check.stdout).trim() == "OK_ESTREE",
        "aliased optional peer outside range must stay unbound:\n{}",
        output_text(&check)
    );
    let lock = project.read_file("lpm.lock");
    assert!(
        !lock.contains("@mini-ts/native"),
        "out-of-range aliased optional peer must not be written into lpm.lock:\n{lock}"
    );
}

#[tokio::test]
async fn conflicting_auto_installed_peer_majors_reuse_singleton_and_fail_strict_peers() {
    let mock = MockRegistry::start().await;
    let core_1 = support::mock_registry::make_tarball_with_files(
        "mini-core",
        "1.5.0",
        &[(
            "index.js",
            b"module.exports = { version: '1.5.0' };\n".as_slice(),
        )],
    );
    let core_2 = support::mock_registry::make_tarball_with_files(
        "mini-core",
        "2.3.0",
        &[(
            "index.js",
            b"module.exports = { version: '2.3.0' };\n".as_slice(),
        )],
    );
    let core_meta = serde_json::json!({
        "name": "mini-core",
        "dist-tags": { "latest": "2.3.0" },
        "versions": {
            "1.5.0": {
                "name": "mini-core",
                "version": "1.5.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-core/-/mini-core-1.5.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&core_1)
                }
            },
            "2.3.0": {
                "name": "mini-core",
                "version": "2.3.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-core/-/mini-core-2.3.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&core_2)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "mini-core",
        core_meta,
        &[("1.5.0", core_1), ("2.3.0", core_2)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-v1",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-core": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('mini-core');\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-v2",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-core": "^2.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('mini-core');\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "conflict-peer-app",
            "version": "1.0.0",
            "dependencies": {
                "consumer-v1": "1.0.0",
                "consumer-v2": "1.0.0"
            }
        }"#,
    );

    let warn_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .arg("--json")
        .output()
        .expect("install with conflicting auto-installed peers");
    assert!(warn_out.status.success(), "{}", output_text(&warn_out));
    let parsed: serde_json::Value =
        serde_json::from_slice(&warn_out.stdout).expect("parse install json");
    assert_eq!(
        parsed["peer_issues"]["conflicts_count"],
        serde_json::json!(1),
        "conflicting auto-installed peer majors must report a peer conflict: {parsed}"
    );
    let lock = project.read_file("lpm.lock");
    let core_entry_count = lock
        .lines()
        .filter(|line| *line == "name = \"mini-core\"")
        .count();
    assert_eq!(
        core_entry_count, 1,
        "conflicting auto-installed peer majors must synthesize a single mini-core instance:\n{lock}"
    );

    let strict = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--strict-peer-dependencies", "--force"])
        .output()
        .expect("strict install on conflicting auto-installed peers");
    assert!(
        !strict.status.success(),
        "strict-peer-dependencies must fail on conflicting auto-installed peer majors:\n{}",
        output_text(&strict)
    );
}

#[tokio::test]
async fn file_folder_required_peer_auto_installs_without_leaking_direct_root_and_matches_ci() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-react",
            "version": "18.3.1",
            "main": "index.js"
        }),
        &[(
            "index.js",
            b"module.exports = { version: '18.3.1' };\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "host-app",
            "version": "1.0.0",
            "dependencies": {
                "local-plugin": "file:./local-plugin"
            }
        }"#,
    );
    project.write_file(
        "local-plugin/package.json",
        r#"{
            "name": "local-plugin",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": {
                "mini-react": "^18.0.0"
            }
        }"#,
    );
    project.write_file(
        "local-plugin/index.js",
        "module.exports = { react: require('mini-react') };\n",
    );
    project.write_file(
        "check.js",
        r#"
        const plugin = require('local-plugin');
        if (plugin.react.version !== '18.3.1') process.exit(1);
        console.log('OK_FILE_PEER');
        "#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install host-app with local file: plugin peer");
    assert!(out.status.success(), "{}", output_text(&out));
    let lock = project.read_file("lpm.lock");
    assert!(
        lock.contains("ambient-peer-installs = [\"mini-react\"]"),
        "file: folder peer must be recorded in ambient-peer-installs:\n{lock}"
    );
    assert!(
        lock.contains("scoped-peers = true"),
        "lockfile with peer/directory state must record scoped-peers = true:\n{lock}"
    );
    let check = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("check.js")
        .output()
        .expect("run check.js");
    assert!(
        check.status.success() && String::from_utf8_lossy(&check.stdout).trim() == "OK_FILE_PEER",
        "{}",
        output_text(&check)
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let ci = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run lpm ci");
    assert!(ci.status.success(), "{}", output_text(&ci));
    let ci_check = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("check.js")
        .output()
        .expect("run check.js after ci");
    assert!(
        ci_check.status.success()
            && String::from_utf8_lossy(&ci_check.stdout).trim() == "OK_FILE_PEER",
        "{}",
        output_text(&ci_check)
    );
}

#[tokio::test]
async fn legacy_lockfile_without_scoped_peers_marker_refreshes_on_install_and_replays_on_ci() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-react",
            "version": "18.3.1",
            "main": "index.js"
        }),
        &[(
            "index.js",
            b"module.exports = { version: '18.3.1' };\n".as_slice(),
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-hooks",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-react": "^18.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = { react: require('mini-react') };\n".as_slice(),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "legacy-lock-app",
            "version": "1.0.0",
            "dependencies": {
                "mini-react": "18.3.1",
                "mini-hooks": "1.0.0"
            }
        }"#,
    );
    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("initial install");
    assert!(first.status.success(), "{}", output_text(&first));
    let original_lock = project.read_file("lpm.lock");
    assert!(
        original_lock.contains("scoped-peers = true"),
        "fresh lockfile with peers must write scoped-peers = true:\n{original_lock}"
    );

    // Strip `scoped-peers = true` to simulate a pre-change v17 lockfile.
    let legacy_lock = original_lock.replace("scoped-peers = true\n", "");
    assert!(!legacy_lock.contains("scoped-peers"));
    project.write_file("lpm.lock", &legacy_lock);
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let _ = std::fs::remove_dir_all(project.path().join(".lpm"));

    // `lpm ci` must still replay cleanly (without failing CI) and emit a refresh notice.
    let ci = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("ci on legacy v17 lockfile");
    assert!(ci.status.success(), "{}", output_text(&ci));
    assert!(
        output_text(&ci).contains("scoped peer resolution"),
        "lpm ci should emit notice for legacy v17 lockfile:\n{}",
        output_text(&ci)
    );

    // Writable `lpm install` must refresh the lockfile once and restore `scoped-peers = true`.
    let refreshed = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("writable install on legacy v17 lockfile");
    assert!(refreshed.status.success(), "{}", output_text(&refreshed));
    let refreshed_lock = project.read_file("lpm.lock");
    assert!(
        refreshed_lock.contains("scoped-peers = true"),
        "writable install must refresh legacy lockfile to scoped-peers = true:\n{refreshed_lock}"
    );
}
