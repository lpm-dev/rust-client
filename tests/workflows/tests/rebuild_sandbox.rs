#![cfg(unix)]

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry, write_signed_unlock, write_signed_unlock_for};

const DEP_VERSION: &str = "1.0.0";

struct MountedVersionSpec<'a> {
    version: &'a str,
    tarball: Vec<u8>,
    deps: serde_json::Value,
    opt_deps: serde_json::Value,
}

async fn mount_packages_with_specs(
    mock: &MockRegistry,
    pkgs: &[(&str, &str, Vec<u8>, serde_json::Value, serde_json::Value)],
) {
    let mut by_name: std::collections::BTreeMap<&str, Vec<MountedVersionSpec<'_>>> =
        std::collections::BTreeMap::new();
    for (name, ver, tarball, deps, opt_deps) in pkgs {
        by_name.entry(*name).or_default().push(MountedVersionSpec {
            version: ver,
            tarball: tarball.clone(),
            deps: deps.clone(),
            opt_deps: opt_deps.clone(),
        });
    }
    let mut per_package = Vec::with_capacity(by_name.len());
    for (name, entries) in by_name {
        let mut versions = serde_json::Map::new();
        let mut time = serde_json::Map::new();
        let mut tarballs = Vec::with_capacity(entries.len());
        let mut latest = "";
        for spec in &entries {
            let ver = spec.version;
            latest = ver;
            let tarball_url = format!("{}/tarballs/{name}/-/{name}-{ver}.tgz", mock.url());
            let integrity = support::mock_registry::compute_integrity(&spec.tarball);
            versions.insert(
                ver.to_string(),
                serde_json::json!({
                    "name": name,
                    "version": ver,
                    "dist": {
                        "tarball": tarball_url,
                        "integrity": integrity,
                    },
                    "dependencies": spec.deps,
                    "optionalDependencies": spec.opt_deps,
                }),
            );
            time.insert(
                ver.to_string(),
                serde_json::Value::String("2024-01-01T00:00:00.000Z".to_string()),
            );
            tarballs.push((ver, spec.tarball.clone()));
        }
        let metadata = serde_json::json!({
            "name": name,
            "dist-tags": { "latest": latest },
            "versions": serde_json::Value::Object(versions),
            "time": serde_json::Value::Object(time),
        });
        per_package.push((name, metadata, tarballs));
    }
    let batch: Vec<serde_json::Value> = per_package
        .iter()
        .map(|(_, metadata, _)| metadata.clone())
        .collect();
    mock.with_batch_metadata(batch).await;
    for (name, metadata, tarballs) in per_package {
        mock.with_package_metadata_and_tarballs(name, metadata, &tarballs)
            .await;
    }
}

async fn mount_packages(mock: &MockRegistry, pkgs: &[(&str, Vec<u8>)]) {
    let specs: Vec<_> = pkgs
        .iter()
        .map(|(name, tarball)| {
            (
                *name,
                DEP_VERSION,
                tarball.clone(),
                serde_json::json!({}),
                serde_json::json!({}),
            )
        })
        .collect();
    mount_packages_with_specs(mock, &specs).await;
}

fn approve_package(project: &TempProject, mock: &MockRegistry, pkg_name: &str) {
    write_signed_unlock_for(project, project.path(), &["trust-bulk-approve"]);
    let approve = lpm_with_registry(project, &mock.url())
        .args(["approve-scripts", pkg_name])
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "approve-scripts {pkg_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&approve.stdout),
        String::from_utf8_lossy(&approve.stderr)
    );
}

#[tokio::test]
async fn approved_script_can_run_npm_and_npx_without_loading_host_configuration() {
    if std::process::Command::new("npm")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }

    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "nested-npm-probe",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node probe.cjs",
                "hello": "node -e \"console.log('NESTED_HELLO_OK')\""
            }
        }),
        &[(
            "probe.cjs",
            br#"
const fs = require('fs');
const { execSync } = require('child_process');
const npmVersion = execSync('npm --version', { encoding: 'utf8' }).trim();
const runOut = execSync('npm run hello', { encoding: 'utf8' });
const npxVersion = execSync('npx --version', { encoding: 'utf8' }).trim();
const registry = execSync('npm config get registry', { encoding: 'utf8' }).trim();
fs.writeFileSync('probe-result.json', JSON.stringify({
    npmVersion,
    hasHello: runOut.includes('NESTED_HELLO_OK'),
    npxVersion,
    registry,
    userconfig: process.env.NPM_CONFIG_USERCONFIG,
    globalconfig: process.env.NPM_CONFIG_GLOBALCONFIG,
    ignoreScripts: process.env.npm_config_ignore_scripts,
    pnpmIgnoreScripts: process.env.pnpm_config_ignore_scripts,
    yarnEnableScripts: process.env.YARN_ENABLE_SCRIPTS,
}));
"#,
        )],
    );
    mount_packages(&mock, &[("nested-npm-probe", tarball)]).await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "nested-npm-app",
            "version": "1.0.0",
            "dependencies": {
                "nested-npm-probe": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    approve_package(&project, &mock, "nested-npm-probe");
    std::fs::write(
        project.home().join(".npmrc"),
        "registry=https://host-leak.invalid/\n",
    )
    .unwrap();
    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["rebuild"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );

    let result_path = project
        .path()
        .join("node_modules/nested-npm-probe/probe-result.json");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&result_path).unwrap()).unwrap();
    assert!(
        !parsed["npmVersion"].as_str().unwrap_or("").is_empty(),
        "npm --version should succeed inside sandbox: {parsed}"
    );
    assert_eq!(parsed["hasHello"], true);
    assert!(
        !parsed["npxVersion"].as_str().unwrap_or("").is_empty(),
        "npx --version should succeed inside sandbox: {parsed}"
    );
    assert_ne!(
        parsed["registry"].as_str(),
        Some("https://host-leak.invalid/"),
        "host ~/.npmrc must not leak into nested npm"
    );
    assert_ne!(
        parsed["userconfig"], parsed["globalconfig"],
        "NPM_CONFIG_USERCONFIG and NPM_CONFIG_GLOBALCONFIG must be distinct files"
    );
    assert_eq!(parsed["ignoreScripts"], "true");
    assert_eq!(parsed["pnpmIgnoreScripts"], "true");
    assert_eq!(parsed["yarnEnableScripts"], "false");
}

#[tokio::test]
async fn standalone_rebuild_links_a_newly_generated_executable_and_preserves_other_commands() {
    let mock = MockRegistry::start().await;
    let existing_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "existing-cli",
            "version": DEP_VERSION,
            "bin": {
                "existing-cmd": "./bin/existing.js"
            }
        }),
        &[(
            "bin/existing.js",
            b"#!/usr/bin/env node\nconsole.log('EXISTING_CMD_OK');\n",
        )],
    );
    let late_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "late-cli",
            "version": DEP_VERSION,
            "bin": {
                "late-cmd": "./bin/late.js"
            },
            "scripts": {
                "postinstall": "node make-bin.cjs"
            }
        }),
        &[(
            "make-bin.cjs",
            br#"
const fs = require('fs');
fs.mkdirSync('bin', { recursive: true });
fs.writeFileSync('bin/late.js', '#!/usr/bin/env node\nconsole.log("LATE_CMD_OK");\n');
fs.chmodSync('bin/late.js', 0o755);
"#,
        )],
    );
    mount_packages(
        &mock,
        &[
            ("existing-cli", existing_tarball),
            ("late-cli", late_tarball),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "late-bin-app",
            "version": "1.0.0",
            "dependencies": {
                "existing-cli": DEP_VERSION,
                "late-cli": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules/.bin/existing-cmd")
            .exists(),
        "existing command should be linked at install time"
    );
    assert!(
        !project.path().join("node_modules/.bin/late-cmd").exists(),
        "placeholder bin must stay unlinked before postinstall generates the executable"
    );

    approve_package(&project, &mock, "late-cli");
    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "late-cli"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );

    assert!(
        project.path().join("node_modules/.bin/late-cmd").exists(),
        "standalone rebuild must link the newly generated executable"
    );
    assert!(
        project
            .path()
            .join("node_modules/.bin/existing-cmd")
            .exists(),
        "rebuilding one dependency must preserve other installed commands"
    );

    let late_exec = lpm_with_registry(&project, &mock.url())
        .args(["exec", "late-cmd"])
        .output()
        .unwrap();
    assert!(
        late_exec.status.success(),
        "lpm exec late-cmd failed: {}",
        String::from_utf8_lossy(&late_exec.stderr)
    );
    assert!(String::from_utf8_lossy(&late_exec.stdout).contains("LATE_CMD_OK"));

    let existing_exec = lpm_with_registry(&project, &mock.url())
        .args(["exec", "existing-cmd"])
        .output()
        .unwrap();
    assert!(existing_exec.status.success());
    assert!(String::from_utf8_lossy(&existing_exec.stdout).contains("EXISTING_CMD_OK"));
}

#[tokio::test]
async fn ci_omits_an_exclusively_optional_dependency_whose_postinstall_fails() {
    let mock = MockRegistry::start().await;
    let failing_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "failing-opt-dep",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(3)\""
            }
        }),
        &[("index.js", b"module.exports = 'optional';\n")],
    );
    let healthy_req = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "healthy-req-dep",
            "version": DEP_VERSION
        }),
        &[("index.js", b"module.exports = 'required';\n")],
    );
    mount_packages(
        &mock,
        &[
            ("failing-opt-dep", failing_opt),
            ("healthy-req-dep", healthy_req),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "optional-failure-app",
            "version": "1.0.0",
            "dependencies": {
                "healthy-req-dep": DEP_VERSION
            },
            "optionalDependencies": {
                "failing-opt-dep": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "lpm ci must succeed when an exclusively optional dependency fails postinstall:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
    assert!(
        project.path().join("node_modules/healthy-req-dep").exists(),
        "required dependency must stay installed"
    );
    assert!(
        !project.path().join("node_modules/failing-opt-dep").exists(),
        "failed optional dependency must be cleanly removed from node_modules"
    );
}

#[tokio::test]
async fn failed_build_is_fatal_when_a_required_consumer_shares_the_instance() {
    let mock = MockRegistry::start().await;
    let shared_failing = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "shared-fail-dep",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(3)\""
            }
        }),
        &[("index.js", b"module.exports = 'shared';\n")],
    );
    let required_consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "required-consumer",
            "version": DEP_VERSION,
            "dependencies": {
                "shared-fail-dep": DEP_VERSION
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('shared-fail-dep');\n",
        )],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "shared-fail-dep",
                DEP_VERSION,
                shared_failing,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "required-consumer",
                DEP_VERSION,
                required_consumer,
                serde_json::json!({ "shared-fail-dep": DEP_VERSION }),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "shared-required-failure-app",
            "version": "1.0.0",
            "dependencies": {
                "required-consumer": DEP_VERSION
            },
            "optionalDependencies": {
                "shared-fail-dep": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        !ci.status.success(),
        "build failure must remain fatal when a required consumer shares the optional instance"
    );
}

#[tokio::test]
async fn ci_omits_a_transitive_optional_dependency_and_surfaces_warning_in_json() {
    let mock = MockRegistry::start().await;
    let failing_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "transitive-opt-dep",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(4)\""
            }
        }),
        &[("index.js", b"module.exports = 'opt';\n")],
    );
    let consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-consumer",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "transitive-opt-dep": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'consumer-ok';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "transitive-opt-dep",
                DEP_VERSION,
                failing_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "opt-consumer",
                DEP_VERSION,
                consumer,
                serde_json::json!({}),
                serde_json::json!({ "transitive-opt-dep": DEP_VERSION }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "transitive-optional-app",
            "version": "1.0.0",
            "dependencies": {
                "opt-consumer": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow", "--json"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "lpm ci must prune incoming edges and succeed when a transitive optional dep fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&ci.stdout).unwrap();
    assert_eq!(report["success"], true);
    assert_eq!(
        report["count"], 1,
        "failed transitive optional dep must be excluded from installed count: {report}"
    );
    let names: Vec<&str> = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(names, vec!["opt-consumer"]);
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("transitive-opt-dep"))),
        "warnings[] must report the skipped optional dependency: {report}"
    );
    assert!(
        report["warning_details"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "optional_dependency_build_failed"
                && w["package"] == "transitive-opt-dep"),
        "warning_details[] must include structured optional_dependency_build_failed: {report}"
    );
    assert!(project.path().join("node_modules/opt-consumer").exists());
}

#[tokio::test]
async fn ci_preserves_required_package_when_aliased_optional_same_name_fails() {
    let mock = MockRegistry::start().await;
    let failing_v1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "same-name-pkg",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"process.exit(5)\""
            }
        }),
        &[("index.js", b"module.exports = 'v1-optional';\n")],
    );
    let healthy_v2 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "same-name-pkg",
            "version": "2.0.0"
        }),
        &[("index.js", b"module.exports = 'v2-required';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "same-name-pkg",
                "1.0.0",
                failing_v1,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "same-name-pkg",
                "2.0.0",
                healthy_v2,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "alias-optional-app",
            "version": "1.0.0",
            "dependencies": {
                "same-name-pkg": "2.0.0"
            },
            "optionalDependencies": {
                "opt-alias": "npm:same-name-pkg@1.0.0"
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "ci failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );

    assert!(
        project
            .path()
            .join("node_modules/same-name-pkg/index.js")
            .exists(),
        "required same-name-pkg@2.0.0 must stay intact when aliased optional 1.0.0 fails"
    );
    let kept_content =
        std::fs::read_to_string(project.path().join("node_modules/same-name-pkg/index.js"))
            .unwrap();
    assert!(kept_content.contains("v2-required"));
    assert!(
        !project.path().join("node_modules/opt-alias").exists(),
        "failed aliased optional entry node_modules/opt-alias must be removed"
    );
}

#[tokio::test]
async fn standalone_workspace_rebuild_links_generated_bin_in_every_consuming_member() {
    let mock = MockRegistry::start().await;
    let late_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "ws-late-cli",
            "version": DEP_VERSION,
            "bin": {
                "ws-late-cmd": "./bin/ws-late.js"
            },
            "scripts": {
                "postinstall": "node make-bin.cjs"
            }
        }),
        &[(
            "make-bin.cjs",
            br#"
const fs = require('fs');
fs.mkdirSync('bin', { recursive: true });
fs.writeFileSync('bin/ws-late.js', '#!/usr/bin/env node\nconsole.log("WS_LATE_OK");\n');
fs.chmodSync('bin/ws-late.js', 0o755);
"#,
        )],
    );
    mount_packages(&mock, &[("ws-late-cli", late_tarball)]).await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "ws-late-root",
            "private": true,
            "workspaces": ["packages/*"]
        })
        .to_string(),
    );
    project.write_file(
        "packages/app-a/package.json",
        &serde_json::json!({
            "name": "app-a",
            "version": "1.0.0",
            "dependencies": {
                "ws-late-cli": DEP_VERSION
            }
        })
        .to_string(),
    );
    project.write_file(
        "packages/app-b/package.json",
        &serde_json::json!({
            "name": "app-b",
            "version": "1.0.0",
            "dependencies": {
                "ws-late-cli": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        !project
            .path()
            .join("packages/app-a/node_modules/.bin/ws-late-cmd")
            .exists()
    );
    assert!(
        !project
            .path()
            .join("packages/app-b/node_modules/.bin/ws-late-cmd")
            .exists()
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/app-a"),
        &["scripts-allow"],
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/app-b"),
        &["scripts-allow"],
    );
    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "ws-late-cli"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "workspace rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );

    assert!(
        project
            .path()
            .join("packages/app-a/node_modules/.bin/ws-late-cmd")
            .exists(),
        "member app-a must receive the generated bin shim"
    );
    assert!(
        project
            .path()
            .join("packages/app-b/node_modules/.bin/ws-late-cmd")
            .exists(),
        "member app-b must ALSO receive the generated bin shim even though build was deduplicated"
    );
}

#[tokio::test]
async fn rebuild_json_and_dry_run_surface_skipped_built_and_filtered_env_warnings() {
    let mock = MockRegistry::start().await;
    let approved_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "approved-script-pkg",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('ok.txt', 'done')\""
            }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    );
    let blocked_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "blocked-script-pkg",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('blocked.txt', 'no')\""
            }
        }),
        &[("index.js", b"module.exports = 2;\n")],
    );
    mount_packages(
        &mock,
        &[
            ("approved-script-pkg", approved_tarball),
            ("blocked-script-pkg", blocked_tarball),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "rebuild-json-contract-app",
            "version": "1.0.0",
            "dependencies": {
                "approved-script-pkg": DEP_VERSION,
                "blocked-script-pkg": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(install.status.success());

    approve_package(&project, &mock, "approved-script-pkg");

    let dry_run = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        dry_run.status.success(),
        "dry-run failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&dry_run.stdout),
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["count"], 1);
    assert_eq!(dry_json["skipped_count"], 1);
    assert_eq!(dry_json["skipped"][0]["name"], "blocked-script-pkg");
    assert_eq!(dry_json["skipped"][0]["reason"], "approval_required");

    insta::assert_json_snapshot!(
        "rebuild_dry_run_with_skipped_package",
        dry_json,
        {
            ".skipped[].instance_id" => "[instance_id]",
        }
    );

    let secret_proxy = "http://user:super-secret-proxy-value@proxy.internal:8080";
    let rebuild = lpm_with_registry(&project, &mock.url())
        .env("PUPPETEER_SKIP_DOWNLOAD", "true")
        .env("HTTPS_PROXY", secret_proxy)
        .args(["rebuild", "--json"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "rebuild --json failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    let stdout_text = String::from_utf8_lossy(&rebuild.stdout);
    let stderr_text = String::from_utf8_lossy(&rebuild.stderr);
    assert!(
        !stdout_text.contains("super-secret-proxy-value")
            && !stderr_text.contains("super-secret-proxy-value"),
        "filtered env variable values must never be leaked"
    );

    let summary_json: serde_json::Value = serde_json::from_slice(&rebuild.stdout).unwrap();
    assert_eq!(summary_json["success"], true);
    assert_eq!(summary_json["built"], 1);
    assert_eq!(summary_json["failed"], 0);
    assert_eq!(
        summary_json["built_packages"][0]["name"],
        "approved-script-pkg"
    );
    assert_eq!(summary_json["skipped_count"], 1);
    assert_eq!(summary_json["skipped"][0]["name"], "blocked-script-pkg");
    assert_eq!(summary_json["skipped"][0]["reason"], "approval_required");

    let env_warning = summary_json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "lifecycle_env_filtered")
        .expect("filtered lifecycle env vars must be surfaced in warnings[]");
    let reported_names: Vec<&str> = env_warning["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(reported_names.contains(&"HTTPS_PROXY"));
    assert!(reported_names.contains(&"PUPPETEER_SKIP_DOWNLOAD"));

    // Filter out any unrelated ambient host env names before snapshotting
    let mut normalized = summary_json.clone();
    if let Some(warnings) = normalized["warnings"].as_array_mut() {
        for w in warnings {
            if w["code"] == "lifecycle_env_filtered" {
                let kept: Vec<serde_json::Value> = w["names"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|n| {
                        matches!(n.as_str(), Some("HTTPS_PROXY" | "PUPPETEER_SKIP_DOWNLOAD"))
                    })
                    .cloned()
                    .collect();
                w["names"] = serde_json::Value::Array(kept);
                w["message"] = serde_json::json!(
                    "Withheld environment variable(s) from lifecycle scripts: HTTPS_PROXY, PUPPETEER_SKIP_DOWNLOAD"
                );
            }
        }
    }

    insta::assert_json_snapshot!(
        "rebuild_summary_with_built_skipped_and_env_warning",
        normalized,
        {
            ".built_packages[].instance_id" => "[instance_id]",
            ".skipped[].instance_id" => "[instance_id]",
            ".build_cache.timings_ms" => "[timings_ms]",
        }
    );
}

#[tokio::test]
async fn ci_preserves_surviving_consumer_postinstall_outputs_and_markers_on_transitive_optional_failure()
 {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(7)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad-opt';\n")],
    );
    let built_mid = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "built-mid",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            },
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'mid-ok')\""
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('fs').readFileSync(__dirname + '/built.txt', 'utf8');\n",
        )],
    );
    let built_top = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "built-top",
            "version": DEP_VERSION,
            "dependencies": {
                "built-mid": DEP_VERSION
            },
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'top-ok')\""
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('fs').readFileSync(__dirname + '/built.txt', 'utf8') + ':' + require('built-mid');\n",
        )],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "built-mid",
                DEP_VERSION,
                built_mid,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
            (
                "built-top",
                DEP_VERSION,
                built_top,
                serde_json::json!({ "built-mid": DEP_VERSION }),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "preserve-built-consumers-app",
            "version": "1.0.0",
            "dependencies": {
                "built-top": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "lpm ci must succeed while preserving consumer build outputs:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );

    let top_dir = std::fs::canonicalize(project.path().join("node_modules/built-top")).unwrap();
    let mid_dir = std::fs::canonicalize(top_dir.parent().unwrap().join("built-mid")).unwrap();
    assert_eq!(
        std::fs::read_to_string(top_dir.join("built.txt")).unwrap(),
        "top-ok",
        "built-top postinstall artifact must survive"
    );
    assert!(
        top_dir.join(".lpm-built").exists(),
        "built-top .lpm-built marker must survive"
    );
    assert_eq!(
        std::fs::read_to_string(mid_dir.join("built.txt")).unwrap(),
        "mid-ok",
        "built-mid postinstall artifact must survive"
    );
    assert!(
        mid_dir.join(".lpm-built").exists(),
        "built-mid .lpm-built marker must survive"
    );
    assert!(
        mid_dir
            .parent()
            .unwrap()
            .join("bad-opt")
            .symlink_metadata()
            .is_err(),
        "bad-opt symlink inside built-mid node_modules must be removed"
    );
    let lpm_store_entries: Vec<String> =
        std::fs::read_dir(project.path().join("node_modules/.lpm"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
    assert!(
        !lpm_store_entries
            .iter()
            .any(|name| name.starts_with("bad-opt@")),
        "bad-opt store entry must be removed from node_modules/.lpm: {lpm_store_entries:?}"
    );
}

#[tokio::test]
async fn ci_preserves_applied_patch_on_surviving_consumer_when_transitive_optional_fails() {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(8)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    let patched_parent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "patched-parent",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'orig';\n")],
    );
    let parent_integrity = support::mock_registry::compute_integrity(&patched_parent);
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "patched-parent",
                DEP_VERSION,
                patched_parent,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "patches/patched-parent@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'PATCHED_SECURITY_FIX';\n",
    );
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "preserve-patch-app",
            "version": "1.0.0",
            "dependencies": {
                "patched-parent": DEP_VERSION
            },
            "lpm": {
                "patchedDependencies": {
                    "patched-parent@1.0.0": {
                        "path": "patches/patched-parent@1.0.0.patch",
                        "originalIntegrity": parent_integrity
                    }
                }
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial patched install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "patched ci must succeed when transitive optional fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );

    let parent_index =
        std::fs::read_to_string(project.path().join("node_modules/patched-parent/index.js"))
            .unwrap();
    assert!(
        parent_index.contains("PATCHED_SECURITY_FIX"),
        "applied patch on patched-parent must survive transitive optional failure; got: {parent_index}"
    );
    let parent_real =
        std::fs::canonicalize(project.path().join("node_modules/patched-parent")).unwrap();
    assert!(
        parent_real
            .parent()
            .unwrap()
            .join("bad-opt")
            .symlink_metadata()
            .is_err(),
        "bad-opt symlink inside patched-parent node_modules must be removed"
    );
}

#[tokio::test]
async fn ci_omits_optional_parent_chain_when_its_required_dependency_fails_postinstall() {
    let mock = MockRegistry::start().await;
    let failing_core = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "failing-native-core",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(9)\""
            }
        }),
        &[("index.js", b"module.exports = 'core';\n")],
    );
    let opt_parent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-parent",
            "version": DEP_VERSION,
            "dependencies": {
                "failing-native-core": DEP_VERSION
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('failing-native-core');\n",
        )],
    );
    let healthy_req = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "healthy-req",
            "version": DEP_VERSION
        }),
        &[("index.js", b"module.exports = 'healthy';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "failing-native-core",
                DEP_VERSION,
                failing_core,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "opt-parent",
                DEP_VERSION,
                opt_parent,
                serde_json::json!({ "failing-native-core": DEP_VERSION }),
                serde_json::json!({}),
            ),
            (
                "healthy-req",
                DEP_VERSION,
                healthy_req,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "optional-parent-cascade-app",
            "version": "1.0.0",
            "dependencies": {
                "healthy-req": DEP_VERSION
            },
            "optionalDependencies": {
                "opt-parent": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(install.status.success());

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow", "--json"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "lpm ci must omit opt-parent cleanly when its required dep fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&ci.stdout).unwrap();
    assert_eq!(report["count"], 1, "report: {report}");
    let names: Vec<&str> = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(names, vec!["healthy-req"]);
    assert!(project.path().join("node_modules/healthy-req").exists());
    assert!(
        project
            .path()
            .join("node_modules/opt-parent")
            .symlink_metadata()
            .is_err(),
        "opt-parent must be removed when its required dependency fails"
    );
    let lpm_entries: Vec<String> = std::fs::read_dir(project.path().join("node_modules/.lpm"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !lpm_entries
            .iter()
            .any(|n| n.starts_with("opt-parent@") || n.starts_with("failing-native-core@")),
        "both opt-parent and failing-native-core store entries must be removed: {lpm_entries:?}"
    );
}

#[tokio::test]
async fn workspace_shared_store_rebuilt_cli_resolves_member_dependency_with_hoist_false() {
    let mock = MockRegistry::start().await;
    let member_dep = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "member-only-dep",
            "version": DEP_VERSION
        }),
        &[(
            "index.js",
            b"module.exports = 'RESOLVED_FROM_MEMBER_NODE_PATH';\n",
        )],
    );
    let ws_cli = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "ws-node-path-cli",
            "version": DEP_VERSION,
            "bin": {
                "ws-np-cmd": "bin/run.js"
            },
            "scripts": {
                "postinstall": "node -e \"const fs=require('fs'); fs.mkdirSync('bin',{recursive:true}); fs.writeFileSync('bin/run.js','#!/usr/bin/env node\\nconsole.log(require(\\\"member-only-dep\\\"));\\n'); fs.chmodSync('bin/run.js',0o755);\""
            }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mount_packages(
        &mock,
        &[
            ("member-only-dep", member_dep),
            ("ws-node-path-cli", ws_cli),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(".npmrc", "hoist=false\n");
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "ws-node-path-root",
            "private": true,
            "workspaces": ["packages/*"]
        })
        .to_string(),
    );
    project.write_file(
        "packages/app-a/package.json",
        &serde_json::json!({
            "name": "app-a",
            "version": "1.0.0",
            "dependencies": {
                "ws-node-path-cli": DEP_VERSION,
                "member-only-dep": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/app-a"),
        &["scripts-allow"],
    );
    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "ws-node-path-cli"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "workspace rebuild failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );

    let bin = project
        .path()
        .join("packages/app-a/node_modules/.bin/ws-np-cmd");
    assert!(bin.exists(), "rebuilt bin shim must exist in member");
    let run = std::process::Command::new(&bin)
        .current_dir(project.path().join("packages/app-a"))
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "rebuilt CLI must resolve member-only-dep via NODE_PATH:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "RESOLVED_FROM_MEMBER_NODE_PATH"
    );
}

#[tokio::test]
async fn standalone_rebuild_preserves_existing_bin_command_owned_by_another_package() {
    let mock = MockRegistry::start().await;
    let a_cli = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "a-cli",
            "version": DEP_VERSION,
            "bin": {
                "tool": "bin/tool.js",
                "dir-collision": "bin/dir.js"
            },
            "scripts": {
                "postinstall": "node -e \"const fs=require('fs'); fs.mkdirSync('bin',{recursive:true}); fs.writeFileSync('bin/tool.js','#!/usr/bin/env node\\nconsole.log(\\\"FROM_A\\\");\\n'); fs.chmodSync('bin/tool.js',0o755); fs.writeFileSync('bin/dir.js','#!/usr/bin/env node\\nconsole.log(\\\"DIR\\\");\\n'); fs.chmodSync('bin/dir.js',0o755);\""
            }
        }),
        &[("index.js", b"module.exports = 'a';\n")],
    );
    let z_cli = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "z-cli",
            "version": DEP_VERSION,
            "bin": {
                "tool": "bin/tool.js"
            }
        }),
        &[
            ("index.js", b"module.exports = 'z';\n"),
            (
                "bin/tool.js",
                b"#!/usr/bin/env node\nconsole.log('FROM_Z');\n",
            ),
        ],
    );
    mount_packages(&mock, &[("a-cli", a_cli), ("z-cli", z_cli)]).await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "bin-ownership-app",
            "version": "1.0.0",
            "dependencies": {
                "a-cli": DEP_VERSION,
                "z-cli": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Verify z-cli owns `.bin/tool` initially, and plant a real directory at `.bin/dir-collision`.
    let tool_bin = project.path().join("node_modules/.bin/tool");
    let before = std::process::Command::new(&tool_bin).output().unwrap();
    assert!(before.status.success());
    assert_eq!(String::from_utf8_lossy(&before.stdout).trim(), "FROM_Z");

    let dir_collision = project.path().join("node_modules/.bin/dir-collision");
    std::fs::create_dir_all(&dir_collision).unwrap();
    std::fs::write(dir_collision.join("keep.txt"), "safe").unwrap();

    approve_package(&project, &mock, "a-cli");
    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "a-cli", "--force"])
        .output()
        .unwrap();
    assert!(
        rebuild.status.success(),
        "rebuild a-cli --force failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );

    let after = std::process::Command::new(&tool_bin).output().unwrap();
    assert!(after.status.success());
    assert_eq!(
        String::from_utf8_lossy(&after.stdout).trim(),
        "FROM_Z",
        "rebuilding a-cli must not hijack .bin/tool already owned by z-cli"
    );
    assert!(
        dir_collision.join("keep.txt").is_file(),
        "real directory at .bin/dir-collision must never be deleted"
    );
}

#[tokio::test]
async fn standalone_named_rebuild_does_not_leak_unrelated_packages_into_skipped_json() {
    let mock = MockRegistry::start().await;
    let bar = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bar",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('bar.txt', 'ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'bar';\n")],
    );
    let foo_bar = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "foo.bar",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('foobar.txt', 'ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'foobar';\n")],
    );
    mount_packages(&mock, &[("bar", bar), ("foo.bar", foo_bar)]).await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "named-skip-scope-app",
            "version": "1.0.0",
            "dependencies": {
                "bar": DEP_VERSION,
                "foo.bar": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(install.status.success());

    approve_package(&project, &mock, "bar");
    let first = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "bar", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success());
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_json["built"], 1);
    assert_eq!(
        first_json["skipped_count"], 0,
        "unrelated foo.bar must not leak into skipped[] when targeting bar: {first_json}"
    );

    // Second run: bar is already built, so skipped[] must contain ONLY bar (not foo.bar).
    let second = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "bar", "--json"])
        .output()
        .unwrap();
    assert!(second.status.success());
    let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_json["skipped_count"], 1, "{second_json}");
    assert_eq!(second_json["skipped"][0]["name"], "bar");
    assert_eq!(second_json["skipped"][0]["reason"], "already_built");
}

#[tokio::test]
async fn workspace_concurrent_install_preserves_builds_when_shared_optional_dep_fails() {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    let built_mid = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "built-mid",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            },
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'mid-ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'mid';\n")],
    );
    let built_top = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "built-top",
            "version": DEP_VERSION,
            "dependencies": {
                "built-mid": DEP_VERSION
            },
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'top-ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'top';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "built-mid",
                DEP_VERSION,
                built_mid,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
            (
                "built-top",
                DEP_VERSION,
                built_top,
                serde_json::json!({ "built-mid": DEP_VERSION }),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "ws-concurrent-opt-root",
            "private": true,
            "workspaces": ["packages/*"]
        })
        .to_string(),
    );
    for member in ["member-a", "member-b"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &serde_json::json!({
                "name": member,
                "version": "1.0.0",
                "dependencies": {
                    "built-top": DEP_VERSION
                }
            })
            .to_string(),
        );
    }

    let seed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        seed.status.success(),
        "seed install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr)
    );

    // Wipe materialized node_modules to exercise a fresh concurrent `lpm ci --policy=allow`.
    for nm in [
        project.path().join("node_modules"),
        project.path().join("packages/member-a/node_modules"),
        project.path().join("packages/member-b/node_modules"),
    ] {
        if nm.exists() {
            std::fs::remove_dir_all(&nm).unwrap();
        }
    }
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    for member in ["member-a", "member-b"] {
        write_signed_unlock_for(
            &project,
            &project.path().join("packages").join(member),
            &["scripts-allow"],
        );
    }

    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "concurrent workspace ci --policy=allow must succeed when shared optional dep fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );

    for member in ["member-a", "member-b"] {
        let top_dir = project
            .path()
            .join(format!("packages/{member}/node_modules/built-top"))
            .canonicalize()
            .expect("built-top must remain linked in member");
        assert_eq!(
            std::fs::read_to_string(top_dir.join("built.txt")).unwrap(),
            "top-ok"
        );
        assert!(top_dir.join(".lpm-built").is_file());

        let mid_dir = top_dir
            .parent()
            .unwrap()
            .join("built-mid")
            .canonicalize()
            .expect("built-mid must remain linked");
        assert_eq!(
            std::fs::read_to_string(mid_dir.join("built.txt")).unwrap(),
            "mid-ok"
        );
        assert!(mid_dir.join(".lpm-built").is_file());
        assert!(
            mid_dir
                .parent()
                .unwrap()
                .join("bad-opt")
                .symlink_metadata()
                .is_err(),
            "bad-opt link inside built-mid store entry must be pruned after workspace barrier"
        );
    }

    let shared_lpm = project.path().join("node_modules/.lpm");
    let bad_opt_entries: Vec<_> = std::fs::read_dir(&shared_lpm)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("bad-opt@"))
        .collect();
    assert!(
        bad_opt_entries.is_empty(),
        "failed optional bad-opt must be pruned from shared workspace .lpm store after barrier: {bad_opt_entries:?}"
    );
}

#[tokio::test]
async fn older_v14_lockfile_without_optional_dependencies_preserves_healthy_optional_parent() {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    let opt_parent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-parent",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'parent-ok';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "opt-parent",
                DEP_VERSION,
                opt_parent,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "v14-optional-parent-app",
            "version": "1.0.0",
            "optionalDependencies": {
                "opt-parent": DEP_VERSION
            }
        })
        .to_string(),
    );

    let seed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(seed.status.success());

    // Downgrade lockfile to schema v14 without `optional-dependencies` metadata.
    let lock_path = project.path().join("lpm.lock");
    let lock_text = std::fs::read_to_string(&lock_path).unwrap();
    let downgraded = lock_text
        .lines()
        .filter(|line| !line.trim_start().starts_with("optional-dependencies ="))
        .map(|line| {
            if line.trim_start().starts_with("lockfile-version =") {
                "lockfile-version = 14"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&lock_path, downgraded).unwrap();
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    write_signed_unlock(&project, &["scripts-allow"]);
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "ci --policy=allow on v14 lockfile must succeed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
    assert!(
        project.path().join("node_modules/opt-parent").exists(),
        "healthy optional parent must be preserved when its own optional child fails under v14 lockfile"
    );
    let parent_real = project
        .path()
        .join("node_modules/opt-parent")
        .canonicalize()
        .unwrap();
    assert!(
        parent_real
            .parent()
            .unwrap()
            .join("bad-opt")
            .symlink_metadata()
            .is_err(),
        "failed bad-opt link inside opt-parent must be removed"
    );
}

#[tokio::test]
async fn transitive_optional_failure_cascades_through_scriptless_intermediate_and_skips_grandparent()
 {
    let mock = MockRegistry::start().await;
    let opt_child = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-child",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'child';\n")],
    );
    let opt_parent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-parent",
            "version": DEP_VERSION,
            "dependencies": {
                "opt-child": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'parent';\n")],
    );
    let opt_grandparent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-grandparent",
            "version": DEP_VERSION,
            "dependencies": {
                "opt-parent": DEP_VERSION
            },
            "scripts": {
                "postinstall": "node -e \"console.error('GRANDPARENT_RAN_UNEXPECTEDLY'); require('fs').writeFileSync('grandparent-ran.txt', 'should-not-run')\""
            }
        }),
        &[("index.js", b"module.exports = 'grandparent';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "opt-child",
                DEP_VERSION,
                opt_child,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "opt-parent",
                DEP_VERSION,
                opt_parent,
                serde_json::json!({ "opt-child": DEP_VERSION }),
                serde_json::json!({}),
            ),
            (
                "opt-grandparent",
                DEP_VERSION,
                opt_grandparent,
                serde_json::json!({ "opt-parent": DEP_VERSION }),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "transitive-scriptless-opt-app",
            "version": "1.0.0",
            "optionalDependencies": {
                "opt-grandparent": DEP_VERSION
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=allow", "--json"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install must succeed when optional chain fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules/opt-grandparent")
            .symlink_metadata()
            .is_err(),
        "opt-grandparent must be omitted when required transitive opt-child fails"
    );
    assert!(
        !String::from_utf8_lossy(&install.stderr).contains("GRANDPARENT_RAN_UNEXPECTEDLY"),
        "opt-grandparent postinstall must be skipped before running:\nstderr:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&install.stdout).unwrap();
    assert_eq!(
        json["count"], 0,
        "all three optional packages must be excluded: {json}"
    );
    assert!(
        json["packages"].as_array().is_some_and(Vec::is_empty),
        "packages array must be empty: {json}"
    );
    let warning_details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    assert!(
        warning_details
            .iter()
            .any(|w| w["package"] == "opt-grandparent" && w["phase"] == "dependencies"),
        "opt-grandparent must be reported as skipped due to failed required dependency: {json}"
    );
}

#[tokio::test]
async fn failing_optional_package_cedes_colliding_bin_shim_and_preserves_case_folded_kept_bin() {
    let mock = MockRegistry::start().await;
    let k_keep = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "k-keep",
            "version": DEP_VERSION,
            "bin": {
                "CaseTool": "bin/case.js"
            }
        }),
        &[
            ("index.js", b"module.exports = 'k';\n"),
            (
                "bin/case.js",
                b"#!/usr/bin/env node\nconsole.log('FROM_CASE_KEEP');\n",
            ),
        ],
    );
    let m_keep = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "m-keep",
            "version": DEP_VERSION,
            "bin": {
                "tool": "bin/tool.js"
            }
        }),
        &[
            ("index.js", b"module.exports = 'm';\n"),
            (
                "bin/tool.js",
                b"#!/usr/bin/env node\nconsole.log('FROM_M_KEEP');\n",
            ),
        ],
    );
    let z_fail = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "z-fail",
            "version": DEP_VERSION,
            "bin": {
                "tool": "bin/tool.js",
                "casetool": "bin/case.js"
            },
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[
            ("index.js", b"module.exports = 'z';\n"),
            (
                "bin/tool.js",
                b"#!/usr/bin/env node\nconsole.log('FROM_Z_FAIL');\n",
            ),
            (
                "bin/case.js",
                b"#!/usr/bin/env node\nconsole.log('FROM_Z_CASE');\n",
            ),
        ],
    );
    mount_packages(
        &mock,
        &[("k-keep", k_keep), ("m-keep", m_keep), ("z-fail", z_fail)],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "bin-collision-opt-app",
            "version": "1.0.0",
            "dependencies": {
                "k-keep": DEP_VERSION,
                "m-keep": DEP_VERSION
            },
            "optionalDependencies": {
                "z-fail": DEP_VERSION
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules/z-fail")
            .symlink_metadata()
            .is_err()
    );

    let tool_out = std::process::Command::new(project.path().join("node_modules/.bin/tool"))
        .output()
        .expect("m-keep must claim .bin/tool after z-fail is pruned");
    assert!(tool_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&tool_out.stdout).trim(),
        "FROM_M_KEEP"
    );

    let case_out = std::process::Command::new(project.path().join("node_modules/.bin/CaseTool"))
        .output()
        .expect("k-keep must own .bin/CaseTool after z-fail is pruned");
    assert!(case_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&case_out.stdout).trim(),
        "FROM_CASE_KEEP"
    );
}

#[tokio::test]
async fn standalone_hidden_fallback_reconciles_to_surviving_version_when_higher_optional_fails() {
    let mock = MockRegistry::start().await;
    let fb_v1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "shared-fb",
            "version": "1.0.0"
        }),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let fb_v2 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "shared-fb",
            "version": "2.0.0",
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = '2.0.0';\n")],
    );
    let keep_consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "keep-consumer",
            "version": DEP_VERSION,
            "dependencies": {
                "shared-fb": "1.0.0"
            }
        }),
        &[("index.js", b"module.exports = require('shared-fb');\n")],
    );
    let opt_consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-consumer",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "shared-fb": "2.0.0"
            }
        }),
        &[("index.js", b"module.exports = 'opt-consumer';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "shared-fb",
                "1.0.0",
                fb_v1,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "shared-fb",
                "2.0.0",
                fb_v2,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "keep-consumer",
                DEP_VERSION,
                keep_consumer,
                serde_json::json!({ "shared-fb": "1.0.0" }),
                serde_json::json!({}),
            ),
            (
                "opt-consumer",
                DEP_VERSION,
                opt_consumer,
                serde_json::json!({}),
                serde_json::json!({ "shared-fb": "2.0.0" }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "hidden-fallback-reconcile-app",
            "version": "1.0.0",
            "dependencies": {
                "keep-consumer": DEP_VERSION,
                "opt-consumer": DEP_VERSION
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let hidden_fb = project
        .path()
        .join("node_modules/.lpm/node_modules/shared-fb");
    let resolved = hidden_fb
        .canonicalize()
        .expect("standalone hidden fallback .lpm/node_modules/shared-fb must not dangle");
    let pkg_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(resolved.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(
        pkg_json["version"], "1.0.0",
        "hidden fallback must point to surviving shared-fb@1.0.0"
    );
}

#[tokio::test]
async fn flat_hoisted_optional_failure_keeps_hoisted_manifest_consistent_for_doctor_and_warm_install()
 {
    let mock = MockRegistry::start().await;
    let good_dep = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "good-dep",
            "version": DEP_VERSION,
            "bin": {
                "good-cmd": "bin/good.js"
            }
        }),
        &[
            ("index.js", b"module.exports = 'good';\n"),
            (
                "bin/good.js",
                b"#!/usr/bin/env node\nconsole.log('GOOD');\n",
            ),
        ],
    );
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "bin": {
                "bad-cmd": "bin/bad.js"
            },
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[
            ("index.js", b"module.exports = 'bad';\n"),
            ("bin/bad.js", b"#!/usr/bin/env node\nconsole.log('BAD');\n"),
        ],
    );
    mount_packages(&mock, &[("good-dep", good_dep), ("bad-opt", bad_opt)]).await;

    let project = TempProject::without_package_json();
    project.write_file(".npmrc", "node-linker=hoisted\n");
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "hoisted-opt-manifest-app",
            "version": "1.0.0",
            "dependencies": {
                "good-dep": DEP_VERSION
            },
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--linker", "hoisted", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "flat-hoisted install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    assert!(project.path().join("node_modules/good-dep").is_dir());
    assert!(
        project
            .path()
            .join("node_modules/bad-opt")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        project
            .path()
            .join("node_modules/.bin/bad-cmd")
            .symlink_metadata()
            .is_err()
    );

    let manifest_path = project.path().join(".lpm/hoisted-v2.json");
    let manifest_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries = manifest_json["entries"].as_array().unwrap();
    assert!(
        entries.iter().all(|e| e["name"] != "bad-opt"),
        "omitted bad-opt must be removed from .lpm/hoisted-v2.json: {manifest_json}"
    );
    if let Some(shims) = manifest_json["bin_shims"].as_array() {
        assert!(
            shims
                .iter()
                .all(|s| !s.as_str().unwrap_or("").starts_with("bad-cmd")),
            "omitted bad-cmd must be removed from .lpm/hoisted-v2.json bin_shims: {manifest_json}"
        );
    }

    let doctor = lpm_with_registry(&project, &mock.url())
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "lpm doctor must pass after flat-hoisted optional failure:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );

    let warm = lpm_with_registry(&project, &mock.url())
        .args(["install", "--linker", "hoisted", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        warm.status.success(),
        "warm flat-hoisted install must succeed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
}

#[tokio::test]
async fn self_named_optional_dependency_failure_preserves_consumer_package() {
    let mock = MockRegistry::start().await;
    let self_v1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "self-opt",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let self_v2 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "self-opt",
            "version": "2.0.0",
            "optionalDependencies": {
                "self-opt": "1.0.0"
            }
        }),
        &[("index.js", b"module.exports = '2.0.0';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "self-opt",
                "1.0.0",
                self_v1,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "self-opt",
                "2.0.0",
                self_v2,
                serde_json::json!({}),
                serde_json::json!({ "self-opt": "1.0.0" }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "self-named-opt-app",
            "version": "1.0.0",
            "dependencies": {
                "self-opt": "2.0.0"
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install must succeed when self-named optional dep fails:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let consumer_real = project
        .path()
        .join("node_modules/self-opt")
        .canonicalize()
        .expect(
            "consumer self-opt@2.0.0 must NOT be deleted when its self-named optional dep fails",
        );
    let consumer_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(consumer_real.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(consumer_pkg["version"], "2.0.0");
    assert!(
        consumer_real
            .join("node_modules/self-opt")
            .symlink_metadata()
            .is_err(),
        "nested self-named optional dep symlink inside consumer must be pruned"
    );
}

#[tokio::test]
async fn standalone_workspace_member_install_prunes_shared_store_and_hidden_fallback_for_failed_optional()
 {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    let consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-holder",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'holder';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "opt-holder",
                DEP_VERSION,
                consumer,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "standalone-member-opt-ws",
            "private": true,
            "workspaces": ["packages/*"]
        })
        .to_string(),
    );
    project.write_file(
        "packages/member-a/package.json",
        &serde_json::json!({
            "name": "member-a",
            "version": "1.0.0"
        })
        .to_string(),
    );
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let member_dir = project.path().join("packages/member-a");
    write_signed_unlock_for(&project, &member_dir, &["scripts-allow"]);

    // Initialize the shared workspace virtual store (`<root>/node_modules/.lpm`) first.
    let init_ws = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        init_ws.status.success(),
        "initial workspace install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&init_ws.stdout),
        String::from_utf8_lossy(&init_ws.stderr)
    );
    assert!(
        project.path().join("node_modules/.lpm").is_dir(),
        "workspace root install must create shared node_modules/.lpm store"
    );

    // Now add opt-holder to member-a and run a standalone install from inside member-a.
    project.write_file(
        "packages/member-a/package.json",
        &serde_json::json!({
            "name": "member-a",
            "version": "1.0.0",
            "dependencies": {
                "opt-holder": DEP_VERSION
            }
        })
        .to_string(),
    );

    let install = lpm_with_registry(&project, &mock.url())
        .current_dir(&member_dir)
        .args(["install", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "standalone member install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let shared_lpm = project.path().join("node_modules/.lpm");
    let bad_opt_entries: Vec<_> = std::fs::read_dir(&shared_lpm)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("bad-opt@"))
        .collect();
    assert!(
        bad_opt_entries.is_empty(),
        "standalone member install must prune orphaned bad-opt from shared .lpm store: {bad_opt_entries:?}"
    );
    assert!(
        shared_lpm
            .join("node_modules/bad-opt")
            .symlink_metadata()
            .is_err(),
        "standalone member install must remove bad-opt from shared hidden fallback .lpm/node_modules"
    );
    let holder_real = member_dir
        .join("node_modules/opt-holder")
        .canonicalize()
        .expect("opt-holder must remain linked");
    assert!(
        holder_real
            .parent()
            .unwrap()
            .join("bad-opt")
            .symlink_metadata()
            .is_err(),
        "standalone member install must remove consumer dep link to unreferenced bad-opt"
    );
}

#[tokio::test]
async fn workspace_filtered_add_prunes_consumer_link_to_failed_optional_dep() {
    let mock = MockRegistry::start().await;
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    let consumer = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "filtered-holder",
            "version": DEP_VERSION,
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        }),
        &[("index.js", b"module.exports = 'holder';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "filtered-holder",
                DEP_VERSION,
                consumer,
                serde_json::json!({}),
                serde_json::json!({ "bad-opt": DEP_VERSION }),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "filtered-add-opt-ws",
            "private": true,
            "workspaces": ["packages/*"]
        })
        .to_string(),
    );
    for member in ["member-a", "member-b"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &serde_json::json!({
                "name": member,
                "version": "1.0.0"
            })
            .to_string(),
        );
    }
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    for member in ["member-a", "member-b"] {
        write_signed_unlock_for(
            &project,
            &project.path().join("packages").join(member),
            &["scripts-allow"],
        );
    }

    // Initialize the shared workspace virtual store (`<root>/node_modules/.lpm`) first.
    let init_ws = lpm_with_registry(&project, &mock.url())
        .args(["install", "--policy=deny"])
        .output()
        .unwrap();
    assert!(
        init_ws.status.success(),
        "initial workspace install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&init_ws.stdout),
        String::from_utf8_lossy(&init_ws.stderr)
    );
    assert!(
        project.path().join("node_modules/.lpm").is_dir(),
        "workspace root install must create shared node_modules/.lpm store"
    );

    let add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "filtered-holder",
            "--filter",
            "member-a",
            "--filter",
            "member-b",
            "--policy=allow",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "filtered add failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );

    let shared_lpm = project.path().join("node_modules/.lpm");
    let bad_opt_entries: Vec<_> = std::fs::read_dir(&shared_lpm)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("bad-opt@"))
        .collect();
    assert!(
        bad_opt_entries.is_empty(),
        "filtered add must prune bad-opt from shared .lpm store: {bad_opt_entries:?}"
    );
    for member in ["member-a", "member-b"] {
        let holder_real = project
            .path()
            .join(format!("packages/{member}/node_modules/filtered-holder"))
            .canonicalize()
            .expect("filtered-holder must be linked");
        assert!(
            holder_real
                .parent()
                .unwrap()
                .join("bad-opt")
                .symlink_metadata()
                .is_err(),
            "filtered add must leave no dangling symlink at .lpm/<consumer>/node_modules/bad-opt"
        );
    }
}

#[tokio::test]
async fn flat_hoisted_optional_failure_prunes_nested_entries_for_doctor_and_warm_install() {
    let mock = MockRegistry::start().await;
    let helper_v1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "helper",
            "version": "1.0.0"
        }),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let helper_v2 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "helper",
            "version": "2.0.0"
        }),
        &[("index.js", b"module.exports = '2.0.0';\n")],
    );
    let bad_opt = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "bad-opt",
            "version": DEP_VERSION,
            "dependencies": {
                "helper": "2.0.0"
            },
            "scripts": {
                "postinstall": "node -e \"process.exit(1)\""
            }
        }),
        &[("index.js", b"module.exports = 'bad';\n")],
    );
    mount_packages_with_specs(
        &mock,
        &[
            (
                "helper",
                "1.0.0",
                helper_v1,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "helper",
                "2.0.0",
                helper_v2,
                serde_json::json!({}),
                serde_json::json!({}),
            ),
            (
                "bad-opt",
                DEP_VERSION,
                bad_opt,
                serde_json::json!({ "helper": "2.0.0" }),
                serde_json::json!({}),
            ),
        ],
    )
    .await;

    let project = TempProject::without_package_json();
    project.write_file(".npmrc", "node-linker=hoisted\n");
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "hoisted-nested-opt-app",
            "version": "1.0.0",
            "dependencies": {
                "helper": "1.0.0"
            },
            "optionalDependencies": {
                "bad-opt": DEP_VERSION
            }
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--linker", "hoisted", "--policy=allow", "--json"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "flat-hoisted install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&install.stdout).unwrap();
    assert_eq!(
        json["count"], 1,
        "dropped nested helper@2.0.0 and failed bad-opt must not be counted as installed: {json}"
    );
    assert!(project.path().join("node_modules/helper").is_dir());
    assert!(
        project
            .path()
            .join("node_modules/bad-opt")
            .symlink_metadata()
            .is_err()
    );

    let manifest_path = project.path().join(".lpm/hoisted-v2.json");
    let manifest_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries = manifest_json["entries"].as_array().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "hoisted-v2.json must retain ONLY surviving helper@1.0.0 (no bad-opt or nested helper@2.0.0): {manifest_json}"
    );
    assert_eq!(entries[0]["name"], "helper");
    assert_eq!(entries[0]["version"], "1.0.0");

    let doctor = lpm_with_registry(&project, &mock.url())
        .args(["doctor"])
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "lpm doctor must report zero missing packages:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );

    let warm = lpm_with_registry(&project, &mock.url())
        .args(["install", "--linker", "hoisted", "--policy=allow"])
        .output()
        .unwrap();
    assert!(
        warm.status.success(),
        "warm flat-hoisted install must stay clean:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
}
