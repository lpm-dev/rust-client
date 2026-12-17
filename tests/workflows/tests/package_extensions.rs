//! End-to-end workflow tests for `packageExtensions`.

mod support;

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry};

const INSTALL_ARGS: &[&str] = &["install", "--no-security-summary", "--no-skills"];

#[tokio::test]
async fn package_extensions_adds_missing_dependency_in_isolated_mode_and_records_lockfile_fingerprint()
 {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "1.0.0"
        }),
        &[("index.js", b"module.exports = { answer: 42 };\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0"
        }),
        &[("index.js", b"module.exports = require('helper-pkg');\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ext-isolated-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg@^1.0.0": {
                        "dependencies": {
                            "helper-pkg": "^1.0.0"
                        }
                    }
                }
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("failed to run lpm install");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "isolated install with packageExtensions must succeed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let lockfile =
        std::fs::read_to_string(project.path().join("lpm.lock")).expect("lpm.lock must exist");
    assert!(
        lockfile.contains("package-extensions-fingerprint = \"sha256-"),
        "lpm.lock must record package-extensions-fingerprint:\n{lockfile}"
    );
    assert!(
        lockfile.contains("name = \"helper-pkg\""),
        "lpm.lock must include dependency added by packageExtensions:\n{lockfile}"
    );

    // Verify `consumer-pkg` can actually resolve `helper-pkg` under strict isolated layout.
    let consumer_real = std::fs::canonicalize(project.path().join("node_modules/consumer-pkg"))
        .expect("consumer-pkg must be linked in node_modules");
    let helper_in_consumer = consumer_real
        .parent()
        .expect("wrapper node_modules dir")
        .join("helper-pkg/index.js");
    assert!(
        helper_in_consumer.exists(),
        "helper-pkg must be linked next to consumer-pkg in isolated mode ({})",
        helper_in_consumer.display()
    );

    // Editing packageExtensions must trip --frozen-lockfile.
    project.write_file(
        "package.json",
        r#"{
            "name": "ext-isolated-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg@^1.0.0": {
                        "dependencies": {
                            "helper-pkg": ">=1.0.0"
                        }
                    }
                }
            }
        }"#,
    );
    let frozen = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--frozen-lockfile", "--linker", "isolated"])
        .output()
        .expect("failed to run frozen lpm install");
    let frozen_stderr = String::from_utf8_lossy(&frozen.stderr);
    assert!(
        !frozen.status.success(),
        "editing packageExtensions must invalidate frozen lockfile"
    );
    assert!(
        frozen_stderr.contains("package extensions")
            || frozen_stderr.contains("Frozen lockfile mismatch"),
        "expected frozen lockfile mismatch naming package extensions, got:\n{frozen_stderr}"
    );
}

#[tokio::test]
async fn package_extensions_marks_existing_peer_optional_and_adds_optional_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "widget-pkg",
            "version": "1.0.0",
            "peerDependencies": {
                "react": "^18.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ext-peer-meta-test",
            "version": "1.0.0",
            "dependencies": {
                "widget-pkg": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false,
                "strictPeerDependencies": true,
                "packageExtensions": {
                    "widget-pkg": {
                        "peerDependencies": {
                            "react-dom": "^18.0.0"
                        },
                        "peerDependenciesMeta": {
                            "react": { "optional": true },
                            "react-dom": { "optional": true }
                        }
                    }
                }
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
        "strict peer install must succeed when packageExtensions marks missing peers optional\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[tokio::test]
async fn package_extensions_conflicting_dependency_range_fails_closed_with_overrides_hint() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "2.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0",
            "dependencies": {
                "helper-pkg": "^1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ext-conflict-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg": {
                        "dependencies": {
                            "helper-pkg": "^2.0.0"
                        }
                    }
                }
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "conflicting packageExtensions range must fail closed"
    );
    assert!(
        stderr.contains("lpm.overrides"),
        "conflict error must direct user to lpm.overrides, got:\n{stderr}"
    );
}

#[tokio::test]
async fn package_extensions_rejects_exotic_subdependencies_and_pubgrub_fallback() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;

    let exotic_project = TempProject::empty(
        r#"{
            "name": "ext-exotic-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg": {
                        "dependencies": {
                            "evil": "git+https://github.com/example/evil.git"
                        }
                    }
                }
            }
        }"#,
    );
    let exotic_out = lpm_with_registry(&exotic_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install");
    let exotic_stderr = String::from_utf8_lossy(&exotic_out.stderr);
    assert!(
        !exotic_out.status.success(),
        "exotic git subdependency in packageExtensions must be rejected"
    );
    assert!(
        exotic_stderr.contains("only registry version ranges")
            || exotic_stderr.contains("packageExtensions"),
        "expected packageExtensions exotic error, got:\n{exotic_stderr}"
    );

    let pubgrub_project = TempProject::empty(
        r#"{
            "name": "ext-pubgrub-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg": {
                        "dependencies": {
                            "helper-pkg": "^1.0.0"
                        }
                    }
                }
            }
        }"#,
    );
    let pubgrub_out = lpm_with_registry(&pubgrub_project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .args(INSTALL_ARGS)
        .output()
        .expect("failed to run lpm install with pubgrub");
    let pubgrub_stderr = String::from_utf8_lossy(&pubgrub_out.stderr);
    assert!(
        !pubgrub_out.status.success(),
        "LPM_RESOLVER=pubgrub must fail closed when packageExtensions is active"
    );
    assert!(
        pubgrub_stderr.contains("packageExtensions") && pubgrub_stderr.contains("default resolver"),
        "expected clear pubgrub refusal, got:\n{pubgrub_stderr}"
    );
}

#[tokio::test]
async fn workspace_member_package_extensions_does_not_poison_sibling_shared_cache() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "shared-dep",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/with-ext/package.json",
        r#"{
            "name": "with-ext",
            "version": "1.0.0",
            "dependencies": {
                "shared-dep": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "shared-dep": {
                        "dependencies": {
                            "helper-pkg": "^1.0.0"
                        }
                    }
                }
            }
        }"#,
    );
    project.write_file(
        "packages/plain/package.json",
        r#"{
            "name": "plain",
            "version": "1.0.0",
            "dependencies": {
                "shared-dep": "^1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("failed to run workspace lpm install");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "workspace install must succeed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let with_ext_shared = std::fs::canonicalize(
        project
            .path()
            .join("packages/with-ext/node_modules/shared-dep"),
    )
    .expect("with-ext must link shared-dep");
    assert!(
        with_ext_shared
            .parent()
            .unwrap()
            .join("helper-pkg/package.json")
            .exists(),
        "with-ext must have helper-pkg linked alongside shared-dep"
    );

    let plain_shared = std::fs::canonicalize(
        project
            .path()
            .join("packages/plain/node_modules/shared-dep"),
    )
    .expect("plain must link shared-dep");
    assert!(
        !plain_shared.parent().unwrap().join("helper-pkg").exists(),
        "plain sibling must NOT inherit with-ext's packageExtensions via shared cache poisoning"
    );
}

#[tokio::test]
async fn pnpm_workspace_yaml_package_extensions_and_migrate_translation_work() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;

    // 1. pnpm-workspace.yaml > packageExtensions inherited by workspace member.
    let ws = TempProject::empty(
        r#"{
            "name": "pnpm-yaml-ext-ws",
            "private": true
        }"#,
    );
    ws.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - 'packages/*'\npackageExtensions:\n  consumer-pkg:\n    dependencies:\n      helper-pkg: '^1.0.0'\n",
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            }
        }"#,
    );

    let ws_out = lpm_with_registry(&ws, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("failed to run workspace install");
    let ws_stderr = String::from_utf8_lossy(&ws_out.stderr);
    assert!(
        ws_out.status.success(),
        "workspace install with pnpm-workspace.yaml packageExtensions must succeed:\n{ws_stderr}"
    );
    let app_consumer =
        std::fs::canonicalize(ws.path().join("packages/app/node_modules/consumer-pkg"))
            .expect("app must link consumer-pkg");
    assert!(
        app_consumer
            .parent()
            .unwrap()
            .join("helper-pkg/package.json")
            .exists(),
        "pnpm-workspace.yaml packageExtensions must apply to workspace members"
    );

    // 2. lpm migrate translates package.json > pnpm.packageExtensions -> lpm.packageExtensions.
    let migrate_proj = TempProject::empty(
        r#"{
            "name": "migrate-ext-test",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "pnpm": {
                "packageExtensions": {
                    "consumer-pkg@^1.0.0": {
                        "dependencies": {
                            "helper-pkg": "^1.0.0"
                        }
                    }
                }
            }
        }"#,
    );
    migrate_proj.write_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      consumer-pkg:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  consumer-pkg@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\nsnapshots:\n  consumer-pkg@1.0.0: {}\n",
    );

    let migrate_out = lpm(&migrate_proj)
        .args(["migrate", "--no-install", "--no-npmrc"])
        .output()
        .expect("failed to run lpm migrate");
    let migrate_stderr = String::from_utf8_lossy(&migrate_out.stderr);
    assert!(
        migrate_out.status.success(),
        "lpm migrate must translate pnpm.packageExtensions:\n{migrate_stderr}"
    );
    let updated_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(migrate_proj.path().join("package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        updated_pkg["lpm"]["packageExtensions"]["consumer-pkg@^1.0.0"]["dependencies"]["helper-pkg"],
        serde_json::json!("^1.0.0")
    );
}
