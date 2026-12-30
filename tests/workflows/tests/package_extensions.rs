//! End-to-end workflow tests for `packageExtensions`.

#[allow(unused_imports)]
use crate::support;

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
        output.status.success(),
        "overlapping packageExtensions range must skip additively with a warning, got:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("lpm.overrides"),
        "conflict warning must direct user to lpm.overrides, got:\n{stderr}"
    );
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let helper = lockfile
        .packages
        .iter()
        .find(|p| p.name == "helper-pkg")
        .expect("helper-pkg locked");
    assert_eq!(
        helper.version, "1.0.0",
        "published dependency range must remain intact when overlapping packageExtensions is skipped"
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

#[tokio::test]
async fn package_extensions_strict_peer_replay_succeeds_offline_after_clean_node_modules() {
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
            "name": "ext-strict-replay",
            "version": "1.0.0",
            "dependencies": {
                "widget-pkg": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false,
                "strictPeerDependencies": true,
                "packageExtensions": {
                    "widget-pkg": {
                        "peerDependenciesMeta": {
                            "react": { "optional": true }
                        }
                    }
                }
            }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("initial install");
    assert!(
        first.status.success(),
        "initial install failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Wipe node_modules and replay strictly offline + frozen from lockfile.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let replay = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--offline", "--frozen-lockfile"])
        .output()
        .expect("offline replay");
    let replay_stderr = String::from_utf8_lossy(&replay.stderr);
    assert!(
        replay.status.success(),
        "offline frozen replay with strictPeerDependencies must honor packageExtensions peerDependenciesMeta:\n{replay_stderr}"
    );
}

#[tokio::test]
async fn removing_all_package_extensions_while_adding_another_dep_drops_injected_dep() {
    let mock = MockRegistry::start().await;
    for name in ["consumer-pkg", "helper-pkg", "unrelated-pkg"] {
        mock.with_manifest_package(serde_json::json!({ "name": name, "version": "1.0.0" }), &[])
            .await;
    }

    let project = TempProject::empty(
        r#"{
            "name": "ext-remove-incremental",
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

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("first install");
    assert!(
        first.status.success(),
        "first install failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_lock = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(first_lock.contains("name = \"helper-pkg\""));

    // Remove all packageExtensions while adding an unrelated dependency (triggers incremental path).
    project.write_file(
        "package.json",
        r#"{
            "name": "ext-remove-incremental",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0",
                "unrelated-pkg": "^1.0.0"
            }
        }"#,
    );
    let second = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("second install");
    assert!(
        second.status.success(),
        "second install failed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_lock = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        !second_lock.contains("name = \"helper-pkg\""),
        "removing packageExtensions must drop previously injected helper-pkg from lpm.lock:\n{second_lock}"
    );
    assert!(
        !second_lock.contains("package-extensions-fingerprint"),
        "removing packageExtensions must clear package-extensions-fingerprint:\n{second_lock}"
    );
}

#[tokio::test]
async fn cleanup_unused_catalogs_preserves_catalog_referenced_only_by_yaml_package_extensions() {
    let mock = MockRegistry::start().await;
    for name in ["consumer-pkg", "helper-pkg"] {
        mock.with_manifest_package(serde_json::json!({ "name": name, "version": "1.0.0" }), &[])
            .await;
    }

    let ws = TempProject::empty(
        r#"{
            "name": "yaml-catalog-cleanup-ws",
            "private": true,
            "lpm": {
                "cleanupUnusedCatalogs": true
            }
        }"#,
    );
    ws.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - 'packages/*'\ncatalog:\n  helper-pkg: '^1.0.0'\npackageExtensions:\n  consumer-pkg:\n    dependencies:\n      helper-pkg: 'catalog:'\n",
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

    let first = lpm_with_registry(&ws, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("first workspace install");
    assert!(
        first.status.success(),
        "first install failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let yaml_after = std::fs::read_to_string(ws.path().join("pnpm-workspace.yaml")).unwrap();
    assert!(
        yaml_after.contains("helper-pkg: '^1.0.0'")
            || yaml_after.contains("helper-pkg: \"^1.0.0\"")
            || yaml_after.contains("helper-pkg: ^1.0.0"),
        "cleanupUnusedCatalogs must not prune catalog entry referenced by YAML packageExtensions:\n{yaml_after}"
    );

    let second = lpm_with_registry(&ws, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--force"])
        .output()
        .expect("second workspace install");
    assert!(
        second.status.success(),
        "second install must still resolve catalog entry:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
}

#[tokio::test]
async fn standalone_project_honors_pnpm_workspace_yaml_package_extensions_and_rejects_malformed_yaml()
 {
    let mock = MockRegistry::start().await;
    for name in ["consumer-pkg", "helper-pkg", "extra-pkg"] {
        mock.with_manifest_package(serde_json::json!({ "name": name, "version": "1.0.0" }), &[])
            .await;
    }

    let project = TempProject::empty(
        r#"{
            "name": "standalone-yaml-ext",
            "version": "1.0.0",
            "catalogs": {
                "default": {
                    "helper-pkg": "^1.0.0"
                }
            },
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "pnpm": {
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
    project.write_file(
        "pnpm-workspace.yaml",
        "packageExtensions:\n  consumer-pkg:\n    dependencies:\n      helper-pkg: 'catalog:'\n",
    );

    let ok_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("standalone install with pnpm-workspace.yaml");
    assert!(
        ok_out.status.success(),
        "standalone install must honor pnpm-workspace.yaml packageExtensions and catalog:\n{}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(lockfile.contains("name = \"helper-pkg\""));
    assert!(
        lockfile.contains("package-extensions-fingerprint ="),
        "standalone YAML install must record package-extensions-fingerprint:\n{lockfile}"
    );

    // Adding a package to a standalone YAML project must preserve `package-extensions-fingerprint`
    // so subsequent `--frozen-lockfile` succeeds.
    let add_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["extra-pkg", "--linker", "isolated"])
        .output()
        .expect("standalone add-install with pnpm-workspace.yaml");
    assert!(
        add_out.status.success(),
        "standalone add-install must succeed:\n{}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let lockfile_after_add = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile_after_add.contains("package-extensions-fingerprint ="),
        "standalone add-install must preserve package-extensions-fingerprint:\n{lockfile_after_add}"
    );
    let frozen_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--frozen-lockfile", "--offline", "--linker", "isolated"])
        .output()
        .expect("standalone frozen install after add");
    assert!(
        frozen_out.status.success(),
        "standalone frozen install after add-install must succeed:\n{}",
        String::from_utf8_lossy(&frozen_out.stderr)
    );

    // When pnpm-workspace.yaml already covers `pnpm.packageExtensions` with the same literal range,
    // neither install nor `lpm doctor --all --json` should emit a false drift warning.
    project.write_file(
        "pnpm-workspace.yaml",
        "packageExtensions:\n  consumer-pkg:\n    dependencies:\n      helper-pkg: '^1.0.0'\n",
    );
    let covered_install = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("covered standalone install");
    assert!(covered_install.status.success());
    let covered_stderr = String::from_utf8_lossy(&covered_install.stderr);
    assert!(
        !covered_stderr.contains("pnpm.packageExtensions"),
        "standalone YAML covering pnpm.packageExtensions must not emit install drift warning:\n{covered_stderr}"
    );
    let doctor_out = lpm(&project)
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("standalone doctor json");
    let doctor_json: serde_json::Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert!(
        !doctor_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["code"] == "pnpm_package_extensions_drift"),
        "standalone YAML covering pnpm.packageExtensions must not emit doctor drift:\n{doctor_json:#}"
    );

    // A bare `packageExtensions:` block (YAML null) is treated as absent, not a parse error.
    project.write_file("pnpm-workspace.yaml", "packageExtensions:\n  # commented\n");
    let bare_yaml_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("standalone install with bare YAML packageExtensions");
    assert!(
        bare_yaml_out.status.success(),
        "bare YAML `packageExtensions:` must be treated as absent:\n{}",
        String::from_utf8_lossy(&bare_yaml_out.stderr)
    );

    // Malformed YAML packageExtensions must fail closed even when package.json also sets valid extensions.
    project.write_file(
        "package.json",
        r#"{
            "name": "standalone-yaml-ext",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg": {
                        "dependencies": { "helper-pkg": "^1.0.0" }
                    }
                }
            }
        }"#,
    );
    project.write_file("pnpm-workspace.yaml", "packageExtensions:\n  - bad\n");

    let bad_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("standalone install with malformed yaml");
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !bad_out.status.success(),
        "malformed YAML packageExtensions must fail closed even when package.json has valid lpm.packageExtensions"
    );
    assert!(
        bad_stderr.contains("pnpm-workspace.yaml"),
        "error should name pnpm-workspace.yaml, got:\n{bad_stderr}"
    );
}

#[test]
fn package_extensions_json_contracts_for_migrate_and_doctor_drift() {
    let project = TempProject::empty(
        r#"{
            "name": "json-contract-ext",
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
    project.write_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      consumer-pkg:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  consumer-pkg@1.0.0:\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\nsnapshots:\n  consumer-pkg@1.0.0: {}\n",
    );

    // 1. `lpm migrate --dry-run --json` envelope contract.
    let dry_run = lpm(&project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("migrate dry-run json");
    assert!(
        dry_run.status.success(),
        "migrate dry-run failed:\n{}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    assert_eq!(dry_json["pnpm_package_extensions_to_translate"], 1);
    insta::assert_json_snapshot!("migrate_dry_run_package_extensions", dry_json);

    // 2. `pnpm.packageExtensions` is honored directly without a doctor drift warning.
    let doctor = lpm(&project)
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("doctor json");
    let doctor_json: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert!(
        !doctor_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["code"] == "pnpm_package_extensions_drift"),
        "pnpm.packageExtensions is honored directly and must not emit drift:\n{doctor_json:#}"
    );

    // 3. `lpm migrate --json` structured error envelope on conflict.
    project.write_file(
        "package.json",
        r#"{
            "name": "json-contract-ext",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "pnpm": {
                "packageExtensions": {
                    "consumer-pkg@^1.0.0": {
                        "dependencies": { "helper-pkg": "^1.0.0" }
                    }
                }
            },
            "lpm": {
                "packageExtensions": {
                    "consumer-pkg@^1.0.0": {
                        "dependencies": { "helper-pkg": "^2.0.0" }
                    }
                }
            }
        }"#,
    );
    let err_out = lpm(&project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("migrate error json");
    assert!(!err_out.status.success());
    let err_stderr = String::from_utf8_lossy(&err_out.stderr);
    let first_json_end = err_stderr
        .find("\n}")
        .map_or(err_stderr.len(), |idx| idx + 2);
    let err_json: serde_json::Value = serde_json::from_str(&err_stderr[..first_json_end])
        .unwrap_or_else(|e| panic!("expected JSON error envelope on stderr ({e}):\n{err_stderr}"));
    assert_eq!(err_json["error"], "pnpm-package-extensions-translation");
    insta::assert_json_snapshot!("migrate_error_package_extensions", err_json);
    let err_stdout = String::from_utf8_lossy(&err_out.stdout);
    let err_stdout_json: serde_json::Value = serde_json::from_str(err_stdout.trim())
        .unwrap_or_else(|e| panic!("expected JSON error envelope on stdout ({e}):\n{err_stdout}"));
    assert_eq!(err_stdout_json["success"], false);
    assert!(
        err_stdout_json["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("pnpm.packageExtensions")),
        "stdout JSON error envelope must explain the packageExtensions conflict: {err_stdout_json:#}"
    );
}

#[tokio::test]
async fn install_honors_pnpm_package_extensions_directly_without_drift_warning() {
    let mock = MockRegistry::start().await;
    for name in ["consumer-pkg", "helper-pkg"] {
        mock.with_manifest_package(serde_json::json!({ "name": name, "version": "1.0.0" }), &[])
            .await;
    }

    let project = TempProject::empty(
        r#"{
            "name": "direct-pnpm-ext",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            },
            "pnpm": {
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

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("direct pnpm.packageExtensions install");
    assert!(
        out.status.success(),
        "install failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("pnpm.packageExtensions"),
        "direct pnpm.packageExtensions must not emit drift warning:\n{stderr}"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("name = \"helper-pkg\""),
        "helper-pkg injected by pnpm.packageExtensions must be locked:\n{lockfile}"
    );
}

#[tokio::test]
async fn install_re_resolves_when_lockfile_lacks_package_extensions_fingerprint() {
    let mock = MockRegistry::start().await;
    for name in ["consumer-pkg", "helper-pkg"] {
        mock.with_manifest_package(serde_json::json!({ "name": name, "version": "1.0.0" }), &[])
            .await;
    }

    let project = TempProject::empty(
        r#"{
            "name": "legacy-v3-proof-ext",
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

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("initial install");
    assert!(
        first.status.success(),
        "initial install must succeed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Strip `package-extensions-fingerprint` from `lpm.lock` and downgrade the
    // cached proof line to `f:v3:` to simulate a pre-extensions install state.
    let lock_path = project.path().join("lpm.lock");
    let lock_text = std::fs::read_to_string(&lock_path).unwrap();
    assert!(lock_text.contains("package-extensions-fingerprint ="));
    let stripped_lock: String = lock_text
        .lines()
        .filter(|line| {
            !line
                .trim_start()
                .starts_with("package-extensions-fingerprint")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&lock_path, stripped_lock).unwrap();

    let hash_path = project.path().join(".lpm/install-hash");
    if let Ok(hash_text) = std::fs::read_to_string(&hash_path) {
        let downgraded = hash_text
            .replace("f:v5:", "f:v3:")
            .replace("f:v4:", "f:v3:");
        std::fs::write(&hash_path, downgraded).unwrap();
    }

    let second = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("re-install after legacy state");
    assert!(
        second.status.success(),
        "re-install must succeed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let restored_lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(
        restored_lock.contains("package-extensions-fingerprint ="),
        "re-install must re-resolve and restore package-extensions-fingerprint:\n{restored_lock}"
    );
}

#[tokio::test]
async fn pnpm_package_extensions_keeps_existing_manifest_dependency_and_adds_missing_ones() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "existing-dep",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "existing-dep",
            "version": "2.0.0"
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
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0",
            "dependencies": {
                "existing-dep": "1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "pnpm-ext-keep-existing",
            "version": "1.0.0",
            "dependencies": {
                "consumer-pkg": "^1.0.0"
            }
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        concat!(
            "packageExtensions:\n",
            "  consumer-pkg:\n",
            "    dependencies:\n",
            "      existing-dep: '2.0.0'\n",
            "      helper-pkg: '^1.0.0'\n",
        ),
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with pnpm-workspace.yaml packageExtensions");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "pnpm-workspace.yaml packageExtensions must keep existing manifest dependency instead of failing:\n{stderr}"
    );
    let lock = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock.contains("existing-dep@1.0.0")
            || lock.contains("name = \"existing-dep\"\nversion = \"1.0.0\""),
        "manifest's existing-dep@1.0.0 must be preserved:\n{lock}"
    );
    assert!(
        !lock.contains("existing-dep@2.0.0")
            && !lock.contains("name = \"existing-dep\"\nversion = \"2.0.0\""),
        "pnpm packageExtensions must not overwrite existing manifest dependency to 2.0.0:\n{lock}"
    );
    assert!(
        lock.contains("helper-pkg"),
        "missing helper-pkg declared in pnpm packageExtensions must still be added:\n{lock}"
    );
}
