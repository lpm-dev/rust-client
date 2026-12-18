#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball, make_tarball_from_pkg_json,
};
use support::{TempProject, lpm, lpm_with_registry};

const INSTALL_ARGS: &[&str] = &["install", "--no-skills", "--no-audit-after-install"];

async fn publish_versions(mock: &MockRegistry, name: &str, versions: &[(&str, serde_json::Value)]) {
    let mut versions_map = serde_json::Map::new();
    let mut tarballs = Vec::with_capacity(versions.len());
    let mut latest = "";
    for (ver, mut manifest) in versions.iter().cloned() {
        latest = ver;
        let tgz = make_tarball(name, ver);
        let integrity = compute_integrity(&tgz);
        let tarball_url = mock.tarball_url(name, ver);
        let obj = manifest.as_object_mut().expect("manifest object");
        obj.insert("name".to_string(), serde_json::json!(name));
        obj.insert("version".to_string(), serde_json::json!(ver));
        obj.insert(
            "dist".to_string(),
            serde_json::json!({
                "tarball": tarball_url,
                "integrity": integrity,
            }),
        );
        versions_map.insert(ver.to_string(), manifest);
        tarballs.push((ver, tgz));
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": serde_json::Value::Object(versions_map),
    });
    mock.with_package_metadata_and_tarballs(name, metadata, &tarballs)
        .await;
}

#[tokio::test]
async fn parent_version_range_and_comparator_gt_override_targets_only_matching_parent_version() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "leaf-pkg",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "parent-pkg",
        &[
            (
                "1.0.0",
                serde_json::json!({ "dependencies": { "leaf-pkg": "^1.0.0" } }),
            ),
            (
                "2.0.0",
                serde_json::json!({ "dependencies": { "leaf-pkg": "^1.0.0" } }),
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrapper-v1",
            "version": "1.0.0",
            "dependencies": { "parent-pkg": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrapper-v2",
            "version": "1.0.0",
            "dependencies": { "parent-pkg": "2.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "parent-range-override-test",
            "version": "1.0.0",
            "dependencies": {
                "wrapper-v1": "1.0.0",
                "wrapper-v2": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "parent-pkg@>=1.0.0 <2.0.0>leaf-pkg@>=1.0.0": "2.0.0"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with parent range override");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("version = \"2.0.0\"") && lockfile.contains("version = \"1.0.0\""),
        "lockfile must contain both leaf-pkg@2.0.0 (under parent@1) and leaf-pkg@1.0.0 (under parent@2):\n{lockfile}"
    );
    let graph_out = lpm(&project)
        .args(["graph", "--why", "leaf-pkg", "--json"])
        .output()
        .expect("graph why json");
    assert!(graph_out.status.success());
    let graph_json: serde_json::Value = serde_json::from_slice(&graph_out.stdout).unwrap();
    let paths = graph_json["paths"].as_array().expect("paths array");
    let has_path = |expected_parent: &str, expected_leaf: &str| {
        paths.iter().any(|path| {
            let steps: Vec<&str> = path
                .as_array()
                .expect("path array")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            steps
                .windows(2)
                .any(|w| w[0] == expected_parent && w[1] == expected_leaf)
        })
    };
    assert!(
        has_path("parent-pkg@1.0.0", "leaf-pkg@2.0.0"),
        "parent@1.0.0 must resolve overridden leaf-pkg@2.0.0 on the same path:\n{graph_json}"
    );
    assert!(
        has_path("parent-pkg@2.0.0", "leaf-pkg@1.0.0"),
        "parent@2.0.0 must keep natural leaf-pkg@1.0.0 on the same path:\n{graph_json}"
    );
    assert!(
        !has_path("parent-pkg@2.0.0", "leaf-pkg@2.0.0"),
        "parent@2.0.0 must not receive overridden leaf-pkg@2.0.0:\n{graph_json}"
    );
}

#[tokio::test]
async fn dollar_root_reference_expands_catalog_and_invalidates_lockfile_when_root_changes() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "shared-lib",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
            ("3.0.0", serde_json::json!({})),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0",
            "dependencies": { "shared-lib": "^1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "dollar-ref-override-test",
            "version": "1.0.0",
            "catalogs": {
                "default": {
                    "shared-lib": "^2.0.0"
                }
            },
            "dependencies": {
                "shared-lib": "catalog:",
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "consumer-pkg>shared-lib": "$shared-lib"
                }
            }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("first install with $shared-lib");
    assert!(
        first.status.success(),
        "first install must succeed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let lock_v2 = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock_v2.contains("version = \"2.0.0\""),
        "consumer-pkg>shared-lib must resolve to 2.0.0 via $shared-lib -> catalog:\n{lock_v2}"
    );
    assert!(
        !lock_v2.contains("name = \"shared-lib\"\nversion = \"1.0.0\""),
        "shared-lib@1.0.0 must not be installed:\n{lock_v2}"
    );

    // Changing the catalog target for `shared-lib` changes the expanded `$shared-lib` override,
    // which must fail `--frozen-lockfile` and re-resolve to 3.0.0 on plain install.
    project.write_file(
        "package.json",
        r#"{
            "name": "dollar-ref-override-test",
            "version": "1.0.0",
            "catalogs": {
                "default": {
                    "shared-lib": "^3.0.0"
                }
            },
            "dependencies": {
                "shared-lib": "catalog:",
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "consumer-pkg>shared-lib": "$shared-lib"
                }
            }
        }"#,
    );

    let frozen = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--frozen-lockfile", "--linker", "isolated"])
        .output()
        .expect("frozen install after $ref target change");
    assert!(
        !frozen.status.success(),
        "frozen lockfile must fail when $shared-lib expands to a different range"
    );

    let second = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("re-install after $ref target change");
    assert!(
        second.status.success(),
        "second install must succeed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let lock_v3 = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock_v3.contains("version = \"3.0.0\""),
        "consumer-pkg>shared-lib must re-resolve to 3.0.0:\n{lock_v3}"
    );
}

#[tokio::test]
async fn transitive_removal_skips_metadata_fetch_reports_in_graph_why_and_suppresses_strict_peers()
{
    let mock = MockRegistry::start().await;
    // Notice `unpublished-broken-dep` and `removed-peer` are NEVER published to the mock registry:
    // unconditional `"-"` removal must drop them BEFORE any metadata fetch!
    mock.with_manifest_package(
        serde_json::json!({
            "name": "parent-with-dead-dep",
            "version": "1.0.0",
            "dependencies": {
                "unpublished-broken-dep": "^1.0.0",
                "kept-dep": "^1.0.0"
            },
            "peerDependencies": {
                "removed-peer": "^1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "kept-dep", "version": "1.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "removal-override-test",
            "version": "1.0.0",
            "dependencies": {
                "parent-with-dead-dep": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "unpublished-broken-dep": "-",
                    "parent-with-dead-dep>removed-peer": "-"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated", "--strict-peer-dependencies"])
        .output()
        .expect("install with transitive removals");
    assert!(
        out.status.success(),
        "install must succeed without fetching removed packages or failing strict peers:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(lockfile.contains("name = \"kept-dep\""));
    assert!(
        !lockfile.contains("name = \"unpublished-broken-dep\""),
        "removed package must not appear in [[packages]]:\n{lockfile}"
    );
    assert!(
        !lockfile.contains("name = \"removed-peer\""),
        "removed peer must not appear in [[packages]]:\n{lockfile}"
    );

    // Clean `node_modules` and replay offline with `--frozen-lockfile --strict-peer-dependencies`
    // to confirm lockfile peer replay also honors `"-"` peer removal.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let replay = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args([
            "--offline",
            "--frozen-lockfile",
            "--linker",
            "isolated",
            "--strict-peer-dependencies",
        ])
        .output()
        .expect("offline strict peer replay with removed peer");
    assert!(
        replay.status.success(),
        "offline strict peer replay must succeed with removed peer:\n{}",
        String::from_utf8_lossy(&replay.stderr)
    );

    // `lpm graph --why unpublished-broken-dep` must report the override removal instead of
    // claiming the package is merely absent.
    let why_text_out = lpm(&project)
        .args(["graph", "--why", "unpublished-broken-dep"])
        .output()
        .expect("graph why text");
    assert!(why_text_out.status.success());
    let why_text = String::from_utf8_lossy(&why_text_out.stdout);
    assert!(
        why_text.contains("was removed from your dependency tree by override"),
        "expected removal explanation in graph --why output:\n{why_text}"
    );
    assert!(why_text.contains("lpm.overrides"), "{why_text}");

    let why_json_out = lpm(&project)
        .args(["graph", "--why", "unpublished-broken-dep", "--json"])
        .output()
        .expect("graph why json");
    assert!(why_json_out.status.success());
    let why_json: serde_json::Value = serde_json::from_slice(&why_json_out.stdout).unwrap();
    assert_eq!(why_json["target"], "unpublished-broken-dep");
    assert_eq!(why_json["found"], false);
    assert_eq!(why_json["path_count"], 0);
    assert_eq!(why_json["applied_overrides"][0]["to_version"], "-");
    insta::assert_json_snapshot!("graph_why_removed_by_override", why_json);
}

#[tokio::test]
async fn range_qualified_removal_drops_only_matching_natural_versions() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "sub-pkg",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "old-consumer",
            "version": "1.0.0",
            "dependencies": { "sub-pkg": "^1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "new-consumer",
            "version": "1.0.0",
            "dependencies": { "sub-pkg": "^2.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "range-removal-test",
            "version": "1.0.0",
            "dependencies": {
                "old-consumer": "^1.0.0",
                "new-consumer": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "sub-pkg@<2.0.0": "-"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with range-qualified removal");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("name = \"sub-pkg\"\nversion = \"2.0.0\""),
        "sub-pkg@2.0.0 must be kept:\n{lockfile}"
    );
    assert!(
        !lockfile.contains("name = \"sub-pkg\"\nversion = \"1.0.0\""),
        "sub-pkg@1.0.0 must be removed by sub-pkg@<2.0.0: '-':\n{lockfile}"
    );
}

#[tokio::test]
async fn direct_root_removal_and_pubgrub_fallback_fail_closed() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "direct-pkg", "version": "1.0.0" }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "parent-pkg",
            "version": "1.0.0",
            "dependencies": { "direct-pkg": "^1.0.0" }
        }),
        &[],
    )
    .await;

    // 1. Direct root removal must fail closed with a clear message.
    let direct_proj = TempProject::empty(
        r#"{
            "name": "direct-removal-fail",
            "version": "1.0.0",
            "dependencies": {
                "direct-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "direct-pkg": "-"
                }
            }
        }"#,
    );
    let direct_out = lpm_with_registry(&direct_proj, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("direct removal install");
    assert!(!direct_out.status.success());
    let direct_stderr = String::from_utf8_lossy(&direct_out.stderr);
    assert!(
        direct_stderr.contains("cannot remove direct dependency"),
        "expected direct-dependency removal error, got:\n{direct_stderr}"
    );

    // 2. PubGrub fallback must fail closed for `"-"` removals and parent version ranges.
    let pubgrub_proj = TempProject::empty(
        r#"{
            "name": "pubgrub-fail-closed",
            "version": "1.0.0",
            "dependencies": {
                "parent-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "parent-pkg@1>direct-pkg": "-"
                }
            }
        }"#,
    );
    let pubgrub_out = lpm_with_registry(&pubgrub_proj, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .args(INSTALL_ARGS)
        .output()
        .expect("pubgrub fallback install");
    assert!(!pubgrub_out.status.success());
    let pubgrub_stderr = String::from_utf8_lossy(&pubgrub_out.stderr);
    assert!(
        pubgrub_stderr.contains("default resolver"),
        "expected default-resolver error under LPM_RESOLVER=pubgrub, got:\n{pubgrub_stderr}"
    );
}

#[tokio::test]
async fn range_qualified_peer_removal_survives_warm_and_offline_strict_peer_replay() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "legacy-peer",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin-host",
            "version": "1.0.0",
            "peerDependencies": {
                "legacy-peer": "^1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "range-peer-removal-replay",
            "version": "1.0.0",
            "dependencies": {
                "plugin-host": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "plugin-host>legacy-peer@1": "-"
                }
            }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated", "--strict-peer-dependencies"])
        .output()
        .expect("fresh install with range-qualified peer removal");
    assert!(
        first.status.success(),
        "fresh install must succeed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("[removed-peers]"),
        "lockfile must persist removed-peers table:\n{lockfile}"
    );
    assert!(
        !lockfile.contains("name = \"legacy-peer\""),
        "removed peer must not appear in lockfile packages:\n{lockfile}"
    );

    // Warm online lockfile replay with `--strict-peer-dependencies`.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let warm = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args([
            "--frozen-lockfile",
            "--linker",
            "isolated",
            "--strict-peer-dependencies",
        ])
        .output()
        .expect("warm strict peer replay");
    assert!(
        warm.status.success(),
        "warm strict peer replay must succeed:\n{}",
        String::from_utf8_lossy(&warm.stderr)
    );

    // Offline frozen lockfile replay with `--strict-peer-dependencies`.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let offline = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args([
            "--offline",
            "--frozen-lockfile",
            "--linker",
            "isolated",
            "--strict-peer-dependencies",
        ])
        .output()
        .expect("offline strict peer replay");
    assert!(
        offline.status.success(),
        "offline strict peer replay must succeed:\n{}",
        String::from_utf8_lossy(&offline.stderr)
    );
}

#[tokio::test]
async fn auto_installed_peer_honors_specific_override_exception_over_global_removal() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "bar", &[("1.0.0", serde_json::json!({}))]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "foo",
            "version": "1.0.0",
            "peerDependencies": {
                "bar": "^1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "peer-exception-over-global-removal",
            "version": "1.0.0",
            "dependencies": {
                "foo": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "bar": "-",
                    "foo>bar": "1.0.0"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with peer exception over global removal");
    assert!(
        out.status.success(),
        "peer exception foo>bar=1.0.0 over global bar=- must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("name = \"bar\"\nversion = \"1.0.0\""),
        "bar@1.0.0 must be installed for foo:\n{lockfile}"
    );
}

#[tokio::test]
async fn removal_drops_file_dep_transitive_while_rejecting_direct_file_root_removal() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "kept-local-dep", "version": "1.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "file-dep-transitive-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-pkg": "file:./local-pkg"
            },
            "lpm": {
                "overrides": {
                    "dead-local-transitive": "-"
                }
            }
        }"#,
    );
    project.write_file(
        "local-pkg/package.json",
        r#"{
            "name": "local-pkg",
            "version": "1.0.0",
            "dependencies": {
                "dead-local-transitive": "^1.0.0",
                "kept-local-dep": "^1.0.0"
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install removing transitive of file: dep");
    assert!(
        out.status.success(),
        "removing transitive dep of local file: package must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(lockfile.contains("name = \"kept-local-dep\""));
    assert!(!lockfile.contains("name = \"dead-local-transitive\""));

    // Direct `file:` root removal must fail closed.
    let direct_file = TempProject::empty(
        r#"{
            "name": "direct-file-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-pkg": "file:./local-pkg"
            },
            "lpm": {
                "overrides": {
                    "local-pkg": "-"
                }
            }
        }"#,
    );
    direct_file.write_file(
        "local-pkg/package.json",
        r#"{ "name": "local-pkg", "version": "1.0.0" }"#,
    );
    let direct_out = lpm_with_registry(&direct_file, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install removing direct file: root");
    assert!(!direct_out.status.success());
    let stderr = String::from_utf8_lossy(&direct_out.stderr);
    assert!(
        stderr.contains("cannot remove direct dependency"),
        "expected direct dependency error, got:\n{stderr}"
    );
}

#[tokio::test]
async fn upgrade_dry_run_supports_dollar_ref_and_does_not_skip_referenced_root_dependency() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "shared-lib",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.2.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "upgrade-dollar-ref-test",
            "version": "1.0.0",
            "dependencies": {
                "shared-lib": "1.0.0"
            },
            "overrides": {
                "shared-lib": "$shared-lib"
            }
        }"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("initial install before upgrade");
    assert!(
        install_out.status.success(),
        "initial install must succeed:\n{}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    project.write_file(
        "package.json",
        r#"{
            "name": "upgrade-dollar-ref-test",
            "version": "1.0.0",
            "dependencies": {
                "shared-lib": "^1.0.0"
            },
            "overrides": {
                "shared-lib": "$shared-lib"
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--dry-run", "--json"])
        .output()
        .expect("upgrade --dry-run with $shared-lib override");
    assert!(
        out.status.success(),
        "upgrade --dry-run must accept $shared-lib override:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let packages = json["packages"].as_array().expect("packages array");
    assert!(
        packages
            .iter()
            .any(|item| item["name"] == "shared-lib" && item["to"] == "1.2.0"),
        "shared-lib must still be offered for upgrade when self-referenced via $shared-lib:\n{json}"
    );
}

#[tokio::test]
async fn clean_clone_lockfile_replay_explains_removal_and_unpublished_package_with_range_exception()
{
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "parent-pkg",
            "version": "1.0.0",
            "dependencies": {
                "ghost-dep": "^1.0.0",
                "kept-dep": "^1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "kept-dep", "version": "1.0.0" }),
        &[],
    )
    .await;

    // `ghost-dep` is unpublished (404), and `"ghost-dep@2": "2.0.1"` defers unconditional
    // removal. On 404, fallback to `"ghost-dep": "-"` must still remove it cleanly.
    let project = TempProject::empty(
        r#"{
            "name": "clean-clone-why-removal",
            "version": "1.0.0",
            "dependencies": {
                "parent-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "ghost-dep": "-",
                    "ghost-dep@2": "2.0.1"
                }
            }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated", "--json"])
        .output()
        .expect("install with removal and range exception on unpublished dep");
    assert!(
        first.status.success(),
        "install must succeed by falling back to '-' on 404:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let install_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(install_json["applied_overrides"][0]["package"], "ghost-dep");
    assert_eq!(install_json["applied_overrides"][0]["to_version"], "-");
    insta::assert_json_snapshot!(
        "install_json_applied_overrides_removal",
        install_json["applied_overrides"]
    );

    // Simulate a clean clone: delete `.lpm/` and `node_modules/`, keep `lpm.lock`, and replay.
    let lpm_dir = project.path().join(".lpm");
    if lpm_dir.exists() {
        std::fs::remove_dir_all(&lpm_dir).unwrap();
    }
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    let replay = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--frozen-lockfile", "--linker", "isolated"])
        .output()
        .expect("clean clone replay");
    assert!(
        replay.status.success(),
        "clean clone replay must succeed:\n{}",
        String::from_utf8_lossy(&replay.stderr)
    );

    let why_text = lpm(&project)
        .args(["graph", "--why", "ghost-dep"])
        .output()
        .expect("graph why after clean clone");
    assert!(why_text.status.success());
    let stdout = String::from_utf8_lossy(&why_text.stdout);
    assert!(
        stdout.contains("was removed from your dependency tree by override"),
        "clean clone graph --why must still explain the removal:\n{stdout}"
    );
}

#[tokio::test]
async fn dollar_ref_to_latest_dist_tag_honors_latest_tag_ceiling() {
    let mock = MockRegistry::start().await;
    let mut versions_map = serde_json::Map::new();
    let mut tarballs = Vec::new();
    for ver in ["1.0.0", "2.0.0"] {
        let tgz = make_tarball("tagged-lib", ver);
        let integrity = compute_integrity(&tgz);
        versions_map.insert(
            ver.to_string(),
            serde_json::json!({
                "name": "tagged-lib",
                "version": ver,
                "dist": {
                    "tarball": mock.tarball_url("tagged-lib", ver),
                    "integrity": integrity,
                }
            }),
        );
        tarballs.push((ver, tgz));
    }
    mock.with_package_metadata_and_tarballs(
        "tagged-lib",
        serde_json::json!({
            "name": "tagged-lib",
            "dist-tags": { "latest": "1.0.0" },
            "versions": serde_json::Value::Object(versions_map),
        }),
        &tarballs,
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-pkg",
            "version": "1.0.0",
            "dependencies": { "tagged-lib": "^2.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "dollar-ref-latest-dist-tag",
            "version": "1.0.0",
            "dependencies": {
                "tagged-lib": "latest",
                "consumer-pkg": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "consumer-pkg>tagged-lib": "$tagged-lib"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with $tagged-lib referencing latest");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lockfile.contains("name = \"tagged-lib\"\nversion = \"1.0.0\""),
        "consumer-pkg>tagged-lib must resolve to latest tag 1.0.0:\n{lockfile}"
    );
    assert!(
        !lockfile.contains("name = \"tagged-lib\"\nversion = \"2.0.0\""),
        "tagged-lib@2.0.0 exceeds latest dist-tag and must not be installed:\n{lockfile}"
    );
}

#[tokio::test]
async fn file_dependency_with_conflicting_peer_requirement_installs_without_overrides() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "rx",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin",
            "version": "1.0.0",
            "peerDependencies": { "rx": "^2.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "file-dep-peer-no-override",
            "version": "1.0.0",
            "dependencies": {
                "local-pkg": "file:./local-pkg",
                "plugin": "^1.0.0"
            }
        }"#,
    );
    project.write_file(
        "local-pkg/package.json",
        r#"{
            "name": "local-pkg",
            "version": "1.0.0",
            "dependencies": { "rx": "1.0.0" }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install file dep with peer conflict");
    assert!(
        out.status.success(),
        "install must succeed without lockfile validation failure:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn parent_ranged_path_removal_matches_promoted_file_dependency() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "kept-dep", "version": "1.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "file-dep-parent-ranged-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-pkg": "file:./local-pkg"
            },
            "lpm": {
                "overrides": {
                    "local-pkg@1>dead-dep": "-"
                }
            }
        }"#,
    );
    project.write_file(
        "local-pkg/package.json",
        r#"{
            "name": "local-pkg",
            "version": "1.0.0",
            "dependencies": {
                "dead-dep": "^1.0.0",
                "kept-dep": "^1.0.0"
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("install with parent-ranged removal on file dep");
    assert!(
        out.status.success(),
        "local-pkg@1>dead-dep: '-' must remove promoted dep from file:./local-pkg:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(lockfile.contains("name = \"kept-dep\""));
    assert!(!lockfile.contains("name = \"dead-dep\""));
}

#[tokio::test]
async fn uninstall_prunes_removed_peers_without_leaving_dangling_lockfile_entries() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "legacy-peer", &[("1.0.0", serde_json::json!({}))]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin-host",
            "version": "1.0.0",
            "peerDependencies": { "legacy-peer": "^1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "other-dep", "version": "1.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "uninstall-removed-peers-test",
            "version": "1.0.0",
            "dependencies": {
                "plugin-host": "^1.0.0",
                "other-dep": "^1.0.0"
            },
            "lpm": {
                "overrides": {
                    "plugin-host>legacy-peer@1": "-"
                }
            }
        }"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated", "--strict-peer-dependencies"])
        .output()
        .expect("initial install");
    assert!(install_out.status.success());

    let uninstall_out = lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "plugin-host"])
        .output()
        .expect("uninstall plugin-host");
    assert!(
        uninstall_out.status.success(),
        "uninstall must prune removed-peers cleanly:\n{}",
        String::from_utf8_lossy(&uninstall_out.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(!lockfile.contains("[removed-peers]"), "{lockfile}");

    // Removing the final dependency must also clear removed-peers cleanly.
    let uninstall_all = lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "other-dep"])
        .output()
        .expect("uninstall remaining dep");
    assert!(
        uninstall_all.status.success(),
        "uninstalling final dep must succeed:\n{}",
        String::from_utf8_lossy(&uninstall_all.stderr)
    );
}

#[tokio::test]
async fn tampered_removed_peers_without_manifest_override_fails_strict_peer_replay() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "plugin-host",
            "version": "1.0.0",
            "peerDependencies": { "missing-peer": "^1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "tampered-removed-peers-test",
            "version": "1.0.0",
            "dependencies": {
                "plugin-host": "^1.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args(["--linker", "isolated"])
        .output()
        .expect("non-strict install");
    assert!(
        install_out.status.success(),
        "non-strict install must succeed:\n{}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // Tamper lpm.lock to add `[removed-peers]` for `plugin-host` even though the
    // manifest declares NO `"-"` override.
    let lock_path = project.path().join("lpm.lock");
    let mut lockfile =
        lpm_lockfile::Lockfile::from_toml(&std::fs::read_to_string(&lock_path).unwrap()).unwrap();
    let host_id = lockfile
        .packages
        .iter()
        .find(|p| p.name == "plugin-host")
        .and_then(|p| p.instance_id)
        .expect("plugin-host instance id");
    lockfile
        .removed_peers
        .insert(host_id, vec!["missing-peer".to_string()]);
    std::fs::write(&lock_path, lockfile.to_toml().unwrap()).unwrap();

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let replay = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .args([
            "--offline",
            "--frozen-lockfile",
            "--linker",
            "isolated",
            "--strict-peer-dependencies",
        ])
        .output()
        .expect("offline strict peer replay with tampered removed-peers");
    assert!(
        !replay.status.success(),
        "tampered removed-peers without manifest override must fail strict replay"
    );
}

#[tokio::test]
async fn upgrade_dry_run_supports_pnpm_workspace_yaml_catalog_overrides() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "shared-lib",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.2.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "app-dep",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.1.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-yaml-catalog-upgrade",
            "version": "1.0.0",
            "dependencies": {
                "app-dep": "1.0.0"
            },
            "overrides": {
                "shared-lib": "catalog:"
            }
        }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - \"packages/*\"\ncatalog:\n  shared-lib: \"^1.0.0\"\n",
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0" }"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("initial install");
    assert!(
        install_out.status.success(),
        "initial install must succeed:\n{}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    project.write_file(
        "package.json",
        r#"{
            "name": "ws-yaml-catalog-upgrade",
            "version": "1.0.0",
            "dependencies": {
                "app-dep": "^1.0.0"
            },
            "overrides": {
                "shared-lib": "catalog:"
            }
        }"#,
    );

    let upgrade_out = lpm_with_registry(&project, &mock.url())
        .args(["upgrade", "--dry-run", "--json"])
        .output()
        .expect("upgrade --dry-run with pnpm-workspace.yaml catalog override");
    assert!(
        upgrade_out.status.success(),
        "upgrade --dry-run must read pnpm-workspace.yaml catalogs:\n{}",
        String::from_utf8_lossy(&upgrade_out.stderr)
    );
}

#[tokio::test]
async fn two_file_parents_with_distinct_path_overrides_install_both_versions_deterministically() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "two-file-parents-app",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a",
                "local-b": "file:./local-b"
            },
            "lpm": {
                "overrides": {
                    "local-a@1>child": "1.0.0",
                    "local-b@1>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{
            "name": "local-a",
            "version": "1.0.0",
            "dependencies": { "child": "*" }
        }"#,
    );
    project.write_file(
        "local-b/package.json",
        r#"{
            "name": "local-b",
            "version": "1.0.0",
            "dependencies": { "child": "*" }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install two file parents with distinct path overrides");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lock = std::fs::read_to_string(project.path().join("lpm.lock")).expect("read lpm.lock");
    assert!(
        lock.contains("name = \"child\"")
            && lock.contains("version = \"1.0.0\"")
            && lock.contains("version = \"2.0.0\""),
        "both child@1.0.0 and child@2.0.0 must be installed in lpm.lock:\n{lock}"
    );
    let local_a_dir = std::fs::canonicalize(project.path().join("node_modules/local-a"))
        .expect("canonicalize node_modules/local-a");
    let local_b_dir = std::fs::canonicalize(project.path().join("node_modules/local-b"))
        .expect("canonicalize node_modules/local-b");
    let a_child_ver = std::fs::read_to_string(
        local_a_dir
            .parent()
            .expect("local-a parent dir")
            .join("child/package.json"),
    )
    .expect("read local-a sibling child package.json");
    let b_child_ver = std::fs::read_to_string(
        local_b_dir
            .parent()
            .expect("local-b parent dir")
            .join("child/package.json"),
    )
    .expect("read local-b sibling child package.json");
    assert!(
        a_child_ver.contains("\"1.0.0\""),
        "local-a must receive child@1.0.0:\n{a_child_ver}"
    );
    assert!(
        b_child_ver.contains("\"2.0.0\""),
        "local-b must receive child@2.0.0:\n{b_child_ver}"
    );
}

#[tokio::test]
async fn scoped_removal_on_one_file_parent_keeps_other_file_parent_dependency() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "shared-child", &[("1.0.0", serde_json::json!({}))]).await;

    let project = TempProject::empty(
        r#"{
            "name": "scoped-file-removal-app",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a",
                "local-b": "file:./local-b"
            },
            "lpm": {
                "overrides": {
                    "local-a@1>shared-child": "-"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{
            "name": "local-a",
            "version": "1.0.0",
            "dependencies": { "shared-child": "^1.0.0" }
        }"#,
    );
    project.write_file(
        "local-b/package.json",
        r#"{
            "name": "local-b",
            "version": "1.0.0",
            "dependencies": { "shared-child": "^1.0.0" }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install scoped file removal");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let local_a_dir = std::fs::canonicalize(project.path().join("node_modules/local-a"))
        .expect("canonicalize node_modules/local-a");
    let local_b_dir = std::fs::canonicalize(project.path().join("node_modules/local-b"))
        .expect("canonicalize node_modules/local-b");
    assert!(
        !local_a_dir
            .parent()
            .expect("local-a parent dir")
            .join("shared-child")
            .exists(),
        "local-a must have shared-child removed"
    );
    assert!(
        local_b_dir
            .parent()
            .expect("local-b parent dir")
            .join("shared-child/package.json")
            .exists(),
        "local-b must retain shared-child"
    );
}

#[tokio::test]
async fn archive_dependency_honors_parent_ranged_path_removal() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "kept-child", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(&mock, "dead-child", &[("1.0.0", serde_json::json!({}))]).await;

    let archive_bytes = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "archive-pkg",
            "version": "1.0.0",
            "dependencies": {
                "kept-child": "^1.0.0",
                "dead-child": "^1.0.0"
            }
        }),
        &[],
    );
    let project = TempProject::empty(
        r#"{
            "name": "archive-removal-app",
            "version": "1.0.0",
            "dependencies": {
                "archive-pkg": "file:./archive-pkg.tgz"
            },
            "lpm": {
                "overrides": {
                    "archive-pkg@1>dead-child": "-"
                }
            }
        }"#,
    );
    std::fs::write(project.path().join("archive-pkg.tgz"), archive_bytes)
        .expect("write archive-pkg.tgz");

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install archive with parent-ranged removal");
    assert!(
        out.status.success(),
        "archive install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lock = std::fs::read_to_string(project.path().join("lpm.lock")).expect("read lpm.lock");
    assert!(
        lock.contains("name = \"kept-child\""),
        "kept-child must remain installed:\n{lock}"
    );
    assert!(
        !lock.contains("name = \"dead-child\""),
        "dead-child must be removed from archive dependency:\n{lock}"
    );
}

#[tokio::test]
async fn workspace_member_promoted_dependency_can_be_removed_without_direct_root_error() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "kept-dep", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(&mock, "dead-dep", &[("1.0.0", serde_json::json!({}))]).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-root-removal",
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        r#"{
            "name": "member-a",
            "version": "1.0.0",
            "dependencies": {
                "kept-dep": "^1.0.0",
                "dead-dep": "^1.0.0"
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "member-a": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": {
                    "injected": true
                }
            },
            "lpm": {
                "overrides": {
                    "dead-dep": "-"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--filter",
            "app",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install workspace consumer with removal on sibling member dep");
    assert!(
        out.status.success(),
        "removing a workspace-member dependency promoted into consumer root must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let overrides_state = std::fs::read_to_string(
        project
            .path()
            .join("packages/app/.lpm/overrides-state.json"),
    )
    .expect("read packages/app/.lpm/overrides-state.json");
    assert!(
        overrides_state.contains("\"package\": \"dead-dep\"")
            && overrides_state.contains("\"to_version\": \"-\""),
        "app overrides-state.json must record dead-dep removal:\n{overrides_state}"
    );
    let injected_member_dir =
        std::fs::canonicalize(project.path().join("packages/app/node_modules/member-a"))
            .expect("canonicalize injected packages/app/node_modules/member-a");
    let injected_siblings = injected_member_dir
        .parent()
        .expect("injected member-a parent dir");
    assert!(
        injected_siblings.join("kept-dep/package.json").exists(),
        "kept-dep must remain linked alongside injected member-a"
    );
    assert!(
        !injected_siblings.join("dead-dep").exists(),
        "dead-dep must be removed from injected member-a"
    );
}

#[tokio::test]
async fn finalized_dollar_ref_rejects_range_qualified_stale_override_while_allowing_exceptions_and_fallback()
 {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-child",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^1.0.0" } }),
        )],
    )
    .await;

    // 1. Range-qualified $anchor (`child@1: "$anchor"`) must NOT write stale child@2.0.0.
    let stale_project = TempProject::empty(
        r#"{
            "name": "range-qualified-finalize",
            "version": "1.0.0",
            "dependencies": {
                "host-child": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "child@1": "$anchor"
                }
            }
        }"#,
    );
    let stale_out = lpm_with_registry(&stale_project, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with child@1: $anchor");
    assert!(
        !stale_out.status.success(),
        "finalizing child@1: $anchor with stale child@2.0.0 must fail closed"
    );

    // 2. Higher-priority path exception (`host-child>child: "1.0.0"`) must NOT be falsely
    //    rejected when broad `child: "$child"` finalizes to `^2.0.0`.
    let exception_project = TempProject::empty(
        r#"{
            "name": "exception-finalize",
            "version": "1.0.0",
            "dependencies": {
                "host-child": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "child": "$child",
                    "host-child>child": "1.0.0"
                }
            }
        }"#,
    );
    let exc_out = lpm_with_registry(&exception_project, &mock.url())
        .args([
            "install",
            "child",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install child with higher-priority path exception");
    assert!(
        exc_out.status.success(),
        "higher-priority path exception must survive $child finalization:\n{}",
        String::from_utf8_lossy(&exc_out.stderr)
    );

    // 3. Unmatched override target fallback (no published bar satisfies ^2.0.0) must succeed
    //    when bar stays at its natural version (3.0.0).
    publish_versions(
        &mock,
        "foo-tag",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "bar-gap",
        &[
            ("1.0.0", serde_json::json!({})),
            ("3.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-gap",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "bar-gap": "*" } }),
        )],
    )
    .await;
    let fallback_project = TempProject::empty(
        r#"{
            "name": "unmatched-fallback-finalize",
            "version": "1.0.0",
            "dependencies": {
                "foo-tag": "^1.0.0",
                "host-gap": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "bar-gap": "$foo-tag"
                }
            }
        }"#,
    );
    let fb_out = lpm_with_registry(&fallback_project, &mock.url())
        .args([
            "install",
            "foo-tag@latest",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install foo-tag@latest with unmatched bar-gap override");
    assert!(
        fb_out.status.success(),
        "unmatched finalized override target must allow natural fallback version:\n{}",
        String::from_utf8_lossy(&fb_out.stderr)
    );
}

#[tokio::test]
async fn optional_file_parent_and_unrelated_path_override_preserve_optionality_and_shared_resolution()
 {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // 1. Optional file: parent with an unpublished child must still succeed even when
    //    an unrelated path override targets that child name.
    let optional_project = TempProject::empty(
        r#"{
            "name": "optional-file-parent-app",
            "version": "1.0.0",
            "optionalDependencies": {
                "local-opt": "file:./local-opt"
            },
            "lpm": {
                "overrides": {
                    "nobody>ghost-child": "1.0.0"
                }
            }
        }"#,
    );
    optional_project.write_file(
        "local-opt/package.json",
        r#"{
            "name": "local-opt",
            "version": "1.0.0",
            "dependencies": { "ghost-child": "^1.0.0" }
        }"#,
    );
    let opt_out = lpm_with_registry(&optional_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install optional file parent with unrelated path override");
    assert!(
        opt_out.status.success(),
        "optional file: parent must keep optionality under unrelated path override:\n{}",
        String::from_utf8_lossy(&opt_out.stderr)
    );

    // 2. Unrelated path override (`local-b@1>child`) must NOT split `local-a` away from
    //    the root's `child: ^1.0.0` constraint.
    let shared_project = TempProject::empty(
        r#"{
            "name": "unrelated-split-guard",
            "version": "1.0.0",
            "dependencies": {
                "child": "^1.0.0",
                "local-a": "file:./local-a",
                "local-b": "file:./local-b"
            },
            "lpm": {
                "overrides": {
                    "local-b@1>child": "2.0.0"
                }
            }
        }"#,
    );
    shared_project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );
    shared_project.write_file(
        "local-b/package.json",
        r#"{ "name": "local-b", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );
    let shared_out = lpm_with_registry(&shared_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install shared root child with local-b path override");
    assert!(
        shared_out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&shared_out.stderr)
    );
    let local_a_dir = std::fs::canonicalize(shared_project.path().join("node_modules/local-a"))
        .expect("canonicalize local-a");
    let local_a_child = std::fs::read_to_string(
        local_a_dir
            .parent()
            .expect("local-a parent")
            .join("child/package.json"),
    )
    .expect("read local-a sibling child");
    assert!(
        local_a_child.contains("\"1.0.0\""),
        "local-a must stay on root's child@1.0.0 rather than splitting to 2.0.0:\n{local_a_child}"
    );
}

#[tokio::test]
async fn file_dep_path_override_does_not_leak_into_file_peer_consumer_provider() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "file-peer-override-app",
            "version": "1.0.0",
            "dependencies": {
                "local-peer": "file:./local-peer",
                "local-dep": "file:./local-dep"
            },
            "lpm": {
                "overrides": {
                    "local-dep>child": "1.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-peer/package.json",
        r#"{ "name": "local-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );
    project.write_file(
        "local-dep/package.json",
        r#"{ "name": "local-dep", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install file peer alongside file dep path override");
    assert!(
        out.status.success(),
        "file peer consumer must not fail with ambiguous providers:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let local_dep = std::fs::canonicalize(project.path().join("node_modules/local-dep"))
        .expect("canonicalize local-dep");
    let local_peer = std::fs::canonicalize(project.path().join("node_modules/local-peer"))
        .expect("canonicalize local-peer");
    let dep_child: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(local_dep.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    let peer_child: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(local_peer.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        dep_child["version"], "1.0.0",
        "local-dep should receive its path-overridden version"
    );
    assert_eq!(
        peer_child["version"], "2.0.0",
        "local-peer should resolve its own natural provider without ambiguity or override leak"
    );
}

#[tokio::test]
async fn removed_injected_workspace_dependency_is_not_reattached_from_surviving_path_exception() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "child", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "host-keep",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^1.0.0" } }),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-reattach-guard",
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        r#"{
            "name": "member-a",
            "version": "1.0.0",
            "dependencies": { "child": "^1.0.0" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "member-a": "workspace:*",
                "host-keep": "1.0.0"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child": "-",
                    "host-keep>child": "1.0.0"
                }
            }
        }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--filter",
            "app",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install app with injected member removal and surviving host exception");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let injected_member_dir =
        std::fs::canonicalize(project.path().join("packages/app/node_modules/member-a"))
            .expect("canonicalize injected member-a");
    assert!(
        !injected_member_dir
            .parent()
            .expect("injected member-a parent")
            .join("child")
            .exists(),
        "removed child must not be silently reattached to injected member-a from host-keep"
    );
}

#[tokio::test]
async fn root_override_hit_does_not_mask_changed_dollar_ref_on_transitive_edge_during_finalize() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-q",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^2.0.0" } }),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "root-hit-isolation",
            "version": "1.0.0",
            "dependencies": {
                "child": "^1.0.0",
                "host-q": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with root child@1 override and broad child: $anchor");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("finalized override"),
        "root override hit must not mask host-q's changed child: $anchor override during finalization:\n{stderr}"
    );
}

#[tokio::test]
async fn ranged_removal_across_two_file_parents_does_not_reattach_surviving_host_version() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-v2",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^2.0.0" } }),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "two-file-ranged-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a",
                "local-b": "file:./local-b",
                "host-v2": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "child@1": "-"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "local-b/package.json",
        r#"{ "name": "local-b", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install two file parents with child@1 removal");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for local in ["local-a", "local-b"] {
        let dir = std::fs::canonicalize(project.path().join(format!("node_modules/{local}")))
            .expect("canonicalize local");
        assert!(
            !dir.parent().expect("parent").join("child").exists(),
            "{local} must not have child@2.0.0 reattached after child@1 removal"
        );
    }
}

#[tokio::test]
async fn split_file_removal_rebuilds_surviving_range_and_handles_peer_co_consumer() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // 1. local-a requires ^1, local-b requires ^2, local-a>child: "-" -> local-b must get 2.0.0.
    let range_project = TempProject::empty(
        r#"{
            "name": "split-range-rebuild",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a",
                "local-b": "file:./local-b"
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "-"
                }
            }
        }"#,
    );
    range_project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    range_project.write_file(
        "local-b/package.json",
        r#"{ "name": "local-b", "version": "1.0.0", "dependencies": { "child": "^2.0.0" } }"#,
    );
    let out = lpm_with_registry(&range_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install split range rebuild");
    assert!(
        out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let local_a = std::fs::canonicalize(range_project.path().join("node_modules/local-a"))
        .expect("canonicalize local-a");
    let local_b = std::fs::canonicalize(range_project.path().join("node_modules/local-b"))
        .expect("canonicalize local-b");
    assert!(!local_a.parent().unwrap().join("child").exists());
    let local_b_child =
        std::fs::read_to_string(local_b.parent().unwrap().join("child/package.json"))
            .expect("read local-b child");
    assert!(
        local_b_child.contains("\"2.0.0\""),
        "local-b must resolve its own ^2.0.0 range:\n{local_b_child}"
    );

    // 2. local-dep has dep on child, local-peer has peer on child, local-dep>child: "-".
    let peer_project = TempProject::empty(
        r#"{
            "name": "split-peer-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-dep": "file:./local-dep",
                "local-peer": "file:./local-peer"
            },
            "lpm": {
                "overrides": {
                    "local-dep>child": "-"
                }
            }
        }"#,
    );
    peer_project.write_file(
        "local-dep/package.json",
        r#"{ "name": "local-dep", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );
    peer_project.write_file(
        "local-peer/package.json",
        r#"{ "name": "local-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );
    let peer_out = lpm_with_registry(&peer_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install split peer removal");
    assert!(
        peer_out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&peer_out.stderr)
    );
    let local_dep = std::fs::canonicalize(peer_project.path().join("node_modules/local-dep"))
        .expect("canonicalize local-dep");
    assert!(
        !local_dep.parent().unwrap().join("child").exists(),
        "local-dep must have child removed even when local-peer declares child as a peer"
    );
}

#[tokio::test]
async fn optional_root_dep_restores_optionality_when_required_file_parent_splits() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // Root optionally depends on an unpublished range of `child` (`^9.0.0`), while
    // required `local-a` depends on `child: ^1.0.0` with a matching path override
    // `local-a>child: "2.0.0"`. After splitting `local-a` off, root's own `child`
    // must remain optional rather than failing the install.
    let project = TempProject::empty(
        r#"{
            "name": "optional-root-after-split",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a"
            },
            "optionalDependencies": {
                "child": "^9.0.0"
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install optional root dep with split required file parent");
    assert!(
        out.status.success(),
        "splitting required file parent must restore optionality on root's optionalDependency:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let local_a = std::fs::canonicalize(project.path().join("node_modules/local-a"))
        .expect("canonicalize local-a");
    let local_a_child =
        std::fs::read_to_string(local_a.parent().unwrap().join("child/package.json"))
            .expect("read local-a child");
    assert!(
        local_a_child.contains("\"2.0.0\""),
        "local-a must receive overridden child@2.0.0:\n{local_a_child}"
    );
}

#[tokio::test]
async fn finalize_validation_isolates_multi_version_parents_and_injected_workspace_members() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-mv",
        &[
            (
                "1.0.0",
                serde_json::json!({ "dependencies": { "child": "^1.0.0" } }),
            ),
            (
                "2.0.0",
                serde_json::json!({ "dependencies": { "child": "^2.0.0" } }),
            ),
        ],
    )
    .await;

    // 1. Multi-version parent: host-mv@1 -> child@1 (overridden 1->2), host-mv@2 -> child@2 (natural).
    //    Adding anchor@1 with child: "$anchor" must reject stale host-mv@2 -> child@2.
    let mv_project = TempProject::empty(
        r#"{
            "name": "multi-version-parent-finalize",
            "version": "1.0.0",
            "dependencies": {
                "h1": "npm:host-mv@1.0.0",
                "h2": "npm:host-mv@2.0.0"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    let mv_out = lpm_with_registry(&mv_project, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with multi-version parent");
    let mv_stderr = String::from_utf8_lossy(&mv_out.stderr);
    assert!(
        !mv_out.status.success() && mv_stderr.contains("finalized override"),
        "host-mv@1 hit must not mask stale host-mv@2 -> child@2 during finalize:\n{mv_stderr}"
    );

    // 2. Injected workspace member with child@1: "$anchor" must reject stale child@2.0.0.
    let ws_stale = TempProject::empty(
        r#"{
            "name": "ws-injected-stale",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child@1": "$anchor"
                }
            }
        }"#,
    );
    ws_stale.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let ws_stale_out = lpm_with_registry(&ws_stale, &mock.url())
        .args([
            "install",
            "anchor",
            "-w",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor -w with injected member stale override");
    let ws_stale_stderr = String::from_utf8_lossy(&ws_stale_out.stderr);
    assert!(
        !ws_stale_out.status.success() && ws_stale_stderr.contains("finalized override"),
        "injected workspace member must reject stale finalized child@1: $anchor:\n{ws_stale_stderr}"
    );

    // 3. Injected workspace member with { child@1: "2.0.0", child: "$anchor" } must succeed.
    let ws_valid = TempProject::empty(
        r#"{
            "name": "ws-injected-valid",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    ws_valid.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let ws_valid_out = lpm_with_registry(&ws_valid, &mock.url())
        .args([
            "install",
            "anchor",
            "-w",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor -w with valid injected member override");
    assert!(
        ws_valid_out.status.success(),
        "valid injected workspace member override must survive finalize:\n{}",
        String::from_utf8_lossy(&ws_valid_out.stderr)
    );
}

#[tokio::test]
async fn injected_workspace_member_ranged_removal_persists_across_lockfile_replay() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-v2",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^2.0.0" } }),
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-ranged-replay",
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "member-a": "workspace:*",
                "host-v2": "1.0.0"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child@1": "-"
                }
            }
        }"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--filter",
            "app",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("cold install");
    assert!(
        cold.status.success(),
        "cold install must succeed:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );

    std::fs::remove_dir_all(project.path().join("packages/app/node_modules"))
        .expect("remove app node_modules");
    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--filter",
            "app",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("lockfile replay install");
    assert!(
        replay.status.success(),
        "replay install must succeed:\n{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let member_link = project.path().join("packages/app/node_modules/member-a");
    assert!(
        member_link.exists(),
        "injected member-a must remain linked after lockfile replay"
    );
    let injected_dir = std::fs::canonicalize(&member_link).expect("canonicalize member-a");
    assert!(
        !injected_dir.parent().unwrap().join("child").exists(),
        "removed child must stay removed on lockfile replay"
    );
}

#[tokio::test]
async fn ranged_removal_preserves_surviving_alias_and_normalizes_v_prefixed_parent_version() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;
    publish_versions(
        &mock,
        "host-v2",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "child": "^2.0.0" } }),
        )],
    )
    .await;

    // 1. Same file parent declares both old (removed) and new (surviving) aliases to child.
    let alias_project = TempProject::empty(
        r#"{
            "name": "alias-surviving-app",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a"
            },
            "lpm": {
                "overrides": {
                    "child@1": "-"
                }
            }
        }"#,
    );
    alias_project.write_file(
        "local-a/package.json",
        r#"{
            "name": "local-a",
            "version": "1.0.0",
            "dependencies": {
                "old": "npm:child@^1.0.0",
                "new": "npm:child@^2.0.0"
            }
        }"#,
    );
    let alias_out = lpm_with_registry(&alias_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install file parent with removed and surviving aliases");
    assert!(
        alias_out.status.success(),
        "surviving alias must not be dropped by ranged removal of sibling alias:\n{}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    let local_a = std::fs::canonicalize(alias_project.path().join("node_modules/local-a"))
        .expect("canonicalize local-a");
    assert!(!local_a.parent().unwrap().join("old").exists());
    assert!(
        local_a.parent().unwrap().join("new/package.json").exists(),
        "surviving alias `new` must remain linked"
    );

    // 2. v-prefixed parent version ("v1.0.0") must still match normalized via_parent_versions.
    let v_project = TempProject::empty(
        r#"{
            "name": "v-prefix-parent-app",
            "version": "1.0.0",
            "dependencies": {
                "local-v": "file:./local-v",
                "host-v2": "1.0.0"
            },
            "lpm": {
                "overrides": {
                    "child@1": "-"
                }
            }
        }"#,
    );
    v_project.write_file(
        "local-v/package.json",
        r#"{ "name": "local-v", "version": "v1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let v_out = lpm_with_registry(&v_project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install v-prefixed file parent");
    assert!(
        v_out.status.success(),
        "install must succeed:\n{}",
        String::from_utf8_lossy(&v_out.stderr)
    );
    let local_v = std::fs::canonicalize(v_project.path().join("node_modules/local-v"))
        .expect("canonicalize local-v");
    assert!(
        !local_v.parent().unwrap().join("child").exists(),
        "v-prefixed parent must not have child@2.0.0 reattached"
    );
}

#[tokio::test]
async fn finalize_isolates_two_injected_members_and_accepts_valid_file_parent_and_unmatched_peer_removal()
 {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // 1. Two injected members: member-a requests old=npm:child@^1, member-b requests child@^2.
    //    Adding anchor@1 must reject stale member-b -> child@2.0.0.
    let two_ws = TempProject::empty(
        r#"{
            "name": "two-injected-members",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "member-b": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true },
                "member-b": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    two_ws.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "old": "npm:child@^1.0.0" } }"#,
    );
    two_ws.write_file(
        "packages/member-b/package.json",
        r#"{ "name": "member-b", "version": "1.0.0", "dependencies": { "child": "^2.0.0" } }"#,
    );
    let two_ws_out = lpm_with_registry(&two_ws, &mock.url())
        .args([
            "install",
            "anchor",
            "-w",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor -w with two injected members");
    let two_ws_stderr = String::from_utf8_lossy(&two_ws_out.stderr);
    assert!(
        !two_ws_out.status.success() && two_ws_stderr.contains("finalized override"),
        "member-a hit must not mask stale member-b -> child@2.0.0:\n{two_ws_stderr}"
    );

    // 2. Valid file: parent override `{ child@1: "2.0.0", child: "$anchor" }` must survive finalize.
    let file_valid = TempProject::empty(
        r#"{
            "name": "file-parent-finalize-valid",
            "version": "1.0.0",
            "dependencies": {
                "local-a": "file:./local-a"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    file_valid.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let file_valid_out = lpm_with_registry(&file_valid, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with valid file parent override");
    assert!(
        file_valid_out.status.success(),
        "valid file: parent override must survive anchor finalize:\n{}",
        String::from_utf8_lossy(&file_valid_out.stderr)
    );

    // 3. Nonmatching ranged removal alongside keep override must not split peer co-consumer.
    let peer_nonmatch = TempProject::empty(
        r#"{
            "name": "peer-nonmatching-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-dep": "file:./local-dep",
                "local-peer": "file:./local-peer"
            },
            "lpm": {
                "overrides": {
                    "local-dep>child@9": "-",
                    "local-dep>child": "1.0.0"
                }
            }
        }"#,
    );
    peer_nonmatch.write_file(
        "local-dep/package.json",
        r#"{ "name": "local-dep", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );
    peer_nonmatch.write_file(
        "local-peer/package.json",
        r#"{ "name": "local-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );
    let peer_out = lpm_with_registry(&peer_nonmatch, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install peer with nonmatching ranged removal");
    assert!(
        peer_out.status.success(),
        "nonmatching ranged removal alongside keep rule must not trigger ambiguous peer split:\n{}",
        String::from_utf8_lossy(&peer_out.stderr)
    );
}

#[tokio::test]
async fn injected_members_split_path_overrides_preserve_file_co_consumers_and_replay_exact_locked_aliases()
 {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // 1. Frozen replay preserves exact locked alias versions on an injected member even with no overrides.
    let alias_ws = TempProject::empty(
        r#"{
            "name": "injected-alias-replay",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            }
        }"#,
    );
    alias_ws.write_file(
        "packages/member-a/package.json",
        r#"{
            "name": "member-a",
            "version": "1.0.0",
            "dependencies": {
                "old": "npm:child@^1.0.0",
                "new": "npm:child@^2.0.0"
            }
        }"#,
    );
    let cold_alias = lpm_with_registry(&alias_ws, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install injected aliases");
    assert!(
        cold_alias.status.success(),
        "cold alias install failed:\n{}",
        String::from_utf8_lossy(&cold_alias.stderr)
    );
    std::fs::remove_dir_all(alias_ws.path().join("node_modules")).expect("rm node_modules");
    let frozen_alias = lpm_with_registry(&alias_ws, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("frozen replay injected aliases");
    assert!(
        frozen_alias.status.success(),
        "frozen alias replay failed:\n{}",
        String::from_utf8_lossy(&frozen_alias.stderr)
    );
    let member_a_dir =
        std::fs::canonicalize(alias_ws.path().join("node_modules/member-a")).expect("member-a");
    let old_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(member_a_dir.parent().unwrap().join("old/package.json"))
            .expect("read old/package.json"),
    )
    .expect("parse old/package.json");
    let new_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(member_a_dir.parent().unwrap().join("new/package.json"))
            .expect("read new/package.json"),
    )
    .expect("parse new/package.json");
    assert_eq!(old_pkg["version"], "1.0.0");
    assert_eq!(
        new_pkg["version"], "2.0.0",
        "frozen replay must preserve exact locked alias version for `new`"
    );

    // 2. Two injected members sharing `child`: `member-a>child: "2.0.0"` must not leak onto `member-b`,
    //    and frozen replay must preserve both versions.
    let split_ws = TempProject::empty(
        r#"{
            "name": "injected-split-pin",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "member-b": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true },
                "member-b": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "member-a>child": "2.0.0"
                }
            }
        }"#,
    );
    split_ws.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    split_ws.write_file(
        "packages/member-b/package.json",
        r#"{ "name": "member-b", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let split_cold = lpm_with_registry(&split_ws, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install split injected members");
    assert!(
        split_cold.status.success(),
        "cold split injected install failed:\n{}",
        String::from_utf8_lossy(&split_cold.stderr)
    );
    let check_split_versions = |root: &std::path::Path| {
        let ma = std::fs::canonicalize(root.join("node_modules/member-a")).expect("member-a");
        let mb = std::fs::canonicalize(root.join("node_modules/member-b")).expect("member-b");
        let ma_child: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(ma.parent().unwrap().join("child/package.json"))
                .expect("read member-a child"),
        )
        .expect("parse member-a child");
        let mb_child: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(mb.parent().unwrap().join("child/package.json"))
                .expect("read member-b child"),
        )
        .expect("parse member-b child");
        assert_eq!(ma_child["version"], "2.0.0");
        assert_eq!(
            mb_child["version"], "1.0.0",
            "member-a>child override must not leak onto member-b"
        );
    };
    check_split_versions(split_ws.path());
    std::fs::remove_dir_all(split_ws.path().join("node_modules")).expect("rm node_modules");
    let split_frozen = lpm_with_registry(&split_ws, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("frozen replay split injected members");
    assert!(
        split_frozen.status.success(),
        "frozen split injected replay failed:\n{}",
        String::from_utf8_lossy(&split_frozen.stderr)
    );
    check_split_versions(split_ws.path());

    // 3. Two injected members sharing `child` with ranged removal `member-a>child@1: "-"` removes only member-a's copy.
    let ranged_ws = TempProject::empty(
        r#"{
            "name": "injected-split-ranged-remove",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "member-b": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true },
                "member-b": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "member-a>child@1": "-"
                }
            }
        }"#,
    );
    ranged_ws.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    ranged_ws.write_file(
        "packages/member-b/package.json",
        r#"{ "name": "member-b", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let ranged_out = lpm_with_registry(&ranged_ws, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install ranged removal on two injected members");
    assert!(
        ranged_out.status.success(),
        "ranged removal on two injected members failed:\n{}",
        String::from_utf8_lossy(&ranged_out.stderr)
    );
    let r_ma = std::fs::canonicalize(ranged_ws.path().join("node_modules/member-a")).expect("ma");
    let r_mb = std::fs::canonicalize(ranged_ws.path().join("node_modules/member-b")).expect("mb");
    assert!(
        !r_ma.parent().unwrap().join("child").exists(),
        "member-a>child@1 removal must drop member-a's child"
    );
    assert!(
        r_mb.parent().unwrap().join("child/package.json").exists(),
        "member-b must retain its child@1.0.0"
    );

    // 4. Injected `member-a` + `file:./local-a` sharing `child` with `member-a>child: "-"`
    //    must keep `local-a`'s `child@1.0.0`, and `--offline` replay must keep `member-a` without `child`.
    let mixed_ws = TempProject::empty(
        r#"{
            "name": "injected-plus-file-remove",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "local-a": "file:./local-a"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "member-a>child": "-"
                }
            }
        }"#,
    );
    mixed_ws.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    mixed_ws.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let mixed_cold = lpm_with_registry(&mixed_ws, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install injected + file");
    assert!(
        mixed_cold.status.success(),
        "cold mixed install failed:\n{}",
        String::from_utf8_lossy(&mixed_cold.stderr)
    );
    let check_mixed = |root: &std::path::Path| {
        let ma = std::fs::canonicalize(root.join("node_modules/member-a")).expect("member-a");
        let la = std::fs::canonicalize(root.join("node_modules/local-a")).expect("local-a");
        assert!(
            !ma.parent().unwrap().join("child").exists(),
            "member-a must not have removed child"
        );
        assert!(
            la.parent().unwrap().join("child/package.json").exists(),
            "local-a must retain child@1.0.0"
        );
    };
    check_mixed(mixed_ws.path());
    std::fs::remove_dir_all(mixed_ws.path().join("node_modules")).expect("rm node_modules");
    let mixed_offline = lpm_with_registry(&mixed_ws, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("offline replay injected + file");
    assert!(
        mixed_offline.status.success(),
        "offline replay mixed failed:\n{}",
        String::from_utf8_lossy(&mixed_offline.stderr)
    );
    check_mixed(mixed_ws.path());
}

#[tokio::test]
async fn ranged_path_removal_with_peer_co_consumer_and_shared_finalize_validation_work() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    // 1. Matching leaf-ranged removal (`local-dep>child@2: "-"`) with a peer co-consumer
    //    must remove `child` from `local-dep` while keeping `child@2.0.0` for `local-peer`.
    let peer_match = TempProject::empty(
        r#"{
            "name": "peer-matching-ranged-removal",
            "version": "1.0.0",
            "dependencies": {
                "local-dep": "file:./local-dep",
                "local-peer": "file:./local-peer"
            },
            "lpm": {
                "overrides": {
                    "local-dep>child@2": "-"
                }
            }
        }"#,
    );
    peer_match.write_file(
        "local-dep/package.json",
        r#"{ "name": "local-dep", "version": "1.0.0", "dependencies": { "child": "*" } }"#,
    );
    peer_match.write_file(
        "local-peer/package.json",
        r#"{ "name": "local-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );
    let peer_match_out = lpm_with_registry(&peer_match, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("install matching ranged removal with peer");
    assert!(
        peer_match_out.status.success(),
        "matching ranged removal with peer failed:\n{}",
        String::from_utf8_lossy(&peer_match_out.stderr)
    );
    let ld =
        std::fs::canonicalize(peer_match.path().join("node_modules/local-dep")).expect("local-dep");
    let lp = std::fs::canonicalize(peer_match.path().join("node_modules/local-peer"))
        .expect("local-peer");
    assert!(
        !ld.parent().unwrap().join("child").exists(),
        "local-dep>child@2 removal must remove child from local-dep"
    );
    assert!(
        lp.parent().unwrap().join("child/package.json").exists(),
        "local-peer must retain child@2.0.0"
    );

    // 2. Mixed injected member + file: parent sharing `child@^1.0.0` under `{ child@1: "2.0.0", child: "$anchor" }`
    //    must succeed on `lpm install anchor -w`.
    let mixed_finalize = TempProject::empty(
        r#"{
            "name": "mixed-injected-file-finalize",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "local-a": "file:./local-a"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    mixed_finalize.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    mixed_finalize.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let mixed_finalize_out = lpm_with_registry(&mixed_finalize, &mock.url())
        .args([
            "install",
            "anchor",
            "-w",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor -w with mixed injected + file");
    assert!(
        mixed_finalize_out.status.success(),
        "mixed injected + file finalize must succeed:\n{}",
        String::from_utf8_lossy(&mixed_finalize_out.stderr)
    );

    // 3. Direct root + file: parent sharing `child@^1.0.0` under `{ child@1: "2.0.0", child: "$anchor" }`
    //    must succeed on `lpm install anchor`.
    let root_file_finalize = TempProject::empty(
        r#"{
            "name": "root-plus-file-finalize",
            "version": "1.0.0",
            "dependencies": {
                "child": "^1.0.0",
                "local-a": "file:./local-a"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    root_file_finalize.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    let root_file_out = lpm_with_registry(&root_file_finalize, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with root + file");
    assert!(
        root_file_out.status.success(),
        "root + file finalize must succeed:\n{}",
        String::from_utf8_lossy(&root_file_out.stderr)
    );
}

#[tokio::test]
async fn split_injected_member_with_peer_co_consumer_replays_cleanly_frozen_and_offline() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "split-member-peer-replay",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "member-a": "workspace:*",
                "member-b": "workspace:*",
                "member-peer": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true },
                "member-b": { "injected": true },
                "member-peer": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "member-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-b/package.json",
        r#"{ "name": "member-b", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-peer/package.json",
        r#"{ "name": "member-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install split member + peer");
    assert!(
        cold.status.success(),
        "cold install failed:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );

    let verify = |root: &std::path::Path| {
        let ma = std::fs::canonicalize(root.join("node_modules/member-a")).expect("member-a");
        let mb = std::fs::canonicalize(root.join("node_modules/member-b")).expect("member-b");
        let mp = std::fs::canonicalize(root.join("node_modules/member-peer")).expect("member-peer");
        let read_ver = |dir: &std::path::Path| -> String {
            let v: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(dir.parent().unwrap().join("child/package.json"))
                    .expect("read child"),
            )
            .expect("parse child");
            v["version"].as_str().unwrap().to_string()
        };
        assert_eq!(read_ver(&ma), "2.0.0");
        assert_eq!(read_ver(&mb), "1.0.0");
        assert_eq!(read_ver(&mp), "1.0.0");
    };
    verify(project.path());

    for mode in ["--frozen-lockfile", "--offline"] {
        std::fs::remove_dir_all(project.path().join("node_modules")).expect("rm node_modules");
        let replay = lpm_with_registry(&project, &mock.url())
            .args(["install", mode, "--no-skills", "--no-audit-after-install"])
            .output()
            .expect("replay split member + peer");
        assert!(
            replay.status.success(),
            "replay ({mode}) failed:\n{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        verify(project.path());
    }
}

#[tokio::test]
async fn file_split_override_keeps_injected_member_peer_unambiguous_on_cold_install() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "file-split-injected-peer",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "child": "1.0.0",
                "local-a": "file:./local-a",
                "member-peer": "workspace:*"
            },
            "dependenciesMeta": {
                "member-peer": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-peer/package.json",
        r#"{ "name": "member-peer", "version": "1.0.0", "peerDependencies": { "child": "*" } }"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install file split + injected peer");
    assert!(
        cold.status.success(),
        "cold install with file split + injected peer must succeed:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let la = std::fs::canonicalize(project.path().join("node_modules/local-a")).expect("local-a");
    let mp = std::fs::canonicalize(project.path().join("node_modules/member-peer"))
        .expect("member-peer");
    let la_ver: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(la.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    let mp_ver: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(mp.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(la_ver["version"], "2.0.0");
    assert_eq!(mp_ver["version"], "1.0.0");
}

#[tokio::test]
async fn non_removal_path_override_does_not_break_workspace_member_peer_co_consumer() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.1.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "non-removal-split-peer-co-consumer",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "local-a": "file:./local-a",
                "member-peer": "workspace:*"
            },
            "dependenciesMeta": {
                "member-peer": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-peer/package.json",
        r#"{ "name": "member-peer", "version": "1.0.0", "peerDependencies": { "child": "^1.0.0" } }"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install file override + member peer");
    assert!(
        cold.status.success(),
        "file path override must not break incompatible member peer:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let la = std::fs::canonicalize(project.path().join("node_modules/local-a")).expect("local-a");
    let mp = std::fs::canonicalize(project.path().join("node_modules/member-peer"))
        .expect("member-peer");
    let la_ver: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(la.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    let mp_ver: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(mp.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(la_ver["version"], "2.0.0");
    assert_eq!(mp_ver["version"], "1.1.0");
}

#[tokio::test]
async fn workspace_cold_install_honors_injected_member_path_override_alongside_direct_root() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "workspace-union-injected-path-override",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "child": "1.0.0",
                "member-a": "workspace:*"
            },
            "dependenciesMeta": {
                "member-a": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "member-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        r#"{ "name": "member-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("normal cold workspace install");
    assert!(
        out.status.success(),
        "workspace cold install failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let root_child: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("node_modules/child/package.json")).unwrap(),
    )
    .unwrap();
    let ma = std::fs::canonicalize(project.path().join("node_modules/member-a")).expect("member-a");
    let ma_child: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(ma.parent().unwrap().join("child/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(root_child["version"], "1.0.0");
    assert_eq!(
        ma_child["version"], "2.0.0",
        "workspace union cold install must apply member-a>child: 2.0.0"
    );
}

#[tokio::test]
async fn finalize_rejects_stale_file_parent_when_direct_root_uses_different_alias_name() {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "aliased-root-file-parent-finalize",
            "version": "1.0.0",
            "dependencies": {
                "old": "npm:child@^1.0.0",
                "local-a": "file:./local-a"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^2.0.0" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with aliased root + file parent");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("finalized override"),
        "root alias `old` hit must not mask stale file parent `child@^2.0.0`:\n{stderr}"
    );
}

#[tokio::test]
async fn replay_preserves_absent_optional_peer_when_split_override_installs_matching_version() {
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "replay-absent-optional-peer",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "local-a": "file:./local-a",
                "member-req": "workspace:*",
                "member-opt": "workspace:*"
            },
            "dependenciesMeta": {
                "member-req": { "injected": true },
                "member-opt": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-req/package.json",
        r#"{ "name": "member-req", "version": "1.0.0", "peerDependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-opt/package.json",
        r#"{
            "name": "member-opt",
            "version": "1.0.0",
            "peerDependencies": { "child": "^2.0.0" },
            "peerDependenciesMeta": { "child": { "optional": true } }
        }"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install with absent optional peer");
    assert!(
        cold.status.success(),
        "cold install failed:\n{}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let check_absent = |root: &std::path::Path, label: &str| {
        let mo = std::fs::canonicalize(root.join("node_modules/member-opt")).expect("member-opt");
        assert!(
            !mo.parent().unwrap().join("child").exists(),
            "{label}: member-opt's optional peer must stay absent instead of linking local-a's split child@2.0.0"
        );
    };
    check_absent(project.path(), "cold");

    for mode in ["--frozen-lockfile", "--offline"] {
        std::fs::remove_dir_all(project.path().join("node_modules")).expect("rm node_modules");
        let replay = lpm_with_registry(&project, &mock.url())
            .args(["install", mode, "--no-skills", "--no-audit-after-install"])
            .output()
            .expect("replay absent optional peer");
        assert!(
            replay.status.success(),
            "replay ({mode}) failed:\n{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        check_absent(project.path(), mode);
    }
}

#[tokio::test]
async fn finalize_rejects_stale_root_and_file_edge_when_co_declared_alias_has_different_override_hit()
 {
    let mock = MockRegistry::start().await;
    publish_versions(&mock, "anchor", &[("1.0.0", serde_json::json!({}))]).await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "co-declared-alias-root-finalize",
            "version": "1.0.0",
            "dependencies": {
                "old": "npm:child@^1.0.0",
                "child": "^2.0.0",
                "local-a": "file:./local-a"
            },
            "lpm": {
                "overrides": {
                    "child@1": "2.0.0",
                    "child": "$anchor"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^2.0.0" } }"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "anchor",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install anchor with co-declared alias + child@^2");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("finalized override"),
        "co-declared root alias `old` hit must not mask stale `child@^2.0.0`:\n{stderr}"
    );
}

#[tokio::test]
async fn offline_replay_with_applied_patch_preserves_absent_optional_peer_without_derivation_error()
{
    let mock = MockRegistry::start().await;
    publish_versions(
        &mock,
        "child",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "offline-patch-absent-optional-peer",
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": {
                "local-a": "file:./local-a",
                "member-req": "workspace:*",
                "member-opt": "workspace:*"
            },
            "dependenciesMeta": {
                "member-req": { "injected": true },
                "member-opt": { "injected": true }
            },
            "lpm": {
                "overrides": {
                    "local-a>child": "2.0.0"
                }
            }
        }"#,
    );
    project.write_file(
        "local-a/package.json",
        r#"{ "name": "local-a", "version": "1.0.0", "dependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-req/package.json",
        r#"{ "name": "member-req", "version": "1.0.0", "peerDependencies": { "child": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/member-opt/package.json",
        r#"{
            "name": "member-opt",
            "version": "1.0.0",
            "peerDependencies": { "child": "^2.0.0" },
            "peerDependenciesMeta": { "child": { "optional": true } }
        }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("initial install before patch");
    assert!(
        first.status.success(),
        "initial install failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let patch_prep = lpm_with_registry(&project, &mock.url())
        .args(["patch", "child@1.0.0", "--json"])
        .output()
        .expect("lpm patch child@1.0.0");
    assert!(
        patch_prep.status.success(),
        "lpm patch failed:\n{}",
        String::from_utf8_lossy(&patch_prep.stderr)
    );
    let prep_json: serde_json::Value =
        serde_json::from_slice(&patch_prep.stdout).expect("parse lpm patch json");
    let staging_dir = std::path::PathBuf::from(
        prep_json["staging_dir"]
            .as_str()
            .expect("staging_dir in patch json"),
    );
    let package_dir = std::path::PathBuf::from(
        prep_json["package_dir"]
            .as_str()
            .expect("package_dir in patch json"),
    );
    let idx_path = package_dir.join("index.js");
    let orig = std::fs::read_to_string(&idx_path).expect("read edit index.js");
    std::fs::write(&idx_path, format!("{orig}\n// patched\n")).expect("write patched index.js");
    let patch_commit = lpm_with_registry(&project, &mock.url())
        .args(["patch-commit", staging_dir.to_str().unwrap()])
        .output()
        .expect("lpm patch-commit");
    assert!(
        patch_commit.status.success(),
        "lpm patch-commit failed:\n{}",
        String::from_utf8_lossy(&patch_commit.stderr)
    );

    let patched_cold = lpm_with_registry(&project, &mock.url())
        .args(INSTALL_ARGS)
        .output()
        .expect("cold install with patch");
    assert!(
        patched_cold.status.success(),
        "cold install with patch failed:\n{}",
        String::from_utf8_lossy(&patched_cold.stderr)
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).expect("rm node_modules");
    let offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("offline replay with patch");
    assert!(
        offline.status.success(),
        "offline replay with applied patch must preserve absent optional peer:\n{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let mo =
        std::fs::canonicalize(project.path().join("node_modules/member-opt")).expect("member-opt");
    assert!(
        !mo.parent().unwrap().join("child").exists(),
        "member-opt optional peer must remain absent after offline patched replay"
    );
}
