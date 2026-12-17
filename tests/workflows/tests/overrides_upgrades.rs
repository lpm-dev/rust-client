mod support;

use support::mock_registry::{MockRegistry, compute_integrity, make_tarball};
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
    let graph_text = String::from_utf8_lossy(&graph_out.stdout);
    assert!(
        graph_text.contains("parent-pkg@1.0.0") && graph_text.contains("leaf-pkg@2.0.0"),
        "parent@1.0.0 must resolve overridden leaf-pkg@2.0.0:\n{graph_text}"
    );
    assert!(
        graph_text.contains("parent-pkg@2.0.0") && graph_text.contains("leaf-pkg@1.0.0"),
        "parent@2.0.0 must keep natural leaf-pkg@1.0.0:\n{graph_text}"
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
