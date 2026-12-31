#[allow(unused_imports)]
use crate::support;

use std::collections::{BTreeMap, BTreeSet};
use support::mock_registry::{MockRegistry, PackumentRanges, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_npm_package(
    mock: &MockRegistry,
    name: &str,
    versions: &[(&str, serde_json::Value)],
    latest: &str,
) {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();

    for (version, deps) in versions {
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": name,
                "version": version,
                "dependencies": deps,
            }),
            &[],
        );
        let single = mock.package_metadata(name, version, &tarball);
        let mut version_doc = single["versions"][*version].clone();
        version_doc["dependencies"] = deps.clone();
        versions_map.insert((*version).to_string(), version_doc);
        time_map.insert(
            (*version).to_string(),
            serde_json::Value::from("2025-01-01T00:00:00.000Z"),
        );

        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }

    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(
        &metadata,
        "2025-01-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;
}

fn read_lockfile(project: &TempProject) -> lpm_lockfile::Lockfile {
    let lock_text =
        std::fs::read_to_string(project.path().join("lpm.lock")).expect("lpm.lock must exist");
    lpm_lockfile::Lockfile::from_toml(&lock_text).expect("lpm.lock must parse")
}

fn locked_versions_by_name(project: &TempProject) -> BTreeMap<String, BTreeSet<String>> {
    let lock = read_lockfile(project);
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let rows = if !lock.workspace_packages.is_empty() {
        lock.workspace_packages.values().collect::<Vec<_>>()
    } else {
        lock.packages.iter().collect::<Vec<_>>()
    };
    for pkg in rows {
        out.entry(pkg.name.clone())
            .or_default()
            .insert(pkg.version.clone());
    }
    out
}

fn assert_ok(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed (code {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Produce a standalone project whose `lpm.lock` naturally contains two versions of
/// `shared` (`4.17.20` via `pkg-a` installed earlier, and `4.17.21` via `pkg-b` added
/// later) plus a single-version `pinned-lib@1.0.0`, while the registry later publishes
/// `shared@4.17.22` and `pinned-lib@1.2.0`.
async fn setup_duplicated_standalone_project() -> (TempProject, MockRegistry) {
    // Step 1: install pkg-a@1.0.0 (needs shared@^4.17.0) when only shared@4.17.20 exists,
    // plus pinned-lib@1.0.0, keeping every package tarball immutable across registry updates.
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "shared",
        &[("4.17.20", serde_json::json!({}))],
        "4.17.20",
    )
    .await;
    mount_npm_package(
        &mock,
        "pinned-lib",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "pkg-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"dedupe-app","version":"1.0.0","dependencies":{"pkg-a":"^1.0.0","pinned-lib":"^1.0.0"}}"#,
    );
    let out1 = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&out1, "initial install");

    // Step 2: publish shared@4.17.21 and add pkg-b@1.0.0 (needs shared@^4.17.21) so lpm.lock
    // naturally holds both shared@4.17.20 (locked for pkg-a) and shared@4.17.21 (for pkg-b).
    let _ = std::fs::remove_dir_all(project.cache_dir());
    mock.server().reset().await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("4.17.20", serde_json::json!({})),
            ("4.17.21", serde_json::json!({})),
        ],
        "4.17.21",
    )
    .await;
    mount_npm_package(
        &mock,
        "pinned-lib",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "pkg-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "pkg-b",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.21" }))],
        "1.0.0",
    )
    .await;
    project.write_file(
        "package.json",
        r#"{"name":"dedupe-app","version":"1.0.0","dependencies":{"pkg-a":"^1.0.0","pkg-b":"^1.0.0","pinned-lib":"^1.0.0"}}"#,
    );
    let out2 = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("second install adding pkg-b");
    assert_ok(&out2, "second install adding pkg-b");

    let versions = locked_versions_by_name(&project);
    assert_eq!(
        versions.get("shared").unwrap(),
        &BTreeSet::from(["4.17.20".to_string(), "4.17.21".to_string()]),
        "fixture must start with duplicated shared@4.17.20 and shared@4.17.21"
    );

    // Step 3: clear ephemeral HTTP metadata cache and publish newer upstream releases
    // shared@4.17.22 and pinned-lib@1.2.0 while keeping pkg-a/pkg-b immutable.
    let _ = std::fs::remove_dir_all(project.cache_dir());
    mock.server().reset().await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("4.17.20", serde_json::json!({})),
            ("4.17.21", serde_json::json!({})),
            ("4.17.22", serde_json::json!({})),
        ],
        "4.17.22",
    )
    .await;
    mount_npm_package(
        &mock,
        "pinned-lib",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.2.0", serde_json::json!({})),
        ],
        "1.2.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "pkg-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "pkg-b",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.21" }))],
        "1.0.0",
    )
    .await;

    (project, mock)
}

#[tokio::test]
async fn dedupe_locked_collapses_compatible_duplicates_without_bumping_unrelated_packages() {
    let (project, mock) = setup_duplicated_standalone_project().await;
    let lock_before = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();

    // --check reports deduplication needed with exit code 1 and makes zero writes.
    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("dedupe --check");
    assert_eq!(
        check.status.code(),
        Some(1),
        "dedupe --check must exit 1 when duplicates can collapse"
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["success"], false);
    assert_eq!(check_json["changed"], true);
    assert_eq!(check_json["strategy"], "locked");
    assert_eq!(check_json["mode"], "check");
    assert_eq!(check_json["updated_lockfile"], false);
    assert_eq!(check_json["linked_node_modules"], false);
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before,
        "--check must not modify lpm.lock"
    );

    // --dry-run exits 0 and makes zero writes.
    let dry = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--dry-run", "--json"])
        .output()
        .expect("dedupe --dry-run");
    assert_ok(&dry, "dedupe --dry-run");
    let mut dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before,
        "--dry-run must not modify lpm.lock"
    );
    assert_eq!(dry_json["strategy"], "locked");
    assert_eq!(dry_json["mode"], "dry-run");
    assert_eq!(dry_json["changed"], true);
    assert_eq!(dry_json["removed_instances"], 1);
    dry_json["duration_ms"] = serde_json::json!("[duration_ms]");
    insta::assert_json_snapshot!(dry_json, @r#"
    {
      "success": true,
      "strategy": "locked",
      "mode": "dry-run",
      "changed": true,
      "already_deduplicated": false,
      "packages_before": 5,
      "packages_after": 4,
      "removed_instances": 1,
      "duplicate_packages_before": 1,
      "duplicate_packages_after": 0,
      "collapsed_count": 1,
      "collapsed": [
        {
          "name": "shared",
          "from_versions": [
            "4.17.21",
            "4.17.20"
          ],
          "to_versions": [
            "4.17.21"
          ]
        }
      ],
      "updated_lockfile": false,
      "linked_node_modules": false,
      "duration_ms": "[duration_ms]"
    }
    "#);

    // Full `lpm dedupe` collapses shared -> 4.17.21 without bumping shared to 4.17.22
    // or pinned-lib to 1.2.0!
    let apply = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--json"])
        .output()
        .expect("dedupe apply");
    assert_ok(&apply, "dedupe apply");
    let apply_json: serde_json::Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(apply_json["success"], true);
    assert_eq!(apply_json["changed"], true);
    assert_eq!(apply_json["removed_instances"], 1);
    assert_eq!(apply_json["updated_lockfile"], true);
    assert_eq!(apply_json["linked_node_modules"], true);

    let after = locked_versions_by_name(&project);
    assert_eq!(
        after.get("shared").unwrap(),
        &BTreeSet::from(["4.17.21".to_string()]),
        "shared must collapse to highest locked version 4.17.21, not jump to 4.17.22"
    );
    assert_eq!(
        after.get("pinned-lib").unwrap(),
        &BTreeSet::from(["1.0.0".to_string()]),
        "single-version pinned-lib must stay at 1.0.0 under --strategy locked"
    );

    // Subsequent --check exits 0 (already deduplicated).
    let recheck = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("dedupe --check after apply");
    assert_ok(&recheck, "dedupe --check after apply");
    let recheck_json: serde_json::Value = serde_json::from_slice(&recheck.stdout).unwrap();
    assert_eq!(recheck_json["changed"], false);
    assert_eq!(recheck_json["already_deduplicated"], true);
}

#[tokio::test]
async fn dedupe_lockfile_only_updates_lockfile_without_modifying_node_modules() {
    let (project, mock) = setup_duplicated_standalone_project().await;
    let marker = project.path().join("node_modules/.dedupe-sentinel");
    std::fs::write(&marker, "untouched").unwrap();

    let out = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--lockfile-only", "--json"])
        .output()
        .expect("dedupe --lockfile-only");
    assert_ok(&out, "dedupe --lockfile-only");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "lockfile-only");
    assert_eq!(json["changed"], true);
    assert_eq!(json["updated_lockfile"], true);
    assert_eq!(json["linked_node_modules"], false);

    assert_eq!(
        locked_versions_by_name(&project).get("shared").unwrap(),
        &BTreeSet::from(["4.17.21".to_string()])
    );
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "untouched",
        "--lockfile-only must not modify node_modules"
    );
}

#[tokio::test]
async fn dedupe_strategy_highest_upgrades_compatible_ranges_to_newest_upstream() {
    let (project, mock) = setup_duplicated_standalone_project().await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--strategy", "highest", "--json"])
        .output()
        .expect("dedupe --strategy highest");
    assert_ok(&out, "dedupe --strategy highest");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["strategy"], "highest");
    assert_eq!(json["changed"], true);

    let after = locked_versions_by_name(&project);
    assert_eq!(
        after.get("shared").unwrap(),
        &BTreeSet::from(["4.17.22".to_string()]),
        "--strategy highest should pick newest compatible upstream shared@4.17.22"
    );
    assert_eq!(
        after.get("pinned-lib").unwrap(),
        &BTreeSet::from(["1.2.0".to_string()]),
        "--strategy highest should pick newest compatible upstream pinned-lib@1.2.0"
    );
}

#[tokio::test]
async fn dedupe_zero_duplicates_fast_exits_without_hitting_registry() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "solo-pkg",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"solo-app","version":"1.0.0","dependencies":{"solo-pkg":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&install, "initial install");

    // Point at an unreachable registry to prove fast-exit makes zero network calls.
    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("fast-exit dedupe");
    assert_ok(&out, "fast-exit dedupe");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["success"], true);
    assert_eq!(json["changed"], false);
    assert_eq!(json["already_deduplicated"], true);
    assert_eq!(json["duplicate_packages_before"], 0);
}

#[tokio::test]
async fn dedupe_workspace_recursive_collapses_duplicates_across_members() {
    // First install: member-a installed with shared@4.17.20.
    let mock1 = MockRegistry::start().await;
    mount_npm_package(
        &mock1,
        "shared",
        &[("4.17.20", serde_json::json!({}))],
        "4.17.20",
    )
    .await;
    mount_npm_package(
        &mock1,
        "lib-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;

    let project =
        TempProject::empty(r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/member-a/package.json",
        r#"{"name":"@ws/member-a","version":"1.0.0","dependencies":{"lib-a":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/member-b/package.json",
        r#"{"name":"@ws/member-b","version":"1.0.0","dependencies":{}}"#,
    );

    let out1 = lpm_with_registry(&project, &mock1.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("workspace initial install");
    assert_ok(&out1, "workspace initial install");

    // Next, publish shared@4.17.21 and lib-b@^1.0.0 (needs shared@^4.17.21), install only member-b.
    let mock2 = MockRegistry::start().await;
    mount_npm_package(
        &mock2,
        "shared",
        &[
            ("4.17.20", serde_json::json!({})),
            ("4.17.21", serde_json::json!({})),
        ],
        "4.17.21",
    )
    .await;
    mount_npm_package(
        &mock2,
        "lib-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock2,
        "lib-b",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.21" }))],
        "1.0.0",
    )
    .await;
    project.write_file(
        "packages/member-b/package.json",
        r#"{"name":"@ws/member-b","version":"1.0.0","dependencies":{"lib-b":"^1.0.0"}}"#,
    );

    let out2 = lpm_with_registry(&project, &mock2.url())
        .args([
            "install",
            "--filter",
            "@ws/member-b",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("filtered member-b install");
    assert_ok(&out2, "filtered member-b install");

    assert_eq!(
        locked_versions_by_name(&project).get("shared").unwrap(),
        &BTreeSet::from(["4.17.20".to_string(), "4.17.21".to_string()]),
        "workspace root lpm.lock must contain both 4.17.20 and 4.17.21 before dedupe"
    );

    // Finally, upstream publishes shared@4.17.22. Workspace dedupe --strategy locked
    // collapses member-a and member-b onto 4.17.21 without jumping to 4.17.22.
    let mock3 = MockRegistry::start().await;
    mount_npm_package(
        &mock3,
        "shared",
        &[
            ("4.17.20", serde_json::json!({})),
            ("4.17.21", serde_json::json!({})),
            ("4.17.22", serde_json::json!({})),
        ],
        "4.17.22",
    )
    .await;
    mount_npm_package(
        &mock3,
        "lib-a",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock3,
        "lib-b",
        &[("1.0.0", serde_json::json!({ "shared": "^4.17.21" }))],
        "1.0.0",
    )
    .await;

    // Remove root node_modules and .lpm/install-hash to verify that workspace --check
    // and --dry-run do not mutate dependency-free workspace roots or members.
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
    let lock_before = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();

    let ws_check = lpm_with_registry(&project, &mock3.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("workspace dedupe --check");
    assert_eq!(ws_check.status.code(), Some(1));
    let ws_check_json: serde_json::Value = serde_json::from_slice(&ws_check.stdout).unwrap();
    assert_eq!(ws_check_json["changed"], true);
    assert_eq!(ws_check_json["packages_before"], 4);
    assert_eq!(ws_check_json["packages_after"], 3);
    assert_eq!(ws_check_json["removed_instances"], 1);
    assert_eq!(ws_check_json["updated_lockfile"], false);
    assert_eq!(ws_check_json["linked_node_modules"], false);
    assert!(!project.path().join("node_modules").exists());
    assert!(!project.path().join(".lpm/install-hash").exists());
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before
    );

    let ws_dry = lpm_with_registry(&project, &mock3.url())
        .args(["dedupe", "--dry-run", "--json"])
        .output()
        .expect("workspace dedupe --dry-run");
    assert_ok(&ws_dry, "workspace dedupe --dry-run");
    assert!(!project.path().join("node_modules").exists());
    assert!(!project.path().join(".lpm/install-hash").exists());
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before
    );

    let dedupe = lpm_with_registry(&project, &mock3.url())
        .args(["dedupe", "--json"])
        .output()
        .expect("workspace dedupe");
    assert_ok(&dedupe, "workspace dedupe");
    let json: serde_json::Value = serde_json::from_slice(&dedupe.stdout).unwrap();
    assert_eq!(json["success"], true);
    assert_eq!(json["changed"], true);
    assert_eq!(json["packages_before"], 4);
    assert_eq!(json["packages_after"], 3);
    assert_eq!(json["removed_instances"], 1);
    assert_eq!(json["duplicate_packages_before"], 1);
    assert_eq!(json["duplicate_packages_after"], 0);
    assert_eq!(json["updated_lockfile"], true);
    assert_eq!(json["linked_node_modules"], true);

    assert_eq!(
        locked_versions_by_name(&project).get("shared").unwrap(),
        &BTreeSet::from(["4.17.21".to_string()]),
        "workspace dedupe must collapse shared across members onto locked 4.17.21"
    );
}

#[tokio::test]
async fn dedupe_empty_dependency_dry_run_and_check_make_zero_writes() {
    let (project, mock) = setup_duplicated_standalone_project().await;
    project.write_file(
        "package.json",
        r#"{"name":"dedupe-app","version":"1.0.0","dependencies":{}}"#,
    );
    let lock_before = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    let hash_before = std::fs::read_to_string(project.path().join(".lpm/install-hash")).unwrap();
    let nm_marker = project.path().join("node_modules/.keep-me");
    std::fs::write(&nm_marker, "present").unwrap();

    let dry = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--dry-run", "--json"])
        .output()
        .expect("empty-dep dedupe --dry-run");
    assert_ok(&dry, "empty-dep dedupe --dry-run");
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["changed"], true);
    assert_eq!(dry_json["packages_after"], 0);
    assert_eq!(dry_json["updated_lockfile"], false);
    assert_eq!(dry_json["linked_node_modules"], false);
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before,
        "empty-dep --dry-run must not rewrite lpm.lock"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join(".lpm/install-hash")).unwrap(),
        hash_before,
        "empty-dep --dry-run must not rewrite .lpm/install-hash"
    );
    assert!(
        nm_marker.is_file(),
        "empty-dep --dry-run must not modify node_modules"
    );

    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("empty-dep dedupe --check");
    assert!(
        !check.status.success(),
        "empty-dep dedupe --check must fail when lpm.lock still has stale packages"
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["success"], false);
    assert_eq!(check_json["changed"], true);
    assert_eq!(check_json["updated_lockfile"], false);
    assert_eq!(check_json["linked_node_modules"], false);
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before,
        "empty-dep --check must not rewrite lpm.lock"
    );
    assert!(
        nm_marker.is_file(),
        "empty-dep --check must not modify node_modules"
    );

    let lock_only = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--lockfile-only", "--json"])
        .output()
        .expect("empty-dep dedupe --lockfile-only");
    assert_ok(&lock_only, "empty-dep dedupe --lockfile-only");
    let lock_only_json: serde_json::Value = serde_json::from_slice(&lock_only.stdout).unwrap();
    assert_eq!(lock_only_json["changed"], true);
    assert_eq!(lock_only_json["updated_lockfile"], true);
    assert_eq!(lock_only_json["linked_node_modules"], false);
    assert!(
        nm_marker.is_file(),
        "empty-dep --lockfile-only must not modify node_modules"
    );
    assert!(
        read_lockfile(&project).packages.is_empty(),
        "empty-dep --lockfile-only must clear lpm.lock packages"
    );
}

#[tokio::test]
async fn dedupe_pubgrub_fallback_honors_strategy_locked() {
    let (project, mock) = setup_duplicated_standalone_project().await;

    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .args(["dedupe", "--json"])
        .output()
        .expect("pubgrub dedupe");
    assert_ok(&out, "pubgrub dedupe");

    let after = locked_versions_by_name(&project);
    assert_eq!(
        after.get("shared").unwrap(),
        &BTreeSet::from(["4.17.21".to_string()]),
        "LPM_RESOLVER=pubgrub must collapse shared to locked 4.17.21"
    );
    assert_eq!(
        after.get("pinned-lib").unwrap(),
        &BTreeSet::from(["1.0.0".to_string()]),
        "LPM_RESOLVER=pubgrub must keep pinned-lib at locked 1.0.0"
    );
}

#[tokio::test]
async fn dedupe_skip_mode_preserves_sha512_integrity_for_shasum_only_packuments() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "shasum-only", "version": "1.0.0" }),
        &[],
    );
    let single = mock.package_metadata("shasum-only", "1.0.0", &tarball);
    let mut version_doc = single["versions"]["1.0.0"].clone();
    // Strip integrity so the packument only publishes legacy shasum.
    version_doc["dist"]
        .as_object_mut()
        .unwrap()
        .remove("integrity");
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("shasum-only", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    let metadata = serde_json::json!({
        "name": "shasum-only",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": version_doc },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    mock.with_npm_package_documents(
        &metadata,
        "2025-01-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"sri-app","version":"1.0.0","dependencies":{"shasum-only":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&install, "initial install");
    let locked_sri = read_lockfile(&project).packages[0]
        .integrity
        .clone()
        .expect("install must compute sha512 integrity");
    assert!(locked_sri.starts_with("sha512-"));

    // --strategy highest --check must report unchanged (not downgrade sha512 to sha1).
    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--strategy", "highest", "--check", "--json"])
        .output()
        .expect("dedupe --strategy highest --check");
    assert_ok(&check, "dedupe --strategy highest --check");
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["changed"], false);

    // --strategy highest --lockfile-only must preserve the sha512 pin.
    let lock_only = lpm_with_registry(&project, &mock.url())
        .args([
            "dedupe",
            "--strategy",
            "highest",
            "--lockfile-only",
            "--json",
        ])
        .output()
        .expect("dedupe --strategy highest --lockfile-only");
    assert_ok(&lock_only, "dedupe --strategy highest --lockfile-only");
    let after_sri = read_lockfile(&project).packages[0]
        .integrity
        .clone()
        .unwrap();
    assert_eq!(after_sri, locked_sri);
}

#[tokio::test]
async fn dedupe_locked_holds_dist_tag_dependency_when_upstream_tag_moves() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "tagged-lib",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "shared",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "holder-a",
        &[("1.0.0", serde_json::json!({ "shared": "^1.0.0" }))],
        "1.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"tag-app","version":"1.0.0","dependencies":{"tagged-lib":"latest","holder-a":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&install, "initial install");

    // Publish shared@1.1.0 and add holder-b (requiring shared@^1.1.0) so lpm.lock holds both
    // shared@1.0.0 and shared@1.1.0 without mutating holder-a@1.0.0's tarball.
    let _ = std::fs::remove_dir_all(project.cache_dir());
    mock.server().reset().await;
    mount_npm_package(
        &mock,
        "tagged-lib",
        &[("1.0.0", serde_json::json!({}))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.1.0", serde_json::json!({})),
        ],
        "1.1.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "holder-a",
        &[("1.0.0", serde_json::json!({ "shared": "^1.0.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "holder-b",
        &[("1.0.0", serde_json::json!({ "shared": "^1.1.0" }))],
        "1.0.0",
    )
    .await;
    project.write_file(
        "package.json",
        r#"{"name":"tag-app","version":"1.0.0","dependencies":{"tagged-lib":"latest","holder-a":"^1.0.0","holder-b":"^1.0.0"}}"#,
    );
    let install2 = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("second install adding holder-b");
    assert_ok(&install2, "second install adding holder-b");

    // Upstream moves tagged-lib@latest to 2.0.0 while all previously published versions remain immutable.
    let _ = std::fs::remove_dir_all(project.cache_dir());
    mock.server().reset().await;
    mount_npm_package(
        &mock,
        "tagged-lib",
        &[
            ("1.0.0", serde_json::json!({})),
            ("2.0.0", serde_json::json!({})),
        ],
        "2.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.1.0", serde_json::json!({})),
        ],
        "1.1.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "holder-a",
        &[("1.0.0", serde_json::json!({ "shared": "^1.0.0" }))],
        "1.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "holder-b",
        &[("1.0.0", serde_json::json!({ "shared": "^1.1.0" }))],
        "1.0.0",
    )
    .await;

    let dedupe = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--json"])
        .output()
        .expect("dedupe with moved dist-tag");
    assert_ok(&dedupe, "dedupe with moved dist-tag");

    let after = locked_versions_by_name(&project);
    assert_eq!(
        after.get("shared").unwrap(),
        &BTreeSet::from(["1.1.0".to_string()])
    );
    assert_eq!(
        after.get("tagged-lib").unwrap(),
        &BTreeSet::from(["1.0.0".to_string()]),
        "--strategy locked must hold tagged-lib at locked 1.0.0 when latest moves to 2.0.0"
    );
}

#[tokio::test]
async fn dedupe_locked_preserves_dist_tag_without_jumping_to_other_locked_major() {
    let mock = MockRegistry::start().await;
    let t1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "tagged-lib", "version": "1.0.0" }),
        &[],
    );
    let t2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "tagged-lib", "version": "2.0.0" }),
        &[],
    );
    let v1_doc = mock.package_metadata("tagged-lib", "1.0.0", &t1)["versions"]["1.0.0"].clone();
    let v2_doc = mock.package_metadata("tagged-lib", "2.0.0", &t2)["versions"]["2.0.0"].clone();
    for (version, bytes) in [("1.0.0", t1), ("2.0.0", t2)] {
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path("tagged-lib", version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": "tagged-lib",
        "dist-tags": { "latest": "2.0.0", "legacy": "1.0.0" },
        "versions": { "1.0.0": v1_doc, "2.0.0": v2_doc },
        "time": {
            "1.0.0": "2024-01-01T00:00:00.000Z",
            "2.0.0": "2025-01-01T00:00:00.000Z",
        },
    });
    mock.with_npm_package_documents(
        &metadata,
        "2025-01-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;
    mount_npm_package(
        &mock,
        "holder",
        &[("1.0.0", serde_json::json!({ "tagged-lib": "^2.0.0" }))],
        "1.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"tag-major-app","version":"1.0.0","dependencies":{"tagged-lib":"legacy","holder":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&install, "initial install");

    let dedupe = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--json"])
        .output()
        .expect("dedupe with legacy dist-tag and v2 holder");
    assert_ok(&dedupe, "dedupe with legacy dist-tag and v2 holder");
    let dedupe_json: serde_json::Value = serde_json::from_slice(&dedupe.stdout).unwrap();
    assert_eq!(dedupe_json["changed"], false);
    assert_eq!(dedupe_json["updated_lockfile"], false);

    let lf = read_lockfile(&project);
    assert_eq!(
        lf.root_resolutions
            .get("tagged-lib")
            .map(|r| r.version.as_str()),
        Some("1.0.0"),
        "legacy dist-tag root must stay at 1.0.0 instead of jumping to locked 2.0.0"
    );

    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("dedupe --check");
    assert_ok(&check, "dedupe --check");
}

#[tokio::test]
async fn dedupe_workspace_lockfile_only_preserves_locked_sha512_integrity() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "ws-shasum", "version": "1.0.0" }),
        &[],
    );
    let single = mock.package_metadata("ws-shasum", "1.0.0", &tarball);
    let mut version_doc = single["versions"]["1.0.0"].clone();
    version_doc["dist"]
        .as_object_mut()
        .unwrap()
        .remove("integrity");
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("ws-shasum", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    let metadata = serde_json::json!({
        "name": "ws-shasum",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": version_doc },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    mock.with_npm_package_documents(
        &metadata,
        "2025-01-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project =
        TempProject::empty(r#"{"name":"ws-sri-root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-shasum":"^1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install");
    assert_ok(&install, "workspace install");

    let before_sri = read_lockfile(&project)
        .workspace_packages
        .values()
        .find(|p| p.name == "ws-shasum")
        .and_then(|p| p.integrity.clone())
        .expect("workspace install must record sha512 integrity");
    assert!(before_sri.starts_with("sha512-"));

    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--strategy", "highest", "--check", "--json"])
        .output()
        .expect("workspace dedupe --check");
    assert_ok(&check, "workspace dedupe --check");
    let check_json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["changed"], false);

    let lock_only = lpm_with_registry(&project, &mock.url())
        .args([
            "dedupe",
            "--strategy",
            "highest",
            "--lockfile-only",
            "--json",
        ])
        .output()
        .expect("workspace dedupe --lockfile-only");
    assert_ok(&lock_only, "workspace dedupe --lockfile-only");
    let lock_only_json: serde_json::Value = serde_json::from_slice(&lock_only.stdout).unwrap();
    assert_eq!(lock_only_json["updated_lockfile"], false);
    let after_sri = read_lockfile(&project)
        .workspace_packages
        .values()
        .find(|p| p.name == "ws-shasum")
        .and_then(|p| p.integrity.clone())
        .expect("workspace dedupe --lockfile-only must retain integrity");
    assert_eq!(after_sri, before_sri);
}

#[tokio::test]
async fn dedupe_workspace_lockfile_only_preserves_cross_importer_sha512_on_collapse() {
    let mock = MockRegistry::start().await;
    let t1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "ws-shasum", "version": "1.0.0" }),
        &[],
    );
    let t2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "ws-shasum", "version": "1.1.0" }),
        &[],
    );
    let mut v1_doc = mock.package_metadata("ws-shasum", "1.0.0", &t1)["versions"]["1.0.0"].clone();
    let mut v2_doc = mock.package_metadata("ws-shasum", "1.1.0", &t2)["versions"]["1.1.0"].clone();
    v1_doc["dist"].as_object_mut().unwrap().remove("integrity");
    v2_doc["dist"].as_object_mut().unwrap().remove("integrity");
    for (ver, bytes) in [("1.0.0", t1), ("1.1.0", t2)] {
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path("ws-shasum", ver)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": "ws-shasum",
        "dist-tags": { "latest": "1.1.0" },
        "versions": { "1.0.0": v1_doc, "1.1.0": v2_doc },
        "time": {
            "1.0.0": "2024-01-01T00:00:00.000Z",
            "1.1.0": "2025-01-01T00:00:00.000Z",
        },
    });
    mock.with_npm_package_documents(
        &metadata,
        "2025-01-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project =
        TempProject::empty(r#"{"name":"ws-cross-sri","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-shasum":"=1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"ws-shasum":"^1.1.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial workspace install");
    assert_ok(&install, "initial workspace install");

    let locked_v2_sri = read_lockfile(&project)
        .workspace_packages
        .values()
        .find(|p| p.name == "ws-shasum" && p.version == "1.1.0")
        .and_then(|p| p.integrity.clone())
        .expect("workspace install must record sha512 integrity for 1.1.0");
    assert!(locked_v2_sri.starts_with("sha512-"));

    // Relax member A so dedupe collapses A from 1.0.0 onto B's 1.1.0.
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-shasum":"^1.0.0"}}"#,
    );
    let lock_only = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--lockfile-only", "--json"])
        .output()
        .expect("workspace dedupe --lockfile-only collapse");
    assert_ok(&lock_only, "workspace dedupe --lockfile-only collapse");

    let after = read_lockfile(&project);
    let shasum_rows: Vec<_> = after
        .workspace_packages
        .values()
        .filter(|p| p.name == "ws-shasum")
        .collect();
    assert_eq!(
        shasum_rows.len(),
        1,
        "cross-importer collapse must emit a single workspace_packages row, not a sha1+sha512 duplicate"
    );
    assert_eq!(shasum_rows[0].version, "1.1.0");
    assert_eq!(
        shasum_rows[0].integrity.as_deref(),
        Some(locked_v2_sri.as_str()),
        "member A collapsing onto member B's version must preserve B's sha512 integrity"
    );
}

#[tokio::test]
async fn dedupe_scripted_workspace_check_and_lockfile_only_succeed_without_deadlock() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.1.0", serde_json::json!({})),
        ],
        "1.1.0",
    )
    .await;

    let project =
        TempProject::empty(r#"{"name":"scripted-ws","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"1.0.0","scripts":{"postinstall":"echo lib-hook >> hook.log"},"dependencies":{"shared":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"@ws/lib":"workspace:*","shared":"^1.1.0"}}"#,
    );
    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial scripted workspace install");
    assert_ok(&install, "initial scripted workspace install");
    let _ = std::fs::remove_file(project.path().join("packages/lib/hook.log"));

    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--strategy", "highest", "--check", "--json"])
        .output()
        .expect("scripted workspace dedupe --check");
    assert_ok(&check, "scripted workspace dedupe --check");
    assert!(
        !project.path().join("packages/lib/hook.log").exists(),
        "--check must not run workspace lifecycle scripts"
    );

    let lock_only = lpm_with_registry(&project, &mock.url())
        .args([
            "dedupe",
            "--strategy",
            "highest",
            "--lockfile-only",
            "--json",
        ])
        .output()
        .expect("scripted workspace dedupe --lockfile-only");
    assert_ok(&lock_only, "scripted workspace dedupe --lockfile-only");
    assert!(
        !project.path().join("packages/lib/hook.log").exists(),
        "--lockfile-only must not run workspace lifecycle scripts"
    );
}

#[tokio::test]
async fn dedupe_standalone_apply_runs_root_lifecycle_hooks_while_skip_modes_do_not() {
    let (project, mock) = setup_duplicated_standalone_project().await;
    project.write_file(
        "package.json",
        r#"{"name":"dedupe-app","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').appendFileSync('postinstall.log', 'ran\\n')\""},"dependencies":{"pkg-a":"^1.0.0","pkg-b":"^1.0.0","pinned-lib":"^1.0.0"}}"#,
    );

    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("standalone dedupe --check");
    assert!(!check.status.success());
    assert!(
        !project.path().join("postinstall.log").exists(),
        "--check must not run root postinstall"
    );

    let apply = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--json"])
        .output()
        .expect("standalone dedupe apply");
    assert_ok(&apply, "standalone dedupe apply");
    assert!(
        project.path().join("postinstall.log").is_file(),
        "standalone dedupe apply must run root postinstall"
    );
}

#[tokio::test]
async fn dedupe_check_detects_cross_importer_collapse_when_member_b_declares_lower_root() {
    // Member A depends on `consumer@^1.0.0` (which needs `shared@^1.0.0`,
    // originally locked to `shared@1.2.0`). Member B is later added with a
    // direct root `shared: "1.0.0"`. Because workspace resolution shares
    // declared roots across importers, `lpm dedupe --check` must report exit 1
    // (collapsible onto `shared@1.0.0`) rather than falsely unchanged.
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "shared",
        &[
            ("1.0.0", serde_json::json!({})),
            ("1.2.0", serde_json::json!({})),
        ],
        "1.2.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "consumer",
        &[("1.0.0", serde_json::json!({ "shared": "^1.0.0" }))],
        "1.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ws-cross-root","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"consumer":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0"}"#,
    );

    // Step 1: install with only member A depending on consumer -> locks shared@1.2.0.
    let install1 = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial workspace install");
    assert_ok(&install1, "initial workspace install");

    // Step 2: add `shared: "1.0.0"` to member B and install -> lockfile now has
    // both `shared@1.0.0` (member B) and `shared@1.2.0` (member A's consumer).
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"shared":"1.0.0"}}"#,
    );
    let install2 = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("second workspace install");
    assert_ok(&install2, "second workspace install");
    assert_eq!(
        locked_versions_by_name(&project)["shared"],
        BTreeSet::from(["1.0.0".to_string(), "1.2.0".to_string()]),
        "setup must have both shared@1.0.0 and shared@1.2.0 locked"
    );

    // Step 3: `lpm dedupe --check` must exit 1 (changed: true), NOT exit 0.
    let check = lpm_with_registry(&project, &mock.url())
        .args(["dedupe", "--check", "--json"])
        .output()
        .expect("workspace dedupe --check");
    assert_eq!(
        check.status.code(),
        Some(1),
        "cross-importer collapsible workspace must exit 1 on --check\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["changed"], true, "{report}");
}
