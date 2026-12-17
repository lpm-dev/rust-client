//! Workflow tests for `lpm catalog migrate`.

mod support;

use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_pkg(mock: &MockRegistry, name: &str, version: &str) {
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": name,
            "version": version,
            "main": "index.js",
        }),
        &[(
            "index.js",
            format!("module.exports = '{name}@{version}';\n").as_bytes(),
        )],
    );
    let packument = mock.package_metadata(name, version, &tarball);
    Mock::given(method("GET"))
        .and(path(format!("/{name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(mock.server())
        .await;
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

#[tokio::test]
async fn catalog_migrate_hoists_shared_deps_preserving_format_idempotency_and_frozen_lockfile() {
    let mock = MockRegistry::start().await;
    mount_pkg(&mock, "shared-pkg", "1.0.0").await;
    mount_pkg(&mock, "single-ws-pkg", "1.0.0").await;
    let tarball_2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "conflict-pkg", "version": "2.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'conflict-pkg@2.0.0';\n")],
    );
    let tarball_1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "conflict-pkg", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'conflict-pkg@1.0.0';\n")],
    );
    let mut conflict_packument = mock.package_metadata("conflict-pkg", "1.0.0", &tarball_1);
    let conflict_v2 = mock.package_metadata("conflict-pkg", "2.0.0", &tarball_2);
    conflict_packument["dist-tags"]["latest"] = serde_json::json!("2.0.0");
    conflict_packument["versions"]["2.0.0"] = conflict_v2["versions"]["2.0.0"].clone();
    Mock::given(method("GET"))
        .and(path("/conflict-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&conflict_packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("conflict-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_1)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("conflict-pkg", "2.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_2)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        "{\n  \"name\": \"migrate-ws\",\n  \"private\": true,\n  \"workspaces\": [\"packages/*\"]\n}\n",
    );
    let pkg_a_initial = "{\r\n    \"name\": \"@ws/a\",\r\n    \"dependencies\": {\r\n        \"shared-pkg\": \"^1.0.0\",\r\n        \"single-ws-pkg\": \"^1.0.0\",\r\n        \"conflict-pkg\": \"^1.0.0\",\r\n        \"@ws/c\": \"workspace:*\"\r\n    },\r\n    \"optionalDependencies\": {\r\n        \"single-ws-pkg\": \"^1.0.0\"\r\n    },\r\n    \"peerDependencies\": {\r\n        \"peer-shared\": \"^1.0.0\"\r\n    }\r\n}";
    let pkg_b_initial = "{\n\t\"name\": \"@ws/b\",\n\t\"devDependencies\": {\n\t\t\"shared-pkg\": \"^1.0.0\",\n\t\t\"conflict-pkg\": \"^2.0.0\"\n\t},\n\t\"peerDependencies\": {\n\t\t\"peer-shared\": \"^1.0.0\"\n\t}\n}\n";
    let pkg_c_initial = "{\n  \"name\": \"@ws/c\",\n  \"version\": \"1.0.0\"\n}\n";
    project.write_file("packages/a/package.json", pkg_a_initial);
    project.write_file("packages/b/package.json", pkg_b_initial);
    project.write_file("packages/c/package.json", pkg_c_initial);

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // 1. Dry run previews without mutating any file.
    let dry = lpm(&project)
        .args(["--json", "catalog", "migrate", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    insta::assert_json_snapshot!("catalog_migrate_dry_run_json_envelope", dry_json);
    assert_eq!(dry_json["mode"], "dry_run");
    assert_eq!(dry_json["migrated_count"], 1);
    assert_eq!(dry_json["conflict_count"], 1);
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap(),
        pkg_a_initial,
        "dry-run must not touch manifests"
    );

    // 2. Check mode exits 1 with success=false when migrations are pending.
    let check_pending = lpm(&project)
        .args(["--json", "catalog", "migrate", "--check"])
        .output()
        .unwrap();
    assert!(!check_pending.status.success());
    let check_json: serde_json::Value = serde_json::from_slice(&check_pending.stdout).unwrap();
    assert_eq!(check_json["success"], false);
    assert_eq!(check_json["mode"], "check");
    assert_eq!(check_json["changed"], true);

    // 3. Apply migration and verify format preservation + lockfile synchronization.
    let applied = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied_json: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied_json["success"], true);
    assert_eq!(applied_json["mode"], "apply");
    assert_eq!(applied_json["changed"], true);
    assert_eq!(applied_json["resolution_neutral"], true);
    assert_eq!(applied_json["lockfile_updated"], true);
    assert_eq!(applied_json["migrated_count"], 1);
    assert_eq!(applied_json["rewritten_occurrences"], 2);
    assert_eq!(applied_json["conflict_count"], 1);

    let pkg_a_after =
        std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap();
    assert_eq!(
        pkg_a_after,
        pkg_a_initial.replace("\"shared-pkg\": \"^1.0.0\"", "\"shared-pkg\": \"catalog:\""),
        "packages/a must preserve 4-space indent, CRLF, key order, and no trailing newline"
    );
    let pkg_b_after =
        std::fs::read_to_string(project.path().join("packages/b/package.json")).unwrap();
    assert_eq!(
        pkg_b_after,
        pkg_b_initial.replace("\"shared-pkg\": \"^1.0.0\"", "\"shared-pkg\": \"catalog:\""),
        "packages/b must preserve tab indent, LF, and trailing newline"
    );
    let root_after = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    let root_val: serde_json::Value = serde_json::from_str(&root_after).unwrap();
    assert_eq!(root_val["catalogs"]["default"]["shared-pkg"], "^1.0.0");
    assert!(
        root_val["catalogs"]["default"]
            .get("single-ws-pkg")
            .is_none()
    );
    assert!(root_val["catalogs"]["default"].get("peer-shared").is_none());
    assert!(
        root_val["catalogs"]["default"]
            .get("conflict-pkg")
            .is_none()
    );

    // 4. Frozen install and `catalog show --resolved` succeed immediately!
    let frozen = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        frozen.status.success(),
        "frozen install after resolution-neutral catalog migrate failed: {}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    let resolved = lpm(&project)
        .args(["--json", "catalog", "show", "--resolved"])
        .output()
        .unwrap();
    assert!(
        resolved.status.success(),
        "catalog show --resolved failed: {}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved_json: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved_json["count"], 1);
    assert_eq!(resolved_json["entries"][0]["package"], "shared-pkg");
    assert_eq!(resolved_json["entries"][0]["version"], "1.0.0");

    // 5. Second run is byte-identical and idempotent; `--check` exits 0.
    let lock_after_first = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    let second = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(second.status.success());
    let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_json["changed"], false);
    assert_eq!(second_json["migrated_count"], 0);
    assert_eq!(
        std::fs::read_to_string(project.path().join("package.json")).unwrap(),
        root_after
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap(),
        pkg_a_after
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/b/package.json")).unwrap(),
        pkg_b_after
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_after_first
    );

    let check_clean = lpm(&project)
        .args(["--json", "catalog", "migrate", "--check"])
        .output()
        .unwrap();
    assert!(check_clean.status.success());
    let check_clean_json: serde_json::Value = serde_json::from_slice(&check_clean.stdout).unwrap();
    assert_eq!(check_clean_json["success"], true);
    assert_eq!(check_clean_json["changed"], false);
}

#[test]
fn catalog_migrate_allow_conflict_latest_unifies_comparable_ranges_and_skips_tags() {
    let project = TempProject::empty(
        r#"{
  "name": "conflict-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": {
    "semver-conflict": "^1.2.0",
    "tag-conflict": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "semver-conflict": "^2.4.0",
    "tag-conflict": "latest"
  }
}
"#,
    );

    let output = lpm(&project)
        .args(["--json", "catalog", "migrate", "--allow-conflict-latest"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "allow-conflict-latest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["resolution_neutral"], false);
    assert_eq!(json["lockfile_updated"], false);
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["migrated"][0]["package"], "semver-conflict");
    assert_eq!(json["migrated"][0]["specifier"], "^2.4.0");
    assert_eq!(json["migrated"][0]["conflict_resolved"], true);
    assert_eq!(json["conflict_count"], 1);
    assert_eq!(json["conflicts"][0]["package"], "tag-conflict");
    assert_eq!(json["conflicts"][0]["reason"], "non_comparable_specifiers");
}

#[test]
fn catalog_migrate_refuses_pnpm_workspace_yaml_catalogs_without_explicit_to_flag() {
    let project = TempProject::empty(
        r#"{
  "name": "yaml-cat-ws",
  "private": true
}
"#,
    );
    let yaml_with_comments = "# Important comment that must never be stripped\npackages:\n  - packages/*\ncatalog:\n  existing-pkg: ^1.0.0\n";
    project.write_file("pnpm-workspace.yaml", yaml_with_comments);
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": { "shared-dep": "^3.0.0" }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": { "shared-dep": "^3.0.0" }
}
"#,
    );

    let refused = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let refused_json: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(refused_json["error_code"], "workspace");
    assert_eq!(
        std::fs::read_to_string(project.path().join("pnpm-workspace.yaml")).unwrap(),
        yaml_with_comments,
        "pnpm-workspace.yaml must remain untouched"
    );

    let allowed = lpm(&project)
        .args(["--json", "catalog", "migrate", "--to", "package.json"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "explicit --to package.json should succeed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("pnpm-workspace.yaml")).unwrap(),
        yaml_with_comments,
        "pnpm-workspace.yaml comments must remain byte-for-byte untouched"
    );
    let root_val: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(root_val["catalogs"]["default"]["shared-dep"], "^3.0.0");
}

#[test]
fn catalog_migrate_named_catalog_include_peer_and_incremental_member_migration() {
    let project = TempProject::empty(
        r#"{
  "name": "named-cat-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "peerDependencies": { "react": "^19.0.0" }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "peerDependencies": { "react": "^19.0.0" }
}
"#,
    );

    let first = lpm(&project)
        .args([
            "--json",
            "catalog",
            "migrate",
            "--catalog",
            "react19",
            "--include-peer",
        ])
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "named catalog migrate failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_json["catalog"], "react19");
    assert_eq!(first_json["reference"], "catalog:react19");
    assert_eq!(first_json["migrated_count"], 1);

    // Add a third member with the same spec and migrate incrementally.
    project.write_file(
        "packages/c/package.json",
        r#"{
  "name": "@ws/c",
  "dependencies": { "react": "^19.0.0" }
}
"#,
    );
    let incremental = lpm(&project)
        .args([
            "--json",
            "catalog",
            "migrate",
            "--catalog",
            "react19",
            "--include-peer",
        ])
        .output()
        .unwrap();
    assert!(incremental.status.success());
    let inc_json: serde_json::Value = serde_json::from_slice(&incremental.stdout).unwrap();
    assert_eq!(inc_json["migrated_count"], 1);
    assert_eq!(
        inc_json["migrated"][0]["workspaces"],
        serde_json::json!(["packages/c"])
    );
    let pkg_c: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("packages/c/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pkg_c["dependencies"]["react"], "catalog:react19");
}

#[test]
fn catalog_migrate_rejects_non_workspace_and_invalid_arguments() {
    let standalone = TempProject::empty(
        r#"{
  "name": "standalone-app",
  "dependencies": { "zod": "^3.0.0" }
}
"#,
    );
    let non_ws = lpm(&standalone)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(!non_ws.status.success());
    let non_ws_json: serde_json::Value = serde_json::from_slice(&non_ws.stdout).unwrap();
    assert_eq!(non_ws_json["error_code"], "workspace");

    let zero_min = lpm(&standalone)
        .args(["--json", "catalog", "migrate", "--min-workspaces", "0"])
        .output()
        .unwrap();
    assert!(!zero_min.status.success());
    let zero_json: serde_json::Value = serde_json::from_slice(&zero_min.stdout).unwrap();
    assert_eq!(zero_json["error_code"], "config");

    let bad_cat = lpm(&standalone)
        .args(["--json", "catalog", "migrate", "--catalog", "catalog:foo"])
        .output()
        .unwrap();
    assert!(!bad_cat.status.success());
    let bad_cat_json: serde_json::Value = serde_json::from_slice(&bad_cat.stdout).unwrap();
    assert_eq!(bad_cat_json["error_code"], "config");
}
