//! Workflow tests for `lpm catalog migrate`.

#[allow(unused_imports)]
use crate::support;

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
    mount_pkg(&mock, "peer-shared", "1.0.0").await;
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
    "semver-conflict": "^2.2.0",
    "major-conflict": "^1.2.0",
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
    "major-conflict": "^2.0.0",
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
    assert_eq!(json["conflict_count"], 2);
    let conflicts = json["conflicts"].as_array().unwrap();
    assert!(
        conflicts
            .iter()
            .any(|c| c["package"] == "major-conflict" && c["reason"] == "non_comparable_specifiers"),
        "cross-major conflicts must not be silently unified: {conflicts:?}"
    );
    assert!(
        conflicts
            .iter()
            .any(|c| c["package"] == "tag-conflict" && c["reason"] == "non_comparable_specifiers"),
        "tag conflicts must not be unified: {conflicts:?}"
    );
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
    assert_eq!(zero_min.status.code(), Some(2));
    let zero_json: serde_json::Value = serde_json::from_slice(&zero_min.stdout).unwrap();
    assert_eq!(zero_json["error_code"], "usage");

    let bad_cat = lpm(&standalone)
        .args(["--json", "catalog", "migrate", "--catalog", "catalog:foo"])
        .output()
        .unwrap();
    assert!(!bad_cat.status.success());
    let bad_cat_json: serde_json::Value = serde_json::from_slice(&bad_cat.stdout).unwrap();
    assert_eq!(bad_cat_json["error_code"], "config");
}

#[tokio::test]
async fn catalog_migrate_skips_workspace_members_declared_with_plain_semver_ranges() {
    let mock = MockRegistry::start().await;
    mount_pkg(&mock, "ext-shared", "1.0.0").await;

    let project = TempProject::empty(
        r#"{
  "name": "npm-ws-member-range",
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
    "@ws/shared-lib": "^1.0.0",
    "ext-shared": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "@ws/shared-lib": "^1.0.0",
    "ext-shared": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/shared-lib/package.json",
        r#"{
  "name": "@ws/shared-lib",
  "version": "1.0.0"
}
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        migrated.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["migrated"][0]["package"], "ext-shared");
    assert_eq!(json["lockfile_updated"], true);

    // `catalog show --resolved` must succeed cleanly because @ws/shared-lib was not hoisted.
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
    assert_eq!(resolved_json["entries"][0]["package"], "ext-shared");
}

#[tokio::test]
async fn catalog_migrate_skips_lockfile_update_when_root_catalogs_drifted_before_migration() {
    let mock = MockRegistry::start().await;
    mount_pkg(&mock, "existing-cat-pkg", "1.0.0").await;
    mount_pkg(&mock, "new-shared-pkg", "1.0.0").await;

    let project = TempProject::empty(
        r#"{
  "name": "stale-cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": {
    "default": {
      "existing-cat-pkg": "^1.0.0"
    }
  }
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": {
    "existing-cat-pkg": "catalog:",
    "new-shared-pkg": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "new-shared-pkg": "^1.0.0"
  }
}
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Hand-edit an unrelated catalog entry without re-running `lpm install`.
    project.write_file(
        "package.json",
        r#"{
  "name": "stale-cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": {
    "default": {
      "existing-cat-pkg": "~1.0.0"
    }
  }
}
"#,
    );
    let lock_before = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(migrated.status.success());
    let json: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["lockfile_updated"], false);
    assert_eq!(json["lockfile_skipped_reason"], "stale_catalogs");
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before,
        "stale lpm.lock must remain untouched so catalog drift is not concealed"
    );
}

#[tokio::test]
async fn catalog_migrate_skips_lockfile_update_when_importers_lock_different_versions() {
    let mock = MockRegistry::start().await;
    let tarball_1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "drift-pkg", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let tarball_2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "drift-pkg", "version": "1.1.0", "main": "index.js" }),
        &[("index.js", b"module.exports = '1.1.0';\n")],
    );
    let mut packument = mock.package_metadata("drift-pkg", "1.0.0", &tarball_1);
    let packument_2 = mock.package_metadata("drift-pkg", "1.1.0", &tarball_2);
    packument["dist-tags"]["latest"] = serde_json::json!("1.1.0");
    packument["versions"]["1.1.0"] = packument_2["versions"]["1.1.0"].clone();
    Mock::given(method("GET"))
        .and(path("/drift-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("drift-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_1)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("drift-pkg", "1.1.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_2)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "divergent-lock-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": { "drift-pkg": "1.0.0" }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": { "drift-pkg": "^1.1.0" }
}
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Now make both packages declare "^1.0.0" and update their importer snapshots in lpm.lock
    // to simulate staggered installs where a locked 1.0.0 and b locked 1.1.0 under "^1.0.0".
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": { "drift-pkg": "^1.0.0" }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": { "drift-pkg": "^1.0.0" }
}
"#,
    );
    let lock_path = project.path().join("lpm.lock");
    let mut lock_text = std::fs::read_to_string(&lock_path).unwrap();
    lock_text = lock_text
        .replace("drift-pkg = \"1.0.0\"", "drift-pkg = \"^1.0.0\"")
        .replace("drift-pkg = \"^1.1.0\"", "drift-pkg = \"^1.0.0\"");
    std::fs::write(&lock_path, &lock_text).unwrap();

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(migrated.status.success());
    let json: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["lockfile_updated"], false);
    assert_eq!(json["lockfile_skipped_reason"], "divergent_locked_versions");
    assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_text);
}

#[test]
fn catalog_migrate_include_peer_never_narrows_peer_ranges_and_skips_prereleases() {
    let project = TempProject::empty(
        r#"{
  "name": "peer-safe-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "devDependencies": { "react": "^18.2.0", "beta-lib": "^1.0.0" },
  "peerDependencies": { "react": ">=18" }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "devDependencies": { "react": "^18.3.1", "beta-lib": "^2.0.0-beta.1" },
  "peerDependencies": { "react": ">=18" }
}
"#,
    );

    let output = lpm(&project)
        .args([
            "--json",
            "catalog",
            "migrate",
            "--include-peer",
            "--allow-conflict-latest",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["migrated"][0]["package"], "react");
    assert_eq!(json["migrated"][0]["specifier"], "^18.3.1");
    assert_eq!(json["conflict_count"], 1);
    assert_eq!(json["conflicts"][0]["package"], "beta-lib");

    let pkg_a: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pkg_a["devDependencies"]["react"], "catalog:");
    assert_eq!(
        pkg_a["peerDependencies"]["react"], ">=18",
        "peerDependencies range must never be narrowed by --allow-conflict-latest"
    );
}

#[test]
fn catalog_migrate_refuses_non_string_existing_catalog_entry_without_mutating() {
    let root_initial = r#"{
  "name": "bad-cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": {
    "default": {
      "shared-dep": { "version": "^1.0.0" }
    }
  }
}
"#;
    let project = TempProject::empty(root_initial);
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "@ws/a", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{ "name": "@ws/b", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );

    let output = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "must refuse to overwrite non-string catalog entry"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("package.json")).unwrap(),
        root_initial
    );
}

#[test]
fn catalog_migrate_refuses_to_narrow_existing_catalog_backed_peer_under_allow_conflict_latest() {
    let root_initial = r#"{
  "name": "peer-cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": {
    "default": {
      "react": "^18.0.0"
    }
  }
}
"#;
    let project = TempProject::empty(root_initial);
    project.write_file(
        "packages/ui/package.json",
        r#"{
  "name": "@ws/ui",
  "peerDependencies": {
    "react": "catalog:"
  }
}
"#,
    );
    project.write_file(
        "packages/app-a/package.json",
        r#"{
  "name": "@ws/app-a",
  "dependencies": {
    "react": "^19.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/app-b/package.json",
        r#"{
  "name": "@ws/app-b",
  "dependencies": {
    "react": "^19.0.0"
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
        "migrate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["migrated_count"], 0);
    assert_eq!(json["conflict_count"], 1);
    assert_eq!(json["conflicts"][0]["package"], "react");
    assert_eq!(json["conflicts"][0]["reason"], "existing_catalog_conflict");
    assert_eq!(
        std::fs::read_to_string(project.path().join("package.json")).unwrap(),
        root_initial,
        "root catalog entry backed by a peerDependency must stay untouched"
    );
}

#[test]
fn catalog_migrate_refuses_when_install_recovery_is_pending() {
    let root_initial = r#"{
  "name": "recovery-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#;
    let project = TempProject::empty(root_initial);
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "@ws/a", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{ "name": "@ws/b", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );
    project.write_file(".lpm/install-recovery/journal.json", "{}");

    for args in [
        vec!["--json", "catalog", "migrate", "--dry-run"],
        vec!["--json", "catalog", "migrate"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(
            !output.status.success(),
            "migrate ({args:?}) must refuse when install recovery is pending"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            combined.contains("install recovery is pending"),
            "unexpected error output: {combined}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(project.path().join("package.json")).unwrap(),
        root_initial
    );
}

#[test]
fn catalog_migrate_rejects_duplicate_root_catalog_keys_even_when_root_needs_no_writes() {
    let root_initial = r#"{
  "name": "dup-cat-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalogs": {
    "default": {
      "react": "^18.0.0",
      "\u0072eact": "^19.0.0"
    }
  }
}
"#;
    let project = TempProject::empty(root_initial);
    let pkg_a_initial = r#"{ "name": "@ws/a", "dependencies": { "react": "^19.0.0" } }"#;
    let pkg_b_initial = r#"{ "name": "@ws/b", "dependencies": { "react": "^19.0.0" } }"#;
    project.write_file("packages/a/package.json", pkg_a_initial);
    project.write_file("packages/b/package.json", pkg_b_initial);

    let output = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "must reject duplicate root catalog keys even when root needs no catalog writes"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap(),
        pkg_a_initial
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/b/package.json")).unwrap(),
        pkg_b_initial
    );
}

#[test]
fn catalog_migrate_skips_named_workspace_root_declared_with_plain_semver_ranges() {
    let project = TempProject::empty(
        r#"{
  "name": "@ws/root-pkg",
  "version": "1.0.0",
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
    "@ws/root-pkg": "^1.0.0",
    "ext-shared": "^2.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "@ws/root-pkg": "^1.0.0",
    "ext-shared": "^2.0.0"
  }
}
"#,
    );

    let output = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["migrated"][0]["package"], "ext-shared");
    let pkg_a: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("packages/a/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pkg_a["dependencies"]["@ws/root-pkg"], "^1.0.0");
    assert_eq!(pkg_a["dependencies"]["ext-shared"], "catalog:");
}

#[tokio::test]
async fn catalog_migrate_skips_lockfile_sync_when_workspace_root_peer_provider_fingerprint_is_present()
 {
    let mock = MockRegistry::start().await;
    mount_pkg(&mock, "root-peer-lib", "1.0.0").await;
    mount_pkg(&mock, "shared-dep", "1.0.0").await;

    let peer_consumer_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": {
                "root-peer-lib": "^1.0.0"
            }
        }),
        &[("index.js", b"module.exports = 'peer-consumer@1.0.0';\n")],
    );
    let mut peer_consumer_packument =
        mock.package_metadata("peer-consumer", "1.0.0", &peer_consumer_tarball);
    peer_consumer_packument["versions"]["1.0.0"]["peerDependencies"] =
        serde_json::json!({ "root-peer-lib": "^1.0.0" });
    Mock::given(method("GET"))
        .and(path("/peer-consumer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&peer_consumer_packument))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("peer-consumer", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(peer_consumer_tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "root-peer-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "lpm": {
    "autoInstallPeers": false
  },
  "dependencies": {
    "root-peer-lib": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "lpm": {
    "autoInstallPeers": false
  },
  "dependencies": {
    "peer-consumer": "^1.0.0",
    "shared-dep": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "shared-dep": "^1.0.0"
  }
}
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let lock_before = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock_before.contains("workspace-root-peer-providers-fingerprint"),
        "expected initial lockfile to record workspace-root-peer-providers-fingerprint"
    );

    let dry_run = lpm(&project)
        .args(["--json", "catalog", "migrate", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        dry_run.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    assert_eq!(dry_json["lockfile_updated"], false);
    assert_eq!(
        dry_json["lockfile_skipped_reason"],
        "root_peer_providers_changed"
    );
    assert!(
        !dry_json["files_modified"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "lpm.lock"),
        "dry-run must not promise lpm.lock update when apply will skip it"
    );

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        migrated.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(json["migrated_count"], 1);
    assert_eq!(json["lockfile_updated"], false);
    assert_eq!(
        json["lockfile_skipped_reason"],
        "root_peer_providers_changed"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("lpm.lock")).unwrap(),
        lock_before
    );
}

#[test]
fn catalog_migrate_refuses_when_member_install_recovery_is_pending_and_dry_run_creates_no_lpm_dir()
{
    let project = TempProject::empty(
        r#"{
  "name": "member-recovery-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "@ws/a", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{ "name": "@ws/b", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );

    // Dry-run on a fresh workspace with no `.lpm/` must not create `.lpm/`.
    let dry_run = lpm(&project)
        .args(["--json", "catalog", "migrate", "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_run.status.success());
    assert!(
        !project.path().join(".lpm").exists(),
        "--dry-run must not create .lpm/ on a workspace without existing .lpm/"
    );

    // Member-level pending install recovery must block both dry-run and apply.
    project.write_file("packages/a/.lpm/install-recovery/journal.json", "{}");
    let blocked = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(
        combined.contains("install recovery is pending"),
        "unexpected error: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn catalog_migrate_cache_invalidation_does_not_follow_symlinked_member_lpm_dir() {
    let project = TempProject::empty(
        r#"{
  "name": "symlink-cache-ws",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{ "name": "@ws/a", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{ "name": "@ws/b", "dependencies": { "shared-dep": "^1.0.0" } }"#,
    );

    let outside_dir = tempfile::tempdir().unwrap();
    let victim = outside_dir.path().join("install-hash");
    std::fs::write(&victim, "must-survive").unwrap();
    std::os::unix::fs::symlink(outside_dir.path(), project.path().join("packages/a/.lpm")).unwrap();

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(
        migrated.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&migrated.stderr)
    );
    assert!(
        victim.exists(),
        "cache invalidation must never follow a symlinked member .lpm directory"
    );
}

#[tokio::test]
async fn catalog_migrate_skips_lockfile_sync_when_higher_precedence_optional_dep_was_removed() {
    let mock = MockRegistry::start().await;
    mount_pkg(&mock, "shadow-pkg", "1.0.0").await;

    let project = TempProject::empty(
        r#"{
  "name": "section-drift-ws",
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
    "shadow-pkg": "^1.0.0"
  },
  "optionalDependencies": {
    "shadow-pkg": "^1.0.0"
  }
}
"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "dependencies": {
    "shadow-pkg": "^1.0.0"
  }
}
"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Remove the higher-precedence optionalDependencies entry without re-running install.
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "dependencies": {
    "shadow-pkg": "^1.0.0"
  }
}
"#,
    );

    let migrated = lpm(&project)
        .args(["--json", "catalog", "migrate"])
        .output()
        .unwrap();
    assert!(migrated.status.success());
    let json: serde_json::Value = serde_json::from_slice(&migrated.stdout).unwrap();
    assert_eq!(json["lockfile_updated"], false);
    assert_eq!(json["lockfile_skipped_reason"], "stale_importers");
}
