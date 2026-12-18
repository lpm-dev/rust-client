#[allow(unused_imports)]
use crate::support;

use std::collections::BTreeMap;
use support::mock_registry::{MockRegistry, PackumentRanges, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

async fn mount_npm_package(
    mock: &MockRegistry,
    name: &str,
    versions: &[(&str, &str, serde_json::Value)],
    latest: &str,
) {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();

    for (version, published_at, deps) in versions {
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
            serde_json::Value::from(*published_at),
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

    let modified = versions
        .iter()
        .map(|(_, published_at, _)| *published_at)
        .max()
        .unwrap_or("2026-01-01T00:00:00.000Z");
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(&metadata, modified, PackumentRanges::Ignored)
        .await;
}

fn read_lockfile(project: &TempProject) -> lpm_lockfile::Lockfile {
    let lock_text = std::fs::read_to_string(project.path().join("lpm.lock"))
        .expect("lpm.lock must exist after install");
    lpm_lockfile::Lockfile::from_toml(&lock_text).expect("lpm.lock must parse")
}

fn locked_versions(project: &TempProject) -> BTreeMap<String, String> {
    let lock = read_lockfile(project);
    lock.packages
        .into_iter()
        .chain(lock.workspace_packages.into_values())
        .map(|pkg| (pkg.name, pkg.version))
        .collect()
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

#[tokio::test]
async fn install_lowest_direct_picks_lowest_for_direct_and_highest_for_transitive() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "trans-b",
        &[
            ("2.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "2.5.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "direct-a",
        &[
            (
                "1.0.0",
                "2024-01-01T00:00:00.000Z",
                serde_json::json!({ "trans-b": "^2.0.0" }),
            ),
            (
                "1.2.0",
                "2024-03-01T00:00:00.000Z",
                serde_json::json!({ "trans-b": "^2.0.0" }),
            ),
            (
                "1.5.0",
                "2024-06-01T00:00:00.000Z",
                serde_json::json!({ "trans-b": "^2.0.0" }),
            ),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"ld-app","version":"1.0.0","dependencies":{"direct-a":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install --resolution-mode lowest-direct");
    assert_ok(&out, "lpm install --resolution-mode lowest-direct");

    let versions = locked_versions(&project);
    assert_eq!(versions.get("direct-a").map(String::as_str), Some("1.0.0"));
    assert_eq!(versions.get("trans-b").map(String::as_str), Some("2.5.0"));

    let lock = read_lockfile(&project);
    assert_eq!(
        lock.importers
            .get(".")
            .and_then(|imp| imp.resolution_mode.as_deref()),
        Some("lowest-direct")
    );
}

#[tokio::test]
async fn lowest_direct_switching_modes_invalidates_lockfile_and_blocks_ci_until_refreshed() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "switch-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"switch-app","version":"1.0.0","dependencies":{"switch-pkg":"^1.0.0"}}"#,
    );

    // 1. Default highest install locks 1.5.0 and omits resolution-mode from lpm.lock.
    let highest = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("default highest install");
    assert_ok(&highest, "default highest install");
    assert_eq!(
        locked_versions(&project)
            .get("switch-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );
    assert_eq!(
        read_lockfile(&project)
            .importers
            .get(".")
            .and_then(|imp| imp.resolution_mode.as_deref()),
        None
    );

    // 2. lpm ci --resolution-mode lowest-direct rejects the highest lockfile.
    let ci_mismatch = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("ci --resolution-mode lowest-direct");
    assert!(
        !ci_mismatch.status.success(),
        "lpm ci --resolution-mode lowest-direct must reject a lockfile resolved in highest mode"
    );

    // 3. Mutable install --resolution-mode lowest-direct invalidates fast lane and re-resolves 1.0.0.
    let lowest = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install --resolution-mode lowest-direct");
    assert_ok(&lowest, "install --resolution-mode lowest-direct");
    assert_eq!(
        locked_versions(&project)
            .get("switch-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    // 4. lpm ci --resolution-mode lowest-direct now succeeds.
    let ci_match = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("ci --resolution-mode lowest-direct after refresh");
    assert_ok(
        &ci_match,
        "ci --resolution-mode lowest-direct after refresh",
    );

    // 5. lpm ci (default highest) rejects the lowest-direct lockfile.
    let ci_back = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("ci in highest mode against lowest-direct lockfile");
    assert!(
        !ci_back.status.success(),
        "lpm ci in highest mode must reject a lowest-direct lockfile"
    );

    // 6. Mutable install back to highest invalidates the lowest-direct fast lane and restores 1.5.0.
    let back_to_highest = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install back to highest");
    assert_ok(&back_to_highest, "install back to highest");
    assert_eq!(
        locked_versions(&project)
            .get("switch-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );
}

#[tokio::test]
async fn lowest_direct_honors_config_precedence_and_fails_closed_on_invalid_values() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "prec-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"prec-app","version":"1.0.0","dependencies":{"prec-pkg":"^1.0.0"}}"#,
    );
    project.write_file("pnpm-workspace.yaml", "resolutionMode: lowest-direct\n");

    let from_yaml = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install with pnpm-workspace.yaml resolutionMode");
    assert_ok(
        &from_yaml,
        "install with pnpm-workspace.yaml resolutionMode",
    );
    assert_eq!(
        locked_versions(&project)
            .get("prec-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    // package.json > lpm.resolutionMode overrides pnpm-workspace.yaml.
    project.write_file(
        "package.json",
        r#"{"name":"prec-app","version":"1.0.0","dependencies":{"prec-pkg":"^1.0.0"},"lpm":{"resolutionMode":"highest"}}"#,
    );
    let from_pkg = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install with package.json highest override");
    assert_ok(&from_pkg, "install with package.json highest override");
    assert_eq!(
        locked_versions(&project)
            .get("prec-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );

    // LPM_RESOLUTION_MODE overrides package.json.
    let from_env = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLUTION_MODE", "lowest-direct")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install with LPM_RESOLUTION_MODE=lowest-direct");
    assert_ok(&from_env, "install with LPM_RESOLUTION_MODE=lowest-direct");
    assert_eq!(
        locked_versions(&project)
            .get("prec-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );

    // CLI --resolution-mode highest overrides LPM_RESOLUTION_MODE.
    let from_cli = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLUTION_MODE", "lowest-direct")
        .args([
            "install",
            "--resolution-mode",
            "highest",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install with CLI highest overriding env");
    assert_ok(&from_cli, "install with CLI highest overriding env");
    assert_eq!(
        locked_versions(&project)
            .get("prec-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );

    // Invalid env value fails closed.
    let bad_env = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLUTION_MODE", "time-based")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install with unsupported LPM_RESOLUTION_MODE");
    assert!(
        !bad_env.status.success(),
        "unsupported LPM_RESOLUTION_MODE must fail closed"
    );
}

#[tokio::test]
async fn lowest_direct_bare_add_selects_latest_while_ranged_add_selects_lowest() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "bare-pkg",
        &[
            ("0.1.0", "2022-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "ranged-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.4.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.4.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"add-ld","version":"1.0.0","lpm":{"resolutionMode":"lowest-direct"}}"#,
    );
    let bare = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "bare-pkg",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("bare install under lowest-direct");
    assert_ok(&bare, "bare install under lowest-direct");
    assert_eq!(
        locked_versions(&project)
            .get("bare-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );
    assert_eq!(
        read_lockfile(&project)
            .importers
            .get(".")
            .and_then(|imp| imp.resolution_mode.as_deref()),
        Some("lowest-direct")
    );

    let ranged = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ranged-pkg@^1.0.0",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("ranged install under lowest-direct");
    assert_ok(&ranged, "ranged install under lowest-direct");
    assert_eq!(
        locked_versions(&project)
            .get("ranged-pkg")
            .map(String::as_str),
        Some("1.0.0")
    );
}

#[tokio::test]
async fn lowest_direct_warns_on_unbounded_range_and_honors_explicit_dist_tag() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "wild-pkg",
        &[
            ("1.0.0", "2023-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.0.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "2.0.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "tagged-pkg",
        &[
            ("1.0.0", "2023-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.0.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "2.0.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"wild-app","version":"1.0.0","dependencies":{"wild-pkg":"*","tagged-pkg":"latest"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install with unbounded range under lowest-direct");
    assert_ok(&out, "install with unbounded range under lowest-direct");

    let versions = locked_versions(&project);
    assert_eq!(versions.get("wild-pkg").map(String::as_str), Some("1.0.0"));
    assert_eq!(
        versions.get("tagged-pkg").map(String::as_str),
        Some("2.0.0")
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("wild-pkg (*)"),
        "expected unbounded range warning mentioning wild-pkg (*), got stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn lowest_direct_respects_minimum_release_age_and_rejects_pubgrub() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "aged-pkg",
        &[
            ("1.0.0", "2099-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.1.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"aged-app","version":"1.0.0","dependencies":{"aged-pkg":"^1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--min-release-age",
            "7d",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install lowest-direct with min-release-age");
    assert_ok(&out, "install lowest-direct with min-release-age");
    assert_eq!(
        locked_versions(&project)
            .get("aged-pkg")
            .map(String::as_str),
        Some("1.1.0")
    );

    let pg = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .args([
            "install",
            "--force",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install lowest-direct under pubgrub");
    assert!(
        !pg.status.success(),
        "LPM_RESOLVER=pubgrub must reject resolution-mode=lowest-direct"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&pg.stdout),
        String::from_utf8_lossy(&pg.stderr)
    );
    assert!(
        combined.contains("LPM_RESOLVER=pubgrub"),
        "expected clear pubgrub error, got:\n{combined}"
    );
}

#[tokio::test]
async fn lowest_direct_workspace_install_isolates_direct_and_transitive_across_members() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "shared-dep",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "mid-pkg",
        &[
            (
                "1.0.0",
                "2024-01-01T00:00:00.000Z",
                serde_json::json!({ "shared-dep": "^1.0.0" }),
            ),
            (
                "1.3.0",
                "2024-06-01T00:00:00.000Z",
                serde_json::json!({ "shared-dep": "^1.0.0" }),
            ),
        ],
        "1.3.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ld-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "lpm": { "resolutionMode": "lowest-direct" }
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"shared-dep":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"mid-pkg":"^1.0.0"}}"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install under lowest-direct");
    assert_ok(&out, "workspace install under lowest-direct");

    let lock = read_lockfile(&project);
    let a_imp = lock
        .importers
        .get("packages/a")
        .expect("packages/a importer");
    assert_eq!(a_imp.resolution_mode.as_deref(), Some("lowest-direct"));
    assert_eq!(
        a_imp
            .root_resolutions
            .get("shared-dep")
            .map(|r| r.version.as_str()),
        Some("1.0.0")
    );

    let b_imp = lock
        .importers
        .get("packages/b")
        .expect("packages/b importer");
    assert_eq!(b_imp.resolution_mode.as_deref(), Some("lowest-direct"));
    assert_eq!(
        b_imp
            .root_resolutions
            .get("mid-pkg")
            .map(|r| r.version.as_str()),
        Some("1.0.0")
    );
    let b_shared_versions: Vec<&str> = b_imp
        .locked_packages
        .iter()
        .filter_map(|key| lock.workspace_packages.get(key))
        .filter(|pkg| pkg.name == "shared-dep")
        .map(|pkg| pkg.version.as_str())
        .collect();
    assert_eq!(b_shared_versions, vec!["1.5.0"]);

    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace ci under lowest-direct");
    assert_ok(&ci, "workspace ci under lowest-direct");
}

#[tokio::test]
async fn resolve_command_honors_resolution_mode_lowest_direct() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "res-trans",
        &[
            ("2.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.4.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "2.4.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "res-direct",
        &[
            (
                "1.0.0",
                "2024-01-01T00:00:00.000Z",
                serde_json::json!({ "res-trans": "^2.0.0" }),
            ),
            (
                "1.6.0",
                "2024-06-01T00:00:00.000Z",
                serde_json::json!({ "res-trans": "^2.0.0" }),
            ),
        ],
        "1.6.0",
    )
    .await;

    let project = TempProject::empty(r#"{"name":"res-app","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "resolve",
            "res-direct@^1.0.0",
            "--resolution-mode",
            "lowest-direct",
        ])
        .output()
        .expect("lpm resolve --resolution-mode lowest-direct");
    assert_ok(&out, "lpm resolve --resolution-mode lowest-direct");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid resolve JSON");
    let mut versions = BTreeMap::new();
    for pkg in json["packages"].as_array().expect("packages array") {
        versions.insert(
            pkg["package"].as_str().unwrap().to_string(),
            pkg["version"].as_str().unwrap().to_string(),
        );
    }
    assert_eq!(
        versions.get("res-direct").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(versions.get("res-trans").map(String::as_str), Some("2.4.0"));
}

#[tokio::test]
async fn lowest_direct_promoted_file_dependency_resolves_as_transitive_highest_without_overrides() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "shared-sub",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.8.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.8.0",
    )
    .await;
    mount_npm_package(
        &mock,
        "direct-leaf",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.4.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.4.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "file-parent-app",
  "version": "1.0.0",
  "dependencies": {
    "local-mod": "file:./local-mod",
    "direct-leaf": "^1.0.0"
  }
}"#,
    );
    project.write_file(
        "local-mod/package.json",
        r#"{"name":"local-mod","version":"1.0.0","dependencies":{"shared-sub":"^1.0.0"}}"#,
    );
    project.write_file("local-mod/index.js", "module.exports = 1;\n");

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install file: dep under lowest-direct");
    assert_ok(&out, "install file: dep under lowest-direct");

    let versions = locked_versions(&project);
    assert_eq!(
        versions.get("direct-leaf").map(String::as_str),
        Some("1.0.0"),
        "direct registry dep must resolve lowest"
    );
    assert_eq!(
        versions.get("shared-sub").map(String::as_str),
        Some("1.8.0"),
        "registry dep promoted from file: package is transitive and must resolve highest"
    );
}

#[tokio::test]
async fn dlx_ignores_lowest_direct_from_env_and_runs_highest_version() {
    let mock = MockRegistry::start().await;

    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for (version, published_at) in [
        ("0.1.0", "2021-01-01T00:00:00.000Z"),
        ("2.3.0", "2024-06-01T00:00:00.000Z"),
    ] {
        let bin_js = format!("#!/usr/bin/env node\nconsole.log('dlx-tool-{version}');\n");
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({
                "name": "dlx-tool",
                "version": version,
                "bin": { "dlx-tool": "cli.js" }
            }),
            &[("cli.js", bin_js.as_bytes())],
        );
        let single = mock.package_metadata("dlx-tool", version, &tarball);
        let mut version_doc = single["versions"][version].clone();
        version_doc["bin"] = serde_json::json!({ "dlx-tool": "cli.js" });
        versions_map.insert(version.to_string(), version_doc);
        time_map.insert(version.to_string(), serde_json::Value::from(published_at));
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path("dlx-tool", version)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
    let metadata = serde_json::json!({
        "name": "dlx-tool",
        "dist-tags": { "latest": "2.3.0" },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_npm_package_documents(
        &metadata,
        "2024-06-01T00:00:00.000Z",
        PackumentRanges::Ignored,
    )
    .await;

    let project = TempProject::empty(r#"{"name":"dlx-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLUTION_MODE", "lowest-direct")
        .args(["dlx", "dlx-tool"])
        .output()
        .expect("run lpm dlx under LPM_RESOLUTION_MODE=lowest-direct");
    assert_ok(&out, "run lpm dlx under LPM_RESOLUTION_MODE=lowest-direct");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dlx-tool-2.3.0"),
        "expected dlx to execute highest version 2.3.0 despite LPM_RESOLUTION_MODE=lowest-direct, got:\n{stdout}"
    );
}

#[tokio::test]
async fn workspace_fast_lane_detects_member_resolution_mode_override_and_lpm_toml_edits() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "ws-leaf",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "member-ld-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-leaf":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/a/lpm.toml",
        "resolution-mode = \"lowest-direct\"\n",
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install with member lpm.toml lowest-direct");
    assert_ok(
        &initial,
        "workspace install with member lpm.toml lowest-direct",
    );
    let lock = read_lockfile(&project);
    let a_imp = lock.importers.get("packages/a").expect("packages/a");
    assert_eq!(a_imp.resolution_mode.as_deref(), Some("lowest-direct"));
    assert_eq!(
        a_imp
            .root_resolutions
            .get("ws-leaf")
            .map(|r| r.version.as_str()),
        Some("1.0.0")
    );

    // Passing --resolution-mode highest must NOT take the workspace fast lane and must reject in CI.
    let ci_override = lpm_with_registry(&project, &mock.url())
        .args([
            "ci",
            "--resolution-mode",
            "highest",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("workspace ci --resolution-mode highest");
    assert!(
        !ci_override.status.success(),
        "lpm ci --resolution-mode highest must reject member locked in lowest-direct"
    );

    // Editing member lpm.toml to highest must invalidate the workspace fast lane and re-resolve 1.5.0.
    project.write_file("packages/a/lpm.toml", "resolution-mode = \"highest\"\n");
    let refreshed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install after member lpm.toml switch to highest");
    assert_ok(
        &refreshed,
        "workspace install after member lpm.toml switch to highest",
    );
    let lock_after = read_lockfile(&project);
    let a_after = lock_after.importers.get("packages/a").expect("packages/a");
    assert_eq!(a_after.resolution_mode, None);
    assert_eq!(
        a_after
            .root_resolutions
            .get("ws-leaf")
            .map(|r| r.version.as_str()),
        Some("1.5.0")
    );
}

#[tokio::test]
async fn offline_lowest_direct_replay_still_invalidates_when_switching_back_to_highest() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "off-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.6.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.6.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"off-app","version":"1.0.0","dependencies":{"off-pkg":"^1.0.0"}}"#,
    );
    let first = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("initial lowest-direct install");
    assert_ok(&first, "initial lowest-direct install");
    assert_eq!(
        locked_versions(&project).get("off-pkg").map(String::as_str),
        Some("1.0.0")
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    std::fs::remove_file(project.path().join(".lpm/install-hash")).expect("remove install-hash");

    let offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("offline lowest-direct replay");
    assert_ok(&offline, "offline lowest-direct replay");

    let back_to_highest = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("mutable install back to highest after offline replay");
    assert_ok(
        &back_to_highest,
        "mutable install back to highest after offline replay",
    );
    assert_eq!(
        locked_versions(&project).get("off-pkg").map(String::as_str),
        Some("1.6.0")
    );
}

#[tokio::test]
async fn lowest_direct_range_override_on_direct_dependency_selects_lowest_matching_version() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "ovr-pkg",
        &[
            ("1.0.0", "2023-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("2.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "2.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ovr-app",
  "version": "1.0.0",
  "dependencies": { "ovr-pkg": "^1.0.0" },
  "overrides": { "ovr-pkg": "^2.0.0" }
}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--resolution-mode",
            "lowest-direct",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("install direct range override under lowest-direct");
    assert_ok(&out, "install direct range override under lowest-direct");
    assert_eq!(
        locked_versions(&project).get("ovr-pkg").map(String::as_str),
        Some("2.0.0"),
        "direct range override under lowest-direct must select lowest matching version"
    );
}

#[tokio::test]
async fn config_list_reports_resolution_mode_and_winning_source() {
    let project = TempProject::empty(r#"{"name":"cfg-app","version":"1.0.0"}"#);
    project.write_file("lpm.toml", "resolution-mode = \"lowest-direct\"\n");

    let out = lpm_with_registry(&project, "http://127.0.0.1:9")
        .args(["--json", "config", "list"])
        .output()
        .expect("lpm --json config list");
    assert_ok(&out, "lpm --json config list");
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid config list JSON");
    let entries = json["entries"].as_array().expect("entries array");
    let entry = entries
        .iter()
        .find(|e| e["key"].as_str() == Some("resolution-mode"))
        .expect("resolution-mode entry in config list");
    assert_eq!(entry["value"].as_str(), Some("lowest-direct"));
    assert_eq!(entry["source"].as_str(), Some("lpm.toml"));
}

#[tokio::test]
async fn deploy_honors_deployed_member_resolution_mode_when_run_from_workspace_root() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "dep-leaf",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "deploy-ld-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "@ws/app",
  "version": "1.0.0",
  "dependencies": { "dep-leaf": "^1.0.0" },
  "lpm": { "resolutionMode": "lowest-direct" }
}"#,
    );
    project.write_file("packages/app/index.js", "module.exports = 1;\n");

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install");
    assert_ok(&install, "workspace install");

    let deploy_dir = tempfile::tempdir().expect("deploy output dir");
    let out_dir = deploy_dir.path().join("out");
    let deploy = lpm_with_registry(&project, &mock.url())
        .args([
            "deploy",
            out_dir.to_str().unwrap(),
            "--filter",
            "@ws/app",
            "--force",
        ])
        .output()
        .expect("lpm deploy from workspace root");
    assert_ok(&deploy, "lpm deploy from workspace root");

    let deployed_lock_text =
        std::fs::read_to_string(out_dir.join("lpm.lock")).expect("deployed lpm.lock");
    let deployed_lock =
        lpm_lockfile::Lockfile::from_toml(&deployed_lock_text).expect("parse deployed lpm.lock");
    assert_eq!(
        deployed_lock
            .importers
            .get(".")
            .and_then(|imp| imp.resolution_mode.as_deref()),
        Some("lowest-direct"),
        "deployed lockfile must preserve member's lowest-direct mode"
    );
    let dep_leaf = deployed_lock
        .packages
        .iter()
        .find(|pkg| pkg.name == "dep-leaf")
        .expect("dep-leaf in deployed lockfile");
    assert_eq!(
        dep_leaf.version, "1.0.0",
        "lpm deploy from highest workspace root must ship lowest-direct member's 1.0.0"
    );
}

#[tokio::test]
async fn empty_project_under_lowest_direct_stays_fresh_for_verify_deps() {
    let project = TempProject::empty(
        r#"{
  "name": "empty-ld",
  "version": "1.0.0",
  "scripts": { "hi": "node -e \"console.log('hi')\"" }
}"#,
    );
    project.write_file("lpm.toml", "resolution-mode = \"lowest-direct\"\n");

    let install = lpm_with_registry(&project, "http://127.0.0.1:9")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("empty install under lowest-direct");
    assert_ok(&install, "empty install under lowest-direct");

    let run = lpm_with_registry(&project, "http://127.0.0.1:9")
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "hi"])
        .output()
        .expect("lpm run with verify-deps=error on empty lowest-direct project");
    assert_ok(
        &run,
        "lpm run with verify-deps=error on empty lowest-direct project",
    );
}

#[tokio::test]
async fn offline_replay_under_strict_release_age_does_not_bypass_online_release_age() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "fresh-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2099-01-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"age-off","version":"1.0.0","dependencies":{"fresh-pkg":"^1.0.0"},"lpm":{"minimumReleaseAgePolicy":"strict"}}"#,
    );
    // 1. Initial install caches fresh-pkg@1.5.0 in the store and creates lpm.lock.
    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial install");
    assert_ok(&first, "initial install");
    assert_eq!(
        locked_versions(&project)
            .get("fresh-pkg")
            .map(String::as_str),
        Some("1.5.0")
    );
    // Record a future registry-published-at timestamp on fresh-pkg@1.5.0 in lpm.lock.
    let mut lock = read_lockfile(&project);
    lock.packages[0].registry_published_at = Some("2099-01-01T00:00:00.000Z".to_string());
    lock.write_all(&project.path().join("lpm.lock"))
        .expect("write lockfile with registry-published-at");

    // 2. Remove node_modules and replay offline with strict release-age policy.
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    std::fs::remove_file(project.path().join(".lpm/install-hash")).expect("remove install-hash");
    let offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--min-release-age",
            "7d",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("offline replay under strict release age");
    assert_ok(&offline, "offline replay under strict release age");
    let install_hash_after_offline =
        std::fs::read_to_string(project.path().join(".lpm/install-hash"))
            .expect("install-hash after offline replay");
    assert!(
        !install_hash_after_offline.contains("g:strict:"),
        "offline replay must not stamp strict release-age validation into .lpm/install-hash:\n{install_hash_after_offline}"
    );

    // 3. Online install under the same strict release-age policy must NOT treat
    // the offline proof as having validated release age; it must block fresh-pkg@1.5.0.
    let online = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--min-release-age",
            "7d",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("online install under strict release age after offline replay");
    assert!(
        !online.status.success(),
        "online install must still enforce strict release-age after offline replay, but succeeded:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&online.stdout),
        String::from_utf8_lossy(&online.stderr),
    );
}

#[tokio::test]
async fn workspace_postinstall_changing_member_resolution_mode_blocks_subsequent_frozen_ci() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "hook-pkg",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.5.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.5.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"hook-ws","private":true,"workspaces":["packages/*"],"scripts":{"postinstall":"node -e \"const fs=require('fs');const p='packages/a/package.json';const j=JSON.parse(fs.readFileSync(p,'utf8'));j.lpm={resolutionMode:'lowest-direct'};fs.writeFileSync(p,JSON.stringify(j,null,2));\""}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"hook-pkg":"^1.0.0"}}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("workspace install with postinstall mutating member resolutionMode");
    assert_ok(
        &install,
        "workspace install with postinstall mutating member resolutionMode",
    );

    // The root postinstall mutated packages/a/package.json to lowest-direct AFTER
    // lpm.lock committed highest. Plain `lpm ci` (not just `--json`) must NOT take
    // the workspace sync-noop fast lane and must reject the stale lockfile.
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("lpm ci after postinstall mutated member resolution mode");
    assert!(
        !ci.status.success(),
        "lpm ci must reject member resolutionMode mutated by postinstall, but succeeded:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
}

#[tokio::test]
async fn deploy_inheriting_root_lowest_direct_supports_frozen_lockfile_in_output() {
    let mock = MockRegistry::start().await;
    mount_npm_package(
        &mock,
        "root-dep",
        &[
            ("1.0.0", "2024-01-01T00:00:00.000Z", serde_json::json!({})),
            ("1.4.0", "2024-06-01T00:00:00.000Z", serde_json::json!({})),
        ],
        "1.4.0",
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root-deploy-ws","private":true,"workspaces":["packages/*"],"lpm":{"resolutionMode":"lowest-direct"}}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"@ws/web","version":"1.0.0","dependencies":{"root-dep":"^1.0.0"}}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("initial workspace install");
    assert_ok(&install, "initial workspace install");

    let deploy_out = tempfile::tempdir().expect("deploy output dir");
    let deploy_path = deploy_out.path().join("web-out");
    let deploy = lpm_with_registry(&project, &mock.url())
        .args([
            "deploy",
            "--filter",
            "@ws/web",
            deploy_path.to_str().unwrap(),
        ])
        .output()
        .expect("lpm deploy --filter @ws/web");
    assert_ok(&deploy, "lpm deploy @ws/web");

    let frozen = lpm_with_registry(&project, &mock.url())
        .current_dir(&deploy_path)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("frozen install inside deployed directory");
    assert_ok(
        &frozen,
        "frozen install inside deployed directory inheriting root lowest-direct",
    );
}
