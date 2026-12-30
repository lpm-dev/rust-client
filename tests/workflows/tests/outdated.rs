//! Workflow tests for `lpm outdated`.
//!
//! `lpm outdated` checks `package.json` dependencies against the
//! registry's latest tag. By default it covers both `@lpm.dev/*` and
//! npm packages; `--registry-only lpm` preserves the narrower
//! LPM-only scan for callers that want it.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::request_gate::{RequestGate, query_value, run_while};
use support::{TempProject, lpm, lpm_spawnable_with_registry, lpm_with_registry};
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn outdated_metadata(request: &Request) -> ResponseTemplate {
    let name = request
        .url
        .path()
        .strip_prefix("/api/registry/")
        .unwrap_or_default();
    ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": { "name": name, "version": "1.0.0" },
            "1.1.0": { "name": name, "version": "1.1.0" }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2025-01-01T00:00:00.000Z"
        }
    }))
}

fn outdated_release_times(request: &Request) -> ResponseTemplate {
    let name = request
        .url
        .path()
        .strip_prefix("/api/registry/")
        .unwrap_or_default();
    ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "name": name,
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2025-01-01T00:00:00.000Z"
        }
    }))
}

fn iso8601_n_secs_ago(n_secs: i64) -> String {
    let dt = lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::seconds(n_secs);
    dt.to_rfc3339_milliseconds()
}

/// Mount metadata for one `@lpm.dev/*` package on the mock so
/// `client.get_package_metadata` resolves to a known latest tag.
async fn mount_lpm_package_latest(mock: &MockRegistry, name: &str, latest_version: &str) {
    let tarball = make_tarball(name, latest_version);
    mock.with_package(name, latest_version, &tarball).await;
}

/// Write a minimal lpm.lock containing one package entry. Lets these
/// tests exercise the outdated logic in isolation from the full install
/// pipeline.
fn write_minimal_lockfile(project: &TempProject, name: &str, version: &str) {
    write_minimal_lockfile_with_source(project, name, version, "registry+https://lpm.dev");
}

/// Write a minimal lpm.lock with an explicit source URL so source-gated
/// metadata lookups can be exercised directly.
fn write_minimal_lockfile_with_source(
    project: &TempProject,
    name: &str,
    version: &str,
    source: &str,
) {
    project.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n\n\
             [[packages]]\nname = \"{name}\"\nversion = \"{version}\"\n\
             source = \"{source}\"\n",
        ),
    );
}

#[test]
fn outdated_rejects_invalid_lpm_dependency_names() {
    let invalid_name = "@lpm.dev/invalid name";
    let project = TempProject::empty(&format!(
        r#"{{"name":"invalid-outdated","version":"1.0.0","dependencies":{{"{invalid_name}":"^1.0.0"}}}}"#
    ));

    let out = lpm(&project)
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated with invalid dependency name");
    assert!(
        !out.status.success(),
        "invalid dependency must fail outdated"
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON failure envelope");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.contains(invalid_name)),
        "error must name the invalid dependency: {envelope}",
    );
}

#[test]
fn json_outdated_names_an_invalid_specifier_without_its_url_secrets() {
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "invalid-specifier-secret",
            "version": "1.0.0",
            "dependencies": {"widget": "github:lpm-test-user:lpm-test-secret@example.invalid/x"}
        })
        .to_string(),
    );

    let out = lpm(&project)
        .args(["outdated", "--json"])
        .output()
        .expect("spawn with an invalid dependency specifier");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON error");
    assert_eq!(envelope["error_code"], "package_json", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("dependency `widget` uses invalid package specifier `…`"),
        "{envelope}"
    );
    for secret in ["lpm-test-user", "lpm-test-secret"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

// ─── Error + edge paths ─────────────────────────────────────────────────

#[tokio::test]
async fn outdated_without_package_json_fails_clearly() {
    // tempfile dir with no package.json.
    let project = TempProject::without_package_json();
    let mut cmd = lpm(&project);

    let out = cmd.args(["outdated"]).output().expect("spawn lpm outdated");
    assert!(
        !out.status.success(),
        "outdated must fail with no package.json"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_lowercase().contains("package.json"),
        "stderr should mention package.json; got:\n{stderr}"
    );
}

#[tokio::test]
async fn outdated_empty_deps_emits_empty_json_envelope() {
    let project = TempProject::empty(r#"{"name":"empty-outdated","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(out.status.success());

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("outdated --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["count"], serde_json::json!(0));
    assert_eq!(envelope["outdated_count"], serde_json::json!(0));
    assert_eq!(envelope["packages"], serde_json::json!([]));
}

#[test]
fn outdated_rejects_a_corrupt_project_lockfile() {
    let project = TempProject::empty(
        r#"{"name":"corrupt-lock-outdated","version":"1.0.0","dependencies":{"@lpm.dev/acme.corrupt":"^1.0.0"}}"#,
    );
    project.write_file("lpm.lock", "this is not a lockfile");

    let out = lpm(&project)
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated with corrupt lockfile");

    assert!(!out.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON error envelope");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("failed to read project lockfile")),
        "error should identify the corrupt lockfile: {envelope:#}",
    );
}

// ─── Behavior contracts ─────────────────────────────────────────────────

/// A pure-npm project should now surface outdated packages in the
/// default report instead of returning a false-clean zero-count
/// envelope.
///
/// The lockfile must record `registry+https://registry.npmjs.org`
/// before the privacy gate forwards the name to public npm. Sources
/// without public npm or LPM-proxy attribution are skipped instead.
#[tokio::test]
async fn outdated_reports_non_lpm_packages_by_default() {
    let project = TempProject::empty(
        r#"{"name":"npm-only","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    write_minimal_lockfile_with_source(
        &project,
        "ms",
        "2.1.3",
        "registry+https://registry.npmjs.org/",
    );

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "ms",
        "9.9.9",
        &[
            (
                "2.1.3",
                serde_json::json!({}),
                Some(make_tarball("ms", "2.1.3")),
            ),
            (
                "2.9.9",
                serde_json::json!({}),
                Some(make_tarball("ms", "2.9.9")),
            ),
            (
                "9.9.9",
                serde_json::json!({}),
                Some(make_tarball("ms", "9.9.9")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(
        out.status.success(),
        "outdated should exit 0 on npm-only project"
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert_eq!(
        envelope["count"],
        serde_json::json!(1),
        "npm dependencies should now be included in outdated results; got envelope: {envelope:#}"
    );
    assert_eq!(envelope["outdated_count"], serde_json::json!(1));

    let entry = &envelope["packages"][0];
    assert_eq!(entry["name"], serde_json::json!("ms"));
    assert_eq!(entry["current"], serde_json::json!("2.1.3"));
    assert_eq!(entry["wanted"], serde_json::json!("2.9.9"));
    assert_eq!(entry["latest"], serde_json::json!("9.9.9"));
    assert_eq!(entry["section"], serde_json::json!("dependencies"));
    assert_eq!(entry["outdated"], serde_json::json!(true));
}

#[tokio::test]
async fn outdated_resolves_npm_aliases_through_their_canonical_package() {
    let project = TempProject::empty(
        r#"{"name":"alias-outdated","version":"1.0.0","dependencies":{"strip-ansi-cjs":"npm:strip-ansi@^6.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile
        .root_aliases
        .insert("strip-ansi-cjs".to_string(), "strip-ansi".to_string());
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "strip-ansi".to_string(),
        version: "6.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["strip-ansi@5.0.0".to_string()],
        ..Default::default()
    });
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "strip-ansi".to_string(),
        version: "5.0.0".to_string(),
        source: Some("registry+https://lpm.dev".to_string()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[("strip-ansi-cjs", "strip-ansi", "6.0.0")],
    );
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .expect("write alias lockfile");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "strip-ansi",
        "6.1.0",
        &[
            (
                "6.0.0",
                serde_json::json!({}),
                Some(make_tarball("strip-ansi", "6.0.0")),
            ),
            (
                "6.1.0",
                serde_json::json!({}),
                Some(make_tarball("strip-ansi", "6.1.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for npm alias");
    assert!(
        out.status.success(),
        "alias lookup must succeed; stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(
        envelope["packages"][0],
        serde_json::json!({
            "name": "strip-ansi-cjs",
            "current": "6.0.0",
            "wanted": "6.1.0",
            "wanted_range": "npm:strip-ansi@^6.0.0",
            "latest": "6.1.0",
            "section": "dependencies",
            "outdated": true,
        }),
    );
    let received_paths = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock recorded requests")
        .into_iter()
        .map(|request| request.url.path().to_string())
        .collect::<Vec<_>>();
    assert!(received_paths.iter().any(|path| path == "/strip-ansi"));
    assert!(
        !received_paths
            .iter()
            .any(|path| path == "/api/registry/strip-ansi"),
        "the same-name transitive source must not override the exact public root: {received_paths:?}"
    );
}

#[tokio::test]
async fn outdated_treats_fresh_latest_as_up_to_date_when_current_version_is_mature() {
    let package = "@lpm.dev/owner.cooldown-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"outdated-release-age","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}},"lpm":{{"minimumReleaseAge":86400}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let mock = MockRegistry::start().await;
    let v1_0_0 = make_tarball(package, "1.0.0");
    let v1_1_0 = make_tarball(package, "1.1.0");
    let metadata = serde_json::json!({
        "name": package,
        "dist-tags": { "latest": "1.1.0" },
        "modified": iso8601_n_secs_ago(3_600),
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(package, "1.0.0"),
                    "integrity": support::mock_registry::compute_integrity(&v1_0_0),
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": package,
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url(package, "1.1.0"),
                    "integrity": support::mock_registry::compute_integrity(&v1_1_0),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": iso8601_n_secs_ago(3 * 86_400),
            "1.1.0": iso8601_n_secs_ago(3_600)
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        metadata,
        &[("1.0.0", v1_0_0), ("1.1.0", v1_1_0)],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(
        out.status.success(),
        "outdated should succeed when the only newer version is still inside minimumReleaseAge\nstderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["outdated_count"], serde_json::json!(0));
    let entry = &envelope["packages"][0];
    assert_eq!(entry["wanted"], serde_json::json!("1.0.0"));
    assert_eq!(entry["latest"], serde_json::json!("1.0.0"));
    assert_eq!(entry["outdated"], serde_json::json!(false));
}

#[tokio::test]
async fn outdated_hydrates_missing_release_times_before_reporting() {
    let package = "@lpm.dev/owner.hydrated-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"hydrated-outdated","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}},"lpm":{{"minimumReleaseAge":86400}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": package,
            "dist-tags": { "latest": "1.1.0" },
            "modified": iso8601_n_secs_ago(3_600),
            "versions": {
                "1.0.0": { "name": package, "version": "1.0.0" },
                "1.1.0": { "name": package, "version": "1.1.0" }
            }
        })))
        .with_priority(2)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(query_param("release_times", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": package,
            "time": {
                "1.0.0": iso8601_n_secs_ago(3 * 86_400),
                "1.1.0": iso8601_n_secs_ago(3_600)
            }
        })))
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;

    let output = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("run outdated with hydrated release times");
    assert!(
        output.status.success(),
        "release-time hydration should produce a clean report\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["outdated_count"], serde_json::json!(0));
    assert_eq!(
        envelope["packages"][0]["latest"],
        serde_json::json!("1.0.0")
    );

    // Re-running offline must reuse the cached Worker release times without
    // making any network requests and continue enforcing `minimumReleaseAge`.
    let requests_before_offline = server
        .received_requests()
        .await
        .expect("mock server records requests")
        .len();
    let offline_output = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--offline", "--json"])
        .output()
        .expect("run outdated --offline with cached worker release times");
    assert!(
        offline_output.status.success(),
        "offline rerun should reuse hydrated worker release times\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline_output.stdout),
        String::from_utf8_lossy(&offline_output.stderr),
    );
    let requests_after_offline = server
        .received_requests()
        .await
        .expect("mock server records requests")
        .len();
    assert_eq!(
        requests_after_offline, requests_before_offline,
        "offline rerun must not issue any additional network requests"
    );
    let offline_envelope: serde_json::Value =
        serde_json::from_slice(&offline_output.stdout).expect("valid offline outdated envelope");
    assert_eq!(offline_envelope["outdated_count"], serde_json::json!(0));
    assert_eq!(
        offline_envelope["packages"][0]["latest"],
        serde_json::json!("1.0.0")
    );
}

#[tokio::test]
async fn outdated_reports_npm_packages_installed_through_configured_lpm_registry() {
    let project = TempProject::empty(
        r#"{"name":"proxy-installed","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "ms",
        "2.1.4",
        &[
            (
                "2.1.3",
                serde_json::json!({}),
                Some(make_tarball("ms", "2.1.3")),
            ),
            (
                "2.1.4",
                serde_json::json!({}),
                Some(make_tarball("ms", "2.1.4")),
            ),
        ],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(
        out.status.success(),
        "outdated should include npm packages previously resolved through the configured LPM registry\nstderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(
        envelope["count"],
        serde_json::json!(1),
        "configured-registry npm package should be checked; lockfile:\n{}\n\nenvelope:\n{envelope:#}",
        project.read_file("lpm.lock"),
    );
    assert_eq!(envelope["outdated_count"], serde_json::json!(1));
    assert_eq!(envelope["packages"][0]["name"], serde_json::json!("ms"));
    assert_eq!(
        envelope["packages"][0]["current"],
        serde_json::json!("2.1.3")
    );
    assert_eq!(
        envelope["packages"][0]["latest"],
        serde_json::json!("2.1.4")
    );
    assert!(
        envelope.get("skipped_private").is_none(),
        "configured-registry npm packages must not be reported as private skips: {envelope:#}",
    );
}

#[tokio::test]
async fn outdated_includes_dev_dependencies_by_default() {
    let project = TempProject::empty(
        r#"{"name":"dev-only","version":"1.0.0","devDependencies":{"vite":"^5.0.0"}}"#,
    );
    write_minimal_lockfile_with_source(
        &project,
        "vite",
        "5.0.0",
        "registry+https://registry.npmjs.org/",
    );

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "vite",
        "6.0.0",
        &[
            (
                "5.0.0",
                serde_json::json!({}),
                Some(make_tarball("vite", "5.0.0")),
            ),
            (
                "5.9.1",
                serde_json::json!({}),
                Some(make_tarball("vite", "5.9.1")),
            ),
            (
                "6.0.0",
                serde_json::json!({}),
                Some(make_tarball("vite", "6.0.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(
        out.status.success(),
        "outdated should exit 0 for a devDependencies-only project"
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert_eq!(envelope["count"], serde_json::json!(1));
    assert_eq!(envelope["outdated_count"], serde_json::json!(1));

    let entry = &envelope["packages"][0];
    assert_eq!(entry["name"], serde_json::json!("vite"));
    assert_eq!(entry["current"], serde_json::json!("5.0.0"));
    assert_eq!(entry["wanted"], serde_json::json!("5.9.1"));
    assert_eq!(entry["latest"], serde_json::json!("6.0.0"));
    assert_eq!(entry["section"], serde_json::json!("devDependencies"));
    assert_eq!(entry["outdated"], serde_json::json!(true));
}

/// `--registry-only lpm` keeps the previous LPM-only scope for users
/// who explicitly want to ignore npm dependencies in the report.
#[tokio::test]
async fn outdated_registry_only_lpm_skips_non_lpm_packages() {
    let project = TempProject::empty(
        r#"{"name":"npm-only","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    write_minimal_lockfile_with_source(
        &project,
        "ms",
        "2.1.3",
        "registry+https://registry.npmjs.org/",
    );

    let mock = MockRegistry::start().await;
    mock.with_package("ms", "9.9.9", &make_tarball("ms", "9.9.9"))
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json", "--registry-only", "lpm"])
        .output()
        .expect("spawn lpm outdated --json --registry-only lpm");
    assert!(
        out.status.success(),
        "outdated should still exit 0 when narrowed to LPM-only coverage"
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["count"], serde_json::json!(0));
    assert_eq!(envelope["outdated_count"], serde_json::json!(0));
}

/// A project whose lockfile lacks public npm or LPM-proxy attribution
/// must not have its package names forwarded to public npm. The dep is
/// reported under `skipped_private` and is absent from `packages`.
#[tokio::test]
async fn outdated_skips_private_named_packages_without_npm_public_source() {
    let project = TempProject::empty(
        r#"{"name":"private-named","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    write_minimal_lockfile_with_source(&project, "ms", "2.1.3", "registry+https://lpm.dev");

    let mock = MockRegistry::start().await;
    mock.with_package("ms", "9.9.9", &make_tarball("ms", "9.9.9"))
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(out.status.success());

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(
        envelope["count"],
        serde_json::json!(0),
        "private-named dep must not be folded into outdated count; got envelope: {envelope:#}"
    );
    assert_eq!(envelope["skipped_private"], serde_json::json!(["ms"]));
    assert_eq!(envelope["skipped_private_count"], serde_json::json!(1));
    assert!(
        envelope["skipped_private_reason"].is_string(),
        "skipped_private_reason must surface the explanation to operators"
    );
}

#[tokio::test]
async fn outdated_metadata_lookup_failure_exits_nonzero_in_json_mode() {
    let pkg = "@lpm.dev/owner.missing-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"lookup-failure","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.0.0");

    let mock = MockRegistry::start().await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");

    assert!(
        !out.status.success(),
        "metadata lookup failures must not be reported as a clean outdated result\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON failure envelope");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("not_found"));
    assert_eq!(
        envelope["unresolved"][0]["error_code"],
        serde_json::json!("not_found")
    );
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.contains("could not check 1 package")),
        "failure envelope must include stable error identity: {envelope:#}",
    );
    assert_eq!(envelope["unresolved_count"], serde_json::json!(1));
    assert_eq!(envelope["unresolved"][0]["name"], serde_json::json!(pkg));
}

#[tokio::test]
async fn outdated_json_leaves_the_registry_url_query_and_rejected_values_out_of_a_parse_failure() {
    let pkg = "@lpm.dev/owner.unparseable-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"unparseable","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.0.0");
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            r#"{{"name":"{pkg}","dist-tags":"outdated-secret-value"}}"#
        )))
        .mount(&server)
        .await;
    let registry = format!("{}/?token=outdated-secret-token", server.uri());

    let out = lpm(&project)
        .args(["--registry", &registry, "--insecure", "outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("outdated-secret") && !stderr.contains("outdated-secret"),
        "the request's query or the rejected value was echoed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON failure envelope");
    let reason = envelope["unresolved"][0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("failed to parse JSON") && reason.contains("expected a map"),
        "the reason must still say what the answer got wrong: {reason}"
    );
}

#[tokio::test]
async fn outdated_reports_newer_version_for_outdated_lpm_dep() {
    let pkg = "@lpm.dev/owner.outdated-pkg";
    let project = TempProject::empty(&format!(
        r#"{{"name":"outdated-test","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        pkg,
        "2.5.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.0.0")),
            ),
            (
                "1.8.9",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.8.9")),
            ),
            (
                "2.5.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "2.5.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(
        out.status.success(),
        "outdated exits 0 even when packages are outdated"
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert_eq!(envelope["count"], serde_json::json!(1));
    assert_eq!(envelope["outdated_count"], serde_json::json!(1));

    let entry = &envelope["packages"][0];
    assert_eq!(entry["name"], serde_json::json!(pkg));
    assert_eq!(entry["current"], serde_json::json!("1.0.0"));
    assert_eq!(entry["wanted"], serde_json::json!("1.8.9"));
    assert_eq!(entry["latest"], serde_json::json!("2.5.0"));
    assert_eq!(entry["section"], serde_json::json!("dependencies"));
    assert_eq!(entry["outdated"], serde_json::json!(true));
}

#[tokio::test]
async fn outdated_human_output_uses_slim_completion() {
    let pkg = "@lpm.dev/owner.human-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"outdated-human","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        pkg,
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.0.0")),
            ),
            (
                "1.5.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.5.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "2.0.0")),
            ),
        ],
    )
    .await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["outdated"])
        .output()
        .expect("spawn lpm outdated");

    assert!(
        output.status.success(),
        "outdated should exit 0 even when packages are outdated\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Section")
            && stdout.contains("Package")
            && stdout.contains(pkg)
            && stdout.contains("1.0.0")
            && stdout.contains("1.5.0")
            && stdout.contains("2.0.0"),
        "outdated table must render to stdout, got:\n{stdout}",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Found 1 outdated package"),
        "outdated must report a slim completion line, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "outdated must not use cliclack gutter output, got:\n{stderr}",
    );
}

#[tokio::test]
async fn outdated_table_lines_up_its_columns_when_colored() {
    let short = "@lpm.dev/owner.short";
    let long = "@lpm.dev/owner.a-much-longer-package-name";
    let project = TempProject::empty(&format!(
        r#"{{"name":"outdated-columns","version":"1.0.0","dependencies":{{"{short}":"^1.0.0"}},"devDependencies":{{"{long}":"^10.0.0"}}}}"#
    ));
    project.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n\n\
             [[packages]]\nname = \"{long}\"\nversion = \"10.0.0\"\nsource = \"registry+https://lpm.dev\"\n\n\
             [[packages]]\nname = \"{short}\"\nversion = \"1.0.0\"\nsource = \"registry+https://lpm.dev\"\n",
        ),
    );

    let mock = MockRegistry::start().await;
    for (pkg, versions, latest) in [
        (short, ["1.0.0", "1.5.0", "2.0.0"], "2.0.0"),
        (long, ["10.0.0", "10.12.3", "11.0.0"], "11.0.0"),
    ] {
        let versions = versions
            .iter()
            .map(|version| {
                (
                    *version,
                    serde_json::json!({}),
                    Some(make_tarball(pkg, version)),
                )
            })
            .collect::<Vec<_>>();
        mock.with_full_package_metadata(pkg, latest, &versions)
            .await;
    }

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--color=always", "outdated"])
        .output()
        .expect("spawn lpm outdated");
    assert!(output.status.success(), "{output:?}");

    let raw = String::from_utf8_lossy(&output.stdout);
    assert!(
        raw.contains('\x1b'),
        "--color=always must color the table:\n{raw:?}"
    );
    let visible = support::terminal::visible_text(&raw);
    let header = support::terminal::line_with(&visible, "Latest");
    let short_row = support::terminal::line_with(&visible, short);
    let long_row = support::terminal::line_with(&visible, long);
    for (column, short_cell, long_cell) in [
        ("Package", short, long),
        ("Current", "1.0.0", "10.0.0"),
        ("Wanted", "1.5.0", "10.12.3"),
        ("Latest", "2.0.0", "11.0.0"),
    ] {
        let expected = support::terminal::column_of(header, column);
        assert_eq!(
            (
                support::terminal::column_of(short_row, short_cell),
                support::terminal::column_of(long_row, long_cell),
            ),
            (expected, expected),
            "{column} must line up under its header, got:\n{visible}"
        );
    }
}

/// A long list of packages skipped to keep their names private must not
/// fill the screen: the warning names as many as fit on one line and
/// counts the rest.
#[tokio::test]
async fn outdated_shows_a_one_line_preview_of_many_skipped_private_names() {
    let names: Vec<String> = (0..40)
        .map(|index| format!("private-package-{index:02}"))
        .collect();
    let dependencies = names
        .iter()
        .map(|name| format!(r#""{name}":"^1.0.0""#))
        .collect::<Vec<_>>()
        .join(",");
    let project = TempProject::empty(&format!(
        r#"{{"name":"private-many","version":"1.0.0","dependencies":{{{dependencies}}}}}"#
    ));
    let mut lockfile =
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n".to_string();
    for name in &names {
        lockfile.push_str(&format!(
            "\n[[packages]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"registry+https://lpm.dev\"\n"
        ));
    }
    project.write_file("lpm.lock", &lockfile);
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["outdated"])
        .output()
        .expect("spawn lpm outdated");
    assert!(output.status.success(), "{output:?}");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .contains("! skipped 40 packages without a recorded public npm or LPM-registry source"),
        "the headline must count the skipped packages, got:\n{stderr}"
    );
    let names_line = support::terminal::line_with(&stderr, "private-package-00");
    assert!(
        names_line.starts_with("  private-package-00, private-package-01")
            && names_line.ends_with("more (--json lists all)"),
        "the names must fit one line and count the rest, got {names_line:?}"
    );
    assert!(
        names_line.chars().count() <= 100,
        "a piped preview must fit 100 columns, got {} in {names_line:?}",
        names_line.chars().count()
    );
    assert!(
        !stderr.contains("private-package-39"),
        "names past the preview must be counted, not listed, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("up to date"),
        "a run that checked nothing must not claim the entries are up to date, got:\n{stderr}"
    );
}

#[tokio::test]
async fn outdated_reports_zero_when_installed_matches_latest() {
    let pkg = "@lpm.dev/owner.up-to-date-pkg";
    let project = TempProject::empty(&format!(
        r#"{{"name":"current-test","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.4.2");

    let mock = MockRegistry::start().await;
    mount_lpm_package_latest(&mock, pkg, "1.4.2").await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(out.status.success());

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert_eq!(envelope["count"], serde_json::json!(1));
    assert_eq!(
        envelope["outdated_count"],
        serde_json::json!(0),
        "outdated_count must be 0 when current == latest"
    );

    let entry = &envelope["packages"][0];
    assert_eq!(entry["outdated"], serde_json::json!(false));
    assert_eq!(entry["current"], serde_json::json!("1.4.2"));
    assert_eq!(entry["latest"], serde_json::json!("1.4.2"));
}

#[tokio::test]
async fn outdated_does_not_report_an_installed_version_above_the_registry_latest() {
    let package = "@lpm.dev/owner.registry-rollback";
    let project = TempProject::empty(&format!(
        r#"{{"name":"registry-rollback","version":"1.0.0","dependencies":{{"{package}":"^2.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "2.0.0");

    let mock = MockRegistry::start().await;
    mount_lpm_package_latest(&mock, package, "1.9.0").await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for registry rollback");
    assert!(
        out.status.success(),
        "registry rollback should remain a successful status check\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["outdated_count"], serde_json::json!(0));
    assert_eq!(envelope["packages"][0]["wanted"], "2.0.0");
    assert!(envelope.get("unresolved").is_none());
    assert_eq!(
        envelope["packages"][0]["current"],
        serde_json::json!("2.0.0")
    );
    assert_eq!(
        envelope["packages"][0]["latest"],
        serde_json::json!("1.9.0")
    );
    assert_eq!(
        envelope["packages"][0]["outdated"],
        serde_json::json!(false)
    );
}

#[tokio::test]
async fn outdated_rejects_a_latest_tag_that_points_to_a_missing_version() {
    let package = "@lpm.dev/owner.dangling-latest";
    let project = TempProject::empty(&format!(
        r#"{{"name":"dangling-latest","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": package,
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": { "name": package, "version": "1.0.0" }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        })))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for dangling latest tag");
    assert!(
        !out.status.success(),
        "dangling registry tags must not produce a clean report\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated failure envelope");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert!(
        envelope["unresolved"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("points to missing version '2.0.0'")),
        "failure should identify the dangling tag: {envelope:#}",
    );
}

#[tokio::test]
async fn outdated_reports_a_removed_exact_pin_as_unresolved() {
    let package = "@lpm.dev/owner.removed-pin";
    let project = TempProject::empty(&format!(
        r#"{{"name":"removed-pin","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": package,
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "2.0.0": { "name": package, "version": "2.0.0" }
            },
            "time": { "2.0.0": "2025-01-01T00:00:00.000Z" }
        })))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for removed exact pin");
    assert!(
        !out.status.success(),
        "a removed exact pin must not produce a clean report\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated failure envelope");
    assert!(
        envelope["unresolved"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("no version") && reason.contains("1.0.0")),
        "failure should identify the removed exact pin: {envelope:#}",
    );
}

#[tokio::test]
async fn outdated_reports_a_missing_installed_root_as_unresolved() {
    let package = "@lpm.dev/owner.missing-root";
    let project = TempProject::empty(&format!(
        r#"{{"name":"missing-root","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}}}}"#,
    ));

    let mock = MockRegistry::start().await;
    mount_lpm_package_latest(&mock, package, "1.1.0").await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated without an installed root");
    assert!(
        !out.status.success(),
        "a missing installed root must not be reported as up to date\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated failure envelope");
    assert!(
        envelope["unresolved"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("installed root")),
        "failure should identify the missing installed root: {envelope:#}",
    );
}

#[tokio::test]
async fn outdated_includes_optional_dependencies() {
    let package = "@lpm.dev/owner.optional-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"optional-outdated","version":"1.0.0","optionalDependencies":{{"{package}":"^1.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        package,
        "1.1.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball(package, "1.0.0")),
            ),
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball(package, "1.1.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for an optional dependency");
    assert!(
        out.status.success(),
        "optional dependency lookup must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(
        envelope["packages"][0],
        serde_json::json!({
            "name": package,
            "current": "1.0.0",
            "wanted": "1.1.0",
            "wanted_range": "^1.0.0",
            "latest": "1.1.0",
            "section": "optionalDependencies",
            "outdated": true,
        }),
    );
}

#[tokio::test]
async fn outdated_never_queries_registries_for_non_registry_dependencies() {
    let dependencies = serde_json::json!({
        "@lpm.dev/owner.local-file": "file:../local-file",
        "@lpm.dev/owner.local-link": "link:../local-link",
        "@lpm.dev/owner.local-workspace": "workspace:^",
        "@lpm.dev/owner.local-git": "git+https://example.invalid/repository.git#main",
        "@lpm.dev/owner.local-tarball": "https://example.invalid/package.tgz",
        "@lpm.dev/owner.local-jsr": "jsr:@scope/package@^1.0.0"
    });
    let project = TempProject::empty(
        &serde_json::to_string(&serde_json::json!({
            "name": "non-registry-outdated",
            "version": "1.0.0",
            "dependencies": dependencies,
        }))
        .expect("serialize non-registry manifest"),
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/api/registry/.*$"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for non-registry dependencies");
    assert!(
        out.status.success(),
        "non-registry dependencies should be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["packages"], serde_json::json!([]));
    assert_eq!(
        envelope["skipped_non_registry"],
        serde_json::json!([
            "@lpm.dev/owner.local-file",
            "@lpm.dev/owner.local-git",
            "@lpm.dev/owner.local-jsr",
            "@lpm.dev/owner.local-link",
            "@lpm.dev/owner.local-tarball",
            "@lpm.dev/owner.local-workspace"
        ]),
    );
    assert_eq!(envelope["skipped_non_registry_count"], serde_json::json!(6));
    let requests = server
        .received_requests()
        .await
        .expect("wiremock recorded requests");
    assert!(
        requests.is_empty(),
        "non-registry dependencies reached a registry: {requests:?}",
    );
}

#[tokio::test]
async fn outdated_uses_optional_dependency_precedence_for_duplicate_names() {
    let package = "@lpm.dev/owner.section-precedence";
    let project = TempProject::empty(&format!(
        r#"{{"name":"section-precedence","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}},"devDependencies":{{"{package}":"^2.0.0"}},"optionalDependencies":{{"{package}":"^3.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "3.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        package,
        "3.1.0",
        &[
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball(package, "1.1.0")),
            ),
            (
                "2.1.0",
                serde_json::json!({}),
                Some(make_tarball(package, "2.1.0")),
            ),
            (
                "3.0.0",
                serde_json::json!({}),
                Some(make_tarball(package, "3.0.0")),
            ),
            (
                "3.1.0",
                serde_json::json!({}),
                Some(make_tarball(package, "3.1.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for duplicate dependency sections");
    assert!(
        out.status.success(),
        "duplicate-section lookup must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["count"], serde_json::json!(1));
    assert_eq!(
        envelope["packages"][0],
        serde_json::json!({
            "name": package,
            "current": "3.0.0",
            "wanted": "3.1.0",
            "wanted_range": "^3.0.0",
            "latest": "3.1.0",
            "section": "optionalDependencies",
            "outdated": true,
        }),
    );
}

#[tokio::test]
async fn outdated_resolves_catalog_protocol_before_selecting_wanted_version() {
    let package = "@lpm.dev/owner.catalog-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"catalog-outdated","version":"1.0.0","dependencies":{{"{package}":"catalog:"}},"catalogs":{{"default":{{"{package}":"^1.0.0"}}}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        package,
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball(package, "1.0.0")),
            ),
            (
                "1.5.0",
                serde_json::json!({}),
                Some(make_tarball(package, "1.5.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball(package, "2.0.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated for catalog protocol dependency");
    assert!(
        out.status.success(),
        "catalog dependency lookup must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["packages"][0]["wanted"], "1.5.0");
    assert_eq!(envelope["packages"][0]["wanted_range"], "catalog:");
}

#[tokio::test]
async fn outdated_rejects_stale_alias_route_evidence_before_any_registry_request() {
    let local_name = "private-alias";
    let private_target = "@company/private-new";
    let project = TempProject::empty(&format!(
        r#"{{"name":"stale-alias-outdated","version":"1.0.0","dependencies":{{"{local_name}":"npm:{private_target}@^1.0.0"}}}}"#,
    ));
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile
        .root_aliases
        .insert(local_name.to_string(), "public-old".to_string());
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "public-old".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[(local_name, "public-old", "1.0.0")]);
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .expect("write stale alias lockfile");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r".*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": private_target,
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": { "name": private_target, "version": "1.0.0" },
                "1.1.0": { "name": private_target, "version": "1.1.0" }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "1.1.0": "2025-01-01T00:00:00.000Z"
            }
        })))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated with stale alias route evidence");
    assert!(
        out.status.success(),
        "stale route evidence should be skipped safely\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated envelope");
    assert_eq!(envelope["packages"], serde_json::json!([]));
    assert_eq!(envelope["skipped_private"], serde_json::json!([local_name]));
    let requests = server
        .received_requests()
        .await
        .expect("wiremock recorded requests");
    assert!(
        requests.is_empty(),
        "stale public route evidence leaked the private alias target: {requests:?}",
    );
}

#[tokio::test]
async fn outdated_rejects_path_confusing_alias_targets_before_any_request() {
    let local_name = "route-confusion";
    let project = TempProject::empty(&format!(
        r#"{{"name":"route-confusion-outdated","version":"1.0.0","dependencies":{{"{local_name}":"npm:../account/probe?source=outdated@*"}}}}"#,
    ));
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "safe-public".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[(local_name, "safe-public", "1.0.0")],
    );
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .expect("write route-confusion lockfile");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r".*"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated with path-confusing alias target");
    assert!(
        !out.status.success(),
        "path-confusing alias targets must be rejected",
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated error envelope");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("invalid npm dependency name")),
        "error should identify invalid npm identity: {envelope:#}",
    );
    let requests = server
        .received_requests()
        .await
        .expect("wiremock recorded requests");
    assert!(
        requests.is_empty(),
        "path-confusing alias target reached a registry: {requests:?}",
    );
}

#[tokio::test]
async fn outdated_human_failure_does_not_claim_every_dependency_is_up_to_date() {
    let package = "@lpm.dev/owner.unresolved-human";
    let project = TempProject::empty(&format!(
        r#"{{"name":"unresolved-human","version":"1.0.0","dependencies":{{"{package}":"^1.0.0"}}}}"#,
    ));
    write_minimal_lockfile(&project, package, "1.0.0");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .arg("outdated")
        .output()
        .expect("spawn human outdated with unresolved metadata");
    assert!(!out.status.success(), "unresolved metadata must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("up to date"),
        "a failed check must not claim clean status: {combined}",
    );
    assert!(
        !combined.contains("Found 0 outdated packages"),
        "a failed check must not print a successful zero-result completion: {combined}",
    );
}

#[tokio::test]
async fn outdated_hydrates_release_times_sixty_four_at_a_time_and_refills_each_freed_slot() {
    const PACKAGE_COUNT: usize = 68;
    const LOOKUP_LIMIT: usize = 64;
    let mut manifest_dependencies = serde_json::Map::with_capacity(PACKAGE_COUNT);
    let mut lockfile =
        String::from("[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n");
    for index in 0..PACKAGE_COUNT {
        let name = format!("@lpm.dev/owner.hydration-wave-{index:02}");
        manifest_dependencies.insert(name.clone(), serde_json::json!("^1.0.0"));
        lockfile.push_str(&format!(
            "\n[[packages]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"registry+https://lpm.dev\"\n"
        ));
    }
    let project = TempProject::empty(
        &serde_json::to_string(&serde_json::json!({
            "name": "hydration-wave-outdated",
            "version": "1.0.0",
            "dependencies": manifest_dependencies,
            "lpm": { "minimumReleaseAge": 86_400 },
        }))
        .expect("serialize hydration-wave manifest"),
    );
    project.write_file("lpm.lock", &lockfile);

    let server = MockServer::start().await;
    let recent_modified = iso8601_n_secs_ago(60);
    for index in 0..PACKAGE_COUNT {
        let name = format!("@lpm.dev/owner.hydration-wave-{index:02}");
        Mock::given(method("GET"))
            .and(path(format!("/api/registry/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "dist-tags": { "latest": "1.1.0" },
                "modified": recent_modified.as_str(),
                "versions": {
                    "1.0.0": { "name": name, "version": "1.0.0" },
                    "1.1.0": { "name": name, "version": "1.1.0" }
                }
            })))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/api/registry/@lpm\.dev/owner\.hydration-wave-[0-9]+$",
        ))
        .and(query_param("release_times", "1"))
        .respond_with(outdated_release_times)
        .with_priority(1)
        .expect(PACKAGE_COUNT as u64)
        .mount(&server)
        .await;
    let mut gate = RequestGate::start(&server.uri(), |request| {
        query_value(request, "release_times").as_deref() == Some("1")
    });

    let mut command = lpm_spawnable_with_registry(&project, gate.url());
    command.args(["outdated", "--json"]);
    let out = run_while(command, async {
        // Release the single warmup lookup before verifying the 64-way pool.
        gate.next().await.release();
        gate.hold_a_bounded_pool(LOOKUP_LIMIT, PACKAGE_COUNT - 1)
            .await;
    })
    .await;
    assert!(
        out.status.success(),
        "bounded hydration check should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    gate.assert_held(PACKAGE_COUNT);
}

#[tokio::test]
async fn outdated_bounds_one_shared_metadata_failure_across_many_aliases() {
    const ALIAS_COUNT: usize = 32;
    let target = "@lpm.dev/owner.shared-outdated-error";
    let dependencies = (0..ALIAS_COUNT)
        .map(|index| {
            (
                format!("shared-error-alias-{index}"),
                serde_json::json!(format!("npm:{target}@^1.0.0")),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let project = TempProject::empty(
        &serde_json::to_string(&serde_json::json!({
            "name": "shared-error-outdated",
            "version": "1.0.0",
            "dependencies": dependencies,
        }))
        .expect("serialize shared-error manifest"),
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{target}")))
        .respond_with(ResponseTemplate::new(400).set_body_string("x".repeat(1024 * 1024)))
        .expect(1)
        .mount(&server)
        .await;

    let out = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn outdated with shared metadata error");
    assert!(!out.status.success(), "shared metadata error must fail");
    assert!(
        out.stdout.len() < 128 * 1024,
        "one remote error expanded to {} bytes",
        out.stdout.len(),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid bounded failure envelope");
    assert_eq!(envelope["unresolved_count"], serde_json::json!(ALIAS_COUNT));
}

#[tokio::test]
async fn outdated_looks_up_metadata_sixty_four_at_a_time_and_refills_each_freed_slot() {
    const PACKAGE_COUNT: usize = 68;
    const LOOKUP_LIMIT: usize = 64;
    let mut manifest_dependencies = serde_json::Map::with_capacity(PACKAGE_COUNT);
    let mut lockfile =
        String::from("[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n");
    for index in 0..PACKAGE_COUNT {
        let name = format!("@lpm.dev/owner.bounded-{index:02}");
        manifest_dependencies.insert(name.clone(), serde_json::json!("^1.0.0"));
        lockfile.push_str(&format!(
            "\n[[packages]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"registry+https://lpm.dev\"\n"
        ));
    }
    let project = TempProject::empty(
        &serde_json::to_string(&serde_json::json!({
            "name": "bounded-outdated",
            "version": "1.0.0",
            "dependencies": manifest_dependencies,
        }))
        .unwrap(),
    );
    project.write_file("lpm.lock", &lockfile);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/api/registry/@lpm\.dev/owner\.bounded-[0-9]+$",
        ))
        .respond_with(outdated_metadata)
        .expect(PACKAGE_COUNT as u64)
        .mount(&server)
        .await;
    let mut gate = RequestGate::start(&server.uri(), |request| {
        request
            .uri
            .path()
            .starts_with("/api/registry/@lpm.dev/owner.bounded-")
    });

    let mut command = lpm_spawnable_with_registry(&project, gate.url());
    command.args(["outdated", "--json"]);
    let out = run_while(command, async {
        // Release the single warmup lookup before verifying the 64-way pool.
        gate.next().await.release();
        gate.hold_a_bounded_pool(LOOKUP_LIMIT, PACKAGE_COUNT - 1)
            .await;
    })
    .await;
    assert!(
        out.status.success(),
        "bounded outdated check should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    gate.assert_held(PACKAGE_COUNT);
}

// ─── JSON contract snapshot ─────────────────────────────────────────────

#[tokio::test]
async fn outdated_json_envelope_with_one_outdated_pkg_matches_snapshot() {
    let pkg = "@lpm.dev/owner.snap-outdated";
    let project = TempProject::empty(&format!(
        r#"{{"name":"snap-test","version":"1.0.0","dependencies":{{"{pkg}":"^1.0.0"}}}}"#
    ));
    write_minimal_lockfile(&project, pkg, "1.0.0");

    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        pkg,
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.0.0")),
            ),
            (
                "1.6.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "1.6.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball(pkg, "2.0.0")),
            ),
        ],
    )
    .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    assert!(out.status.success());

    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    insta::assert_json_snapshot!("outdated_json_envelope_one_outdated", envelope);
}

#[path = "outdated_contract/mod.rs"]
mod outdated_contract;

/// Serve `ms` 2.1.3 and 2.1.4 through an HTTPS front that only `.npmrc`'s
/// per-origin `cafile=` makes `lpm` trust, then install 2.1.3 through it.
async fn install_ms_through_a_registry_only_cafile_trusts(
    project: &TempProject,
    mock: &MockRegistry,
) -> support::tls_front::TlsFront {
    let front = support::tls_front::TlsFront::start(mock, project.home());
    front
        .mount_package(
            mock,
            "ms",
            &[
                ("2.1.3", make_tarball("ms", "2.1.3")),
                ("2.1.4", make_tarball("ms", "2.1.4")),
            ],
        )
        .await;
    front.write_user_npmrc(project.home(), "");
    lpm_with_registry(project, &front.url)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    front
}

#[tokio::test]
async fn outdated_trusts_the_npmrc_cafile_of_the_registry_it_reads() {
    let project = TempProject::empty(
        r#"{"name":"cafile-outdated","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );
    let mock = MockRegistry::start().await;
    let front = install_ms_through_a_registry_only_cafile_trusts(&project, &mock).await;

    let out = lpm_with_registry(&project, &front.url)
        .args(["outdated", "--json"])
        .output()
        .expect("spawn lpm outdated --json");
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON envelope");
    assert!(
        out.status.success(),
        "outdated must reach a registry its .npmrc cafile trusts\n{envelope:#}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(envelope["outdated_count"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["latest"], "2.1.4", "{envelope:#}");
}

#[tokio::test]
async fn outdated_names_the_npmrc_tls_settings_once_in_human_output_and_never_in_json() {
    let project = TempProject::empty(
        r#"{"name":"tls-summary-outdated","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );
    let mock = MockRegistry::start().await;
    let front = install_ms_through_a_registry_only_cafile_trusts(&project, &mock).await;
    front.write_user_npmrc_trusting_everywhere(project.home());

    for (json, expected) in [(false, 1), (true, 0)] {
        let mut command = lpm_with_registry(&project, &front.url);
        if json {
            command.arg("--json");
        }
        let out = command
            .arg("outdated")
            .output()
            .expect("spawn lpm outdated");
        assert_eq!(
            support::tls_front::tls_summary_count(&out.stderr),
            expected,
            "json = {json}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn outdated_sources_reports_native_version_drift_and_shadcn_digest_drift_with_json_snapshot()
{
    let mock = MockRegistry::start().await;
    let pkg = "@lpm.dev/acme.widget";
    let make_src_tarball = |version: &str, body: &[u8]| {
        let pkg_json = serde_json::json!({
            "name": pkg,
            "version": version,
            "main": "index.js",
        });
        let cfg = serde_json::to_vec_pretty(&serde_json::json!({
            "ecosystem": "js",
            "files": [{"src": "widget.ts", "dest": "widget.ts"}]
        }))
        .unwrap();
        support::mock_registry::make_tarball_from_pkg_json(
            pkg_json,
            &[("lpm.config.json", &cfg), ("widget.ts", body)],
        )
    };
    let tb1 = make_src_tarball("1.0.0", b"export const v = 1;\n");
    let tb2 = make_src_tarball("1.2.0", b"export const v = 2;\n");
    let meta = serde_json::json!({
        "name": pkg,
        "dist-tags": { "latest": "1.2.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{}", mock.url(), MockRegistry::tarball_path(pkg, "1.0.0")),
                    "integrity": support::mock_registry::compute_integrity(&tb1),
                }
            },
            "1.2.0": {
                "name": pkg,
                "version": "1.2.0",
                "dist": {
                    "tarball": format!("{}{}", mock.url(), MockRegistry::tarball_path(pkg, "1.2.0")),
                    "integrity": support::mock_registry::compute_integrity(&tb2),
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(pkg, meta, &[("1.0.0", tb1), ("1.2.0", tb2)])
        .await;

    let shadcn_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r/badge.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "badge",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/badge.tsx",
                "type": "registry:ui",
                "content": "export const Badge = () => 'v1';\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let project = TempProject::empty(r#"{"name":"outdated-sources-host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
    );
    project.write_file(
        "components.json",
        &serde_json::to_string_pretty(&serde_json::json!({
            "$schema": "https://ui.shadcn.com/schema.json",
            "style": "new-york",
            "tsx": true,
            "aliases": {
                "components": "~/components",
                "utils": "~/lib/utils",
                "ui": "~/components/ui",
                "lib": "~/lib",
                "hooks": "~/hooks"
            },
            "registries": {
                "@kit": format!("{}/r/{{name}}.json", shadcn_server.uri())
            }
        }))
        .unwrap(),
    );

    // Install native package at 1.0.0 (while 1.2.0 is latest) and shadcn @kit/badge at v1.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "@kit/badge",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Update the shadcn server response in place so the recorded source URL returns v2.
    shadcn_server.reset().await;
    Mock::given(method("GET"))
        .and(path("/r/badge.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "$schema": "https://ui.shadcn.com/schema/registry-item.json",
            "name": "badge",
            "type": "registry:ui",
            "files": [{
                "path": "registry/new-york-v4/ui/badge.tsx",
                "type": "registry:ui",
                "content": "export const Badge = () => 'v2-changed';\n"
            }]
        })))
        .mount(&shadcn_server)
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["outdated", "--sources", "--json"])
        .output()
        .expect("run lpm outdated --sources --json");
    assert!(
        out.status.success(),
        "outdated --sources failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid outdated --sources JSON");
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["count"], 2);
    assert_eq!(envelope["outdated_count"], 2, "{envelope:#}");

    insta::with_settings!({
        filters => vec![
            (r"sha256-[0-9a-f]{64}", "sha256-<DIGEST>"),
            (r"sha256-[0-9a-f]{12}", "sha256-<SHORT>"),
        ]
    }, {
        insta::assert_json_snapshot!(envelope, @r###"
        {
          "schema_version": 2,
          "success": true,
          "sources": [
            {
              "name": "@kit/badge",
              "kind": "shadcn",
              "current": "sha256-<SHORT>",
              "latest": "sha256-<SHORT>",
              "outdated": true,
              "transitive": false,
              "current_digest": "sha256-<DIGEST>",
              "latest_digest": "sha256-<DIGEST>"
            },
            {
              "name": "@lpm.dev/acme.widget",
              "kind": "package",
              "current": "1.0.0",
              "latest": "1.2.0",
              "outdated": true,
              "transitive": false
            }
          ],
          "count": 2,
          "outdated_count": 2
        }
        "###);
    });
}

#[tokio::test]
async fn outdated_reuses_fresh_cache_and_honors_short_cache_control() {
    let project = TempProject::empty(
        r#"{"name":"outdated-cache-reuse","version":"1.0.0","dependencies":{"@lpm.dev/owner.fresh-pkg":"^1.0.0","@lpm.dev/owner.no-cache-pkg":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"

[[packages]]
name = "@lpm.dev/owner.fresh-pkg"
version = "1.0.0"
source = "registry+https://lpm.dev"

[[packages]]
name = "@lpm.dev/owner.no-cache-pkg"
version = "1.0.0"
source = "registry+https://lpm.dev"
"#,
    );

    let server = MockServer::start().await;
    // Cached package with default freshness should only be fetched ONCE across two runs.
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/owner.fresh-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(serde_json::json!({
                    "name": "@lpm.dev/owner.fresh-pkg",
                    "dist-tags": { "latest": "1.2.0" },
                    "versions": {
                        "1.0.0": { "name": "@lpm.dev/owner.fresh-pkg", "version": "1.0.0" },
                        "1.2.0": { "name": "@lpm.dev/owner.fresh-pkg", "version": "1.2.0" }
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Server `Cache-Control: no-cache` must be honored on every run.
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/owner.no-cache-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-cache")
                .set_body_json(serde_json::json!({
                    "name": "@lpm.dev/owner.no-cache-pkg",
                    "dist-tags": { "latest": "1.1.0" },
                    "versions": {
                        "1.0.0": { "name": "@lpm.dev/owner.no-cache-pkg", "version": "1.0.0" },
                        "1.1.0": { "name": "@lpm.dev/owner.no-cache-pkg", "version": "1.1.0" }
                    }
                })),
        )
        .expect(2)
        .mount(&server)
        .await;

    for run in 0..2 {
        let out = lpm_with_registry(&project, &server.uri())
            .args(["outdated", "--json"])
            .output()
            .expect("run outdated");
        assert!(
            out.status.success(),
            "outdated run {run} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(envelope["outdated_count"], 2);
    }
}

#[tokio::test]
async fn outdated_offline_uses_cached_metadata_and_fails_on_uncached_packages() {
    let project = TempProject::empty(
        r#"{"name":"outdated-offline","version":"1.0.0","dependencies":{"@lpm.dev/owner.cached-only":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"

[[packages]]
name = "@lpm.dev/owner.cached-only"
version = "1.0.0"
source = "registry+https://lpm.dev"
"#,
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/owner.cached-only"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(serde_json::json!({
                    "name": "@lpm.dev/owner.cached-only",
                    "dist-tags": { "latest": "1.3.0" },
                    "versions": {
                        "1.0.0": { "name": "@lpm.dev/owner.cached-only", "version": "1.0.0" },
                        "1.3.0": { "name": "@lpm.dev/owner.cached-only", "version": "1.3.0" }
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    // 1. Offline before warming cache must report lookup failure (exit 1), never up-to-date.
    let cold_offline = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--offline", "--json"])
        .output()
        .expect("run cold outdated --offline");
    assert!(
        !cold_offline.status.success(),
        "uncached package under --offline must fail with exit 1"
    );
    let cold_json: serde_json::Value = serde_json::from_slice(&cold_offline.stdout).unwrap();
    assert_eq!(cold_json["success"], false);
    assert_eq!(cold_json["unresolved_count"], 1);

    // 2. Warm the metadata cache online.
    let warm = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--json"])
        .output()
        .expect("warm outdated cache");
    assert!(warm.status.success());

    // 3. Offline after warming cache must succeed from disk with zero network hits.
    let hot_offline = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--offline", "--json"])
        .output()
        .expect("run warm outdated --offline");
    assert!(
        hot_offline.status.success(),
        "warm --offline should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hot_offline.stdout),
        String::from_utf8_lossy(&hot_offline.stderr)
    );
    let hot_json: serde_json::Value = serde_json::from_slice(&hot_offline.stdout).unwrap();
    assert_eq!(hot_json["success"], true);
    assert_eq!(hot_json["outdated_count"], 1);
    assert_eq!(hot_json["packages"][0]["latest"], "1.3.0");
}

#[tokio::test]
async fn outdated_prefer_offline_flag_is_accepted_and_reuses_cache() {
    let project = TempProject::empty(
        r#"{"name":"outdated-prefer-offline","version":"1.0.0","dependencies":{"@lpm.dev/owner.po-pkg":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"

[[packages]]
name = "@lpm.dev/owner.po-pkg"
version = "1.0.0"
source = "registry+https://lpm.dev"
"#,
    );

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/owner.po-pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=1")
                .set_body_json(serde_json::json!({
                    "name": "@lpm.dev/owner.po-pkg",
                    "dist-tags": { "latest": "1.1.0" },
                    "versions": {
                        "1.0.0": { "name": "@lpm.dev/owner.po-pkg", "version": "1.0.0" },
                        "1.1.0": { "name": "@lpm.dev/owner.po-pkg", "version": "1.1.0" }
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let first = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--prefer-offline", "--json"])
        .output()
        .expect("first outdated --prefer-offline");
    assert!(first.status.success());

    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

    let second = lpm_with_registry(&project, &server.uri())
        .args(["outdated", "--prefer-offline", "--json"])
        .output()
        .expect("second outdated --prefer-offline");
    assert!(
        second.status.success(),
        "prefer-offline should reuse stale cache:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
}

#[test]
fn outdated_sources_validates_allow_registry_env_before_empty_return() {
    let project = TempProject::empty(r#"{"name":"outdated-env-grant","version":"1.0.0"}"#);
    project.write_file("lpm-sources.json", r#"{"schemaVersion":1,"packages":{}}"#);

    let bad = lpm(&project)
        .args([
            "outdated",
            "--sources",
            "--allow-registry-env",
            "missing_colon",
        ])
        .output()
        .expect("run outdated --sources with malformed --allow-registry-env");
    assert!(
        !bad.status.success(),
        "malformed --allow-registry-env must fail even when lpm-sources.json is empty"
    );

    let ok = lpm(&project)
        .args([
            "outdated",
            "--sources",
            "--allow-registry-env",
            "ui.acme.com:ACME_TOKEN",
            "--json",
        ])
        .output()
        .expect("run outdated --sources with valid --allow-registry-env");
    assert!(
        ok.status.success(),
        "valid --allow-registry-env must succeed on empty sources:\n{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        !project.home().join(".lpm/registry-env-trust.json").exists(),
        "outdated --sources --allow-registry-env must not persist approvals"
    );
}

#[test]
fn outdated_distinguishes_recorded_custom_registry_from_missing_source() {
    let project = TempProject::empty(
        r#"{"name":"custom-outdated","version":"1.0.0","dependencies":{"@corp/internal":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 4

[root_resolutions."@corp/internal"]
package = "@corp/internal"
version = "1.0.0"
source = "registry+https://npm.corp.internal"

[[packages]]
name = "@corp/internal"
version = "1.0.0"
source = "registry+https://npm.corp.internal"
"#,
    );

    let output = lpm(&project)
        .args(["outdated", "--json"])
        .output()
        .expect("run outdated --json for custom registry dep");
    assert!(
        output.status.success(),
        "outdated --json failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["skipped_private_count"], 1);
    assert_eq!(
        json["skipped_private"],
        serde_json::json!(["@corp/internal"])
    );
    let reason = json["skipped_private_reason"].as_str().unwrap();
    assert!(
        reason.contains("custom or private registry") && !reason.contains("Run `lpm install`"),
        "expected custom-registry guidance without misleading install prompt: {reason}"
    );
}
