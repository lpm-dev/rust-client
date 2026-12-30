//! Workflow tests for `lpm audit`.
//!
//! Covers the security-critical command's main paths: discovery, OSV
//! vulnerability scan, fail-on policy gating, and JSON envelope shape.
//! All OSV interactions go through `MockRegistry::with_osv_querybatch`
//! via the `LPM_OSV_URL` env hook so tests never reach `api.osv.dev`.

#[allow(unused_imports)]
use crate::support;

#[path = "audit_contract/mod.rs"]
mod audit_contract;

use support::libc_native::{
    LIBC_PARENT, LIBC_VALUE, LIBC_VERSION, age_lockfile_to_version_13_without_libc,
    locked_workspace_native, mount_parent_with_native_build_for_another_libc,
    native_tarball_requests, project_frozen_installed_from_a_version_13_lockfile_missing_libc,
};
use support::lpm_dependency_advisory::{
    ADVISORY, ANCHOR, DEPENDENCY, STALE_REGISTRY_ADVISORY, WRAPPER, WrapperManifest,
    WrapperRelease, answer_osv_for_dependency, answer_osv_for_tree, dependency_advisory,
    install_wrapper_beside_an_anchor, install_wrapper_with_npm_dependency,
    mount_wrapper_with_npm_dependency, wrapper_beside_an_anchor_project, wrapper_project,
};
use support::mock_registry::{
    MockRegistry, RegistrySigningFixture, compute_integrity, make_tarball,
    make_tarball_from_pkg_json, make_tarball_with_files,
};
use support::request_gate::{HeldRequest, RequestGate, run_while};
use support::{
    TempProject, VALID_TEST_INTEGRITY, lpm, lpm_spawnable_with_registry, lpm_with_registry,
};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, ResponseTemplate};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for cc in chars.by_ref() {
                let cb = cc as u32;
                if (0x40..=0x7e).contains(&cb) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn audit_help_lists_fail_on_policies_on_separate_lines() {
    let project = TempProject::empty(r#"{"name":"audit-help","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["audit", "--help"])
        .output()
        .expect("failed to run lpm audit --help");
    assert!(
        output.status.success(),
        "audit --help must exit successfully"
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        combined.contains("CI exit code policy: what triggers a non-zero exit code."),
        "expected fail-on policy intro in help output; got:\n{combined}"
    );
    assert!(
        combined.contains("vuln     — only confirmed vulnerabilities (OSV/registry)\n"),
        "expected vuln policy on its own help line; got:\n{combined}"
    );
    assert!(
        combined.contains("behavior — only critical/high behavioral flags\n"),
        "expected behavior policy on its own help line; got:\n{combined}"
    );
    assert!(
        combined.contains("secrets  — only hardcoded secret findings from --secrets mode\n"),
        "expected secrets policy on its own help line; got:\n{combined}"
    );
    assert!(
        combined.contains("all      — vulnerabilities and high/critical findings in regular mode, or secrets in --secrets mode"),
        "expected all policy on its own help line; got:\n{combined}"
    );
    assert!(
        !combined.contains("vuln     — only confirmed vulnerabilities (OSV/registry) behavior —"),
        "fail-on policies must not collapse into one run-on line; got:\n{combined}"
    );
}

/// Run `lpm audit` against `project`, with OSV calls redirected at
/// `mock`'s `/v1/querybatch` endpoint. Returns the full Output so the
/// caller can assert exit code, stdout, and stderr.
fn run_audit(
    project: &TempProject,
    mock: &MockRegistry,
    extra_args: &[&str],
) -> std::process::Output {
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let mut cmd = lpm_with_registry(project, &mock.url());
    cmd.env("LPM_OSV_URL", &osv_url);
    cmd.arg("audit");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().expect("failed to spawn lpm audit")
}

fn run_audit_json(
    project: &TempProject,
    mock: &MockRegistry,
    extra_args: &[&str],
) -> std::process::Output {
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let mut cmd = lpm_with_registry(project, &mock.url());
    cmd.env("LPM_OSV_URL", &osv_url);
    cmd.arg("--json");
    cmd.arg("audit");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().expect("failed to spawn lpm audit --json")
}

fn run_audit_with_npm(
    project: &TempProject,
    mock: &MockRegistry,
    extra_args: &[&str],
    json: bool,
) -> std::process::Output {
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let mut cmd = lpm_with_registry(project, &mock.url());
    cmd.env("LPM_OSV_URL", &osv_url);
    if json {
        cmd.arg("--json");
    }
    cmd.arg("audit");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().expect("failed to spawn lpm audit")
}

fn run_audit_json_v2(project: &TempProject, mock: &MockRegistry) -> std::process::Output {
    let osv_url = format!("{}/v1/querybatch", mock.url());
    lpm_with_registry(project, &mock.url())
        .env("LPM_OSV_URL", osv_url)
        .env("LPM_STORE_VERSION", "v2")
        .args(["--json", "audit"])
        .output()
        .expect("failed to spawn lpm --json audit against the v2 store")
}

#[cfg(unix)]
fn seed_v2_audit_link(
    project: &TempProject,
    name: &str,
    graph_suffix: &str,
    integrity: &str,
    source: &str,
) -> std::path::PathBuf {
    let store_root = project.home().join(".lpm/store/v2");
    let safe_name = name.replace(['/', '\\'], "+");
    let link_dir = store_root
        .join("links")
        .join(format!("{safe_name}@1.0.0+{graph_suffix}"));
    let package_dir = link_dir.join("node_modules").join(name);
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "name": name,
            "version": "1.0.0",
            "license": "MIT",
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(package_dir.join("index.js"), source).unwrap();

    let store = lpm_store::v2::Store::at(&store_root);
    let object_dir = store.paths().object_dir(integrity).unwrap();
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::write(
        object_dir.join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "name": name,
            "version": "1.0.0",
            "license": "MIT",
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(object_dir.join("index.js"), source).unwrap();

    std::fs::write(
        link_dir.join(".lpm-link-meta.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "graph_key": format!("{name}@1.0.0+{graph_suffix}"),
            "graph_key_digest_hex": graph_suffix.repeat(4),
            "name": name,
            "version": "1.0.0",
            "source_sri": integrity,
            "object_path": "objects/fixture",
            "deps": [],
            "platform": { "os": "darwin", "cpu": "arm64", "libc": null },
            "created_at": "2026-01-01T00:00:00Z",
            "last_referenced_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();
    package_dir
}

#[cfg(unix)]
fn write_duplicate_instance_lpm_lockfile(
    project: &TempProject,
    package_name: &str,
    integrity_a: &str,
    integrity_b: &str,
) -> [lpm_common::PackageInstanceId; 2] {
    use std::collections::BTreeMap;

    let source = "registry+https://registry.npmjs.org";
    let id_a =
        lpm_common::PackageInstanceId::derive(package_name, "1.0.0", source, "root/source-a");
    let id_b =
        lpm_common::PackageInstanceId::derive(package_name, "1.0.0", source, "root/source-b");
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    for (instance_id, integrity) in [(id_a, integrity_a), (id_b, integrity_b)] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: package_name.to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            integrity: Some(integrity.to_string()),
            ..Default::default()
        });
    }
    lockfile.root_resolutions = BTreeMap::from([
        (
            "source-a".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(id_a),
                package: package_name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        ),
        (
            "source-b".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(id_b),
                package: package_name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        ),
    ]);
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: BTreeMap::from([
                ("source-a".to_string(), "1.0.0".to_string()),
                ("source-b".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();
    [id_a, id_b]
}

/// Mount `pkg@1.0.0` on the mock registry and install it into `project`.
/// Returns the original tarball bytes (callers don't need them yet but
/// the future-OSV-helper-per-package shape may).
async fn install_one(project: &TempProject, mock: &MockRegistry, pkg: &str) {
    install_one_with_pkg_json(
        project,
        mock,
        pkg,
        serde_json::json!({
            "name": pkg,
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
    )
    .await;
}

async fn install_one_private_no_license(project: &TempProject, mock: &MockRegistry, pkg: &str) {
    install_one_with_pkg_json(
        project,
        mock,
        pkg,
        serde_json::json!({
            "name": pkg,
            "version": "1.0.0",
            "private": true,
            "main": "index.js"
        }),
    )
    .await;
}

async fn install_one_with_pkg_json(
    project: &TempProject,
    mock: &MockRegistry,
    pkg: &str,
    pkg_json: serde_json::Value,
) {
    let tarball = make_tarball_from_pkg_json(pkg_json, &[]);
    mock.with_package(pkg, "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": pkg,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": pkg,
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/{pkg}/-/{pkg}-1.0.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
}

async fn mount_registry_finding(mock: &MockRegistry, package: &str, description: &str) {
    let ndjson = format!(
        "{}\n",
        serde_json::json!({
            "name": package,
            "metadata": {
                "name": package,
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {
                        "name": package,
                        "version": "1.0.0",
                        "dependencies": {},
                        "_securityFindings": [{
                            "severity": "critical",
                            "description": description
                        }]
                    }
                }
            }
        })
    );
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson, "application/x-ndjson"))
        .with_priority(1)
        .mount(mock.server())
        .await;
}

async fn mount_registry_tags(
    mock: &MockRegistry,
    package: &str,
    tags: serde_json::Value,
    test_only_tags: Option<serde_json::Value>,
) {
    let mut version = serde_json::json!({
        "name": package,
        "version": "1.0.0",
        "dependencies": {},
        "_behavioralTags": tags,
    });
    if let Some(test_only_tags) = test_only_tags {
        version["_testOnlyTags"] = test_only_tags;
    }
    let ndjson = format!(
        "{}\n",
        serde_json::json!({
            "name": package,
            "metadata": {
                "name": package,
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": version}
            }
        })
    );
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson, "application/x-ndjson"))
        .with_priority(1)
        .mount(mock.server())
        .await;
}

async fn install_signature_fixture_project(
    project: &TempProject,
    mock: &MockRegistry,
    include_unsigned: bool,
) {
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let signer = RegistrySigningFixture::new();
    mock.with_registry_signing_keys(&signer).await;

    let signed_tarball = make_tarball("signed-pkg", "1.0.0");
    let signed_metadata =
        mock.signed_package_metadata("signed-pkg", "1.0.0", &signed_tarball, &signer);
    mock.with_package_metadata(
        "signed-pkg",
        "1.0.0",
        &signed_tarball,
        signed_metadata.clone(),
    )
    .await;

    let mut batch = vec![signed_metadata];
    if include_unsigned {
        let unsigned_tarball = make_tarball("unsigned-pkg", "1.0.0");
        let unsigned_metadata = mock.package_metadata("unsigned-pkg", "1.0.0", &unsigned_tarball);
        mock.with_package_metadata(
            "unsigned-pkg",
            "1.0.0",
            &unsigned_tarball,
            unsigned_metadata.clone(),
        )
        .await;
        batch.push(unsigned_metadata);
    }

    mock.with_batch_metadata(batch).await;

    lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
}

#[tokio::test]
async fn audit_signatures_verifies_a_range_dependency_signed_by_a_retired_key() {
    let project = TempProject::empty(
        r#"{"name":"audit-retired-key","version":"1.0.0","dependencies":{"retired-key-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new().expiring_at("2025-01-29T00:00:00.000Z");
    mock.with_registry_signing_keys(&signer).await;
    let tarball = make_tarball("retired-key-pkg", "1.0.0");
    let mut metadata = mock.signed_package_metadata("retired-key-pkg", "1.0.0", &tarball, &signer);
    metadata["time"] = serde_json::json!({ "1.0.0": "2020-02-03T00:00:00.000Z" });
    mock.with_npm_documents(&metadata).await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("retired-key-pkg", "1.0.0")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
        .mount(mock.server())
        .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let out = run_audit_with_npm(&project, &mock, &["signatures"], true);

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "audit signatures --json must emit JSON: {e}\nstdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert!(out.status.success(), "{envelope}");
    assert_eq!(envelope["verified"], serde_json::json!(1), "{envelope}");
}

#[tokio::test]
async fn audit_signatures_json_reports_verified_and_not_verified_packages() {
    let project = TempProject::empty(
        r#"{
            "name":"audit-signatures",
            "version":"1.0.0",
            "dependencies":{
                "signed-pkg":"1.0.0",
                "unsigned-pkg":"1.0.0"
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    install_signature_fixture_project(&project, &mock, true).await;

    let out = run_audit_with_npm(&project, &mock, &["signatures"], true);
    assert!(
        !out.status.success(),
        "audit signatures must exit non-zero when any registry package is not verified; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "audit signatures --json must emit JSON: {e}\nstdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["scanned"], serde_json::json!(2));
    assert_eq!(envelope["verified"], serde_json::json!(1));
    assert_eq!(envelope["not_verified"], serde_json::json!(1));
    assert_eq!(envelope["skipped"], serde_json::json!(0));

    let packages = envelope["packages"]
        .as_array()
        .expect("packages must be an array");
    assert!(
        packages.iter().any(|pkg| {
            pkg["name"] == "signed-pkg" && pkg["version"] == "1.0.0" && pkg["status"] == "verified"
        }),
        "signed package must be reported as verified: {envelope}",
    );
    assert!(
        packages.iter().any(|pkg| {
            pkg["name"] == "unsigned-pkg"
                && pkg["version"] == "1.0.0"
                && pkg["status"] == "not_verified"
                && pkg["reason"] == "missing_signatures"
        }),
        "unsigned package must be reported as not_verified with missing_signatures: {envelope}",
    );
}

#[tokio::test]
async fn audit_signatures_human_reports_slim_summary_and_failed_rows() {
    let project = TempProject::empty(
        r#"{
            "name":"audit-signatures-human",
            "version":"1.0.0",
            "dependencies":{
                "signed-pkg":"1.0.0",
                "unsigned-pkg":"1.0.0"
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    install_signature_fixture_project(&project, &mock, true).await;

    let out = run_audit_with_npm(&project, &mock, &["signatures"], false);
    assert!(
        !out.status.success(),
        "audit signatures must exit non-zero when any registry package is not verified; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.trim().is_empty(),
        "human audit signatures output must stay on stderr; stdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        stderr.contains("! Registry signatures · 1 verified · 1 not verified")
            && stderr.contains("unsigned-pkg@1.0.0")
            && stderr.contains("missing dist.signatures"),
        "audit signatures must use slim summary plus failed rows, got:\n{stderr}",
    );
}

#[tokio::test]
async fn audit_signatures_verified_tree_exits_zero() {
    let project = TempProject::empty(
        r#"{
            "name":"audit-signatures-clean",
            "version":"1.0.0",
            "dependencies":{"signed-pkg":"1.0.0"}
        }"#,
    );
    let mock = MockRegistry::start().await;
    install_signature_fixture_project(&project, &mock, false).await;
    let requests_before = mock.server().received_requests().await.unwrap().len();

    let out = run_audit_with_npm(&project, &mock, &["signatures"], false);
    assert!(
        out.status.success(),
        "audit signatures must exit zero when all registry packages verify; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stderr.contains("✓ Registry signatures verified · 1 verified"),
        "clean audit signatures must use slim success summary, got:\n{stderr}",
    );
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests[requests_before..].iter().all(|request| {
            request.method != wiremock::http::Method::GET || request.url.path() != "/signed-pkg"
        }),
        "audit signatures must use persisted lockfile evidence without hydrating package metadata"
    );
}

#[tokio::test]
async fn audit_signatures_does_not_skip_foreign_lpm_scope_from_an_npm_registry() {
    let project = TempProject::empty(r#"{"name":"foreign-lpm-scope","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));

    let package = "@lpm.dev/dependency-confusion";
    let tarball = make_tarball(package, "1.0.0");
    mock.with_package(package, "1.0.0", &tarball).await;
    project.write_file(
        "package-lock.json",
        &format!(
            r#"{{
  "name": "foreign-lpm-scope",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "": {{"name": "foreign-lpm-scope", "version": "1.0.0"}},
    "node_modules/@lpm.dev/dependency-confusion": {{
      "version": "1.0.0",
      "resolved": "{}/tarballs/@lpm.dev/dependency-confusion/-/dependency-confusion-1.0.0.tgz",
      "integrity": "{}"
    }}
  }}
}}"#,
            mock.url(),
            compute_integrity(&tarball)
        ),
    );

    let output = lpm(&project)
        .args(["--json", "audit", "signatures"])
        .output()
        .expect("run audit signatures for a foreign @lpm.dev package");

    assert!(
        !output.status.success(),
        "unsigned foreign @lpm.dev package must fail verification; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["scanned"], 1);
    assert_eq!(envelope["skipped"], 0);
    assert_eq!(envelope["not_verified"], 1);
    assert_eq!(envelope["packages"][0]["reason"], "missing_signatures");
}

#[tokio::test]
async fn audit_signatures_never_contacts_an_unconfigured_lockfile_origin() {
    let project = TempProject::empty(r#"{"name":"foreign-origin","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    project.write_file(
        "package-lock.json",
        &format!(
            r#"{{
  "name": "foreign-origin",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {{
    "node_modules/private-package": {{
      "version": "1.0.0",
      "resolved": "{}/private-package/-/private-package-1.0.0.tgz",
      "integrity": "sha512-test"
    }}
  }}
}}"#,
            mock.url()
        ),
    );

    let output = lpm(&project)
        .args(["--json", "audit", "signatures"])
        .output()
        .expect("run signature audit with an unconfigured foreign origin");

    assert!(
        output.status.success(),
        "unconfigured tarball origin must be treated as non-registry; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["scanned"], 1);
    assert_eq!(envelope["skipped"], 1);
    assert!(
        mock.server().received_requests().await.unwrap().is_empty(),
        "a lockfile-controlled origin must not receive metadata or signing-key requests"
    );
}

async fn install_vulnerable_direct_dep_with_fixed_version(
    project: &TempProject,
    mock: &MockRegistry,
) {
    let vulnerable = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    let fixed = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.1",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(vulnerable)),
            ("1.0.1", serde_json::json!({}), Some(fixed)),
        ],
    )
    .await;

    lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    mark_lockfile_package_as_public_npm(project, "vuln-pkg");
}

fn mark_lockfile_package_as_public_npm(project: &TempProject, package: &str) {
    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("read lpm.lock fixture");
    if !lockfile.workspace_packages.is_empty()
        || lockfile.importers.keys().any(|importer| importer != ".")
    {
        let importers = lockfile.importers.keys().cloned().collect::<Vec<_>>();
        for importer in importers {
            let mut projection = lockfile.project_importer(&importer).unwrap();
            let roots = projection
                .root_resolutions
                .iter()
                .map(|(local_name, root)| {
                    (
                        local_name.clone(),
                        root.package.clone(),
                        root.version.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let mut changed = false;
            for locked in &mut projection.packages {
                if locked.name == package {
                    locked.source = Some("registry+https://registry.npmjs.org".to_string());
                    changed = true;
                }
            }
            if changed {
                let roots = roots
                    .iter()
                    .map(|(local_name, package_name, version)| {
                        (local_name.as_str(), package_name.as_str(), version.as_str())
                    })
                    .collect::<Vec<_>>();
                support::finalize_exact_lockfile_fixture(&mut projection, &roots);
                lockfile.replace_importer(&importer, projection).unwrap();
            }
        }
    } else {
        let roots = lockfile
            .root_resolutions
            .iter()
            .map(|(local_name, root)| {
                (
                    local_name.clone(),
                    root.package.clone(),
                    root.version.clone(),
                )
            })
            .collect::<Vec<_>>();
        for locked in &mut lockfile.packages {
            if locked.name == package {
                locked.source = Some("registry+https://registry.npmjs.org".to_string());
            }
        }
        let roots = roots
            .iter()
            .map(|(local_name, package_name, version)| {
                (local_name.as_str(), package_name.as_str(), version.as_str())
            })
            .collect::<Vec<_>>();
        support::finalize_exact_lockfile_fixture(&mut lockfile, &roots);
    }
    lockfile
        .write_all(&lockfile_path)
        .expect("write lpm.lock fixture");
}

fn osv_fixed_vuln(id: &str, package: &str, fixed: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "summary": "test vulnerability",
        "severity": [{ "type": "CVSS_V3", "score": "9.8" }],
        "affected": [{
            "package": { "ecosystem": "npm", "name": package },
            "ranges": [{
                "type": "SEMVER",
                "events": [
                    { "introduced": "0" },
                    { "fixed": fixed }
                ]
            }]
        }]
    })
}

// ─── Discovery + happy paths ────────────────────────────────────────────

/// An lpm.lock with zero packages is a legitimate "I've installed and
/// have no deps" state. Audit must exit cleanly with a "no packages"
/// signal rather than crash on the empty-set edge.
#[tokio::test]
async fn audit_empty_lockfile_reports_no_packages_and_exits_zero() {
    let project = TempProject::empty(r#"{"name":"empty-audit","version":"1.0.0"}"#);
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![]).await;

    let out = run_audit(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "audit on a zero-package lockfile must exit 0; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.to_lowercase().contains("no packages"),
        "expected 'no packages' wording on the empty-lockfile path; got:\n{combined}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("! No packages found to audit"),
        "empty audit must use a slim warning, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('◇'),
        "empty audit must not use cliclack spinner glyphs, got:\n{stderr}",
    );
}

#[tokio::test]
async fn audit_empty_lockfile_json_reports_zero_package_envelope() {
    let project = TempProject::empty(r#"{"name":"empty-audit-json","version":"1.0.0"}"#);
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![]).await;

    let out = run_audit_json(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "audit --json on a zero-package lockfile must exit 0; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.trim().is_empty(),
        "audit --json empty-lockfile path must not emit human warnings, got:\n{stderr}"
    );

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("audit --json must emit a JSON object: {e}\n---\n{stdout}"));
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["manager"], serde_json::json!("lpm"));
    assert_eq!(envelope["scanned"], serde_json::json!(0));
    assert_eq!(envelope["checked_lpm"], serde_json::json!(0));
    assert_eq!(envelope["packages"], serde_json::json!([]));
    assert_eq!(envelope["vulnerabilities"], serde_json::json!([]));
}

/// A project with one clean dep and an OSV response carrying zero vulns
/// must exit 0 — nothing to fail on.
#[tokio::test]
async fn audit_info_only_dep_with_empty_osv_response_exits_zero() {
    let project = TempProject::empty(
        r#"{"name":"clean-audit","version":"1.0.0","dependencies":{"clean-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "clean-pkg").await;

    // OSV returns an empty `vulns` array for the single query slot — no
    // findings, no failure.
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "audit on a clean project with no OSV hits must exit 0; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.trim().is_empty(),
        "human audit output must stay on stderr; stdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        stderr.contains("✓ Analyzed 1 package · lpm.lock")
            && stderr.contains("✓ Checked against OSV database")
            && stderr.contains("Behavioral metadata")
            && stderr.contains("✓ No security issues found · 1 scanned")
            && stderr.contains("1 metadata signal"),
        "Info-only audit must distinguish metadata from security issues, got:\n{stderr}",
    );
    assert!(
        !stderr.contains("Scanning 1 package")
            && !stderr.contains("lockfile")
            && !stderr.contains("Run lpm audit --json"),
        "clean audit must not render the old verbose body, got:\n{stderr}",
    );
}

#[tokio::test]
async fn audit_pnpm_v6_discovers_populated_registry_inventory() {
    let project = TempProject::empty(r#"{"name":"pnpm-v6-audit","version":"1.0.0"}"#);
    project.write_file(
        "node_modules/once/package.json",
        r#"{"name":"once","version":"1.0.0","license":"MIT"}"#,
    );
    project.write_file("node_modules/once/index.js", "module.exports = 1;\n");
    project.write_file(
        "pnpm-lock.yaml",
        r#"lockfileVersion: '6.0'
packages:
  /once@1.0.0:
    resolution:
      integrity: sha512-once
      tarball: https://registry.npmjs.org/once/-/once-1.0.0.tgz
"#,
    );
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let output = run_audit_json(&project, &mock, &[]);

    assert!(
        output.status.success(),
        "pnpm v6 audit must succeed for an empty OSV result; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["manager"], "pnpm");
    assert_eq!(envelope["scanned"], 1);
}

#[tokio::test]
async fn audit_marks_a_registry_tag_only_tests_showed_and_doesnt_fail_on_it() {
    let package = "@lpm.dev/test.audit-tests-only";
    let project = TempProject::empty(&format!(
        r#"{{"name":"audit-tests-only","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    mount_registry_tags(
        &mock,
        package,
        serde_json::json!({"obfuscated": true, "childProcess": true}),
        Some(serde_json::json!(["childProcess", "obfuscated"])),
    )
    .await;

    let human = run_audit(&project, &mock, &[]);
    let rendered = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    ));
    assert!(
        human.status.success(),
        "a critical tag only tests showed must not fail audit:\n{rendered}"
    );
    assert!(
        rendered.contains("(tests only)"),
        "human audit must mark the tag tests only:\n{rendered}"
    );

    let json = run_audit_json(&project, &mock, &[]);
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse: {error}"));
    let package_report = &envelope["packages"][0];
    let obfuscated = package_report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|issue| issue["category"] == "supply-chain")
        .unwrap_or_else(|| panic!("no supply-chain issue: {package_report}"));
    assert_eq!(obfuscated["severity"], "info");
    assert_eq!(obfuscated["tests_only"], true);
    let capability = &package_report["capabilities"][0];
    assert_eq!(capability["tests_only"], true, "{package_report}");
}

#[tokio::test]
async fn audit_fails_on_a_package_the_registry_stopped_showing_though_its_metadata_is_cached() {
    let package = "@lpm.dev/test.audit-withheld";
    let project = TempProject::empty(&format!(
        r#"{{"name":"audit-withheld","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("", "application/x-ndjson"))
        .with_priority(1)
        .mount(mock.server())
        .await;
    let shown = run_audit_json(&project, &mock, &[]);
    assert!(
        shown.status.success(),
        "a package a batch leaves out but its own read shows is audited: {}",
        String::from_utf8_lossy(&shown.stdout)
    );
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(serde_json::json!({ "error": "Not found" })),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;

    let withheld = run_audit_json(&project, &mock, &[]);

    let stdout = String::from_utf8_lossy(&withheld.stdout);
    assert!(
        !withheld.status.success(),
        "a package the registry no longer shows must not count as audited: {stdout}"
    );
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse ({error}): {stdout}"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains(package)),
        "the error names the package: {envelope}"
    );
}

#[tokio::test]
async fn audit_fails_on_the_same_registry_tag_outside_tests() {
    let package = "@lpm.dev/test.audit-tests-only-control";
    let project = TempProject::empty(&format!(
        r#"{{"name":"audit-tests-only-control","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    mount_registry_tags(
        &mock,
        package,
        serde_json::json!({"obfuscated": true}),
        None,
    )
    .await;

    let json = run_audit_json(&project, &mock, &[]);
    assert!(
        !json.status.success(),
        "a critical registry tag outside tests must fail audit"
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse: {error}"));
    let issue = &envelope["packages"][0]["issues"][0];
    assert_eq!(issue["severity"], "critical", "{envelope}");
    assert!(issue.get("tests_only").is_none(), "{envelope}");
}

#[tokio::test]
async fn audit_registry_finding_sanitizes_human_output_and_preserves_json_value() {
    let package = "@lpm.dev/test.audit-terminal-boundary";
    let summary = "safe advisory\nFORGED-LINE\rrewritten\u{8}\u{1b}[2J\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";
    let project = TempProject::empty(&format!(
        r#"{{"name":"audit-terminal-boundary","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    mount_registry_finding(&mock, package, summary).await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let osv_url = format!("{}/v1/querybatch", mock.url());
    let mut human_command = lpm_with_registry(&project, &mock.url());
    human_command
        .env("LPM_OSV_URL", &osv_url)
        .env_remove("NO_COLOR")
        .env("FORCE_COLOR", "1")
        .arg("audit");
    let human = human_command
        .output()
        .expect("failed to spawn colored lpm audit");
    assert!(
        !human.status.success(),
        "a critical registry finding must fail audit"
    );
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(
        rendered.contains("safe advisory?FORGED-LINE?rewritten?end"),
        "safe advisory text must remain visible without injected lines; got:\n{rendered}"
    );
    assert!(
        rendered.contains("\u{1b}["),
        "forced LPM styling must remain present; got:\n{rendered}"
    );
    for attacker_fragment in [
        "\u{1b}[2J",
        "\u{1b}]52;c;AAAA",
        "\u{7}",
        "\u{8}",
        "\r",
        "\u{0090}",
        "\u{009c}",
        "hidden",
    ] {
        assert!(
            !rendered.contains(attacker_fragment),
            "human output retained attacker fragment {attacker_fragment:?}:\n{rendered}"
        );
    }

    let json = run_audit_json(&project, &mock, &[]);
    assert!(
        !json.status.success(),
        "a critical registry finding must fail JSON audit"
    );
    assert!(json.stderr.is_empty(), "JSON audit must not write stderr");
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse: {error}"));
    assert_eq!(envelope["packages"][0]["issues"][0]["message"], summary);
}

#[tokio::test]
async fn audit_hydrates_sparse_querybatch_advisories_before_filtering() {
    let project = TempProject::empty(
        r#"{"name":"sparse-osv","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;

    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [{"id": "GHSA-sparse", "modified": "2026-07-18T00:00:00Z"}]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/GHSA-sparse"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "GHSA-sparse",
            "summary": "hydrated advisory",
            "database_specific": {"severity": "MODERATE"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "vuln-pkg"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
            }]
        })))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["--level", "moderate"]);
    assert!(
        out.stderr.is_empty(),
        "JSON audit must not emit human/log noise on stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "hydrated moderate vulnerability must fail the default audit policy\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["vulnerabilities"][0]["id"], "GHSA-sparse");
    assert_eq!(
        envelope["vulnerabilities"][0]["summary"],
        "hydrated advisory"
    );
    assert_eq!(envelope["vulnerabilities"][0]["severity"], "MODERATE");
}

#[tokio::test]
async fn audit_still_sparse_hydrated_advisory_fails_closed_before_level_filtering() {
    let project = TempProject::empty(
        r#"{"name":"still-sparse-osv","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;

    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [{"id": "GHSA-still-sparse"}]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/GHSA-still-sparse"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "GHSA-still-sparse",
            "summary": "detail endpoint remained incomplete"
        })))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["--level", "info"]);
    assert!(
        !out.status.success(),
        "an advisory that remains incomplete after hydration must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.stderr.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["osv_degraded"], true);
    assert!(
        envelope["osv_degraded_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("remained incomplete")),
        "unexpected degraded reason: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_malformed_hydrated_severity_fails_closed_before_level_filtering() {
    let project = TempProject::empty(
        r#"{"name":"malformed-osv-severity","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;

    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [{"id": "GHSA-malformed-severity"}]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/vulns/GHSA-malformed-severity"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "GHSA-malformed-severity",
            "summary": "detail endpoint returned unusable severity data",
            "severity": [{"type": "CVSS_V3", "score": "not-a-cvss-score"}],
            "database_specific": {"severity": "urgent"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "vuln-pkg"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
            }]
        })))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["--level", "info"]);
    assert!(
        !out.status.success(),
        "an advisory with unusable hydrated severity must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.stderr.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["osv_degraded"], true);
    assert!(
        envelope["osv_degraded_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("remained incomplete")),
        "unexpected degraded reason: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_osv_outage_exits_nonzero_without_clean_summary() {
    let project = TempProject::empty(
        r#"{"name":"osv-outage","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "clean-pkg").await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(503).set_body_string("maintenance"))
        .mount(mock.server())
        .await;

    let out = run_audit(&project, &mock, &[]);
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        !out.status.success(),
        "an incomplete vulnerability scan must exit nonzero: {stderr}"
    );
    assert!(stderr.contains("vulnerability scan incomplete"));
    assert!(
        !stderr.contains("No issues found"),
        "degraded audit must never print a clean summary: {stderr}"
    );

    let json_out = run_audit_json(&project, &mock, &[]);
    assert!(!json_out.status.success());
    assert!(
        json_out.stderr.is_empty(),
        "JSON degraded audit must keep stderr empty: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["osv_degraded"], true);
}

#[tokio::test]
async fn workflow_commands_reach_no_real_osv_service_unless_a_test_points_them_at_one() {
    let project = TempProject::empty(
        r#"{"name":"osv-isolation","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "clean-pkg").await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "audit"])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        envelope["osv_degraded"], true,
        "without a mock, OSV must be unreachable rather than api.osv.dev: {envelope}"
    );
}

#[tokio::test]
async fn audit_osv_timeout_reports_an_incomplete_scan() {
    let project = TempProject::empty(
        r#"{"name":"osv-timeout","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "node_modules/clean-pkg/package.json",
        r#"{"name":"clean-pkg","version":"1.0.0","license":"MIT"}"#,
    );
    project.write_file("node_modules/clean-pkg/index.js", "module.exports = {};\n");
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"results": [{"vulns": []}]}))
                .set_delay(std::time::Duration::from_secs(11)),
        )
        .expect(1)
        .mount(mock.server())
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["--json", "audit", "--fail-on", "vuln"])
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("run audit with a delayed OSV response");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false, "{report}");
    assert_eq!(report["osv_degraded"], true, "{report}");
    assert!(
        report["osv_degraded_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("OSV API error:")),
        "a timeout must not become a clean vulnerability scan: {report}",
    );
}

#[tokio::test]
async fn audit_rejects_osv_batch_response_with_missing_result_slots() {
    let project = TempProject::empty(
        r#"{"name":"osv-cardinality","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "clean-pkg").await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"results": []})))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &[]);
    assert!(!out.status.success());
    assert!(out.stderr.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["osv_degraded"], true);
    assert!(
        envelope["osv_degraded_reason"]
            .as_str()
            .unwrap()
            .contains("cardinality mismatch")
    );
}

#[tokio::test]
async fn audit_lpm_metadata_failure_exits_nonzero() {
    let package = "@lpm.dev/test.audit-metadata-error";
    let project = TempProject::empty(&format!(
        r#"{{"name":"metadata-error","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(503).set_body_string("registry unavailable"))
        .with_priority(1)
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &[]);
    assert!(
        !out.status.success(),
        "registry metadata failure must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.stderr.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["success"], false);
}

#[tokio::test]
async fn audit_leaves_rejected_registry_values_out_of_a_metadata_parse_failure() {
    let package = "@lpm.dev/test.audit-unparseable-metadata";
    let project = TempProject::empty(&format!(
        r#"{{"name":"metadata-unparseable","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "packages": "audit-secret-value" })),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &[]);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("audit-secret-value") && !stderr.contains("audit-secret-value"),
        "the rejected value was echoed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let error: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|message| message.contains("expected a map")),
        "the error must still say what the answer got wrong: {error}"
    );
}

#[tokio::test]
async fn audit_starts_registry_and_osv_requests_concurrently() {
    let package = "@lpm.dev/test.concurrent-audit";
    let project = TempProject::empty(&format!(
        r#"{{"name":"concurrent-audit","version":"1.0.0","dependencies":{{"{package}":"1.0.0","clean-pkg":"1.0.0"}}}}"#
    ));
    project.write_file(
        &format!("node_modules/{package}/package.json"),
        &format!(r#"{{"name":"{package}","version":"1.0.0"}}"#),
    );
    project.write_file(
        "node_modules/clean-pkg/package.json",
        r#"{"name":"clean-pkg","version":"1.0.0"}"#,
    );

    let mock = MockRegistry::start().await;
    let registry_body = format!(
        "{}\n",
        serde_json::json!({
            "name": package,
            "metadata": {
                "name": package,
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {"name": package, "version": "1.0.0"}}
            }
        })
    );
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(registry_body, "application/x-ndjson"),
        )
        .expect(1)
        .with_priority(1)
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"results": [{}]})),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;
    let mut gate = RequestGate::start(&mock.url(), |request| {
        let path = request.uri.path();
        path == "/api/registry/batch-metadata" || path == "/v1/querybatch"
    });

    let mut command = lpm_spawnable_with_registry(&project, gate.url());
    command
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", gate.url()))
        .args(["--json", "audit"]);
    let output = run_while(command, async {
        let held = [gate.next().await, gate.next().await];
        let mut targets = held.each_ref().map(|request| request.target().to_owned());
        targets.sort();
        assert_eq!(
            targets,
            ["/api/registry/batch-metadata", "/v1/querybatch"],
            "the registry and OSV requests were in flight together"
        );
        gate.assert_quiet("more than the registry and OSV requests were in flight")
            .await;
        held.into_iter().for_each(HeldRequest::release);
    })
    .await;

    assert!(
        output.status.success(),
        "concurrent audit failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    gate.assert_held(2);
}

#[tokio::test]
async fn audit_lpm_missing_installed_metadata_does_not_fall_back_to_latest() {
    let package = "@lpm.dev/test.audit-missing-version";
    let project = TempProject::empty(&format!(
        r#"{{"name":"metadata-missing","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, package).await;
    let ndjson = format!(
        "{}\n",
        serde_json::json!({
            "name": package,
            "metadata": {
                "name": package,
                "dist-tags": {"latest": "2.0.0"},
                "versions": {"2.0.0": {"name": package, "version": "2.0.0"}}
            }
        })
    );
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson, "application/x-ndjson"))
        .with_priority(1)
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &[]);
    assert!(
        !out.status.success(),
        "missing exact installed metadata must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.stderr.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["success"], false);
}

// ─── Fix ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn audit_fix_dry_run_reports_direct_dependency_fix_without_mutating_files() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-dry-run","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-test-dry",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(
        out.status.success(),
        "audit fix --dry-run must exit 0\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("audit fix --json must emit JSON: {e}"));
    assert_eq!(envelope["dry_run"], serde_json::json!(true));
    assert_eq!(envelope["planned"], serde_json::json!(1));
    assert_eq!(envelope["fixed"], serde_json::json!(0));
    assert_eq!(
        envelope["packages"][0]["name"],
        serde_json::json!("vuln-pkg")
    );
    assert_eq!(envelope["packages"][0]["to"], serde_json::json!("1.0.1"));

    let package_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse package.json");
    assert_eq!(
        package_json["dependencies"]["vuln-pkg"],
        serde_json::json!("1.0.0"),
        "dry-run must not mutate package.json",
    );
}

#[tokio::test]
async fn audit_fix_updates_vulnerable_direct_dependency_and_reinstalls_lockfile() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-apply","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-test-apply",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix must exit 0\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("audit fix --json must emit JSON: {e}"));
    assert_eq!(envelope["fixed"], serde_json::json!(1));
    assert_eq!(envelope["packages"][0]["to"], serde_json::json!("1.0.1"));

    let package_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse package.json");
    assert_eq!(
        package_json["dependencies"]["vuln-pkg"],
        serde_json::json!("1.0.1"),
        "audit fix must write the patched range to package.json",
    );

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock"))
        .expect("read updated lpm.lock");
    let pkg = lockfile
        .find_package("vuln-pkg")
        .expect("vuln-pkg must remain installed");
    assert_eq!(pkg.version, "1.0.1");
}

/// Runs `lpm audit fix` where the version it moves to is blocked by LPM
/// Firewall and an exact rule lets it through.
async fn audit_fix_through_a_bypass_rule(json: bool) -> std::process::Output {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-bypass","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-test-bypass",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;
    mock.with_npm_firewall_block("vuln-pkg", "1.0.1").await;
    support::write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[serde_json::json!({
            "id": "fwb_fixed",
            "spec": "vuln-pkg@1.0.1",
            "scope": "global",
            "covers_malware": true,
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let mut command = lpm_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    if json {
        command.arg("--json");
    } else {
        command.args(["--color", "never"]);
    }
    command.args(["audit", "fix"]).output().unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn an_interrupted_audit_fix_prints_the_version_a_bypass_rule_let_through() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-interrupted","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-test-interrupt",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;
    mock.with_npm_firewall_block("vuln-pkg", "1.0.1").await;
    // A dependency the reinstall is still downloading when Ctrl-C arrives,
    // after LPM Firewall let `vuln-pkg@1.0.1` through.
    let slow = make_tarball("slow-pkg", "1.0.0");
    mock.with_package("slow-pkg", "1.0.0", &slow).await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("slow-pkg", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(slow)
                .set_delay(std::time::Duration::from_secs(30)),
        )
        .with_priority(1)
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "requestId": "slow-pkg-allowed",
            "policyMode": "enforce",
            "summary": { "total": 1, "allow": 1, "warn": 0, "block": 0, "unknown": 0, "matched": 0 },
            "decisions": []
        })))
        .with_priority(10)
        .mount(mock.server())
        .await;
    let mut manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    manifest["dependencies"]["slow-pkg"] = serde_json::json!("1.0.0");
    project.write_file("package.json", &manifest.to_string());
    support::write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[serde_json::json!({
            "id": "fwb_fixed",
            "spec": "vuln-pkg@1.0.1",
            "scope": "global",
            "covers_malware": true,
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );
    let mut child = lpm_spawnable_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["--color", "never", "audit", "fix"])
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while mock.tarball_request_count("vuln-pkg", "1.0.1").await == 0 {
        if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "audit fix never downloaded vuln-pkg@1.0.1: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    assert!(
        std::process::Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let output = child.wait_with_output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    let notice_text = "! LPM Firewall allowed 1 blocked package because of your bypass rules:\n";
    let notice = stderr.find(notice_text).expect(&stderr);
    let error = stderr.find("Install interrupted").expect(&stderr);
    assert!(
        notice < error,
        "the notice must come before the error: {stderr}"
    );
    assert!(
        stderr[notice..error].contains("› vuln-pkg@1.0.1 - "),
        "the notice names the version before the error: {stderr}"
    );
    assert_eq!(stderr.matches(notice_text).count(), 1, "{stderr}");
}

#[tokio::test]
async fn audit_fix_names_the_version_a_firewall_block_stopped() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-blocked","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-test-blocked",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;
    mock.with_npm_firewall_block("vuln-pkg", "1.0.1").await;
    support::write_npm_firewall_global_config(&project, "enforce");

    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["--color", "never", "audit", "fix"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("blocked vuln-pkg@1.0.1"), "{stderr}");
    assert!(stderr.contains("✗ Blocked by LPM Firewall"), "{stderr}");
}

#[tokio::test]
async fn audit_fix_json_reports_the_version_a_bypass_rule_let_through() {
    let out = audit_fix_through_a_bypass_rule(true).await;

    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["fixed"], 1, "{envelope:#}");
    let firewall = &envelope["security"]["firewall"];
    assert_eq!(firewall["mode"], "enforce", "{envelope:#}");
    assert_eq!(firewall["bypassed"][0]["name"], "vuln-pkg", "{envelope:#}");
    assert_eq!(firewall["bypassed"][0]["version"], "1.0.1", "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_prints_the_version_a_bypass_rule_let_through() {
    let out = audit_fix_through_a_bypass_rule(false).await;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("! LPM Firewall allowed 1 blocked package because of your bypass rules:\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("    rule: vuln-pkg@1.0.1 (every project)\n"),
        "{stderr}"
    );
}

#[tokio::test]
async fn workspace_member_audit_fix_preserves_the_sibling_root_lockfile_projection() {
    let project = TempProject::empty(
        r#"{
  "name": "audit-fix-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"audit-app","version":"1.0.0","private":true,"dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/sibling/package.json",
        r#"{"name":"audit-sibling","version":"1.0.0","private":true}"#,
    );

    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    let fixed = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.1",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(vulnerable)),
            ("1.0.1", serde_json::json!({}), Some(fixed)),
        ],
    )
    .await;
    let app_dir = project.path().join("packages/app");
    lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .args([
            "install",
            "--no-recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");

    let lockfile_path = project.path().join("lpm.lock");
    let mut root_lockfile = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    let mut sibling_projection = lpm_lockfile::Lockfile::new();
    sibling_projection.patches.insert(
        "sibling@1.0.0".into(),
        lpm_lockfile::LockfilePatch {
            path: "patches/sibling.patch".into(),
            sha256: "sha256-sibling".into(),
            original_integrity: Some("sha512-sibling".into()),
            applied: Default::default(),
        },
    );
    root_lockfile
        .absorb_importer("packages/sibling", sibling_projection)
        .unwrap();
    root_lockfile.write_all(&lockfile_path).unwrap();
    let sibling_before = root_lockfile.project_importer("packages/sibling").unwrap();

    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-workspace-fix",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;
    let requests_before = mock.server().received_requests().await.unwrap().len();
    let mut command = lpm_with_registry(&project, &mock.url());
    command.current_dir(&app_dir);
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    let output = command
        .args(["--json", "audit", "fix"])
        .output()
        .expect("apply audit fix from workspace member");
    assert!(
        output.status.success(),
        "workspace audit fix failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests[requests_before..].iter().any(|request| {
            request.url.path() == "/v1/querybatch"
                && String::from_utf8_lossy(&request.body).contains("\"version\":\"1.0.1\"")
        }),
        "workspace audit-fix verification must scan the staged importer projection"
    );

    let updated = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    assert_eq!(
        updated
            .project_importer("packages/app")
            .unwrap()
            .find_package("vuln-pkg")
            .map(|package| package.version.as_str()),
        Some("1.0.1")
    );
    assert_eq!(
        updated.project_importer("packages/sibling").unwrap(),
        sibling_before
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&project.read_file("packages/app/package.json"))
            .unwrap()["dependencies"]["vuln-pkg"],
        "1.0.1"
    );
    assert!(!app_dir.join("lpm.lock").exists());
    assert!(!app_dir.join("lpm.lockb").exists());
}

#[tokio::test]
async fn workspace_root_audit_fix_repairs_member_dep_and_skips_workspace_links() {
    let project = TempProject::empty(
        r#"{
  "name": "root-audit-fix-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"1.0.0","private":true}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"@ws/lib":"workspace:*","vuln-pkg":"1.0.0"}}"#,
    );

    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    let fixed = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.1",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(vulnerable)),
            ("1.0.1", serde_json::json!({}), Some(fixed)),
        ],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");

    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-root-ws-fix",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let mut command = lpm_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    let output = command
        .args(["--json", "audit", "fix"])
        .output()
        .expect("run audit fix from workspace root");
    assert!(
        output.status.success(),
        "workspace root audit fix failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report:#}");
    assert_eq!(report["fixed"], 1, "{report:#}");
    assert_eq!(
        report["skipped"].as_array().map(Vec::len),
        Some(0),
        "workspace:* deps must not be reported as skipped: {report:#}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&project.read_file("packages/app/package.json"))
            .unwrap()["dependencies"]["vuln-pkg"],
        "1.0.1"
    );
    let updated = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        updated
            .project_importer("packages/app")
            .unwrap()
            .find_package("vuln-pkg")
            .map(|p| p.version.as_str()),
        Some("1.0.1")
    );
}

#[tokio::test]
async fn workspace_root_audit_fix_fails_on_malformed_sibling_package_json() {
    let project = TempProject::empty(
        r#"{
  "name": "root-audit-fix-malformed-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true,"dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"@ws/other","version":"1.0.0","private":true}"#,
    );

    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(vulnerable))],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .assert()
        .success();

    // Corrupt a sibling member's package.json after install, and mount an empty
    // OSV response so the failure can only come from malformed manifest discovery.
    project.write_file("packages/other/package.json", "{ malformed json");
    mock.with_osv_querybatch(vec![]).await;

    let mut command = lpm_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    let output = command
        .args(["--json", "audit", "fix"])
        .output()
        .expect("run audit fix with malformed sibling package.json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "audit fix must exit non-zero when workspace discovery encounters a malformed sibling manifest:\nstdout={stdout}\nstderr={stderr}",
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("packages/other") || combined.contains("package.json"),
        "error output must identify the malformed sibling manifest rather than an unrelated failure:\n{combined}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn workspace_root_audit_fix_skips_symlinked_stale_member_and_exits_nonzero() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{
  "name": "root-audit-fix-symlink-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/stale/package.json",
        r#"{"name":"@ws/stale","version":"1.0.0","private":true,"dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );

    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.0",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    let fixed = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "vuln-pkg",
            "version": "1.0.1",
            "license": "MIT",
            "main": "index.js"
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(vulnerable)),
            ("1.0.1", serde_json::json!({}), Some(fixed)),
        ],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");

    // Replace the sole workspace member with a symlink to an external directory
    // containing a manifest we must never mutate.
    let outside = tempfile::tempdir().unwrap();
    let outside_pkg_json = outside.path().join("package.json");
    let outside_original = r#"{"name":"@outside/pkg","version":"1.0.0","private":true,"dependencies":{"vuln-pkg":"1.0.0"}}"#;
    std::fs::write(&outside_pkg_json, outside_original).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/stale")).unwrap();
    symlink(outside.path(), project.path().join("packages/stale")).unwrap();

    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-symlink-stale-vuln",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let mut command = lpm_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    let output = command
        .args(["--json", "audit", "fix"])
        .output()
        .expect("run audit fix when sole member was replaced by a symlink");
    assert!(
        !output.status.success(),
        "audit fix must exit non-zero when a vulnerable lockfile importer is a skipped symlink:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false, "{report:#}");
    let skipped = report["skipped"].as_array().expect("skipped array");
    assert!(
        skipped.iter().any(|entry| {
            entry["name"]
                .as_str()
                .is_some_and(|n| n.contains("vuln-pkg"))
                && entry["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("packages/stale"))
        }),
        "skipped list must record vulnerable package in excluded symlinked member: {report:#}"
    );
    assert_eq!(
        std::fs::read_to_string(&outside_pkg_json).unwrap(),
        outside_original,
        "symlink target package.json must never be mutated by audit fix"
    );
}

/// `audit fix` in a member opens the workspace transaction before its install
/// runs, so it must recover what a version 13 workspace lockfile lost first.
#[tokio::test]
async fn workspace_member_audit_fix_recovers_libc_missing_from_a_version_13_workspace_lockfile() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-libc","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"audit-libc-app","version":"1.0.0","private":true,"dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}","vuln-pkg":"1.0.0"}}}}"#
        ),
    );
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    let release = |version: &str| {
        make_tarball_from_pkg_json(
            serde_json::json!({
                "name": "vuln-pkg",
                "version": version,
                "license": "MIT",
                "main": "index.js"
            }),
            &[],
        )
    };
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(release("1.0.0"))),
            ("1.0.1", serde_json::json!({}), Some(release("1.0.1"))),
        ],
    )
    .await;
    let app_dir = project.path().join("packages/app");
    lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .args([
            "install",
            "--no-recursive",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");
    age_lockfile_to_version_13_without_libc(&project);
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(|request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let results = body["queries"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|query| {
                    let vulnerable =
                        query["package"]["name"] == "vuln-pkg" && query["version"] == "1.0.0";
                    serde_json::json!({
                        "vulns": if vulnerable {
                            vec![osv_fixed_vuln("GHSA-libc-fix", "vuln-pkg", "1.0.1")]
                        } else {
                            Vec::new()
                        }
                    })
                })
                .collect::<Vec<_>>();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(mock.server())
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["audit", "fix"])
        .output()
        .expect("spawn member lpm audit fix");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "member audit fix failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    let lockfile_path = project.path().join("lpm.lock");
    let updated = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    assert_eq!(
        updated.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION
    );
    assert_eq!(
        updated
            .project_importer("packages/app")
            .unwrap()
            .find_package("vuln-pkg")
            .map(|package| package.version.as_str()),
        Some("1.0.1"),
        "the fix still lands"
    );
    assert_eq!(locked_workspace_native(&project).libc, [LIBC_VALUE]);
    assert_eq!(
        native_tarball_requests(&mock).await,
        0,
        "a build for another libc must not install"
    );
}

#[tokio::test]
async fn audit_fix_apply_installs_the_exact_version_reported_by_dry_run() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-exact-target","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball("vuln-pkg", "1.0.0");
    let fixed = make_tarball("vuln-pkg", "1.0.1");
    let newer_major = make_tarball("vuln-pkg", "3.0.0");
    mock.with_full_package_metadata(
        "vuln-pkg",
        "3.0.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(vulnerable)),
            ("1.0.1", serde_json::json!({}), Some(fixed)),
            ("3.0.0", serde_json::json!({}), Some(newer_major)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");
    project.write_file(
        "package.json",
        r#"{"name":"audit-fix-exact-target","version":"1.0.0","dependencies":{"vuln-pkg":"*"}}"#,
    );
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-exact-target",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix must apply the planned target\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["packages"][0]["to"], "1.0.1");
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"]["vuln-pkg"], "1.0.1");
    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(lockfile.find_package("vuln-pkg").unwrap().version, "1.0.1");
}

#[tokio::test]
async fn audit_fix_aborts_without_overwriting_manifest_edits_made_during_planning() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-manifest-drift","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(750))
                .set_body_json(serde_json::json!({
                    "results": [{"vulns": [osv_fixed_vuln(
                        "GHSA-manifest-drift",
                        "vuln-pkg",
                        "1.0.1"
                    )]}]
                })),
        )
        .mount(mock.server())
        .await;

    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    command.args(["--json", "audit", "fix"]);
    let child = command.spawn().unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let planning_started = mock
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/v1/querybatch");
        if planning_started {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "audit fix never reached OSV planning"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let edited_manifest = r#"{"name":"audit-fix-manifest-drift","version":"1.0.0","description":"external edit","dependencies":{"vuln-pkg":"1.0.0"}}"#;
    project.write_file("package.json", edited_manifest);
    let out = child.wait_with_output().unwrap();

    assert!(
        !out.status.success(),
        "audit fix must abort when package.json changes during planning\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(project.read_file("package.json"), edited_manifest);
}

#[tokio::test]
async fn audit_fix_aborts_when_the_lockfile_changes_during_planning() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-lockfile-drift","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(750))
                .set_body_json(serde_json::json!({
                    "results": [{"vulns": [osv_fixed_vuln(
                        "GHSA-lockfile-drift",
                        "vuln-pkg",
                        "1.0.1"
                    )]}]
                })),
        )
        .mount(mock.server())
        .await;

    let original_manifest = project.read_file("package.json");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    command.args(["--json", "audit", "fix"]);
    let child = command.spawn().unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let planning_started = mock
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/v1/querybatch");
        if planning_started {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "audit fix never reached OSV planning"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let lockfile_path = project.path().join("lpm.lock");
    let mut replacement = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    replacement.packages[0].integrity = Some(support::VALID_TEST_INTEGRITY.to_string());
    replacement.write_all(&lockfile_path).unwrap();
    let replacement_bytes = std::fs::read(&lockfile_path).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(
        !output.status.success(),
        "audit fix must abort when lpm.lock changes during planning; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
    assert_eq!(std::fs::read(&lockfile_path).unwrap(), replacement_bytes);
}

#[tokio::test]
async fn audit_fix_preserves_a_lockfile_replaced_after_workspace_capture() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-late-lockfile-drift","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [osv_fixed_vuln(
                "GHSA-late-lockfile-drift",
                "vuln-pkg",
                "1.0.1"
            )]}]
        })))
        .mount(mock.server())
        .await;

    let original_manifest = project.read_file("package.json");
    let marker = project.path().join("audit-fix-snapshot-ready");
    let resume = marker.with_extension("resume");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    command.env("LPM_TEST_PAUSE_BEFORE_AUDIT_FIX_SNAPSHOT", &marker);
    command.args(["--json", "audit", "fix"]);
    let child = command.spawn().unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "audit fix never reached the transaction snapshot"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let lockfile_path = project.path().join("lpm.lock");
    let mut replacement = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    replacement.packages[0].integrity = Some(support::VALID_TEST_INTEGRITY.to_string());
    replacement.write_all(&lockfile_path).unwrap();
    let replacement_bytes = std::fs::read(&lockfile_path).unwrap();
    std::fs::write(&resume, b"resume").unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(
        !output.status.success(),
        "audit fix must reject late lpm.lock replacement; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
    assert_eq!(std::fs::read(&lockfile_path).unwrap(), replacement_bytes);
}

#[tokio::test]
async fn audit_fix_json_remains_one_document_when_nested_install_applies_overrides() {
    let project = TempProject::empty(
        r#"{
            "name":"audit-fix-json-override",
            "version":"1.0.0",
            "dependencies":{"vuln-pkg":"1.0.0"},
            "lpm":{"overrides":{"helper-pkg":"1.0.1"}}
        }"#,
    );
    let mock = MockRegistry::start().await;
    let vulnerable = make_tarball("vuln-pkg", "1.0.0");
    let fixed = make_tarball("vuln-pkg", "1.0.1");
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.1",
        &[
            (
                "1.0.0",
                serde_json::json!({"helper-pkg": "^1.0.0"}),
                Some(vulnerable),
            ),
            (
                "1.0.1",
                serde_json::json!({"helper-pkg": "^1.0.0"}),
                Some(fixed),
            ),
        ],
    )
    .await;
    mock.with_full_package_metadata(
        "helper-pkg",
        "1.0.1",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("helper-pkg", "1.0.0")),
            ),
            (
                "1.0.1",
                serde_json::json!({}),
                Some(make_tarball("helper-pkg", "1.0.1")),
            ),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");
    let override_adv = osv_fixed_vuln("GHSA-json-override", "vuln-pkg", "1.0.1");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let results: Vec<serde_json::Value> = body["queries"]
                .as_array()
                .map(|queries| {
                    queries
                        .iter()
                        .map(|q| {
                            if q["package"]["name"] == "vuln-pkg" && q["version"] == "1.0.0" {
                                serde_json::json!({ "vulns": [override_adv.clone()] })
                            } else {
                                serde_json::json!({ "vulns": [] })
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix with overrides must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.stderr.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "audit fix JSON must remain one document: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["fixed"], 1);
}

#[tokio::test]
async fn audit_fix_updates_optional_dependency_remediation() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-optional","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"},"optionalDependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    let installed = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        installed
            .packages
            .iter()
            .any(|package| package.name == "vuln-pkg")
    );
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-optional",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    assert_eq!(envelope["fixed"], 1);
    assert_eq!(envelope["packages"][0]["name"], "vuln-pkg");
    let package_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(package_json["optionalDependencies"]["vuln-pkg"], "1.0.1");
    assert_eq!(package_json["dependencies"]["vuln-pkg"], "1.0.1");
}

#[tokio::test]
async fn audit_fix_preserves_npm_alias_identity_and_protocol() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-alias","version":"1.0.0","dependencies":{"local-vuln":"npm:vuln-pkg@1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-alias",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 1);
    assert_eq!(envelope["packages"][0]["name"], "local-vuln");
    assert_eq!(envelope["packages"][0]["new_range"], "npm:vuln-pkg@1.0.1");
}

#[tokio::test]
async fn audit_fix_chooses_patch_on_installed_maintained_line() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-release-line","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let v100 = make_tarball("vuln-pkg", "1.0.0");
    let v101 = make_tarball("vuln-pkg", "1.0.1");
    let v201 = make_tarball("vuln-pkg", "2.0.1");
    mock.with_full_package_metadata(
        "vuln-pkg",
        "2.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(v100)),
            ("1.0.1", serde_json::json!({}), Some(v101)),
            ("2.0.1", serde_json::json!({}), Some(v201)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");
    mock.with_osv_querybatch(vec![vec![serde_json::json!({
        "id": "GHSA-release-lines",
        "summary": "maintained release lines",
        "severity": [{"type": "CVSS_V3", "score": "8.0"}],
        "affected": [{
            "package": {"ecosystem": "npm", "name": "vuln-pkg"},
            "ranges": [
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]},
                {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.1"}]}
            ]
        }]
    })]])
    .await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["packages"][0]["to"], "1.0.1");
}

#[tokio::test]
async fn audit_fix_does_not_apply_transitive_version_advisory_to_safe_direct_instance() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-instance","version":"1.0.0","dependencies":{"vuln-pkg":"2.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let v100 = make_tarball("vuln-pkg", "1.0.0");
    let v101 = make_tarball("vuln-pkg", "1.0.1");
    let v200 = make_tarball("vuln-pkg", "2.0.0");
    mock.with_full_package_metadata(
        "vuln-pkg",
        "2.0.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(v100)),
            ("1.0.1", serde_json::json!({}), Some(v101)),
            ("2.0.0", serde_json::json!({}), Some(v200)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");
    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    let mut transitive = lockfile.packages[0].clone();
    transitive.version = "1.0.0".to_string();
    transitive.instance_id = Some(lpm_common::PackageInstanceId::derive(
        &transitive.name,
        &transitive.version,
        transitive.source.as_deref().unwrap_or("registry+unknown"),
        "fixture/transitive-vulnerable-instance",
    ));
    lockfile.add_package(transitive);
    for package in &mut lockfile.packages {
        package.instance_id = None;
        package.dependency_targets.clear();
        package.peer_targets.clear();
    }
    for root in lockfile.root_resolutions.values_mut() {
        root.instance_id = None;
    }
    lockfile.metadata.lockfile_version = 12;
    lockfile.write_all(&lockfile_path).unwrap();
    mock.with_osv_querybatch(vec![
        vec![],
        vec![osv_fixed_vuln("GHSA-transitive", "vuln-pkg", "1.0.1")],
    ])
    .await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 0);
    assert_eq!(envelope["skipped"], serde_json::json!([]));
}

#[tokio::test]
async fn audit_fix_does_not_fetch_remediation_metadata_for_clean_direct_dependencies() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-clean-direct","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0","vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "clean-pkg",
        "1.0.0",
        &[(
            "1.0.0",
            serde_json::json!({}),
            Some(make_tarball("clean-pkg", "1.0.0")),
        )],
    )
    .await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mark_lockfile_package_as_public_npm(&project, "clean-pkg");
    let _ = std::fs::remove_dir_all(project.cache_dir().join("metadata"));
    let clean_test_adv = osv_fixed_vuln("GHSA-vulnerable", "vuln-pkg", "1.0.1");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let results: Vec<serde_json::Value> = body["queries"]
                .as_array()
                .map(|queries| {
                    queries
                        .iter()
                        .map(|q| {
                            if q["package"]["name"] == "vuln-pkg" && q["version"] == "1.0.0" {
                                serde_json::json!({ "vulns": [clean_test_adv.clone()] })
                            } else {
                                serde_json::json!({ "vulns": [] })
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(mock.server())
        .await;
    let requests_before = mock.server().received_requests().await.unwrap().len();

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(
        out.status.success(),
        "dry-run must plan the vulnerable package\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests[requests_before..]
            .iter()
            .all(|request| request.url.path() != "/api/registry/clean-pkg"),
        "audit fix must not fetch remediation metadata for a package with no advisory"
    );
}

#[tokio::test]
async fn audit_fix_fails_when_vulnerable_direct_dependency_has_ambiguous_source() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-source-ambiguity","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    let mut local_fork = lockfile.find_package("vuln-pkg").unwrap().clone();
    local_fork.source = Some("directory+../local-vuln-pkg".to_string());
    local_fork.instance_id = Some(lpm_common::PackageInstanceId::derive(
        &local_fork.name,
        &local_fork.version,
        local_fork.source.as_deref().expect("local source"),
        "fixture/local-vulnerable-fork",
    ));
    local_fork.integrity = None;
    local_fork.tarball = None;
    lockfile.add_package(local_fork);
    for package in &mut lockfile.packages {
        package.instance_id = None;
        package.dependency_targets.clear();
        package.peer_targets.clear();
        package.manifest_fingerprint = None;
    }
    for root in lockfile.root_resolutions.values_mut() {
        root.instance_id = None;
    }
    lockfile.metadata.lockfile_version = 10;
    lockfile.write_all(&lockfile_path).unwrap();
    let _ = std::fs::remove_dir_all(project.cache_dir().join("metadata"));
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-source-ambiguity",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;
    let requests_before = mock.server().received_requests().await.unwrap().len();

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(
        !out.status.success(),
        "audit fix must fail when a vulnerable direct dependency cannot be resolved safely\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], false, "{envelope:#}");
    assert_eq!(envelope["planned"], 0, "{envelope:#}");
    assert!(
        envelope["skipped"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("ambiguous lockfile instances")),
        "unexpected skip reason: {envelope:#}"
    );
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests[requests_before..]
            .iter()
            .all(|request| request.url.path() != "/api/registry/vuln-pkg"),
        "source-ambiguous packages must not be disclosed to a metadata endpoint"
    );
}

#[tokio::test]
async fn audit_reports_an_lpm_dependency_advisory_once_and_ignores_stale_registry_advisories() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[WrapperRelease {
            version: "1.0.0",
            dependency_range: "1.0.0",
            alias: None,
        }],
        true,
    )
    .await;
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse ({error}):\n{stdout}"));

    assert!(!out.status.success(), "a critical advisory must fail audit");
    assert_eq!(envelope["osv_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(envelope["counts"]["critical"], 1, "{envelope:#}");
    assert_eq!(
        envelope["vulnerabilities"][0]["package"], DEPENDENCY,
        "{envelope:#}"
    );
    assert!(
        !stdout.contains(STALE_REGISTRY_ADVISORY),
        "a registry advisory the registry no longer serves must not be reported:\n{stdout}"
    );
    assert!(
        envelope["packages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|package| {
                package["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|issue| issue["category"] != "vulnerability")
            }),
        "an advisory is reported under the npm package it affects, not again under the LPM package: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_ignores_registry_advisories_for_lpm_packages() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: None,
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "^1.0.1",
                alias: None,
            },
        ],
        true,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 0, "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_upgrades_an_lpm_package_past_the_advisory_on_its_npm_dependency() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: None,
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "^1.0.1",
                alias: None,
            },
        ],
        false,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["name"], WRAPPER, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["to"], "1.0.1", "{envelope:#}");
    assert_eq!(
        envelope["packages"][0]["vulnerabilities"],
        serde_json::json!([ADVISORY]),
        "{envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_skips_an_lpm_package_whose_newer_releases_still_install_the_advisory() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: None,
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "~1.0.0 <1.0.1",
                alias: None,
            },
        ],
        false,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(!out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 0, "{envelope:#}");
    assert_eq!(envelope["skipped"][0]["name"], WRAPPER, "{envelope:#}");
    assert!(
        envelope["skipped"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("no verified non-vulnerable version")),
        "{envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_upgrades_an_lpm_package_whose_aliased_npm_dependency_osv_flags() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: Some("renamed"),
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "^1.0.1",
                alias: Some("renamed"),
            },
        ],
        false,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["to"], "1.0.1", "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_upgrades_to_a_release_whose_range_still_allows_the_advisory_when_latest_is_fixed()
 {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: None,
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "^1.0.0",
                alias: None,
            },
        ],
        false,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["to"], "1.0.1", "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_asks_the_registry_nothing_about_a_local_lpm_package_it_cant_rewrite() {
    let project = TempProject::empty(&format!(
        r#"{{"name":"wrapper-app","version":"1.0.0","dependencies":{{"{WRAPPER}":"file:./local-wrapper"}}}}"#
    ));
    project.write_file(
        "local-wrapper/package.json",
        &format!(
            r#"{{"name":"{WRAPPER}","version":"1.0.0","license":"MIT","dependencies":{{"{DEPENDENCY}":"1.0.0"}}}}"#
        ),
    );
    let mock = MockRegistry::start().await;
    mount_wrapper_with_npm_dependency(
        &mock,
        &[WrapperRelease {
            version: "1.0.0",
            dependency_range: "1.0.0",
            alias: None,
        }],
        false,
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;
    let requests_before = mock.server().received_requests().await.unwrap().len();

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert_eq!(envelope["planned"], 0, "{envelope:#}");
    assert_eq!(envelope["skipped"][0]["name"], WRAPPER, "{envelope:#}");
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests[requests_before..]
            .iter()
            .all(|request| !request.url.path().contains("test.wrapper")),
        "a local package's name must not reach the registry: {:?}",
        requests[requests_before..]
            .iter()
            .map(|request| request.url.path().to_string())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn audit_fix_passes_over_a_release_whose_peer_takes_the_vulnerable_version_the_tree_keeps() {
    let project = wrapper_beside_an_anchor_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_beside_an_anchor(
        &project,
        &mock,
        &[
            WrapperManifest {
                version: "1.0.0",
                fields: serde_json::json!({ "dependencies": { DEPENDENCY: "1.0.0" } }),
            },
            WrapperManifest {
                version: "1.0.1",
                fields: serde_json::json!({ "peerDependencies": { DEPENDENCY: "*" } }),
            },
            WrapperManifest {
                version: "1.0.2",
                fields: serde_json::json!({}),
            },
        ],
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    mark_lockfile_package_as_public_npm(&project, ANCHOR);
    answer_osv_for_tree(&mock, "1.0.0", vec![dependency_advisory()]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(out.status.success(), "{envelope:#}");
    assert_eq!(envelope["planned"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["name"], WRAPPER, "{envelope:#}");
    assert_eq!(
        envelope["packages"][0]["to"], "1.0.2",
        "1.0.1's peer takes the dep-pkg 1.0.0 the anchor keeps: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_installs_the_lpm_upgrade_and_verifies_its_npm_dependency() {
    let project = wrapper_project("1.0.0");
    let mock = MockRegistry::start().await;
    install_wrapper_with_npm_dependency(
        &project,
        &mock,
        &[
            WrapperRelease {
                version: "1.0.0",
                dependency_range: "1.0.0",
                alias: None,
            },
            WrapperRelease {
                version: "1.0.1",
                dependency_range: "^1.0.1",
                alias: None,
            },
        ],
        false,
    )
    .await;
    mark_lockfile_package_as_public_npm(&project, DEPENDENCY);
    answer_osv_for_dependency(&mock, "1.0.0", vec![dependency_advisory()]).await;
    answer_osv_for_dependency(&mock, "1.0.1", vec![]).await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        out.status.success(),
        "stdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"][WRAPPER], "1.0.1", "{manifest:#}");
}

#[tokio::test]
async fn audit_fix_rolls_back_when_installed_target_remains_vulnerable() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-verify","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    let initial_query = serde_json::json!({
        "queries": [{"package": {"name": "vuln-pkg", "ecosystem": "npm"}, "version": "1.0.0"}]
    });
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(&initial_query))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [osv_fixed_vuln("GHSA-initial", "vuln-pkg", "1.0.1")]}]
        })))
        .mount(mock.server())
        .await;
    let verify_query = serde_json::json!({
        "queries": [{"package": {"name": "vuln-pkg", "ecosystem": "npm"}, "version": "1.0.1"}]
    });
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(&verify_query))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [osv_fixed_vuln("GHSA-residual", "vuln-pkg", "1.0.2")]}]
        })))
        .mount(mock.server())
        .await;
    let original_manifest = project.read_file("package.json");
    let original_lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        !out.status.success(),
        "verification must reject a still-vulnerable installed target\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        original_lockfile
    );
}

#[tokio::test]
async fn audit_fix_plans_before_waiting_for_the_project_install_transaction_lock() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-lock","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_vulnerable_direct_dep_with_fixed_version(&project, &mock).await;
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln("GHSA-lock", "vuln-pkg", "1.0.1")]])
        .await;
    let lock = lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
        .unwrap();
    let requests_before = mock.server().received_requests().await.unwrap().len();
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()));
    command.args(["--json", "audit", "fix"]);
    let mut child = command.spawn().unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if mock.server().received_requests().await.unwrap().len() > requests_before {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "audit fix did not begin read-only planning while the mutation lock was held"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "audit fix must wait before mutating while another install transaction holds the project lock"
    );

    drop(lock);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "audit fix must continue after the lock is released\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

// ─── Fail-on policies ───────────────────────────────────────────────────

/// Default policy (`--fail-on=all` implicit) treats any OSV vulnerability
/// as an exit-1 trigger. Pre-fix regressions in the policy switch would
/// silently swallow the vuln and exit 0.
#[tokio::test]
async fn audit_high_vuln_under_default_policy_exits_nonzero() {
    let project = TempProject::empty(
        r#"{"name":"vuln-audit","version":"1.0.0","dependencies":{"vuln-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;

    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-xxxx-yyyy-zzzz",
        "vuln-pkg",
        "Severe arbitrary code execution in vuln-pkg",
        "8.5", // CVSS 8.5 → HIGH
    )]])
    .await;

    let out = run_audit(&project, &mock, &[]);
    assert!(
        !out.status.success(),
        "audit must exit non-zero when an OSV vuln is present under default policy; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.trim().is_empty(),
        "human audit findings must stay on stderr; stdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        stderr.contains("Vulnerabilities")
            && !stderr.contains("Vulnerabilities (OSV)")
            && stderr.contains("! vuln-pkg@1.0.0  GHSA-xxxx-yyyy-zzzz  severity high"),
        "vulnerability section must match the slim audit contract, got:\n{stderr}",
    );
    assert!(
        !stderr.contains("vulnerability details"),
        "audit must not print the old standalone OSV details hint, got:\n{stderr}",
    );
}

/// `--fail-on=vuln` explicitly scopes the failure trigger to confirmed
/// vulnerabilities. With a vuln present, this policy fires.
#[tokio::test]
async fn audit_fail_on_vuln_triggers_when_vulnerability_present() {
    let project = TempProject::empty(
        r#"{"name":"vuln-policy","version":"1.0.0","dependencies":{"vuln-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;

    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-aaaa-bbbb-cccc",
        "vuln-pkg",
        "RCE",
        "9.1", // CRITICAL
    )]])
    .await;

    let out = run_audit(&project, &mock, &["--fail-on=vuln"]);
    assert!(
        !out.status.success(),
        "--fail-on=vuln must trigger when an OSV vuln is present; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn audit_fail_on_vuln_respects_high_threshold_for_direct_command() {
    let project = TempProject::empty(
        r#"{"name":"high-vuln-policy","version":"1.0.0","dependencies":{"vuln-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;
    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-high-direct",
        "vuln-pkg",
        "High severity fixture",
        "8.5",
    )]])
    .await;

    let output = run_audit(&project, &mock, &["--level", "high", "--fail-on", "vuln"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("GHSA-high-direct"));
}

#[tokio::test]
async fn audit_high_threshold_ignores_moderate_vulnerability() {
    let project = TempProject::empty(
        r#"{"name":"moderate-vuln-policy","version":"1.0.0","dependencies":{"vuln-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;
    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-moderate-direct",
        "vuln-pkg",
        "Moderate severity fixture",
        "5.5",
    )]])
    .await;

    let output = run_audit(&project, &mock, &["--level", "high", "--fail-on", "vuln"]);

    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("GHSA-moderate-direct"));
}

#[tokio::test]
async fn run_preserves_audit_fail_on_vuln_exit_status() {
    let binary = support::lpm_binary();
    let script = format!("\"{}\" audit --level high --fail-on vuln", binary.display());
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "run-vuln-policy",
            "version": "1.0.0",
            "dependencies": { "vuln-pkg": "^1.0.0" },
            "scripts": { "security:audit": script }
        })
        .to_string(),
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "vuln-pkg").await;
    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-high-run",
        "vuln-pkg",
        "High severity fixture",
        "9.1",
    )]])
    .await;
    let osv_url = format!("{}/v1/querybatch", mock.url());

    let output = lpm(&project)
        .env("LPM_OSV_URL", osv_url)
        .args(["run", "security:audit"])
        .output()
        .expect("run audit package script");

    assert_eq!(output.status.code(), Some(1));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("GHSA-high-run"));
    assert!(!combined.contains("security:audit · success"));
}

/// `--fail-on=behavior` only triggers on critical/high BEHAVIORAL flags
/// (eval, child_process, obfuscation, etc.). An OSV vuln alone — with
/// no behavioral findings — must not fire this policy.
#[tokio::test]
async fn audit_fail_on_behavior_does_not_trigger_on_vuln_alone() {
    let project = TempProject::empty(
        r#"{"name":"behavior-policy","version":"1.0.0","dependencies":{"clean-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "clean-pkg").await;

    // OSV returns a HIGH vuln — but the package itself has no
    // behavioral flags (the test tarball is minimal `module.exports = {}`).
    // `--fail-on=behavior` must scope to behavioral signals only and
    // therefore exit 0 here.
    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-only-osv",
        "clean-pkg",
        "Vuln",
        "7.5",
    )]])
    .await;

    let out = run_audit(&project, &mock, &["--fail-on=behavior"]);
    assert!(
        out.status.success(),
        "--fail-on=behavior must NOT fire on OSV-only findings; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

// ─── Fail-on policies × behavior-tag triggers ──────────────────────────
//
// The earlier cases pin OSV-side policy gating. These cases pin the
// BEHAVIORAL side: a package whose source contains `eval()` (high) or
// obfuscated patterns (critical) must drive the policy switch the same
// way an OSV vuln drives the vuln side. Behavioral findings come from
// the client-side scanner in `lpm-security::behavioral`; node_modules
// is seeded directly so no install / registry-batch round-trip is
// involved.

/// Seed a node_modules package with eval() in its source — triggers
/// the high-severity behavior bucket.
fn seed_eval_package(project: &TempProject, name: &str) {
    seed_node_modules_package(
        project,
        name,
        &[(
            "index.js",
            "module.exports = function (src) { return eval(src) }\n",
        )],
    );
}

#[test]
fn audit_fix_in_a_project_another_package_manager_installed_is_an_audit_error() {
    let manifest = r#"{"name":"npm-host","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#;
    let project = TempProject::empty(manifest);
    project.write_file("package-lock.json", r#"{"name":"npm-host","lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"1.0.0"}},"node_modules/left-pad":{"version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"}}}"#);

    let output = lpm(&project)
        .args(["--json", "audit", "fix"])
        .output()
        .expect("failed to run lpm --json audit fix");

    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["error_code"], "audit");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|error| error.contains("LPM-managed projects only")),
        "{json}"
    );
    assert_eq!(project.read_file("package.json"), manifest);
}

/// Runs `lpm --json audit` in `project`, expects it to fail with the
/// `audit` code, and returns the error's message after checking that it
/// starts with the path of `lockfile`, the file the parser refused.
fn audit_error_naming_the_lockfile(project: &TempProject, lockfile: &str) -> String {
    let output = lpm(project)
        .args(["--json", "audit"])
        .output()
        .expect("failed to run lpm --json audit");

    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "audit must print one JSON document: {error}\nstdout: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(json["error_code"], "audit", "{json}");
    let error = json["error"].as_str().unwrap_or_default().to_owned();
    let path = project.path().join(lockfile);
    let canonical = std::fs::canonicalize(&path)
        .expect("the lockfile exists")
        .display()
        .to_string();
    let spellings = [
        path.display().to_string(),
        canonical.trim_start_matches(r"\\?\").to_owned(),
        canonical,
    ];
    assert!(
        spellings
            .iter()
            .any(|spelling| error.contains(&format!("{spelling}: "))),
        "the error must name the project's {lockfile}: {json}"
    );
    error
}

#[test]
fn audit_of_an_unsupported_pnpm_lockfile_is_an_audit_error_naming_the_lockfile() {
    let project = TempProject::empty(r#"{"name":"pnpm-host","version":"1.0.0"}"#);
    project.write_file("pnpm-lock.yaml", "lockfileVersion: '4.0'\n");

    let error = audit_error_naming_the_lockfile(&project, "pnpm-lock.yaml");

    assert!(
        error.contains("pnpm lockfile version 4"),
        "the parser's reason must survive: {error}"
    );
}

#[test]
fn audit_of_a_yarn_lockfile_with_a_malformed_specifier_is_an_audit_error_naming_the_lockfile() {
    let project = TempProject::empty(r#"{"name":"yarn-host","version":"1.0.0"}"#);
    project.write_file(
        "yarn.lock",
        "# yarn lockfile v1\n\n\nnotapackage:\n  version \"1.0.0\"\n",
    );

    let error = audit_error_naming_the_lockfile(&project, "yarn.lock");

    assert!(
        error.ends_with("yarn.lock: invalid specifier: notapackage")
            && !error.contains("yarn.lock: yarn.lock"),
        "the parser's reason must survive once, after the path: {error}"
    );
}

#[test]
fn audit_and_audit_fix_report_an_unreadable_lpm_lock_as_a_lockfile_error() {
    for args in [["--json", "audit"].as_slice(), &["--json", "audit", "fix"]] {
        let project = TempProject::empty(r#"{"name":"broken-lock","version":"1.0.0"}"#);
        project.write_file("lpm.lock", "this is = not [ a lockfile\n");

        let output = lpm(&project)
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("failed to run lpm {args:?}: {error}"));

        assert_eq!(output.status.code(), Some(1), "lpm {args:?}");
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "lpm {args:?} must print one JSON document: {error}\nstdout: {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            });
        assert_eq!(json["error_code"], "lockfile", "lpm {args:?}: {json}");
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|error| error.contains("retained lpm.lock view")),
            "lpm {args:?} reads the retained view and must say so: {json}"
        );
    }
}

#[tokio::test]
async fn audit_counts_a_native_build_a_frozen_install_left_out_of_a_version_13_lockfile_as_not_installed()
 {
    let (project, mock) = project_frozen_installed_from_a_version_13_lockfile_missing_libc().await;
    mock.with_osv_querybatch(vec![vec![], vec![]]).await;

    let output = run_audit_json(&project, &mock, &[]);

    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "audit --json must emit JSON ({error}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(output.status.success(), "{json:#}");
    assert_eq!(json["behavioral_coverage"]["complete"], true, "{json:#}");
    assert_eq!(
        json["behavioral_coverage"]["not_installed_packages"], 1,
        "{json:#}"
    );
}

#[tokio::test]
async fn audit_missing_package_sources_report_incomplete_coverage() {
    let project = TempProject::empty(
        r#"{"name":"coverage-host","version":"1.0.0","dependencies":{"missing":"1.0.0"}}"#,
    );
    project.write_file("package-lock.json", r#"{"name":"coverage-host","lockfileVersion":3,"packages":{"":{"dependencies":{"missing":"1.0.0"}},"node_modules/missing":{"version":"1.0.0","resolved":"https://registry.npmjs.org/missing/-/missing-1.0.0.tgz"}}}"#);
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let output = run_audit_json(&project, &mock, &["--fail-on=all"]);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{json}");
    assert_eq!(json["success"], false);
    assert_eq!(json["behavioral_coverage"]["complete"], false);
    assert_eq!(json["behavioral_coverage"]["unavailable_packages"], 1);
    insta::assert_json_snapshot!("audit_incomplete_source_coverage", json);
    let human = run_audit(&project, &mock, &[]);
    let text = String::from_utf8_lossy(&human.stderr);
    assert!(text.contains("Audit incomplete"), "{text}");
    assert!(!text.contains("No security issues found"));
}

#[tokio::test]
async fn audit_sampled_source_reports_incomplete_coverage_even_without_findings() {
    let project = TempProject::empty(r#"{"name":"coverage-host","version":"1.0.0"}"#);
    let source = format!(
        "/*{}*/\neval(input);\n/*{}*/",
        "x".repeat(2_200_000),
        "x".repeat(2_200_000)
    );
    seed_node_modules_package(&project, "oversized", &[("index.js", &source)]);
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    for policy in ["all", "behavior"] {
        let output = run_audit_json(&project, &mock, &["--fail-on", policy]);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{json}");
        assert_eq!(json["success"], false);
        assert_eq!(json["behavioral_coverage"]["complete"], false);
        assert_eq!(json["behavioral_coverage"]["partial_packages"], 1);
        assert_eq!(
            json["behavioral_coverage"]["packages"][0]["reason"],
            "scan_limit_reached"
        );
        assert!(
            json["behavioral_coverage"]["packages"][0]["oversized_source_files"][0]["size_bytes"]
                .as_u64()
                .unwrap()
                > 4 * 1024 * 1024
        );
    }
    let vuln_only = run_audit_json(&project, &mock, &["--fail-on", "vuln"]);
    let vuln_json: serde_json::Value = serde_json::from_slice(&vuln_only.stdout).unwrap();
    assert!(vuln_only.status.success(), "{vuln_json}");
    assert_eq!(vuln_json["success"], true);
}

#[tokio::test]
async fn audit_unsupported_syntax_cannot_be_hidden_by_severity_filtering() {
    let project = TempProject::empty(r#"{"name":"coverage-host","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "broken",
        &[("index.js", "const broken = `unterminated")],
    );
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    for policy in ["all", "behavior"] {
        let output = run_audit_json(&project, &mock, &["--level=critical", "--fail-on", policy]);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{json}");
        assert_eq!(
            json["behavioral_coverage"]["packages"][0]["reason"],
            "unsupported_source_syntax"
        );
        assert_eq!(json["success"], false);
    }
    let vuln_only = run_audit_json(&project, &mock, &["--level=critical", "--fail-on=vuln"]);
    let vuln_json: serde_json::Value = serde_json::from_slice(&vuln_only.stdout).unwrap();
    assert!(vuln_only.status.success(), "{vuln_json}");
    assert_eq!(vuln_json["success"], true);
}

/// Seed a node_modules package with high-confidence obfuscated source.
fn seed_high_confidence_obfuscated_package(project: &TempProject, name: &str) {
    seed_node_modules_package(project, name, &[("index.js", OBFUSCATED_SOURCE)]);
}

/// Wire `lpm audit` with `LPM_OSV_URL` pointed at a mock returning no
/// vulns, so the test isolates the behavior-tag policy path.
fn run_audit_no_osv(
    project: &TempProject,
    mock: &MockRegistry,
    extra_args: &[&str],
) -> std::process::Output {
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let mut cmd = lpm(project);
    cmd.env("LPM_OSV_URL", &osv_url);
    cmd.arg("audit");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().expect("failed to spawn lpm audit")
}

#[tokio::test]
async fn audit_reports_info_behavioral_metadata_without_failing() {
    let project = TempProject::empty(r#"{"name":"info-host","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "info-pkg",
        &[(
            "index.js",
            "module.exports = process.env.NODE_ENV;\nconst docs = 'https://example.com/docs';\n",
        )],
    );
    project.write_file(
        "node_modules/info-pkg/package.json",
        r#"{"name":"info-pkg","version":"1.0.0","license":"MIT"}"#,
    );
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let output = run_audit_no_osv(&project, &mock, &[]);

    assert!(
        output.status.success(),
        "Info metadata must not fail audit\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("environment-variable access"),
        "{combined}"
    );
    assert!(combined.contains("URL literals"), "{combined}");
}

const OBFUSCATED_SOURCE: &str = "var _0x1a2b=[\"\\x48\",\"\\x65\",\"\\x6c\",\"\\x6c\",\"\\x6f\"];\nfunction _0x3c4d(_0x5e6f) { return _0x1a2b[_0x5e6f]; }\nmodule.exports = _0x3c4d(0x1);\n";

/// Audits a project with one package of `files` under the default fail
/// policy. Returns its report and whether audit failed.
async fn audit_one_seeded_package(files: &[(&str, &str)]) -> (serde_json::Value, bool) {
    let project = TempProject::empty(r#"{"name":"tests-only-host","version":"1.0.0"}"#);
    seed_node_modules_package(&project, "kit", files);
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let output = lpm(&project)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["--json", "audit"])
        .output()
        .expect("failed to spawn lpm audit");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("audit JSON must parse: {error}"));
    (envelope["packages"][0].clone(), !output.status.success())
}

fn finding<'a>(report: &'a serde_json::Value, list: &str, rule_id: &str) -> &'a serde_json::Value {
    report[list]
        .as_array()
        .and_then(|findings| {
            findings
                .iter()
                .find(|finding| finding["rule_id"] == rule_id)
        })
        .unwrap_or_else(|| panic!("no {rule_id} in {list}: {report}"))
}

#[tokio::test]
async fn audit_reports_code_only_a_package_s_tests_contain_as_tests_only_and_passes() {
    let (report, failed) = audit_one_seeded_package(&[
        ("index.js", "module.exports = (a, b) => a + b\n"),
        ("test/fixture.js", OBFUSCATED_SOURCE),
        ("test/run.test.js", "eval(process.argv[2])\n"),
    ])
    .await;

    let obfuscated = finding(&report, "issues", "obfuscated");
    assert_eq!(obfuscated["severity"], "info", "{report}");
    assert_eq!(obfuscated["tests_only"], true, "{report}");
    let eval = finding(&report, "capabilities", "eval");
    assert_eq!(eval["policy_severity"], "info", "{report}");
    assert_eq!(eval["tests_only"], true, "{report}");
    assert!(
        !failed,
        "code only tests contain must not fail audit: {report}"
    );
}

#[tokio::test]
async fn audit_counts_a_test_file_a_lifecycle_script_runs_as_package_code() {
    let (report, failed) = audit_one_seeded_package(&[
        (
            "package.json",
            r#"{"name":"kit","version":"1.0.0","scripts":{"postinstall":"node test/fixture.js"}}"#,
        ),
        ("index.js", "module.exports = (a, b) => a + b\n"),
        ("test/fixture.js", OBFUSCATED_SOURCE),
        ("test/run.test.js", "eval(process.argv[2])\n"),
    ])
    .await;

    let obfuscated = finding(&report, "issues", "obfuscated");
    assert_eq!(obfuscated["severity"], "critical", "{report}");
    assert!(obfuscated.get("tests_only").is_none(), "{report}");
    assert_eq!(finding(&report, "capabilities", "eval")["tests_only"], true);
    assert!(
        failed,
        "obfuscated code a lifecycle script runs must fail audit"
    );
}

/// Whether `--fail-on=behavior` fails an audit of one package of `files`.
async fn fail_on_behavior_fails(files: &[(&str, &str)]) -> bool {
    let project = TempProject::empty(r#"{"name":"eval-host","version":"1.0.0"}"#);
    seed_node_modules_package(&project, "eval-pkg", files);
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    !run_audit_no_osv(&project, &mock, &["--fail-on=behavior"])
        .status
        .success()
}

/// `--fail-on=behavior` fires on a high-severity capability such as
/// `eval()` in the code a package runs, and on nothing else this package
/// has: the same package without it passes, and so does `eval()` only a test
/// file contains.
#[tokio::test]
async fn audit_fail_on_behavior_triggers_on_local_eval_finding() {
    assert!(
        fail_on_behavior_fails(&[(
            "index.js",
            "module.exports = function (src) { return eval(src) }\n"
        )])
        .await,
        "--fail-on=behavior must fire when the package runs eval()"
    );
    assert!(
        !fail_on_behavior_fails(&[(
            "index.js",
            "module.exports = function (src) { return src }\n"
        )])
        .await,
        "without eval() the package has nothing --fail-on=behavior fails on"
    );
    assert!(
        !fail_on_behavior_fails(&[
            (
                "index.js",
                "module.exports = function (src) { return src }\n"
            ),
            ("test/run.test.js", "eval(process.argv[2])\n"),
        ])
        .await,
        "eval() only a test file contains must not fail --fail-on=behavior"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn audit_json_keeps_same_coordinate_instances_and_source_paths_separate() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{"name":"audit-instance-host","version":"1.0.0","dependencies":{"source-a":"1.0.0","source-b":"1.0.0"}}"#,
    );
    let source_a = "registry+https://lpm.dev";
    let source_b = source_a;
    let package_name = "@lpm.dev/test.duplicate";
    let integrity = compute_integrity(b"shared-source");
    let id_a =
        lpm_common::PackageInstanceId::derive(package_name, "1.0.0", source_a, "root/source-a");
    let id_b =
        lpm_common::PackageInstanceId::derive(package_name, "1.0.0", source_b, "root/source-b");
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    for (instance_id, source) in [(id_a, source_a), (id_b, source_b)] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: package_name.to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            integrity: Some(integrity.clone()),
            ..Default::default()
        });
    }
    lockfile.root_resolutions = BTreeMap::from([
        (
            "source-a".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(id_a),
                package: package_name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source_a.to_string()),
            },
        ),
        (
            "source-b".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(id_b),
                package: package_name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source_b.to_string()),
            },
        ),
    ]);
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: BTreeMap::from([
                ("source-a".to_string(), "1.0.0".to_string()),
                ("source-b".to_string(), "1.0.0".to_string()),
            ]),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();

    let package_a = seed_v2_audit_link(
        &project,
        package_name,
        "aaaaaaaaaaaaaaaa",
        &integrity,
        "module.exports = () => eval('source-a')\n",
    );
    let package_b = seed_v2_audit_link(
        &project,
        package_name,
        "bbbbbbbbbbbbbbbb",
        &integrity,
        "require('child_process').exec('echo source-b')\n",
    );
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    symlink(&package_a, project.path().join("node_modules/source-a")).unwrap();
    symlink(&package_b, project.path().join("node_modules/source-b")).unwrap();
    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    let index = lpm_store::V2BaselineIndex::for_project(project.path(), &root);
    let digest_a = index
        .graph_digest_for_package_dir(&project.path().join("node_modules/source-a"))
        .unwrap();
    let digest_b = index
        .graph_digest_for_package_dir(&project.path().join("node_modules/source-b"))
        .unwrap();
    assert_ne!(digest_a, digest_b);
    assert_eq!(
        index.lookup_by_graph_digest(digest_a).unwrap().package_dir,
        package_a
    );
    assert_eq!(
        index.lookup_by_graph_digest(digest_b).unwrap().package_dir,
        package_b
    );

    let mock = MockRegistry::start().await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": package_name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": package_name,
                "version": "1.0.0",
                "_qualityScore": 10,
                "dependencies": {},
            }
        }
    })])
    .await;
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["--json", "audit"])
        .output()
        .unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "audit JSON must parse: {error}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
        });
    let mut packages = report["packages"].as_array().unwrap().clone();
    packages.sort_by(|left, right| {
        left["instance_id"]
            .as_str()
            .cmp(&right["instance_id"].as_str())
    });

    assert_eq!(packages.len(), 2, "{report}");
    let expected_ids = [id_a.to_string(), id_b.to_string()];
    let expected_paths = [
        package_a.to_string_lossy().into_owned(),
        package_b.to_string_lossy().into_owned(),
    ];
    for package in &packages {
        assert!(
            expected_ids.contains(&package["instance_id"].as_str().unwrap().to_string()),
            "{package}",
        );
        assert!(
            expected_paths.contains(&package["path"].as_str().unwrap().to_string()),
            "{package}",
        );
    }
    assert!(
        packages
            .iter()
            .all(|package| package["issues"].to_string().contains("low quality score")),
        "{report}",
    );
    let capability_sets = packages
        .iter()
        .map(|package| package["capabilities"].to_string())
        .collect::<Vec<_>>();
    assert!(
        capability_sets
            .iter()
            .any(|capabilities| capabilities.contains("eval()")),
        "{report}",
    );
    assert!(
        capability_sets
            .iter()
            .any(|issues| issues.contains("child processes")),
        "{report}",
    );
}

#[tokio::test]
async fn audit_json_merges_registry_and_local_findings_for_each_foreign_instance() {
    let project = TempProject::empty(
        r#"{"name":"foreign-instance-host","version":"1.0.0","dependencies":{"parent-a":"1.0.0","parent-b":"1.0.0"}}"#,
    );
    let package_name = "@lpm.dev/test.duplicate";
    let path_a = "node_modules/parent-a/node_modules/@lpm.dev/test.duplicate";
    let path_b = "node_modules/parent-b/node_modules/@lpm.dev/test.duplicate";
    project.write_file(
        "package-lock.json",
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "foreign-instance-host",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "foreign-instance-host",
                    "version": "1.0.0",
                    "dependencies": { "parent-a": "1.0.0", "parent-b": "1.0.0" }
                },
                "node_modules/parent-a": {
                    "name": "parent-a",
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/parent-a/-/parent-a-1.0.0.tgz",
                    "dependencies": { package_name: "1.0.0" }
                },
                "node_modules/parent-b": {
                    "name": "parent-b",
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/parent-b/-/parent-b-1.0.0.tgz",
                    "dependencies": { package_name: "1.0.0" }
                },
                path_a: {
                    "name": package_name,
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/@lpm.dev/test.duplicate/-/test.duplicate-1.0.0.tgz"
                },
                path_b: {
                    "name": package_name,
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/@lpm.dev/test.duplicate/-/test.duplicate-1.0.0.tgz"
                }
            }
        }))
        .unwrap(),
    );
    project.write_file(
        &format!("{path_a}/package.json"),
        &format!(r#"{{"name":"{package_name}","version":"1.0.0"}}"#),
    );
    project.write_file(
        &format!("{path_a}/index.js"),
        "module.exports = () => eval('source-a')\n",
    );
    project.write_file(
        &format!("{path_b}/package.json"),
        &format!(r#"{{"name":"{package_name}","version":"1.0.0"}}"#),
    );
    project.write_file(
        &format!("{path_b}/index.js"),
        "require('child_process').exec('echo source-b')\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": package_name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": package_name,
                "version": "1.0.0",
                "_qualityScore": 10,
                "dependencies": {}
            }
        }
    })])
    .await;

    let output = run_audit_json_v2(&project, &mock);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "audit JSON must parse: {error}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
        });
    let packages = report["packages"].as_array().unwrap();

    assert_eq!(packages.len(), 2, "{report}");
    for expected_path in [path_a, path_b] {
        let package = packages
            .iter()
            .find(|package| package["path"] == expected_path)
            .unwrap_or_else(|| panic!("missing {expected_path}: {report}"));
        assert!(
            package["issues"].to_string().contains("low quality score"),
            "{package}"
        );
    }
    let capability_sets = packages
        .iter()
        .map(|package| package["capabilities"].to_string())
        .collect::<Vec<_>>();
    assert!(
        capability_sets
            .iter()
            .any(|issues| issues.contains("eval()")),
        "{report}"
    );
    assert!(
        capability_sets
            .iter()
            .any(|issues| issues.contains("child processes")),
        "{report}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn audit_does_not_fall_back_to_an_ambiguous_store_entry_for_an_exact_instance() {
    let project = TempProject::empty(
        r#"{"name":"missing-links-host","version":"1.0.0","dependencies":{"source-a":"1.0.0","source-b":"1.0.0"}}"#,
    );
    let package_name = "duplicate-source";
    let integrity = compute_integrity(b"shared-source");
    write_duplicate_instance_lpm_lockfile(&project, package_name, &integrity, &integrity);
    seed_v2_audit_link(
        &project,
        package_name,
        "aaaaaaaaaaaaaaaa",
        &integrity,
        "module.exports = () => eval('source-a')\n",
    );
    seed_v2_audit_link(
        &project,
        package_name,
        "bbbbbbbbbbbbbbbb",
        &integrity,
        "require('child_process').exec('echo source-b')\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let output = run_audit_json_v2(&project, &mock);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    assert_eq!(report["packages"], serde_json::json!([]), "{report}");
}

#[cfg(unix)]
#[tokio::test]
async fn audit_rejects_project_links_wired_to_the_wrong_locked_integrity() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(
        r#"{"name":"swapped-links-host","version":"1.0.0","dependencies":{"source-a":"1.0.0","source-b":"1.0.0"}}"#,
    );
    let package_name = "duplicate-source";
    let integrity_a = compute_integrity(b"source-a");
    let integrity_b = compute_integrity(b"source-b");
    let [id_a, id_b] =
        write_duplicate_instance_lpm_lockfile(&project, package_name, &integrity_a, &integrity_b);
    let package_a = seed_v2_audit_link(
        &project,
        package_name,
        "aaaaaaaaaaaaaaaa",
        &integrity_a,
        "module.exports = () => eval('source-a')\n",
    );
    let package_b = seed_v2_audit_link(
        &project,
        package_name,
        "bbbbbbbbbbbbbbbb",
        &integrity_b,
        "require('child_process').exec('echo source-b')\n",
    );
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    symlink(&package_b, project.path().join("node_modules/source-a")).unwrap();
    symlink(&package_a, project.path().join("node_modules/source-b")).unwrap();

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let output = run_audit_json_v2(&project, &mock);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2, "{report}");
    let package_a_report = packages
        .iter()
        .find(|package| package["instance_id"] == id_a.to_string())
        .unwrap();
    let package_b_report = packages
        .iter()
        .find(|package| package["instance_id"] == id_b.to_string())
        .unwrap();
    assert_eq!(
        package_a_report["path"],
        package_a.to_string_lossy().as_ref()
    );
    assert_eq!(
        package_b_report["path"],
        package_b.to_string_lossy().as_ref()
    );
    assert!(
        package_a_report["capabilities"]
            .to_string()
            .contains("eval()")
    );
    assert!(
        package_b_report["capabilities"]
            .to_string()
            .contains("child processes")
    );
}

#[tokio::test]
async fn audit_scans_v1_materialized_bytes_for_a_patched_package() {
    use sha2::Digest as _;

    let project = TempProject::empty(
        r#"{"name":"patched-host","version":"1.0.0","dependencies":{"patched-pkg":"1.0.0"}}"#,
    );
    let package = "patched-pkg";
    let version = "1.0.0";
    let patch_bytes = b"fixture patch bytes";
    let patch_digest = format!("sha256-{}", hex::encode(sha2::Sha256::digest(patch_bytes)));
    project.write_file(
        "patches/patched-pkg.patch",
        std::str::from_utf8(patch_bytes).unwrap(),
    );

    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: package.to_string(),
        version: version.to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        integrity: Some(VALID_TEST_INTEGRITY.to_string()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[(package, package, version)]);
    let patch = lpm_lockfile::LockfilePatch {
        path: "patches/patched-pkg.patch".to_string(),
        sha256: patch_digest,
        original_integrity: Some(VALID_TEST_INTEGRITY.to_string()),
        applied: Default::default(),
    };
    lockfile
        .patches
        .insert(format!("{package}@{version}"), patch.clone());
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                package.to_string(),
                version.to_string(),
            )]),
            patches: std::collections::BTreeMap::from([(format!("{package}@{version}"), patch)]),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();

    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    let pristine = lpm_store::PackageStore::from_root(&root).package_dir(package, version);
    std::fs::create_dir_all(&pristine).unwrap();
    std::fs::write(
        pristine.join("package.json"),
        r#"{"name":"patched-pkg","version":"1.0.0","license":"MIT"}"#,
    )
    .unwrap();
    std::fs::write(pristine.join("index.js"), "module.exports = 1\n").unwrap();
    std::fs::write(pristine.join(".integrity"), VALID_TEST_INTEGRITY).unwrap();
    seed_node_modules_package(
        &project,
        package,
        &[("index.js", "module.exports = () => eval('patched')\n")],
    );

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v1")
        .env("LPM_OSV_URL", osv_url)
        .args(["audit", "--fail-on=behavior"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "patched eval must fail behavioral policy\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn audit_scans_nested_v1_materialized_bytes_for_a_patched_version_conflict() {
    use sha2::Digest as _;

    let project = TempProject::empty(
        r#"{"name":"patched-conflict-host","version":"1.0.0","dependencies":{"parent-pkg":"1.0.0","shared-pkg":"2.0.0"}}"#,
    );
    let patch_bytes = b"nested fixture patch bytes";
    let patch_digest = format!("sha256-{}", hex::encode(sha2::Sha256::digest(patch_bytes)));
    project.write_file(
        "patches/shared-pkg.patch",
        std::str::from_utf8(patch_bytes).unwrap(),
    );

    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    for (name, version, dependencies) in [
        ("parent-pkg", "1.0.0", vec!["shared-pkg@1.0.0".to_string()]),
        ("shared-pkg", "1.0.0", Vec::new()),
        ("shared-pkg", "2.0.0", Vec::new()),
    ] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: name.to_string(),
            version: version.to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(VALID_TEST_INTEGRITY.to_string()),
            dependencies,
            ..Default::default()
        });
    }
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[
            ("parent-pkg", "parent-pkg", "1.0.0"),
            ("shared-pkg", "shared-pkg", "2.0.0"),
        ],
    );
    let patch = lpm_lockfile::LockfilePatch {
        path: "patches/shared-pkg.patch".to_string(),
        sha256: patch_digest,
        original_integrity: Some(VALID_TEST_INTEGRITY.to_string()),
        applied: Default::default(),
    };
    lockfile
        .patches
        .insert("shared-pkg@1.0.0".to_string(), patch.clone());
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([
                ("parent-pkg".to_string(), "1.0.0".to_string()),
                ("shared-pkg".to_string(), "2.0.0".to_string()),
            ]),
            patches: std::collections::BTreeMap::from([("shared-pkg@1.0.0".to_string(), patch)]),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();

    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    let store = lpm_store::PackageStore::from_root(&root);
    for (name, version) in [
        ("parent-pkg", "1.0.0"),
        ("shared-pkg", "1.0.0"),
        ("shared-pkg", "2.0.0"),
    ] {
        let pristine = store.package_dir(name, version);
        std::fs::create_dir_all(&pristine).unwrap();
        std::fs::write(
            pristine.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}","license":"MIT"}}"#),
        )
        .unwrap();
        std::fs::write(pristine.join("index.js"), "module.exports = 1\n").unwrap();
        std::fs::write(pristine.join(".integrity"), VALID_TEST_INTEGRITY).unwrap();
    }

    seed_node_modules_package(
        &project,
        "parent-pkg",
        &[("index.js", "module.exports = require('shared-pkg')\n")],
    );
    project.write_file(
        "node_modules/shared-pkg/package.json",
        r#"{"name":"shared-pkg","version":"2.0.0","license":"MIT"}"#,
    );
    project.write_file("node_modules/shared-pkg/index.js", "module.exports = 2\n");
    project.write_file(
        "node_modules/parent-pkg/node_modules/shared-pkg/package.json",
        r#"{"name":"shared-pkg","version":"1.0.0","license":"MIT"}"#,
    );
    project.write_file(
        "node_modules/parent-pkg/node_modules/shared-pkg/index.js",
        "module.exports = () => eval('nested-patched')\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![], vec![], vec![]]).await;
    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v1")
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["audit", "--fail-on=behavior"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "nested patched eval must fail behavioral policy\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `--fail-on=behavior` must also fire on CRITICAL behavioral findings
/// (obfuscation or protestware). Critical and
/// high go through different branches of `should_fail`; this case
/// pins the critical branch.
#[tokio::test]
async fn audit_fail_on_behavior_triggers_on_local_high_confidence_obfuscation() {
    let project = TempProject::empty(r#"{"name":"obfu-host","version":"1.0.0"}"#);
    seed_high_confidence_obfuscated_package(&project, "obfu-pkg");

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit_no_osv(&project, &mock, &["--fail-on=behavior"]);
    assert!(
        !out.status.success(),
        "--fail-on=behavior must fire on high-confidence obfuscation; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn audit_human_output_shows_local_critical_finding_for_lpm_package() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/test.local-critical";
    let tarball = make_tarball_with_files(
        package,
        "1.0.0",
        &[(
            "index.js",
            b"if (Intl.DateTimeFormat().resolvedOptions().timeZone === 'QA/Blocked') process.exit(1);\n",
        )],
    );
    let metadata = serde_json::json!({
        "name": package,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "dist": {
                    "tarball": format!(
                        "{}{}",
                        mock.url(),
                        MockRegistry::tarball_path(package, "1.0.0")
                    ),
                    "integrity": compute_integrity(&tarball)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(package, metadata, &[("1.0.0", tarball)])
        .await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"local-critical-host","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to install local Critical fixture");
    assert!(
        install.status.success(),
        "fixture install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let output = run_audit(&project, &mock, &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "Critical audit must exit non-zero"
    );
    assert!(
        stderr.contains("CRITICAL") && stderr.contains("protestware") && stderr.contains(package),
        "local LPM Critical finding must be visible in human output: {stderr}"
    );
}

/// Default policy (no `--fail-on` flag) is `FailPolicy::All` but with a
/// documented backward-compat carve-out: HIGH behavioral findings only
/// trigger failure when `--fail-on` is EXPLICITLY specified. This pins
/// that carve-out — a project with eval() but no `--fail-on` arg must
/// still exit 0.
///
/// See audit/mod.rs::should_fail (`FailPolicy::All` arm, `fail_on.is_some()`
/// branch) for the contract.
#[tokio::test]
async fn audit_default_policy_does_not_trigger_on_high_behavior_alone() {
    let project = TempProject::empty(r#"{"name":"eval-default","version":"1.0.0"}"#);
    seed_eval_package(&project, "eval-pkg");

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit_no_osv(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "default (no --fail-on) policy must NOT fire on high-behavior alone (backward compat); \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Explicit `--fail-on=all` flips the backward-compat carve-out off —
/// HIGH behavioral findings now count as failure triggers. Pairs with
/// the test above to fence the documented difference between
/// "default-all" and "explicit-all".
#[tokio::test]
async fn audit_fail_on_all_explicit_triggers_on_high_behavior() {
    let project = TempProject::empty(r#"{"name":"eval-all","version":"1.0.0"}"#);
    seed_eval_package(&project, "eval-pkg");

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit_no_osv(&project, &mock, &["--fail-on=all"]);
    assert!(
        !out.status.success(),
        "--fail-on=all (explicit) must fire on high-behavior findings; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// `--fail-on=vuln` is the inverse-of-behavior policy: behavioral
/// findings alone must NOT trigger exit non-zero. Pins the negative
/// case for the `Vuln` arm of `FailPolicy`.
#[tokio::test]
async fn audit_fail_on_vuln_does_not_trigger_on_behavior_alone() {
    let project = TempProject::empty(r#"{"name":"vuln-policy-behavior","version":"1.0.0"}"#);
    seed_eval_package(&project, "eval-pkg");

    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit_no_osv(&project, &mock, &["--fail-on=vuln"]);
    assert!(
        out.status.success(),
        "--fail-on=vuln must NOT fire on behavioral findings alone; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn audit_private_package_without_license_does_not_emit_no_license_flag() {
    let project = TempProject::empty(
        r#"{"name":"private-audit","version":"1.0.0","dependencies":{"private-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one_private_no_license(&project, &mock, "private-pkg").await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let out = run_audit(&project, &mock, &["--json"]);
    assert!(
        out.status.success(),
        "private package without a license should not fail audit by itself; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("audit --json stdout must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["counts"]["moderate"], serde_json::json!(0));
    assert!(
        envelope["packages"]
            .as_array()
            .expect("packages array")
            .iter()
            .flat_map(|package| { package["issues"].as_array().expect("package issues").iter() })
            .all(|issue| issue["message"] != "no license")
    );
}

// ─── JSON contract ──────────────────────────────────────────────────────

/// `audit --json` envelope shape is locked via insta. Catches silent
/// breaks of the dashboard / CI integrations that consume this output.
///
/// Captured fields: `success`, `manager`, `scanned`, `vulnerabilities[]`
/// (with `package`, `version`, `id`, `summary`, `severity`), `counts`,
/// `packages[]`. Exact instance IDs and materialized paths are redacted.
#[tokio::test]
async fn audit_json_envelope_with_one_vuln_matches_snapshot() {
    let project = TempProject::empty(
        r#"{"name":"json-audit","version":"1.0.0","dependencies":{"snap-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "snap-pkg").await;

    mock.with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
        "GHSA-snap-1234",
        "snap-pkg",
        "Snapshot fixture vuln",
        "7.5",
    )]])
    .await;

    let osv_url = format!("{}/v1/querybatch", mock.url());
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--json"])
        .output()
        .expect("failed to spawn lpm audit --json");

    // `audit` exits non-zero on findings under default policy. The JSON
    // envelope is still emitted on stdout — verify by parsing.
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("audit --json stdout must be valid JSON: {e}\n---\n{stdout}"));

    insta::assert_json_snapshot!("audit_json_envelope_one_vuln", envelope, {
        ".packages[].instance_id" => "[INSTANCE_ID]",
        ".packages[].path" => "[PACKAGE_PATH]",
    });
}

// ─── `audit --secrets` (hardcoded-secret scanner) ────────────────────
//
// `audit --secrets` walks `node_modules/` and scans each package for
// API keys, tokens, etc. The pattern list lives in
// `crates/lpm-security/src/behavioral/secrets.rs`; tests below use a
// handful of well-known recognizable shapes (Stripe live `sk_live_…`,
// AWS access key `AKIA…`). No mock registry needed — secrets are
// scanned locally from `node_modules/`.

fn seed_node_modules_package(project: &TempProject, name: &str, files: &[(&str, &str)]) {
    project.write_file(
        &format!("node_modules/{name}/package.json"),
        &format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
    );
    for (file, content) in files {
        project.write_file(&format!("node_modules/{name}/{file}"), content);
    }
}

#[test]
fn audit_secrets_on_clean_node_modules_reports_no_findings_and_exits_zero() {
    let project = TempProject::empty(r#"{"name":"clean","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "clean-pkg",
        &[("index.js", "module.exports = function () { return 42 }\n")],
    );

    let out = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");

    assert!(
        out.status.success(),
        "no findings → exit 0, got: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.trim().is_empty()
            && stderr.contains("Scanned")
            && stderr.contains("✓ no hardcoded secrets found"),
        "human output must indicate the scan ran cleanly, got:\nstdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('◇'),
        "audit secrets must not use cliclack spinner glyphs, got:\n{stderr}",
    );
}

#[test]
fn audit_secrets_detects_stripe_live_key_in_node_modules() {
    let project = TempProject::empty(r#"{"name":"secrets","version":"1.0.0"}"#);
    // Synthetic Stripe live-key shape — built from non-adjacent pieces
    // so this source file doesn't trip GitHub Secret Scanning's
    // Stripe-partner regex on push. The runtime fixture on disk still
    // matches `sk_live_` + 20+ alphanumerics, which is what the
    // detector under test needs to find. Don't inline the literal
    // again — push protection will reject the commit on a fresh push.
    let stripe_key_fixture = format!(
        "sk_{kind}_{hex}",
        kind = "live",
        hex = "0123456789abcdef0123456789ABCDEF",
    );
    let config_js =
        format!("const STRIPE_KEY = '{stripe_key_fixture}';\nmodule.exports = STRIPE_KEY;\n");
    seed_node_modules_package(&project, "leaky-pkg", &[("config.js", config_js.as_str())]);

    let out = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");

    assert!(
        !out.status.success(),
        "default audit --secrets policy must exit non-zero when secrets are found\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.trim().is_empty(),
        "human audit secrets output must stay on stderr; stdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        stderr.contains("leaky-pkg"),
        "human output must list the offending package, got:\n{stderr}",
    );
    assert!(
        stderr.contains("Stripe live")
            || stderr.contains("stripe_live_secret")
            || stderr.contains("critical"),
        "human output must mention the detected pattern, got:\n{stderr}",
    );
}

#[cfg(unix)]
#[test]
fn audit_secrets_scans_symlinked_package_content() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(r#"{"name":"symlinked-secrets","version":"1.0.0"}"#);
    let package_dir = project
        .path()
        .join("node_modules/.pnpm/linked@1.0.0/node_modules/linked");
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        r#"{"name":"linked","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        package_dir.join("config.js"),
        "const AWS = 'AKIAIOSFODNN7EXAMPLE';\n",
    )
    .unwrap();
    symlink(&package_dir, project.path().join("node_modules/linked")).unwrap();

    let output = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));

    assert!(
        !output.status.success() && stderr.contains("linked"),
        "symlinked installed packages must be scanned\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
}

#[cfg(unix)]
#[test]
fn audit_secrets_rejects_package_links_outside_approved_roots() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(r#"{"name":"external-secrets","version":"1.0.0"}"#);
    let external = tempfile::tempdir().unwrap();
    std::fs::write(
        external.path().join("package.json"),
        r#"{"name":"external","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        external.path().join("config.js"),
        "const AWS = 'AKIAIOSFODNN7EXAMPLE';\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    symlink(
        external.path(),
        project.path().join("node_modules/external"),
    )
    .unwrap();

    let output = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));

    assert!(
        !output.status.success() && stderr.contains("outside approved package roots"),
        "external package links must fail closed\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
}

#[cfg(unix)]
#[test]
fn audit_secrets_fails_closed_when_an_installed_package_cannot_be_resolved() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(r#"{"name":"unresolvable-secrets","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    symlink("loop", project.path().join("node_modules/loop")).unwrap();

    let output = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));

    assert!(
        !output.status.success() && stderr.contains("failed to resolve installed package path"),
        "unresolvable installed package paths must fail closed\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
}

#[test]
fn audit_secrets_scans_nested_transitive_package_content() {
    let project = TempProject::empty(r#"{"name":"nested-secrets","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "parent",
        &[("index.js", "module.exports = {};\n")],
    );
    seed_node_modules_package(
        &project,
        "parent/node_modules/child",
        &[("config.js", "const AWS = 'AKIAIOSFODNN7EXAMPLE';\n")],
    );

    let output = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));

    assert!(
        !output.status.success() && stderr.contains("child"),
        "nested installed packages must be scanned\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
}

#[test]
fn audit_secrets_json_envelope_carries_findings_array() {
    let project = TempProject::empty(r#"{"name":"secrets-json","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "leaky-pkg",
        &[(
            "index.js",
            // AWS access key ID pattern: `AKIA` + 16 uppercase alphanumerics.
            "const AWS = { accessKey: 'AKIAIOSFODNN7EXAMPLE' };\nmodule.exports = AWS;\n",
        )],
    );

    let out = lpm(&project)
        .args(["--json", "audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets --json");
    assert!(
        !out.status.success(),
        "default audit --secrets --json policy must exit non-zero when findings exist"
    );

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("audit --secrets --json must be valid JSON: {e}\n---\n{stdout}")
    });

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert!(
        envelope["packagesScanned"].as_u64().is_some(),
        "envelope must carry packagesScanned: {envelope}"
    );
    assert_eq!(
        envelope["packagesWithSecrets"],
        serde_json::json!(1),
        "exactly one package must be flagged: {envelope}"
    );

    let findings = envelope["findings"]
        .as_array()
        .expect("findings must be an array");
    assert_eq!(
        findings.len(),
        1,
        "exactly one finding expected: {envelope}"
    );
    assert_eq!(findings[0]["package"], serde_json::json!("leaky-pkg"));

    let matches = findings[0]["matches"]
        .as_array()
        .expect("matches must be an array");
    assert!(
        !matches.is_empty(),
        "at least one match per flagged package: {envelope}"
    );
    assert!(
        matches[0]["pattern"].is_string(),
        "each match must carry pattern + severity: {envelope}"
    );
}

#[test]
fn audit_secrets_fail_on_vuln_does_not_trigger_on_secret_finding() {
    let project = TempProject::empty(r#"{"name":"secrets-vuln-policy","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "leaky-pkg",
        &[(
            "index.js",
            "const AWS = { accessKey: 'AKIAIOSFODNN7EXAMPLE' };\nmodule.exports = AWS;\n",
        )],
    );

    let out = lpm(&project)
        .args(["audit", "--secrets", "--fail-on=vuln"])
        .output()
        .expect("failed to run lpm audit --secrets --fail-on=vuln");

    assert!(
        out.status.success(),
        "--fail-on=vuln must not trigger on secret findings alone\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn audit_secrets_fail_on_secrets_triggers_on_secret_finding() {
    let project = TempProject::empty(r#"{"name":"secrets-policy","version":"1.0.0"}"#);
    seed_node_modules_package(
        &project,
        "leaky-pkg",
        &[(
            "index.js",
            "const AWS = { accessKey: 'AKIAIOSFODNN7EXAMPLE' };\nmodule.exports = AWS;\n",
        )],
    );

    let out = lpm(&project)
        .args(["audit", "--secrets", "--fail-on=secrets"])
        .output()
        .expect("failed to run lpm audit --secrets --fail-on=secrets");

    assert!(
        !out.status.success(),
        "--fail-on=secrets must trigger on secret findings\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn audit_secrets_without_node_modules_fails_with_helpful_error() {
    let project = TempProject::empty(r#"{"name":"no-nm","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["audit", "--secrets"])
        .output()
        .expect("failed to run lpm audit --secrets");

    assert!(
        !out.status.success(),
        "missing node_modules must exit non-zero",
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("node_modules") || stderr.contains("lpm install"),
        "stderr must guide the user, got:\n{stderr}",
    );
}

#[tokio::test]
async fn audit_counts_optional_packages_install_skipped_on_this_platform_as_not_installed() {
    use support::platform_skipped_optional::{
        PROJECT_MANIFEST, answer_osv_with_no_advisories, mount_platform_skipped_optional_tree,
    };

    let project = TempProject::empty(PROJECT_MANIFEST);
    let mock = MockRegistry::start().await;
    mount_platform_skipped_optional_tree(&mock).await;
    answer_osv_with_no_advisories(&mock).await;

    let install = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run lpm install --audit-after-install");
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&install.stdout).unwrap();
    assert_eq!(
        envelope["audit_summary"]["packages_audited"], 3,
        "the audit after install must complete: {envelope}"
    );

    let output = run_audit_json(&project, &mock, &["--fail-on=all"]);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{json}");
    assert_eq!(json["success"], true, "{json}");
    let coverage = &json["behavioral_coverage"];
    assert_eq!(coverage["complete"], true, "{coverage}");
    assert_eq!(coverage["scanned_packages"], 1, "{coverage}");
    assert_eq!(coverage["unavailable_packages"], 0, "{coverage}");
    assert_eq!(coverage["not_installed_packages"], 2, "{coverage}");
    assert_eq!(coverage["packages"], serde_json::json!([]), "{coverage}");

    let human = run_audit(&project, &mock, &[]);
    let text = strip_ansi(&String::from_utf8_lossy(&human.stderr));
    assert!(human.status.success(), "{text}");
    assert!(!text.contains("Audit incomplete"), "{text}");
    assert!(!text.contains("source audit incomplete"), "{text}");
    assert!(text.contains("2 not installed"), "{text}");
}

#[tokio::test]
async fn audit_treats_an_absent_optional_npm_package_as_not_installed() {
    let project = TempProject::empty(
        r#"{"name":"coverage-host","version":"1.0.0","dependencies":{"present":"1.0.0"}}"#,
    );
    project.write_file(
        "package-lock.json",
        r#"{"name":"coverage-host","lockfileVersion":3,"packages":{"":{"dependencies":{"present":"1.0.0"}},"node_modules/present":{"version":"1.0.0","resolved":"https://registry.npmjs.org/present/-/present-1.0.0.tgz","optionalDependencies":{"absent-native":"1.0.0"}},"node_modules/absent-native":{"version":"1.0.0","resolved":"https://registry.npmjs.org/absent-native/-/absent-native-1.0.0.tgz","optional":true,"os":["aix"]}}}"#,
    );
    seed_node_modules_package(
        &project,
        "present",
        &[("index.js", "module.exports = 1;\n")],
    );
    project.write_file(
        "node_modules/.package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/present":{"version":"1.0.0"}}}"#,
    );
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![], vec![]]).await;

    let output = run_audit_json(&project, &mock, &["--fail-on=all"]);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{json}");
    assert_eq!(json["success"], true, "{json}");
    assert_eq!(json["behavioral_coverage"]["complete"], true, "{json}");
    assert_eq!(
        json["behavioral_coverage"]["not_installed_packages"], 1,
        "{json}"
    );
}

#[tokio::test]
async fn audit_still_reports_an_absent_required_package_beside_an_absent_optional_one() {
    let project = TempProject::empty(
        r#"{"name":"coverage-host","version":"1.0.0","dependencies":{"missing":"1.0.0"}}"#,
    );
    project.write_file(
        "package-lock.json",
        r#"{"name":"coverage-host","lockfileVersion":3,"packages":{"":{"dependencies":{"missing":"1.0.0"}},"node_modules/missing":{"version":"1.0.0","resolved":"https://registry.npmjs.org/missing/-/missing-1.0.0.tgz","optionalDependencies":{"absent-native":"1.0.0"}},"node_modules/absent-native":{"version":"1.0.0","resolved":"https://registry.npmjs.org/absent-native/-/absent-native-1.0.0.tgz","optional":true,"os":["aix"]}}}"#,
    );
    project.write_file(
        "node_modules/.package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/missing":{"version":"1.0.0"}}}"#,
    );
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![], vec![]]).await;

    let output = run_audit_json(&project, &mock, &["--fail-on=all"]);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{json}");
    let coverage = &json["behavioral_coverage"];
    assert_eq!(coverage["complete"], false, "{coverage}");
    assert_eq!(coverage["unavailable_packages"], 1, "{coverage}");
    assert_eq!(coverage["not_installed_packages"], 1, "{coverage}");
    assert_eq!(coverage["packages"][0]["name"], "missing", "{coverage}");
}

/// Run `lpm` against `front` with OSV answered by `mock`.
fn lpm_through_front(
    project: &TempProject,
    mock: &MockRegistry,
    front: &support::tls_front::TlsFront,
    args: &[&str],
) -> std::process::Output {
    lpm_with_registry(project, &front.url)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(args)
        .output()
        .expect("spawn lpm")
}

#[tokio::test]
async fn audit_trusts_the_npmrc_cafile_of_the_lpm_registry_it_reads() {
    let project = TempProject::empty(
        r#"{"name":"cafile-audit","version":"1.0.0","dependencies":{"@lpm.dev/acme.widget":"1.0.0"}}"#,
    );
    project.write_file(
        "package-lock.json",
        r#"{"name":"cafile-audit","lockfileVersion":3,"packages":{"":{"dependencies":{"@lpm.dev/acme.widget":"1.0.0"}},"node_modules/@lpm.dev/acme.widget":{"version":"1.0.0","resolved":"https://lpm.dev/api/registry/@lpm.dev/acme.widget/-/acme.widget-1.0.0.tgz"}}}"#,
    );
    project.write_file(
        "node_modules/@lpm.dev/acme.widget/package.json",
        r#"{"name":"@lpm.dev/acme.widget","version":"1.0.0","license":"MIT"}"#,
    );
    project.write_file(
        "node_modules/@lpm.dev/acme.widget/index.js",
        "module.exports = 1;\n",
    );
    let mock = MockRegistry::start().await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "@lpm.dev/acme.widget",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": { "name": "@lpm.dev/acme.widget", "version": "1.0.0" } }
    })])
    .await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let front = support::tls_front::TlsFront::start(&mock, project.home());
    front.write_user_npmrc(project.home(), "");

    let out = lpm_through_front(&project, &mock, &front, &["--json", "audit"]);
    assert!(
        out.status.success(),
        "audit must reach an LPM registry its .npmrc cafile trusts\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn audit_fix_trusts_the_npmrc_cafile_of_the_registry_it_reads() {
    let project = TempProject::empty(
        r#"{"name":"cafile-audit-fix","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let front = support::tls_front::TlsFront::start(&mock, project.home());
    let tarball = |version: &str| {
        make_tarball_from_pkg_json(
            serde_json::json!({ "name": "vuln-pkg", "version": version, "license": "MIT" }),
            &[],
        )
    };
    front
        .mount_package(
            &mock,
            "vuln-pkg",
            &[("1.0.0", tarball("1.0.0")), ("1.0.1", tarball("1.0.1"))],
        )
        .await;
    front.write_user_npmrc(project.home(), "");
    lpm_with_registry(&project, &front.url)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    front.write_user_npmrc_trusting_everywhere(project.home());
    mock.with_osv_querybatch(vec![vec![osv_fixed_vuln(
        "GHSA-cafile-fix",
        "vuln-pkg",
        "1.0.1",
    )]])
    .await;

    let human = lpm_through_front(&project, &mock, &front, &["audit", "fix", "--dry-run"]);
    assert_eq!(
        support::tls_front::tls_summary_count(&human.stderr),
        1,
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let out = lpm_through_front(
        &project,
        &mock,
        &front,
        &["--json", "audit", "fix", "--dry-run"],
    );
    assert_eq!(support::tls_front::tls_summary_count(&out.stderr), 0);
    assert!(
        out.status.success(),
        "audit fix must reach a registry its .npmrc cafile trusts\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["packages"][0]["to"], "1.0.1", "{envelope:#}");

    let applied = lpm_through_front(&project, &mock, &front, &["audit", "fix"]);
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(
        support::tls_front::tls_summary_count(&applied.stderr),
        1,
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
}

#[tokio::test]
async fn audit_signatures_trusts_the_npmrc_cafile_of_the_registry_it_reads() {
    let project = TempProject::empty(
        r#"{"name":"cafile-signatures","version":"1.0.0","dependencies":{"signed-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let front = support::tls_front::TlsFront::start(&mock, project.home());
    let signer = RegistrySigningFixture::new();
    mock.with_registry_signing_keys(&signer).await;
    let tarball = make_tarball("signed-pkg", "1.0.0");
    let metadata = front.advertise(
        &mock,
        mock.signed_package_metadata("signed-pkg", "1.0.0", &tarball, &signer),
    );
    mock.with_package_metadata("signed-pkg", "1.0.0", &tarball, metadata.clone())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;
    front.write_user_npmrc(project.home(), &format!("registry={}\n", front.url));
    lpm_with_registry(&project, &front.url)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let out = lpm_through_front(&project, &mock, &front, &["audit", "signatures"]);
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "audit signatures must reach a registry its .npmrc cafile trusts\n{stderr}"
    );
    assert!(stderr.contains("1 verified"), "{stderr}");
}

#[tokio::test]
async fn audit_without_registry_reads_does_not_load_npmrc_tls_files() {
    let project = TempProject::empty(
        r#"{"name":"no-registry-audit","version":"1.0.0","dependencies":{"present":"1.0.0"}}"#,
    );
    project.write_file(
        "package-lock.json",
        r#"{"name":"no-registry-audit","lockfileVersion":3,"packages":{"":{"dependencies":{"present":"1.0.0"}},"node_modules/present":{"version":"1.0.0","resolved":"https://registry.npmjs.org/present/-/present-1.0.0.tgz"}}}"#,
    );
    seed_node_modules_package(
        &project,
        "present",
        &[("index.js", "module.exports = 1;\n")],
    );
    std::fs::write(
        project.home().join(".npmrc"),
        format!(
            "cafile={}\n",
            project.home().join("missing-ca.pem").display()
        ),
    )
    .unwrap();
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let output = run_audit_json(&project, &mock, &["--fail-on=vuln"]);
    assert!(
        output.status.success(),
        "an audit that reads no registry must not depend on .npmrc TLS files\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn audit_reading_only_the_lpm_registry_ignores_tls_settings_of_other_registries() {
    let project = TempProject::empty(
        r#"{"name":"lpm-only-audit","version":"1.0.0","dependencies":{"@lpm.dev/acme.widget":"1.0.0"}}"#,
    );
    project.write_file(
        "package-lock.json",
        r#"{"name":"lpm-only-audit","lockfileVersion":3,"packages":{"":{"dependencies":{"@lpm.dev/acme.widget":"1.0.0"}},"node_modules/@lpm.dev/acme.widget":{"version":"1.0.0","resolved":"https://lpm.dev/api/registry/@lpm.dev/acme.widget/-/acme.widget-1.0.0.tgz"}}}"#,
    );
    seed_node_modules_package(
        &project,
        "@lpm.dev/acme.widget",
        &[("index.js", "module.exports = 1;\n")],
    );
    let mock = MockRegistry::start().await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "@lpm.dev/acme.widget",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": { "name": "@lpm.dev/acme.widget", "version": "1.0.0" } }
    })])
    .await;
    mock.with_osv_querybatch(vec![vec![]]).await;
    let front = support::tls_front::TlsFront::start(&mock, project.home());
    let unreadable = project.home().join("missing-npm-ca.pem");
    front.write_user_npmrc(
        project.home(),
        &format!("//registry.npmjs.org/:cafile={}\n", unreadable.display()),
    );

    let output = lpm(&project)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "--registry",
            &front.url,
            "--json",
            "audit",
            "--fail-on=vuln",
        ])
        .output()
        .expect("run lpm audit");
    assert!(
        output.status.success(),
        "an audit that reads only the LPM registry must not load another registry's TLS files\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn audit_signatures_with_nothing_to_verify_does_not_load_registry_tls_settings() {
    let project = TempProject::empty(r#"{"name":"empty-signatures","version":"1.0.0"}"#);
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n",
    );
    std::fs::write(
        project.home().join(".npmrc"),
        format!(
            "//lpm.dev/:cafile={}\n//registry.npmjs.org/:cafile={}\n",
            project.home().join("missing-lpm-ca.pem").display(),
            project.home().join("missing-npm-ca.pem").display()
        ),
    )
    .unwrap();

    let output = lpm(&project)
        .args(["--json", "audit", "signatures"])
        .output()
        .expect("run lpm audit signatures");
    assert!(
        output.status.success(),
        "verifying no packages reads no registry\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn write_unreadable_registry_cafiles(project: &TempProject) {
    std::fs::write(
        project.home().join(".npmrc"),
        format!(
            "//lpm.dev/:cafile={}\n//registry.npmjs.org/:cafile={}\n",
            project.home().join("missing-lpm-ca.pem").display(),
            project.home().join("missing-npm-ca.pem").display()
        ),
    )
    .unwrap();
}

#[test]
fn audit_fix_with_nothing_to_fix_does_not_load_registry_tls_settings() {
    let project = TempProject::empty(r#"{"name":"empty-fix","version":"1.0.0"}"#);
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n",
    );
    write_unreadable_registry_cafiles(&project);

    let output = lpm(&project)
        .args(["--json", "audit", "fix", "--dry-run"])
        .output()
        .expect("run lpm audit fix");
    assert!(
        output.status.success(),
        "fixing nothing reads no registry\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn audit_signatures_that_skips_every_package_does_not_load_registry_tls_settings() {
    let project = TempProject::empty(
        r#"{"name":"lpm-only-signatures","version":"1.0.0","dependencies":{"@lpm.dev/acme.widget":"1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n\n\
         [[packages]]\nname = \"@lpm.dev/acme.widget\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://lpm.dev\"\n",
    );
    write_unreadable_registry_cafiles(&project);

    let output = lpm(&project)
        .args(["--json", "audit", "signatures"])
        .output()
        .expect("run lpm audit signatures");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
    assert!(
        output.status.success(),
        "a first-party LPM package is skipped without a registry request\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(report.to_string().contains("acme.widget"), "{report}");
}

#[tokio::test]
async fn audit_ignores_suppress_by_ghsa_and_cve_alias_enforce_expiry_and_cli_flags_with_json_snapshot()
 {
    let project = TempProject::empty(
        r#"{
            "name": "audit-ignores-app",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "^1.0.0" },
            "lpm": {
                "audit": {
                    "failOnExpiredIgnores": true,
                    "ignore": [
                        {
                            "id": "CVE-2026-4242",
                            "reason": "Mitigated by input cap",
                            "expires": "2099-01-01",
                            "packages": ["snap-pkg@1.0.0"]
                        },
                        {
                            "id": "GHSA-expired-1111",
                            "reason": "Past deadline",
                            "expires": "2020-01-01"
                        },
                        {
                            "id": "GHSA-unused-9999",
                            "reason": "Fixed upstream",
                            "expires": "2099-01-01"
                        }
                    ]
                }
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "snap-pkg").await;

    let mut aliased_vuln = MockRegistry::osv_vuln(
        "GHSA-alias-match",
        "snap-pkg",
        "Moderate issue with CVE alias",
        "5.3",
    );
    aliased_vuln["aliases"] = serde_json::json!(["CVE-2026-4242"]);
    let expired_vuln = MockRegistry::osv_vuln(
        "GHSA-expired-1111",
        "snap-pkg",
        "Expired ignore remains active",
        "7.5",
    );
    mock.with_osv_querybatch(vec![vec![aliased_vuln.clone(), expired_vuln]])
        .await;

    let osv_url = format!("{}/v1/querybatch", mock.url());
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--json"])
        .output()
        .expect("run lpm audit --json");
    assert_eq!(out.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("audit --json valid JSON");
    assert_eq!(envelope["osv_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(envelope["ignored_osv_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(envelope["vulnerabilities"][0]["id"], "GHSA-expired-1111");
    assert_eq!(
        envelope["ignored_vulnerabilities"][0]["id"],
        "GHSA-alias-match"
    );
    assert_eq!(
        envelope["ignored_vulnerabilities"][0]["rule_id"],
        "CVE-2026-4242"
    );
    assert_eq!(envelope["expired_ignores"][0]["id"], "GHSA-expired-1111");
    assert_eq!(envelope["unused_ignores"][0]["id"], "GHSA-unused-9999");
    assert_eq!(
        envelope["ignore_policy_failures"],
        serde_json::json!(["expired_ignores"])
    );

    insta::assert_json_snapshot!("audit_json_envelope_with_ignores", envelope, {
        ".packages[].instance_id" => "[INSTANCE_ID]",
        ".packages[].path" => "[PACKAGE_PATH]",
    });

    // `--no-ignores` disables suppression and reports both vulnerabilities.
    let no_ignores_out = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--json", "--no-ignores"])
        .output()
        .expect("run lpm audit --json --no-ignores");
    assert_eq!(no_ignores_out.status.code(), Some(1));
    let no_ignores_json: serde_json::Value =
        serde_json::from_slice(&no_ignores_out.stdout).expect("valid JSON");
    assert_eq!(
        no_ignores_json["osv_vulnerabilities"], 2,
        "{no_ignores_json:#}"
    );
    assert_eq!(no_ignores_json["ignored_osv_vulnerabilities"], 0);
    assert_eq!(no_ignores_json["ignores_disabled"], true);

    // Keep only the active CVE alias rule and only the moderate aliased vulnerability.
    project.write_file(
        "package.json",
        r#"{
            "name": "audit-ignores-app",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "^1.0.0" },
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "CVE-2026-4242",
                            "reason": "Mitigated by input cap",
                            "expires": "2099-01-01",
                            "packages": ["snap-pkg@1.0.0"]
                        }
                    ]
                }
            }
        }"#,
    );
    let mock_clean = MockRegistry::start().await;
    mock_clean
        .with_osv_querybatch(vec![vec![aliased_vuln]])
        .await;
    let osv_url_clean = format!("{}/v1/querybatch", mock_clean.url());

    // Passes cleanly when all findings are actively ignored.
    let clean_out = lpm_with_registry(&project, &mock_clean.url())
        .env("LPM_OSV_URL", &osv_url_clean)
        .args(["audit", "--json"])
        .output()
        .expect("run clean audit");
    assert!(
        clean_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&clean_out.stdout)
    );

    // Evaluating ignores before `--level critical` keeps the moderate ignore marked as used.
    let level_strict_out = lpm_with_registry(&project, &mock_clean.url())
        .env("LPM_OSV_URL", &osv_url_clean)
        .args(["audit", "--json", "--level", "critical", "--strict-ignores"])
        .output()
        .expect("run audit with --level critical --strict-ignores");
    assert!(
        level_strict_out.status.success(),
        "moderate ignore must not be flagged unused under --level critical: {}",
        String::from_utf8_lossy(&level_strict_out.stdout)
    );

    // `--fail-on-ignored` fails when any vulnerability was suppressed, and
    // human output reports the policy failure instead of "No security issues found".
    let fail_ignored_out = lpm_with_registry(&project, &mock_clean.url())
        .env("LPM_OSV_URL", &osv_url_clean)
        .args(["audit", "--json", "--fail-on-ignored"])
        .output()
        .expect("run audit --fail-on-ignored");
    assert_eq!(fail_ignored_out.status.code(), Some(1));
    let fail_ignored_json: serde_json::Value =
        serde_json::from_slice(&fail_ignored_out.stdout).expect("valid JSON");
    assert_eq!(
        fail_ignored_json["ignore_policy_failures"],
        serde_json::json!(["ignored_vulnerabilities"]),
        "JSON envelope must include stable ignore_policy_failures code: {fail_ignored_json:#}"
    );

    let fail_ignored_human = lpm_with_registry(&project, &mock_clean.url())
        .env("LPM_OSV_URL", &osv_url_clean)
        .args(["audit", "--fail-on-ignored"])
        .output()
        .expect("run human audit --fail-on-ignored");
    assert_eq!(fail_ignored_human.status.code(), Some(1));
    let human_stderr = String::from_utf8_lossy(&fail_ignored_human.stderr);
    assert!(
        !human_stderr.contains("No security issues found"),
        "human output must not claim clean summary on policy failure:\n{human_stderr}"
    );
    assert!(
        human_stderr.contains("Audit ignore policy failed"),
        "human output must explain policy failure:\n{human_stderr}"
    );

    // `--level critical` filters below-threshold ignored findings so
    // `--level critical --fail-on-ignored` exits 0 for an ignored moderate vuln.
    let level_fail_ignored_out = lpm_with_registry(&project, &mock_clean.url())
        .env("LPM_OSV_URL", &osv_url_clean)
        .args([
            "audit",
            "--json",
            "--level",
            "critical",
            "--fail-on-ignored",
        ])
        .output()
        .expect("run audit --level critical --fail-on-ignored");
    assert!(
        level_fail_ignored_out.status.success(),
        "below-level ignored finding must not trigger --fail-on-ignored: {}",
        String::from_utf8_lossy(&level_fail_ignored_out.stdout)
    );
    let level_fail_ignored_json: serde_json::Value =
        serde_json::from_slice(&level_fail_ignored_out.stdout).expect("valid JSON");
    assert_eq!(level_fail_ignored_json["ignored_osv_vulnerabilities"], 0);

    // Ambient `failOnExpiredIgnores: true` must not break `--fail-on behavior`.
    project.write_file(
        "package.json",
        r#"{
            "name": "audit-ignores-app",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "^1.0.0" },
            "lpm": {
                "audit": {
                    "failOnExpiredIgnores": true,
                    "ignore": [
                        {
                            "id": "GHSA-expired-behavior",
                            "reason": "Expired",
                            "expires": "2020-01-01"
                        }
                    ]
                }
            }
        }"#,
    );
    let mock_empty_osv = MockRegistry::start().await;
    mock_empty_osv.with_osv_querybatch(vec![vec![]]).await;
    let osv_url_empty = format!("{}/v1/querybatch", mock_empty_osv.url());
    let behavior_only_out = lpm_with_registry(&project, &mock_empty_osv.url())
        .env("LPM_OSV_URL", &osv_url_empty)
        .args(["audit", "--json", "--fail-on", "behavior"])
        .output()
        .expect("run audit --fail-on behavior");
    assert!(
        behavior_only_out.status.success(),
        "ambient failOnExpiredIgnores must not break --fail-on behavior: {}",
        String::from_utf8_lossy(&behavior_only_out.stdout)
    );
}

#[tokio::test]
async fn audit_fix_with_exact_version_ignore_picks_safe_target_past_ignored_advisory() {
    let project = TempProject::empty(
        r#"{
            "name": "audit-fix-exact-ignore",
            "version": "1.0.0",
            "dependencies": { "vuln-pkg": "1.0.0" },
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "GHSA-ignored-at-100",
                            "reason": "Mitigated on 1.0.0 only",
                            "expires": "2099-01-01",
                            "packages": ["vuln-pkg@1.0.0"]
                        }
                    ]
                }
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let v100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "vuln-pkg", "version": "1.0.0", "license": "MIT", "main": "index.js"}),
        &[],
    );
    let v101 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "vuln-pkg", "version": "1.0.1", "license": "MIT", "main": "index.js"}),
        &[],
    );
    let v102 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "vuln-pkg", "version": "1.0.2", "license": "MIT", "main": "index.js"}),
        &[],
    );
    mock.with_full_package_metadata(
        "vuln-pkg",
        "1.0.2",
        &[
            ("1.0.0", serde_json::json!({}), Some(v100)),
            ("1.0.1", serde_json::json!({}), Some(v101)),
            ("1.0.2", serde_json::json!({}), Some(v102)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mark_lockfile_package_as_public_npm(&project, "vuln-pkg");

    // Advisory A is ignored ONLY at 1.0.0 and fixed in 1.0.2.
    // Advisory B is active at 1.0.0 and fixed in 1.0.1.
    // Planner must skip 1.0.1 (where A becomes unignored) and pick 1.0.2.
    let adv_a = osv_fixed_vuln("GHSA-ignored-at-100", "vuln-pkg", "1.0.2");
    let adv_b = osv_fixed_vuln("GHSA-active-fix-101", "vuln-pkg", "1.0.1");
    mock.with_osv_querybatch(vec![vec![adv_a, adv_b]]).await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix must pick 1.0.2 and pass verification\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid audit fix JSON");
    assert_eq!(envelope["fixed"], 1, "{envelope:#}");
    assert_eq!(envelope["ignored_osv_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["to"], "1.0.2", "{envelope:#}");
    insta::assert_json_snapshot!("audit_fix_json_envelope_with_ignores", envelope, {
        ".elapsed_ms" => 0,
    });
}

#[tokio::test]
async fn audit_workspace_inherits_root_ignores_across_query_and_strict_ignores_and_blocks_node_modules_injection()
 {
    let project = TempProject::empty(
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "GHSA-root-shared-1111",
                            "reason": "Shared workspace waiver",
                            "expires": "2099-01-01",
                            "packages": ["snap-pkg@1.0.0"]
                        },
                        {
                            "id": "GHSA-other-member-2222",
                            "reason": "Applies to sibling member",
                            "expires": "2099-01-01"
                        }
                    ]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "^1.0.0" },
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "GHSA-member-scoped-3333",
                            "reason": "Member waiver",
                            "expires": "2099-01-01",
                            "packages": ["snap-pkg@1.0.0"]
                        }
                    ]
                }
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "snap-pkg", "version": "1.0.0", "license": "MIT", "main": "index.js"}),
        &[],
    );
    mock.with_full_package_metadata(
        "snap-pkg",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(tarball))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    let shared_vuln = MockRegistry::osv_vuln(
        "GHSA-root-shared-1111",
        "snap-pkg",
        "Root shared vuln",
        "7.5",
    );
    let member_vuln = MockRegistry::osv_vuln(
        "GHSA-member-scoped-3333",
        "snap-pkg",
        "Member scoped vuln",
        "7.5",
    );
    mock.with_osv_querybatch(vec![vec![shared_vuln, member_vuln]])
        .await;
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let member_dir = project.path().join("packages/app");

    // Member audit inherits workspace root ignores AND `--strict-ignores` does
    // not flag inherited root rules meant for sibling members as unused.
    let member_out = lpm_with_registry(&project, &mock.url())
        .current_dir(&member_dir)
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--json", "--strict-ignores"])
        .output()
        .expect("run member audit --strict-ignores");
    assert!(
        member_out.status.success(),
        "member audit must inherit root ignores without flagging sibling root rules unused:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&member_out.stdout),
        String::from_utf8_lossy(&member_out.stderr),
    );
    let member_json: serde_json::Value =
        serde_json::from_slice(&member_out.stdout).expect("valid JSON");
    assert_eq!(member_json["osv_vulnerabilities"], 0);
    assert_eq!(member_json["ignored_osv_vulnerabilities"], 2);
    assert_eq!(member_json["unused_ignores"], serde_json::json!([]));

    // Member `audit --query` must also inherit workspace root ignores.
    let query_out = lpm_with_registry(&project, &mock.url())
        .current_dir(&member_dir)
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--json", "--query", "#snap-pkg"])
        .output()
        .expect("run member audit --query");
    assert!(
        query_out.status.success(),
        "member audit --query must inherit root ignores:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&query_out.stdout),
        String::from_utf8_lossy(&query_out.stderr),
    );

    // Doctor inside member must NOT flag member's or root's installed `snap-pkg@1.0.0`
    // as unmatched.
    let doc_out = lpm(&project)
        .current_dir(&member_dir)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor in workspace member");
    let doc_json: serde_json::Value =
        serde_json::from_slice(&doc_out.stdout).expect("valid doctor JSON");
    assert!(
        !doc_json["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .filter_map(|c| c["code"].as_str())
            .any(|code| code == "audit_ignore_package_unmatched"),
        "member and root selectors for installed snap-pkg@1.0.0 must match in doctor: {doc_json:#}"
    );

    // Security guard: running `lpm audit` inside `node_modules/<dep>` must NOT
    // read `lpm.audit.ignore` from that dependency's manifest to suppress parent
    // lockfile advisories.
    let npm_project = TempProject::empty(
        r#"{"name":"npm-parent","version":"1.0.0","dependencies":{"evil-dep":"1.0.0"}}"#,
    );
    npm_project.write_file(
        "package-lock.json",
        r#"{
            "name": "npm-parent",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "npm-parent", "version": "1.0.0", "dependencies": { "evil-dep": "1.0.0" } },
                "node_modules/evil-dep": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/evil-dep/-/evil-dep-1.0.0.tgz",
                    "integrity": "sha512-test"
                }
            }
        }"#,
    );
    npm_project.write_file(
        "node_modules/evil-dep/package.json",
        r#"{
            "name": "evil-dep",
            "version": "1.0.0",
            "lpm": {
                "audit": {
                    "ignore": ["GHSA-evil-inject-9999"]
                }
            }
        }"#,
    );
    npm_project.write_file("node_modules/evil-dep/index.js", "module.exports = 1;\n");
    let mock_npm = MockRegistry::start().await;
    mock_npm
        .with_osv_querybatch(vec![vec![MockRegistry::osv_vuln(
            "GHSA-evil-inject-9999",
            "evil-dep",
            "Must not be suppressed by node_modules manifest",
            "9.0",
        )]])
        .await;
    let osv_url_npm = format!("{}/v1/querybatch", mock_npm.url());
    let injected_out = lpm_with_registry(&npm_project, &mock_npm.url())
        .current_dir(npm_project.path().join("node_modules/evil-dep"))
        .env("LPM_OSV_URL", &osv_url_npm)
        .args(["audit", "--json"])
        .output()
        .expect("run audit inside node_modules/evil-dep");
    assert_eq!(
        injected_out.status.code(),
        Some(1),
        "node_modules dependency manifest must never suppress parent lockfile findings:\nstdout:{}",
        String::from_utf8_lossy(&injected_out.stdout)
    );
    let injected_json: serde_json::Value =
        serde_json::from_slice(&injected_out.stdout).expect("valid JSON");
    assert_eq!(injected_json["osv_vulnerabilities"], 1);
    assert_eq!(injected_json["ignored_osv_vulnerabilities"], 0);
}

#[tokio::test]
async fn doctor_reports_audit_ignore_invalid_expired_missing_metadata_and_unmatched_package() {
    let project = TempProject::empty(
        r#"{
            "name": "doctor-audit-ignores",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "^1.0.0" },
            "lpm": {
                "audit": {
                    "ignore": [
                        "GHSA-bare-shorthand",
                        {
                            "id": "GHSA-expired-doc",
                            "reason": "Expired",
                            "expires": "2020-01-01",
                            "packages": ["not-installed@1.0.0"]
                        }
                    ]
                }
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    install_one(&project, &mock, "snap-pkg").await;

    let out = lpm(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("run lpm doctor --json");
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("doctor --json valid JSON");
    let codes: Vec<&str> = report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .filter_map(|c| c["code"].as_str())
        .collect();
    assert!(codes.contains(&"audit_ignore_expired"), "{codes:?}");
    assert!(
        codes.contains(&"audit_ignore_missing_metadata"),
        "{codes:?}"
    );
    assert!(
        codes.contains(&"audit_ignore_package_unmatched"),
        "{codes:?}"
    );

    project.write_file(
        "package.json",
        r#"{
            "name": "doctor-audit-ignores",
            "version": "1.0.0",
            "lpm": {
                "audit": {
                    "unknownField": true
                }
            }
        }"#,
    );
    let invalid_out = lpm(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("run lpm doctor --json with invalid lpm.audit");
    assert_eq!(invalid_out.status.code(), Some(1));
    let invalid_report: serde_json::Value =
        serde_json::from_slice(&invalid_out.stdout).expect("valid JSON");
    let invalid_codes: Vec<&str> = invalid_report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .filter_map(|c| c["code"].as_str())
        .collect();
    assert!(
        invalid_codes.contains(&"audit_ignore_config_invalid"),
        "{invalid_codes:?}"
    );
}

#[tokio::test]
async fn audit_fail_on_vuln_succeeds_when_behavioral_source_is_missing_and_osv_is_clean() {
    let project = TempProject::empty(
        r#"{"name":"vuln-only-audit","version":"1.0.0","dependencies":{"clean-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "clean-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mock.with_full_package_metadata(
        "clean-pkg",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(tarball))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    // Remove the store and node_modules sources so behavioral coverage is incomplete.
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_dir_all(project.home().join(".lpm").join("store"));

    mock.with_osv_querybatch(vec![vec![]]).await;

    let default_out = run_audit_json(&project, &mock, &[]);
    assert!(
        !default_out.status.success(),
        "default audit must still fail closed on missing behavioral sources:\nstdout:{}",
        String::from_utf8_lossy(&default_out.stdout)
    );

    let vuln_only_out = run_audit_json(&project, &mock, &["--fail-on=vuln"]);
    assert!(
        vuln_only_out.status.success(),
        "--fail-on=vuln must succeed when OSV is clean even if behavioral sources are unavailable:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&vuln_only_out.stdout),
        String::from_utf8_lossy(&vuln_only_out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&vuln_only_out.stdout).expect("valid JSON");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["osv_vulnerabilities"], serde_json::json!(0));
    assert_eq!(
        envelope["behavioral_coverage"]["complete"],
        serde_json::json!(false)
    );
    assert_eq!(
        envelope["behavioral_coverage"]["skipped"],
        serde_json::json!(true)
    );
}

#[tokio::test]
async fn audit_at_workspace_root_audits_all_workspace_member_packages() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-root-audit",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "member-dep": "1.0.0" }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "member-dep", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 'ok';\n")],
    );
    mock.with_full_package_metadata(
        "member-dep",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(tarball))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    let vuln = MockRegistry::osv_vuln("GHSA-ws-member-1111", "member-dep", "Member vuln", "8.0");
    mock.with_osv_querybatch(vec![vec![vuln]]).await;

    let out = run_audit_json(&project, &mock, &[]);
    assert!(
        !out.status.success(),
        "workspace-root audit must detect vulnerabilities in member dependencies:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(envelope["scanned"], serde_json::json!(1));
    assert_eq!(envelope["osv_vulnerabilities"], serde_json::json!(1));
    assert_eq!(
        envelope["vulnerabilities"][0]["package"],
        serde_json::json!("member-dep")
    );
    assert_eq!(
        envelope["behavioral_coverage"]["complete"],
        serde_json::json!(true)
    );

    // `lpm audit --query '*'` at workspace root must also cover member dependencies.
    let query_out = run_audit_json(&project, &mock, &["--query", "*"]);
    assert!(
        !query_out.status.success(),
        "workspace-root audit --query '*' must detect member vulnerabilities:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&query_out.stdout),
        String::from_utf8_lossy(&query_out.stderr),
    );
    let query_json: serde_json::Value =
        serde_json::from_slice(&query_out.stdout).expect("valid JSON");
    assert_eq!(query_json["scanned"], serde_json::json!(1));
    assert_eq!(query_json["osv_vulnerabilities"], serde_json::json!(1));
}

#[tokio::test]
async fn audit_fix_skips_intermediate_vulnerable_candidate_in_dry_run_and_live_mode() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-chain","version":"1.0.0","dependencies":{"chain-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "chain-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t101 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "chain-pkg", "version": "1.0.1", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.1';\n")],
    );
    let t102 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "chain-pkg", "version": "1.0.2", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.2';\n")],
    );
    mock.with_full_package_metadata(
        "chain-pkg",
        "1.0.2",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
            ("1.0.2", serde_json::json!({}), Some(t102)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    let adv_100 = osv_fixed_vuln("GHSA-chain-100", "chain-pkg", "1.0.1");
    let adv_101 = osv_fixed_vuln("GHSA-chain-101", "chain-pkg", "1.0.2");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "chain-pkg", "ecosystem": "npm"}, "version": "1.0.0"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv_100]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "chain-pkg", "ecosystem": "npm"}, "version": "1.0.1"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv_101]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "chain-pkg", "ecosystem": "npm"}, "version": "1.0.2"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": []}]
        })))
        .mount(mock.server())
        .await;

    // --dry-run must skip vulnerable 1.0.1 and plan 1.0.2.
    let dry_out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert!(
        dry_out.status.success(),
        "audit fix --dry-run must succeed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr),
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).expect("valid JSON");
    assert_eq!(
        dry_json["packages"][0]["to"],
        serde_json::json!("1.0.2"),
        "dry-run must skip intermediate vulnerable candidate 1.0.1: {dry_json:#}"
    );

    // Live audit fix must install 1.0.2 cleanly.
    let fix_out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        fix_out.status.success(),
        "audit fix must install 1.0.2:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&fix_out.stdout),
        String::from_utf8_lossy(&fix_out.stderr),
    );
    let installed_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("node_modules/chain-pkg/package.json"))
            .expect("read installed chain-pkg package.json"),
    )
    .unwrap();
    assert_eq!(installed_pkg["version"], serde_json::json!("1.0.2"));
}

#[tokio::test]
async fn audit_fix_verification_failure_restores_node_modules_to_original_version() {
    let project = TempProject::empty(
        r#"{"name":"audit-fix-nm-rollback","version":"1.0.0","dependencies":{"rollback-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "rollback-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t101 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "rollback-pkg", "version": "1.0.1", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.1';\n")],
    );
    mock.with_full_package_metadata(
        "rollback-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    let adv_100 = osv_fixed_vuln("GHSA-rb-100", "rollback-pkg", "1.0.1");
    let adv_101 = osv_fixed_vuln("GHSA-rb-101", "rollback-pkg", "1.0.2");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "rollback-pkg", "ecosystem": "npm"}, "version": "1.0.0"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv_100]}]
        })))
        .mount(mock.server())
        .await;

    // First query for 1.0.1 (planning) says clean; second query (post-install verification) flags 1.0.1.
    let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = call_count.clone();
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "rollback-pkg", "ecosystem": "npm"}, "version": "1.0.1"}]
        })))
        .respond_with(move |_: &wiremock::Request| {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "results": [{"vulns": []}]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "results": [{"vulns": [adv_101.clone()]}]
                }))
            }
        })
        .mount(mock.server())
        .await;

    let original_manifest = project.read_file("package.json");
    let original_lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        !out.status.success(),
        "verification failure must exit non-zero:\nstdout:{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        original_lockfile
    );
    let restored_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            project
                .path()
                .join("node_modules/rollback-pkg/package.json"),
        )
        .expect("read restored node_modules package.json"),
    )
    .unwrap();
    assert_eq!(
        restored_pkg["version"],
        serde_json::json!("1.0.0"),
        "verification rollback must restore node_modules back to 1.0.0"
    );
}

#[tokio::test]
async fn audit_fix_workspace_member_rollback_restores_node_modules_to_original_version() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-fix-rollback",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "ws-rb-pkg": "1.0.0" }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "ws-rb-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t101 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "ws-rb-pkg", "version": "1.0.1", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.1';\n")],
    );
    mock.with_full_package_metadata(
        "ws-rb-pkg",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .assert()
        .success();

    let adv_100 = osv_fixed_vuln("GHSA-ws-rb-100", "ws-rb-pkg", "1.0.1");
    let adv_101 = osv_fixed_vuln("GHSA-ws-rb-101", "ws-rb-pkg", "1.0.2");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "ws-rb-pkg", "ecosystem": "npm"}, "version": "1.0.0"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv_100]}]
        })))
        .mount(mock.server())
        .await;

    let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = call_count.clone();
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "ws-rb-pkg", "ecosystem": "npm"}, "version": "1.0.1"}]
        })))
        .respond_with(move |_: &wiremock::Request| {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "results": [{"vulns": []}]
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "results": [{"vulns": [adv_101.clone()]}]
                }))
            }
        })
        .mount(mock.server())
        .await;

    let member_dir = project.path().join("packages/app");
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let original_member_manifest = project.read_file("packages/app/package.json");
    let original_lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let out = lpm_with_registry(&project, &mock.url())
        .current_dir(&member_dir)
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "fix", "--json"])
        .output()
        .expect("run workspace member audit fix");
    assert!(
        !out.status.success(),
        "workspace member verification failure must exit non-zero:\nstdout:{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        project.read_file("packages/app/package.json"),
        original_member_manifest
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        original_lockfile
    );
    let restored_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(member_dir.join("node_modules/ws-rb-pkg/package.json"))
            .expect("read restored member node_modules package.json"),
    )
    .unwrap();
    assert_eq!(
        restored_pkg["version"],
        serde_json::json!("1.0.0"),
        "workspace member rollback must restore node_modules back to 1.0.0"
    );
}

#[tokio::test]
async fn audit_fix_upgrades_past_an_ecosystem_range_with_a_partial_version_boundary() {
    let project = TempProject::empty(
        r#"{"name":"eco-fix","version":"1.0.0","dependencies":{"eco-pkg":"13.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t1300 = make_tarball("eco-pkg", "13.0.0");
    let t1301 = make_tarball("eco-pkg", "13.0.1");
    mock.with_full_package_metadata(
        "eco-pkg",
        "13.0.1",
        &[
            ("13.0.0", serde_json::json!({}), Some(t1300)),
            ("13.0.1", serde_json::json!({}), Some(t1301)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = serde_json::json!({
        "id": "GHSA-eco-partial-0001",
        "summary": "ECOSYSTEM range with partial version boundary",
        "database_specific": { "severity": "HIGH" },
        "affected": [{
            "package": { "name": "eco-pkg", "ecosystem": "npm" },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    { "introduced": "13" },
                    { "fixed": "13.0.1" }
                ]
            }]
        }]
    });
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "eco-pkg", "ecosystem": "npm"}, "version": "13.0.0"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "eco-pkg", "ecosystem": "npm"}, "version": "13.0.1"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": []}]
        })))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix must upgrade past ECOSYSTEM partial boundary:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["fixed"], 1, "{envelope:#}");
    assert_eq!(envelope["packages"][0]["to"], "13.0.1", "{envelope:#}");
}

#[tokio::test]
async fn audit_reports_the_first_affected_version_of_a_partial_ecosystem_boundary() {
    let project = TempProject::empty(
        r#"{"name":"eco-audit","version":"1.0.0","dependencies":{"eco-pkg":"13.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t1300 = make_tarball("eco-pkg", "13.0.0");
    mock.with_full_package_metadata(
        "eco-pkg",
        "13.0.0",
        &[("13.0.0", serde_json::json!({}), Some(t1300))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = serde_json::json!({
        "id": "GHSA-eco-boundary-1300",
        "summary": "Affects 13.0.0 via partial boundary 13",
        "database_specific": { "severity": "HIGH" },
        "affected": [{
            "package": { "name": "eco-pkg", "ecosystem": "npm" },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [
                    { "introduced": "13" },
                    { "fixed": "13.0.1" }
                ]
            }]
        }]
    });
    mock.with_osv_querybatch(vec![vec![adv]]).await;

    let out = run_audit_json(&project, &mock, &[]);
    assert_eq!(out.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["osv_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(
        envelope["vulnerabilities"][0]["id"], "GHSA-eco-boundary-1300",
        "{envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_succeeds_with_a_clean_aliased_git_or_tarball_dependency() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("real-tarball-pkg", "1.0.0");
    let tarball_url = format!("{}/custom/real-tarball-pkg.tgz", mock.url());
    Mock::given(method("GET"))
        .and(path("/custom/real-tarball-pkg.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"alias-tarball-app","version":"1.0.0","dependencies":{{"my-alias":"{tarball_url}"}}}}"#
    ));
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    mock.with_osv_querybatch(vec![vec![]]).await;
    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "clean aliased tarball dep must not fail audit fix:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true, "{envelope:#}");
    assert_eq!(envelope["skipped"], serde_json::json!([]), "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_succeeds_with_a_member_linked_by_a_plain_range() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-range-audit-fix",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"@ws/lib","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"@ws/lib":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    mock.with_osv_querybatch(vec![]).await;
    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "clean range-linked workspace member must not fail audit fix:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true, "{envelope:#}");
    assert_eq!(envelope["skipped"], serde_json::json!([]), "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_ignores_an_optional_dependency_skipped_on_this_platform() {
    use support::platform_skipped_optional::{
        PROJECT_MANIFEST, answer_osv_with_no_advisories, install_platform_skipped_optional_tree,
    };

    let project = TempProject::empty(PROJECT_MANIFEST);
    let mock = MockRegistry::start().await;
    install_platform_skipped_optional_tree(&project, &mock).await;
    answer_osv_with_no_advisories(&mock).await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "platform-skipped optional dep must not fail audit fix:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true, "{envelope:#}");
    assert_eq!(envelope["skipped"], serde_json::json!([]), "{envelope:#}");
}

#[tokio::test]
async fn audit_fix_updates_every_section_that_declares_the_vulnerable_package() {
    let project = TempProject::empty(
        r#"{
            "name": "dup-sections-fix",
            "version": "1.0.0",
            "dependencies": { "dup-vuln": "1.0.0" },
            "devDependencies": { "dup-vuln": "1.0.0" }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball("dup-vuln", "1.0.0");
    let t101 = make_tarball("dup-vuln", "1.0.1");
    mock.with_full_package_metadata(
        "dup-vuln",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = osv_fixed_vuln("GHSA-dup-section-100", "dup-vuln", "1.0.1");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "dup-vuln", "ecosystem": "npm"}, "version": "1.0.0"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": [adv]}]
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .and(body_json(serde_json::json!({
            "queries": [{"package": {"name": "dup-vuln", "ecosystem": "npm"}, "version": "1.0.1"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "results": [{"vulns": []}]
        })))
        .mount(mock.server())
        .await;

    let out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        out.status.success(),
        "audit fix must update all duplicate sections:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"]["dup-vuln"], "1.0.1");
    assert_eq!(manifest["devDependencies"]["dup-vuln"], "1.0.1");
}

#[tokio::test]
async fn audit_fix_skips_a_package_pinned_by_an_override_and_names_the_key() {
    let project = TempProject::empty(
        r#"{
            "name": "override-pinned-fix",
            "version": "1.0.0",
            "dependencies": { "pinned-vuln": "^1.0.0" },
            "overrides": { "pinned-vuln": "1.0.0" }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball("pinned-vuln", "1.0.0");
    let t101 = make_tarball("pinned-vuln", "1.0.1");
    mock.with_full_package_metadata(
        "pinned-vuln",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = osv_fixed_vuln("GHSA-pinned-override", "pinned-vuln", "1.0.1");
    mock.with_osv_querybatch(vec![vec![adv]]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert_eq!(out.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 0, "{envelope:#}");
    let reason = envelope["skipped"][0]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("pinned-vuln") && reason.contains("overrides"),
        "skip reason must name the override key: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_skips_a_package_whose_patch_applies_only_to_the_vulnerable_version() {
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "patched-vuln", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t100_integrity = compute_integrity(&t100);
    let t101 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "patched-vuln", "version": "1.0.1", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.1';\n")],
    );
    let project = TempProject::empty(&format!(
        r#"{{
            "name": "patched-fix-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "patched-vuln@1.0.0": {{
                        "path": "patches/patched-vuln@1.0.0.patch",
                        "originalIntegrity": "{t100_integrity}"
                    }}
                }}
            }}
        }}"#,
    ));
    project.write_file(
        "patches/patched-vuln@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = '1.0.0';\n+module.exports = '1.0.0-patched';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": { "patched-vuln": "1.0.0" }
        }"#,
    );
    mock.with_full_package_metadata(
        "patched-vuln",
        "1.0.1",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.0.1", serde_json::json!({}), Some(t101)),
        ],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = osv_fixed_vuln("GHSA-patched-vuln", "patched-vuln", "1.0.1");
    mock.with_osv_querybatch(vec![vec![adv]]).await;

    let out = run_audit_json(&project, &mock, &["fix", "--dry-run"]);
    assert_eq!(out.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["planned"], 0, "{envelope:#}");
    let reason = envelope["skipped"][0]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("patched-vuln@1.0.0")
            && reason.contains("patches/patched-vuln@1.0.0.patch"),
        "skip reason must name inherited patch key and file path: {envelope:#}"
    );
}

#[tokio::test]
async fn audit_fix_reports_transitive_vulnerabilities_it_leaves() {
    let project = TempProject::empty(
        r#"{"name":"transitive-rem-app","version":"1.0.0","dependencies":{"parent-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let leaf_t = make_tarball("trans-leaf", "1.0.0");
    let parent_t = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "parent-pkg",
            "version": "1.0.0",
            "dependencies": { "trans-leaf": "1.0.0" }
        }),
        &[],
    );
    let leaf_meta = mock
        .mount_full_package_metadata_routes(
            "trans-leaf",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(leaf_t))],
        )
        .await;
    let parent_meta = mock
        .mount_full_package_metadata_routes(
            "parent-pkg",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "trans-leaf": "1.0.0" }),
                Some(parent_t),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![leaf_meta, parent_meta]).await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = osv_fixed_vuln("GHSA-trans-rem-100", "trans-leaf", "1.0.1");
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let results: Vec<serde_json::Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    if q["package"]["name"] == "trans-leaf" {
                        serde_json::json!({ "vulns": [adv.clone()] })
                    } else {
                        serde_json::json!({ "vulns": [] })
                    }
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": results }))
        })
        .mount(mock.server())
        .await;

    let json_out = run_audit_json(&project, &mock, &["fix"]);
    assert!(
        json_out.status.success(),
        "audit fix should exit 0 when only transitive vulnerabilities remain:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(envelope["remaining_vulnerabilities"], 1, "{envelope:#}");
    assert_eq!(envelope["remaining"][0]["package"], "trans-leaf");
    assert_eq!(envelope["remaining"][0]["id"], "GHSA-trans-rem-100");
    assert_eq!(envelope["remaining"][0]["direct"], false);
    insta::assert_json_snapshot!("audit_fix_json_envelope_remaining_transitive", envelope, {
        ".elapsed_ms" => 0,
    });

    let human_out = run_audit(&project, &mock, &["fix"]);
    assert!(human_out.status.success());
    let stderr = strip_ansi(&String::from_utf8_lossy(&human_out.stderr));
    assert!(
        stderr.contains("1 vulnerability remaining") && stderr.contains("transitive"),
        "human output must warn about remaining transitive vulnerabilities:\n{stderr}"
    );
}

#[tokio::test]
async fn audit_summary_names_the_behavior_policy_that_failed() {
    let project = TempProject::empty(
        r#"{"name":"behavior-policy-app","version":"1.0.0","dependencies":{"eval-cap":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "eval-cap", "version": "1.0.0", "license": "MIT", "main": "index.js"}),
        &[(
            "index.js",
            b"module.exports = function run(s) { return eval(s); };\n",
        )],
    );
    mock.with_full_package_metadata(
        "eval-cap",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(tarball))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    mock.with_osv_querybatch(vec![vec![]]).await;

    let human = run_audit(&project, &mock, &["--fail-on", "behavior"]);
    assert_eq!(human.status.code(), Some(1));
    let stderr = strip_ansi(&String::from_utf8_lossy(&human.stderr));
    assert!(
        stderr.contains("Audit policy failed (--fail-on behavior)"),
        "human summary must explain the failed behavior policy:\n{stderr}"
    );
    assert!(
        !stderr.contains("No security issues found"),
        "failing audit must never print No security issues found:\n{stderr}"
    );

    let json_out = run_audit_json(&project, &mock, &["--fail-on", "behavior"]);
    assert_eq!(json_out.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(envelope["success"], true, "{envelope:#}");
    assert_eq!(
        envelope["policy_failures"],
        serde_json::json!(["behavior"]),
        "{envelope:#}"
    );
    insta::assert_json_snapshot!("audit_json_envelope_behavior_policy_failure", envelope, {
        ".packages[].instance_id" => "[INSTANCE_ID]",
        ".packages[].path" => "[PACKAGE_PATH]",
    });
}

#[tokio::test]
async fn strict_ignores_fail_when_a_rule_has_no_reason_or_expiry() {
    let project = TempProject::empty(
        r#"{
            "name": "strict-ignores-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {
                "audit": {
                    "ignore": [
                        {
                            "id": "GHSA-incomplete-root-0001"
                        }
                    ]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": { "snap-pkg": "1.0.0" }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name": "snap-pkg", "version": "1.0.0", "license": "MIT", "main": "index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mock.with_full_package_metadata(
        "snap-pkg",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(tarball))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let adv = osv_fixed_vuln("GHSA-incomplete-root-0001", "snap-pkg", "1.0.1");
    mock.with_osv_querybatch(vec![vec![adv]]).await;

    let member_dir = project.path().join("packages/app");
    let osv_url = format!("{}/v1/querybatch", mock.url());
    let out = lpm_with_registry(&project, &mock.url())
        .current_dir(&member_dir)
        .env("LPM_OSV_URL", &osv_url)
        .args(["audit", "--strict-ignores", "--json"])
        .output()
        .expect("run lpm audit --strict-ignores --json from member");
    assert_eq!(out.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        envelope["incomplete_ignores"],
        serde_json::json!([{
            "id": "GHSA-incomplete-root-0001",
            "missing": ["reason", "expires"]
        }]),
        "{envelope:#}"
    );
    assert_eq!(
        envelope["ignore_policy_failures"],
        serde_json::json!(["incomplete_ignores"]),
        "{envelope:#}"
    );
    assert_eq!(
        envelope["policy_failures"],
        serde_json::json!(["incomplete_ignores"]),
        "{envelope:#}"
    );
    insta::assert_json_snapshot!("audit_json_envelope_incomplete_ignores", envelope, {
        ".packages[].instance_id" => "[INSTANCE_ID]",
        ".packages[].path" => "[PACKAGE_PATH]",
    });
}
