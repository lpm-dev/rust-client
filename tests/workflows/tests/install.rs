//! Workflow tests for `lpm install`.
//!
//! Tests that exercise the full install pipeline through the real binary.
//! Network-dependent tests use MockRegistry; local-only tests use fixtures.

#[path = "install_save_policy/mod.rs"]
mod install_save_policy;
#[allow(unused_imports)]
use crate::support;

use support::assertions;
use support::libc_native::{
    LIBC_NATIVE, LIBC_PARENT, LIBC_VALUE, LIBC_VERSION, age_lockfile_to_version_13_without_libc,
    host_npm_cpu, locked_workspace_native, mount_parent_with_native_build_for_another_libc,
    native_linked_beside_parent_in, native_tarball_requests, native_version_document_requests,
    project_with_a_version_13_lockfile_missing_libc,
};
use support::lpm_dependency_advisory::{
    STALE_REGISTRY_ADVISORY, WrapperRelease, answer_osv_for_dependency, dependency_advisory,
    mount_wrapper_with_npm_dependency, wrapper_project,
};
use support::mock_registry::{
    MockRegistry, RegistrySigningFixture, compute_integrity, make_tarball,
    make_tarball_from_pkg_json, make_tarball_with_files,
};
use support::{
    TempProject, configure_fake_node, lpm, lpm_spawnable, lpm_v1, lpm_v1_with_registry,
    lpm_with_registry, project_bin_path, write_repeated_file, write_signed_unlock,
};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn unchanged_install_removes_obsolete_binary_without_changing_toml() {
    assert_install_removes_obsolete_binary(false).await;
}

#[tokio::test]
async fn unchanged_workspace_install_removes_obsolete_binary_without_changing_toml() {
    assert_install_removes_obsolete_binary(true).await;
}

async fn assert_install_removes_obsolete_binary(workspace: bool) {
    let mock = MockRegistry::start().await;
    mock.with_package("ms", "2.1.3", &make_tarball("ms", "2.1.3"))
        .await;
    let manifest = if workspace {
        r#"{"name":"consumer","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}"#
    } else {
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#
    };
    let project = TempProject::empty(manifest);
    if workspace {
        project.write_file(
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
        );
    }
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let mut args = vec![
        "install",
        "--no-frozen-lockfile",
        "--no-skills",
        "--no-security-summary",
    ];
    if workspace {
        args.push("--recursive");
    }
    lpm_with_registry(&project, &mock.url())
        .args(&args)
        .assert()
        .success();
    let original = std::fs::read(project.path().join("lpm.lock")).unwrap();
    let leftover = b"LPMB written by an earlier LPM CLI".to_vec();
    // Earlier LPM CLI versions recorded in `.lpm/install-hash` whether
    // `lpm.lockb` was required; that line must not change the outcome.
    for (warm, earlier_hash_line) in [
        (false, Some("b:required")),
        (false, None),
        (true, Some("b:not-required")),
    ] {
        let path = project
            .path()
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
        std::fs::write(&path, &leftover).unwrap();
        let frozen_args: Vec<_> = args
            .iter()
            .copied()
            .map(|arg| {
                if arg == "--no-frozen-lockfile" {
                    "--frozen-lockfile"
                } else {
                    arg
                }
            })
            .collect();
        lpm_with_registry(&project, &mock.url())
            .args(&frozen_args)
            .assert()
            .success();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            leftover,
            "frozen installs leave a leftover lpm.lockb alone"
        );
        for directory in if workspace {
            vec![
                project.path().to_path_buf(),
                project.path().join("packages/app"),
            ]
        } else {
            vec![project.path().to_path_buf()]
        } {
            if let Some(line) = earlier_hash_line {
                let hash_path = directory.join(".lpm/install-hash");
                let hash = std::fs::read_to_string(&hash_path).unwrap();
                std::fs::write(hash_path, format!("{hash}{line}\n")).unwrap();
            }
        }
        if warm {
            std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
        }
        lpm_with_registry(&project, &mock.url())
            .args(&args)
            .assert()
            .success();
        assert!(
            !path.exists(),
            "obsolete binary survived install (workspace={workspace}, warm={warm})"
        );
        assert_eq!(
            std::fs::read(project.path().join("lpm.lock")).unwrap(),
            original,
            "binary cleanup must preserve the authoritative graph"
        );
    }
}

#[tokio::test]
async fn global_alias_without_a_collision_runs_and_is_removed_with_its_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({"name":"alias-probe", "version":"1.0.0", "bin":{"original":"bin.js"}}),
        &[(
            "bin.js",
            b"#!/usr/bin/env node\nconsole.log(process.argv[2]);\n",
        )],
    );
    mock.with_package("alias-probe", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "-g",
            "alias-probe@1.0.0",
            "--alias",
            "original=renamed",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let bin = project.home().join(".lpm/bin");
    let suffix = if cfg!(windows) { ".cmd" } else { "" };
    let alias = bin.join(format!("renamed{suffix}"));
    assert!(
        alias.is_file(),
        "alias was not materialized: {}",
        alias.display()
    );
    assert!(!bin.join(format!("original{suffix}")).exists());
    let output = std::process::Command::new(&alias)
        .arg("native alias")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "native alias"
    );
    lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "-g", "alias-probe"])
        .assert()
        .success();
    assert!(!alias.exists());
}

#[tokio::test]
async fn install_refreshes_custom_metadata_when_requested_version_was_published_after_cache() {
    assert_refreshes_published_version(None).await;
}

#[tokio::test]
async fn walker_install_refreshes_a_newly_published_version() {
    assert_refreshes_published_version(Some(("LPM_GREEDY_FUSION", "0"))).await;
}

#[tokio::test]
async fn pubgrub_install_refreshes_a_newly_published_version() {
    assert_refreshes_published_version(Some(("LPM_RESOLVER", "pubgrub"))).await;
}

async fn assert_refreshes_published_version(mode: Option<(&str, &str)>) {
    let mock = MockRegistry::start().await;
    let name = "freshly-published";
    let first = make_tarball(name, "1.0.0");
    mock.with_package(name, "1.0.0", &first).await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .args(["install", "freshly-published@1.0.0", "--no-skills"])
        .assert()
        .success();

    mock.server().reset().await;
    mock.mount_full_package_metadata_routes(
        name,
        "1.1.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(first)),
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball(name, "1.1.0")),
            ),
        ],
    )
    .await;
    let mut command = lpm_with_registry(&project, &mock.url());
    if let Some((key, value)) = mode {
        command.env(key, value);
    }
    command
        .args(["install", "freshly-published@1.1.0", "--no-skills"])
        .assert()
        .success();
    let installed: serde_json::Value =
        serde_json::from_str(&project.read_file("node_modules/freshly-published/package.json"))
            .unwrap();
    assert_eq!(installed["version"], "1.1.0");
}

#[tokio::test]
async fn missing_version_refresh_is_bounded_and_preserves_the_installed_project() {
    let mock = MockRegistry::start().await;
    let package = "missing-new-version";
    let tarball = make_tarball(package, "1.0.0");
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .args(["install", "missing-new-version@1.0.0", "--no-skills"])
        .assert()
        .success();
    let manifest = project.read_file("package.json");
    let lock = project.read_file("lpm.lock");
    mock.server().reset().await;
    mock.with_package(package, "1.0.0", &tarball).await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "missing-new-version@1.1.0", "--no-skills"])
        .assert()
        .failure();

    let requests = mock.server().received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/missing-new-version")
            .count(),
        1
    );
    assert_eq!(project.read_file("package.json"), manifest);
    assert_eq!(project.read_file("lpm.lock"), lock);
    assert!(
        project
            .read_file("node_modules/missing-new-version/package.json")
            .contains("1.0.0")
    );
}

#[tokio::test]
async fn metadata_refresh_does_not_bypass_revoked_custom_registry_access() {
    let mock = MockRegistry::start().await;
    let package = "access-revoked";
    mock.with_package(package, "1.0.0", &make_tarball(package, "1.0.0"))
        .await;
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .args(["install", "access-revoked@1.0.0", "--no-skills"])
        .assert()
        .success();
    let manifest = project.read_file("package.json");
    let lock = project.read_file("lpm.lock");
    mock.server().reset().await;
    Mock::given(method("GET"))
        .and(path("/access-revoked"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(serde_json::json!({"error":"access revoked"})),
        )
        .expect(1)
        .mount(mock.server())
        .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "access-revoked@1.1.0", "--no-skills"])
        .assert()
        .failure();

    assert_eq!(project.read_file("package.json"), manifest);
    assert_eq!(project.read_file("lpm.lock"), lock);
    assert!(
        project
            .read_file("node_modules/access-revoked/package.json")
            .contains("1.0.0")
    );
}

#[tokio::test]
async fn failed_metadata_refresh_keeps_optional_dependencies_optional() {
    for mode in [
        None,
        Some(("LPM_GREEDY_FUSION", "0")),
        Some(("LPM_RESOLVER", "pubgrub")),
    ] {
        let mock = MockRegistry::start().await;
        let name = "optional-refresh";
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
        let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
        project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
        lpm_with_registry(&project, &mock.url())
            .args(["install", "optional-refresh@1.0.0", "--no-skills"])
            .assert()
            .success();
        project.write_file("package.json", r#"{"name":"consumer","version":"1.0.0","optionalDependencies":{"optional-refresh":"1.1.0"}}"#);
        mock.server().reset().await;
        let mut command = lpm_with_registry(&project, &mock.url());
        if let Some((key, value)) = mode {
            command.env(key, value);
        }
        command.args(["install", "--no-skills"]).assert().success();
        assert!(
            !project
                .path()
                .join("node_modules/optional-refresh")
                .exists()
        );
    }
}

async fn assert_unavailable_publication_message(status: Option<&str>, json: bool, expected: &str) {
    let mock = MockRegistry::start().await;
    let name = "@lpm.dev/example.pending";
    mock.with_package_metadata_and_tarballs(
        name,
        serde_json::json!({
            "name": name,
            "dist-tags": {},
            "latestVersion": null,
            "versions": {
                "1.0.0": { "name": name, "version": "1.0.0", "publicationStatus": status }
            }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"publication-message","version":"1.0.0"}"#);
    let original = project.read_file("package.json");
    let mut command = lpm_with_registry(&project, &mock.url());
    command.args(["install", name, "--no-skills"]);
    if json {
        command.arg("--json");
    }
    let output = command.output().expect("run install");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = if json {
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout).expect("JSON error envelope");
        assert_eq!(envelope["success"], false);
        assert_eq!(envelope["error_code"], "publication_unavailable");
        envelope["error"]
            .as_str()
            .expect("error message")
            .to_owned()
    } else {
        format!("{stdout}\n{stderr}")
    };
    assert!(
        message.contains(expected),
        "expected {expected:?}, got {message}"
    );
    assert!(
        !message.contains("no versions for"),
        "published version exists: {message}"
    );
    assert_eq!(project.read_file("package.json"), original);
    assert!(!project.path().join("lpm.lock").exists());
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("registry requests");
    assert!(
        requests
            .iter()
            .all(|request| !request.url.path().ends_with(".tgz"))
    );
}

#[tokio::test]
async fn install_publication_status_explains_pending_review() {
    assert_unavailable_publication_message(
        Some("pending_review"),
        false,
        "awaiting publication review",
    )
    .await;
}

#[tokio::test]
async fn install_publication_status_explains_pending_review_in_json() {
    assert_unavailable_publication_message(
        Some("pending_review"),
        true,
        "awaiting publication review",
    )
    .await;
}

#[tokio::test]
async fn install_publication_status_distinguishes_manual_review_and_processing() {
    for (status, expected) in [
        ("manual_review", "requires manual review"),
        ("processing", "is still being prepared for installation"),
    ] {
        assert_unavailable_publication_message(Some(status), false, expected).await;
    }
}

#[tokio::test]
async fn install_publication_status_does_not_guess_review_for_unknown_metadata() {
    for status in [None, Some("future_status"), Some("active")] {
        assert_unavailable_publication_message(
            status,
            false,
            "published versions, but no latest version is available",
        )
        .await;
    }
}

fn read_project_lockfile(project: &TempProject, relative: &str) -> lpm_lockfile::Lockfile {
    lpm_lockfile::Lockfile::read_for_project(&project.path().join(relative))
        .unwrap_or_else(|error| panic!("read lockfile projection for {relative:?}: {error}"))
        .lockfile
}

async fn mount_dependency_range_change_fixture(mock: &MockRegistry) {
    let runner_1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "range-runner",
            "version": "1.6.1",
            "dependencies": { "range-bundler": "^5.0.0" }
        }),
        &[],
    );
    let runner_3 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "range-runner",
            "version": "3.2.6",
            "dependencies": { "range-bundler": "^6.0.0" }
        }),
        &[],
    );
    let coverage_1 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "range-coverage",
            "version": "1.6.1",
            "dependencies": { "range-runner": "1.6.1" }
        }),
        &[],
    );
    let coverage_3 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "range-coverage",
            "version": "3.2.6",
            "dependencies": { "range-runner": "3.2.6" }
        }),
        &[],
    );
    let bundler_5 = make_tarball("range-bundler", "5.4.21");
    let bundler_6 = make_tarball("range-bundler", "6.4.3");

    let runner = mock
        .mount_full_package_metadata_routes(
            "range-runner",
            "3.2.6",
            &[
                (
                    "1.6.1",
                    serde_json::json!({ "range-bundler": "^5.0.0" }),
                    Some(runner_1),
                ),
                (
                    "3.2.6",
                    serde_json::json!({ "range-bundler": "^6.0.0" }),
                    Some(runner_3),
                ),
            ],
        )
        .await;
    let coverage = mock
        .mount_full_package_metadata_routes(
            "range-coverage",
            "3.2.6",
            &[
                (
                    "1.6.1",
                    serde_json::json!({ "range-runner": "1.6.1" }),
                    Some(coverage_1),
                ),
                (
                    "3.2.6",
                    serde_json::json!({ "range-runner": "3.2.6" }),
                    Some(coverage_3),
                ),
            ],
        )
        .await;
    let bundler = mock
        .mount_full_package_metadata_routes(
            "range-bundler",
            "6.4.3",
            &[
                ("5.4.21", serde_json::json!({}), Some(bundler_5)),
                ("6.4.3", serde_json::json!({}), Some(bundler_6)),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![runner, coverage, bundler])
        .await;
}

fn installed_version(project: &TempProject, package: &str) -> String {
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file(&format!("node_modules/{package}/package.json")))
            .expect("installed package manifest must be valid JSON");
    manifest["version"]
        .as_str()
        .expect("installed package must have a version")
        .to_string()
}

fn find_v3_blob_with_contents(project: &TempProject, expected: &[u8]) -> std::path::PathBuf {
    let blobs_root = project.home().join(".lpm/store/v3/blobs/blake3");
    for shard in std::fs::read_dir(&blobs_root)
        .unwrap_or_else(|error| panic!("read CAS blob root {}: {error}", blobs_root.display()))
    {
        let shard = shard.expect("read CAS blob shard entry").path();
        if !shard.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&shard)
            .unwrap_or_else(|error| panic!("read CAS blob shard {}: {error}", shard.display()))
        {
            let path = entry.expect("read CAS blob entry").path();
            if path.is_file() && std::fs::read(&path).is_ok_and(|bytes| bytes == expected) {
                return path;
            }
        }
    }
    panic!(
        "v3 CAS blob with {} expected bytes was not found under {}",
        expected.len(),
        blobs_root.display()
    );
}

// ─── No package.json ─────────────────────────────────────────────

#[test]
fn install_without_package_json_fails() {
    let project = TempProject::without_package_json();
    let mut cmd = lpm(&project);

    let output = cmd
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("package.json"),
        "expected error about missing package.json, got:\n{stderr}"
    );
}

#[test]
fn install_lockfile_scope_origin_error_redacts_secrets_in_terminal_and_json_output() {
    let project = TempProject::empty(
        r#"{
  "name": "scope-origin-redaction",
  "version": "1.0.0",
  "dependencies": { "@lpm.dev/alice.utils": "1.0.0" }
}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 1

[[packages]]
name = "@lpm.dev/alice.utils"
version = "1.0.0"
source = "registry+https://source-user:source-password@example.invalid/private-path?token=query-secret#fragment-secret"
"#,
    );

    for json in [false, true] {
        let mut command = lpm_with_registry(&project, "http://127.0.0.1:1");
        command.env("LPM_TYPOSQUAT_GUARD", "off");
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["install", "--offline"])
            .output()
            .expect("spawn offline install");
        assert!(
            !output.status.success(),
            "off-origin lockfile source must fail closed"
        );

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let rendered = format!("{stdout}\n{stderr}");
        assert!(
            rendered.contains("registry+https://example.invalid"),
            "{} output must retain the safe registry origin:\n{rendered}",
            if json { "JSON" } else { "terminal" }
        );
        for secret in [
            "source-user",
            "source-password",
            "private-path",
            "query-secret",
            "fragment-secret",
        ] {
            assert!(
                !rendered.contains(secret),
                "{} output exposed {secret:?}: {rendered}",
                if json { "JSON" } else { "terminal" }
            );
        }
        if json {
            let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
                .unwrap_or_else(|error| panic!("JSON error output must parse: {error}\n{stdout}"));
            assert_eq!(envelope["success"], serde_json::json!(false));
        }
    }
}

#[tokio::test]
async fn mutable_install_repairs_stale_root_resolutions_after_dependency_ranges_change() {
    let mock = MockRegistry::start().await;
    mount_dependency_range_change_fixture(&mock).await;
    let project = TempProject::empty(
        r#"{
            "name": "range-change",
            "version": "1.0.0",
            "devDependencies": {
                "range-runner": "^1.6.1",
                "range-coverage": "^1.6.1"
            }
        }"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run initial install");
    assert!(
        initial.status.success(),
        "initial install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr)
    );

    let mut stale_lockfile = read_project_lockfile(&project, ".");
    let updated_ranges = std::collections::BTreeMap::from([
        ("range-bundler".to_string(), "^6.4.3".to_string()),
        ("range-coverage".to_string(), "^3.2.6".to_string()),
        ("range-runner".to_string(), "^3.2.6".to_string()),
    ]);
    stale_lockfile
        .importers
        .get_mut(".")
        .expect("root importer")
        .dev_dependencies = updated_ranges.clone();
    for (name, version) in [
        ("range-bundler", "5.4.21"),
        ("range-coverage", "1.6.1"),
        ("range-runner", "1.6.1"),
    ] {
        let source = stale_lockfile
            .packages
            .iter()
            .find(|package| package.name == name && package.version == version)
            .expect("stale package record")
            .source
            .clone();
        stale_lockfile.root_resolutions.insert(
            name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: stale_lockfile
                    .packages
                    .iter()
                    .find(|package| package.name == name && package.version == version)
                    .and_then(|package| package.instance_id),
                package: name.to_string(),
                version: version.to_string(),
                source,
            },
        );
    }
    stale_lockfile
        .write_all(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("write stale root-resolution fixture");

    project.write_file(
        "package.json",
        r#"{
            "name": "range-change",
            "version": "1.0.0",
            "devDependencies": {
                "range-runner": "^3.2.6",
                "range-coverage": "^3.2.6",
                "range-bundler": "^6.4.3"
            }
        }"#,
    );

    let updated = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run mutable install after range changes");
    assert!(
        updated.status.success(),
        "range-changing install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&updated.stdout),
        String::from_utf8_lossy(&updated.stderr)
    );

    let lockfile = read_project_lockfile(&project, ".");
    let importer = lockfile.importers.get(".").expect("root importer");
    assert_eq!(importer.dev_dependencies, updated_ranges);
    assert_eq!(
        lockfile
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([
            ("range-bundler", "6.4.3"),
            ("range-coverage", "3.2.6"),
            ("range-runner", "3.2.6"),
        ])
    );
    assert_eq!(installed_version(&project, "range-runner"), "3.2.6");
    assert_eq!(installed_version(&project, "range-coverage"), "3.2.6");
    assert_eq!(installed_version(&project, "range-bundler"), "6.4.3");
}

#[tokio::test]
async fn mutable_install_re_resolves_v12_lockfile_and_offline_fails_closed() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("legacy-exact-graph", "1.0.0");
    mock.with_package("legacy-exact-graph", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
            "name": "legacy-exact-graph-project",
            "version": "1.0.0",
            "dependencies": { "legacy-exact-graph": "1.0.0" }
        }"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install current lockfile");
    assert!(
        initial.status.success(),
        "initial install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr)
    );

    let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut legacy = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
    legacy.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
    for package in &mut legacy.packages {
        package.instance_id = None;
        package.dependency_targets.clear();
        package.peer_targets.clear();
    }
    for root in legacy.root_resolutions.values_mut() {
        root.instance_id = None;
    }
    legacy.write_to_file(&path).expect("write v12 fixture");
    let binary_path = project
        .path()
        .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    if binary_path.exists() {
        std::fs::remove_file(&binary_path).unwrap();
    }

    let frozen = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen legacy replay");
    assert!(!frozen.status.success());
    assert!(
        String::from_utf8_lossy(&frozen.stderr).contains("no exact package-instance graph"),
        "frozen error must explain why replay is unsafe; stderr:\n{}",
        String::from_utf8_lossy(&frozen.stderr)
    );

    let offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run offline legacy replay");
    assert!(!offline.status.success());
    assert!(
        String::from_utf8_lossy(&offline.stderr).contains("no exact package-instance graph"),
        "offline error must explain why replay is unsafe; stderr:\n{}",
        String::from_utf8_lossy(&offline.stderr)
    );

    let online = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run online legacy upgrade");
    assert!(
        online.status.success(),
        "online legacy upgrade failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&online.stdout),
        String::from_utf8_lossy(&online.stderr)
    );
    let upgraded = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
    assert_eq!(
        upgraded.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION
    );
    assert!(
        upgraded
            .packages
            .iter()
            .all(|package| package.instance_id.is_some())
    );
}

#[test]
fn install_without_dependencies_uses_slim_status_output() {
    let project = TempProject::empty(r#"{"name":"empty-install","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "empty install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ No dependencies to install"),
        "empty install should use the slim success glyph; got:\n{stderr}"
    );
    assert!(
        !stderr.contains('│') && !stderr.contains('◇'),
        "empty install status must not use cliclack's boxed gutter; got:\n{stderr}"
    );
}

#[test]
fn install_rejects_malformed_global_config() {
    let project = TempProject::empty(r#"{"name":"malformed-config","version":"1.0.0"}"#);
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        "[firewall\nmode = \"enforce\"\n",
    )
    .unwrap();

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "malformed global config must fail install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("config parse error"),
        "install must surface the config parse error; got:\n{stderr}"
    );
}

#[tokio::test]
async fn install_enabled_typosquat_guard_rejects_oversized_project_config_before_registry_access() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "oversized-project-config",
        "version": "1.0.0",
        "dependencies": {
            "oversized-guard-fixture": "1.0.0"
        }
    }"#,
    );
    lpm(&project)
        .args(["config", "typosquat", "--set", "on"])
        .assert()
        .success();

    let path = project.path().join("lpm.toml");
    write_repeated_file(
        &path,
        b"save-prefix = \"^\"\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with oversized project config");

    assert!(
        !output.status.success(),
        "oversized project config must fail install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string())
            && stderr.contains("16777216-byte limit")
            && !stderr.contains("save-prefix"),
        "error must identify only the oversized file and limit; got:\n{stderr}"
    );
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "oversized project config must fail before registry access; requests={requests:?}"
    );
}

#[tokio::test]
async fn install_rejects_oversized_global_config_before_registry_access() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "oversized-global-config",
        "version": "1.0.0",
        "dependencies": {"global-config-fixture": "1.0.0"}
    }"#,
    );
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    let path = lpm_dir.join("config.toml");
    write_repeated_file(
        &path,
        b"save-prefix = \"^\"\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with oversized global config");

    assert!(
        !output.status.success(),
        "oversized global config must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify global config and limit; got:\n{stderr}"
    );
    assert!(
        mock.server()
            .received_requests()
            .await
            .expect("wiremock requests")
            .is_empty(),
        "global config failure must precede registry access"
    );
}

#[tokio::test]
async fn install_rejects_oversized_project_npmrc_before_registry_access() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "oversized-npmrc",
        "version": "1.0.0",
        "dependencies": {"npmrc-fixture": "1.0.0"}
    }"#,
    );
    let path = project.path().join(".npmrc");
    let prefix = format!("registry={}\n#", mock.url());
    write_repeated_file(
        &path,
        prefix.as_bytes(),
        b'a',
        lpm_common::NPMRC_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with oversized project .npmrc");

    assert!(!output.status.success(), "oversized .npmrc must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("1048576-byte limit"),
        "error must identify .npmrc and limit; got:\n{stderr}"
    );
    assert!(
        mock.server()
            .received_requests()
            .await
            .expect("wiremock requests")
            .is_empty(),
        ".npmrc failure must precede registry access"
    );
}

#[tokio::test]
async fn an_unreadable_project_npmrc_fails_install_as_a_config_error() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "non-utf8-npmrc",
        "version": "1.0.0",
        "dependencies": {"npmrc-fixture": "1.0.0"}
    }"#,
    );
    std::fs::write(project.path().join(".npmrc"), b"registry=\xff\xfe\n").unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with a non-UTF-8 project .npmrc");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout must be one JSON envelope ({error}):\n{}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    assert_eq!(envelope["error_code"], "config", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap_or_default()
            .contains(".npmrc"),
        "{envelope}"
    );
}

#[tokio::test]
async fn install_rejects_oversized_package_manifest_before_registry_access() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#);
    let path = project.path().join("package.json");
    write_repeated_file(
        &path,
        br#"{"name":"oversized-package","version":"1.0.0","dependencies":{"manifest-fixture":"1.0.0"},"padding":""#,
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        br#""}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with oversized package.json");

    assert!(!output.status.success(), "oversized package.json must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify package.json and limit; got:\n{stderr}"
    );
    assert!(
        mock.server()
            .received_requests()
            .await
            .expect("wiremock requests")
            .is_empty(),
        "manifest failure must precede registry access"
    );
}

#[tokio::test]
async fn install_rejects_oversized_pnpm_workspace_manifest_before_registry_access() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
        "name": "oversized-workspace",
        "version": "1.0.0",
        "dependencies": {"workspace-fixture": "1.0.0"}
    }"#,
    );
    let path = project.path().join("pnpm-workspace.yaml");
    write_repeated_file(
        &path,
        b"packages:\n  - 'packages/*'\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1,
        b"\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with oversized pnpm-workspace.yaml");

    assert!(
        !output.status.success(),
        "oversized pnpm-workspace.yaml must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&path.display().to_string()) && stderr.contains("16777216-byte limit"),
        "error must identify workspace manifest and limit; got:\n{stderr}"
    );
    assert!(
        mock.server()
            .received_requests()
            .await
            .expect("wiremock requests")
            .is_empty(),
        "workspace manifest failure must precede registry access"
    );
}

#[test]
fn install_accepts_project_config_exactly_at_the_limit() {
    let project = TempProject::empty(r#"{"name":"max-config","version":"1.0.0"}"#);
    write_repeated_file(
        &project.path().join("lpm.toml"),
        b"save-prefix = \"^\"\n#",
        b'a',
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        b"\n",
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with maximum-size project config");

    assert!(
        output.status.success(),
        "config exactly at cap must remain compatible\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn install_fast_lane_rejects_malformed_firewall_config() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "firewall-fast-lane-config",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "firewall = \"enforce\"\n").unwrap();

    let output = lpm(&project)
        .arg("install")
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("failed to run bare install");

    assert!(
        !output.status.success(),
        "bare warm-cache install must reject malformed firewall config\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("up to date"),
        "fast lane must not exit as up to date when firewall config is malformed; got:\n{combined}"
    );
    assert!(
        combined.contains("`[firewall]` must be a TOML table"),
        "error must name the malformed firewall table; got:\n{combined}"
    );
}

#[tokio::test]
async fn bare_install_runs_root_project_lifecycle_scripts_in_order() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "root-lifecycle-install",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" },
            "scripts": {
                "pnpm:devPreinstall": "node record-root-lifecycle.js pnpm:devPreinstall",
                "preinstall": "node record-root-lifecycle.js preinstall",
                "install": "node record-root-lifecycle.js install",
                "postinstall": "node record-root-lifecycle.js postinstall",
                "preprepare": "node record-root-lifecycle.js preprepare",
                "prepare": "node record-root-lifecycle.js prepare",
                "postprepare": "node record-root-lifecycle.js postprepare"
            }
        }"#,
    );
    project.write_file(
        "record-root-lifecycle.js",
        r#"const fs = require('fs');
const phase = process.argv[2];
const event = process.env.npm_lifecycle_event || 'missing-event';
const pkg = process.env.npm_package_name || 'missing-package';
const marker = fs.existsSync('node_modules/ms/package.json') ? 'has-ms' : 'no-ms';
fs.appendFileSync('root-lifecycle.log', `${phase}:${event}:${pkg}:${marker}\n`);
"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "bare install with root lifecycle scripts should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("root-lifecycle.log"),
        "pnpm:devPreinstall:pnpm:devPreinstall:root-lifecycle-install:no-ms\n\
         preinstall:preinstall:root-lifecycle-install:has-ms\n\
         install:install:root-lifecycle-install:has-ms\n\
         postinstall:postinstall:root-lifecycle-install:has-ms\n\
         preprepare:preprepare:root-lifecycle-install:has-ms\n\
         prepare:prepare:root-lifecycle-install:has-ms\n\
         postprepare:postprepare:root-lifecycle-install:has-ms\n",
        "root lifecycle scripts must run once in the agreed install order"
    );
}

const RECORDING_NODE_GYP: &str = r#"const fs = require('fs');
const event = process.env.npm_lifecycle_event || 'missing-event';
fs.appendFileSync('node-gyp.log', `${process.argv.slice(2).join(' ')}:${event}\n`);
"#;

/// A project with a `binding.gyp` at its root, and a `node-gyp` that
/// records how it was run, named the way a caller names their own.
fn native_addon_project(manifest: &str) -> (TempProject, std::path::PathBuf) {
    let project = TempProject::empty(manifest);
    project.write_file("binding.gyp", "{ 'targets': [] }\n");
    project.write_file("recording-node-gyp.js", RECORDING_NODE_GYP);
    let node_gyp = project.path().join("recording-node-gyp.js");
    (project, node_gyp)
}

fn install_native_addon_project(
    project: &TempProject,
    node_gyp: &std::path::Path,
) -> std::process::Output {
    lpm(project)
        .env("npm_config_node_gyp", node_gyp)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install")
}

#[test]
fn bare_install_builds_the_binding_gyp_beside_the_manifest_each_time() {
    let (project, node_gyp) =
        native_addon_project(r#"{ "name": "native-addon", "version": "1.0.0" }"#);

    for run in 1..=2 {
        let output = install_native_addon_project(&project, &node_gyp);
        assert!(
            output.status.success(),
            "install {run}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            project.read_file("node-gyp.log"),
            "rebuild:install\n".repeat(run),
            "install {run}"
        );
    }
}

/// A Node under `host` with an npm beside it whose `node-gyp` records how
/// it was run, and the directory that puts that Node on `PATH`.
#[cfg(unix)]
fn node_with_recording_npm_node_gyp(host: &std::path::Path) -> std::path::PathBuf {
    let prefix = host.join("node's home");
    let node = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join("node"))
        .find(|candidate| candidate.is_file())
        .expect("node on PATH");
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::os::unix::fs::symlink(&node, prefix.join("bin").join("node")).unwrap();
    let node_gyp = prefix.join("lib/node_modules/npm/node_modules/node-gyp");
    std::fs::create_dir_all(node_gyp.join("bin")).unwrap();
    std::fs::write(node_gyp.join("bin").join("node-gyp.js"), RECORDING_NODE_GYP).unwrap();
    std::fs::write(
        node_gyp.join("package.json"),
        r#"{ "name": "node-gyp", "version": "11.2.0" }"#,
    )
    .unwrap();
    prefix.join("bin")
}

/// With no `node-gyp` among the project's packages and none named by the
/// caller, the build runs the one of the npm installed beside `node`.
#[cfg(unix)]
#[test]
fn bare_install_builds_a_binding_gyp_with_the_node_gyp_of_the_npm_beside_node() {
    let (project, _) = native_addon_project(r#"{ "name": "native-addon", "version": "1.0.0" }"#);
    let host = tempfile::tempdir().unwrap();
    let node_bin = node_with_recording_npm_node_gyp(host.path());

    let output = lpm(&project)
        .env("PATH", node_bin)
        .env_remove("npm_config_node_gyp")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("node-gyp.log"), "rebuild:install\n");
}

/// A script the project names gets npm's `node-gyp` as the implied build
/// does: after the project's own commands, and giving way to the script
/// the caller names.
#[cfg(unix)]
#[test]
fn a_script_the_project_names_finds_the_node_gyp_of_the_npm_beside_node() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(
        r#"{
            "name": "native-addon",
            "version": "1.0.0",
            "scripts": { "install": "node-gyp rebuild", "compile": "node-gyp configure" }
        }"#,
    );
    let host = tempfile::tempdir().unwrap();
    let node_bin = node_with_recording_npm_node_gyp(host.path());
    let run = |arguments: &[&str], named: Option<&std::path::Path>| {
        let mut command = lpm(&project);
        command.env("PATH", &node_bin).args(arguments);
        match named {
            Some(script) => command.env("npm_config_node_gyp", script),
            None => command.env_remove("npm_config_node_gyp"),
        };
        let output = command.output().expect("failed to run lpm");
        assert!(
            output.status.success(),
            "{arguments:?}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let log = project.read_file("node-gyp.log");
        std::fs::remove_file(project.path().join("node-gyp.log")).unwrap();
        log
    };
    let install = ["install", "--no-security-summary", "--no-skills"];

    assert_eq!(run(&install, None), "rebuild:install\n");
    assert_eq!(run(&["run", "compile"], None), "configure:compile\n");
    let commands = project.cache_dir().join("node-gyp-bin");
    let written: Vec<_> = std::fs::read_dir(&commands)
        .unwrap_or_else(|error| panic!("{}: {error}", commands.display()))
        .map(|entry| entry.unwrap().path().join("node-gyp"))
        .collect();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(written[0].is_file(), "{written:?}");

    project.write_file(
        "named-node-gyp.js",
        "require('fs').appendFileSync('node-gyp.log', `named ${process.argv.slice(2).join(' ')}\\n`);\n",
    );
    let named = project.path().join("named-node-gyp.js");
    assert_eq!(run(&["run", "compile"], Some(&named)), "named configure\n");

    let own = project.path().join("node_modules/.bin/node-gyp");
    project.write_file(
        "node_modules/.bin/node-gyp",
        "#!/bin/sh\necho \"the project's own $*\" >> node-gyp.log\n",
    );
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        run(&["run", "compile"], Some(&named)),
        "the project's own configure\n"
    );
}

#[test]
fn bare_install_leaves_a_binding_gyp_its_manifest_speaks_for_unbuilt() {
    for manifest in [
        r#"{ "name": "native-addon", "version": "1.0.0", "gypfile": false }"#,
        r#"{ "name": "native-addon", "version": "1.0.0", "scripts": { "install": "node -e 0" } }"#,
        r#"{ "name": "native-addon", "version": "1.0.0", "scripts": { "preinstall": "node -e 0" } }"#,
    ] {
        let (project, node_gyp) = native_addon_project(manifest);

        let output = install_native_addon_project(&project, &node_gyp);

        assert!(
            output.status.success(),
            "{manifest}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!project.path().join("node-gyp.log").exists(), "{manifest}");
    }
}

#[tokio::test]
async fn install_add_does_not_run_root_prepare_lifecycle() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "root-lifecycle-add",
            "version": "1.0.0",
            "scripts": {
                "prepare": "node record-root-lifecycle.js prepare"
            }
        }"#,
    );
    project.write_file(
        "record-root-lifecycle.js",
        r#"require('fs').appendFileSync('root-lifecycle.log', `${process.argv[2]}\n`);"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    assert!(
        output.status.success(),
        "installing a package should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project.file_exists("root-lifecycle.log"),
        "root prepare must not auto-run for `lpm install <pkg>`"
    );
}

#[test]
fn install_resolver_phase_colors_registry_host_when_color_is_forced() {
    let project = TempProject::empty(r#"{"name":"empty-install","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--color=always",
            "install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "empty install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Resolving dependencies from")
            && stderr.contains("\u{1b}[33m")
            && stderr.contains("\u{1b}[39m"),
        "resolver phase must color the registry host under --color=always, got:\n{stderr}"
    );
}

// ─── Auto-create + parent-dir walk for `lpm i <pkg>` ─────────────
//
// Match npm/pnpm/yarn/bun DX. `lpm i <pkg>` in a directory with no
// `package.json` and no ancestor `package.json` must create a minimal
// `{ "dependencies": {} }` manifest in cwd and install into it — not
// crash with a raw `IO error: No such file or directory`. And both
// bare `lpm install` and `lpm i <pkg>` must walk up to find a parent
// `package.json` instead of demanding the user be in the project
// root directory.

#[tokio::test]
async fn install_add_in_empty_dir_auto_creates_package_json() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    // Empty project: no package.json on disk.
    let project = TempProject::empty(r#"{"name":"placeholder","version":"0.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install in empty dir should auto-create package.json and succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    assert!(
        project.file_exists("package.json"),
        "lpm i <pkg> in an empty dir must auto-create package.json"
    );
    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("auto-created package.json must be valid JSON");
    assert!(
        pkg.get("dependencies").and_then(|d| d.get("ms")).is_some(),
        "auto-created package.json must record the installed package under dependencies: {pkg}"
    );

    assertions::assert_in_node_modules(project.path(), "ms");
}

#[tokio::test]
async fn install_add_walks_up_to_parent_package_json() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "parent-walk",
            "version": "1.0.0",
            "dependencies": {}
        }"#,
    );
    let child_dir = project.path().join("sample-child");
    std::fs::create_dir_all(&child_dir).unwrap();

    // Invoke `lpm i ms` from the child subdir (no package.json there).
    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(&child_dir);
    cmd.args(["install", "ms", "--no-security-summary", "--no-skills"]);
    let output = cmd.output().expect("failed to run lpm install");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm i <pkg> from child subdir must walk up to parent package.json:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Manifest update + node_modules MUST land in the parent, not the child.
    let parent_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        parent_pkg
            .get("dependencies")
            .and_then(|d| d.get("ms"))
            .is_some(),
        "parent package.json must record the new dependency: {parent_pkg}"
    );
    assert!(
        !child_dir.join("package.json").exists(),
        "child subdir must NOT have a stray package.json created — should use the parent's"
    );
    assert!(
        !child_dir.join("node_modules").exists(),
        "child subdir must NOT have node_modules — install targets the parent project root"
    );
    assertions::assert_in_node_modules(project.path(), "ms");
}

#[tokio::test]
async fn install_add_with_dist_tag_resolves_tagged_prerelease_and_saves_exact() {
    let mock = MockRegistry::start().await;
    let package_name = "dist-tag-save-policy";
    let stable_version = "1.9.0";
    let beta_version = "2.0.0-beta.2";

    let stable_tarball = make_tarball(package_name, stable_version);
    let beta_tarball = make_tarball(package_name, beta_version);
    let stable_integrity = compute_integrity(&stable_tarball);
    let beta_integrity = compute_integrity(&beta_tarball);
    let stable_tarball_url = mock.tarball_url(package_name, stable_version);
    let beta_tarball_url = mock.tarball_url(package_name, beta_version);

    let metadata = serde_json::json!({
        "name": package_name,
        "dist-tags": {
            "latest": stable_version,
            "beta": beta_version,
        },
        "versions": {
            stable_version: {
                "name": package_name,
                "version": stable_version,
                "dist": {
                    "tarball": stable_tarball_url,
                    "integrity": stable_integrity,
                },
                "dependencies": {},
            },
            beta_version: {
                "name": package_name,
                "version": beta_version,
                "dist": {
                    "tarball": beta_tarball_url,
                    "integrity": beta_integrity,
                },
                "dependencies": {},
            },
        },
        "time": {
            stable_version: "2025-01-01T00:00:00.000Z",
            beta_version: "2025-01-02T00:00:00.000Z",
        },
    });

    Mock::given(method("GET"))
        .and(path(format!("/{package_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(
            package_name,
            stable_version,
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(stable_tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(package_name, beta_version)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(beta_tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;

    let project = TempProject::empty(
        r#"{
            "name": "dist-tag-project-install",
            "version": "1.0.0",
            "dependencies": {}
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            &format!("{package_name}@beta"),
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install {package_name}@beta must succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let manifest: serde_json::Value = serde_json::from_str(&project.read_file("package.json"))
        .expect("package.json must stay valid json");
    assert_eq!(
        manifest["dependencies"][package_name],
        serde_json::Value::String(beta_version.to_string()),
        "dist-tag install must save the resolved prerelease exactly, not the latest stable"
    );

    let installed_pkg: serde_json::Value = serde_json::from_str(
        &project.read_file(&format!("node_modules/{package_name}/package.json")),
    )
    .expect("installed package.json must be valid json");
    assert_eq!(
        installed_pkg["version"],
        serde_json::Value::String(beta_version.to_string()),
        "node_modules must contain the dist-tag target version"
    );
}

async fn assert_install_range_prefers_satisfying_latest_dist_tag(resolver: Option<&str>) {
    let mock = MockRegistry::start().await;
    let package_name = "dist-tag-range-preference";
    let latest_version = "1.0.0-next.25";
    let higher_version = "1.0.0-next.28";
    let latest_tarball = make_tarball(package_name, latest_version);
    let higher_tarball = make_tarball(package_name, higher_version);
    let metadata = serde_json::json!({
        "name": package_name,
        "dist-tags": {
            "latest": latest_version,
            "next": higher_version,
        },
        "modified": "2025-01-02T00:00:00.000Z",
        "versions": {
            latest_version: {
                "name": package_name,
                "version": latest_version,
                "dist": {
                    "tarball": mock.tarball_url(package_name, latest_version),
                    "integrity": compute_integrity(&latest_tarball),
                },
                "dependencies": {},
            },
            higher_version: {
                "name": package_name,
                "version": higher_version,
                "dist": {
                    "tarball": mock.tarball_url(package_name, higher_version),
                    "integrity": compute_integrity(&higher_tarball),
                },
                "dependencies": {},
            },
        },
        "time": {
            latest_version: "2025-01-01T00:00:00.000Z",
            higher_version: "2025-01-02T00:00:00.000Z",
        },
    });
    mock.with_package_metadata_and_tarballs(
        package_name,
        metadata.clone(),
        &[
            (latest_version, latest_tarball),
            (higher_version, higher_tarball),
        ],
    )
    .await;
    mock.with_batch_metadata(vec![metadata]).await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "dist-tag-range-project",
            "version": "1.0.0",
            "dependencies": {{ "{package_name}": "^1.0.0-next.25" }}
        }}"#,
    ));
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    let mut command = lpm_with_registry(&project, &mock.url());
    command.args(["install", "--no-security-summary", "--no-skills"]);
    if let Some(resolver) = resolver {
        command.env("LPM_RESOLVER", resolver);
    }

    let output = command.output().expect("run range install");

    assert!(
        output.status.success(),
        "range install must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let installed: serde_json::Value = serde_json::from_str(
        &project.read_file(&format!("node_modules/{package_name}/package.json")),
    )
    .expect("installed package.json must parse");
    assert_eq!(installed["version"], serde_json::json!(latest_version));
}

#[tokio::test]
async fn install_range_prefers_satisfying_latest_dist_tag_over_higher_prerelease() {
    assert_install_range_prefers_satisfying_latest_dist_tag(None).await;
}

#[tokio::test]
async fn install_pubgrub_range_prefers_satisfying_latest_dist_tag_over_higher_prerelease() {
    assert_install_range_prefers_satisfying_latest_dist_tag(Some("pubgrub")).await;
}

#[tokio::test]
async fn install_bare_walks_up_to_parent_package_json() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "bare-parent-walk",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    let child_dir = project.path().join("nested").join("deeper");
    std::fs::create_dir_all(&child_dir).unwrap();

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(&child_dir);
    cmd.args(["install", "--no-security-summary", "--no-skills"]);
    let output = cmd.output().expect("failed to run lpm install");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "bare `lpm install` from nested subdir must walk up to parent package.json:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assertions::assert_in_node_modules(project.path(), "ms");
    assert!(
        !child_dir.join("node_modules").exists(),
        "nested subdir must NOT have its own node_modules — install targets the parent project root"
    );
}

// ─── audit-after-install ──────────────────────────────────────────
//
// Default OFF; opt in per-invocation via `--audit-after-install`, or
// globally via `LPM_AUDIT_AFTER_INSTALL=1` env / `auditAfterInstall =
// true` in `~/.lpm/config.toml`. The per-invocation flag pair
// (`--audit-after-install` / `--no-audit-after-install`) overrides
// the env + config. Findings are informational — install ALWAYS
// exits 0 if the install itself succeeded.

#[tokio::test]
async fn install_default_emits_no_audit_summary_line() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"audit-off","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(output.status.success(), "install must succeed: {combined}");
    assert!(
        !combined.contains("Audited"),
        "audit-after-install is default OFF — no `Audited` line should appear; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_with_audit_after_install_flag_appends_summary_line() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let project = TempProject::empty(
        r#"{"name":"audit-on","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install must succeed even when audit finds suspicious behavior:\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("Audited") && stderr.contains("run `lpm audit`"),
        "audit summary line missing; got stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn install_osv_outage_suppresses_audit_after_install_summary() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;
    Mock::given(method("POST"))
        .and(path("/v1/querybatch"))
        .respond_with(ResponseTemplate::new(503).set_body_string("maintenance"))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"audit-outage","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "audit-after-install outage must not fail a successful install: {stderr}"
    );
    assert!(
        !stderr.contains("Audited"),
        "incomplete audit must not emit zero-vulnerability summary: {stderr}"
    );
    assert!(
        stderr.contains("audit-after-install failed"),
        "audit outage should remain visible to operators: {stderr}"
    );
}

#[tokio::test]
async fn install_audit_after_install_counts_an_lpm_dependency_advisory_once() {
    let mock = MockRegistry::start().await;
    mount_wrapper_with_npm_dependency(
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
    let project = wrapper_project("1.0.0");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "install must succeed: {stderr}");
    assert!(
        stderr.contains("1 vulnerability") && stderr.contains("1 critical"),
        "the advisory on the LPM package's npm dependency counts once: {stderr}"
    );
    assert!(
        !stderr.contains(STALE_REGISTRY_ADVISORY),
        "a registry advisory the registry no longer serves must not be shown: {stderr}"
    );
}

#[tokio::test]
async fn install_without_audit_after_install_ignores_lpm_registry_advisories() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/test.ordinary-install-advisory";
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": package,
            "version": "1.0.0",
            "license": "MIT"
        }),
        &[],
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
                },
                "_vulnerabilities": [{
                    "id": "LPM-ADV-ORDINARY-INSTALL",
                    "summary": "must stay behind audit-after-install",
                    "severity": "critical"
                }],
                "_securityFindings": [{
                    "severity": "critical",
                    "description": "ordinary install must not show this registry finding"
                }]
            }
        }
    });
    mock.with_package_metadata_and_tarballs(package, metadata, &[("1.0.0", tarball)])
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"ordinary-install-advisory","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills"])
        .output()
        .expect("failed to run ordinary install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "install must succeed: {stderr}");
    assert!(
        !stderr.contains("critical vulnerability")
            && !stderr.contains("ordinary install must not show this registry finding")
            && !stderr.contains("Security summary"),
        "ordinary install must not surface registry advisories: {stderr}"
    );
}

#[tokio::test]
async fn install_audit_after_install_preserves_individual_critical_findings() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/test.audit-critical-parity";
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": package,
            "version": "1.0.0",
            "license": "MIT"
        }),
        &[],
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
                },
                "_vulnerabilities": [{
                    "id": "LPM-ADV-CRITICAL-CACHED",
                    "summary": "a registry advisory no longer served",
                    "severity": "critical"
                }],
                "_securityFindings": [
                    {
                        "severity": "critical",
                        "description": "critical registry analysis finding"
                    },
                    {
                        "severity": "critical",
                        "description": "second critical registry analysis finding"
                    }
                ]
            }
        }
    });
    mock.with_package_metadata_and_tarballs(package, metadata, &[("1.0.0", tarball)])
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"audit-critical-parity","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run install with audit-after-install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "install must succeed: {stderr}");
    for expected in [
        "2 critical",
        "critical registry analysis finding",
        "second critical registry analysis finding",
    ] {
        assert!(
            stderr.contains(expected),
            "audit-after-install must preserve {expected:?}: {stderr}"
        );
    }
    assert!(
        !stderr.contains("LPM-ADV-CRITICAL-CACHED"),
        "a registry advisory the registry no longer serves must not be shown: {stderr}"
    );

    let json_project = TempProject::empty(&format!(
        r#"{{"name":"audit-critical-parity-json","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#
    ));
    let json_output = lpm_with_registry(&json_project, &mock.url())
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to rerun audit-enabled install in JSON mode");
    assert!(
        json_output.status.success(),
        "JSON install must succeed: {}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json_output.stdout)
        .expect("audit-enabled install must emit valid JSON");
    insta::assert_json_snapshot!(
        "install_audit_after_install_critical_findings_json",
        &envelope["audit_summary"],
        {
            ".elapsed_ms" => "[DURATION]",
        }
    );
}

#[tokio::test]
async fn install_no_audit_after_install_overrides_env() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"audit-env-off","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_AUDIT_AFTER_INSTALL", "1")
        .args([
            "install",
            "--no-audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(output.status.success(), "install must succeed: {combined}");
    assert!(
        !combined.contains("Audited"),
        "`--no-audit-after-install` must beat `LPM_AUDIT_AFTER_INSTALL=1`; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_env_audit_after_install_appends_summary_line() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let project = TempProject::empty(
        r#"{"name":"audit-env-on","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .env("LPM_AUDIT_AFTER_INSTALL", "1")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "install must succeed:\n{stderr}");
    assert!(
        stderr.contains("Audited"),
        "LPM_AUDIT_AFTER_INSTALL=1 must enable the audit summary line; got stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn install_audit_after_install_attaches_summary_to_json_envelope() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let project = TempProject::empty(
        r#"{"name":"audit-json","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    assert!(output.status.success(), "install must succeed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json must emit a parseable envelope");
    let summary = envelope
        .get("audit_summary")
        .expect("audit_summary field must appear on the install envelope when opted in");
    // Shape contract — every field must be present and numeric.
    for key in &[
        "packages_audited",
        "vulnerabilities",
        "suspicious",
        "elapsed_ms",
    ] {
        assert!(
            summary.get(key).is_some_and(|v| v.is_number()),
            "audit_summary.{key} must be a number; got envelope:\n{stdout}"
        );
    }
    let severity_counts = summary
        .get("severity_counts")
        .and_then(serde_json::Value::as_object)
        .expect("audit_summary.severity_counts must be an object");
    for severity in ["critical", "high", "moderate", "low", "info"] {
        assert!(
            severity_counts
                .get(severity)
                .is_some_and(serde_json::Value::is_number),
            "audit_summary.severity_counts.{severity} must be numeric: {stdout}"
        );
    }
    assert!(
        summary
            .get("critical_findings")
            .is_some_and(serde_json::Value::is_array),
        "audit_summary.critical_findings must be an array: {stdout}"
    );
    insta::assert_json_snapshot!("install_audit_after_install_json_summary", summary, {
        ".elapsed_ms" => "[DURATION]",
    });
    // Human stderr must NOT carry the `! Audited …` line in JSON mode.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Audited"),
        "human audit line must be suppressed under --json; got stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn install_audit_after_install_enabled_via_config_file() {
    // Locks the third precedence tier — `~/.lpm/config.toml >
    // audit-after-install = true`. Without this test, the chain
    // documented in `lpm install --help` and config-toml.mdx has an
    // untested rung; only CLI flag + env are otherwise exercised.
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let project = TempProject::empty(
        r#"{"name":"audit-cfg-on","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    // Seed `<home>/.lpm/config.toml` with `audit-after-install = true`.
    // No CLI flag, no env var — only the config-file rung resolves to
    // true. The audit line MUST still fire.
    let cfg_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("config.toml"), "audit-after-install = true\n").unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "install must succeed:\n{stderr}");
    assert!(
        stderr.contains("Audited"),
        "`audit-after-install = true` in config.toml must enable the audit summary line; \
         got stderr:\n{stderr}"
    );
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn install_audit_after_install_failure_does_not_fail_install() {
    // Locks the "audit findings are informational only" contract.
    // When the audit pass errors mid-flight — network outage, store-
    // lock contention, lockfile corruption, etc. — the install
    // pipeline MUST still exit 0 and MUST NOT attach `audit_summary`
    // to the JSON envelope. The wrapper at the audit call site in
    // `run_with_options_under_store_lock` owns this contract; this
    // test pins it.
    //
    // Failure injection uses `LPM_TEST_AUDIT_AFTER_INSTALL_FAIL=1`,
    // honored only by debug builds. The trigger is owned by
    // `maybe_test_audit_after_install_should_fail` in install.rs.
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"audit-fail","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TEST_AUDIT_AFTER_INSTALL_FAIL", "1")
        .args([
            "--json",
            "install",
            "--audit-after-install",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install MUST exit 0 even when audit-after-install errors — findings are \
         informational only; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .expect("install --json must emit a parseable envelope even when audit fails");
    assert!(
        envelope.get("audit_summary").is_none(),
        "audit_summary MUST be absent from the envelope when the audit pass errored — \
         partial / placeholder counts would mislead operators. Envelope:\n{stdout}"
    );
    assert!(
        !stderr.contains("Audited"),
        "human audit advisory line MUST NOT fire when the audit pass errored; \
         got stderr:\n{stderr}"
    );
}

#[test]
fn install_audit_after_install_flags_are_mutually_exclusive() {
    let project =
        TempProject::empty(r#"{"name":"flag-conflict","version":"1.0.0","dependencies":{}}"#);
    let output = lpm(&project)
        .args([
            "install",
            "--audit-after-install",
            "--no-audit-after-install",
        ])
        .output()
        .expect("failed to run lpm install");
    assert!(
        !output.status.success(),
        "parse layer must reject passing both flags simultaneously"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot be used with"),
        "expected parse conflict message; got stderr:\n{stderr}"
    );
}

// ─── Empty Dependencies ──────────────────────────────────────────

#[test]
fn install_with_no_dependencies_succeeds() {
    let project = TempProject::empty(
        r#"{
        "name": "empty-deps",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "install with empty deps failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        combined.contains("No dependencies") || combined.contains("up to date"),
        "expected 'No dependencies' or 'up to date' message, got:\n{combined}"
    );
}

#[test]
fn install_keeps_lpm_state_out_of_git_without_a_project_gitignore() {
    let project =
        TempProject::empty(r#"{"name":"state-ignored","version":"1.0.0","dependencies":{}}"#);

    let output = lpm(&project).args(["install"]).output().unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file(".lpm/.gitignore"),
        "# LPM's machine-local state. Nothing here belongs in git.\n*\n"
    );
    assert!(!project.file_exists(".gitignore"));
}

#[test]
fn install_removes_the_entries_older_installs_appended_to_gitignore() {
    let project =
        TempProject::empty(r#"{"name":"legacy-entries","version":"1.0.0","dependencies":{}}"#);
    project.write_file(
        ".gitignore",
        "node_modules/\n\n# LPM wrapper tree (auto-generated)\n.lpm/wrappers/\n\n# LPM hoisted state (auto-generated)\n.lpm/hoisted/\n\n# LPM Agent Skills (auto-generated)\n.lpm/skills/\n",
    );

    let output = lpm(&project).args(["install"]).output().unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file(".gitignore"), "node_modules/\n");
    assert!(project.file_exists(".lpm/.gitignore"));
}

/// Single-writer ownership pin: the empty-deps short-circuit at the
/// top of `run_with_options_under_store_lock` MUST emit a v6
/// `.lpm/install-hash` (3 lines: `<hash>\nm:<pkg_ns>:<lock_ns>\nl:<mode>\n`)
/// just like the canonical end-of-function path. Pre-fix the
/// short-circuit returned without writing anything, and `dev.rs`
/// covered the gap by writing a single-line bare hash post-install
/// — which clobbered v6 metadata on the canonical path AND used
/// stale pre-install state. With the install pipeline owning every
/// successful exit, a freshly installed empty-deps project lands
/// the same v6 shape any other install does.
#[test]
fn empty_deps_install_writes_v6_install_hash() {
    let project = TempProject::empty(
        r#"{
        "name": "empty-deps-hash",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install");
    assert!(
        output.status.success(),
        "install with empty deps failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let install_hash = project.path().join(".lpm").join("install-hash");
    assert!(
        install_hash.exists(),
        "empty-deps install must write `.lpm/install-hash` — pre-fix the \
         short-circuit returned without writing and `dev.rs` covered the \
         gap with a stale single-line hash"
    );
    let content = std::fs::read_to_string(&install_hash).expect("install-hash readable");
    let lines: Vec<&str> = content.lines().collect();
    assert!(
        lines.len() >= 3,
        "v6 install-hash must have at least 3 lines (hash + `m:` + `l:`), got:\n{content}"
    );
    assert!(
        !lines[0].is_empty() && lines[0].chars().all(|c| c.is_ascii_hexdigit()),
        "line 1 must be a non-empty hex hash, got {:?}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("m:"),
        "line 2 must start with `m:` (mtime line), got {:?}",
        lines[1]
    );
    assert!(
        lines[2] == "l:linked" || lines[2] == "l:isolated" || lines[2] == "l:hoisted",
        "line 3 must be `l:linked`, `l:isolated`, or `l:hoisted`, got {:?}",
        lines[2]
    );
}

#[test]
fn empty_deps_second_install_is_up_to_date() {
    let project = TempProject::empty(
        r#"{
        "name": "empty-deps-fresh",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let first = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run first lpm install");
    assert!(
        first.status.success(),
        "first empty-deps install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    assert!(
        project.path().join("lpm.lock").is_file(),
        "empty-deps install must materialize lpm.lock for freshness"
    );
    assert!(
        project.path().join("node_modules").is_dir(),
        "empty-deps install must materialize node_modules for freshness"
    );

    let second = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run second lpm install");
    assert!(
        second.status.success(),
        "second empty-deps install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    assert!(
        combined.contains("up to date"),
        "expected second empty-deps install to hit freshness fast path, got:\n{combined}"
    );
}

#[tokio::test]
async fn install_empty_graph_removes_links_for_the_last_dependency() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{
        "name": "remove-last-dependency",
        "version": "1.0.0",
        "dependencies": { "ms": "2.1.3" }
    }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to install the initial dependency");
    assert!(
        first.status.success(),
        "initial install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assertions::assert_in_node_modules(project.path(), "ms");

    project.write_file(
        "package.json",
        r#"{
        "name": "remove-last-dependency",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );
    let second = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to install the empty graph");

    assert!(
        second.status.success(),
        "empty-graph install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        !project.path().join("node_modules/ms").exists(),
        "installing an empty graph must remove the final stale dependency link\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
}

#[test]
fn bare_install_with_importer_snapshot_stays_fresh_without_binary_lockfile() {
    let project = TempProject::empty(
        r#"{
        "name": "empty-deps-lockb-refresh",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let first = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run first lpm install");
    assert!(
        first.status.success(),
        "first empty-deps install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "LPM CLI no longer writes lpm.lockb"
    );

    let second = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run second lpm install");
    assert!(
        second.status.success(),
        "second install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "a repeated install must not write lpm.lockb either"
    );
    let second_output = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        second_output.contains("up to date"),
        "the absent lpm.lockb must not invalidate freshness:\n{second_output}"
    );

    let doctor = lpm(&project)
        .args(["doctor"])
        .output()
        .expect("failed to run lpm doctor");
    let doctor_output = format!(
        "{}{}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );
    assert!(
        !doctor_output.contains("lpm.lockb missing"),
        "doctor must not ask for an lpm.lockb:\n{doctor_output}"
    );
}

// ─── install-time warning for `pnpm.overrides` ─────

/// A project with `pnpm.overrides` but no LPM-readable equivalent
/// must produce a stderr warning suggesting `lpm migrate`. Diff-aware:
#[tokio::test]
async fn install_honors_pnpm_overrides_directly_without_drift_warning() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "leaf-pkg",
        "1.1.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("leaf-pkg", "1.0.0")),
            ),
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball("leaf-pkg", "1.1.0")),
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "parent-pkg",
            "version": "1.0.0",
            "dependencies": { "leaf-pkg": "1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
        "name": "pnpm-overrides-direct",
        "version": "1.0.0",
        "dependencies": {
            "parent-pkg": "1.0.0"
        },
        "pnpm": {
            "overrides": {
                "leaf-pkg": "1.1.0"
            }
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "install with pnpm.overrides should succeed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("LPM doesn't honor") && !stderr.contains("`pnpm.overrides`"),
        "pnpm.overrides is honored directly and must not emit drift warning:\n{stderr}"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("version = \"1.1.0\"")
            && !lockfile.contains("name = \"leaf-pkg\"\nversion = \"1.0.0\""),
        "expected leaf-pkg overridden to 1.1.0 via pnpm.overrides:\n{lockfile}"
    );
}

#[tokio::test]
async fn install_lpm_overrides_takes_precedence_over_pnpm_overrides() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "leaf-pkg",
        "1.2.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("leaf-pkg", "1.0.0")),
            ),
            (
                "1.1.0",
                serde_json::json!({}),
                Some(make_tarball("leaf-pkg", "1.1.0")),
            ),
            (
                "1.2.0",
                serde_json::json!({}),
                Some(make_tarball("leaf-pkg", "1.2.0")),
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "parent-pkg",
            "version": "1.0.0",
            "dependencies": { "leaf-pkg": "1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
        "name": "pnpm-overrides-precedence",
        "version": "1.0.0",
        "dependencies": {
            "parent-pkg": "1.0.0"
        },
        "pnpm": {
            "overrides": { "leaf-pkg": "1.1.0" }
        },
        "lpm": {
            "overrides": { "leaf-pkg": "1.2.0" }
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "install should succeed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("LPM doesn't honor"),
        "must not emit drift warning:\n{stderr}"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("version = \"1.2.0\""),
        "lpm.overrides must win over pnpm.overrides:\n{lockfile}"
    );
}

// ─── install-time warning for `pnpm.patchedDependencies` ─

/// `pnpm.patchedDependencies` declared without an LPM-readable
/// equivalent must produce the diff-aware install warning. Same shape
/// as the overrides warning, separate message body so users can tell
/// which surface is dropping.
#[test]
fn install_warns_when_pnpm_patches_dropped() {
    let project = TempProject::empty(
        r#"{
        "name": "patches-drift",
        "version": "1.0.0",
        "dependencies": {},
        "pnpm": {
            "patchedDependencies": {
                "react@18.0.0": "patches/react@18.0.0.patch"
            }
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`pnpm.patchedDependencies`") && stderr.contains("LPM doesn't honor"),
        "expected stderr warning, got:\n{stderr}"
    );
    assert!(
        stderr.contains("lpm migrate"),
        "warning should suggest lpm migrate, got:\n{stderr}"
    );
}

/// Diff-aware: when `lpm.patchedDependencies` already covers all
/// `pnpm.patchedDependencies` keys with matching paths, the warning
/// must silence (post-migrate steady state).
#[test]
fn install_pnpm_patches_warning_silent_when_lpm_side_covers_paths() {
    let project = TempProject::empty(
        r#"{
        "name": "patches-steady-state",
        "version": "1.0.0",
        "dependencies": {},
        "pnpm": {
            "patchedDependencies": {
                "react@18.0.0": "patches/react@18.0.0.patch"
            }
        },
        "lpm": {
            "patchedDependencies": {
                "react@18.0.0": {
                    "path": "patches/react@18.0.0.patch",
                    "originalIntegrity": "sha512-x"
                }
            }
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !(stderr.contains("`pnpm.patchedDependencies`") && stderr.contains("LPM doesn't honor")),
        "warning must silence post-migrate, got:\n{stderr}"
    );
}

/// Divergent path: same key in both surfaces but different paths means
/// LPM isn't honoring pnpm's intent — warning must fire.
#[test]
fn install_warns_when_pnpm_and_lpm_patch_paths_diverge() {
    let project = TempProject::empty(
        r#"{
        "name": "patches-drift-target",
        "version": "1.0.0",
        "dependencies": {},
        "pnpm": {
            "patchedDependencies": {
                "react@18.0.0": "patches/react@18.0.0.patch"
            }
        },
        "lpm": {
            "patchedDependencies": {
                "react@18.0.0": {
                    "path": "vendor/different.patch",
                    "originalIntegrity": "sha512-x"
                }
            }
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`pnpm.patchedDependencies`") && stderr.contains("LPM doesn't honor"),
        "divergent path must fire the warning, got:\n{stderr}"
    );
}

/// `--json` mode silences the warning.
#[test]
fn install_pnpm_patches_warning_silenced_under_json() {
    let project = TempProject::empty(
        r#"{
        "name": "patches-drift-json",
        "version": "1.0.0",
        "dependencies": {},
        "pnpm": {
            "patchedDependencies": {
                "react@18.0.0": "patches/react@18.0.0.patch"
            }
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("failed to run lpm install --json");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !(stderr.contains("`pnpm.patchedDependencies`") && stderr.contains("LPM doesn't honor")),
        "warning must be silenced under --json, got:\n{stderr}"
    );
}

// ─── --force Bypasses Fast Path ──────────────────────────────────

#[test]
fn install_force_bypasses_up_to_date() {
    let project = TempProject::empty(
        r#"{
        "name": "force-test",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    // First install
    lpm(&project).args(["install"]).assert().success();

    // Force install should NOT say up-to-date
    let output = lpm(&project)
        .args(["install", "--force"])
        .output()
        .expect("failed to run forced install");

    assert!(output.status.success());
}

// ─── Real Install: Single Package via Mock Registry ──────────────

#[tokio::test]
async fn install_single_package_via_mock_registry() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");

    // Mount package metadata + tarball
    mock.with_package("ms", "2.1.3", &tarball).await;

    // Mount batch-metadata (the install pipeline calls this first)
    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "install-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "install with mock registry failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Verify lockfile was created
    assertions::assert_lockfile_exists(project.path());
    assertions::assert_lockfile_contains(project.path(), "ms");

    // Verify node_modules was populated
    assertions::assert_node_modules_exists(project.path());
    assertions::assert_in_node_modules(project.path(), "ms");
}

// ─── JSON Envelope Snapshot ──────────────────────────────────────

/// Install one package with `--json` and snapshot the envelope shape.
///
/// Locks the structural contract of `lpm install --json` for the
/// dashboard / CI integrations that consume it: top-level
/// `success` / `count` / `packages[]` / `up_to_date` etc. plus the
/// per-package shape under `packages`. Highly-variable fields
/// (`duration_ms`, integrity hashes, resolver-internal counters) are
/// redacted to keep the snapshot stable across runs and across
/// resolver-internal refactors.
#[tokio::test]
async fn install_json_envelope_with_one_package_matches_snapshot() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"snap-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    // pin to `LPM_LINKER=isolated` so the JSON
    // envelope's `symlinked` count stays stable across the default
    // flip. The 4f flip moved `LinkerMode::default()` to Hoisted,
    // which produces 0 root-level symlinks (real dirs flat in
    // `node_modules/`); isolated produces 2 (one per direct dep
    // root + scope). The snapshot is pinning the envelope SHAPE,
    // not the linker behavior — pinning the linker keeps the shape
    // assertion meaningful.
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .env("LPM_LINKER", "isolated")
        .output()
        .expect("failed to run lpm install --json");
    assert!(output.status.success(), "install --json failed: {output:?}");

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("install --json stdout must be valid JSON; got non-JSON output (mixed with logs?)");
    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert!(
        envelope.get("timing").is_none(),
        "default install --json must omit opt-in timing diagnostics; got {envelope:#}"
    );
    assert_eq!(envelope["overrides_fingerprint"], serde_json::Value::Null);
    assert_eq!(envelope["patches_fingerprint"], serde_json::Value::Null);
    assert_eq!(envelope["blocked_set_fingerprint"], serde_json::Value::Null);

    // Prefetch can populate the store before authoritative fetch accounting.
    let downloaded = envelope["downloaded"].as_u64().unwrap();
    let cached = envelope["cached"].as_u64().unwrap();
    assert_eq!(downloaded + cached, 1);
    assert_eq!(
        envelope["counts"]["authoritative_fetch_candidate_count"],
        downloaded
    );
    assert_eq!(envelope["counts"]["store_reuse_observation_count"], cached);

    insta::with_settings!({
        filters => vec![
            // Mock registry URL (dynamic port) → [REGISTRY]
            (r"http://127\.0\.0\.1:\d+", "[REGISTRY]"),
            // Temp HOME / project / store paths → [TEMP]
            (r#"/var/folders/[^"\s]+"#, "[TEMP]"),
            (r#"/private/var/folders/[^"\s]+"#, "[TEMP]"),
            (r#"/tmp/[^"\s]+"#, "[TEMP]"),
        ],
    }, {
        insta::assert_json_snapshot!("install_json_envelope_one_package", envelope, {
            // High-variance numeric / hash fields — locking values would
            // make the snapshot a flake magnet.
            ".duration_ms" => "[DURATION]",
            ".downloaded" => "[FETCH_CANDIDATES]",
            ".cached" => "[STORE_REUSE]",
            ".counts.authoritative_fetch_candidate_count" => "[FETCH_CANDIDATES]",
            ".counts.store_reuse_observation_count" => "[STORE_REUSE]",
            ".packages[].integrity" => "[INTEGRITY]",
            ".packages[].duration_ms" => "[DURATION]",
            // Resolver-arm telemetry counters vary by route mode + arm.
            ".resolver" => "[RESOLVER]",
            ".cache" => "[CACHE]",
        });
    });
}

#[tokio::test]
async fn install_json_timing_flag_exposes_waterfall_without_detail() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"timing-flag-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install --json --timing");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install --json --timing failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json --timing must emit parseable JSON");

    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert!(
        envelope["timing"]["waterfall"].is_object(),
        "--timing must emit timing.waterfall; got {envelope:#}"
    );
    assert_eq!(envelope["timing"]["scope"], "target");
    assert_eq!(envelope["timing"]["work_is_cumulative"], false);
    assert_eq!(envelope["timing"]["phase_aggregation"], "target_wall_clock");
    assert_eq!(envelope["timing"]["waterfall"]["commit_wait_ms"], 0);
    assert_eq!(
        envelope["timing"]["waterfall"]["pre_fetch_ms"],
        envelope["timing"]["waterfall"]["post_resolve_work_ms"]
    );
    assert_eq!(envelope["counts"]["scope"], "target");
    assert_eq!(
        envelope["counts"]["store_reuse_may_include_same_command_population"],
        true
    );
    assert!(
        envelope["counts"]["linker_entry_created_count"].is_number(),
        "counts must distinguish linker entry creation from project links: {envelope:#}"
    );
    assert!(
        envelope["timing"].get("detail").is_none(),
        "--timing alone must not emit timing.detail; got {envelope:#}"
    );
}

#[tokio::test]
async fn install_json_timing_env_exposes_waterfall_without_detail() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"timing-env-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING", "1")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run LPM_TIMING=1 lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "LPM_TIMING=1 install --json failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .expect("LPM_TIMING=1 install --json must emit parseable JSON");

    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert!(
        envelope["timing"]["waterfall"].is_object(),
        "LPM_TIMING=1 must emit timing.waterfall; got {envelope:#}"
    );
    assert!(
        envelope["timing"].get("detail").is_none(),
        "LPM_TIMING=1 must not emit timing.detail; got {envelope:#}"
    );
}

#[tokio::test]
async fn warm_installs_parse_the_lockfile_and_index_the_store_once() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"parse-once-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let install_detail = || -> serde_json::Value {
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_TIMING_DETAIL", "1")
            .args(["install", "--json", "--no-security-summary", "--no-skills"])
            .output()
            .expect("failed to run lpm install --json");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "install --json failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");
        envelope["timing"]["detail"].clone()
    };
    install_detail();

    let up_to_date = install_detail();
    assert_eq!(
        up_to_date["lockfile"]["parse_count"], 1,
        "an up-to-date install parsed lpm.lock more than once: {up_to_date:#}"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.path().join(".lpm")).unwrap();
    let warm = install_detail();
    assert_eq!(
        warm["lockfile"]["parse_count"], 1,
        "a warm install parsed lpm.lock more than once: {warm:#}"
    );
    assert!(
        warm["lockfile"]["reuse_count"].as_u64().unwrap_or_default() > 0,
        "a warm install must read lpm.lock from several phases: {warm:#}"
    );
    assert_eq!(
        warm["tail"]["baseline_index_build_count"], 0,
        "an unpatched warm install should build its baseline index in memory without walking disk: {warm:#}"
    );
}

#[tokio::test]
async fn fresh_checkouts_resolve_from_stored_metadata_projections() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "projected-dep", "version": "1.2.0"}),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"projection-install","version":"1.0.0","dependencies":{"projected-dep":"^1.0.0"}}"#,
    );
    let install = || -> (serde_json::Value, String) {
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_TIMING_DETAIL", "trace")
            .args(["install", "--json", "--no-security-summary", "--no-skills"])
            .output()
            .expect("failed to run lpm install --json");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "install --json failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");
        let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
        (
            envelope["timing"]["detail"]["resolve"]["metadata_fetch"].clone(),
            lockfile,
        )
    };

    let (first, first_lockfile) = install();
    assert_eq!(first["routes"]["npm_direct"], 1, "{first:#}");
    assert_eq!(
        first["projection_hit_count"], 0,
        "a cold install has no stored projections: {first:#}"
    );
    for generated in ["node_modules", ".lpm"] {
        std::fs::remove_dir_all(project.path().join(generated)).unwrap();
    }
    for lockfile in ["lpm.lock", "lpm.lockb"] {
        let _ = std::fs::remove_file(project.path().join(lockfile));
    }

    let (checkout, checkout_lockfile) = install();
    assert_eq!(
        checkout["projection_hit_count"], 1,
        "a fresh checkout decoded the cached history instead of its projection: {checkout:#}"
    );
    assert_eq!(checkout_lockfile, first_lockfile);
}

#[tokio::test]
async fn install_json_timing_detail_env_exposes_install_substage_probes() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"timing-detail-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING_DETAIL", "1")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install --json failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");

    let detail = envelope["timing"]["detail"]
        .as_object()
        .unwrap_or_else(|| panic!("LPM_TIMING_DETAIL=1 must emit timing.detail; got {envelope:#}"));
    assert!(
        envelope["timing"]["waterfall"].get("detail").is_none(),
        "detail belongs under timing.detail, not timing.waterfall.detail; got {envelope:#}"
    );
    assert!(detail.get("setup").is_some(), "missing detail.setup");
    assert!(detail.get("fetch").is_some(), "missing detail.fetch");
    assert!(detail.get("link").is_some(), "missing detail.link");
    assert!(detail.get("tail").is_some(), "missing detail.tail");
    assert!(
        detail.get("trace").is_none(),
        "trace-only package rankings must stay out of LPM_TIMING_DETAIL=1"
    );

    let metadata = detail["metadata"]
        .as_array()
        .unwrap_or_else(|| panic!("detail.metadata must be an array; got {detail:#?}"));
    assert!(
        metadata.iter().any(|entry| entry["purpose"] == "resolve"),
        "metadata detail must include resolve attribution; got {metadata:#?}"
    );
    for field in [
        "rpc_ms",
        "rpc_count",
        "cache_hit_count",
        "cache_miss_count",
        "request_count",
        "unique_package_count",
        "duplicate_request_count",
    ] {
        assert!(
            metadata.iter().all(|entry| entry[field].is_number()),
            "metadata entries must expose numeric {field}; got {metadata:#?}"
        );
    }

    let tail = detail["tail"]
        .as_object()
        .unwrap_or_else(|| panic!("detail.tail must be an object; got {detail:#?}"));
    for field in [
        "blocked_metadata_ms",
        "trust_snapshot_ms",
        "lockfile_write_ms",
        "lockfile_write_count",
        "build_state_write_ms",
        "build_state_write_count",
        "audit_after_install_ms",
        "other_ms",
    ] {
        assert!(
            tail.get(field).is_some_and(serde_json::Value::is_number),
            "detail.tail.{field} must be numeric; got {tail:#?}"
        );
    }

    assert!(
        detail["resolve"]["policy"]["release_age"].is_object(),
        "detail.resolve.policy.release_age must be an object"
    );
    assert!(
        detail["resolve"]["policy"]["trust"].is_object(),
        "detail.resolve.policy.trust must be an object"
    );
    for field in ["wall_ms", "initial_batch_ms", "other_ms"] {
        assert!(
            detail["resolve"][field].is_number(),
            "detail.resolve.{field} must be numeric; got {detail:#?}"
        );
    }
    assert!(
        detail["resolve"]["metadata"].is_object(),
        "detail.resolve.metadata must summarize resolve metadata counters; got {detail:#?}"
    );
    assert!(
        detail["resolve"].get("metadata_fetch").is_none(),
        "trace-only metadata fetch package attribution must stay out of LPM_TIMING_DETAIL=1"
    );
    assert!(
        detail["resolve"]["scheduler"].is_object(),
        "detail.resolve.scheduler must expose resolver wait/fanout counters; got {detail:#?}"
    );
    let peer = &detail["resolve"]["peer"];
    for field in [
        "non_empty_pass_count",
        "requirement_count",
        "unique_requirement_count",
        "repeated_requirement_count",
        "group_count",
        "already_satisfied_group_count",
        "classified_group_count",
        "skipped_opt_out_group_count",
        "resolution_cache_hit_count",
        "resolution_cache_miss_count",
        "manifest_lookup_count",
        "manifest_wait_ms",
        "processing_ms",
        "synthesized_edge_count",
        "edge_visits_per_allocated_node",
    ] {
        assert!(
            peer[field].is_number(),
            "detail.resolve.peer.{field} must be numeric; got {peer:#?}"
        );
    }
    assert_eq!(peer["scope"], "resolver_pass");
    assert_eq!(peer["work_is_cumulative"], true);
    assert_eq!(peer["processing_excludes_manifest_wait"], true);
    insta::assert_json_snapshot!("install_json_timing_peer_resolution", peer);
    let dispatcher_contract = serde_json::json!({
        "summary": envelope["timing"]["resolve"]["dispatcher"],
        "detail": detail["resolve"]["scheduler"]["dispatcher"],
    });
    assert_eq!(
        envelope["timing"]["resolve"]["metadata_dispatcher"],
        dispatcher_contract["summary"]
    );
    assert_eq!(
        detail["resolve"]["scheduler"]["metadata_dispatcher"],
        dispatcher_contract["detail"]
    );
    for surface in ["summary", "detail"] {
        let dispatcher = &dispatcher_contract[surface];
        for field in [
            "rpc_count",
            "configured_fanout",
            "exact_document_fanout",
            "inflight_high_water",
            "active_fetch_high_water",
            "pending_high_water",
            "semaphore_wait_count",
            "semaphore_wait_ms",
            "parked_max_depth",
            "tarball_dispatched",
            "selected_version_event_count",
            "peer_prefetch_count",
        ] {
            assert!(
                dispatcher[field].is_number(),
                "{surface} dispatcher field {field} must be numeric; got {dispatcher:#?}"
            );
        }
        assert_eq!(
            dispatcher["inflight_high_water"], dispatcher["active_fetch_high_water"],
            "{surface} compatibility alias must match active fetch high-water",
        );
        assert_eq!(dispatcher["scope"], "resolver_pass");
        assert_eq!(dispatcher["kind"], "metadata");
        assert_eq!(dispatcher["concurrency_scope"], "resolver_pass");
        assert_eq!(dispatcher["tarball_downloads_included"], false);
    }
    insta::assert_json_snapshot!("install_json_timing_dispatcher_concurrency", dispatcher_contract, {
        ".summary.rpc_count" => "[COUNT]",
        ".summary.configured_fanout" => "[COUNT]",
        ".summary.exact_document_fanout" => "[COUNT]",
        ".summary.inflight_high_water" => "[COUNT]",
        ".summary.active_fetch_high_water" => "[COUNT]",
        ".summary.pending_high_water" => "[COUNT]",
        ".summary.semaphore_wait_count" => "[COUNT]",
        ".summary.semaphore_wait_ms" => "[DURATION]",
        ".summary.parked_max_depth" => "[COUNT]",
        ".summary.tarball_dispatched" => "[COUNT]",
        ".summary.selected_version_event_count" => "[COUNT]",
        ".summary.peer_prefetch_count" => "[COUNT]",
        ".detail.rpc_count" => "[COUNT]",
        ".detail.configured_fanout" => "[COUNT]",
        ".detail.exact_document_fanout" => "[COUNT]",
        ".detail.inflight_high_water" => "[COUNT]",
        ".detail.active_fetch_high_water" => "[COUNT]",
        ".detail.pending_high_water" => "[COUNT]",
        ".detail.semaphore_wait_count" => "[COUNT]",
        ".detail.semaphore_wait_ms" => "[DURATION]",
        ".detail.parked_max_depth" => "[COUNT]",
        ".detail.tarball_dispatched" => "[COUNT]",
        ".detail.selected_version_event_count" => "[COUNT]",
        ".detail.peer_prefetch_count" => "[COUNT]",
    });
    assert!(
        detail["resolve"]["cpu"].is_object(),
        "detail.resolve.cpu must expose parser/resolver CPU counters; got {detail:#?}"
    );
    assert!(
        metadata
            .iter()
            .all(|entry| entry.get("top_duplicate_packages").is_none()),
        "trace-only duplicate package rankings must stay out of LPM_TIMING_DETAIL=1"
    );
    let fetch = detail["fetch"]
        .as_object()
        .unwrap_or_else(|| panic!("detail.fetch must be an object; got {detail:#?}"));
    assert!(
        fetch["stage"].is_object(),
        "detail.fetch.stage must expose fetch-stage wall attribution; got {fetch:#?}"
    );
    assert!(
        fetch["counts"].is_object(),
        "detail.fetch.counts must expose cache/download/link dispatch counters; got {fetch:#?}"
    );
    assert!(
        fetch["classification"].is_object(),
        "detail.fetch.classification must expose cache-classification branch timing; got {fetch:#?}"
    );
    assert!(
        fetch["breakdown"].is_object(),
        "detail.fetch.breakdown must retain the per-download breakdown; got {fetch:#?}"
    );
    assert!(
        fetch["v2_reusable_validation"].is_object(),
        "detail.fetch.v2_reusable_validation must expose reusable-object validation counters; got {fetch:#?}"
    );
    assert!(
        fetch["overlap"].is_object(),
        "detail.fetch.overlap must expose early fetch overlap counters; got {fetch:#?}"
    );
    for field in [
        "selected_count",
        "dispatched_count",
        "completed_count",
        "cache_hit_count",
        "failed_count",
        "skipped_platform_count",
        "skipped_auth_count",
        "skipped_optional_count",
        "skipped_engine_count",
        "task_sum_ms",
        "task_max_ms",
        "drain_ms",
    ] {
        assert!(
            fetch["overlap"][field].is_number(),
            "detail.fetch.overlap.{field} must be numeric; got {fetch:#?}"
        );
    }
    assert!(
        fetch["overlap"]["breakdown"].is_object(),
        "detail.fetch.overlap.breakdown must expose early fetch task attribution; got {fetch:#?}"
    );
    for field in ["task_count", "task_sum_ms", "task_max_ms"] {
        assert!(
            fetch["overlap"]["breakdown"][field].is_number(),
            "detail.fetch.overlap.breakdown.{field} must be numeric; got {fetch:#?}"
        );
    }
    for field in ["task_count", "task_sum_ms", "task_max_ms"] {
        assert!(
            fetch["breakdown"][field].is_number(),
            "detail.fetch.breakdown.{field} must be numeric; got {fetch:#?}"
        );
    }
    for field in [
        "wall_ms",
        "plan_ms",
        "v2_reusable_prevalidate_ms",
        "cache_classify_ms",
        "policy_gate_ms",
        "download_wall_ms",
        "other_ms",
    ] {
        assert!(
            fetch["stage"][field].is_number(),
            "detail.fetch.stage.{field} must be numeric; got {fetch:#?}"
        );
    }
    for field in [
        "wall_ms",
        "local_source_ms",
        "v2_reusable_hit_ms",
        "v1_to_v2_translate_ms",
        "v1_cache_hit_ms",
        "download_candidate_ms",
        "link_dispatch_ms",
        "other_ms",
    ] {
        assert!(
            fetch["classification"][field].is_number(),
            "detail.fetch.classification.{field} must be numeric; got {fetch:#?}"
        );
    }
    for field in [
        "package_count",
        "cached_count",
        "download_candidate_count",
        "v2_reusable_candidate_count",
        "v2_reusable_hit_count",
        "v2_reusable_concurrency",
        "local_source_count",
        "v1_cache_hit_count",
        "v1_to_v2_translate_count",
        "v1_to_v2_translate_failure_count",
        "link_dispatch_count",
    ] {
        assert!(
            fetch["counts"][field].is_number(),
            "detail.fetch.counts.{field} must be numeric; got {fetch:#?}"
        );
    }
    for field in [
        "checked_count",
        "hit_count",
        "miss_count",
        "total_ms",
        "max_check_ms",
        "missing_count",
        "complete_check_ms",
        "object_sidecar_read_count",
        "object_sidecar_read_ms",
        "snapshot_read_count",
        "snapshot_read_ms",
        "snapshot_hit_count",
        "snapshot_miss_count",
        "metadata_hash_count",
        "metadata_hash_ms",
        "full_hash_count",
        "full_hash_ms",
        "removed_count",
        "remove_ms",
    ] {
        assert!(
            fetch["v2_reusable_validation"][field].is_number(),
            "detail.fetch.v2_reusable_validation.{field} must be numeric; got {fetch:#?}"
        );
    }
    let link = detail["link"]
        .as_object()
        .unwrap_or_else(|| panic!("detail.link must be an object; got {detail:#?}"));
    assert!(
        link["v2_one"].is_object(),
        "detail.link.v2_one must expose event-driven v2 link task counters; got {link:#?}"
    );
    for field in [
        "task_count",
        "freshly_populated_count",
        "reused_entry_count",
        "task_sum_ms",
        "task_max_ms",
        "await_ms",
        "joined_count",
        "preclone_adopted_count",
        "preclone_wait_sum_ms",
        "preclone_wait_max_ms",
        "permit_wait_sum_ms",
        "permit_wait_max_ms",
        "blocking_queue_sum_ms",
        "blocking_queue_max_ms",
        "batch_queue_max_ms",
        "build_lock_wait_sum_ms",
        "build_lock_wait_max_ms",
        "populate_gate_wait_sum_ms",
        "populate_gate_wait_max_ms",
        "populate_sum_ms",
        "populate_max_ms",
    ] {
        assert!(
            link["v2_one"][field].is_number(),
            "detail.link.v2_one.{field} must be numeric; got {link:#?}"
        );
    }
    assert!(
        detail["security"]["registry_signatures"].is_object(),
        "detail.security.registry_signatures must be an object"
    );
    assert!(
        detail["security"]["provenance"].is_object(),
        "detail.security.provenance must be an object"
    );
    let speculative = envelope["timing"]["speculative"]
        .as_object()
        .unwrap_or_else(|| panic!("timing.speculative must be an object; got {envelope:#?}"));
    for field in [
        "dispatched",
        "completed",
        "failed",
        "completed_before_fetch",
        "consumed_by_fetch",
        "duplicated_with_fetch",
        "wasted",
    ] {
        assert!(
            speculative
                .get(field)
                .is_some_and(serde_json::Value::is_number),
            "timing.speculative.{field} must be numeric; got {speculative:#?}"
        );
    }
}

/// `lpm install --json` with fetch overlap admitted from one selection,
/// checked to succeed and to install `ms`; its JSON envelope.
fn install_with_overlap_from_one_selection(
    project: &TempProject,
    registry: &str,
) -> serde_json::Value {
    let output = lpm_with_registry(project, registry)
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_TIMING_DETAIL", "1")
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install --json failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        project.file_exists("node_modules/ms/package.json"),
        "install output must still be driven by the final resolved package graph"
    );
    serde_json::from_str(&stdout).expect("install --json must emit parseable JSON")
}

/// The overlap counters of an install's envelope, after checking it saw the
/// selection, took the package and failed no task.
fn admitted_overlap(envelope: &serde_json::Value) -> &serde_json::Map<String, serde_json::Value> {
    let overlap = envelope["timing"]["detail"]["fetch"]["overlap"]
        .as_object()
        .unwrap_or_else(|| panic!("timing.detail.fetch.overlap missing; got {envelope:#}"));
    assert!(
        overlap["selected_count"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "forced overlap admission should observe at least one resolver selection; got {overlap:#?}"
    );
    // The overlap fetches the package, or finds it stored once its task
    // starts after the install's own fetch, as a loaded runner can order
    // them. Either way it took it.
    let taken = ["dispatched_count", "cache_hit_count"]
        .iter()
        .filter_map(|count| overlap[*count].as_u64())
        .sum::<u64>();
    assert!(
        taken >= 1,
        "forced overlap admission should fetch the package early, or find it stored; got {overlap:#?}"
    );
    assert_eq!(
        overlap["failed_count"].as_u64(),
        Some(0),
        "early fetch overlap must fall back cleanly without task failures; got {overlap:#?}"
    );
    overlap
}

/// The install's own counts and timings describe its authoritative fetches
/// alone, and the overlap's tasks are timed apart.
fn assert_install_output_is_authoritative(envelope: &serde_json::Value) {
    let downloaded = envelope["downloaded"]
        .as_u64()
        .unwrap_or_else(|| panic!("downloaded must be numeric; got {envelope:#}"));
    let cached = envelope["cached"]
        .as_u64()
        .unwrap_or_else(|| panic!("cached must be numeric; got {envelope:#}"));
    let package_count = envelope["count"]
        .as_u64()
        .unwrap_or_else(|| panic!("count must be numeric; got {envelope:#}"));
    let fetch_breakdown = &envelope["timing"]["fetch_breakdown"];
    let detail_breakdown = &envelope["timing"]["detail"]["fetch"]["breakdown"];
    let overlap = &envelope["timing"]["detail"]["fetch"]["overlap"];
    assert_eq!(
        cached + downloaded,
        package_count,
        "cache/download counts must partition final install graph; got {envelope:#}"
    );
    assert_eq!(
        fetch_breakdown["task_count"].as_u64(),
        Some(downloaded),
        "top-level fetch breakdown must describe authoritative fetch tasks only; got {envelope:#}"
    );
    assert_eq!(
        detail_breakdown["task_count"].as_u64(),
        Some(downloaded),
        "detail fetch breakdown must mirror authoritative fetch task count; got {envelope:#}"
    );
    assert_eq!(
        overlap["breakdown"]["task_count"].as_u64(),
        overlap["completed_count"].as_u64(),
        "overlap breakdown must carry early fetch task timings separately; got {envelope:#}"
    );
}

#[tokio::test]
async fn install_fetch_overlap_threshold_one_keeps_install_output_authoritative() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"fetch-overlap-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let envelope = install_with_overlap_from_one_selection(&project, &mock.url());

    admitted_overlap(&envelope);
    assert_install_output_is_authoritative(&envelope);
}

#[tokio::test]
async fn install_fetch_overlap_threshold_one_takes_a_stored_package_from_the_store() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"fetch-overlap-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    install_with_overlap_from_one_selection(&project, &mock.url());
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    std::fs::remove_file(project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("remove the lockfile");

    let envelope = install_with_overlap_from_one_selection(&project, &mock.url());

    let overlap = admitted_overlap(&envelope);
    assert_eq!(
        overlap["dispatched_count"].as_u64(),
        Some(0),
        "a stored package is never fetched early; got {overlap:#?}"
    );
    assert!(
        overlap["cache_hit_count"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "the overlap takes a stored package from the store; got {overlap:#?}"
    );
    assert_eq!(envelope["downloaded"].as_u64(), Some(0), "got {envelope:#}");
    assert_install_output_is_authoritative(&envelope);
}

#[tokio::test]
async fn frozen_install_rejects_unreachable_package_before_any_network_request() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("reachable-lockfile-root", "1.0.0");
    mock.with_package("reachable-lockfile-root", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
            "name": "unreachable-lockfile-row",
            "version": "1.0.0",
            "dependencies": { "reachable-lockfile-root": "1.0.0" }
        }"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("create exact-graph lockfile fixture");
    assert!(
        initial.status.success(),
        "initial install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr)
    );

    let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut tampered = lpm_lockfile::Lockfile::read_from_file(&path).unwrap();
    let mut orphan = tampered
        .packages
        .first()
        .expect("reachable package row")
        .clone();
    orphan.name = "orphan-lockfile-row".to_string();
    orphan.instance_id = Some(lpm_common::PackageInstanceId::derive(
        &orphan.name,
        &orphan.version,
        orphan.source.as_deref().expect("package source"),
        "malicious/orphan",
    ));
    tampered.add_package(orphan);
    std::fs::write(
        &path,
        toml::to_string_pretty(&tampered).expect("serialize malicious lockfile fixture"),
    )
    .expect("write malicious lockfile fixture");
    let binary_path = project
        .path()
        .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    if binary_path.exists() {
        std::fs::remove_file(binary_path).unwrap();
    }
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove installed tree before frozen replay");
    let requests_before = mock
        .server()
        .received_requests()
        .await
        .expect("read initial registry requests")
        .len();

    let frozen = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen replay with unreachable package row");

    assert!(!frozen.status.success());
    assert!(
        String::from_utf8_lossy(&frozen.stderr).contains("unreachable from every exact root"),
        "frozen error must identify the unreachable package row; stderr:\n{}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    assert_eq!(
        mock.server()
            .received_requests()
            .await
            .expect("read registry requests after rejected replay")
            .len(),
        requests_before,
        "lockfile validation must fail before frozen replay makes a network request"
    );
}

#[tokio::test]
async fn install_experimental_spike_replays_frozen_lockfile_and_emits_json() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-lockfile-replay","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let lockfile_output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to create lockfile fixture");
    assert!(
        lockfile_output.status.success(),
        "initial install must create a reusable lockfile\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lockfile_output.stdout),
        String::from_utf8_lossy(&lockfile_output.stderr)
    );
    assertions::assert_lockfile_exists(project.path());
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before frozen lockfile replay");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_GRAPH", "lockfile")
        .args([
            "install",
            "--json",
            "--timing",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental lockfile replay should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(
        envelope["experimental"],
        serde_json::json!("installer-spike")
    );
    assert_eq!(
        envelope["timing"]["experimental_installer_spike"]["graph_source"],
        serde_json::json!("lockfile")
    );
    assert!(
        project.file_exists("node_modules/ms/package.json"),
        "experimental lockfile replay must install package contents"
    );
}

#[tokio::test]
async fn install_experimental_spike_live_graph_requires_benchmark_ack() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-live-env-rejected","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run unsupported experimental installer spike");

    assert!(
        !output.status.success(),
        "unsupported experimental shape must fail instead of falling back to normal install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("experimental installer spike is limited to benchmark installs")
            && combined.contains("set LPM_INSTALLER_SPIKE_BENCHMARK_ONLY=1")
            && !combined.contains("set LPM_INSTALLER_SPIKE_PARITY=deny")
            && !combined.contains("set LPM_INSTALLER_SPIKE_GRAPH=lockfile")
            && !combined.contains("use a frozen lockfile install"),
        "unsupported live experimental shape must report only the missing live benchmark gate; got:\n{combined}"
    );
    assert!(
        !project.file_exists("node_modules/ms/package.json"),
        "unsupported experimental shape must not silently perform a normal install"
    );
}

#[tokio::test]
async fn install_experimental_spike_live_graph_requires_parity_deny() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-live-parity-rejected","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run unsupported experimental installer spike");

    assert!(
        !output.status.success(),
        "live experimental shape without parity deny must fail instead of benchmarking an unchecked graph\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("set LPM_INSTALLER_SPIKE_PARITY=deny for live graph parity"),
        "unsupported live experimental shape must report the missing parity gate; got:\n{combined}"
    );
    assert!(
        !project.file_exists("node_modules/ms/package.json"),
        "unsupported experimental shape must not silently perform a normal install"
    );
}

#[tokio::test]
async fn install_experimental_spike_lockfile_graph_requires_lockfile_gates() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-lockfile-env-rejected","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_GRAPH", "lockfile")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run unsupported experimental installer spike");

    assert!(
        !output.status.success(),
        "unsupported experimental lockfile shape must fail instead of falling back to normal install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("experimental installer spike is limited to benchmark installs")
            && combined.contains("set LPM_INSTALLER_SPIKE_BENCHMARK_ONLY=1")
            && combined.contains("use lockfile parity or disable parity")
            && combined.contains("use a frozen lockfile install"),
        "unsupported lockfile experimental shape must report lockfile-specific gates; got:\n{combined}"
    );
    assert!(
        !project.file_exists("node_modules/ms/package.json"),
        "unsupported experimental shape must not silently perform a normal install"
    );
}

#[tokio::test]
async fn install_experimental_spike_live_graph_does_not_write_install_hash() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-live-no-install-hash","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project.file_exists("node_modules/ms/package.json"),
        "experimental live install must install package contents"
    );
    assert!(
        !project.file_exists(".lpm/install-hash"),
        "experimental benchmark-only install must not seed the normal freshness cache"
    );
}

#[tokio::test]
async fn install_experimental_spike_live_graph_applies_patched_dependencies() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    let integrity = compute_integrity(&tarball);
    mock.with_package("ms", "2.1.3", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": &integrity,
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        &serde_json::json!({
            "name": "spike-live-patched-dependency",
            "version": "1.0.0",
            "dependencies": {
                "ms": "2.1.3"
            },
            "lpm": {
                "patchedDependencies": {
                    "ms@2.1.3": {
                        "path": "patches/ms@2.1.3.patch",
                        "originalIntegrity": &integrity,
                    }
                }
            }
        })
        .to_string(),
    );
    project.write_file(
        "patches/ms@2.1.3.patch",
        "diff --git a/lpm-patch-proof.js b/lpm-patch-proof.js\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/lpm-patch-proof.js\n\
         @@ -0,0 +1 @@\n\
         +module.exports = 'patched-by-spike-test';\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_GRAPH", "resolve-worklist")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .env("LPM_INSTALLER_SPIKE_EXACT_DOC", "1")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install with patched dependency should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(
        envelope["experimental"],
        serde_json::json!("installer-spike")
    );
    assert_eq!(envelope["patches_count"], serde_json::json!(1));
    assert_eq!(
        envelope["timing"]["experimental_installer_spike"]["parity"]["matches"],
        serde_json::json!(true)
    );
    let applied = envelope["applied_patches"]
        .as_array()
        .unwrap_or_else(|| panic!("applied_patches must be an array; got {envelope:#}"));
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["name"], serde_json::json!("ms"));
    assert_eq!(applied[0]["files_added"], serde_json::json!(1));
    assert!(
        project.file_exists(".lpm/patch-state.json"),
        "patched spike install must persist patch-state.json"
    );

    let require_patch = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('ms/lpm-patch-proof'))")
        .output()
        .expect("run patched dependency require");
    assert!(
        require_patch.status.success(),
        "patched dependency require should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&require_patch.stdout),
        String::from_utf8_lossy(&require_patch.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&require_patch.stdout),
        "patched-by-spike-test"
    );
}

#[tokio::test]
async fn install_experimental_spike_prunes_descendants_of_platform_skipped_optional_package() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-platform-parent",
            "version": "1.0.0",
            "optionalDependencies": {
                "optional-wasm-child": "1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-wasm-child",
            "version": "1.0.0",
            "cpu": ["wasm32"],
            "dependencies": {
                "optional-runtime": "1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-runtime",
            "version": "1.0.0",
            "dependencies": {
                "tslib": "1.0.0"
            }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "tslib",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "spike-live-platform-skipped-optional-descendants",
            "version": "1.0.0",
            "dependencies": {
                "optional-platform-parent": "1.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install must prune descendants of platform-skipped optional packages under parity deny\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    let parity = &envelope["timing"]["experimental_installer_spike"]["parity"];
    assert_eq!(parity["matches"], serde_json::json!(true));
    assert_eq!(parity["candidate_count"], serde_json::json!(1));
    assert_eq!(parity["baseline_count"], serde_json::json!(1));

    let package_names: std::collections::HashSet<&str> = envelope["packages"]
        .as_array()
        .expect("packages must be an array")
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert!(package_names.contains("optional-platform-parent"));
    assert!(!package_names.contains("optional-wasm-child"));
    assert!(!package_names.contains("optional-runtime"));
    assert!(!package_names.contains("tslib"));
}

#[tokio::test]
async fn install_experimental_spike_live_graph_accepts_overrides_with_parity_deny() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "lodash",
        "4.17.21",
        &[
            (
                "4.17.20",
                serde_json::json!({}),
                Some(make_tarball("lodash", "4.17.20")),
            ),
            (
                "4.17.21",
                serde_json::json!({}),
                Some(make_tarball("lodash", "4.17.21")),
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "spike-live-overrides",
            "version": "1.0.0",
            "dependencies": { "lodash": "^4.0.0" },
            "lpm": { "overrides": { "lodash": "4.17.20" } }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install with overrides should succeed under parity deny\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let installed_package_json = project.read_file("node_modules/lodash/package.json");
    let installed_package: serde_json::Value = serde_json::from_str(&installed_package_json)
        .expect("installed lodash package.json must parse");
    assert_eq!(
        installed_package["version"],
        serde_json::json!("4.17.20"),
        "override must force the selected version instead of latest satisfying"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    let parity = &envelope["timing"]["experimental_installer_spike"]["parity"];
    assert_eq!(parity["enabled"], serde_json::json!(true));
    assert_eq!(parity["matches"], serde_json::json!(true));
    assert_eq!(parity["candidate_count"], serde_json::json!(1));
    assert_eq!(parity["baseline_count"], serde_json::json!(1));
}

#[tokio::test]
async fn install_experimental_spike_live_graph_links_file_source_with_transitive_registry_dep() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "dep-fn",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = () => 'dep-ok';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "spike-live-file-source",
  "version": "1.0.0",
  "dependencies": {
    "local-pkg": "file:./packages/local-pkg"
  }
}"#,
    );
    project.write_file(
        "packages/local-pkg/package.json",
        r#"{
  "name": "local-pkg",
  "version": "0.1.0",
  "main": "index.js",
  "dependencies": {
    "dep-fn": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/local-pkg/index.js",
        "module.exports = require('dep-fn')();\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install with file: source should succeed under parity deny\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    let parity = &envelope["timing"]["experimental_installer_spike"]["parity"];
    assert_eq!(parity["matches"], serde_json::json!(true));
    assert_eq!(parity["candidate_count"], serde_json::json!(2));
    assert_eq!(parity["baseline_count"], serde_json::json!(2));

    let require_local = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(String(require('local-pkg')))")
        .output()
        .expect("run local source require");
    assert!(
        require_local.status.success(),
        "local source require should resolve its registry transitive\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&require_local.stdout),
        String::from_utf8_lossy(&require_local.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&require_local.stdout), "dep-ok");
}

#[tokio::test]
async fn install_experimental_spike_live_graph_links_workspace_member_source_without_persisting_lockfile()
 {
    let project = TempProject::empty(
        r#"{
  "name": "spike-live-workspace-source",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "ws-member-a": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/ws-member-a/package.json",
        r#"{"name":"ws-member-a","version":"1.2.3","main":"index.js"}"#,
    );
    project.write_file(
        "packages/ws-member-a/index.js",
        "module.exports = 'workspace-ok';\n",
    );

    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--no-recursive",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run experimental installer spike");

    assert!(
        output.status.success(),
        "experimental live install with workspace:* source should succeed under parity deny\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("experimental install --json must emit valid JSON: {e}\n---\n{stdout}")
    });
    let parity = &envelope["timing"]["experimental_installer_spike"]["parity"];
    assert_eq!(parity["matches"], serde_json::json!(true));
    assert_eq!(
        parity["candidate_count"],
        serde_json::json!(0),
        "the member is linked to its directory, not installed as a package"
    );
    assert_eq!(parity["baseline_count"], serde_json::json!(0));
    assert!(
        !project.file_exists("lpm.lock"),
        "experimental benchmark-only install must not persist a workspace lockfile"
    );
    assert_root_symlink_resolves_to(
        &project,
        "ws-member-a",
        &project.path().join("packages/ws-member-a"),
    );

    let require_member = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('ws-member-a'))")
        .output()
        .expect("run workspace member require");
    assert!(
        require_member.status.success(),
        "workspace member require should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&require_member.stdout),
        String::from_utf8_lossy(&require_member.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&require_member.stdout),
        "workspace-ok"
    );
}

#[tokio::test]
async fn install_experimental_spike_live_graph_rejects_frozen_lockfile_invocation() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"spike-live-frozen-rejected","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    let lockfile_output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed lockfile before frozen experimental rejection");
    assert!(
        lockfile_output.status.success(),
        "lockfile seed install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lockfile_output.stdout),
        String::from_utf8_lossy(&lockfile_output.stderr)
    );
    assertions::assert_lockfile_exists(project.path());
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before frozen live graph rejection");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run unsupported experimental installer spike");

    assert!(
        !output.status.success(),
        "frozen live experimental shape must fail instead of fresh-resolving\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("set LPM_INSTALLER_SPIKE_GRAPH=lockfile for frozen installs"),
        "unsupported frozen live experimental shape must report the graph mismatch; got:\n{combined}"
    );
    assert!(
        !project.file_exists("node_modules/ms/package.json"),
        "unsupported experimental shape must not silently perform a normal install"
    );
}

#[tokio::test]
async fn install_json_timing_detail_trace_exposes_slow_package_buckets() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{"name":"timing-trace-install","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING_DETAIL", "trace")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install --json failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");
    let slow_packages = &envelope["timing"]["detail"]["trace"]["slow_packages"];
    assert!(
        slow_packages.is_object(),
        "LPM_TIMING_DETAIL=trace must emit slow package buckets; got {envelope:#}"
    );
    for bucket in [
        "tarball_http",
        "extract",
        "security",
        "finalize",
        "link_v2_one",
        "provenance_verify",
    ] {
        assert!(
            slow_packages[bucket].is_array(),
            "slow package bucket {bucket} must be an array; got {slow_packages:#}"
        );
    }
    let fetch_tasks = &slow_packages["fetch_tasks"];
    assert!(
        fetch_tasks.is_object(),
        "slow package trace must include fetch task attribution buckets; got {slow_packages:#}"
    );
    for bucket in ["by_total", "by_extract", "by_security", "by_finalize"] {
        assert!(
            fetch_tasks[bucket].is_array(),
            "fetch task bucket {bucket} must be an array; got {fetch_tasks:#}"
        );
    }
    if let Some(row) = fetch_tasks["by_total"]
        .as_array()
        .and_then(|rows| rows.first())
    {
        for field in [
            "package",
            "task_total_ms",
            "queue_wait_ms",
            "url_lookup_ms",
            "download_ms",
            "integrity_ms",
            "extract_ms",
            "security_ms",
            "source_scan_ns",
            "finalize_permit_wait_ms",
            "finalize_ms",
            "finalize_tree_integrity_ms",
            "finalize_integrity_write_ms",
            "finalize_rename_ms",
            "finalize_collision_recovery_ms",
            "file_count",
            "dir_count",
            "symlink_count",
            "unpacked_bytes",
        ] {
            assert!(
                row.get(field).is_some(),
                "fetch task trace row must include {field}; got {row:#}"
            );
        }
    }
    let source_scan = &envelope["timing"]["fetch_breakdown"]["source_scan"];
    for field in ["sum_ns", "max_ns"] {
        assert!(
            source_scan[field].as_u64().is_some(),
            "timing.fetch_breakdown.source_scan.{field} must be numeric; got {source_scan:#}"
        );
    }
    let metadata = envelope["timing"]["detail"]["metadata"]
        .as_array()
        .unwrap_or_else(|| panic!("detail.metadata must be an array; got {envelope:#}"));
    assert!(
        metadata
            .iter()
            .all(|entry| entry["top_duplicate_packages"].is_array()),
        "LPM_TIMING_DETAIL=trace must emit duplicate metadata package buckets; got {metadata:#?}"
    );
    let metadata_fetch = &envelope["timing"]["detail"]["resolve"]["metadata_fetch"];
    assert!(
        metadata_fetch.is_object(),
        "LPM_TIMING_DETAIL=trace must emit per-package metadata fetch attribution; got {envelope:#}"
    );
    assert_eq!(
        metadata_fetch["scope"], "per_package_metadata_fetches",
        "metadata_fetch scope must make batch exclusion explicit; got {metadata_fetch:#}"
    );
    assert_eq!(
        metadata_fetch["batch_fetches_included"], false,
        "metadata_fetch must make batch exclusion explicit; got {metadata_fetch:#}"
    );
    assert!(
        metadata_fetch["calls"]
            .as_u64()
            .is_some_and(|calls| calls > 0),
        "metadata_fetch.calls must count traced metadata fetches; got {metadata_fetch:#}"
    );
    assert!(
        ["npm_direct", "lpm_worker", "custom", "lpm"]
            .iter()
            .any(|route| metadata_fetch["routes"][route]
                .as_u64()
                .is_some_and(|calls| calls > 0)),
        "metadata_fetch.routes must count at least one traced metadata fetch route; got {metadata_fetch:#}"
    );
    let by_total = metadata_fetch["top_slow_packages"]["by_total"]
        .as_array()
        .unwrap_or_else(|| {
            panic!(
                "metadata_fetch.top_slow_packages.by_total must be an array; got {metadata_fetch:#}"
            )
        });
    if let Some(row) = by_total.first() {
        for field in [
            "package",
            "route",
            "total_ms",
            "raw_fetch_ms",
            "http_ms",
            "body_read_ms",
            "json_decode_ms",
            "cache_info_parse_ms",
            "body_bytes",
            "version_count",
        ] {
            assert!(
                row.get(field).is_some(),
                "metadata fetch trace row must include {field}; got {row:#}"
            );
        }
    }
    let resolver_substages = &envelope["timing"]["detail"]["resolve"]["substages"];
    assert_eq!(resolver_substages["scope"], "resolver_pass");
    assert_eq!(resolver_substages["work_is_cumulative"], true);
    insta::assert_json_snapshot!("install_json_timing_resolver_substages", resolver_substages, {
        ".tree_policy_ms" => "[DURATION]",
        ".policy_hydration_ms" => "[DURATION]",
        ".manifest_wait_ms" => "[DURATION]",
        ".edge_expansion_ms" => "[DURATION]",
        ".graph_finalization_ms" => "[DURATION]",
    });
}

// ─── Lockfile Content Snapshot ───────────────────────────────────

/// Install a single package and snapshot the full lpm.lock content.
///
/// The snapshot is the source of truth for lockfile format. If this test
/// fails, the lockfile format changed — run `cargo insta review` to inspect
/// the diff and accept intentional changes.
///
/// The registry URL (dynamic port) is redacted to `[REGISTRY]` so the
/// snapshot is deterministic across runs.
#[tokio::test]
async fn install_lockfile_content_matches_snapshot() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{
        "name": "snapshot-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let lockfile = project.read_file("lpm.lock");

    insta::with_settings!({
        // Redact the dynamic registry port so the snapshot is deterministic.
        filters => vec![
            (r"http://127\.0\.0\.1:\d+", "[REGISTRY]"),
        ]
    }, {
        insta::assert_snapshot!("install_single_package_lockfile", lockfile);
    });
}

// ─── Install JSON Output with Packages ───────────────────────────

#[tokio::test]
async fn install_json_output_contains_package_list() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;

    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "json-install-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        // greedy-fusion is now the global install
        // default. This test asserts the PubGrub-walker arm's
        // `timing.resolve.streaming_bfs` telemetry contract
        // ) including the `manifests_fetched > 0 ||
        // escape_hatch_fetches > 0` invariant. Greedy-walker doesn't
        // populate the same counters, and fusion bypasses the walker
        // entirely. Pin to PubGrub explicitly so this test keeps
        // exercising the exact contract it was written for.
        .env("LPM_RESOLVER", "pubgrub")
        .output()
        .expect("failed to run lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "install --json failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let json = assertions::parse_json_output(&output.stdout);
    assertions::assert_json_field(&json, "success", assertions::JsonType::Bool);
    assertions::assert_json_field(&json, "packages", assertions::JsonType::Array);
    assertions::assert_json_field(&json, "count", assertions::JsonType::Number);
    assertions::assert_json_field(&json, "duration_ms", assertions::JsonType::Number);
    assertions::assert_json_field(&json, "timing", assertions::JsonType::Object);

    assert_eq!(json["success"], true);
    assert!(
        json["count"].as_u64().unwrap() >= 1,
        "should have at least 1 package"
    );

    // Verify the packages array contains ms
    let packages = json["packages"].as_array().unwrap();
    let has_ms = packages.iter().any(|p| p["name"] == "ms");
    assert!(
        has_ms,
        "packages array should contain 'ms', got: {packages:?}"
    );

    let http_versions = &json["timing"]["resolve"]["metadata_http_versions"];
    assert!(
        http_versions.is_object(),
        "timing.resolve.metadata_http_versions must be an object; got: {http_versions:?}"
    );
    let mut metadata_response_count = 0u64;
    for field in [
        "http_09", "http_10", "http_11", "http_2", "http_3", "unknown",
    ] {
        let count = http_versions[field].as_u64().unwrap_or_else(|| {
            panic!(
                "timing.resolve.metadata_http_versions.{field} must be a number; object was: {http_versions:?}"
            )
        });
        metadata_response_count += count;
    }
    assert!(
        metadata_response_count >= 1,
        "fresh install must count at least one package-metadata HTTP response; \
         object was: {http_versions:?}"
    );

    //  — `timing.resolve.streaming_bfs` contract.
    // On a fresh-resolve install (not lockfile-fast-path) the walker
    // runs and the sub-object is emitted with the eight documented
    // fields. On lockfile-fast-path the field is `null`; that case is
    // covered elsewhere.
    let streaming_bfs = &json["timing"]["resolve"]["streaming_bfs"];
    assert!(
        streaming_bfs.is_object(),
        "timing.resolve.streaming_bfs must be an object on fresh-resolve installs; got: {streaming_bfs:?}"
    );
    for field in [
        "walk_ms",
        "manifests_fetched",
        "cache_hits",
        "cache_waits",
        "cache_wait_timeouts",
        "escape_hatch_fetches",
        "spec_tx_send_wait_ms",
        "max_depth",
    ] {
        assert!(
            streaming_bfs[field].is_number(),
            "timing.resolve.streaming_bfs.{field} must be a number; object was: {streaming_bfs:?}"
        );
    }
    // Healthy-contract spot check: SOMETHING must have produced
    // `ms`'s metadata — either the walker itself
    // (`manifests_fetched`) or the provider's escape-hatch path
    // (`escape_hatch_fetches`). In proxy mode (the workflow
    // harness default, since the subprocess can't override
    // `npm_registry_url` to point at the mock), the walker
    // batches through `/api/registry/batch-metadata` and returns
    // its result via the dispatcher's shared cache write; the
    // walker's own `manifests_fetched` may be 0 depending on
    // whether the batch parse round-trips through the walker's
    // `commit_manifest` or through a different code path.
    // Combining the two fields makes the assertion route-mode-
    // agnostic.
    let m_walker = streaming_bfs["manifests_fetched"].as_u64().unwrap();
    let m_escape = streaming_bfs["escape_hatch_fetches"].as_u64().unwrap();
    assert!(
        m_walker + m_escape >= 1,
        "metadata for `ms` must have been produced by walker or escape hatch; \
         got manifests_fetched={m_walker} escape_hatch_fetches={m_escape}"
    );
    // `cache_wait_timeouts` is not asserted: in proxy mode the walker
    // routes through `batch_metadata` and the provider's wait-loop
    // may observe transient timeouts before falling through to the
    // escape-hatch fetch. The shape-present + produced-≥1 checks
    // above cover the CLI-surface gap without being sensitive to orchestration
    // timing.
}

// ─── Lockfile Fast Path (Up-to-date) ────────────────────────────

#[tokio::test]
async fn install_lockfile_reuse_is_fast_path() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;

    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "lockfile-reuse-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    // First install: resolves + downloads
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    assertions::assert_lockfile_exists(project.path());

    // Second install: should hit the fast path (up to date)
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run second install");

    assert!(output.status.success());

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let combined_lower = combined.to_lowercase();
    assert!(
        combined_lower.contains("up to date") || combined_lower.contains("using lockfile"),
        "second install should hit fast path, got:\n{combined}"
    );
}

// ─── Up-to-date JSON Output ─────────────────────────────────────

#[tokio::test]
async fn install_up_to_date_json_includes_flag() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;

    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "up-to-date-json-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    // First install
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    // Second install with --json should show up_to_date and still honor
    // env-gated setup-only timing detail on the true fast-exit path.
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING_DETAIL", "trace")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run second install --json");

    assert!(output.status.success());

    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["schema_version"], serde_json::json!(2));
    assert_eq!(json["success"], true);
    assert_eq!(json["up_to_date"], true);
    assertions::assert_json_field(&json, "duration_ms", assertions::JsonType::Number);
    assert!(
        json["timing"]["waterfall"].is_object(),
        "up-to-date --json must still emit timing.waterfall; got {json:#}"
    );
    assert_eq!(
        json["timing"]["waterfall"]["total_ms"], json["timing"]["total_ms"],
        "fast-path waterfall total must match timing.total_ms"
    );
    assert!(
        json["timing"]["detail"]["setup"].is_object(),
        "up-to-date detail must include setup timing; got {json:#}"
    );
    assert!(
        json["timing"]["detail"]["trace"]["slow_packages"].is_object(),
        "trace mode must include empty slow-package buckets on the fast path; got {json:#}"
    );
}

#[tokio::test]
async fn install_fast_lane_json_omits_timing_by_default() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;

    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "fast-lane-json-lean-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .output()
        .expect("failed to run fast-lane install --json");
    assert!(
        output.status.success(),
        "fast-lane install --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["schema_version"], serde_json::json!(2));
    assert_eq!(json["success"], serde_json::json!(true));
    assert_eq!(json["up_to_date"], serde_json::json!(true));
    assertions::assert_json_field(&json, "duration_ms", assertions::JsonType::Number);
    assert!(
        json.get("timing").is_none(),
        "fast-lane install --json must omit timing by default; got {json:#}"
    );
}

#[tokio::test]
async fn warm_install_with_direct_bin_dep_is_up_to_date() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "tool",
            "version": "1.0.0",
            "bin": { "tool": "bin/tool.js" },
            "dependencies": { "helper": "1.0.0" }
        }),
        &[("bin/tool.js", b"#!/usr/bin/env node\n")],
    );
    mock.with_package("tool", "1.0.0", &tarball).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "helper",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'helper';\n")],
    )
    .await;
    let batch_meta = serde_json::json!({
        "name": "tool",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "tool",
                "version": "1.0.0",
                "bin": { "tool": "bin/tool.js" },
                "dist": {
                    "tarball": format!("{}/tarballs/tool/-/tool-1.0.0.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": { "helper": "1.0.0" }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "warm-bin-fast-exit",
        "version": "1.0.0",
        "dependencies": { "tool": "^1.0.0" }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run warm install --json");
    assert!(output.status.success());
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(
        json["up_to_date"], true,
        "a warm install with a direct bin dep must fast-exit; got {json:#}"
    );
    let shim = project_bin_path(&project, "tool");
    assert!(
        shim.exists(),
        "tool's bin shim must exist after a plain install: {}",
        shim.display()
    );
}

// ─── Offline Mode ────────────────────────────────────────────────

#[tokio::test]
async fn install_offline_with_store_succeeds() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;

    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "offline-test",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    // First install online: populates store + lockfile
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    assertions::assert_lockfile_exists(project.path());

    // Remove node_modules to force re-link
    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    // Offline install: should use lockfile + store
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "offline install failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // node_modules should be re-populated
    assertions::assert_node_modules_exists(project.path());
    assertions::assert_in_node_modules(project.path(), "ms");
}

#[tokio::test]
async fn install_offline_firewall_monitor_relinks_and_reports_offline_skip_json() {
    let project = warm_public_npm_lockfile_project_for_offline_firewall("monitor").await;

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install with firewall monitor");

    assert!(
        output.status.success(),
        "monitor-mode firewall must not block offline lockfile replay\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["offline"], serde_json::json!(true));
    assert_eq!(envelope["timing"]["firewall"]["mode"], "monitor");
    assert_eq!(
        envelope["timing"]["firewall"]["lookup_mode"],
        "package_only"
    );
    assert_eq!(envelope["timing"]["firewall"]["checked_count"], 1);
    assert_eq!(envelope["timing"]["firewall"]["offline_skipped"], true);
    assert_eq!(envelope["security"]["firewall"]["mode"], "monitor");
    assertions::assert_in_node_modules(project.path(), "ms");
}

#[tokio::test]
async fn install_package_shows_firewall_active_badge_when_public_npm_verdicts_are_checked() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("firewall-install", "1.0.0");
    mock.with_package("firewall-install", "1.0.0", &tarball)
        .await;
    mock.with_npm_firewall_block("firewall-install", "1.0.0")
        .await;

    let project = TempProject::empty(
        r#"{
        "name": "firewall-install-badge",
        "version": "1.0.0"
    }"#,
    );
    write_npm_firewall_global_config(&project, "monitor");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "firewall-install@1.0.0",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run install with firewall monitor");

    assert!(
        output.status.success(),
        "monitor-mode firewall install must continue\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Installing 1 package - 🔥 LPM Firewall active"),
        "firewall-active install must show the badge; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_package_omits_firewall_badge_when_firewall_is_off() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("plain-install", "1.0.0");
    mock.with_package("plain-install", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "plain-install-badge",
        "version": "1.0.0"
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "plain-install@1.0.0",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run install with firewall off");

    assert!(
        output.status.success(),
        "firewall-off install must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Installing 1 package"),
        "install must still show the normal install phase; got:\n{combined}"
    );
    assert!(
        !combined.contains("LPM Firewall active"),
        "firewall-off install must not show the firewall badge; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_offline_firewall_enforce_fails_closed_before_linking() {
    let project = warm_public_npm_lockfile_project_for_offline_firewall("enforce").await;

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install with firewall enforce");

    assert!(
        !output.status.success(),
        "enforce-mode firewall must fail closed offline\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("npm firewall verdict preflight requires network access"),
        "offline enforce failure must explain the firewall network requirement; got:\n{combined}"
    );
    assert!(
        !project.path().join("node_modules").exists(),
        "offline enforce must fail before recreating node_modules"
    );
}

#[tokio::test]
async fn json_install_offline_firewall_enforce_fails_closed_as_an_install_policy_error() {
    let project = warm_public_npm_lockfile_project_for_offline_firewall("enforce").await;

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "--json",
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install with firewall enforce");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "install_policy", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("npm firewall verdict preflight requires network access"),
        "{json}"
    );
    assert!(!project.path().join("node_modules").exists());
}

#[test]
fn json_install_with_the_fallback_resolver_reports_an_unreachable_registry_as_a_network_error() {
    let project = TempProject::empty(
        r#"{"name":"fallback-resolver-offline","version":"1.0.0","dependencies":{"fallback-dep":"^1.0.0"}}"#,
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("LPM_RESOLVER", "pubgrub")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run the fallback resolver against an unreachable registry");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "network", "{json}");
    assert!(
        json["error"].as_str().unwrap().contains("fallback-dep"),
        "{json}"
    );
    assert!(!project.path().join("node_modules").exists());
}

#[tokio::test]
async fn json_install_reports_a_failed_transitive_fetch_under_its_own_code_with_either_resolver() {
    use support::request_gate::{Picked, RequestGate};

    const TRANSITIVE_METADATA: [&str; 2] = ["/react-dom", "/api/registry/react-dom"];
    for resolver in ["greedy", "pubgrub"] {
        for (cut, code) in [(true, "network"), (false, "auth_required")] {
            let mock = MockRegistry::start().await;
            mock.with_manifest_package(
                serde_json::json!({
                    "name": "ui-kit",
                    "version": "2.1.0",
                    "dependencies": {"react-dom": "^18"}
                }),
                &[],
            )
            .await;
            if !cut {
                for metadata_path in TRANSITIVE_METADATA {
                    Mock::given(method("GET"))
                        .and(path(metadata_path))
                        .respond_with(ResponseTemplate::new(401))
                        .with_priority(1)
                        .mount(mock.server())
                        .await;
                }
            }
            let gate = RequestGate::choosing(&mock.url(), move |request| {
                (cut && TRANSITIVE_METADATA.contains(&request.uri.path())).then_some(Picked::Cut)
            });
            let project = TempProject::empty(
                r#"{"name":"transitive-fetch-failure","version":"1.0.0","dependencies":{"ui-kit":"2.1.0"}}"#,
            );

            let output = lpm_with_registry(&project, gate.url())
                .env("LPM_RESOLVER", resolver)
                .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
                .args(["--json", "install", "--no-security-summary", "--no-skills"])
                .output()
                .expect("run an install whose transitive metadata fetch fails");

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(1),
                "{resolver} {code}: {stdout}\n{stderr}"
            );
            let json = assertions::parse_json_output(&output.stdout);
            assert_eq!(json["error_code"], code, "{resolver}: {json}");
            assert!(
                json["error"]
                    .as_str()
                    .unwrap()
                    .contains("react-dom@^18 (required by ui-kit@2.1.0)"),
                "{resolver} {code}: {json}"
            );
            assert!(!project.path().join("node_modules/ui-kit").exists());
        }
    }
}

#[tokio::test]
async fn install_firewall_enforce_reports_unreadable_saved_login_as_credential_storage_json() {
    let project = warm_public_npm_lockfile_project_for_offline_firewall("enforce").await;
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(mock.server())
        .await;
    support::auth_state::seed_sessions(
        project.home(),
        &[support::auth_state::SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("access-before-corruption"),
            refresh_token: None,
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );
    support::auth_state::overwrite_credentials_store_preserving_authority(
        project.home(),
        &serde_json::json!({ mock.url(): { "corrupt": true } }),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run install with an unreadable saved login");

    assert!(
        !output.status.success(),
        "enforce-mode firewall must fail closed when the saved login is unreadable\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(
        json["error_code"], "credential_storage",
        "a local credential failure must not be reported as a registry error: {json}"
    );
    assert!(
        json.get("next_steps").is_none(),
        "local storage failures must not tell users to sign in again: {json}"
    );
    assert!(
        !project.path().join("node_modules").exists(),
        "enforce must fail before linking"
    );
}

#[tokio::test]
async fn install_offline_firewall_enforce_uses_public_lockfile_source_when_npmrc_drifts() {
    let project = warm_public_npm_lockfile_project_for_offline_firewall("enforce").await;
    project.write_file(".npmrc", "registry=https://npm.internal.example.com/\n");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install with drifted npmrc");

    assert!(
        !output.status.success(),
        "offline enforce must still check public lockfile source when .npmrc drifts\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("npm firewall verdict preflight requires network access"),
        "offline enforce failure must come from firewall preflight; got:\n{combined}"
    );
    assert!(
        !project.path().join("node_modules").exists(),
        "offline enforce must fail before recreating node_modules"
    );
}

#[tokio::test]
async fn install_offline_with_default_v2_store_relinks_from_object_store() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "offline-v2-store",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let online = lpm_with_registry(&project, &mock.url())
        .env_remove("LPM_STORE_VERSION")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run online v2 install");
    assert!(
        online.status.success(),
        "online v2 install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&online.stdout),
        String::from_utf8_lossy(&online.stderr)
    );

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env_remove("LPM_STORE_VERSION")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline v2 install");

    assert!(
        offline.status.success(),
        "offline v2 install must reuse the default object store\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline.stdout),
        String::from_utf8_lossy(&offline.stderr)
    );
    assertions::assert_in_node_modules(project.path(), "is-number");
    assert!(
        project.home().join(".lpm/store/v2").is_dir(),
        "default online and offline installs must populate the v2 store"
    );
    assert!(
        !project.home().join(".lpm/store/v1").exists(),
        "default online and offline installs must not write the v1 store"
    );
    assert!(
        !project.home().join(".lpm/store/v3").exists(),
        "default online and offline installs must not activate the experimental v3 store"
    );
}

#[tokio::test]
async fn install_explicit_v3_lazily_migrates_v2_object_offline_without_rewriting_lockfiles() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;
    let project = TempProject::empty(
        r#"{
        "name": "offline-v2-to-v3-migration",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let seeded = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed the v2 store");
    assert!(
        seeded.status.success(),
        "v2 seed install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&seeded.stdout),
        String::from_utf8_lossy(&seeded.stderr)
    );

    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let v2_object = v2_store.resolved_object_dir(&sri).unwrap();
    let v2_bytes = std::fs::read(v2_object.join("index.js")).expect("read seeded v2 object");
    let lock_before = std::fs::read(project.path().join("lpm.lock")).expect("read lpm.lock");
    let lockb_before = std::fs::read(project.path().join("lpm.lockb")).ok();
    let requests_before = mock.tarball_request_count("is-number", "7.0.0").await;
    assert_eq!(requests_before, 1, "v2 seed must download one tarball");

    let migrated = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("LPM_STORE_VERSION", "v3")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run offline v2-to-v3 migration");
    assert!(
        migrated.status.success(),
        "explicit v3 install must migrate the v2 object without network access\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&migrated.stdout),
        String::from_utf8_lossy(&migrated.stderr)
    );

    let v3_store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v3"));
    let v3_object = v3_store.paths().object_dir(&sri).unwrap();
    assert_eq!(
        std::fs::read(v3_object.join("index.js")).expect("read migrated v3 object"),
        v2_bytes,
        "lazy migration must preserve extracted package bytes"
    );
    assert_eq!(
        std::fs::read(v2_object.join("index.js")).expect("read retained v2 object"),
        v2_bytes,
        "lazy migration must not mutate the v2 store"
    );
    assert_eq!(
        mock.tarball_request_count("is-number", "7.0.0").await,
        requests_before,
        "lazy migration must not redownload the tarball"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).expect("read migrated lpm.lock"),
        lock_before,
        "v2-to-v3 migration must keep lpm.lock byte-identical"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lockb")).ok(),
        lockb_before,
        "v2-to-v3 migration must leave lpm.lockb as it was"
    );
    assertions::assert_in_node_modules(project.path(), "is-number");
}

#[tokio::test]
async fn install_default_v2_lazily_migrates_v3_object_offline_without_rewriting_lockfiles() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;
    let project = TempProject::empty(
        r#"{
        "name": "offline-v3-to-v2-migration",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let seeded = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed the v3 store");
    assert!(
        seeded.status.success(),
        "v3 seed install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&seeded.stdout),
        String::from_utf8_lossy(&seeded.stderr)
    );

    let sri = compute_integrity(&tarball);
    let v3_store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v3"));
    let v3_object = v3_store.paths().object_dir(&sri).unwrap();
    let v3_bytes = std::fs::read(v3_object.join("index.js")).expect("read seeded v3 object");
    let lock_before = std::fs::read(project.path().join("lpm.lock")).expect("read lpm.lock");
    let lockb_before = std::fs::read(project.path().join("lpm.lockb")).ok();
    let requests_before = mock.tarball_request_count("is-number", "7.0.0").await;
    assert_eq!(requests_before, 1, "v3 seed must download one tarball");

    let migrated = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env_remove("LPM_STORE_VERSION")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run offline v3-to-v2 migration");
    assert!(
        migrated.status.success(),
        "default v2 install must migrate the v3 object without network access\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&migrated.stdout),
        String::from_utf8_lossy(&migrated.stderr)
    );

    let v2_store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let v2_object = v2_store.paths().object_dir(&sri).unwrap();
    assert_eq!(
        std::fs::read(v2_object.join("index.js")).expect("read migrated v2 object"),
        v3_bytes,
        "rollback migration must preserve extracted package bytes"
    );
    assert_eq!(
        std::fs::read(v3_object.join("index.js")).expect("read retained v3 object"),
        v3_bytes,
        "rollback migration must not mutate the v3 store"
    );
    assert_eq!(
        mock.tarball_request_count("is-number", "7.0.0").await,
        requests_before,
        "rollback migration must not redownload the tarball"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).expect("read migrated lpm.lock"),
        lock_before,
        "v3-to-v2 migration must keep lpm.lock byte-identical"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lockb")).ok(),
        lockb_before,
        "v3-to-v2 migration must leave lpm.lockb as it was"
    );
    assertions::assert_in_node_modules(project.path(), "is-number");
}

#[tokio::test]
async fn store_verify_deep_detects_same_size_v3_blob_tampering() {
    let mock = MockRegistry::start().await;
    let clean_bytes = b"same-size-clean";
    let tarball =
        make_tarball_with_files("cas-deep-verify", "1.0.0", &[("payload.bin", clean_bytes)]);
    mock.with_package("cas-deep-verify", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
        "name": "cas-deep-verify-project",
        "version": "1.0.0",
        "dependencies": {
            "cas-deep-verify": "1.0.0"
        }
    }"#,
    );

    let installed = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install v3 deep-verification fixture");
    assert!(
        installed.status.success(),
        "v3 fixture install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr)
    );

    let blob = find_v3_blob_with_contents(&project, clean_bytes);
    std::fs::write(&blob, b"same-size-dirty").expect("tamper v3 CAS blob");
    let verified = lpm(&project)
        .args(["--json", "store", "verify", "--deep"])
        .output()
        .expect("run deep store verification");
    assert!(
        !verified.status.success(),
        "deep verification must reject same-size CAS tampering\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&verified.stdout).expect("deep verification failure must emit JSON");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(
        envelope["cas"]["blob_integrity_recomputed"],
        serde_json::json!(true)
    );
    assert!(
        envelope["issues"]
            .as_array()
            .expect("issues must be an array")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|issue| issue.contains("v3 CAS") && issue.contains("failed integrity validation")),
        "deep verification must identify the corrupt CAS blob: {envelope}"
    );
}

#[tokio::test]
async fn cache_prune_keeps_shared_v3_blob_until_its_last_package_reference_is_removed() {
    let mock = MockRegistry::start().await;
    let shared_bytes = b"shared-cas-payload";
    let first_tarball =
        make_tarball_with_files("cas-first", "1.0.0", &[("shared.bin", shared_bytes)]);
    let second_tarball =
        make_tarball_with_files("cas-second", "1.0.0", &[("shared.bin", shared_bytes)]);
    mock.with_package("cas-first", "1.0.0", &first_tarball)
        .await;
    mock.with_package("cas-second", "1.0.0", &second_tarball)
        .await;
    let project = TempProject::empty(
        r#"{
        "name": "cas-last-reference-project",
        "version": "1.0.0",
        "dependencies": {
            "cas-first": "1.0.0",
            "cas-second": "1.0.0"
        }
    }"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install shared CAS fixture");
    assert!(
        initial.status.success(),
        "shared CAS fixture install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr)
    );
    let shared_blob = find_v3_blob_with_contents(&project, shared_bytes);

    project.write_file(
        "package.json",
        r#"{
        "name": "cas-last-reference-project",
        "version": "1.0.0",
        "dependencies": {
            "cas-second": "1.0.0"
        }
    }"#,
    );
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove prior links before relinking one package");
    let one_reference = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("remove the first package reference");
    assert!(
        one_reference.status.success(),
        "install after removing first reference failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&one_reference.stdout),
        String::from_utf8_lossy(&one_reference.stderr)
    );
    let first_prune = lpm(&project)
        .args([
            "cache",
            "prune",
            "--apply",
            "--project",
            project.path().to_str().expect("project path must be UTF-8"),
            "--json",
        ])
        .output()
        .expect("prune after removing first reference");
    assert!(
        first_prune.status.success(),
        "first-reference prune failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first_prune.stdout),
        String::from_utf8_lossy(&first_prune.stderr)
    );
    assert!(
        shared_blob.is_file(),
        "a blob shared by a reachable package must survive prune"
    );

    project.write_file(
        "package.json",
        r#"{
        "name": "cas-last-reference-project",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove prior links before relinking an empty project");
    let no_references = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("remove the last package reference");
    assert!(
        no_references.status.success(),
        "install after removing last reference failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&no_references.stdout),
        String::from_utf8_lossy(&no_references.stderr)
    );
    let last_prune = lpm(&project)
        .args([
            "cache",
            "prune",
            "--apply",
            "--project",
            project.path().to_str().expect("project path must be UTF-8"),
            "--json",
        ])
        .output()
        .expect("prune after removing last reference");
    assert!(
        last_prune.status.success(),
        "last-reference prune failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&last_prune.stdout),
        String::from_utf8_lossy(&last_prune.stderr)
    );
    assert!(
        !shared_blob.exists(),
        "the shared blob must be deleted after its last package reference is removed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&last_prune.stdout),
        String::from_utf8_lossy(&last_prune.stderr)
    );
}

#[tokio::test]
async fn install_source_analysis_defaults_off_and_opt_in_backfills_cache_without_redownload() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_with_files(
        "source-analysis-backfill",
        "1.0.0",
        &[("behavior.js", b"eval('source-analysis-backfill')")],
    );
    mock.with_package("source-analysis-backfill", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
        "name": "source-analysis-backfill-project",
        "version": "1.0.0",
        "dependencies": {
            "source-analysis-backfill": "1.0.0"
        }
    }"#,
    );
    let config_path = project.home().join(".lpm/config.toml");
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();

    let disabled = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to install with source analysis disabled");
    assert!(
        disabled.status.success(),
        "disabled source-analysis install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&disabled.stdout),
        String::from_utf8_lossy(&disabled.stderr)
    );

    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at_with_policies(
        project.home().join(".lpm/store/v2"),
        lpm_store::v2::ObjectIntegrityPolicy::Source,
        lpm_store::SecurityAnalysisPolicy::Disabled,
    );
    let object_dir = v2_store.paths().object_dir(&sri).unwrap();
    assert!(
        !object_dir.join(".lpm-security.json").exists(),
        "disabled install must not create an analysis cache"
    );
    let initial_tarball_requests = mock
        .tarball_request_count("source-analysis-backfill", "1.0.0")
        .await;
    assert_eq!(initial_tarball_requests, 1);

    std::fs::write(&config_path, "install-time-source-analysis = true\n").unwrap();
    let enabled = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to reinstall after enabling source analysis");
    assert!(
        enabled.status.success(),
        "re-enabled source-analysis install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&enabled.stdout),
        String::from_utf8_lossy(&enabled.stderr)
    );
    assert_eq!(
        mock.tarball_request_count("source-analysis-backfill", "1.0.0")
            .await,
        initial_tarball_requests,
        "re-enabling source analysis must reuse extracted bytes"
    );
    let analysis = lpm_security::behavioral::read_cached_analysis(&object_dir, &sri)
        .expect("re-enabled install must backfill a current cache");
    assert_eq!(analysis.version, lpm_security::behavioral::SCHEMA_VERSION);
    assert!(analysis.source.eval);
}

#[tokio::test]
async fn install_disabled_lpm_insights_skips_enrichment_request_but_keeps_local_findings() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_with_files(
        "@lpm.dev/test.local-findings",
        "1.0.0",
        &[("behavior.js", b"eval('local-finding')")],
    );
    mock.with_package("@lpm.dev/test.local-findings", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
        "name": "disabled-lpm-insights-project",
        "version": "1.0.0",
        "dependencies": {
            "@lpm.dev/test.local-findings": "1.0.0"
        }
    }"#,
    );
    let config_path = project.home().join(".lpm/config.toml");
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    std::fs::write(
        &config_path,
        "fetch-lpm-security-insights = false\ninstall-time-source-analysis = true\n",
    )
    .unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-skills"])
        .output()
        .expect("failed to install with LPM insights disabled");
    assert!(
        output.status.success(),
        "install with LPM insights disabled failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Capabilities") && stderr.contains("eval()") && stderr.contains("0 High"),
        "local capabilities must remain separate from security findings; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("lpm query"),
        "normal install must keep capability query hints compact; stderr:\n{stderr}"
    );

    let batch_requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .into_iter()
        .filter(|request| request.url.path() == "/api/registry/batch-metadata")
        .count();
    assert_eq!(
        batch_requests, 1,
        "disabled LPM insights must leave only the resolver batch request"
    );
}

#[tokio::test]
async fn install_v2_tree_integrity_cache_hit_repairs_tampered_object_before_linking() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "v2-cache-integrity",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run first v2 install");
    assert!(
        first.status.success(),
        "first v2 install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );

    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let object_dir = v2_store.paths().object_dir(&sri).unwrap();
    let index_js = object_dir.join("index.js");
    assert!(
        index_js.is_file(),
        "warm v2 object should contain package index.js at {}",
        index_js.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&object_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    std::fs::write(&index_js, b"module.exports = 'tampered';").unwrap();

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let second = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run second v2 install");
    assert!(
        second.status.success(),
        "second v2 install must refetch and repair a tampered object\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );

    assert_eq!(std::fs::read(&index_js).unwrap(), b"module.exports = {};");
    assert_eq!(
        std::fs::read(project.path().join("node_modules/is-number/index.js")).unwrap(),
        b"module.exports = {};"
    );
}

#[tokio::test]
async fn install_source_policy_migrates_legacy_tree_link_entry_without_stale_warning() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "v2-link-warning-migration",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let legacy = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed legacy tree-mode v2 install");
    assert!(
        legacy.status.success(),
        "legacy tree-mode v2 install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&legacy.stdout),
        String::from_utf8_lossy(&legacy.stderr)
    );
    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at_with_object_integrity_policy(
        project.home().join(".lpm/store/v2"),
        lpm_store::v2::ObjectIntegrityPolicy::Tree,
    );
    assert!(
        v2_store.reusable_object(&sri).unwrap().is_some(),
        "seeded tree-mode object must be reusable before source-policy migration"
    );

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let migrated = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "source")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to migrate legacy tree-mode v2 link entry");
    let stdout = String::from_utf8_lossy(&migrated.stdout);
    let stderr = String::from_utf8_lossy(&migrated.stderr);
    assert!(
        migrated.status.success(),
        "source-mode v2 install should migrate the legacy link entry\nstdout: {stdout}\nstderr: {stderr}"
    );
    for warning in [
        "v2 store: treating object as unusable",
        "v2 store: removing incomplete or unverifiable object",
        "v2 store: incomplete or stale link entry",
    ] {
        assert!(
            !stderr.contains(warning),
            "legacy migration must stay out of user-facing v2 store warnings\nmatched: {warning}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assertions::assert_in_node_modules(project.path(), "is-number");
}

/// The record a v2 object keeps beside its tree in `objects/.lpm-object-meta/`.
fn object_record_path(object_dir: &std::path::Path) -> std::path::PathBuf {
    let name = object_dir.file_name().unwrap().to_str().unwrap();
    object_dir
        .parent()
        .unwrap()
        .join(".lpm-object-meta")
        .join(format!("{name}.json"))
}

fn object_record(object_dir: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(object_record_path(object_dir)).unwrap()).unwrap()
}

/// Rewrite a v2 object the way releases before tree snapshots wrote it: its
/// identity in its own tree, no snapshot, no record.
fn move_object_identity_into_tree_without_snapshot(object_dir: &std::path::Path) {
    let record = object_record(object_dir);
    std::fs::write(
        object_dir.join(".integrity"),
        record["source_sri"].as_str().unwrap(),
    )
    .unwrap();
    std::fs::write(
        object_dir.join(".lpm-object-integrity"),
        format!("{}\n", record["object_integrity"].as_str().unwrap()),
    )
    .unwrap();
    std::fs::remove_file(object_record_path(object_dir)).unwrap();
}

#[tokio::test]
async fn install_tree_policy_migrates_snapshotful_source_object_without_refetch_or_stale_warning() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "v2-source-to-tree-migration",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let source = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed snapshotful v2 install");
    assert!(
        source.status.success(),
        "snapshotful v2 seed install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&source.stdout),
        String::from_utf8_lossy(&source.stderr)
    );
    let seed_tarball_requests = mock.tarball_request_count("is-number", "7.0.0").await;
    assert_eq!(
        seed_tarball_requests, 1,
        "seed install should download the package exactly once"
    );
    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at_with_object_integrity_policy(
        project.home().join(".lpm/store/v2"),
        lpm_store::v2::ObjectIntegrityPolicy::Source,
    );
    let object_dir = v2_store.paths().object_dir(&sri).unwrap();
    // Rewrite the seeded record's `object_integrity` to `source:<sri>` while
    // retaining its real EntryDigestV2 `tree_snapshot.content_integrity`,
    // simulating a pre-lazy snapshotful Source-mode object.
    let mut record = object_record(&object_dir);
    record["object_integrity"] =
        serde_json::Value::String(lpm_store::v2::source_object_integrity(&sri));
    std::fs::write(
        object_record_path(&object_dir),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    assert!(
        v2_store.reusable_object(&sri).unwrap().is_some(),
        "seeded source-mode object must be reusable before tree-policy migration"
    );
    assert!(
        object_record(&object_dir)["tree_snapshot"]["content_integrity"].is_string(),
        "snapshotful source-mode objects must carry a tree baseline for later tree-policy migration"
    );

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let migrated = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to migrate source-mode v2 link entry");
    let stdout = String::from_utf8_lossy(&migrated.stdout);
    let stderr = String::from_utf8_lossy(&migrated.stderr);
    assert!(
        migrated.status.success(),
        "tree-mode v2 install should migrate the source link entry\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        mock.tarball_request_count("is-number", "7.0.0").await,
        seed_tarball_requests,
        "snapshotful source-to-tree migration must reuse the existing object without refetching"
    );
    for warning in [
        "v2 store: treating object as unusable",
        "v2 store: removing incomplete or unverifiable object",
        "v2 store: incomplete or stale link entry",
    ] {
        assert!(
            !stderr.contains(warning),
            "source-to-tree migration must stay out of user-facing v2 store warnings\nmatched: {warning}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assertions::assert_in_node_modules(project.path(), "is-number");
}

#[tokio::test]
async fn install_tree_policy_refetches_snapshotless_source_object_without_stale_warning() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "v2-snapshotless-source-to-tree-migration",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let source = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "source")
        .env("LPM_DISABLE_EXT4_DIRECT_RENAME", "1")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to seed source-mode v2 install");
    assert!(
        source.status.success(),
        "source-mode v2 install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&source.stdout),
        String::from_utf8_lossy(&source.stderr)
    );
    let seed_tarball_requests = mock.tarball_request_count("is-number", "7.0.0").await;
    assert_eq!(
        seed_tarball_requests, 1,
        "source-mode seed should download the package exactly once"
    );
    let sri = compute_integrity(&tarball);
    let v2_store = lpm_store::v2::Store::at_with_object_integrity_policy(
        project.home().join(".lpm/store/v2"),
        lpm_store::v2::ObjectIntegrityPolicy::Source,
    );
    let object_dir = v2_store.paths().object_dir(&sri).unwrap();
    let object_snapshot = object_dir.join(".lpm-tree-snapshot.json");
    move_object_identity_into_tree_without_snapshot(&object_dir);
    assert!(
        v2_store.reusable_object(&sri).unwrap().is_some(),
        "seeded snapshotless source-mode object must still satisfy source policy"
    );
    assert!(
        !object_snapshot.exists(),
        "test setup must simulate the legacy snapshotless source-object shape"
    );

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let migrated = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to repair snapshotless source-mode v2 object");
    let stdout = String::from_utf8_lossy(&migrated.stdout);
    let stderr = String::from_utf8_lossy(&migrated.stderr);
    assert!(
        migrated.status.success(),
        "tree-mode v2 install should repair the snapshotless source object\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        mock.tarball_request_count("is-number", "7.0.0").await,
        seed_tarball_requests + 1,
        "snapshotless source objects need fresh tarball bytes before tree-policy reuse"
    );
    for warning in [
        "v2 store: treating object as unusable",
        "v2 store: removing incomplete or unverifiable object",
        "v2 store: incomplete or stale link entry",
    ] {
        assert!(
            !stderr.contains(warning),
            "snapshotless source repair must stay out of user-facing v2 store warnings\nmatched: {warning}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
    assertions::assert_in_node_modules(project.path(), "is-number");
    assert!(
        object_record(&object_dir)["tree_snapshot"]["content_integrity"].is_string(),
        "fresh repair must restore the tree snapshot baseline"
    );
    assert!(
        !object_snapshot.exists() && !object_dir.join(".lpm-object-integrity").exists(),
        "the repaired object keeps its identity in its record"
    );
}

#[tokio::test]
async fn install_without_harness_overrides_uses_shipped_v2_layout() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "default-v2-layout",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env_remove("LPM_STORE_VERSION")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run install with shipped defaults");

    assert!(
        output.status.success(),
        "default install should succeed with the shipped v2 layout\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let package_path = project.path().join("node_modules/is-number");
    assertions::assert_in_node_modules(project.path(), "is-number");
    let metadata = std::fs::symlink_metadata(&package_path)
        .expect("installed package should have filesystem metadata");
    assert!(
        metadata.file_type().is_symlink(),
        "shipped default layout should expose root packages as virtual-store symlinks, not v1 real dirs"
    );
    assert!(
        !project.path().join(".lpm/wrappers").exists(),
        "shipped v2 layout should not create project-local v1 wrappers"
    );
    assert!(
        !project.path().join(".lpm/hoisted").exists(),
        "shipped v2 layout should not create project-local v1 hoisted state"
    );
    assert!(
        !project.home().join(".lpm/store/v1").exists(),
        "shipped v2 layout should not populate the v1 store"
    );
    assert!(
        project.home().join(".lpm/store/v2").is_dir(),
        "shipped v2 layout should populate the v2 store"
    );
    assert!(
        !project.home().join(".lpm/store/v3").exists(),
        "shipped v2 layout should not populate the experimental v3 store"
    );
}

#[tokio::test]
async fn install_with_explicit_v1_uses_v1_store_and_isolated_linker() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "7.0.0");
    mock.with_package("is-number", "7.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "explicit-v1-layout",
        "version": "1.0.0",
        "dependencies": {
            "is-number": "7.0.0"
        }
    }"#,
    );

    let output = lpm_v1_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker",
            "isolated",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run explicit v1 install");

    assert!(
        output.status.success(),
        "explicit v1 install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .home()
            .join(".lpm/store/v1/is-number@7.0.0/package.json")
            .is_file(),
        "explicit v1 install must populate the v1 package store"
    );
    assert!(
        project
            .path()
            .join(".lpm/wrappers/is-number@7.0.0/node_modules/is-number/package.json")
            .is_file(),
        "explicit v1 isolated install must populate the matching wrapper layout"
    );
}

#[tokio::test]
async fn install_offline_json_empty_fingerprints_emit_null() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "offline-json-fingerprints",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    if nm.exists() {
        std::fs::remove_dir_all(&nm).unwrap();
    }

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline install --json");

    assert!(
        output.status.success(),
        "offline install --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("offline install --json must emit valid JSON");

    assert_eq!(envelope["offline"], serde_json::json!(true));
    assert_eq!(envelope["patches_count"], serde_json::json!(0));
    assert_eq!(envelope["patches_fingerprint"], serde_json::Value::Null);
    assert_eq!(envelope["blocked_count"], serde_json::json!(0));
    assert_eq!(envelope["blocked_set_fingerprint"], serde_json::Value::Null);
}

// ─── Offline Without Lockfile Fails ──────────────────────────────

#[test]
fn install_offline_without_lockfile_fails() {
    let project = TempProject::empty(
        r#"{
        "name": "offline-no-lock",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["install", "--offline"])
        .output()
        .expect("failed to run offline install");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lockfile") || stderr.contains("--offline"),
        "expected error about missing lockfile for offline mode, got:\n{stderr}"
    );
}

// ─── dependency save semantics ─────────────────────────
//
// These tests validate the manifest-write contract documented in
// Tests for the dependency save semantics. They are
// load-bearing for the "no `*` default" rule and the
// "placeholder-never-survives-failure" invariant added during plan review.
//
// All four are red until the implementation lands; bare installs
// currently write `"*"` to the manifest, so row 1 fails immediately, and the
// failure-restore test fails because there is no transaction guard yet.

/// Helper to fetch the `dependencies` map from a project's package.json.
fn read_dependencies(project: &TempProject) -> serde_json::Map<String, serde_json::Value> {
    let raw = project.read_file("package.json");
    let doc: serde_json::Value =
        serde_json::from_str(&raw).expect("package.json must be valid JSON");
    doc.get("dependencies")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

/// Mount the canonical `ms@2.1.3` package + batch metadata on the mock.
async fn mount_ms_2_1_3(mock: &MockRegistry) {
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;
}

/// The harness names npm's global configuration, so a command reads the
/// test's own file and not the machine's.
#[tokio::test]
async fn a_command_reads_no_npm_configuration_below_a_node_prefix() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{
  "name": "own-npm-configuration",
  "version": "1.0.0",
  "dependencies": {}
}"#,
    );
    let prefix = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(prefix.path().join("etc")).unwrap();
    std::fs::write(
        prefix.path().join("etc").join("npmrc"),
        "registry=http://127.0.0.1:9/\n",
    )
    .unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .env("NPM_CONFIG_PREFIX", prefix.path())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run the install");

    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assertions::assert_in_node_modules(project.path(), "ms");
}

#[tokio::test]
async fn bare_add_persists_finalized_manifest_in_lockfile_and_stays_up_to_date() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;
    let project = TempProject::empty(
        r#"{
  "name": "bare-add-lockfile-reconciliation",
  "version": "1.0.0",
  "dependencies": {}
}"#,
    );

    let add = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run bare package add");
    assert!(
        add.status.success(),
        "bare package add should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr),
    );

    let manifest_dependencies = read_dependencies(&project);
    assert_eq!(
        manifest_dependencies
            .get("ms")
            .and_then(|value| value.as_str()),
        Some("^2.1.3"),
        "bare add should finalize the saved dependency range",
    );

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("read lockfile after bare add");
    let importer = lockfile
        .importers
        .get(".")
        .expect("bare add should persist the root importer");
    assert_eq!(
        importer.dependencies.get("ms").map(String::as_str),
        Some("^2.1.3"),
        "lockfile importer must match the finalized package.json before add commits",
    );
    let lockfile_before = project.read_file(lpm_lockfile::LOCKFILE_NAME);

    let reinstall = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run immediate install after bare add");
    assert!(
        reinstall.status.success(),
        "immediate install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&reinstall.stdout),
        String::from_utf8_lossy(&reinstall.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&reinstall.stdout),
        String::from_utf8_lossy(&reinstall.stderr),
    );
    assert!(
        combined.to_lowercase().contains("up to date"),
        "the finalized add state should hit the freshness fast path:\n{combined}",
    );
    assert_eq!(
        project.read_file(lpm_lockfile::LOCKFILE_NAME),
        lockfile_before,
        "an immediate install must not rewrite an already-current lockfile",
    );
}

#[tokio::test]
async fn npm_only_install_separates_capabilities_from_noncritical_security_findings() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_with_files(
        "local-security-finding",
        "1.0.0",
        &[(
            "danger.js",
            b"module.exports = eval(process.env.LPM_INPUT);\n",
        )],
    );
    mock.with_package("local-security-finding", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
  "name": "npm-only-security-summary",
  "version": "1.0.0",
  "lpm": {
    "strictDeps": "loose"
  },
  "dependencies": {
    "local-security-finding": "1.0.0"
  }
}"#,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills"])
        .output()
        .expect("run npm-only install with a behavioral finding");
    assert!(
        output.status.success(),
        "npm-only install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("Security summary")
            && combined.contains("0 Critical")
            && combined.contains("0 High")
            && combined.contains("1 Medium")
            && combined.contains("Run lpm audit for full details."),
        "local source analysis must use a severity roll-up without an @lpm.dev dependency:\n{combined}",
    );
    assert!(
        combined.contains("Capabilities")
            && combined.contains("eval()")
            && !combined.contains("no license")
            && !combined.contains("lpm query"),
        "normal install must hide noncritical finding details:\n{combined}",
    );
}

#[tokio::test]
async fn verbose_npm_only_install_reports_noncritical_finding_details() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_with_files(
        "verbose-local-security-finding",
        "1.0.0",
        &[(
            "danger.js",
            b"module.exports = eval(process.env.LPM_INPUT);\n",
        )],
    );
    mock.with_package("verbose-local-security-finding", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{
  "name": "verbose-npm-only-security-summary",
  "version": "1.0.0",
  "dependencies": {
    "verbose-local-security-finding": "1.0.0"
  }
}"#,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--verbose", "install", "--no-skills"])
        .output()
        .expect("run verbose npm-only install with behavioral findings");
    assert!(
        output.status.success(),
        "verbose npm-only install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        combined.contains("eval()")
            && combined.contains("no license")
            && combined.contains("lpm query \":no-license\"")
            && combined.contains("lpm query \":eval,:env\""),
        "verbose install must show noncritical finding details and selectors:\n{combined}",
    );
}

#[tokio::test]
async fn install_security_summary_ignores_forged_store_analysis_sidecars() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_with_files(
        "forged-analysis-sidecar",
        "1.0.0",
        &[(
            "danger.js",
            b"module.exports = eval(process.env.LPM_INPUT);\n",
        )],
    );
    mock.with_package("forged-analysis-sidecar", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(
        r#"{"name":"forged-analysis-host","version":"1.0.0","dependencies":{"forged-analysis-sidecar":"1.0.0"}}"#,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let first = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install behavioral fixture");
    assert!(
        first.status.success(),
        "fixture install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    let store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let sri = compute_integrity(&tarball);
    let object_dir = store.paths().object_dir(&sri).unwrap();
    let mut forged = lpm_security::behavioral::read_cached_analysis(&object_dir, &sri)
        .expect("install must create an analysis sidecar");
    assert!(
        forged.source.eval,
        "fixture sidecar must initially detect eval"
    );
    forged.source.eval = false;
    lpm_security::behavioral::write_cached_analysis(&object_dir, &forged, &sri)
        .expect("forge a current-schema clean sidecar");
    std::fs::remove_file(project.path().join(".lpm/install-hash"))
        .expect("force the warm lockfile path through the post-install summary");

    let second = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["--verbose", "install", "--no-skills"])
        .output()
        .expect("run warm install with forged analysis sidecar");
    assert!(
        second.status.success(),
        "warm install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        combined.contains("eval()"),
        "the summary must derive findings from live package bytes, not the forged sidecar:\n{combined}",
    );
}

async fn mount_info_only_behavioral_package(mock: &MockRegistry, name: &str) {
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": name,
            "version": "1.0.0",
            "main": "index.js",
            "license": "MIT"
        }),
        &[(
            "index.js",
            b"module.exports = process.env.NODE_ENV;\nconst docs = 'https://example.com/docs';\n",
        )],
    );
    mock.with_package(name, "1.0.0", &tarball).await;
}

#[tokio::test]
async fn install_hides_info_only_behavioral_metadata_by_default() {
    let mock = MockRegistry::start().await;
    mount_info_only_behavioral_package(&mock, "info-only-default").await;
    let project = TempProject::empty(
        r#"{"name":"info-only-default-app","version":"1.0.0","dependencies":{"info-only-default":"1.0.0"}}"#,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills"])
        .output()
        .expect("run install with Info behavioral metadata");

    assert!(output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains("Security summary"));
    assert!(!combined.contains("Behavioral metadata"));
}

#[tokio::test]
async fn verbose_install_shows_info_metadata_with_matching_query_hint() {
    let mock = MockRegistry::start().await;
    mount_info_only_behavioral_package(&mock, "info-only-verbose").await;
    let project = TempProject::empty(
        r#"{"name":"info-only-verbose-app","version":"1.0.0","dependencies":{"info-only-verbose":"1.0.0"}}"#,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--verbose", "install", "--no-skills"])
        .output()
        .expect("run verbose install with Info behavioral metadata");

    assert!(output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Behavioral metadata · 1 package · 2 signals"),
        "verbose install omitted Info behavioral metadata:\n{combined}",
    );
    assert!(combined.contains("environment-variable access"));
    assert!(combined.contains("URL literals"));
    assert!(combined.contains("trivial package"));
    assert!(combined.contains("lpm query \":env\""));
    assert!(combined.contains("lpm query \":url-strings,:trivial\""));
    assert!(!combined.contains("lpm query \":critical\""));
    assert!(!combined.contains("Security summary"));
}

async fn mount_registry_version(
    mock: &MockRegistry,
    name: &str,
    version: &str,
    dependencies: serde_json::Value,
) -> serde_json::Value {
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": name,
            "version": version,
            "dependencies": dependencies,
        }),
        &[],
    );
    let integrity = compute_integrity(&tarball);
    mock.with_package_and_deps(name, version, &tarball, dependencies.clone())
        .await;
    serde_json::json!({
        "name": name,
        "version": version,
        "dist": {
            "tarball": format!("{}/tarballs/{name}/-/{name}-{version}.tgz", mock.url()),
            "integrity": integrity,
        },
        "dependencies": dependencies,
    })
}

fn packument(name: &str, latest: &str, versions: Vec<serde_json::Value>) -> serde_json::Value {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for version in versions {
        let version_str = version["version"]
            .as_str()
            .expect("packument versions must have a version string")
            .to_string();
        versions_map.insert(version_str.clone(), version);
        time_map.insert(version_str, serde_json::json!("2025-01-01T00:00:00.000Z"));
    }
    serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
        "time": time_map,
    })
}

/// row 1 (smoke): a bare `lpm install ms` must write
/// `"ms": "^2.1.3"` into `package.json`, NOT `"ms": "*"`.
///
/// This is the load-bearing test for the entire phase.
#[tokio::test]
async fn install_bare_writes_caret_resolved_not_wildcard() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-row1",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let deps = read_dependencies(&project);
    let ms_spec = deps
        .get("ms")
        .and_then(|v| v.as_str())
        .expect("dependencies.ms must be present after install");

    assert_eq!(
        ms_spec, "^2.1.3",
        "default: bare `lpm install ms` must save `^<resolved>`, got `{ms_spec}`. \
         If this is `\"*\"`, the placeholder is leaking into the final manifest."
    );
}

#[tokio::test]
async fn install_add_with_transitive_same_name_keeps_only_the_new_direct_version() {
    let mock = MockRegistry::start().await;

    let kit_v1 = mount_registry_version(
        &mock,
        "kit",
        "1.0.0",
        serde_json::json!({ "chalk": "4.1.2" }),
    )
    .await;
    let chalk_v4 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "chalk",
            "version": "4.1.2",
            "dependencies": {},
        }),
        &[],
    );
    let chalk_v5 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "chalk",
            "version": "5.0.0",
            "dependencies": {},
        }),
        &[],
    );
    mock.with_full_package_metadata(
        "chalk",
        "5.0.0",
        &[
            ("4.1.2", serde_json::json!({}), Some(chalk_v4)),
            ("5.0.0", serde_json::json!({}), Some(chalk_v5)),
        ],
    )
    .await;

    mock.with_batch_metadata(vec![packument("kit", "1.0.0", vec![kit_v1])])
        .await;

    let project = TempProject::empty(
        r#"{
        "name": "direct-vs-transitive-name-collision",
        "version": "1.0.0",
        "dependencies": {
            "kit": "^1.0.0"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "chalk", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install add-path for direct/transitive name collision");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "install add-path must succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains("appears as a direct dep more than once"),
        "install must not misclassify the transitive chalk as a second direct dep:\n{stderr}"
    );
    assert!(
        stderr.matches("+ chalk@").count() == 1,
        "added-list must contain exactly one chalk entry:\n{stderr}"
    );
    assert!(
        stderr.contains("+ chalk@5.0.0"),
        "added-list must keep the newly added direct chalk version:\n{stderr}"
    );
    assert!(
        !stderr.contains("+ chalk@4.1.2"),
        "added-list must not surface the transitive chalk version as direct:\n{stderr}"
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("package.json parses");
    assert_eq!(
        manifest["dependencies"]["chalk"],
        serde_json::json!("^5.0.0"),
        "bare direct add must save the newly requested latest version, not the existing transitive version"
    );
}

#[tokio::test]
async fn uninstall_then_reinstall_same_packages_reports_only_readded_direct_deps() {
    let mock = MockRegistry::start().await;

    let alpha_v1 = mount_registry_version(&mock, "alpha", "1.0.0", serde_json::json!({})).await;
    let beta_v1 = mount_registry_version(&mock, "beta", "1.0.0", serde_json::json!({})).await;
    let gamma_v1 = mount_registry_version(&mock, "gamma", "1.0.0", serde_json::json!({})).await;

    mock.with_batch_metadata(vec![
        packument("alpha", "1.0.0", vec![alpha_v1]),
        packument("beta", "1.0.0", vec![beta_v1]),
        packument("gamma", "1.0.0", vec![gamma_v1]),
    ])
    .await;

    let project = TempProject::empty(
        r#"{
        "name": "reinstall-only-removed-direct-deps",
        "version": "1.0.0",
        "dependencies": {
            "alpha": "^1.0.0",
            "beta": "^1.0.0",
            "gamma": "^1.0.0"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let uninstall = lpm(&project)
        .args(["uninstall", "alpha", "beta"])
        .output()
        .expect("failed to run lpm uninstall for round-trip regression test");
    assert!(
        uninstall.status.success(),
        "uninstall must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninstall.stdout),
        String::from_utf8_lossy(&uninstall.stderr)
    );
    assert!(
        project.file_exists("lpm.lock"),
        "uninstall must preserve lpm.lock so a follow-up add can diff against the prior install"
    );

    let reinstall = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "alpha",
            "beta",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to re-add previously removed deps");

    let stderr = String::from_utf8_lossy(&reinstall.stderr);
    let stdout = String::from_utf8_lossy(&reinstall.stdout);
    assert!(
        reinstall.status.success(),
        "reinstall must succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("› Installing 2 packages"),
        "reinstall phase must report only the requested packages:\n{stderr}"
    );
    assert!(
        stderr.contains("+ alpha@1.0.0") && stderr.contains("+ beta@1.0.0"),
        "reinstall must surface only the re-added direct deps:\n{stderr}"
    );
    assert!(
        !stderr.contains("+ gamma@1.0.0"),
        "reinstall must not report unchanged direct deps as added:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Done · added 2 packages in "),
        "reinstall completion line must report only the requested packages:\n{stderr}"
    );
}

/// row 12: re-running `lpm install <pkg>` on a dep that already
/// exists in the manifest must NOT rewrite the existing range, even if the
/// resolved version differs from what would be the new default.
///
/// Setup: manifest has `"ms": "~2.1.3"` (a tilde range the user authored).
/// Action: `lpm install ms` (bare — no spec).
/// Expected: manifest still has `"ms": "~2.1.3"`. The bare reinstall is
/// just a refresh of lockfile/store state, not a save-spec change.
#[tokio::test]
async fn install_existing_dep_bare_reinstall_no_churn() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-row12",
        "version": "1.0.0",
        "dependencies": {
            "ms": "~2.1.3"
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "reinstall failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let deps = read_dependencies(&project);
    let ms_spec = deps.get("ms").and_then(|v| v.as_str()).unwrap();
    assert_eq!(
        ms_spec, "~2.1.3",
        "bare reinstall must not churn an existing range; got `{ms_spec}`"
    );
}

/// When the user runs `lpm install ms --filter app` from inside
/// `packages/app/` of a workspace,
/// the project-tier `lpm.toml` MUST be read from the WORKSPACE ROOT, not
/// from `cwd` (which is `packages/app/`). Save policy is a workspace-wide
/// preference; per-member overrides would create incoherent multi-member
/// installs where the same `--filter` produces different prefixes per
/// member.
///
/// Pre-fix: `run_install_filtered_add` called
/// `SaveConfigLoader::load_for_project(cwd)`. From the workspace root the
/// root `lpm.toml` was found correctly; from `packages/app` it was not,
/// because `packages/app/lpm.toml` does not exist. The user observed
/// `lpm install ms --filter app` from the workspace root saving
/// `"~2.1.3"` while the same command from `packages/app/` saved
/// `"^2.1.3"` — save policy depending on where the user stood.
///
/// Post-fix: the loader resolves the workspace root via
/// `lpm_workspace::discover_workspace(cwd)` and reads from there.
#[tokio::test]
async fn install_filtered_from_member_dir_reads_workspace_root_lpm_toml() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    // Build a workspace with one member at packages/app/.
    let project = TempProject::empty(
        r#"{
        "name": "save-semver-workspace",
        "version": "1.0.0",
        "private": true,
        "workspaces": ["packages/*"]
    }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
        "name": "app",
        "version": "0.0.1",
        "dependencies": {}
    }"#,
    );
    // Drop a project-tier lpm.toml ONLY at the workspace root.
    project.write_file("lpm.toml", "save-prefix = \"~\"\n");

    // Run `lpm install ms --filter app` from packages/app — this is the
    // exact scenario the audit reproduced.
    let member_dir = project.path().join("packages").join("app");
    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(&member_dir);
    let output = cmd
        .args([
            "install",
            "ms",
            "--filter",
            "app",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run filtered install from member dir");

    assert!(
        output.status.success(),
        "filtered install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // The member's manifest must reflect the workspace-root save policy.
    let app_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/package.json")).unwrap();
    let ms_spec = app_pkg["dependencies"]["ms"]
        .as_str()
        .expect("packages/app/package.json must have a ms entry after install");

    assert_eq!(
        ms_spec, "~2.1.3",
        "Finding B: filtered install from a member dir must honor the \
         workspace-root lpm.toml. Got `{ms_spec}` (probably `^2.1.3` if \
         the loader is still reading from cwd)"
    );
}

#[tokio::test]
async fn install_filtered_strict_catalog_mismatch_fails_before_member_side_effects() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "is-positive",
        "1.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("is-positive", "1.0.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                Some(make_tarball("is-positive", "2.0.0")),
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
        "name": "catalog-filter-workspace",
        "version": "1.0.0",
        "private": true,
        "lpm": {
            "catalogMode": "strict"
        }
    }"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        r#"packages:
  - "packages/*"
catalog:
  is-positive: ^1.0.0
"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
        "name": "app",
        "version": "1.0.0"
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "is-positive@2.0.0",
            "--filter",
            "app",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run filtered install with strict catalog mismatch");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "filtered strict catalog mismatch must fail:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("catalogMode strict")
            && stderr.contains("is-positive@2.0.0")
            && stderr.contains("catalog:^1.0.0"),
        "filtered strict mismatch error must name the requested and catalog specs:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains("Installing 1 package") && !stderr.contains("+ is-positive@2.0.0"),
        "filtered strict catalog mismatch must fail before install progress output:\nstdout: {stdout}\nstderr: {stderr}"
    );

    let app_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/package.json")).unwrap();
    assert!(
        app_pkg
            .get("dependencies")
            .and_then(|deps| deps.get("is-positive"))
            .is_none(),
        "failed filtered strict install must roll back the targeted member manifest: {app_pkg}"
    );
    assert!(
        !project.file_exists("packages/app/lpm.lock")
            && !project.file_exists("packages/app/lpm.lockb"),
        "filtered strict catalog mismatch must not leave member lockfiles behind"
    );
    assert!(
        !project.file_exists("packages/app/node_modules")
            && !project.file_exists("packages/app/node_modules/is-positive"),
        "filtered strict catalog mismatch must not materialize member node_modules"
    );
}

/// **Step 6 end-to-end:** project-tier `./lpm.toml` with
/// `save-prefix = "~"` must affect a bare `lpm install ms` so the
/// manifest gets `"ms": "~2.1.3"`. Validates that the loader is
/// actually read by the install entry point and the resolved
/// `SaveConfig` flows into `decide_saved_dependency_spec`.
#[tokio::test]
async fn install_honors_project_lpm_toml_save_prefix_tilde() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-project-config",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    // Drop a project-tier lpm.toml asking for `~` prefixes.
    project.write_file("lpm.toml", "save-prefix = \"~\"\n");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("ms").and_then(|v| v.as_str()),
        Some("~2.1.3"),
        "project lpm.toml save-prefix='~' must override the default ^"
    );
}

/// **Step 6:** invalid `lpm.toml` (e.g. `save-prefix = "*"`)
/// surfaces a clear error before the install pipeline runs. The
/// transaction guard never opens because we error out at config-load
/// time.
#[tokio::test]
async fn install_rejects_lpm_toml_with_wildcard_save_prefix() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-project-config-invalid",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    project.write_file("lpm.toml", "save-prefix = \"*\"\n");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    assert!(
        !output.status.success(),
        "lpm.toml with `save-prefix = '*'` must be rejected"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lpm.toml") && stderr.contains("save-prefix"),
        "stderr should name the file and the offending key, got:\n{stderr}"
    );

    // The manifest must be untouched (no placeholder leak — config
    // failure happens before the transaction is even constructed).
    let deps = read_dependencies(&project);
    assert!(
        !deps.contains_key("ms"),
        "rejected config must not stage anything: {deps:?}"
    );
}

/// **Step 6:** explicit user input still beats project config.
/// `lpm install zod@^4.3.0` with `save-prefix = "~"` in lpm.toml saves
/// `^4.3.0` (preserved verbatim), not `~4.3.6`.
#[tokio::test]
async fn install_explicit_range_beats_project_config_save_prefix() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-explicit-beats-config",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );
    project.write_file("lpm.toml", "save-prefix = \"~\"\n");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ms@^2.0.0",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install ms@^2.0.0");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("ms").and_then(|v| v.as_str()),
        Some("^2.0.0"),
        "explicit user range must beat project lpm.toml save-prefix"
    );
}

/// **row 7 / Step 5 end-to-end:** `lpm install ms --exact`
/// against the mock registry must save `"ms": "2.1.3"` (no prefix).
#[tokio::test]
async fn install_with_exact_flag_saves_pinned_version() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-flag-exact",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ms",
            "--exact",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install ms --exact");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("ms").and_then(|v| v.as_str()),
        Some("2.1.3"),
        "--exact must save the bare resolved version, no caret prefix"
    );
}

/// **row 8 / Step 5 end-to-end:** `lpm install ms --tilde`
/// must save `"ms": "~2.1.3"`.
#[tokio::test]
async fn install_with_tilde_flag_saves_tilde_resolved() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-flag-tilde",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ms",
            "--tilde",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install ms --tilde");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("ms").and_then(|v| v.as_str()),
        Some("~2.1.3"),
        "--tilde must save `~<resolved>`"
    );
}

/// **/ Step 5 end-to-end:** `lpm install ms --save-prefix '~'`
/// must save `"ms": "~2.1.3"` (same effect as `--tilde`, alternate syntax).
#[tokio::test]
async fn install_with_save_prefix_tilde_saves_tilde_resolved() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-flag-save-prefix",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ms",
            "--save-prefix",
            "~",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install ms --save-prefix '~'");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("ms").and_then(|v| v.as_str()),
        Some("~2.1.3"),
        "--save-prefix '~' must save `~<resolved>`"
    );
}

/// **/ Step 5:** `--save-prefix '*'` is rejected with a clear
/// error before the install pipeline runs. Wildcards must be requested
/// per-package via `pkg@*`, never as a save policy.
#[test]
fn install_save_prefix_wildcard_rejected() {
    let project = TempProject::empty(
        r#"{
        "name": "save-semver-flag-save-prefix-wildcard",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm(&project)
        .args(["install", "ms", "--save-prefix", "*"])
        .output()
        .expect("failed to spawn lpm install");

    assert!(
        !output.status.success(),
        "--save-prefix '*' must be rejected"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("save-prefix")
            && (stderr.contains("'*'") || stderr.contains("not allowed")),
        "stderr should explain the wildcard rejection, got:\n{stderr}"
    );
}

/// row 15: contradictory save-flag combinations are rejected at
/// the CLI layer with a clear error.
#[test]
fn install_contradictory_save_flags_fail() {
    let project = TempProject::empty(
        r#"{
        "name": "save-semver-row15",
        "version": "1.0.0",
        "dependencies": {}
    }"#,
    );

    let output = lpm(&project)
        .args(["install", "ms", "--exact", "--tilde"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "contradictory --exact + --tilde must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--exact") && stderr.contains("--tilde"),
        "stderr should name the conflicting flags, got:\n{stderr}"
    );
}

// **Direct-version regression coverage lives in unit tests.**
//
// `collect_resolved_versions_from_lockfile` had a defensive-correctness issue:
// a flat name-scan over `lockfile.packages` would pick the wrong version if
// the lockfile ever contained two entries for the same package name (one direct,
// one transitive at a different version).
//
// We attempted a workflow test that staged `legacy-pkg → ms@~1.5.0` as a
// transitive and then ran `lpm install ms` to add a new direct edge — but
// LPM's pubgrub resolver fundamentally MERGES range constraints per
// package name. Bare `lpm install ms` stages a `*` placeholder, pubgrub
// intersects `*` with the existing transitive `~1.5.0`, and resolves to a
// SINGLE version. The lockfile never grows a duplicate via this path.
//
// The fix is therefore a defensive correctness change with no reachable
// workflow-level reproduction in the current resolver. The
// regression coverage is the unit test
// `commands::install::tests::collect_direct_versions_*` in install.rs,
// which calls the helper directly with hand-built `Vec<InstallPackage>`
// fixtures that include both a direct and a transitive entry for the
// same name.

/// When an `lpm install` against an already-installed project fails
/// partway through, the rollback MUST
/// cover the lockfile and the install-hash, not just the manifest. The
/// pre-fix transaction guard only snapshotted `package.json`, so a failed
/// finalize (or a failed multi-member install) left:
///
///   - `package.json` rolled back to its pre-stage bytes
///   - `lpm.lock` mutated by the install pipeline
///   - `.lpm/install-hash` cached for the new state
///
/// → split-brain: the manifest claims the old dep set while the lockfile
/// and the up-to-date cache reflect the new one.
///
/// The fix is two-part:
///   1. Snapshot `lpm.lock` (and `lpm.lockb`) alongside the manifest and
///      restore them on rollback.
///   2. Delete `.lpm/install-hash` on rollback (the lockfile bytes match
///      after restore, so the fast-exit check would fire even though
///      `node_modules/` is out-of-sync; deleting the hash forces the next
///      install to re-resolve and re-link).
///
/// Setup: install `ms@2.1.3` successfully, then run a failing install that
/// adds a package the mock registry doesn't know about. Assert all three
/// state files are coherent with the pre-failure project.
#[tokio::test]
async fn install_failure_rolls_back_lockfile_and_invalidates_install_hash() {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "save-semver-rollback-boundary",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    // 1. Successful install populates lpm.lock + .lpm/install-hash.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let manifest_path = project.path().join("package.json");
    let lockfile_path = project.path().join("lpm.lock");
    let lockfile_bin_path = project.path().join("lpm.lockb");
    let install_hash_path = project.path().join(".lpm").join("install-hash");

    assert!(
        lockfile_path.exists(),
        "lockfile must exist after first install"
    );
    assert!(
        install_hash_path.exists(),
        "install-hash must exist after first install"
    );

    // Capture the post-install bytes — the rollback target.
    let pre_manifest = std::fs::read(&manifest_path).unwrap();
    let pre_lockfile = std::fs::read(&lockfile_path).unwrap();
    let pre_lockfile_bin = if lockfile_bin_path.exists() {
        Some(std::fs::read(&lockfile_bin_path).unwrap())
    } else {
        None
    };

    // 2. Run a failing install: add a package the mock has never heard of.
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "definitely-not-in-mock-registry",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to spawn lpm install");

    assert!(
        !output.status.success(),
        "install of unknown package should fail; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // 3. Assert manifest is byte-identical (placeholder invariant).
    let post_manifest = std::fs::read(&manifest_path).unwrap();
    assert_eq!(
        post_manifest, pre_manifest,
        "manifest must roll back; the placeholder for `definitely-not-in-mock-registry` \
         must NOT survive a failed install"
    );

    // 4. Assert lockfile is byte-identical.
    let post_lockfile = std::fs::read(&lockfile_path).unwrap();
    assert_eq!(
        post_lockfile, pre_lockfile,
        "lockfile must roll back to its pre-failure bytes; rolling back the \
         manifest alone leaves the project in a split-brain state"
    );

    // 5. Assert lpm.lockb is byte-identical (or absent if it was absent).
    if let Some(pre_bin) = pre_lockfile_bin {
        let post_bin = std::fs::read(&lockfile_bin_path).unwrap();
        assert_eq!(
            post_bin, pre_bin,
            "lpm.lockb (binary lockfile) must roll back alongside lpm.lock"
        );
    }

    // 6. Assert .lpm/install-hash was invalidated. The fast-exit check
    //    in `is_install_up_to_date` requires this file; without it, the
    //    next install re-runs the full pipeline and converges any drift
    //    between the rolled-back lockfile and the still-mutated
    //    node_modules/ tree (which the transaction guard does not snapshot).
    assert!(
        !install_hash_path.exists(),
        "rollback must delete .lpm/install-hash so the next install \
         re-resolves; otherwise the fast-exit check would fire on a \
         project whose node_modules/ no longer matches its lockfile"
    );

    // 7. Defensive: re-parse the post-rollback manifest and confirm the
    //    failed install's package name is nowhere in dependencies.
    let deps = read_dependencies(&project);
    assert!(
        !deps.contains_key("definitely-not-in-mock-registry"),
        "failed install left the unknown package in dependencies: {deps:?}"
    );
}

/// placeholder-never-survives invariant (added during plan review).
///
/// When `lpm install <pkg>` stages a placeholder spec into `package.json`
/// and the install pipeline subsequently fails, the manifest MUST be
/// restored to its pre-staging state byte-for-byte. The temporary `"*"`
/// placeholder must never be observable to any caller after a failed run.
///
/// Setup: project has an existing dep `"existing": "1.0.0"`. Mock registry
/// has NO packages mounted, so any metadata fetch returns 404 → install
/// fails. We run `lpm install ms` and assert:
///
/// 1. The install command exits non-zero.
/// 2. `package.json` is byte-identical to its pre-install snapshot.
/// 3. Specifically: `dependencies.ms` does NOT exist (it must not have
///    leaked through as `"*"` or anything else).
#[tokio::test]
async fn install_failure_restores_original_manifest_bytes() {
    // Empty mock — every metadata fetch will 404.
    let mock = MockRegistry::start().await;

    let original_manifest = r#"{
    "name": "save-semver-failure-restore",
    "version": "1.0.0",
    "dependencies": {
        "existing": "1.0.0"
    }
}
"#;

    let project = TempProject::empty(original_manifest);

    // Capture the exact bytes before invoking install — this is what we'll
    // assert against. Includes whitespace, trailing newline, key order.
    let pre_bytes = std::fs::read(project.path().join("package.json"))
        .expect("must be able to read package.json before install");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "ms", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install ms");

    // Install MUST fail (mock has no `ms` package).
    assert!(
        !output.status.success(),
        "install should have failed against empty mock; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Manifest MUST be byte-identical to the pre-install snapshot.
    let post_bytes = std::fs::read(project.path().join("package.json"))
        .expect("package.json must still exist after failed install");

    assert_eq!(
        post_bytes,
        pre_bytes,
        "invariant violated: failed install left the manifest \
         in a modified state. The transaction guard must restore the \
         pre-staging bytes exactly. Post-install content:\n{}",
        String::from_utf8_lossy(&post_bytes)
    );

    // Defensive: even parsing the post manifest, `ms` must not appear
    // anywhere in dependencies. Catches the case where the bytes happen
    // to differ in whitespace but the placeholder still leaked.
    let deps = read_dependencies(&project);
    assert!(
        !deps.contains_key("ms"),
        "failed install left `ms` in dependencies map: {deps:?}"
    );
    assert_eq!(
        deps.get("existing").and_then(|v| v.as_str()),
        Some("1.0.0"),
        "pre-existing dep `existing` must be untouched after rollback"
    );
}

// ─── node_modules Structure ───────────────────────────────────────

/// After a successful install the package directory inside node_modules must
/// contain a well-formed package.json with the name and version that were
/// resolved — not an empty stub, not the tarball's package/ wrapper prefix.
#[tokio::test]
async fn install_node_modules_package_json_has_correct_fields() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"nm-structure-test","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let pkg_json_path = project
        .path()
        .join("node_modules")
        .join("ms")
        .join("package.json");
    assert!(
        pkg_json_path.exists(),
        "node_modules/ms/package.json not found"
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pkg_json_path).unwrap())
            .expect("node_modules/ms/package.json is not valid JSON");

    assert_eq!(
        pkg_json["name"].as_str(),
        Some("ms"),
        "node_modules/ms/package.json must have name = \"ms\", got: {}",
        pkg_json["name"]
    );
    assert_eq!(
        pkg_json["version"].as_str(),
        Some("2.1.3"),
        "node_modules/ms/package.json must have version = \"2.1.3\", got: {}",
        pkg_json["version"]
    );
}

/// A package that declares a `bin` field must have its binary linked into
/// node_modules/.bin/ after install. This is what enables `npx`-style
/// invocation and scripts that reference the binary by name.
#[tokio::test]
async fn install_creates_bin_symlink_for_binary_package() {
    let mock = MockRegistry::start().await;

    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "my-cli",
            "version": "1.0.0",
            "main": "index.js",
            "bin": { "my-cli": "./cli.js" }
        }),
        &[(
            "cli.js",
            b"#!/usr/bin/env node\nconsole.log('ok');" as &[u8],
        )],
    );

    mock.with_package("my-cli", "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "my-cli",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "my-cli",
                "version": "1.0.0",
                "bin": { "my-cli": "./cli.js" },
                "dist": {
                    "tarball": format!("{}/tarballs/my-cli/-/my-cli-1.0.0.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"bin-test","version":"1.0.0","dependencies":{"my-cli":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let bin_entry = project_bin_path(&project, "my-cli");
    assert!(
        bin_entry.exists(),
        "{} not found after installing binary package",
        bin_entry.display()
    );
}

#[tokio::test]
async fn install_v2_bin_shim_resolves_project_context_from_transitive_runtime() {
    let mock = MockRegistry::start().await;

    mock.with_manifest_package(
        serde_json::json!({
            "name": "framework-cli",
            "version": "1.0.0",
            "bin": { "framework-cli": "bin/framework-cli.js" },
            "dependencies": {
                "framework-plugin": "1.0.0"
            }
        }),
        &[(
            "bin/framework-cli.js",
            br#"#!/usr/bin/env node
require('framework-plugin').run();
"#,
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "framework-plugin",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "framework-runtime": "1.0.0",
                "runtime-helper": "1.0.0"
            }
        }),
        &[(
            "index.js",
            br#"exports.run = () => require('framework-runtime').run();
"#,
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "framework-runtime",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[(
            "index.js",
            br#"exports.run = () => console.log(require('runtime-helper').message);
"#,
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "runtime-helper",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[(
            "index.js",
            br#"exports.message = 'v2-compat-ok';
"#,
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "v2-bin-context",
  "version": "1.0.0",
  "dependencies": {
    "framework-cli": "1.0.0",
    "framework-plugin": "1.0.0",
    "runtime-helper": "1.0.0"
  }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run v2 install for bin compatibility layout");
    assert!(
        install.status.success(),
        "v2 install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let bin_path = project_bin_path(&project, "framework-cli");
    let output = std::process::Command::new(&bin_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin_path.display()));

    assert!(
        output.status.success(),
        "directly executing v2 project bin must resolve project context from a transitive runtime\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "v2-compat-ok"
    );
}

/// A `file:` local dependency must be resolved from the filesystem and linked
/// into node_modules — no network call required.
#[tokio::test]
async fn install_file_local_dependency_links_into_node_modules() {
    let project = TempProject::empty(
        r#"{"name":"file-dep-test","version":"1.0.0","dependencies":{"local-pkg":"file:./packages/local-pkg"}}"#,
    );

    project.write_file(
        "packages/local-pkg/package.json",
        r#"{"name":"local-pkg","version":"0.1.0","main":"index.js"}"#,
    );
    project.write_file("packages/local-pkg/index.js", "module.exports = {};");

    lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let pkg_dir = project.path().join("node_modules").join("local-pkg");
    assert!(
        pkg_dir.exists(),
        "node_modules/local-pkg not found after file: install"
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(pkg_dir.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg_json["name"].as_str(), Some("local-pkg"));
    assert_eq!(pkg_json["version"].as_str(), Some("0.1.0"));
}

#[test]
fn json_install_refuses_a_nested_tarball_url_in_a_local_dependency_without_its_credentials() {
    let project = TempProject::empty(
        r#"{"name":"file-dep-test","version":"1.0.0","dependencies":{"local-pkg":"file:./packages/local-pkg"}}"#,
    );
    project.write_file(
        "packages/local-pkg/package.json",
        r#"{"name":"local-pkg","version":"0.1.0","dependencies":{"nested":"https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token"}}"#,
    );

    let output = lpm(&project)
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "dependency_source", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("https://example.invalid/x.tgz"),
        "{json}"
    );
    for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

#[test]
fn json_install_refuses_an_unparsed_nested_spec_in_a_local_dependency_as_one_value() {
    for (nested, shown) in [
        (
            "htps://example.invalid/x.tgz?token=abc lpm-test-token",
            "(\"htps://example.invalid/x.tgz\")",
        ),
        (
            "github:https://example.invalid/x?sig=a'lpm-test-token",
            "(\"github:https://example.invalid/x\")",
        ),
        (
            "lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
            "(\"…\")",
        ),
        (
            "htps://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
            "(\"htps://…\")",
        ),
        (
            "lpm-test-user:lpm-test-secret@example.invalid/x.tgz?next=https://cdn.example.invalid/y",
            "(\"…\")",
        ),
        (
            "https://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
            "(\"https://…\", a tarball URL)",
        ),
        (
            "https://lpm-test-user:abc/lpm-test-secret@example.invalid/x.tgz",
            "(\"https://…\", a tarball URL)",
        ),
    ] {
        let project = TempProject::empty(
            r#"{"name":"file-dep-test","version":"1.0.0","dependencies":{"local-pkg":"file:./packages/local-pkg"}}"#,
        );
        project.write_file(
            "packages/local-pkg/package.json",
            &serde_json::json!({
                "name": "local-pkg",
                "version": "0.1.0",
                "dependencies": {"nested": nested}
            })
            .to_string(),
        );

        let output = lpm_with_registry(&project, "http://127.0.0.1:1")
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .unwrap();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
        let json = assertions::parse_json_output(&output.stdout);
        assert_eq!(json["error_code"], "dependency_source", "{json}");
        assert!(
            json["error"].as_str().unwrap().contains(shown),
            "{nested}: {json}"
        );
        for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
            assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
            assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
        }
    }
}

#[test]
fn json_install_shows_a_nested_local_path_holding_a_url_shape_as_written() {
    let nested = "file:./vendor/releases://pkg@1.0.0.tgz";
    let project = TempProject::empty(
        r#"{"name":"file-dep-test","version":"1.0.0","dependencies":{"local-pkg":"file:./packages/local-pkg"}}"#,
    );
    project.write_file(
        "packages/local-pkg/package.json",
        &serde_json::json!({
            "name": "local-pkg",
            "version": "0.1.0",
            "dependencies": {"nested": nested}
        })
        .to_string(),
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains(&format!("(\"{nested}\")")),
        "{json}"
    );
}

#[tokio::test]
async fn pubgrub_debug_log_names_a_transitive_range_without_its_url_secrets() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "ui-kit",
            "version": "2.1.0",
            "dependencies": {
                "nested": "htps://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token"
            }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"pubgrub-log-redaction","version":"1.0.0","dependencies":{"ui-kit":"2.1.0"}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .env("RUST_LOG", "lpm_resolver=debug")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run an install whose transitive range does not parse");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("provisionally skipping dep nested@htps://example.invalid/x.tgz"),
        "{stderr}"
    );
    for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

#[test]
fn json_install_names_a_direct_dependency_range_that_does_not_parse_without_its_url_secrets() {
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "invalid-range-secret",
            "version": "1.0.0",
            "dependencies": {"widget": "https:lpm-test-user:lpm-test-secret@example.invalid/x.tgz"}
        })
        .to_string(),
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "package_json", "{json}");
    assert!(
        json["error"].as_str().unwrap().contains(
            "dep 'widget' in package.json has an invalid version range: invalid range '…'"
        ),
        "{json}"
    );
    for secret in ["lpm-test-user", "lpm-test-secret"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

#[test]
fn json_install_refuses_an_invalid_direct_dependency_spec_without_its_credentials() {
    for (spec, shown) in [
        (
            "ssh://git:lpm-test-token@example.invalid/repo.git",
            "ssh://example.invalid/repo.git",
        ),
        (
            "htps://lpm-test-user:lpm-test-secret@example.invalid/x",
            "htps://example.invalid/x",
        ),
        (
            "htps://example.invalid/x.tgz?token=abc'lpm-test-token",
            "htps://example.invalid/x.tgz",
        ),
        (
            "htps://example.invalid/x.tgz?token=abc lpm-test-token",
            "htps://example.invalid/x.tgz",
        ),
        (
            "github:https://example.invalid/x?sig=a'lpm-test-token",
            "github:https://example.invalid/x",
        ),
        (
            "github:https://lpm-test-user:lpm-test-secret@example.invalid/x",
            "github:https://example.invalid/x",
        ),
        ("github:", "github:"),
        ("lpm-test-user:lpm-test-secret@example.invalid/x.tgz", "…"),
        (
            "htps://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
            "htps://…",
        ),
        (
            "htps://lpm-test-user:abc/lpm-test-secret@example.invalid/x.tgz",
            "htps://…",
        ),
        (
            "lpm-test-user:lpm-test-secret@example.invalid/x.tgz?next=https://cdn.example.invalid/y",
            "…",
        ),
    ] {
        let project = TempProject::empty(
            &serde_json::json!({
                "name": "invalid-spec-secret",
                "version": "1.0.0",
                "dependencies": {"widget": spec}
            })
            .to_string(),
        );

        let output = lpm(&project)
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .unwrap();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
        let json = assertions::parse_json_output(&output.stdout);
        assert_eq!(json["error_code"], "package_json", "{json}");
        assert!(
            json["error"].as_str().unwrap().contains(&format!(
                "dep 'widget' in package.json has invalid spec '{shown}'"
            )),
            "{json}"
        );
        for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
            assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
            assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
        }
    }
}

#[tokio::test]
async fn install_v2_links_same_name_version_edges_to_their_declared_sources() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "react",
            "version": "19.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'registry-react';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "source-identity-v2",
  "version": "1.0.0",
  "dependencies": {
    "react": "19.0.0",
    "consumer": "file:./packages/consumer"
  }
}"#,
    );
    project.write_file(
        "packages/react-fork/package.json",
        r#"{
  "name": "react",
  "version": "19.0.0",
  "main": "index.js"
}"#,
    );
    project.write_file(
        "packages/react-fork/index.js",
        "module.exports = 'local-react';\n",
    );
    let react_fork_path = project.path().join("packages/react-fork");
    let consumer_pkg = serde_json::json!({
        "name": "consumer",
        "version": "1.0.0",
        "main": "index.js",
        "dependencies": {
            "react": format!("file:{}", react_fork_path.display())
        }
    });
    project.write_file(
        "packages/consumer/package.json",
        &serde_json::to_string_pretty(&consumer_pkg).unwrap(),
    );
    project.write_file(
        "packages/consumer/index.js",
        "module.exports = require('react');\n",
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run source identity v2 install");

    assert!(
        output.status.success(),
        "v2 install must allow registry and file: react@19.0.0 in one graph\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let root_react = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('react'))")
        .output()
        .expect("run root react require");
    assert!(
        root_react.status.success(),
        "root react require failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&root_react.stdout),
        String::from_utf8_lossy(&root_react.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&root_react.stdout),
        "registry-react",
        "root dependency must resolve to the registry react package",
    );

    let consumer_realpath =
        std::fs::canonicalize(project.path().join("node_modules").join("consumer"))
            .expect("consumer symlink should resolve");
    let consumer_sibling_react = consumer_realpath
        .parent()
        .expect("consumer package should have parent node_modules dir")
        .join("react")
        .join("index.js");
    assert_eq!(
        std::fs::read_to_string(&consumer_sibling_react)
            .expect("consumer link entry should contain a react sibling"),
        "module.exports = 'local-react';\n",
        "consumer link entry's react sibling must point at the file: react package",
    );

    let nested_react = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('consumer'))")
        .output()
        .expect("run consumer require");
    assert!(
        nested_react.status.success(),
        "consumer require failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&nested_react.stdout),
        String::from_utf8_lossy(&nested_react.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&nested_react.stdout),
        "local-react",
        "consumer's react edge must resolve to its file: react package",
    );
}

/// `@modelcontextprotocol/sdk` lists `zod` as both a dependency and a peer.
/// Its own dependency provides it, so a second `zod` elsewhere in the
/// install, such as a dependent's narrower `zod@^3`, must not make its peer
/// ambiguous.
#[tokio::test]
async fn a_peer_its_package_also_depends_on_installs_beside_another_version_of_it() {
    let mock = MockRegistry::start().await;

    let mut versions = serde_json::Map::new();
    let mut tarballs = Vec::new();
    for version in ["3.25.0", "4.0.0"] {
        let manifest = serde_json::json!({ "name": "schema-lib", "version": version });
        let index = format!("module.exports = '{version}';\n");
        let tarball = make_tarball_from_pkg_json(manifest, &[("index.js", index.as_bytes())]);
        versions.insert(
            version.to_string(),
            serde_json::json!({
                "name": "schema-lib",
                "version": version,
                "dist": {
                    "tarball": mock.tarball_url("schema-lib", version),
                    "integrity": compute_integrity(&tarball),
                },
            }),
        );
        tarballs.push((version, tarball));
    }
    mock.with_package_metadata_and_tarballs(
        "schema-lib",
        serde_json::json!({
            "name": "schema-lib",
            "dist-tags": { "latest": "4.0.0" },
            "versions": versions,
            "time": {
                "3.25.0": "2025-01-01T00:00:00.000Z",
                "4.0.0": "2025-01-01T00:00:00.000Z",
            },
        }),
        &tarballs,
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "sdk-like",
            "version": "1.0.0",
            "dependencies": { "schema-lib": "^3.25.0 || ^4.0.0" },
            "peerDependencies": { "schema-lib": "^3.25.0 || ^4.0.0" },
        }),
        &[("index.js", b"module.exports = require('schema-lib');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "sdk-host",
            "version": "1.0.0",
            "dependencies": { "sdk-like": "^1.0.0", "schema-lib": "^3.24.0" },
        }),
        &[(
            "index.js",
            b"module.exports = require('schema-lib') + ' ' + require('sdk-like');\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"own-copy-peer","version":"1.0.0","dependencies":{"sdk-host":"^1.0.0"}}"#,
    );
    let loaded_versions = || {
        let output = std::process::Command::new("node")
            .current_dir(project.path())
            .arg("-e")
            .arg("process.stdout.write(require('sdk-host'))")
            .output()
            .expect("run sdk-host require");
        assert!(
            output.status.success(),
            "sdk-host require failed\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).expect("utf-8 versions")
    };

    for args in [
        &["install", "--no-security-summary", "--no-skills"][..],
        &[
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ][..],
    ] {
        let output = lpm_with_registry(&project, &mock.url())
            .args(args)
            .output()
            .expect("run install");
        assert!(
            output.status.success(),
            "`lpm {}` must install a peer its package also depends on\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(
            loaded_versions(),
            "3.25.0 4.0.0",
            "sdk-host keeps its schema-lib@^3 copy, and sdk-like loads its own dependency",
        );
        std::fs::remove_dir_all(project.path().join("node_modules"))
            .expect("remove node_modules before the lockfile install");
    }
}

#[tokio::test]
async fn warm_v2_lockfile_peer_install_resolves_peer_after_relink() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "react",
            "version": "18.3.1"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": {
                "react": "^18.0.0"
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('react/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "warm-v2-peer-relink",
  "version": "1.0.0",
  "dependencies": {
    "peer-consumer": "1.0.0",
    "react": "18.3.1"
  }
}"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run cold v2 install");
    assert!(
        cold.status.success(),
        "cold v2 install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr),
    );

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("lockfile should parse after cold install");
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION,
        "cold install should write current lockfile schema",
    );
    let consumer = lockfile
        .packages
        .iter()
        .find(|pkg| pkg.name == "peer-consumer")
        .expect("lockfile should contain peer-consumer");
    assert_eq!(
        consumer.peer_edges,
        [lpm_common::PeerEdge::registry("react", "react", "18.3.1")],
        "lockfile must persist resolved peer context for warm v2 linking",
    );
    assert_eq!(consumer.peer_targets.len(), 1);

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before warm relink");

    let warm = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run warm v2 install");
    assert!(
        warm.status.success(),
        "warm v2 install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr),
    );
    let warm_json: serde_json::Value =
        serde_json::from_slice(&warm.stdout).expect("warm install should emit JSON");
    assert_eq!(
        warm_json["used_lockfile"].as_bool(),
        Some(true),
        "second install should use the lockfile fast path",
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('peer-consumer'))")
        .output()
        .expect("run peer consumer require after warm relink");
    assert!(
        runtime.status.success(),
        "peer consumer should resolve react after warm v2 relink\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "18.3.1",
        "warm v2 relink must preserve peer resolution",
    );
}

#[tokio::test]
async fn warm_v2_lockfile_install_preserves_blocked_metadata_when_registry_unavailable() {
    const PUBLISHED_AT: &str = "2025-01-01T00:00:00.000Z";

    fn blocked_published_at(project: &TempProject, package_name: &str) -> Option<String> {
        let state: serde_json::Value =
            serde_json::from_str(&project.read_file(".lpm/build-state.json"))
                .expect("build-state.json should parse as JSON");
        state["blocked_packages"]
            .as_array()
            .expect("blocked_packages should be an array")
            .iter()
            .find(|pkg| pkg["name"].as_str() == Some(package_name))
            .and_then(|pkg| pkg["published_at"].as_str())
            .map(ToString::to_string)
    }

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "scripted-meta",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node postinstall.js"
            }
        }),
        &[(
            "postinstall.js",
            b"require('fs').writeFileSync('scripted-meta-built.txt', 'ok');\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "warm-v2-blocked-metadata",
  "version": "1.0.0",
  "dependencies": {
    "scripted-meta": "1.0.0"
  }
}"#,
    );
    let registry_url = mock.url();

    let cold = lpm_with_registry(&project, &registry_url)
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run cold v2 install");
    assert!(
        cold.status.success(),
        "cold v2 install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr),
    );
    assert_eq!(
        blocked_published_at(&project, "scripted-meta").as_deref(),
        Some(PUBLISHED_AT),
        "cold install should enrich the blocked set from registry metadata",
    );

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before warm relink");
    drop(mock);

    let warm = lpm_with_registry(&project, &registry_url)
        .env("LPM_STORE_VERSION", "v2")
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run warm v2 install");
    assert!(
        warm.status.success(),
        "warm v2 install should succeed from the lockfile and store without registry metadata\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr),
    );
    let warm_json: serde_json::Value =
        serde_json::from_slice(&warm.stdout).expect("warm install should emit JSON");
    assert_eq!(
        warm_json["used_lockfile"].as_bool(),
        Some(true),
        "second install should use the lockfile fast path",
    );
    assert_eq!(
        blocked_published_at(&project, "scripted-meta").as_deref(),
        Some(PUBLISHED_AT),
        "warm lockfile install should replay prior blocked-set metadata",
    );
}

/// Two independent fresh installs of the same package.json must produce
/// byte-identical lpm.lock files. Non-determinism in the resolver or
/// lockfile serializer would cause this test to fail via the snapshot.
#[tokio::test]
async fn install_lockfile_is_deterministic_across_fresh_installs() {
    async fn do_fresh_install(registry_url: &str, mock: &MockRegistry) -> String {
        let tarball = make_tarball("ms", "2.1.3");
        mock.with_package("ms", "2.1.3", &tarball).await;
        mock.with_batch_metadata(vec![serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.3" },
            "versions": {
                "2.1.3": {
                    "name": "ms",
                    "version": "2.1.3",
                    "dist": {
                        "tarball": format!("{registry_url}/tarballs/ms/-/ms-2.1.3.tgz"),
                        "integrity": compute_integrity(&tarball),
                    },
                    "dependencies": {}
                }
            },
            "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
        })])
        .await;

        let project = TempProject::empty(
            r#"{"name":"determinism-test","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
        );

        lpm_with_registry(&project, registry_url)
            .args(["install", "--no-security-summary", "--no-skills"])
            .assert()
            .success();

        project.read_file("lpm.lock")
    }

    let mock_a = MockRegistry::start().await;
    let mock_b = MockRegistry::start().await;

    let lock_a = do_fresh_install(&mock_a.url(), &mock_a).await;
    let lock_b = do_fresh_install(&mock_b.url(), &mock_b).await;

    // Normalize the dynamic registry URL before comparing so port differences
    // don't produce false positives. Walk each line and strip the port from
    // any tarball URL — everything else in the lockfile is deterministic.
    let normalize = |s: String| -> String {
        s.lines()
            .map(|line| {
                if let Some(start) = line.find("http://127.0.0.1:") {
                    let after_port = line[start + "http://127.0.0.1:".len()..]
                        .find('/')
                        .map_or(line.len(), |i| i + start + "http://127.0.0.1:".len());
                    format!("{}{}{}", &line[..start], "[REGISTRY]", &line[after_port..])
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    assert_eq!(
        normalize(lock_a),
        normalize(lock_b),
        "lpm.lock content differed between two independent fresh installs of the same package.json"
    );
}

// ─── install hardening (workspace, peer, optional, integrity) ───

/// A workspace member referenced via `workspace:*` from the root manifest
/// must be planted as a symlink at `node_modules/<member>` resolving back
/// to `packages/<member>`. No registry interaction — workspace deps are
/// fully local.
#[test]
fn store_v1_rollback_workspace_star_dep_links_member_source() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-star-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "ws-member-a": "workspace:*"
  }
}"#,
    );

    let member_dir = project.path().join("packages").join("ws-member-a");
    project.write_file(
        "packages/ws-member-a/package.json",
        r#"{"name":"ws-member-a","version":"1.2.3"}"#,
    );

    lpm_v1(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let link = project.path().join("node_modules").join("ws-member-a");
    let symlink_meta = std::fs::symlink_metadata(&link)
        .unwrap_or_else(|e| panic!("node_modules/ws-member-a missing after install: {e}"));
    assert!(
        symlink_meta.file_type().is_symlink(),
        "node_modules/ws-member-a must be a symlink (got {:?})",
        symlink_meta.file_type()
    );

    let resolved = std::fs::canonicalize(&link).expect("resolve symlink target");
    let expected = std::fs::canonicalize(&member_dir).expect("resolve member dir");
    assert_eq!(
        resolved, expected,
        "workspace:* symlink must resolve to packages/ws-member-a"
    );
}

#[test]
fn install_workspace_star_dep_accepts_member_without_version() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-versionless-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "no-ver": "workspace:*"
  }
}"#,
    );

    project.write_file("packages/no-ver/package.json", r#"{"name":"no-ver"}"#);

    lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .env("LPM_STORE_VERSION", "v2")
        .assert()
        .success();

    assert_root_symlink_resolves_to(&project, "no-ver", &project.path().join("packages/no-ver"));
}

/// `workspace:^` is a published-time hint — the member is still installed
/// locally as a symlink. Pre-fix, install rewrote `workspace:^` into a
/// registry range and 404'd against the upstream proxy.
#[test]
fn store_v1_rollback_workspace_caret_dep_links_member_source() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-caret-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "ws-member-b": "workspace:^"
  }
}"#,
    );

    let member_dir = project.path().join("packages").join("ws-member-b");
    project.write_file(
        "packages/ws-member-b/package.json",
        r#"{"name":"ws-member-b","version":"2.5.0"}"#,
    );

    lpm_v1(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let link = project.path().join("node_modules").join("ws-member-b");
    let symlink_meta = std::fs::symlink_metadata(&link)
        .unwrap_or_else(|e| panic!("node_modules/ws-member-b missing after install: {e}"));
    assert!(
        symlink_meta.file_type().is_symlink(),
        "node_modules/ws-member-b must be a symlink for workspace:^ deps"
    );

    let resolved = std::fs::canonicalize(&link).expect("resolve symlink target");
    let expected = std::fs::canonicalize(&member_dir).expect("resolve member dir");
    assert_eq!(
        resolved, expected,
        "workspace:^ symlink must resolve to packages/ws-member-b (not get rewritten to a registry range)"
    );
}

#[tokio::test]
async fn install_direct_workspace_dep_installs_member_registry_deps_under_v2_store() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-direct-root-runtime",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "foo": "workspace:*"
  }
}"#,
    );

    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "main": "index.js",
  "dependencies": {
    "external-leaf": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/foo/index.js",
        r#"module.exports = require("external-leaf")
"#,
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-leaf",
            "version": "1.0.0"
        }),
        &[("index.js", b"module.exports = 'from-registry'\n")],
    )
    .await;

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.env("LPM_STORE_VERSION", "v2");
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run direct workspace install under v2 store");

    assert!(
        output.status.success(),
        "v2 install should succeed for a direct workspace dep with registry transitives\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let foo_link = project.path().join("node_modules").join("foo");
    let foo_meta = std::fs::symlink_metadata(&foo_link)
        .unwrap_or_else(|e| panic!("node_modules/foo missing after v2 install: {e}"));
    assert!(
        foo_meta.file_type().is_symlink(),
        "node_modules/foo must still be materialized as a symlink under v2"
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('foo'))")
        .output()
        .expect("spawn node runtime check");

    assert!(
        runtime.status.success(),
        "direct workspace member should resolve its registry child after install\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "from-registry",
        "runtime should resolve foo through its installed registry dependency",
    );
}

#[tokio::test]
async fn install_direct_workspace_dep_resolves_workspace_child_under_v2_store() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-direct-workspace-child-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "foo": "workspace:*"
  }
}"#,
    );

    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "main": "index.js",
  "dependencies": {
    "bar": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/foo/index.js",
        r#"module.exports = require("bar")
"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{
  "name": "bar",
  "version": "1.0.0",
  "main": "index.js"
}"#,
    );
    project.write_file("packages/bar/index.js", "module.exports = 'from-bar'\n");

    let mut cmd = lpm(&project);
    cmd.env("LPM_STORE_VERSION", "v2");
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run direct workspace install under v2 store");

    assert!(
        output.status.success(),
        "v2 install should succeed for a direct workspace dep with a workspace child\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require('foo'))")
        .output()
        .expect("spawn node runtime check");

    assert!(
        runtime.status.success(),
        "direct workspace member should resolve its workspace child from the v2 link store\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "from-bar",
        "runtime should resolve foo through its workspace dependency",
    );
}

#[tokio::test]
async fn a_registry_package_depending_on_a_workspace_cycle_member_links_its_directory() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-registry-reentry-cycle-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["apps/*", "packages/*"]
}"#,
    );
    project.write_file(
        "apps/app/package.json",
        r#"{
  "name": "workspace-reentry-app",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@smoke/cycle-a": "workspace:*",
    "external-reentry": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "apps/app/index.js",
        r#"const cycleA = require("@smoke/cycle-a")
const external = require("external-reentry")
process.stdout.write(`${cycleA.name}:${cycleA.peer}:${external}`)
"#,
    );
    project.write_file(
        "packages/cycle-a/package.json",
        r#"{
  "name": "@smoke/cycle-a",
  "version": "1.0.0",
  "main": "index.js",
  "dependencies": {
    "@smoke/cycle-b": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/cycle-a/index.js",
        r#"exports.name = "cycle-a"
exports.peer = require("@smoke/cycle-b").name
"#,
    );
    project.write_file(
        "packages/cycle-b/package.json",
        r#"{
  "name": "@smoke/cycle-b",
  "version": "1.0.0",
  "main": "index.js",
  "dependencies": {
    "@smoke/cycle-a": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/cycle-b/index.js",
        r#"exports.name = "cycle-b"
exports.peer = require("@smoke/cycle-a").name
"#,
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-reentry",
            "version": "1.0.0",
            "dependencies": {
                "@smoke/cycle-b": "1.0.0"
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('@smoke/cycle-b').name\n",
        )],
    )
    .await;

    let app_dir = project.path().join("apps").join("app");
    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(&app_dir);
    cmd.env("LPM_STORE_VERSION", "v2");
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run v2 install with registry re-entry cycle");

    assert!(
        output.status.success(),
        "v2 install should dedupe a workspace package reached through both direct workspace and registry re-entry paths\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let runtime = std::process::Command::new("node")
        .current_dir(&app_dir)
        .arg("index.js")
        .output()
        .expect("spawn node runtime check");

    assert!(
        runtime.status.success(),
        "workspace cycle should remain resolvable after registry re-entry\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "cycle-a:cycle-b:cycle-b",
        "runtime should resolve both the direct workspace cycle and registry re-entry",
    );
    let resolved = std::process::Command::new("node")
        .current_dir(&app_dir)
        .arg("-e")
        .arg(
            "const path = require('path'); \
             process.stdout.write(path.dirname(require.resolve('@smoke/cycle-b/package.json', \
             { paths: [path.dirname(require.resolve('external-reentry'))] })))",
        )
        .output()
        .expect("spawn node resolution check");
    assert_eq!(
        String::from_utf8_lossy(&resolved.stdout),
        std::fs::canonicalize(project.path().join("packages/cycle-b"))
            .unwrap()
            .to_string_lossy(),
        "the registry package links the member's directory\nstderr: {}",
        String::from_utf8_lossy(&resolved.stderr)
    );
}

/// In hoisted mode (`--linker hoisted`), a transitive dep must land at
/// `node_modules/<C>` directly — flat npm-v3 layout — not nested under
/// the package that pulled it in. Default isolated mode is exercised by
/// every other install test in this file; this one pins the hoisted
/// surface so a regression in the flatten pass is caught.
#[tokio::test]
async fn store_v1_rollback_hoisted_mode_places_transitive_dep_at_root() {
    let mock = MockRegistry::start().await;

    let leaf_tarball = make_tarball("leaf-pkg", "1.0.0");
    let middle_tarball = make_tarball("middle-pkg", "1.0.0");
    let parent_tarball = make_tarball("parent-pkg", "1.0.0");

    mock.with_package("leaf-pkg", "1.0.0", &leaf_tarball).await;
    mock.with_package_and_deps(
        "middle-pkg",
        "1.0.0",
        &middle_tarball,
        serde_json::json!({ "leaf-pkg": "^1.0.0" }),
    )
    .await;
    mock.with_package_and_deps(
        "parent-pkg",
        "1.0.0",
        &parent_tarball,
        serde_json::json!({ "middle-pkg": "^1.0.0" }),
    )
    .await;

    mock.with_batch_metadata(vec![
        serde_json::json!({
            "name": "parent-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "parent-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/parent-pkg/-/parent-pkg-1.0.0.tgz", mock.url()),
                        "integrity": compute_integrity(&parent_tarball),
                    },
                    "dependencies": { "middle-pkg": "^1.0.0" }
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
        serde_json::json!({
            "name": "middle-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "middle-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/middle-pkg/-/middle-pkg-1.0.0.tgz", mock.url()),
                        "integrity": compute_integrity(&middle_tarball),
                    },
                    "dependencies": { "leaf-pkg": "^1.0.0" }
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
        serde_json::json!({
            "name": "leaf-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "leaf-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/leaf-pkg/-/leaf-pkg-1.0.0.tgz", mock.url()),
                        "integrity": compute_integrity(&leaf_tarball),
                    },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
    ])
    .await;

    let project = TempProject::empty(
        r#"{"name":"hoist-test","version":"1.0.0","dependencies":{"parent-pkg":"^1.0.0"}}"#,
    );

    lpm_v1_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker",
            "hoisted",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    assert!(
        nm.join("parent-pkg").join("package.json").exists(),
        "parent-pkg must land at node_modules/parent-pkg"
    );
    assert!(
        nm.join("middle-pkg").join("package.json").exists(),
        "middle-pkg must hoist to node_modules/middle-pkg in hoisted mode"
    );
    assert!(
        nm.join("leaf-pkg").join("package.json").exists(),
        "leaf-pkg (depth-2 transitive) must hoist to node_modules/leaf-pkg in hoisted mode, \
         not stay nested under parent-pkg/node_modules/middle-pkg/node_modules/"
    );
}

/// A package that declares a required `peerDependencies` entry gets that
/// peer auto-installed by default, matching npm v7+ behavior.
#[tokio::test]
async fn install_auto_installs_required_peer_dependencies_by_default() {
    let mock = MockRegistry::start().await;

    let peer_host_manifest = serde_json::json!({
        "name": "peer-host",
        "version": "1.0.0",
        "peerDependencies": { "ghost-peer": "^1.0.0" }
    });
    mock.with_manifest_package(peer_host_manifest, &[]).await;
    let peer_tarball = make_tarball("ghost-peer", "1.0.0");
    mock.with_package("ghost-peer", "1.0.0", &peer_tarball)
        .await;

    let project = TempProject::empty(
        r#"{"name":"peer-test","version":"1.0.0","dependencies":{"peer-host":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    assert!(
        nm.join("peer-host").join("package.json").exists(),
        "peer-host (the host package) must be installed"
    );
    assert!(
        nm.join("ghost-peer").join("package.json").exists(),
        "ghost-peer (declared as a required peer) must be auto-installed by default"
    );

    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("ambient-peer-installs = [\"ghost-peer\"]"),
        "auto-installed peer must be persisted for warm installs:\n{lockfile}"
    );
}

#[tokio::test]
async fn manifest_alias_preserves_canonical_ambient_peer_across_frozen_offline_replay() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-host",
            "version": "1.0.0",
            "peerDependencies": { "react": "^17.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "react", "version": "17.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ambient-peer-beside-alias",
  "version": "1.0.0",
  "dependencies": {
    "peer-host": "1.0.0",
    "react-17": "npm:react@17.0.0"
  }
}"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install manifest alias beside canonical ambient peer");
    assert!(
        initial.status.success(),
        "initial install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr),
    );
    assert!(
        project.path().join("node_modules/react").exists()
            && project.path().join("node_modules/react-17").exists(),
        "initial install must expose canonical and aliased roots\nlockfile: {}\nroot entries: {:?}",
        project.read_file("lpm.lock"),
        std::fs::read_dir(project.path().join("node_modules"))
            .expect("read root node_modules")
            .map(|entry| entry.expect("read root entry").file_name())
            .collect::<Vec<_>>(),
    );

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before frozen offline replay");
    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("replay manifest alias beside canonical ambient peer");

    assert!(
        replay.status.success(),
        "frozen offline replay failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
    assert!(
        project.path().join("node_modules/react").exists()
            && project.path().join("node_modules/react-17").exists(),
        "frozen offline replay must preserve canonical and aliased roots",
    );
}

/// A package whose `optionalDependencies` cannot be satisfied (the optional
/// is unreachable on the registry) must NOT abort the install. Mandatory
/// deps and the host package itself must still land.
#[tokio::test]
async fn install_resolves_root_optional_dependency() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "root-optional",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "root-optional-project",
            "version": "1.0.0",
            "optionalDependencies": { "root-optional": "1.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install root optional dependency");

    assert!(
        output.status.success(),
        "root optional dependency must be installable\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        project
            .path()
            .join("node_modules/root-optional/package.json")
            .is_file(),
        "root optional dependency must be linked into node_modules\nstdout: {}\nstderr: {}\nlockfile: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        project.read_file("lpm.lock"),
    );
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after root optional install");
    let package = lockfile
        .packages
        .iter()
        .find(|package| package.name == "root-optional")
        .expect("root optional dependency must be persisted");
    assert!(package.optional, "root optional package must stay optional");
}

#[tokio::test]
async fn install_missing_root_optional_dependency_replays_frozen_and_offline() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
            "name": "missing-root-optional-project",
            "version": "1.0.0",
            "optionalDependencies": { "missing-root-optional": "1.0.0" }
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    assert!(
        project.path().join("lpm.lock").is_file(),
        "an install with only an unavailable optional root must still write a lockfile"
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
}

#[test]
fn install_skips_a_missing_optional_file_root_and_links_a_missing_optional_link_root() {
    let project = TempProject::empty(
        r#"{
            "name": "missing-optional-local-roots",
            "version": "1.0.0",
            "optionalDependencies": {
                "missing-file": "file:./does-not-exist-file",
                "missing-link": "link:./does-not-exist-link"
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install missing optional local roots");

    assert!(
        output.status.success(),
        "missing optional file/link roots must not fail the install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(!project.path().join("node_modules/missing-file").exists());
    // A `link:` folder is linked before it exists, as pnpm links it.
    #[cfg(unix)]
    assert!(
        project
            .path()
            .join("node_modules/missing-link")
            .symlink_metadata()
            .is_ok()
    );
}

#[tokio::test]
async fn install_optional_dep_failure_does_not_abort_install() {
    let mock = MockRegistry::start().await;

    let mandatory_tarball = make_tarball("mandatory-pkg", "1.0.0");
    let host_tarball = make_tarball("opt-host", "1.0.0");

    mock.with_package("mandatory-pkg", "1.0.0", &mandatory_tarball)
        .await;
    mock.with_package("opt-host", "1.0.0", &host_tarball).await;

    // opt-host declares an optional dep on a package that is NOT mounted
    // anywhere on this mock registry. The install must complete with
    // mandatory-pkg + opt-host present and the optional silently dropped.
    mock.with_batch_metadata(vec![
        serde_json::json!({
            "name": "opt-host",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "opt-host",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/opt-host/-/opt-host-1.0.0.tgz", mock.url()),
                        "integrity": compute_integrity(&host_tarball),
                    },
                    "dependencies": {},
                    "optionalDependencies": { "phantom-optional": "^1.0.0" }
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
        serde_json::json!({
            "name": "mandatory-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "mandatory-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/mandatory-pkg/-/mandatory-pkg-1.0.0.tgz", mock.url()),
                        "integrity": compute_integrity(&mandatory_tarball),
                    },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
    ])
    .await;

    let project = TempProject::empty(
        r#"{"name":"opt-test","version":"1.0.0","dependencies":{"opt-host":"^1.0.0","mandatory-pkg":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    assert!(
        nm.join("opt-host").join("package.json").exists(),
        "opt-host must install even though its optional dep is unreachable"
    );
    assert!(
        nm.join("mandatory-pkg").join("package.json").exists(),
        "mandatory-pkg must install — the optional failure must not abort the run"
    );
    assert!(
        !nm.join("phantom-optional").exists(),
        "phantom-optional must not appear; the registry never served it"
    );
}

async fn run_transitive_dependency_failure_case(resolver: Option<&str>, parent_optional: bool) {
    let mock = MockRegistry::start().await;
    let host_manifest = if parent_optional {
        serde_json::json!({
            "name": "failure-host",
            "version": "1.0.0",
            "optionalDependencies": { "failure-parent": "1.0.0" }
        })
    } else {
        serde_json::json!({
            "name": "failure-host",
            "version": "1.0.0",
            "dependencies": { "failure-parent": "1.0.0" }
        })
    };
    mock.with_manifest_package(host_manifest, &[]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "failure-parent",
            "version": "1.0.0",
            "dependencies": { "missing-required-child": "1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"transitive-failure","version":"1.0.0","dependencies":{"failure-host":"1.0.0"}}"#,
    );
    let mut command = lpm_with_registry(&project, &mock.url());
    command.args(["install", "--no-security-summary", "--no-skills"]);
    if let Some(resolver) = resolver {
        command.env("LPM_RESOLVER", resolver);
    }
    let output = command.output().expect("run transitive failure install");

    if parent_optional {
        assert!(
            output.status.success(),
            "required child failure below an optional parent must be skipped\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let node_modules = project.path().join("node_modules");
        assert!(
            node_modules.join("failure-host").exists()
                && !node_modules.join("missing-required-child").exists()
                && !node_modules
                    .join("failure-host/node_modules/missing-required-child")
                    .exists(),
            "the required host must remain installed while the failed optional subtree is omitted",
        );
    } else {
        assert!(
            !output.status.success(),
            "required child failure below a required parent must fail installation"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("missing-required-child"),
            "failure must identify the unavailable required child; got:\n{stderr}"
        );
    }
}

#[tokio::test]
async fn greedy_skips_required_failure_below_optional_parent() {
    run_transitive_dependency_failure_case(None, true).await;
}

#[tokio::test]
async fn pubgrub_skips_required_failure_below_optional_parent() {
    run_transitive_dependency_failure_case(Some("pubgrub"), true).await;
}

#[tokio::test]
async fn greedy_propagates_required_failure_below_required_parent() {
    run_transitive_dependency_failure_case(None, false).await;
}

#[tokio::test]
async fn pubgrub_propagates_required_failure_below_required_parent() {
    run_transitive_dependency_failure_case(Some("pubgrub"), false).await;
}

#[tokio::test]
async fn pubgrub_keeps_shared_descendant_failure_fatal_when_any_path_is_required() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "required-host",
        "2.0.0",
        &[
            (
                "1.0.0",
                serde_json::json!({ "shared-failure-parent": "1.0.0" }),
                Some(make_tarball("required-host", "1.0.0")),
            ),
            (
                "2.0.0",
                serde_json::json!({ "shared-failure-parent": "1.0.0" }),
                Some(make_tarball("required-host", "2.0.0")),
            ),
        ],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-host",
            "version": "1.0.0",
            "optionalDependencies": { "shared-failure-parent": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "shared-failure-parent",
            "version": "1.0.0",
            "dependencies": { "missing-shared-child": "1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name":"shared-transitive-failure",
            "version":"1.0.0",
            "dependencies":{
                "optional-host":"1.0.0",
                "required-host":"1.0.0"
            }
        }"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .env("LPM_RESOLVER", "pubgrub")
        .output()
        .expect("run shared-path PubGrub failure install");

    assert!(
        !output.status.success(),
        "a required path to the shared parent must keep its child failure fatal"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing-shared-child"),
        "failure must identify the missing descendant"
    );
}

async fn mount_required_incompatible_engine(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "incompatible-engine",
            "version": "1.0.0",
            "engines": { "node": ">=999.0.0" }
        }),
        &[],
    )
    .await;
}

fn dependency_engine_install_command(
    project: &TempProject,
    registry_url: &str,
) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, registry_url);
    configure_fake_node(&mut command, project, "20.0.0");
    command.args(["install", "--no-security-summary", "--no-skills"]);
    command
}

#[tokio::test]
async fn default_install_warns_on_incompatible_dependency_node_engine_while_enforcing_root() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-default-split","version":"1.0.0","dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run default dependency-engine install");

    assert!(
        output.status.success(),
        "default install must warn rather than fail on dependency engines.node mismatch\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incompatible-engine@1.0.0") && stderr.contains("engine-strict = true"),
        "default install must warn about dependency engine mismatch; got:\n{stderr}"
    );
    assert!(
        project
            .path()
            .join("node_modules/incompatible-engine")
            .exists()
    );

    let bad_root = TempProject::empty(
        r#"{"name":"engine-root-strict","version":"1.0.0","engines":{"node":">=999.0.0"}}"#,
    );
    let root_output = dependency_engine_install_command(&bad_root, &mock.url())
        .output()
        .expect("run default root-engine install");
    assert!(
        !root_output.status.success(),
        "default install must still reject root engines.node mismatch"
    );
}

#[tokio::test]
async fn default_split_warm_install_reuses_sync_noop_and_invalidates_on_npmrc_strict_flip() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-fast-lane","version":"1.0.0","dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );

    let first = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run initial default-split install");
    assert!(
        first.status.success(),
        "initial default-split install must succeed:\n{}",
        String::from_utf8_lossy(&first.stderr),
    );
    let state = project.read_file(".lpm/install-hash");
    assert!(
        state.lines().any(|line| line.starts_with("e:w:")),
        "default split must record e:w:<version> freshness key:\n{state}"
    );

    let mut warm_cmd = lpm(&project);
    warm_cmd.env("LPM_REGISTRY_URL", mock.url());
    configure_fake_node(&mut warm_cmd, &project, "20.0.0");
    let warm = warm_cmd
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run warm default-split install");
    assert!(
        warm.status.success(),
        "warm default-split install must succeed:\n{}",
        String::from_utf8_lossy(&warm.stderr),
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
    assert_eq!(warm_json["up_to_date"], true, "{warm_json}");

    project.write_file(".npmrc", "engine-strict=true\n");
    let mut flipped_cmd = lpm(&project);
    flipped_cmd.env("LPM_REGISTRY_URL", mock.url());
    configure_fake_node(&mut flipped_cmd, &project, "20.0.0");
    let flipped = flipped_cmd
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run install after enabling .npmrc engine-strict=true");
    assert!(
        !flipped.status.success(),
        "enabling .npmrc engine-strict=true must invalidate sync-noop and reject incompatible dep"
    );
}

#[tokio::test]
async fn project_npmrc_engine_strict_false_relaxes_root_engine_check() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{"name":"engine-root-npmrc-off","version":"1.0.0","engines":{"node":">=999.0.0"}}"#,
    );
    project.write_file(".npmrc", "engine-strict=false\n");

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run root-engine install with .npmrc engine-strict=false");
    assert!(
        output.status.success(),
        "project .npmrc engine-strict=false must relax root engines.node check\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn npmrc_engine_strict_true_rejects_incompatible_dependency_node_engine() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-npmrc-strict","version":"1.0.0","dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", "engine-strict=true\n");

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run .npmrc engine-strict=true install");

    assert!(
        !output.status.success(),
        ".npmrc engine-strict=true must reject incompatible dependency"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incompatible-engine@1.0.0") && stderr.contains(">=999.0.0"),
        "engine mismatch must identify the dependency and required range; got:\n{stderr}"
    );
}

#[tokio::test]
async fn fresh_strict_install_rejects_required_dependency_with_incompatible_node_engine() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-strict","version":"1.0.0","lpm":{"engineStrict":true},"dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run strict dependency-engine install");

    assert!(
        !output.status.success(),
        "strict install must reject an incompatible required dependency"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incompatible-engine@1.0.0") && stderr.contains(">=999.0.0"),
        "engine mismatch must identify the dependency and required range; got:\n{stderr}"
    );
}

#[tokio::test]
async fn fresh_non_strict_install_warns_and_accepts_incompatible_dependency_engine() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-soft","version":"1.0.0","lpm":{"engineStrict":false},"dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run non-strict dependency-engine install");

    assert!(
        output.status.success(),
        "non-strict install must accept an incompatible dependency\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incompatible-engine@1.0.0") && stderr.contains("engine-strict disabled"),
        "non-strict install must warn about the ignored mismatch; got:\n{stderr}"
    );
    assert!(
        project
            .path()
            .join("node_modules/incompatible-engine")
            .exists()
    );
}

#[tokio::test]
async fn frozen_strict_install_revalidates_dependency_engine_from_lockfile() {
    let mock = MockRegistry::start().await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-frozen","version":"1.0.0","lpm":{"engineStrict":false},"dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );

    dependency_engine_install_command(&project, &mock.url())
        .assert()
        .success();
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("node-engine = \">=999.0.0\""),
        "lockfile must retain dependency engine constraints for replay:\n{lockfile}"
    );

    project.write_file(
        "package.json",
        r#"{"name":"engine-frozen","version":"1.0.0","lpm":{"engineStrict":true},"dependencies":{"incompatible-engine":"1.0.0"}}"#,
    );
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));

    let mut command = dependency_engine_install_command(&project, &mock.url());
    command.arg("--frozen-lockfile");
    let output = command
        .output()
        .expect("run frozen strict dependency-engine install");
    assert!(
        !output.status.success(),
        "frozen strict install must reject the locked incompatible dependency"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incompatible-engine@1.0.0") && stderr.contains(">=999.0.0"),
        "frozen mismatch must come from persisted engine metadata; got:\n{stderr}"
    );
}

#[tokio::test]
async fn warm_install_revalidates_dependency_engine_when_effective_node_changes() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "node-20-only",
            "version": "1.0.0",
            "engines": { "node": ">=20 <21" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"engine-warm","version":"1.0.0","lpm":{"engineStrict":true},"dependencies":{"node-20-only":"1.0.0"}}"#,
    );

    let mut first = dependency_engine_install_command(&project, &mock.url());
    configure_fake_node(&mut first, &project, "20.0.0");
    first.assert().success();

    let mut second = dependency_engine_install_command(&project, &mock.url());
    configure_fake_node(&mut second, &project, "22.0.0");
    let output = second
        .output()
        .expect("run warm install after effective Node change");

    assert!(
        !output.status.success(),
        "warm install must not use an install-state hit after the effective Node version changes"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("node-20-only@1.0.0") && stderr.contains(">=20 <21"),
        "warm mismatch must be revalidated from lockfile engine metadata; got:\n{stderr}"
    );
}

#[tokio::test]
async fn strict_install_skips_incompatible_required_descendant_below_optional_parent() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-host",
            "version": "1.0.0",
            "optionalDependencies": { "engine-optional-parent": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "engine-optional-parent",
            "version": "1.0.0",
            "dependencies": { "incompatible-engine": "1.0.0" }
        }),
        &[],
    )
    .await;
    mount_required_incompatible_engine(&mock).await;
    let project = TempProject::empty(
        r#"{"name":"engine-optional","version":"1.0.0","lpm":{"engineStrict":true},"dependencies":{"engine-host":"1.0.0"}}"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run optional dependency-engine install");
    assert!(
        output.status.success(),
        "incompatible dependency below an optional parent must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let node_modules = project.path().join("node_modules");
    assert!(node_modules.join("engine-host").exists());
    assert!(
        !node_modules.join("incompatible-engine").exists()
            && !node_modules
                .join("engine-host/node_modules/incompatible-engine")
                .exists()
    );
}

#[test]
fn strict_install_skips_incompatible_optional_file_dependency_from_local_source() {
    let project = TempProject::empty(
        r#"{
            "name":"local-engine-optional",
            "version":"1.0.0",
            "lpm":{"engineStrict":true},
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"local-native":"file:../local-native"}
        }"#,
    );
    project.write_file(
        "packages/local-native/package.json",
        r#"{
            "name":"local-native",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let mut command = lpm(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run local optional dependency-engine install");

    assert!(
        output.status.success(),
        "incompatible optional file dependency must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("node_modules/local-host").exists());
}

#[test]
fn install_accepts_versionless_transitive_link_dependency() {
    let project = TempProject::empty(
        r#"{
            "name":"versionless-link-consumer",
            "version":"1.0.0",
            "dependencies":{"local-parent":"file:./packages/local-parent"}
        }"#,
    );
    project.write_file(
        "packages/local-parent/package.json",
        r#"{
            "name":"local-parent",
            "version":"1.0.0",
            "dependencies":{"local-child":"link:../local-child"}
        }"#,
    );
    project.write_file(
        "packages/local-child/package.json",
        r#"{"name":"local-child","main":"index.js"}"#,
    );
    project.write_file(
        "packages/local-child/index.js",
        "module.exports = 'linked';\n",
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install versionless transitive link dependency");

    assert!(
        output.status.success(),
        "a local link package may omit version\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after versionless link install");
    assert!(
        lockfile
            .packages
            .iter()
            .any(|package| package.name == "local-child" && package.version == "0.0.0"),
        "versionless local links must use the same 0.0.0 identity as versionless workspace members",
    );
}

#[test]
fn install_does_not_auto_install_optional_peer_from_local_dependency() {
    let project = TempProject::empty(
        r#"{
            "name":"optional-local-peer-consumer",
            "version":"1.0.0",
            "dependencies":{"local-peer-host":"file:./packages/local-peer-host"}
        }"#,
    );
    project.write_file(
        "packages/local-peer-host/package.json",
        r#"{
            "name":"local-peer-host",
            "version":"1.0.0",
            "peerDependencies":{"foobar":"0.0.0"},
            "peerDependenciesMeta":{"foobar":{"optional":true}}
        }"#,
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install local dependency with an absent optional peer");

    assert!(
        output.status.success(),
        "an absent optional peer must not trigger registry resolution\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after optional peer install");
    assert!(
        lockfile
            .packages
            .iter()
            .all(|package| package.name != "foobar"),
        "optional peer must remain absent when the consumer does not provide it",
    );
}

#[tokio::test]
async fn optional_local_engine_skip_preserves_required_registry_package_with_same_identity() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "registry-host",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "foo": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('foo');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "foo",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'registry-foo';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name":"source-aware-engine-skip",
            "version":"1.0.0",
            "lpm":{"engineStrict":true},
            "dependencies":{
                "local-host":"file:./packages/local-host",
                "registry-host":"1.0.0"
            }
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"local-foo":"file:../local-foo"}
        }"#,
    );
    project.write_file(
        "packages/local-foo/package.json",
        r#"{
            "name":"foo",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .output()
        .expect("run source-aware dependency-engine install");
    assert!(
        output.status.success(),
        "skipping the optional local foo must preserve required registry foo\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path())
        .args(["-e", "process.stdout.write(require('registry-host'))"])
        .output()
        .expect("require registry host after source-aware engine skip");
    assert!(
        runtime.status.success() && String::from_utf8_lossy(&runtime.stdout) == "registry-foo",
        "required registry foo must remain installed and linked\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
}

async fn run_optional_registry_dependency_from_local_source_case(resolver: Option<&str>) {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-registry-native",
            "version": "1.0.0",
            "engines": { "node": ">=999.0.0" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name":"optional-registry-from-local-source",
            "version":"1.0.0",
            "lpm":{"engineStrict":true},
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"optional-registry-native":"1.0.0"}
        }"#,
    );

    let mut command = dependency_engine_install_command(&project, &mock.url());
    if let Some(resolver) = resolver {
        command.env("LPM_RESOLVER", resolver);
    }
    let output = command
        .output()
        .expect("run optional registry dependency from local source install");
    assert!(
        output.status.success(),
        "an incompatible optional registry child of a local source must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("node_modules/local-host").exists());
    assert!(
        !project
            .path()
            .join("node_modules/optional-registry-native")
            .exists()
    );
}

#[tokio::test]
async fn greedy_skips_incompatible_optional_registry_dependency_from_local_source() {
    run_optional_registry_dependency_from_local_source_case(None).await;
}

#[tokio::test]
async fn pubgrub_skips_incompatible_optional_registry_dependency_from_local_source() {
    run_optional_registry_dependency_from_local_source_case(Some("pubgrub")).await;
}

async fn run_missing_optional_registry_dependency_from_local_source_case(resolver: Option<&str>) {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
            "name":"missing-optional-registry-from-local-source",
            "version":"1.0.0",
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"missing-optional-registry":"1.0.0"}
        }"#,
    );

    let mut command = dependency_engine_install_command(&project, &mock.url());
    if let Some(resolver) = resolver {
        command.env("LPM_RESOLVER", resolver);
    }
    let output = command
        .output()
        .expect("run missing optional registry dependency from local source install");
    assert!(
        output.status.success(),
        "an unavailable optional registry child of a local source must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("node_modules/local-host").exists());
}

#[tokio::test]
async fn greedy_skips_missing_optional_registry_dependency_from_local_source() {
    run_missing_optional_registry_dependency_from_local_source_case(None).await;
}

#[tokio::test]
async fn pubgrub_skips_missing_optional_registry_dependency_from_local_source() {
    run_missing_optional_registry_dependency_from_local_source_case(Some("pubgrub")).await;
}

#[tokio::test]
async fn experimental_resolver_skips_missing_optional_registry_dependency_from_local_source() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{
            "name":"missing-optional-registry-experimental",
            "version":"1.0.0",
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"missing-optional-registry":"1.0.0"}
        }"#,
    );

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_EXPERIMENTAL_INSTALLER_SPIKE", "1")
        .env("LPM_INSTALLER_SPIKE_BENCHMARK_ONLY", "1")
        .env("LPM_INSTALLER_SPIKE_GRAPH", "resolve-worklist")
        .env("LPM_INSTALLER_SPIKE_PARITY", "deny")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run experimental optional metadata failure install");

    assert!(
        output.status.success(),
        "the experimental resolver must skip unavailable optional metadata\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn strict_install_skips_incompatible_optional_workspace_dependency_from_local_source() {
    let project = TempProject::empty(
        r#"{
            "name":"optional-workspace-from-local-source",
            "version":"1.0.0",
            "private":true,
            "lpm":{"engineStrict":true},
            "workspaces":["packages/*"],
            "dependencies":{"local-host":"file:./vendor/local-host"}
        }"#,
    );
    project.write_file(
        "vendor/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"workspace-native":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-native/package.json",
        r#"{
            "name":"workspace-native",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let mut command = lpm(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run optional workspace dependency from local source install");

    assert!(
        output.status.success(),
        "an incompatible optional workspace child of a local source must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("node_modules/local-host").exists());
    assert!(
        !project
            .path()
            .join("node_modules/workspace-native")
            .exists(),
        "a skipped optional workspace child must not leave a root symlink",
    );
}

#[test]
fn optional_local_parent_engine_skip_prunes_required_workspace_descendant_link() {
    let project = TempProject::empty(
        r#"{
            "name":"optional-local-workspace-descendant",
            "version":"1.0.0",
            "private":true,
            "lpm":{"engineStrict":true},
            "workspaces":["packages/*"],
            "dependencies":{"local-host":"file:./vendor/local-host"}
        }"#,
    );
    project.write_file(
        "vendor/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"optional-parent":"file:../optional-parent"}
        }"#,
    );
    project.write_file(
        "vendor/optional-parent/package.json",
        r#"{
            "name":"optional-parent",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"},
            "dependencies":{"workspace-child":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-child/package.json",
        r#"{"name":"workspace-child","version":"1.0.0"}"#,
    );

    let mut command = lpm(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run inherited optional workspace descendant install");

    assert!(
        output.status.success(),
        "an incompatible optional local parent must be skippable\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let node_modules = project.path().join("node_modules");
    assert!(!node_modules.join("optional-parent").exists());
    assert!(
        !node_modules.join("workspace-child").exists(),
        "a required workspace edge below a skipped optional parent must not leave a root link",
    );
}

#[test]
fn v1_store_rejects_required_workspace_member_with_incompatible_node_engine() {
    let project = TempProject::empty(
        r#"{
            "name":"v1-workspace-engine-strict",
            "version":"1.0.0",
            "private":true,
            "lpm":{"engineStrict":true},
            "workspaces":["packages/*"],
            "dependencies":{"workspace-native":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-native/package.json",
        r#"{
            "name":"workspace-native",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let mut command = lpm_v1(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run v1 workspace dependency-engine install");

    assert!(
        !output.status.success(),
        "v1 must reject the same required workspace engine mismatch as v2"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("workspace-native@1.0.0") && stderr.contains(">=999.0.0"),
        "v1 workspace mismatch must identify the member and range; got:\n{stderr}",
    );
}

#[test]
fn v1_store_skips_optional_workspace_member_with_incompatible_node_engine() {
    let project = TempProject::empty(
        r#"{
            "name":"v1-workspace-engine-optional",
            "version":"1.0.0",
            "private":true,
            "lpm":{"engineStrict":true},
            "workspaces":["packages/*"],
            "optionalDependencies":{"workspace-native":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-native/package.json",
        r#"{
            "name":"workspace-native",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let mut command = lpm_v1(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run v1 optional workspace dependency-engine install");

    assert!(
        output.status.success(),
        "v1 must skip an incompatible optional workspace member\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !project
            .path()
            .join("node_modules/workspace-native")
            .exists()
    );
}

#[test]
fn v1_store_omit_optional_does_not_link_workspace_member() {
    let project = TempProject::empty(
        r#"{
            "name":"v1-workspace-omit-optional",
            "version":"1.0.0",
            "private":true,
            "workspaces":["packages/*"],
            "optionalDependencies":{"workspace-optional":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-optional/package.json",
        r#"{"name":"workspace-optional","version":"1.0.0"}"#,
    );

    lpm_v1(&project)
        .args([
            "install",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(
        !project
            .path()
            .join("node_modules/workspace-optional")
            .exists()
    );
}

#[test]
fn offline_v2_omit_optional_does_not_reintroduce_workspace_member() {
    let project = TempProject::empty(
        r#"{
            "name":"v2-workspace-offline-omit-optional",
            "version":"1.0.0",
            "private":true,
            "workspaces":["packages/*"],
            "optionalDependencies":{"workspace-optional":"workspace:*"}
        }"#,
    );
    project.write_file(
        "packages/workspace-optional/package.json",
        r#"{"name":"workspace-optional","version":"1.0.0"}"#,
    );

    lpm(&project)
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    assertions::assert_in_node_modules(project.path(), "workspace-optional");

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove initial workspace materialization");
    lpm(&project)
        .env("LPM_STORE_VERSION", "v2")
        .args([
            "install",
            "--offline",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(
        !project
            .path()
            .join("node_modules/workspace-optional")
            .exists(),
        "offline omit optional must not append the workspace member after filtering",
    );
}

#[test]
fn optional_dependency_overrides_duplicate_required_local_source_dependency() {
    let project = TempProject::empty(
        r#"{
            "name":"optional-local-override",
            "version":"1.0.0",
            "lpm":{"engineStrict":true},
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "dependencies":{"local-native":"file:../local-native"},
            "optionalDependencies":{"local-native":"file:../local-native"}
        }"#,
    );
    project.write_file(
        "packages/local-native/package.json",
        r#"{
            "name":"local-native",
            "version":"1.0.0",
            "engines":{"node":">=999.0.0"}
        }"#,
    );

    let mut command = lpm(&project);
    configure_fake_node(&mut command, &project, "20.0.0");
    let output = command
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run duplicate local dependency override install");

    assert!(
        output.status.success(),
        "optionalDependencies must override a duplicate dependencies entry\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(project.path().join("node_modules/local-host").exists());
    assert!(!project.path().join("node_modules/local-native").exists());
}

#[tokio::test]
async fn strict_install_does_not_fetch_descendant_orphaned_by_optional_engine_skip() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "orphan-host",
            "version": "1.0.0",
            "optionalDependencies": { "incompatible-optional-parent": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "incompatible-optional-parent",
            "version": "1.0.0",
            "engines": { "node": ">=999.0.0" },
            "dependencies": { "orphan-leaf": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "orphan-leaf",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("orphan-leaf", "1.0.0")))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
            "name":"engine-orphan-pruning",
            "version":"1.0.0",
            "dependencies":{"orphan-host":"1.0.0"}
        }"#,
    );
    let output = dependency_engine_install_command(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .output()
        .expect("run orphan-pruning dependency-engine install");

    assert!(
        output.status.success(),
        "descendant orphaned by an optional engine skip must not be fetched\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let node_modules = project.path().join("node_modules");
    assert!(node_modules.join("orphan-host").exists());
    assert!(!node_modules.join("incompatible-optional-parent").exists());
    assert!(!node_modules.join("orphan-leaf").exists());
}

#[tokio::test]
async fn greedy_fusion_does_not_prefetch_optional_graph_before_engine_pruning() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "overlap-host",
            "version": "1.0.0",
            "optionalDependencies": { "overlap-incompatible-parent": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "overlap-incompatible-parent",
            "version": "1.0.0",
            "engines": { "node": ">=999.0.0" },
            "dependencies": { "overlap-orphan-leaf": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "overlap-orphan-leaf",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name":"engine-overlap-pruning",
            "version":"1.0.0",
            "dependencies":{"overlap-host":"1.0.0"}
        }"#,
    );

    let output = dependency_engine_install_command(&project, &mock.url())
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .output()
        .expect("run greedy-fusion overlap dependency-engine install");
    assert!(
        output.status.success(),
        "engine-pruned optional graph must not fail install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let orphan_tarball = MockRegistry::tarball_path("overlap-orphan-leaf", "1.0.0");
    let orphan_tarball_hits: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == orphan_tarball)
        .map(|request| request.url.path().to_string())
        .collect();
    assert!(
        orphan_tarball_hits.is_empty(),
        "greedy-fusion must not materialize descendants that engine pruning will orphan; hits={orphan_tarball_hits:?}",
    );
}

#[tokio::test]
async fn install_optional_platform_dep_selects_newest_then_skips_current_host() {
    let mock = MockRegistry::start().await;

    let host_pkg = serde_json::json!({
        "name": "platform-host",
        "version": "1.0.0",
        "optionalDependencies": {
            "platform-native": "^1.0.0"
        }
    });
    mock.with_manifest_package(host_pkg, &[]).await;

    let native_110 = serde_json::json!({
        "name": "platform-native",
        "version": "1.1.0",
        "os": ["__lpm_no_such_os__"]
    });
    let native_100 = serde_json::json!({
        "name": "platform-native",
        "version": "1.0.0"
    });
    let native_110_tarball = make_tarball_from_pkg_json(native_110.clone(), &[]);
    let native_100_tarball = make_tarball_from_pkg_json(native_100, &[]);
    let native_110_integrity = compute_integrity(&native_110_tarball);
    let native_100_integrity = compute_integrity(&native_100_tarball);
    let native_metadata = serde_json::json!({
        "name": "platform-native",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.1.0": {
                "name": "platform-native",
                "version": "1.1.0",
                "os": ["__lpm_no_such_os__"],
                "dist": {
                    "tarball": mock.tarball_url("platform-native", "1.1.0"),
                    "integrity": native_110_integrity,
                },
                "dependencies": {}
            },
            "1.0.0": {
                "name": "platform-native",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("platform-native", "1.0.0"),
                    "integrity": native_100_integrity,
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.1.0": "2025-01-01T00:00:00.000Z",
            "1.0.0": "2025-01-01T00:00:00.000Z"
        }
    });
    Mock::given(method("GET"))
        .and(path("/api/registry/platform-native"))
        .respond_with(ResponseTemplate::new(200).set_body_json(native_metadata.clone()))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/platform-native"))
        .respond_with(ResponseTemplate::new(200).set_body_json(native_metadata.clone()))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("platform-native", "1.1.0")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(native_110_tarball))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("platform-native", "1.0.0")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(native_100_tarball))
        .mount(mock.server())
        .await;
    mock.with_batch_metadata(vec![native_metadata]).await;

    let project = TempProject::empty(
        r#"{
        "name": "platform-parity",
        "version": "1.0.0",
        "dependencies": {
            "platform-host": "1.0.0"
        }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run platform parity install");
    assert!(
        output.status.success(),
        "install should skip incompatible optional package after selecting it\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let nm = project.path().join("node_modules");
    assert!(
        nm.join("platform-host").exists(),
        "host package must install"
    );
    assert!(
        !nm.join("platform-native").exists(),
        "incompatible optional package must not be linked on this host"
    );

    let lock = project.read_file("lpm.lock");
    assert!(
        lock.contains("name = \"platform-native\"")
            && lock.contains("version = \"1.1.0\"")
            && lock.contains("os = [\"__lpm_no_such_os__\"]")
            && lock.contains("optional = true"),
        "lockfile must preserve the semver-selected incompatible optional package for other hosts:\n{lock}"
    );
}

#[tokio::test]
async fn install_omit_optional_keeps_lockfile_graph_without_fetching_or_linking_it() {
    let mock = MockRegistry::start().await;
    let required_tarball = make_tarball("required-root", "1.0.0");
    let optional_tarball = make_tarball("optional-root", "1.0.0");
    let optional_leaf_tarball = make_tarball("optional-leaf", "1.0.0");
    mock.with_package("required-root", "1.0.0", &required_tarball)
        .await;
    mock.with_package_and_deps(
        "optional-root",
        "1.0.0",
        &optional_tarball,
        serde_json::json!({ "optional-leaf": "1.0.0" }),
    )
    .await;
    mock.with_package("optional-leaf", "1.0.0", &optional_leaf_tarball)
        .await;

    let project = TempProject::empty(
        r#"{
            "name": "omit-optional",
            "version": "1.0.0",
            "dependencies": { "required-root": "1.0.0" },
            "optionalDependencies": { "optional-root": "1.0.0" }
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "required-root");
    assert!(!project.path().join("node_modules/optional-root").exists());
    assert!(!project.path().join("node_modules/optional-leaf").exists());
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("name = \"optional-root\"")
            && lockfile.contains("name = \"optional-leaf\""),
        "omit optional must retain the complete optional graph in the lockfile:\n{lockfile}"
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    for package in ["optional-root", "optional-leaf"] {
        let tarball_path = MockRegistry::tarball_path(package, "1.0.0");
        assert!(
            requests
                .iter()
                .all(|request| request.url.path() != tarball_path),
            "omit optional must not fetch {package}'s tarball"
        );
    }

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    assertions::assert_in_node_modules(project.path(), "required-root");
    assert!(!project.path().join("node_modules/optional-root").exists());
    assert!(!project.path().join("node_modules/optional-leaf").exists());
}

#[tokio::test]
async fn install_omit_optional_prunes_transitive_optional_dependency_from_required_package() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "required-host",
            "version": "1.0.0",
            "optionalDependencies": { "optional-child": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-child",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name":"omit-transitive-optional",
            "version":"1.0.0",
            "dependencies":{"required-host":"1.0.0"}
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "required-host");
    assert!(!project.path().join("node_modules/optional-child").exists());
    assert!(
        project
            .read_file("lpm.lock")
            .contains("name = \"optional-child\"")
    );
    let optional_tarball_path = MockRegistry::tarball_path("optional-child", "1.0.0");
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != optional_tarball_path),
        "omit optional must not fetch a transitive optional dependency"
    );
}

/// `zz-peer-consumer` peers optionally on `zz-root-optional`.
async fn mount_optional_peer_on_an_optional_root(mock: &MockRegistry) {
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-root-optional": "^1.0.0" },
            "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
        &[],
    )
    .await;
}

fn peer_on_an_optional_root_project() -> TempProject {
    TempProject::empty(
        r#"{
            "name": "omit-optional-peer",
            "version": "1.0.0",
            "dependencies": { "zz-peer-consumer": "1.0.0" },
            "optionalDependencies": { "zz-root-optional": "1.0.0" }
        }"#,
    )
}

/// Whether `zz-root-optional` resolves from where `zz-peer-consumer` is
/// installed, as the consumer's own `require` would find its peer.
fn optional_root_resolves_from_the_consumer(project: &TempProject) -> bool {
    std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg(
            "const fs = require('fs');\
             const from = fs.realpathSync('node_modules/zz-peer-consumer');\
             require.resolve('zz-root-optional/package.json', { paths: [from] })",
        )
        .output()
        .expect("run node")
        .status
        .success()
}

async fn optional_root_tarball_requests(mock: &MockRegistry) -> usize {
    let tarball = MockRegistry::tarball_path("zz-root-optional", "1.0.0");
    mock.server()
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .iter()
        .filter(|request| request.url.path() == tarball)
        .count()
}

#[tokio::test]
async fn install_omit_optional_leaves_out_an_optional_peer_of_a_required_package() {
    for store_version in ["v1", "v2", "v3"] {
        let mock = MockRegistry::start().await;
        mount_optional_peer_on_an_optional_root(&mock).await;
        let project = peer_on_an_optional_root_project();
        for step in ["cold", "warm", "frozen", "offline"] {
            let mut command = lpm_with_registry(&project, &mock.url());
            command.env("LPM_STORE_VERSION", store_version).args([
                "install",
                "--omit=optional",
                "--no-security-summary",
                "--no-skills",
            ]);
            match step {
                "frozen" => {
                    command.arg("--frozen-lockfile");
                }
                "offline" => {
                    command.arg("--offline");
                }
                _ => {}
            }
            let output = command.output().expect("run omit-optional install");
            assert!(
                output.status.success(),
                "{store_version} {step}: an optional peer of a required package is left out with the optional dependency\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            assertions::assert_in_node_modules(project.path(), "zz-peer-consumer");
            assert!(
                !optional_root_resolves_from_the_consumer(&project),
                "{store_version} {step}: the consumer finds no optional peer"
            );
        }
        assert_eq!(
            optional_root_tarball_requests(&mock).await,
            0,
            "{store_version}: the left-out optional dependency is never downloaded"
        );
        let lockfile = project.read_file("lpm.lock");
        let edge = lockfile
            .split("[[packages.peer-edges]]")
            .nth(1)
            .unwrap_or_else(|| panic!("{store_version}: the peer edge is locked\n{lockfile}"));
        assert!(
            edge.split("\n\n")
                .next()
                .unwrap_or(edge)
                .contains("optional = true"),
            "{store_version}: the lockfile records the edge as optional\n{lockfile}"
        );
    }
}

#[tokio::test]
async fn install_omit_optional_keeps_an_optional_dependency_a_required_peer_needs() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-required-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-optional-provider": "^1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-optional-provider", "version": "1.0.0" }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "omit-optional-required-peer",
            "version": "1.0.0",
            "dependencies": { "zz-required-peer-consumer": "1.0.0" },
            "optionalDependencies": { "zz-optional-provider": "1.0.0" }
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let peer = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg(
            "const fs = require('fs');\
             const from = fs.realpathSync('node_modules/zz-required-peer-consumer');\
             require.resolve('zz-optional-provider/package.json', { paths: [from] })",
        )
        .output()
        .expect("run node");
    assert!(
        peer.status.success(),
        "a required peer keeps the optional dependency it needs: {}",
        String::from_utf8_lossy(&peer.stderr)
    );
}

/// Rewrite `project`'s lockfile as an LPM writing `lockfile_version` would
/// have: no peer edge is optional.
fn age_lockfile_to(project: &TempProject, lockfile_version: u32) {
    let path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&path).expect("lockfile parses");
    lockfile
        .set_lockfile_version(
            lockfile_version.min(lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES),
        )
        .expect("drop the optional flags");
    lockfile
        .set_lockfile_version(lockfile_version)
        .expect("age the lockfile");
    project.write_file(
        lpm_lockfile::LOCKFILE_NAME,
        &lockfile.to_toml().expect("serialize the aged lockfile"),
    );
}

/// The lockfile's version, and whether it records `zz-peer-consumer`'s peer
/// edge as optional.
fn locked_peer_consumer_edge(project: &TempProject) -> (u32, bool) {
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("lockfile parses");
    let consumer = lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .find(|package| package.name == "zz-peer-consumer")
        .expect("the consumer is locked");
    assert_eq!(consumer.peer_edges.len(), 1, "{consumer:?}");
    (
        lockfile.metadata.lockfile_version,
        consumer.peer_edges[0].optional,
    )
}

fn install_succeeds(project: &TempProject, mock: &MockRegistry, args: &[&str], context: &str) {
    let output = lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .args(args)
        .output()
        .expect("run lpm install");
    assert!(
        output.status.success(),
        "{context}: lpm install {args:?}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn a_lockfile_from_before_optional_peer_edges_keeps_them_required_until_they_are_resolved_again()
 {
    let mock = MockRegistry::start().await;
    mount_optional_peer_on_an_optional_root(&mock).await;
    for aged_version in [13, 14] {
        let context = format!("version {aged_version}");
        let project = peer_on_an_optional_root_project();
        install_succeeds(&project, &mock, &[], &context);
        assert_eq!(
            locked_peer_consumer_edge(&project),
            (lpm_lockfile::LOCKFILE_VERSION, true)
        );
        age_lockfile_to(&project, aged_version);

        install_succeeds(&project, &mock, &[], &context);
        assert_eq!(
            locked_peer_consumer_edge(&project),
            (14, false),
            "{context}: a replay can't tell which peer edges are optional, so it labels the lockfile 14 at most"
        );
        install_succeeds(
            &project,
            &mock,
            &["--omit=optional", "--frozen-lockfile"],
            &context,
        );
        assert!(
            optional_root_resolves_from_the_consumer(&project),
            "{context}: the older lockfile's peer edges keep their providers"
        );

        install_succeeds(&project, &mock, &["--force"], &context);
        assert_eq!(
            locked_peer_consumer_edge(&project),
            (lpm_lockfile::LOCKFILE_VERSION, true),
            "{context}"
        );
        install_succeeds(
            &project,
            &mock,
            &["--omit=optional", "--frozen-lockfile"],
            &context,
        );
        assert!(
            !optional_root_resolves_from_the_consumer(&project),
            "{context}: a resolution records the optional edge"
        );
    }
}

#[tokio::test]
async fn adding_a_package_records_optional_peer_edges_on_the_rows_an_older_lockfile_keeps() {
    let mock = MockRegistry::start().await;
    mount_optional_peer_on_an_optional_root(&mock).await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-added", "version": "1.0.0" }),
        &[],
    )
    .await;
    let project = peer_on_an_optional_root_project();
    install_succeeds(&project, &mock, &[], "seed");
    age_lockfile_to(&project, 14);

    let add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "zz-added",
            "--no-security-summary",
            "--no-skills",
            "--json",
            "--timing",
        ])
        .output()
        .expect("run lpm install zz-added");
    assert!(
        add.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&add.stdout).expect("parse add json");
    assert_eq!(
        report["timing"]["resolve"]["dispatcher"]["rpc_count"].as_u64(),
        Some(1),
        "the add resolves only the added package and keeps the locked rows: {report}"
    );

    assert_eq!(
        locked_peer_consumer_edge(&project),
        (lpm_lockfile::LOCKFILE_VERSION, true)
    );
    install_succeeds(
        &project,
        &mock,
        &["--omit=optional", "--frozen-lockfile"],
        "after the add",
    );
    assert!(!optional_root_resolves_from_the_consumer(&project));
}

#[tokio::test]
async fn a_lockfile_held_at_version_13_for_an_unverified_native_build_marks_no_peer_edge_optional()
{
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(500).await;
    // No document confirms the native build's `libc`, so its row stays
    // unverified whichever way the install reads it.
    let native_tarball = make_tarball(LIBC_NATIVE, LIBC_VERSION);
    Mock::given(method("GET"))
        .and(path(format!("/{LIBC_NATIVE}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": LIBC_NATIVE,
            "modified": "2025-01-01T00:00:00.000Z",
            "dist-tags": { "latest": LIBC_VERSION },
            "time": { LIBC_VERSION: "2025-01-01T00:00:00.000Z" },
            "versions": { LIBC_VERSION: {
                "name": LIBC_NATIVE,
                "version": LIBC_VERSION,
                "cpu": [host_npm_cpu()],
                "dist": {
                    "tarball": mock.tarball_url(LIBC_NATIVE, LIBC_VERSION),
                    "integrity": compute_integrity(&native_tarball),
                }
            } }
        })))
        .with_priority(1)
        .mount(mock.server())
        .await;
    mount_optional_peer_on_an_optional_root(&mock).await;
    project.write_file(
        "package.json",
        &serde_json::json!({
            "name": "libc-lockfile-repair",
            "version": "1.0.0",
            "dependencies": { LIBC_PARENT: LIBC_VERSION },
            "optionalDependencies": { "zz-root-optional": "1.0.0" }
        })
        .to_string(),
    );

    // Adding keeps the locked native row, so the lockfile it writes carries
    // that row's missing `libc` beside the new optional edge.
    install_succeeds(
        &project,
        &mock,
        &["zz-peer-consumer", "--policy", "deny"],
        "add",
    );
    assert_eq!(
        locked_peer_consumer_edge(&project),
        (13, false),
        "the unverified native build holds the lockfile at 13, which records no optional peer edge"
    );
    install_succeeds(&project, &mock, &["--policy", "deny"], "after the add");
    assert_eq!(locked_peer_consumer_edge(&project), (13, false));
}

/// Whether the last package of `chain` resolves from where the first is
/// installed, through each package in between, as each one's own `require`
/// would find the next.
fn resolves_through(project: &TempProject, chain: &[&str]) -> bool {
    std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg(
            "const fs = require('fs'), path = require('path');\
             const chain = JSON.parse(process.argv[1]);\
             let dir = fs.realpathSync(path.join('node_modules', chain[0]));\
             for (const name of chain.slice(1, -1)) {\
               dir = path.dirname(require.resolve(name + '/package.json', { paths: [dir] }));\
             }\
             require.resolve(chain[chain.length - 1] + '/package.json', { paths: [dir] });",
        )
        .arg(serde_json::to_string(chain).expect("serialize the chain"))
        .output()
        .expect("run node")
        .status
        .success()
}

async fn tarball_requests(mock: &MockRegistry, name: &str) -> usize {
    let tarball = MockRegistry::tarball_path(name, "1.0.0");
    mock.server()
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .iter()
        .filter(|request| request.url.path() == tarball)
        .count()
}

fn install_succeeds_on_store(
    project: &TempProject,
    mock: &MockRegistry,
    store_version: &str,
    args: &[&str],
    context: &str,
) {
    let output = lpm_with_registry(project, &mock.url())
        .env("LPM_STORE_VERSION", store_version)
        .args(["install", "--no-security-summary", "--no-skills"])
        .args(args)
        .output()
        .expect("run lpm install");
    assert!(
        output.status.success(),
        "{context}: lpm install {args:?}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

const REPLAY_STEPS: [(&str, &[&str]); 4] = [
    ("cold", &[]),
    ("warm", &[]),
    ("frozen", &["--frozen-lockfile"]),
    ("offline", &["--offline"]),
];

#[tokio::test]
async fn install_omit_optional_leaves_out_an_optional_dependency_of_a_package_a_required_peer_keeps()
 {
    for store_version in ["v1", "v2", "v3"] {
        let mock = MockRegistry::start().await;
        for manifest in [
            serde_json::json!({ "name": "zz-host-child", "version": "1.0.0" }),
            serde_json::json!({ "name": "zz-host-optional-child", "version": "1.0.0" }),
            serde_json::json!({
                "name": "zz-optional-host",
                "version": "1.0.0",
                "dependencies": { "zz-host-child": "1.0.0" },
                "optionalDependencies": { "zz-host-optional-child": "1.0.0" }
            }),
            serde_json::json!({
                "name": "zz-required-peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "zz-optional-host": "^1.0.0" }
            }),
        ] {
            mock.with_manifest_package(manifest, &[]).await;
        }
        let project = TempProject::empty(
            r#"{
                "name": "omit-optional-children-of-a-kept-host",
                "version": "1.0.0",
                "dependencies": { "zz-required-peer-consumer": "1.0.0" },
                "optionalDependencies": { "zz-optional-host": "1.0.0" }
            }"#,
        );

        for (step, extra) in REPLAY_STEPS {
            let context = format!("{store_version} {step}");
            install_succeeds_on_store(
                &project,
                &mock,
                store_version,
                &[&["--omit=optional"][..], extra].concat(),
                &context,
            );
            let host = ["zz-required-peer-consumer", "zz-optional-host"];
            assert!(
                resolves_through(&project, &[&host[..], &["zz-host-child"]].concat()),
                "{context}: the required peer keeps the host and its dependencies"
            );
            assert!(
                !resolves_through(&project, &[&host[..], &["zz-host-optional-child"]].concat()),
                "{context}: the host's own optional dependency is left out"
            );
        }
        assert_eq!(
            tarball_requests(&mock, "zz-host-optional-child").await,
            0,
            "{store_version}: the left-out optional dependency is never downloaded"
        );
    }
}

#[tokio::test]
async fn omitting_dev_and_optional_leaves_out_what_only_dev_and_optional_paths_reach() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({
            "name": "zz-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-root-optional": "^1.0.0" },
            "peerDependenciesMeta": { "zz-root-optional": { "optional": true } }
        }),
        serde_json::json!({ "name": "zz-root-optional", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-opt-parent",
            "version": "1.0.0",
            "optionalDependencies": { "zz-shared": "1.0.0" }
        }),
        serde_json::json!({ "name": "zz-shared", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-dev-user",
            "version": "1.0.0",
            "dependencies": { "zz-shared": "1.0.0" }
        }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    // npm's flags: a production path through an optional edge clears `dev`
    // but not `optional`, and a dev path clears `optional` but not `dev`, so
    // only leaving out both drops these packages.
    for (omit, kept) in [
        (&["--omit=dev", "--omit=optional"][..], false),
        (&["--omit=dev"][..], true),
        (&["--omit=optional"][..], true),
    ] {
        for store_version in ["v1", "v2", "v3"] {
            let project = TempProject::empty(
                r#"{
                    "name": "omit-dev-and-optional",
                    "version": "1.0.0",
                    "dependencies": { "zz-peer-consumer": "1.0.0", "zz-opt-parent": "1.0.0" },
                    "devDependencies": { "zz-root-optional": "1.0.0", "zz-dev-user": "1.0.0" }
                }"#,
            );
            for (step, extra) in REPLAY_STEPS {
                let context = format!("{omit:?} {store_version} {step}");
                install_succeeds_on_store(
                    &project,
                    &mock,
                    store_version,
                    &[omit, extra].concat(),
                    &context,
                );
                assert_eq!(
                    resolves_through(&project, &["zz-peer-consumer", "zz-root-optional"]),
                    kept,
                    "{context}: a dev dependency reached in production only as an optional peer"
                );
                assert_eq!(
                    resolves_through(&project, &["zz-opt-parent", "zz-shared"]),
                    kept,
                    "{context}: an optional dependency only a dev dependency requires"
                );
            }
        }
    }
}

#[tokio::test]
async fn strict_peers_accept_an_optional_peers_mismatch_once_its_provider_is_left_out() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-strict-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-strict-provider": "^2.0.0" },
            "peerDependenciesMeta": { "zz-strict-provider": { "optional": true } }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-strict-provider", "version": "1.0.0" }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "strict-omitted-optional-peer",
            "version": "1.0.0",
            "dependencies": { "zz-strict-consumer": "1.0.0" },
            "optionalDependencies": { "zz-strict-provider": "1.0.0" }
        }"#,
    );

    for step in [&[][..], &["--frozen-lockfile"][..]] {
        install_succeeds(
            &project,
            &mock,
            &[&["--omit=optional", "--strict-peer-dependencies"][..], step].concat(),
            "the left-out provider leaves the optional peer missing",
        );
    }
    let kept = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--strict-peer-dependencies",
            "--force",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run strict install");
    assert!(
        !kept.status.success(),
        "a resolution that keeps the provider outside the optional peer's range still fails strict mode\nstdout:\n{}",
        String::from_utf8_lossy(&kept.stdout),
    );
}

#[tokio::test]
async fn strict_peers_ignore_a_local_package_sharing_a_left_out_providers_name_and_version() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "zz-strict-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-strict-provider": "^2.0.0" },
            "peerDependenciesMeta": { "zz-strict-provider": { "optional": true } }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "zz-strict-provider", "version": "1.0.0" }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name": "strict-local-namesake",
            "version": "1.0.0",
            "dependencies": {
                "zz-strict-consumer": "1.0.0",
                "local-provider": "file:./vendor/provider"
            },
            "optionalDependencies": { "zz-strict-provider": "1.0.0" }
        }"#,
    );
    project.write_file(
        "vendor/provider/package.json",
        r#"{ "name": "zz-strict-provider", "version": "1.0.0" }"#,
    );

    for step in [&[][..], &["--frozen-lockfile"][..]] {
        install_succeeds(
            &project,
            &mock,
            &[&["--omit=optional", "--strict-peer-dependencies"][..], step].concat(),
            "the registry provider is left out; the local one is another package",
        );
    }
}

#[tokio::test]
async fn install_omit_optional_strict_peers_ignores_missing_peer_of_omitted_package() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "required-peer-host",
            "version": "1.0.0",
            "optionalDependencies": { "optional-peer-host": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-peer-host",
            "version": "1.0.0",
            "peerDependencies": { "missing-peer": "^1.0.0" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name":"omit-optional-strict-peer",
            "version":"1.0.0",
            "dependencies":{"required-peer-host":"1.0.0"},
            "lpm":{"autoInstallPeers":false}
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--strict-peer-dependencies",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run strict omit-optional install");
    assert!(
        output.status.success(),
        "an omitted package's missing peer must not fail strict validation\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assertions::assert_in_node_modules(project.path(), "required-peer-host");
    assert!(
        !project
            .path()
            .join("node_modules/optional-peer-host")
            .exists()
    );
}

#[tokio::test]
async fn install_omit_optional_strict_integrity_ignores_unverified_omitted_package() {
    let mock = MockRegistry::start().await;
    let required_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "integrity-required-host",
            "version": "1.0.0",
            "optionalDependencies": { "integrity-optional-child": "1.0.0" }
        }),
        &[],
    );
    let optional_tarball = make_tarball("integrity-optional-child", "1.0.0");
    let mut required_metadata =
        mock.package_metadata("integrity-required-host", "1.0.0", &required_tarball);
    required_metadata["versions"]["1.0.0"]["optionalDependencies"] =
        serde_json::json!({ "integrity-optional-child": "1.0.0" });
    let optional_metadata = serde_json::json!({
        "name": "integrity-optional-child",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "integrity-optional-child",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("integrity-optional-child", "1.0.0")
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_package_metadata(
        "integrity-required-host",
        "1.0.0",
        &required_tarball,
        required_metadata.clone(),
    )
    .await;
    mock.with_package_metadata(
        "integrity-optional-child",
        "1.0.0",
        &optional_tarball,
        optional_metadata.clone(),
    )
    .await;
    mock.with_batch_metadata(vec![required_metadata, optional_metadata])
        .await;
    let project = TempProject::empty(
        r#"{
            "name":"omit-optional-strict-integrity",
            "version":"1.0.0",
            "dependencies":{"integrity-required-host":"1.0.0"}
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--strict-integrity",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "integrity-required-host");
    assert!(
        !project
            .path()
            .join("node_modules/integrity-optional-child")
            .exists()
    );
    assert!(
        project
            .read_file("lpm.lock")
            .contains("name = \"integrity-optional-child\"")
    );
    let optional_tarball_path = MockRegistry::tarball_path("integrity-optional-child", "1.0.0");
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != optional_tarball_path),
        "strict integrity must not cause an omitted optional tarball fetch"
    );
}

#[tokio::test]
async fn install_omit_optional_prunes_registry_child_promoted_from_file_source() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "optional-promoted-child",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
            "name":"omit-promoted-optional",
            "version":"1.0.0",
            "dependencies":{"local-host":"file:./packages/local-host"}
        }"#,
    );
    project.write_file(
        "packages/local-host/package.json",
        r#"{
            "name":"local-host",
            "version":"1.0.0",
            "optionalDependencies":{"optional-promoted-child":"1.0.0"}
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "local-host");
    assert!(
        !project
            .path()
            .join("node_modules/optional-promoted-child")
            .exists()
    );
    assert!(
        project
            .read_file("lpm.lock")
            .contains("name = \"optional-promoted-child\"")
    );
    let tarball_path = MockRegistry::tarball_path("optional-promoted-child", "1.0.0");
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != tarball_path),
        "omit optional must not fetch a promoted optional registry child"
    );
}

#[tokio::test]
async fn install_combined_omit_prunes_dev_file_source_and_its_optional_registry_child() {
    let mock = MockRegistry::start().await;
    for package in ["required-root", "dev-optional-child"] {
        mock.with_manifest_package(
            serde_json::json!({
                "name": package,
                "version": "1.0.0"
            }),
            &[],
        )
        .await;
    }
    let project = TempProject::empty(
        r#"{
            "name":"combined-omit-local-source",
            "version":"1.0.0",
            "dependencies":{"required-root":"1.0.0"},
            "devDependencies":{"dev-host":"file:./packages/dev-host"}
        }"#,
    );
    project.write_file(
        "packages/dev-host/package.json",
        r#"{
            "name":"dev-host",
            "version":"1.0.0",
            "optionalDependencies":{"dev-optional-child":"1.0.0"}
        }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=dev,optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "required-root");
    assert!(!project.path().join("node_modules/dev-host").exists());
    assert!(
        !project
            .path()
            .join("node_modules/dev-optional-child")
            .exists()
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("name = \"dev-host\"")
            && lockfile.contains("name = \"dev-optional-child\"")
    );
    let tarball_path = MockRegistry::tarball_path("dev-optional-child", "1.0.0");
    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != tarball_path),
        "combined omit must not fetch the dev source's optional registry child"
    );
}

#[tokio::test]
async fn install_prod_omits_dev_dependencies_from_disk_but_keeps_lockfile_entries() {
    let mock = MockRegistry::start().await;
    let prod_tarball = make_tarball("prod-only", "1.0.0");
    let dev_tarball = make_tarball("dev-only", "1.0.0");
    mock.with_package("prod-only", "1.0.0", &prod_tarball).await;
    mock.with_package("dev-only", "1.0.0", &dev_tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "omit-dev",
        "version": "1.0.0",
        "dependencies": { "prod-only": "1.0.0" },
        "devDependencies": { "dev-only": "1.0.0" }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--prod", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "prod-only");
    assert!(
        !project.path().join("node_modules/dev-only").exists(),
        "dev dependency must be omitted from the physical install"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("name = \"dev-only\""),
        "omit dev should still persist the resolved dev dependency in the lockfile:\n{lockfile}"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--omit=dev",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "prod-only");
    assert!(
        !project.path().join("node_modules/dev-only").exists(),
        "warm offline omit dev must not relink the dev dependency"
    );
}

#[tokio::test]
async fn frozen_offline_combined_omit_retains_required_ambient_peer_for_production_dependency() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "prod-peer-host",
            "version": "1.0.0",
            "peerDependencies": { "prod-peer-provider": "1.0.0" }
        }),
        &[],
    )
    .await;
    for package in ["prod-peer-provider", "dev-only", "optional-only"] {
        mock.with_manifest_package(
            serde_json::json!({ "name": package, "version": "1.0.0" }),
            &[],
        )
        .await;
    }

    let project = TempProject::empty(
        r#"{
        "name": "offline-combined-omit-peer",
        "version": "1.0.0",
        "dependencies": { "prod-peer-host": "1.0.0" },
        "devDependencies": { "dev-only": "1.0.0" },
        "optionalDependencies": { "optional-only": "1.0.0" }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--prod", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    assertions::assert_in_node_modules(project.path(), "prod-peer-provider");

    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before frozen offline replay");
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--omit=dev,optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "prod-peer-host");
    assert!(
        project
            .path()
            .join("node_modules/prod-peer-provider/package.json")
            .exists(),
        "frozen offline combined omission must preserve the production host's required ambient peer\nlockfile:\n{}",
        project.read_file("lpm.lock")
    );
    assert!(
        !project.path().join("node_modules/dev-only").exists()
            && !project.path().join("node_modules/optional-only").exists(),
        "combined omission must remove only the dev and optional roots"
    );
}

#[tokio::test]
async fn install_omit_dev_after_full_install_does_not_use_up_to_date_fast_path() {
    let mock = MockRegistry::start().await;
    let prod_tarball = make_tarball("prod-only", "1.0.0");
    let dev_tarball = make_tarball("dev-only", "1.0.0");
    mock.with_package("prod-only", "1.0.0", &prod_tarball).await;
    mock.with_package("dev-only", "1.0.0", &dev_tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "omit-dev-after-full-install",
        "version": "1.0.0",
        "dependencies": { "prod-only": "1.0.0" },
        "devDependencies": { "dev-only": "1.0.0" }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    assertions::assert_in_node_modules(project.path(), "prod-only");
    assertions::assert_in_node_modules(project.path(), "dev-only");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--omit=dev",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run second lpm install --omit=dev");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "omit-dev reinstall after a full install failed:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout)
    );

    let json = assertions::parse_json_output(&output.stdout);
    assert_ne!(
        json["up_to_date"],
        serde_json::json!(true),
        "omit-dev reinstall must not take the up-to-date fast path:\n{json:#}\n{stderr}"
    );
    assertions::assert_in_node_modules(project.path(), "prod-only");
    assert!(
        !project.path().join("node_modules/dev-only").exists(),
        "omit-dev reinstall must prune the previously linked dev dependency"
    );
}

#[tokio::test]
async fn install_omit_dev_does_not_prefetch_dev_only_packages() {
    let mock = MockRegistry::start().await;
    let dev_tarball = make_tarball("dev-only", "1.0.0");
    mock.with_package("dev-only", "1.0.0", &dev_tarball).await;

    let project = TempProject::empty(
        r#"{
        "name": "omit-dev-overlap",
        "version": "1.0.0",
        "devDependencies": { "dev-only": "1.0.0" }
    }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_TIMING_DETAIL", "1")
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .args([
            "install",
            "--omit=dev",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install --json --omit=dev");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "omit dev install failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !project.path().join("node_modules/dev-only").exists(),
        "dev-only package must not be linked into an omit-dev install"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("name = \"dev-only\""),
        "omit dev should still resolve dev-only for lockfile parity:\n{lockfile}"
    );

    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");
    assert_eq!(envelope["count"].as_u64(), Some(0), "got {envelope:#}");
    assert_eq!(envelope["downloaded"].as_u64(), Some(0), "got {envelope:#}");
    assert_eq!(envelope["cached"].as_u64(), Some(0), "got {envelope:#}");
    let overlap = &envelope["timing"]["detail"]["fetch"]["overlap"];
    assert_eq!(
        overlap["dispatched_count"].as_u64(),
        Some(0),
        "omit-dev installs must not overlap-fetch packages later removed from the final graph; got {envelope:#}"
    );
    let speculative = &envelope["timing"]["speculative"];
    assert_eq!(
        speculative["dispatched"].as_u64(),
        Some(0),
        "omit-dev installs must not speculatively fetch packages later removed from the final graph; got {envelope:#}"
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let dev_tarball_path = MockRegistry::tarball_path("dev-only", "1.0.0");
    let dev_tarball_hits: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == dev_tarball_path)
        .map(|request| request.url.path().to_string())
        .collect();
    assert!(
        dev_tarball_hits.is_empty(),
        "omit-dev install must not prefetch dev-only tarballs; hits={dev_tarball_hits:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
}

/// Install one exact pin from a credentialed `.npmrc` registry with forced
/// fetch overlap, returning the timing overlap record and the tarball requests.
async fn credentialed_registry_overlap_install(
    registry_is_npm: bool,
) -> (serde_json::Value, Vec<wiremock::Request>) {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("private-pkg", "1.0.0");
    let (npmrc_registry, tarball_path) = if registry_is_npm {
        let mut metadata = mock.package_metadata("private-pkg", "1.0.0", &tarball);
        let tarball_url = mock
            .with_npm_registry_tarball("private-pkg", "1.0.0", &tarball)
            .await;
        let tarball_path = reqwest::Url::parse(&tarball_url)
            .expect("npm tarball URL must parse")
            .path()
            .to_owned();
        metadata["versions"]["1.0.0"]["dist"]["tarball"] = tarball_url.into();
        mock.with_package_metadata("private-pkg", "1.0.0", &tarball, metadata)
            .await;
        (lpm_common::NPM_REGISTRY_URL.to_owned(), tarball_path)
    } else {
        mock.with_package("private-pkg", "1.0.0", &tarball).await;
        (
            mock.url(),
            MockRegistry::tarball_path("private-pkg", "1.0.0"),
        )
    };
    let registry_host = npmrc_registry
        .strip_prefix("http://")
        .or_else(|| npmrc_registry.strip_prefix("https://"))
        .expect("registry URL must include a scheme");
    let project = TempProject::empty(
        r#"{
        "name": "auth-overlap",
        "version": "1.0.0",
        "dependencies": { "private-pkg": "1.0.0" }
    }"#,
    );
    project.write_private_file(
        ".npmrc",
        &format!(
            "registry={npmrc_registry}/\n//{registry_host}/:_authToken=test-token\nalways-auth=true\n"
        ),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_TIMING_DETAIL", "1")
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "auth custom-registry install failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).expect("install --json must emit parseable JSON");
    let overlap = envelope["timing"]["detail"]["fetch"]["overlap"].clone();
    assert!(
        overlap["selected_count"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "forced overlap admission should observe the selected package; got {envelope:#}"
    );
    let tarball_requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .into_iter()
        .filter(|request| request.url.path() == tarball_path)
        .collect();
    (overlap, tarball_requests)
}

#[tokio::test]
async fn install_fetch_overlap_skips_auth_bearing_custom_registry_tarballs() {
    let (overlap, tarball_requests) = credentialed_registry_overlap_install(false).await;
    assert_eq!(
        overlap["dispatched_count"].as_u64(),
        Some(0),
        "auth-bearing custom registries must not dispatch credentialed early fetch tasks; got {overlap:#}"
    );
    assert_eq!(
        overlap["skipped_auth_count"].as_u64(),
        Some(1),
        "auth-bearing custom registry selections must be attributed as overlap auth skips; got {overlap:#}"
    );
    assert_eq!(
        tarball_requests.len(),
        1,
        "only the authoritative fetch should request the private tarball"
    );
}

#[tokio::test]
async fn install_fetch_overlap_never_skips_npm_registry_tarballs_for_their_credentials() {
    let (overlap, tarball_requests) = credentialed_registry_overlap_install(true).await;
    assert_eq!(
        overlap["skipped_auth_count"].as_u64(),
        Some(0),
        "the public npm registry is not a private mirror; got {overlap:#}"
    );
    // Which fetch gets the tarball first is the scheduler's to say: the
    // overlap's, or the install's own, which the overlap then finds stored,
    // before it dispatches the package or once its task starts. Either way
    // the overlap took it.
    let taken = ["dispatched_count", "cache_hit_count"]
        .iter()
        .filter_map(|count| overlap[count].as_u64())
        .sum::<u64>();
    assert!(
        taken >= 1,
        "the overlap fetches the npm registry's tarball, or finds it stored; got {overlap:#}"
    );
    assert_eq!(tarball_requests.len(), 1);
    assert_eq!(
        tarball_requests[0]
            .headers
            .get("authorization")
            .map(|value| value.to_str().unwrap()),
        Some("Bearer test-token")
    );
}

/// End-to-end integrity verification: the SRI claim recorded in the
/// lockfile, the integrity-addressed global v2 object, and a fresh
/// recomputation from the original tarball bytes must agree. A regression in
/// any link of that chain would diverge.
#[tokio::test]
async fn install_lockfile_integrity_matches_stored_tarball_sha512() {
    let mock = MockRegistry::start().await;

    let tarball = make_tarball("integrity-pkg", "1.0.0");
    let expected_integrity = compute_integrity(&tarball);

    mock.with_package("integrity-pkg", "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "integrity-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "integrity-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/integrity-pkg/-/integrity-pkg-1.0.0.tgz", mock.url()),
                    "integrity": expected_integrity.clone(),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"integrity-test","version":"1.0.0","dependencies":{"integrity-pkg":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    // 1. Lockfile claim
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lpm.lock");
    let pkg = lockfile
        .packages
        .iter()
        .find(|p| p.name == "integrity-pkg" && p.version == "1.0.0")
        .expect("lockfile must contain integrity-pkg@1.0.0");
    let lockfile_integrity = pkg
        .integrity
        .clone()
        .expect("lockfile entry for registry dep must carry an integrity field");
    assert_eq!(
        lockfile_integrity, expected_integrity,
        "lockfile integrity must match SHA-512 of the served tarball bytes"
    );

    // 2. Integrity-keyed v2 object
    let store = lpm_store::v2::Store::at(project.store_dir().join("v2"));
    let stored_object = store
        .reusable_object_dir(&expected_integrity)
        .expect("validate the v2 object")
        .expect("the expected integrity must address a reusable v2 object");
    assert!(
        stored_object.join("package.json").is_file(),
        "integrity-keyed v2 object must contain the installed package"
    );
}

/// A manifest-level tarball URL with an inline SRI must install cleanly and
/// serialize as a non-Registry `source` entry without populating the
/// registry-only `tarball` field-hint. A recent regression wrote both,
/// which made `lpm.lock` fail its writer/reader invariant and aborted the
/// install after the download had already succeeded.
#[tokio::test]
async fn install_tarball_url_with_declared_sri_writes_non_registry_lockfile_entry() {
    let server = MockServer::start().await;
    let tarball = make_tarball("tarball-url-pkg", "1.0.0");
    let expected_integrity = compute_integrity(&tarball);

    Mock::given(method("GET"))
        .and(path("/tarball-url-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "tarball-url-lockfile",
  "version": "1.0.0",
  "dependencies": {{
    "tarball-url-pkg": "{}/tarball-url-pkg-1.0.0.tgz#{}"
  }}
}}"#,
        server.uri(),
        expected_integrity,
    ));

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        output.status.success(),
        "install must succeed for a tarball URL dep with declared SRI; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lpm.lock");
    let pkg = lockfile
        .packages
        .iter()
        .find(|p| p.name == "tarball-url-pkg" && p.version == "1.0.0")
        .expect("lockfile must contain tarball-url-pkg@1.0.0");

    assert_eq!(
        pkg.integrity.as_deref(),
        Some(expected_integrity.as_str()),
        "lockfile integrity must preserve the manifest-declared SRI"
    );
    assert!(
        pkg.tarball.is_none(),
        "non-registry tarball sources must not populate the registry-only tarball hint: {:?}",
        pkg.tarball
    );
    assert!(
        pkg.source
            .as_deref()
            .is_some_and(|source| source.starts_with("tarball+http://")),
        "lockfile source must remain the tarball source identity: {:?}",
        pkg.source
    );
    assert!(
        project
            .path()
            .join("node_modules")
            .join("tarball-url-pkg")
            .join("package.json")
            .exists(),
        "installed tree must contain the tarball package"
    );
}

#[tokio::test]
async fn install_github_dependency_at_commit_writes_replayable_lockfile_entry() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    let archive = make_tarball_with_files(
        "wa-sqlite",
        "1.0.9",
        &[("index.js", b"module.exports = 'github-ok';\n")],
    );
    let archive_integrity = compute_integrity(&archive);
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
        .expect(1)
        .mount(&github)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-dependency-install",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    ));

    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run GitHub dependency install");

    assert!(
        output.status.success(),
        "GitHub dependency install must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("node_modules/wa-sqlite/index.js"),
        "module.exports = 'github-ok';\n"
    );

    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&format!(
        "source = \"git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}\""
    )));
    assert!(lockfile.contains("integrity = \"sha512-"));

    let object_dir = lpm_store::v2::StoreV2Paths::at(project.store_dir().join("v2"))
        .object_dir(&archive_integrity)
        .expect("Git archive integrity should address the v2 object");
    assert!(!object_dir.join(".lpm-security.json").exists());
}

#[tokio::test]
async fn install_skips_unavailable_optional_github_dependency() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/owner/missing/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&github)
        .await;
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"optional-github-source",
            "version":"1.0.0",
            "optionalDependencies":{{
                "missing-github":"github:owner/missing#{COMMIT}"
            }}
        }}"#,
    ));

    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install unavailable optional GitHub dependency");

    assert!(
        output.status.success(),
        "an unavailable optional GitHub dependency must be skipped\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(!project.path().join("node_modules/missing-github").exists());
}

#[tokio::test]
async fn recursive_workspace_install_and_offline_replay_preserve_member_github_dependency() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "git-child",
                "version": "1.0.0"
            }),
            &[],
        )
        .await;

    let github = MockServer::start().await;
    let archive = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "wa-sqlite",
            "version": "1.0.9",
            "dependencies": { "git-child": "1.0.0" }
        }),
        &[],
    );
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
        .mount(&github)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-github-root",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "workspace-editor": "workspace:*" }
}"#,
    );
    project.write_file(".npmrc", &format!("registry={}\n", registry.url()));
    project.write_file(
        "packages/editor/package.json",
        &format!(
            r#"{{
  "name": "workspace-editor",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
        ),
    );

    let output = lpm_with_registry(&project, &registry.url())
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run recursive workspace GitHub dependency install");
    assert!(
        output.status.success(),
        "recursive workspace GitHub dependency install must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // The root links the editor to its directory; the editor's own install
    // locks the GitHub dependency.
    let root_lockfile = read_project_lockfile(&project, "");
    assert!(
        root_lockfile.packages.is_empty(),
        "the root links its only dependency, a member: {:?}",
        root_lockfile.packages
    );
    let lockfile = read_project_lockfile(&project, "packages/editor");
    let git_package = lockfile
        .packages
        .iter()
        .find(|package| package.name == "wa-sqlite")
        .expect("the editor's lockfile should contain the GitHub dependency");
    assert_eq!(
        git_package.dependencies,
        vec!["git-child@1.0.0"],
        "GitHub package registry dependencies must remain in its locked graph",
    );
    assert!(
        git_package
            .source
            .as_deref()
            .is_some_and(|source| source.contains(COMMIT)),
        "the editor's GitHub dependency is pinned to the commit: {:?}",
        git_package.source,
    );
    assert!(
        !project.path().join("node_modules/wa-sqlite").exists(),
        "a member-only GitHub dependency must not become a workspace-root dependency",
    );

    let github_requests_before_replay = github
        .received_requests()
        .await
        .expect("read GitHub requests")
        .len();
    for relative in [
        "node_modules",
        ".lpm",
        "packages/editor/node_modules",
        "packages/editor/.lpm",
    ] {
        let path = project.path().join(relative);
        if path.exists() {
            std::fs::remove_dir_all(path).expect("remove materialized workspace install state");
        }
    }

    let replay = lpm_with_registry(&project, &registry.url())
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args([
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen offline recursive workspace GitHub replay");
    assert!(
        replay.status.success(),
        "frozen offline recursive workspace GitHub replay must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
    assert_eq!(
        github
            .received_requests()
            .await
            .expect("read GitHub requests after replay")
            .len(),
        github_requests_before_replay,
        "offline replay must not contact GitHub",
    );
    let required = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg("process.stdout.write(require.resolve('workspace-editor/package.json') + '\\n' + require('module').createRequire(require.resolve('workspace-editor/package.json'))('wa-sqlite/package.json').version)")
        .output()
        .expect("run node");
    assert!(
        required.status.success(),
        "the root reaches the editor and the editor its GitHub dependency\nstderr: {}",
        String::from_utf8_lossy(&required.stderr)
    );
    assert!(
        String::from_utf8_lossy(&required.stdout).ends_with("1.0.9"),
        "{}",
        String::from_utf8_lossy(&required.stdout)
    );
}

#[tokio::test]
async fn install_github_dependency_at_branch_locks_resolved_commit() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/rhashimoto/wa-sqlite/commits/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "sha": COMMIT
        })))
        .expect(1)
        .mount(&github)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(make_tarball_with_files(
                "wa-sqlite",
                "1.0.9",
                &[("index.js", b"module.exports = 'branch-ok';\n")],
            )),
        )
        .expect(1)
        .mount(&github)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "github-branch-install",
  "version": "1.0.0",
  "dependencies": {
    "wa-sqlite": "github:rhashimoto/wa-sqlite#main"
  }
}"#,
    );
    let output = lpm(&project)
        .env("LPM_GITHUB_API_BASE_URL", github.uri())
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run GitHub branch dependency install");

    assert!(
        output.status.success(),
        "GitHub branch dependency install must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&format!(
        "source = \"git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}\""
    )));
    assert!(lockfile.contains("wa-sqlite = \"github:rhashimoto/wa-sqlite#main\""));
}

#[test]
fn install_github_dependency_rejects_credentials_without_disclosure() {
    const SECRET: &str = "credential-that-must-not-leak";
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-credential-rejection",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "git+https://user:{SECRET}@github.com/rhashimoto/wa-sqlite.git#{COMMIT}"
  }}
}}"#,
    ));
    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run credential-bearing GitHub dependency install");

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(SECRET));
    assert!(!project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_github_dependency_refuses_archive_redirect() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let external = MockServer::start().await;
    let github = MockServer::start().await;
    let external_url = format!("{}/archive.tgz", external.uri());
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", external_url.as_str()))
        .expect(1)
        .mount(&github)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-redirect-rejection",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    ));
    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run redirected GitHub dependency install");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected redirect"));
    assert!(
        external
            .received_requests()
            .await
            .expect("read external request log")
            .is_empty()
    );
}

#[tokio::test]
async fn install_github_dependency_rejects_oversized_archive_before_reading_body() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind raw GitHub server");
    let address = listener.local_addr().expect("read raw GitHub address");
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};

        let (mut stream, _) = listener.accept().expect("accept GitHub archive request");
        let mut request = [0u8; 4096];
        let _ = stream.read(&mut request);
        let declared = lpm_registry::MAX_COMPRESSED_TARBALL_SIZE + 1;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
        )
        .expect("write oversized GitHub response headers");
    });

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-oversized-archive",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    ));
    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", format!("http://{address}"))
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run oversized GitHub dependency install");
    server.join().expect("join raw GitHub server");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("response size limit"),
        "oversized archive rejection must identify the size limit; stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(!project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_github_dependency_replays_frozen_lockfile_offline() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(make_tarball_with_files(
                "wa-sqlite",
                "1.0.9",
                &[("index.js", b"module.exports = 'offline-ok';\n")],
            )),
        )
        .expect(1)
        .mount(&github)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-offline-replay",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    ));
    let first = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run initial GitHub dependency install");
    assert!(first.status.success());
    let first_lockfile = project.read_file("lpm.lock");
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before offline replay");

    let replay = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen offline GitHub replay");

    assert!(
        replay.status.success(),
        "frozen offline replay must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
    assert_eq!(project.read_file("lpm.lock"), first_lockfile);
    assert_eq!(
        project.read_file("node_modules/wa-sqlite/index.js"),
        "module.exports = 'offline-ok';\n"
    );
}

#[tokio::test]
async fn install_github_dependency_fails_offline_when_store_is_missing() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(make_tarball("wa-sqlite", "1.0.9")))
        .expect(1)
        .mount(&github)
        .await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-offline-missing-store",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    ));
    let first = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run initial GitHub dependency install");
    assert!(first.status.success());
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before missing-store replay");
    std::fs::remove_dir_all(project.store_dir().join("v2"))
        .expect("remove isolated v2 store before missing-store replay");

    let replay = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen offline GitHub replay without store");

    assert!(!replay.status.success());
    assert!(String::from_utf8_lossy(&replay.stderr).contains("offline"));
}

#[tokio::test]
async fn install_github_dependencies_keep_two_commits_of_same_package_distinct() {
    const FIRST_COMMIT: &str = "1111111111111111111111111111111111111111";
    const SECOND_COMMIT: &str = "2222222222222222222222222222222222222222";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/owner/shared/tar.gz/{FIRST_COMMIT}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(make_tarball_with_files(
                "shared-package",
                "1.0.0",
                &[("index.js", b"module.exports = 'first';\n")],
            )),
        )
        .expect(1)
        .mount(&github)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/owner/shared/tar.gz/{SECOND_COMMIT}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(make_tarball_with_files(
                "shared-package",
                "1.0.0",
                &[("index.js", b"module.exports = 'second';\n")],
            )),
        )
        .expect(1)
        .mount(&github)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "github-distinct-commits",
  "version": "1.0.0",
  "dependencies": {{
    "first": "github:owner/shared#{FIRST_COMMIT}",
    "second": "github:owner/shared#{SECOND_COMMIT}"
  }}
}}"#,
    ));
    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install two commits of one GitHub package");

    assert!(
        output.status.success(),
        "both commits must install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("node_modules/first/index.js"),
        "module.exports = 'first';\n"
    );
    assert_eq!(
        project.read_file("node_modules/second/index.js"),
        "module.exports = 'second';\n"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&format!("shared.git#{FIRST_COMMIT}")));
    assert!(lockfile.contains(&format!("shared.git#{SECOND_COMMIT}")));
}

#[tokio::test]
async fn install_github_dependency_writes_deterministic_lockfile_bytes() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(make_tarball("wa-sqlite", "1.0.9")))
        .expect(2)
        .mount(&github)
        .await;
    let manifest = format!(
        r#"{{
  "name": "github-deterministic-lockfile",
  "version": "1.0.0",
  "dependencies": {{
    "wa-sqlite": "github:rhashimoto/wa-sqlite#{COMMIT}"
  }}
}}"#,
    );
    let first = TempProject::empty(&manifest);
    let second = TempProject::empty(&manifest);

    for project in [&first, &second] {
        let output = lpm(project)
            .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("install deterministic GitHub dependency fixture");
        assert!(
            output.status.success(),
            "fixture install must succeed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    assert_eq!(first.read_file("lpm.lock"), second.read_file("lpm.lock"));
}

// ─── pre-resolver rejection of transitive non-registry / workspace specs ───
//
// File: deps from local sources can carry transitive specs that LPM cannot
// resolve (tarball URLs, raw `workspace:` references against non-workspace
// consumers). The install pipeline must reject these BEFORE reaching the
// resolver — pre-fix the resolver crashed with cryptic `invalid range`
// errors. These tests pin both the rejection AND the structured-error
// contract (named dep, raw spec, source dir, workaround hint).

/// A `file:` source whose own manifest depends on a tarball URL must be
/// rejected at the pre-resolver `recurse_local_source_deps` boundary —
/// not crash the resolver on an unparseable spec. Stderr must name the
/// dep, the raw spec, the local source directory, AND a workaround hint.
#[test]
fn install_rejects_transitive_tarball_url_from_file_source_before_resolver() {
    let project = TempProject::empty(
        r#"{
  "name": "transitive-tarball-url",
  "version": "1.0.0",
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "https://example.com/bar.tgz" }
}"#,
    );

    // Use an unreachable registry URL to defend against any path that
    // might inadvertently try a network call before reaching the
    // pre-resolver gate.
    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "install must reject transitive tarball URL; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_compact: String = stderr
        .chars()
        .filter(|c| c.is_ascii() && !c.is_whitespace())
        .collect();

    assert!(
        stderr.contains("transitive non-registry dep `bar`"),
        "stderr must categorize the failure and name the offending dep; got:\n{stderr}"
    );
    assert!(
        stderr_compact.contains("https://example.com/bar.tgz"),
        "stderr must echo the raw offending spec; got:\n{stderr}"
    );
    assert!(
        stderr.contains("tarball URL"),
        "stderr must categorize the unsupported shape; got:\n{stderr}"
    );
    assert!(
        stderr_compact.contains("publishorvendorthenesteddependencyinstead"),
        "stderr must include the workaround hint; got:\n{stderr}"
    );
    assert!(
        !stderr.contains("invalid semver range"),
        "rejection must happen BEFORE resolver range parsing; got:\n{stderr}"
    );
}

/// A non-workspace consumer with a `file:` source whose manifest carries
/// a `workspace:^1.0.0` transitive must be rejected with a clear
/// "consumer is not a workspace" message — not crash the resolver with
/// "invalid range 'workspace:'".
#[test]
fn install_rejects_transitive_workspace_spec_in_non_workspace_consumer() {
    let project = TempProject::empty(
        r#"{
  "name": "transitive-workspace-non-ws",
  "version": "1.0.0",
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:^1.0.0" }
}"#,
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "install must reject `workspace:` transitive in non-workspace project; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_compact: String = stderr
        .chars()
        .filter(|c| c.is_ascii() && !c.is_whitespace())
        .collect();

    assert!(
        stderr.contains("transitive `workspace:` dep `bar`"),
        "stderr must categorize the failure and name the dep; got:\n{stderr}"
    );
    assert!(
        stderr_compact.contains("workspace:^1.0.0"),
        "stderr must echo the raw workspace: spec; got:\n{stderr}"
    );
    assert!(
        stderr.contains("not a workspace"),
        "stderr must explain the consumer isn't a workspace; got:\n{stderr}"
    );
    assert!(
        !stderr.contains("invalid range") && !stderr.contains("invalid version range"),
        "rejection must happen BEFORE resolver range parsing — pre-fix the \
         resolver crashed on `invalid range 'workspace:'`. Got:\n{stderr}"
    );
}

/// A real workspace whose root depends on a member via `file:`, and
/// where that member's manifest declares `workspace:*` against a
/// SIBLING workspace member, must install successfully — the
/// pre-resolver `workspace:` membership check must consult the FULL
/// workspace member set, not just the top-level extracted slice.
#[test]
fn install_workspace_transitive_resolves_against_full_membership_set() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-transitive-membership",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{ "name": "bar", "version": "1.2.3" }"#,
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "install of a real workspace with `workspace:*` against a sibling member \
         must succeed (full-membership-set lookup, not top-level-extracted slice). \
         status: {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("not a workspace member"),
        "transitive `workspace:*` against a real workspace member must NOT trip \
         the 'not a workspace member' branch — that branch fires when the \
         membership slice is the extracted top-level subset, not the full \
         ws.members set. stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("invalid range") && !stderr.contains("invalid version range"),
        "install must not crash the resolver on `workspace:`. stderr:\n{stderr}"
    );
}

#[test]
fn install_workspace_accepts_utf8_bom_prefixed_member_manifest() {
    let project = TempProject::empty(
        r#"{
  "name": "bom-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/bom-member/package.json",
        "\u{feff}{\"name\":\"bom-member\",\"version\":\"1.0.0\"}",
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run recursive workspace install");

    assert!(
        output.status.success(),
        "recursive install must accept a BOM-prefixed member manifest\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

// ─── workspace member root-symlink discovery paths ───
//
// Three discovery paths plant `node_modules/<member>` symlinks: the
// top-level `workspace:` extractor, the F9 immediate-file-dedupe path,
// and the BFS walk over linked members' transitive `workspace:` refs.
// Each test below pins one entry point of that union.

/// Assert `node_modules/<root_name>` is a symlink whose canonical path
/// equals the canonical path of `expected_target`.
fn assert_root_symlink_resolves_to(
    project: &TempProject,
    root_name: &str,
    expected_target: &std::path::Path,
) {
    let link = project.path().join("node_modules").join(root_name);
    assert!(
        link.symlink_metadata().is_ok(),
        "missing root symlink: node_modules/{root_name} (looked at {link:?})",
    );
    let resolved = link
        .canonicalize()
        .unwrap_or_else(|e| panic!("failed to canonicalize {link:?}: {e}"));
    let expected = expected_target
        .canonicalize()
        .unwrap_or_else(|e| panic!("failed to canonicalize {expected_target:?}: {e}"));
    assert_eq!(
        resolved, expected,
        "node_modules/{root_name} resolved to {resolved:?}, expected {expected:?}"
    );
}

/// Assert `<member>/node_modules/<name>` resolves to `expected_target`: a
/// member's own install links the members it depends on.
fn assert_member_link_resolves_to(
    project: &TempProject,
    member: &str,
    name: &str,
    expected_target: &std::path::Path,
) {
    let link = project.path().join(member).join("node_modules").join(name);
    assert_eq!(
        link.canonicalize()
            .unwrap_or_else(|e| panic!("failed to resolve {link:?}: {e}")),
        expected_target.canonicalize().unwrap(),
        "{member}/node_modules/{name}"
    );
}

/// F9 immediate-file-dedupe path: a workspace where the root depends on
/// `foo` via `file:./packages/foo` AND foo is a workspace member must
/// plant `node_modules/foo` as a symlink — even though `foo` isn't a
/// `workspace:` reference at the top level. Pre-fix the F9 dedupe
/// silently dropped the symlink.
#[test]
fn install_workspace_file_dedupe_plants_root_symlink_for_member() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-file-dedupe-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        out.status.success(),
        "install must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    assert_root_symlink_resolves_to(&project, "foo", &project.path().join("packages/foo"));

    // F9 path actually fired — guards against a future fix that plants
    // the symlink via a different path while leaving F9 silently broken.
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("resolves to workspace member"),
        "F9 dedupe note expected (proves the F9 path itself plants the symlink):\n{combined}"
    );
}

/// Root depends on `foo` via `workspace:*`, and foo's manifest declares
/// `bar: workspace:*` against a sibling member: the root links `foo`, and
/// foo's own install links `bar`, which the root doesn't declare.
#[test]
fn store_v1_rollback_links_a_members_workspace_dependency_in_its_own_install() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-transitive-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{ "name": "bar", "version": "1.2.3" }"#,
    );
    let foo_dir = project.path().join("packages").join("foo");
    let bar_dir = project.path().join("packages").join("bar");

    let out = lpm_v1_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        out.status.success(),
        "install must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    assert_root_symlink_resolves_to(&project, "foo", &foo_dir);
    assert_member_link_resolves_to(&project, "packages/foo", "bar", &bar_dir);
    assert_root_symlink_missing(&project, "bar");
}

#[tokio::test]
async fn install_registry_transitive_keeps_registry_and_workspace_instances_separate() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-external-reentry-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["apps/*", "packages/*"]
}"#,
    );
    project.write_file(
        "apps/app/package.json",
        r#"{
  "name": "@smoke/app",
  "version": "1.0.0",
  "dependencies": {
    "@smoke/cycle-a": "workspace:*",
    "external-reentry": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/cycle-a/package.json",
        r#"{
  "name": "@smoke/cycle-a",
  "version": "1.0.0",
  "dependencies": { "@smoke/cycle-b": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/cycle-a/index.js",
        "module.exports = require('@smoke/cycle-b').name;\n",
    );
    project.write_file(
        "packages/cycle-b/package.json",
        r#"{
  "name": "@smoke/cycle-b",
  "version": "1.0.0",
  "dependencies": { "@smoke/cycle-a": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/cycle-b/index.js",
        "exports.name = 'workspace-cycle-b';\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-reentry",
            "version": "1.0.0",
            "dependencies": {
                "@smoke/cycle-b": "1.0.0"
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('@smoke/cycle-b').name;\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@smoke/cycle-b",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"exports.name = 'registry-cycle-b';\n")],
    )
    .await;

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(project.path().join("apps/app"));
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run workspace external re-entry install");

    assert!(
        output.status.success(),
        "install should keep registry and workspace instances separate\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let app_dir = project.path().join("apps/app");
    let cycle_b_link = project
        .path()
        .join("packages/cycle-a/node_modules/@smoke/cycle-b");
    let cycle_b_resolved = cycle_b_link
        .canonicalize()
        .unwrap_or_else(|e| panic!("failed to resolve {}: {e}", cycle_b_link.display()));
    let cycle_b_expected = project
        .path()
        .join("packages/cycle-b")
        .canonicalize()
        .expect("resolve workspace cycle-b package");
    assert_eq!(
        cycle_b_resolved, cycle_b_expected,
        "the explicit workspace dependency must still link the local member",
    );

    let runtime = std::process::Command::new("node")
        .args([
            "-e",
            "process.stdout.write(`${require('@smoke/cycle-a')}:${require('external-reentry')}`)",
        ])
        .current_dir(&app_dir)
        .output()
        .expect("run mixed registry and workspace source graph");
    assert!(
        runtime.status.success(),
        "mixed source graph must load\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "workspace-cycle-b:registry-cycle-b",
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let cycle_b_requested = requests
        .iter()
        .any(|request| request.url.path().contains("cycle-b"));
    assert!(
        cycle_b_requested,
        "the registry package's dependency must be fetched from the registry\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

async fn assert_registry_transitive_uses_registry_when_workspace_version_does_not_match(
    pubgrub: bool,
) {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-version-mismatch-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["apps/*", "packages/*"]
}"#,
    );
    project.write_file(
        "apps/app/package.json",
        r#"{
  "name": "@smoke/app",
  "version": "1.0.0",
  "dependencies": { "external-consumer": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/shared/package.json",
        r#"{
  "name": "@smoke/shared",
  "version": "2.0.0",
  "main": "index.js"
}"#,
    );
    project.write_file(
        "packages/shared/index.js",
        "module.exports = 'workspace-v2';\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@smoke/shared": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = require('@smoke/shared');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@smoke/shared",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'registry-v1';\n")],
    )
    .await;

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(project.path().join("apps/app"));
    if pubgrub {
        cmd.env("LPM_RESOLVER", "pubgrub");
        cmd.env("LPM_GREEDY_FUSION", "0");
    }
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run install with a nonmatching workspace package version");

    assert!(
        output.status.success(),
        "registry transitive must resolve a published version when the local workspace member does not satisfy its range\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let runtime = std::process::Command::new("node")
        .args(["-e", "process.stdout.write(require('external-consumer'))"])
        .current_dir(project.path().join("apps/app"))
        .output()
        .expect("run installed registry consumer");
    assert!(
        runtime.status.success(),
        "installed registry consumer must load\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&runtime.stdout), "registry-v1");
}

#[tokio::test]
async fn install_registry_transitive_uses_registry_when_workspace_version_does_not_match() {
    assert_registry_transitive_uses_registry_when_workspace_version_does_not_match(false).await;
}

#[tokio::test]
async fn install_pubgrub_registry_transitive_uses_registry_when_workspace_version_does_not_match() {
    assert_registry_transitive_uses_registry_when_workspace_version_does_not_match(true).await;
}

#[tokio::test]
async fn install_registry_transitive_uses_registry_when_workspace_version_matches() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-source-boundary-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["apps/*", "packages/*"]
}"#,
    );
    project.write_file(
        "apps/app/package.json",
        r#"{
  "name": "@smoke/app",
  "version": "1.0.0",
  "dependencies": { "external-consumer": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/shared/package.json",
        r#"{
  "name": "@smoke/shared",
  "version": "1.0.0",
  "main": "index.js"
}"#,
    );
    project.write_file(
        "packages/shared/index.js",
        "module.exports = 'workspace-v1';\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@smoke/shared": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('@smoke/shared');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@smoke/shared",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'registry-v1';\n")],
    )
    .await;

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.current_dir(project.path().join("apps/app"));
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install registry consumer beside same-version workspace member");

    assert!(
        output.status.success(),
        "registry transitive install must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let runtime = std::process::Command::new("node")
        .args(["-e", "process.stdout.write(require('external-consumer'))"])
        .current_dir(project.path().join("apps/app"))
        .output()
        .expect("run installed registry consumer");
    assert!(
        runtime.status.success(),
        "installed registry consumer must load\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&runtime.stdout), "registry-v1");
}

#[tokio::test]
async fn install_registry_transitive_keeps_registry_and_workspace_instances_separate_under_v2_store()
 {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-external-reentry-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["apps/*", "packages/*"]
}"#,
    );
    project.write_file(
        "apps/app/package.json",
        r#"{
  "name": "@smoke/app",
  "version": "1.0.0",
  "dependencies": {
    "@smoke/cycle-a": "workspace:*",
    "external-reentry": "1.0.0"
  }
}"#,
    );
    project.write_file(
        "packages/cycle-a/package.json",
        r#"{
  "name": "@smoke/cycle-a",
  "version": "1.0.0",
  "dependencies": { "@smoke/cycle-b": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/cycle-a/index.js",
        "module.exports = require('@smoke/cycle-b').name;\n",
    );
    project.write_file(
        "packages/cycle-b/package.json",
        r#"{
  "name": "@smoke/cycle-b",
  "version": "1.0.0",
  "dependencies": { "@smoke/cycle-a": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/cycle-b/index.js",
        "exports.name = 'workspace-cycle-b';\n",
    );

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "external-reentry",
            "version": "1.0.0",
            "dependencies": {
                "@smoke/cycle-b": "1.0.0"
            }
        }),
        &[(
            "index.js",
            b"module.exports = require('@smoke/cycle-b').name;\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "@smoke/cycle-b",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"exports.name = 'registry-cycle-b';\n")],
    )
    .await;

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.env("LPM_STORE_VERSION", "v2");
    cmd.current_dir(project.path().join("apps/app"));
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run workspace external re-entry install under v2 store");

    assert!(
        output.status.success(),
        "v2 install should keep registry and workspace instances separate\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let app_dir = project.path().join("apps/app");
    let cycle_b_link = project
        .path()
        .join("packages/cycle-a/node_modules/@smoke/cycle-b");
    let cycle_b_resolved = cycle_b_link
        .canonicalize()
        .unwrap_or_else(|e| panic!("failed to resolve {}: {e}", cycle_b_link.display()));
    let cycle_b_expected = project
        .path()
        .join("packages/cycle-b")
        .canonicalize()
        .expect("resolve workspace cycle-b package");
    assert_eq!(
        cycle_b_resolved, cycle_b_expected,
        "cycle-a's own install links the workspace member it depends on",
    );

    let runtime = std::process::Command::new("node")
        .args([
            "-e",
            "process.stdout.write(`${require('@smoke/cycle-a')}:${require('external-reentry')}`)",
        ])
        .current_dir(&app_dir)
        .output()
        .expect("run mixed registry and workspace source graph under v2");
    assert!(
        runtime.status.success(),
        "mixed v2 source graph must load\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&runtime.stdout),
        "workspace-cycle-b:registry-cycle-b",
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    let cycle_b_requested = requests
        .iter()
        .any(|request| request.url.path().contains("cycle-b"));
    assert!(
        cycle_b_requested,
        "the registry package's v2 dependency must be fetched from the registry\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn install_workspace_self_dependency_fails_without_writing_artifacts() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-self-loop-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/self-loop/package.json",
        r#"{
  "name": "@smoke/self-loop",
  "version": "1.0.0",
  "dependencies": {
    "@smoke/self-loop": "workspace:*"
  }
}"#,
    );

    let mut cmd = lpm(&project);
    cmd.current_dir(project.path().join("packages/self-loop"));
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run workspace self-dependency install");

    assert!(
        !output.status.success(),
        "self dependency must fail instead of self-linking\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("depends on itself") || stderr.contains("self-dependency"),
        "error should explain the malformed self-dependency, got:\n{stderr}",
    );
    let member_dir = project.path().join("packages/self-loop");
    assert!(
        !member_dir.join("node_modules/@smoke/self-loop").exists(),
        "self-dependency failure must not create a self-referential node_modules link",
    );
    assert!(
        !member_dir.join("lpm.lock").exists() && !member_dir.join("lpm.lockb").exists(),
        "self-dependency failure must happen before lockfiles are written",
    );
}

#[test]
fn install_workspace_dev_self_dependency_succeeds_without_creating_a_self_link() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-dev-self-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/dev-self/package.json",
        r#"{
  "name": "@smoke/dev-self",
  "version": "1.0.0",
  "devDependencies": {
    "@smoke/dev-self": "workspace:*"
  }
}"#,
    );

    let mut cmd = lpm(&project);
    cmd.current_dir(project.path().join("packages/dev-self"));
    let output = cmd
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run workspace dev self-dependency install");

    assert!(
        output.status.success(),
        "a development-only self reference must not make the workspace uninstallable\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !project
            .path()
            .join("packages/dev-self/node_modules/@smoke/dev-self")
            .exists(),
        "development-only self reference must not create a recursive node_modules link",
    );
}

/// Three-deep chain: root → foo via `file:` → bar via `workspace:*` → baz
/// via `workspace:*`. Each project's own install links the member it
/// depends on, the deepest one included.
#[test]
fn store_v1_rollback_links_each_member_of_a_file_chain_in_its_own_install() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-chain-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{
  "name": "bar",
  "version": "1.0.0",
  "dependencies": { "baz": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/baz/package.json",
        r#"{ "name": "baz", "version": "1.0.0" }"#,
    );

    let foo_dir = project.path().join("packages").join("foo");
    let bar_dir = project.path().join("packages").join("bar");
    let baz_dir = project.path().join("packages").join("baz");

    let out = lpm_v1_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        out.status.success(),
        "install must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    assert_root_symlink_resolves_to(&project, "foo", &foo_dir);
    assert_member_link_resolves_to(&project, "packages/foo", "bar", &bar_dir);
    assert_member_link_resolves_to(&project, "packages/bar", "baz", &baz_dir);
    assert_root_symlink_missing(&project, "bar");
    assert_root_symlink_missing(&project, "baz");
}

// ─── install-hash freshness, offline, ghost members ───
//
// Six workspace-discovery edge cases plus one offline mixed-registry+file
// test. Together they pin the install-hash member-manifest sensitivity
// (round-6 fix), the offline workspace-BFS expansion, the F9 offline
// pre-pass, the alias-vs-canonical disambiguation, and ghost workspace
// transitives failing closed both online and offline.

const WORKSPACE_INSTALL_FLAGS: &[&str] = &["install", "--no-security-summary", "--no-skills"];

fn assert_root_symlink_exists(project: &TempProject, root_name: &str) {
    let link = project.path().join("node_modules").join(root_name);
    assert!(
        link.symlink_metadata().is_ok(),
        "missing root symlink: node_modules/{root_name} (looked at {link:?})",
    );
}

fn assert_root_symlink_missing(project: &TempProject, root_name: &str) {
    let link = project.path().join("node_modules").join(root_name);
    assert!(
        link.symlink_metadata().is_err(),
        "unexpected root symlink: node_modules/{root_name} (was created at {link:?})",
    );
}

fn workspace_repeat_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
  "name": "ws-repeat-fast-lane",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project
}

#[test]
fn recursive_frozen_replay_accepts_dependency_free_workspace_importer() {
    let project = TempProject::empty(
        r#"{
  "name": "recursive-empty-member",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "linked-member": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/linked-member/package.json",
        r#"{ "name": "linked-member", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/empty-member/package.json",
        "\u{feff}{\"name\":\"empty-member\",\"version\":\"1.0.0\"}",
    );
    project.write_file("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n");

    let first = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "--json",
            "install",
            "--recursive",
            "--timing",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        first.status.success(),
        "initial recursive install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    let empty_lockfile = read_project_lockfile(&project, "packages/empty-member");
    assert!(
        empty_lockfile.importers.contains_key("."),
        "dependency-free workspace projections must record their importer snapshot",
    );

    let replay = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "--json",
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--timing",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("spawn frozen recursive replay");
    assert!(
        replay.status.success(),
        "frozen recursive replay rejected a dependency-free member lockfile:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
}

#[tokio::test]
async fn recursive_frozen_replay_accepts_parent_relative_workspace_peer_sources() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "workspace-lib": "^1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "recursive-frozen-local-sources",
  "private": true,
  "workspaces": ["docs", "packages/*"],
  "dependencies": { "workspace-lib": "workspace:*" }
}"#,
    );
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    project.write_file(
        "docs/package.json",
        r#"{
  "name": "docs",
  "version": "1.0.0",
  "dependencies": { "peer-consumer": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/workspace-lib/package.json",
        r#"{
  "name": "workspace-lib",
  "version": "1.0.0",
  "dependencies": { "peer-consumer": "1.0.0" }
}"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        first.status.success(),
        "initial recursive install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    let docs_lockfile = read_project_lockfile(&project, "docs");
    assert!(
        docs_lockfile.packages.iter().any(|package| {
            package.name == "workspace-lib"
                && package.source.as_deref() == Some("directory+../packages/workspace-lib")
        }),
        "docs lockfile should capture the workspace package selected for the peer",
    );
    let member_lockfile = read_project_lockfile(&project, "packages/workspace-lib");
    assert!(
        member_lockfile.packages.iter().any(|package| {
            package.name == "workspace-lib" && package.source.as_deref() == Some("directory+.")
        }),
        "a workspace package selected for its own peer must use a non-empty local source",
    );

    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen recursive replay");
    assert!(
        replay.status.success(),
        "frozen recursive replay rejected a workspace source:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&replay.stderr).contains("unsafe source URL"),
        "validated workspace sources must not emit an unsafe-source warning:\n{}",
        String::from_utf8_lossy(&replay.stderr),
    );
}

#[test]
fn recursive_frozen_replay_accepts_aliased_file_workspace_member_identity() {
    let project = TempProject::empty(
        r#"{
  "name": "recursive-aliased-file-member",
  "private": true,
  "workspaces": ["playground/*"]
}"#,
    );
    project.write_file(
        "playground/minify/package.json",
        r#"{
  "name": "@test/minify",
  "version": "0.0.0",
  "dependencies": { "minified-module": "file:./dir/module" }
}"#,
    );
    project.write_file(
        "playground/minify/dir/module/package.json",
        r#"{ "name": "@test/minify", "version": "0.0.0" }"#,
    );

    let initial = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        initial.status.success(),
        "initial recursive install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr),
    );

    let replay = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen recursive replay");
    assert!(
        replay.status.success(),
        "frozen recursive replay rejected its aliased local workspace source:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&replay.stderr).contains("unsafe source URL"),
        "validated aliased workspace sources must not emit an unsafe-source warning:\n{}",
        String::from_utf8_lossy(&replay.stderr),
    );

    let lockfile = read_project_lockfile(&project, "playground/minify");
    assert!(
        lockfile.packages.iter().any(|package| {
            package.name == "@test/minify"
                && package.source.as_deref() == Some("directory+./dir/module")
        }),
        "the local alias must not replace the package's canonical identity or source: {:?}",
        lockfile
            .packages
            .iter()
            .map(|package| (&package.name, &package.version, &package.source))
            .collect::<Vec<_>>(),
    );
}

#[test]
fn recursive_install_links_a_file_workspace_member_under_its_alias() {
    let project = TempProject::empty(
        r#"{
  "name": "recursive-transitive-file-alias",
  "private": true,
  "workspaces": ["packages/**"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": { "host": "file:./host" }
}"#,
    );
    project.write_file(
        "packages/app/host/package.json",
        r#"{
  "name": "host",
  "version": "1.0.0",
  "dependencies": { "leaf-alias": "file:../leaf" }
}"#,
    );
    project.write_file(
        "packages/app/leaf/package.json",
        r#"{ "name": "@test/leaf", "version": "1.0.0" }"#,
    );

    let install = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install");
    assert!(
        install.status.success(),
        "recursive local-source install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    // host and leaf are workspace members (`packages/**`), so the `file:`
    // paths to them link their directories, and host's own install links
    // leaf under the alias host requires it by.
    let link_target = |link: &str| {
        std::fs::canonicalize(project.path().join(link))
            .unwrap_or_else(|error| panic!("resolve {link}: {error}"))
    };
    assert_eq!(
        link_target("packages/app/node_modules/host"),
        link_target("packages/app/host")
    );
    assert_eq!(
        link_target("packages/app/host/node_modules/leaf-alias"),
        link_target("packages/app/leaf")
    );
    let lockfile = read_project_lockfile(&project, "packages/app");
    assert!(
        lockfile
            .packages
            .iter()
            .all(|package| package.name != "host"),
        "a linked member has no package row: {:?}",
        lockfile.packages
    );
}

#[tokio::test]
async fn recursive_workspace_root_dependency_satisfies_member_transitive_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-provider",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "peer-provider": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('peer-provider/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-provider",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-consumer",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install");
    assert!(
        install.status.success(),
        "recursive install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let member_lockfile = read_project_lockfile(&project, "app");
    let consumer = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "peer-consumer")
        .expect("member lockfile should contain peer-consumer");
    assert_eq!(
        consumer.peer_edges,
        [lpm_common::PeerEdge::registry(
            "peer-provider",
            "peer-provider",
            "1.0.0",
        )],
        "the workspace root dependency must be recorded as the member consumer's peer context",
    );
    assert_eq!(consumer.peer_targets.len(), 1);

    let runtime = std::process::Command::new("node")
        .current_dir(project.path().join("app"))
        .arg("-e")
        .arg("process.stdout.write(require('peer-consumer'))")
        .output()
        .expect("run member peer consumer");
    assert!(
        runtime.status.success(),
        "member consumer should resolve the workspace root peer\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&runtime.stdout), "1.0.0");
}

#[tokio::test]
async fn recursive_omit_optional_does_not_expose_root_optional_peer_provider_to_members() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "optional-peer-provider", "version": "1.0.0" }),
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "optional-peer-provider": "^1.0.0" }
        }),
        serde_json::json!({ "name": "sibling-required", "version": "1.0.0" }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-optional-peer-provider",
  "private": true,
  "workspaces": ["app", "sibling"],
  "optionalDependencies": { "optional-peer-provider": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-optional-peer-consumer",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "sibling/package.json",
        r#"{
  "name": "workspace-member-required-sibling",
  "private": true,
  "dependencies": { "sibling-required": "1.0.0" }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--omit=optional",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive omit-optional install");
    assert!(
        install.status.success(),
        "recursive omit-optional install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let member_lockfile = read_project_lockfile(&project, "app");
    let consumer = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "peer-consumer")
        .expect("member lockfile should contain peer-consumer");
    assert!(
        consumer.peer_edges.is_empty() && consumer.peer_targets.is_empty(),
        "an omitted optional root must not satisfy a member peer: {:?}",
        consumer.peer_edges,
    );
    assert!(
        member_lockfile
            .packages
            .iter()
            .all(|package| package.name != "optional-peer-provider"),
        "the omitted provider must not be imported into the member graph",
    );
    let sibling_lockfile = read_project_lockfile(&project, "sibling");
    assert!(
        sibling_lockfile
            .packages
            .iter()
            .any(|package| package.name == "sibling-required"),
        "independent sibling dependencies must remain installed",
    );
    assert!(
        !project
            .path()
            .join("node_modules/optional-peer-provider")
            .exists(),
        "the optional root provider must remain omitted from disk",
    );
}

#[tokio::test]
async fn recursive_workspace_root_local_dependency_satisfies_member_transitive_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "provider-child",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "workspace-provider": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('workspace-provider/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-local-peer-provider",
  "private": true,
  "workspaces": ["app", "packages/*"],
  "dependencies": { "workspace-provider": "workspace:*" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-local-peer-consumer",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "packages/workspace-provider/package.json",
        r#"{
  "name": "workspace-provider",
  "version": "1.0.0",
  "dependencies": { "provider-child": "1.0.0" }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install");
    assert!(
        install.status.success(),
        "recursive install should rebase the root's workspace peer provider\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let member_lockfile = read_project_lockfile(&project, "app");
    let provider = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "workspace-provider")
        .expect("member lockfile should contain the root workspace peer provider");
    assert_eq!(
        provider.source.as_deref(),
        Some("directory+../packages/workspace-provider"),
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path().join("app"))
        .arg("-e")
        .arg("process.stdout.write(require('peer-consumer'))")
        .output()
        .expect("run member peer consumer");
    assert!(
        runtime.status.success(),
        "member consumer should resolve the root workspace peer\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&runtime.stdout), "1.0.0");

    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen recursive replay");
    assert!(
        replay.status.success(),
        "frozen replay should reconstruct the root workspace provider fingerprint\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
}

#[tokio::test]
async fn a_root_workspace_members_own_dependencies_provide_no_peers_to_other_members() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "provider-child",
            "version": "1.0.0"
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "provider-child": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('provider-child/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-local-peer-provider-closure",
  "private": true,
  "workspaces": ["app", "packages/*"],
  "dependencies": { "workspace-provider": "workspace:*" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-local-peer-consumer-closure",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": {
    "autoInstallPeers": false,
    "strictPeerDependencies": true
  }
}"#,
    );
    project.write_file(
        "packages/workspace-provider/package.json",
        r#"{
  "name": "workspace-provider",
  "version": "1.0.0",
  "dependencies": { "provider-child": "1.0.0" }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install");
    // The root links workspace-provider to its directory, where its own
    // install keeps provider-child: the root itself provides no
    // provider-child for app's peer-consumer.
    assert!(
        !install.status.success(),
        "strict peers report the peer no project provides\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );
    assert!(
        String::from_utf8_lossy(&install.stderr).contains(
            "peer-consumer@1.0.0 requires peer provider-child (^1.0.0), but it is not installed"
        ),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
}

#[tokio::test]
async fn recursive_workspace_root_peer_context_replays_frozen_and_offline() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "peer-provider", "version": "1.0.0" }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "peer-provider": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('peer-provider/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-replay",
  "private": true,
  "workspaces": ["app", "empty"],
  "dependencies": { "peer-provider": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-replay",
  "private": true,
  "dependencies": {
    "local-helper": "file:./local-helper",
    "peer-consumer": "1.0.0"
  },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/local-helper/package.json",
        r#"{
  "name": "local-helper",
  "version": "1.0.0"
}"#,
    );
    project.write_file(
        "empty/package.json",
        r#"{
  "name": "workspace-member-without-root-peer-context",
  "private": true
}"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        first.status.success(),
        "initial recursive install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove root materialization");
    std::fs::remove_dir_all(project.path().join("app/node_modules"))
        .expect("remove member materialization");

    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen offline recursive replay");
    assert!(
        replay.status.success(),
        "frozen offline recursive replay should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );

    let runtime = std::process::Command::new("node")
        .current_dir(project.path().join("app"))
        .arg("-e")
        .arg("process.stdout.write(require('peer-consumer'))")
        .output()
        .expect("run replayed member peer consumer");
    assert!(
        runtime.status.success(),
        "replayed member consumer should resolve the root peer\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&runtime.stdout),
        String::from_utf8_lossy(&runtime.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&runtime.stdout), "1.0.0");
}

#[tokio::test]
async fn recursive_workspace_root_provider_change_invalidates_member_peer_context() {
    let mock = MockRegistry::start().await;
    let provider_v1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "peer-provider", "version": "1.0.0" }),
        &[],
    );
    let provider_v2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "peer-provider", "version": "2.0.0" }),
        &[],
    );
    let provider_v1_integrity = compute_integrity(&provider_v1);
    let provider_v2_integrity = compute_integrity(&provider_v2);
    mock.with_package_metadata_and_tarballs(
        "peer-provider",
        serde_json::json!({
            "name": "peer-provider",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "peer-provider",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": mock.tarball_url("peer-provider", "1.0.0"),
                        "integrity": provider_v1_integrity
                    }
                },
                "2.0.0": {
                    "name": "peer-provider",
                    "version": "2.0.0",
                    "dist": {
                        "tarball": mock.tarball_url("peer-provider", "2.0.0"),
                        "integrity": provider_v2_integrity
                    }
                }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "2025-01-02T00:00:00.000Z"
            }
        }),
        &[("1.0.0", provider_v1), ("2.0.0", provider_v2)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "peer-provider": ">=1.0.0 <3.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('peer-provider/package.json').version;\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-change",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-change",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    let first = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        first.status.success(),
        "initial recursive install should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    project.write_file(
        "package.json",
        r#"{
  "name": "workspace-root-peer-change",
  "description": "provider changed",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "2.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    let second = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install after root provider change");
    assert!(
        second.status.success(),
        "recursive install should reconcile the changed root provider\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    let root_lockfile = read_project_lockfile(&project, "");
    assert!(
        root_lockfile
            .packages
            .iter()
            .any(|package| package.name == "peer-provider" && package.version == "2.0.0"),
        "root lockfile should select the changed provider: {:#?}",
        root_lockfile
            .packages
            .iter()
            .filter(|package| package.name == "peer-provider")
            .map(|package| package.version.as_str())
            .collect::<Vec<_>>(),
    );
    let member_lockfile = read_project_lockfile(&project, "app");
    let consumer = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "peer-consumer")
        .expect("member lockfile should contain peer-consumer");
    assert_eq!(
        consumer.peer_edges,
        [lpm_common::PeerEdge::registry(
            "peer-provider",
            "peer-provider",
            "2.0.0",
        )]
    );
    assert_eq!(consumer.peer_targets.len(), 1);
}

#[tokio::test]
async fn recursive_workspace_root_provider_outside_peer_range_remains_strict_error() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "peer-provider", "version": "2.0.0" }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "peer-provider": "^1.0.0" }
        }),
        &[],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-out-of-range",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "2.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-out-of-range",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false, "strictPeerDependencies": true }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn strict recursive install");
    assert!(
        !install.status.success(),
        "an out-of-range root provider must not satisfy the member peer"
    );
    assert!(
        String::from_utf8_lossy(&install.stderr).contains("strict-peer-dependencies failed"),
        "strict peer failure should remain visible:\n{}",
        String::from_utf8_lossy(&install.stderr),
    );
}

#[tokio::test]
async fn recursive_workspace_root_provider_closure_preserves_root_override_context() {
    let mock = MockRegistry::start().await;
    let child_v1 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "provider-child", "version": "1.0.0" }),
        &[],
    );
    let child_v2 = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "provider-child", "version": "2.0.0" }),
        &[],
    );
    let child_v1_integrity = compute_integrity(&child_v1);
    let child_v2_integrity = compute_integrity(&child_v2);
    mock.with_package_metadata_and_tarballs(
        "provider-child",
        serde_json::json!({
            "name": "provider-child",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "provider-child",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": mock.tarball_url("provider-child", "1.0.0"),
                        "integrity": child_v1_integrity
                    }
                },
                "2.0.0": {
                    "name": "provider-child",
                    "version": "2.0.0",
                    "dist": {
                        "tarball": mock.tarball_url("provider-child", "2.0.0"),
                        "integrity": child_v2_integrity
                    }
                }
            },
            "time": {
                "1.0.0": "2025-01-01T00:00:00.000Z",
                "2.0.0": "2025-01-02T00:00:00.000Z"
            }
        }),
        &[("1.0.0", child_v1), ("2.0.0", child_v2)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-provider",
            "version": "1.0.0",
            "dependencies": { "provider-child": "*" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "peer-provider": "^1.0.0" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-override",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "1.0.0" },
  "lpm": {
    "autoInstallPeers": false,
    "overrides": { "provider-child": "1.0.0" }
  }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-override",
  "private": true,
  "dependencies": { "peer-consumer": "1.0.0" },
  "lpm": {
    "autoInstallPeers": false,
    "overrides": { "provider-child": "2.0.0" }
  }
}"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install with importer-specific overrides");
    assert!(
        install.status.success(),
        "recursive install should preserve the root provider closure\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let member_lockfile = read_project_lockfile(&project, "app");
    let provider = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "peer-provider")
        .expect("member lockfile should contain the root peer provider");
    assert_eq!(provider.dependencies, vec!["provider-child@1.0.0"]);
    assert!(
        member_lockfile
            .packages
            .iter()
            .any(|package| { package.name == "provider-child" && package.version == "1.0.0" }),
        "member graph should import the child selected under the root override",
    );
}

#[tokio::test]
async fn recursive_workspace_root_provider_closure_preserves_registry_route_context() {
    let root_registry = MockRegistry::start().await;
    let member_registry = MockRegistry::start().await;
    root_registry
        .with_manifest_package(
            serde_json::json!({ "name": "peer-provider", "version": "1.0.0" }),
            &[],
        )
        .await;
    member_registry
        .with_manifest_package(
            serde_json::json!({
                "name": "@member/peer-consumer",
                "version": "1.0.0",
                "peerDependencies": { "peer-provider": "^1.0.0" }
            }),
            &[],
        )
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-root-peer-route",
  "private": true,
  "workspaces": ["app"],
  "dependencies": { "peer-provider": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );
    project.write_file(
        ".npmrc",
        &format!(
            "registry={}\n@member:registry={}\n",
            root_registry.url(),
            member_registry.url()
        ),
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "workspace-member-peer-route",
  "private": true,
  "dependencies": { "@member/peer-consumer": "1.0.0" },
  "lpm": { "autoInstallPeers": false }
}"#,
    );

    let install = lpm_with_registry(&project, &root_registry.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive install with package-specific routes");
    assert!(
        install.status.success(),
        "recursive install should preserve workspace registry routes\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let member_lockfile = read_project_lockfile(&project, "app");
    let provider = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "peer-provider")
        .expect("member lockfile should contain the root peer provider");
    let consumer = member_lockfile
        .packages
        .iter()
        .find(|package| package.name == "@member/peer-consumer")
        .expect("member lockfile should contain its direct consumer");
    assert_eq!(
        provider.source.as_deref(),
        Some(format!("registry+{}", root_registry.url()).as_str()),
    );
    assert_eq!(
        consumer.source.as_deref(),
        Some(format!("registry+{}", member_registry.url()).as_str()),
    );
}

#[tokio::test]
async fn recursive_frozen_replay_ignores_registry_roots_injected_by_workspace_source_expansion() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "external-dependency", "version": "1.0.0" }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "workspace-source-expansion-root",
  "private": true,
  "workspaces": ["app", "packages/*"],
  "dependencies": { "workspace-host": "workspace:*" }
}"#,
    );
    project.write_file(
        "app/package.json",
        r#"{
  "name": "app",
  "version": "1.0.0",
  "dependencies": {
    "external-dependency": "1.0.0",
    "workspace-host": "workspace:*",
    "workspace-plugin": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/workspace-host/package.json",
        r#"{ "name": "workspace-host", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/workspace-plugin/package.json",
        r#"{
  "name": "workspace-plugin",
  "version": "1.0.0",
  "peerDependencies": { "workspace-host": "^1.0.0" }
}"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn initial recursive install");
    assert!(
        first.status.success(),
        "initial recursive install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    for node_modules in [
        project.path().join("node_modules"),
        project.path().join("app/node_modules"),
        project.path().join("packages/workspace-host/node_modules"),
        project
            .path()
            .join("packages/workspace-plugin/node_modules"),
    ] {
        if node_modules.exists() {
            std::fs::remove_dir_all(node_modules).expect("remove installed workspace layout");
        }
    }

    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen recursive replay");
    assert!(
        replay.status.success(),
        "frozen replay treated an expanded workspace peer as a registry root:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr),
    );
}

/// Install-hash must fold member manifests into its freshness key. A
/// workspace member's `package.json` edit that introduces a `workspace:`
/// ref must invalidate the cached hash, so the second install puts the
/// member's own install back, which links the new sibling. Pre-fix the
/// member manifests were invisible to the install-hash and the second
/// install hit "up to date (0ms)".
#[test]
fn install_hash_invalidates_on_workspace_member_manifest_change() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-hash-freshness",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{ "name": "bar", "version": "1.0.0" }"#,
    );

    // First install — only foo is linked (bar isn't yet a `workspace:` ref
    // of any linked member).
    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (first)");
    assert!(
        out1.status.success(),
        "first install failed:\n{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_root_symlink_exists(&project, "foo");
    assert_root_symlink_missing(&project, "bar");

    // Edit foo's manifest to add `bar: workspace:*` and a command, which
    // the root's own install shims through its link to foo.
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "bin": { "foo-cli": "cli.js" },
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/cli.js",
        "#!/usr/bin/env node\nconsole.log('foo');\n",
    );

    // Second install must NOT take the root's up-to-date fast-exit: the
    // member-manifest hash fold invalidates it, so the root relinks foo's
    // command, and foo's own install links bar.
    let out2 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (second)");
    assert!(
        out2.status.success(),
        "second install failed:\n{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_root_symlink_exists(&project, "foo");
    let command = if cfg!(windows) {
        "foo-cli.cmd"
    } else {
        "foo-cli"
    };
    assert!(
        project
            .path()
            .join("node_modules/.bin")
            .join(command)
            .symlink_metadata()
            .is_ok(),
        "the root's install ran again and shimmed foo's new command"
    );
    assert_member_link_resolves_to(
        &project,
        "packages/foo",
        "bar",
        &project.path().join("packages/bar"),
    );
}

#[test]
fn workspace_repeat_install_reports_the_recursive_target_count() {
    let project = workspace_repeat_project();

    let first = lpm(&project)
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (first)");
    assert!(
        first.status.success(),
        "first install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    let second = lpm(&project)
        .arg("install")
        .output()
        .expect("spawn lpm install (second)");
    assert!(
        second.status.success(),
        "second install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert!(
        combined.contains("Installed 2 workspace packages"),
        "unchanged workspace repeat install should retain recursive orchestration; got:\n{combined}"
    );
}

#[test]
fn workspace_repeat_install_json_keeps_the_recursive_workspace_envelope() {
    let project = workspace_repeat_project();

    let first = lpm(&project)
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (first)");
    assert!(
        first.status.success(),
        "first install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    let second = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("spawn lpm install --json (second)");
    assert!(
        second.status.success(),
        "second install --json failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&second.stdout).expect("install --json must emit JSON");
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["recursive"], true);
    assert_eq!(envelope["summary"]["total"], 2);
    assert_eq!(
        envelope["targets"].as_array().map(std::vec::Vec::len),
        Some(2),
        "workspace --json repeat install must report each recursive target; got:\n{envelope}"
    );
}

#[test]
fn recursive_install_timing_distinguishes_command_work_from_target_observations() {
    let project = workspace_repeat_project();
    // The root links the member; the member's own install brings one
    // store-backed package for the counts to observe.
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0", "dependencies": { "vendored": "file:./vendored" } }"#,
    );
    project.write_file(
        "packages/foo/vendored/package.json",
        r#"{ "name": "vendored", "version": "1.0.0" }"#,
    );

    let output = lpm(&project)
        .env("LPM_TIMING_DETAIL", "trace")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn recursive lpm install with timing");
    assert!(
        output.status.success(),
        "recursive timing install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("recursive install timing must emit JSON");
    assert_eq!(envelope["timing"]["scope"], "recursive_command");
    assert_eq!(envelope["timing"]["work_is_cumulative"], true);
    assert_eq!(
        envelope["timing"]["phase_aggregation"],
        "sum_of_target_wall_clock"
    );
    assert_eq!(envelope["counts"]["scope"], "recursive_command");
    assert_eq!(
        envelope["counts"]["aggregation"],
        "sum_of_target_observations"
    );
    assert_eq!(
        envelope["counts"]["store_reuse_may_include_same_command_population"],
        true
    );
    assert!(
        envelope["timing"]["process"]["registry"].is_object(),
        "recursive process-wide registry metrics must be reported once at the command root: \
         {envelope:#}"
    );

    let targets = envelope["targets"]
        .as_array()
        .expect("recursive envelope must contain targets");
    assert!(
        !targets.is_empty(),
        "recursive envelope must report targets"
    );
    for target in targets {
        assert_eq!(target["counts"]["scope"], "target");
        assert_eq!(target["timing"]["scope"], "target");
        assert_eq!(target["timing"]["work_is_cumulative"], false);
        assert_eq!(target["timing"]["phase_aggregation"], "target_wall_clock");
        assert!(
            target["timing"]["waterfall"]["materialization_wait_ms"].is_number(),
            "target timing must separate serialized materialization waiting from command work: \
             {target:#}"
        );
        assert!(
            target["timing"]["waterfall"]["commit_wait_ms"].is_number(),
            "target timing must separate importer commit waiting from post-resolve work: \
             {target:#}"
        );
        assert_eq!(
            target["timing"]["process_global_metrics"]["reported_at"],
            "timing.process"
        );
        assert!(
            target["timing"]["detail"].get("metadata").is_none(),
            "process-global metadata must not be repeated as target-local data: {target:#}"
        );
    }

    assert_eq!(
        envelope["timing"]["work"]["resolver_substage_sums"]["aggregation"],
        "sum_of_resolver_pass_work"
    );

    let contract = serde_json::json!({
        "timing": {
            "scope": envelope["timing"]["scope"],
            "work_is_cumulative": envelope["timing"]["work_is_cumulative"],
            "phase_aggregation": envelope["timing"]["phase_aggregation"],
            "work": envelope["timing"]["work"],
            "wait": envelope["timing"]["wait"],
            "process_scope": envelope["timing"]["process"]["scope"],
        },
        "counts": envelope["counts"],
        "target": {
            "counts": targets[0]["counts"],
            "timing_scope": targets[0]["timing"]["scope"],
            "work_is_cumulative": targets[0]["timing"]["work_is_cumulative"],
            "phase_aggregation": targets[0]["timing"]["phase_aggregation"],
            "waterfall": {
                "materialization_wait_ms":
                    targets[0]["timing"]["waterfall"]["materialization_wait_ms"],
                "commit_wait_ms": targets[0]["timing"]["waterfall"]["commit_wait_ms"],
                "post_resolve_work_ms":
                    targets[0]["timing"]["waterfall"]["post_resolve_work_ms"],
                "pre_fetch_ms": targets[0]["timing"]["waterfall"]["pre_fetch_ms"],
            },
            "process_global_metrics": targets[0]["timing"]["process_global_metrics"],
        },
    });
    insta::assert_json_snapshot!("recursive_install_timing_semantics", contract, {
        ".timing.work.target_resolve_sum_ms" => "[DURATION]",
        ".timing.work.target_post_resolve_sum_ms" => "[DURATION]",
        ".timing.work.target_fetch_sum_ms" => "[DURATION]",
        ".timing.work.target_link_sum_ms" => "[DURATION]",
        ".timing.work.resolver_substage_sums.tree_policy_ms" => "[DURATION]",
        ".timing.work.resolver_substage_sums.policy_hydration_ms" => "[DURATION]",
        ".timing.work.resolver_substage_sums.manifest_wait_ms" => "[DURATION]",
        ".timing.work.resolver_substage_sums.edge_expansion_ms" => "[DURATION]",
        ".timing.work.resolver_substage_sums.graph_finalization_ms" => "[DURATION]",
        ".timing.wait.target_materialization_sum_ms" => "[DURATION]",
        ".timing.wait.target_commit_sum_ms" => "[DURATION]",
        ".target.waterfall.materialization_wait_ms" => "[DURATION]",
        ".target.waterfall.commit_wait_ms" => "[DURATION]",
        ".target.waterfall.post_resolve_work_ms" => "[DURATION]",
        ".target.waterfall.pre_fetch_ms" => "[DURATION]",
    });
}

#[tokio::test]
async fn recursive_install_does_not_commit_any_importer_when_preparation_fails() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-atomic-prepare-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a-valid/package.json",
        r#"{
  "name": "a-valid",
  "version": "1.0.0",
  "dependencies": { "valid-dependency": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/z-failing/package.json",
        r#"{
  "name": "z-failing",
  "version": "1.0.0",
  "dependencies": { "missing-tarball": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/z-failing/.lpm/wrappers/stale@1.0.0/ghost",
        "existing project state",
    );
    project.write_file(
        "packages/a-valid/node_modules/.lpm/legacy@1.0.0/node_modules/legacy/package.json",
        r#"{"name":"legacy","version":"1.0.0"}"#,
    );
    project.write_file("packages/a-valid/.gitignore", "existing-ignore\n");

    let mock = MockRegistry::start().await;
    let valid_tarball = make_tarball("valid-dependency", "1.0.0");
    mock.with_package("valid-dependency", "1.0.0", &valid_tarball)
        .await;
    mock.with_full_package_metadata(
        "missing-tarball",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), None)],
    )
    .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn recursive install with one failing importer");

    assert!(
        !output.status.success(),
        "recursive install must fail when one importer cannot prepare\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    for importer in ["packages/z-failing", ""] {
        let importer_dir = project.path().join(importer);
        assert!(
            !importer_dir.join("node_modules").exists(),
            "preparation failure must not commit node_modules for {}",
            importer_dir.display()
        );
        assert!(
            !importer_dir.join("lpm.lock").exists() && !importer_dir.join("lpm.lockb").exists(),
            "preparation failure must not commit lockfiles for {}",
            importer_dir.display()
        );
    }
    let valid_importer = project.path().join("packages/a-valid");
    assert!(
        !valid_importer
            .join("node_modules/valid-dependency")
            .exists(),
        "preparation failure must not link the prepared dependency"
    );
    assert!(
        !valid_importer.join("lpm.lock").exists() && !valid_importer.join("lpm.lockb").exists(),
        "preparation failure must not commit the valid importer's lockfiles"
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join("packages/z-failing/.lpm/wrappers/stale@1.0.0/ghost")
        )
        .expect("preparation failure must preserve existing project state"),
        "existing project state"
    );
    assert!(
        valid_importer
            .join("node_modules/.lpm/legacy@1.0.0/node_modules/legacy/package.json")
            .exists(),
        "preparation failure must preserve the existing linker layout"
    );
    assert_eq!(
        std::fs::read_to_string(valid_importer.join(".gitignore"))
            .expect("preparation failure must preserve the existing gitignore"),
        "existing-ignore\n"
    );
}

#[tokio::test]
async fn recursive_install_rolls_back_non_union_importer_when_later_importer_fails() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-non-union-rollback-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "valid-dependency": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/union-participant/package.json",
        r#"{
  "name": "union-participant",
  "version": "1.0.0",
  "dependencies": { "valid-dependency": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/a-stateful/package.json",
        r#"{
  "name": "a-stateful",
  "version": "1.0.0"
}"#,
    );
    project.write_file(
        "packages/a-stateful/.lpm/install-hash",
        "original-install-hash",
    );
    project.write_file(
        "packages/z-failing/package.json",
        r#"{
  "name": "z-failing",
  "version": "1.0.0",
  "dependencies": {
    "a-stateful": "workspace:*",
    "missing-local": "file:./missing.tgz"
  }
}"#,
    );

    let mock = MockRegistry::start().await;
    let valid_tarball = make_tarball("valid-dependency", "1.0.0");
    mock.with_package("valid-dependency", "1.0.0", &valid_tarball)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn recursive install with a later non-union failure");

    assert!(
        !output.status.success(),
        "recursive install must fail for the missing local tarball\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("packages/a-stateful/.lpm/install-hash"))
            .expect("read restored install hash"),
        "original-install-hash",
        "a successful non-union importer must roll back when a later importer fails"
    );
}

#[tokio::test]
async fn recursive_resolve_ahead_matches_sequential_lockfile_bytes() {
    fn workspace_fixture() -> TempProject {
        let project = TempProject::empty(
            r#"{
  "name": "recursive-determinism-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "shared-dependency": "^1.0.0" }
}"#,
        );
        project.write_file(
            "packages/a/package.json",
            r#"{
  "name": "importer-a",
  "version": "1.0.0",
  "dependencies": {
    "peer-host": "1.0.0",
    "react": "18.3.1",
    "shared-dependency": "^1.0.0"
  }
}"#,
        );
        project.write_file(
            "packages/b/package.json",
            r#"{
  "name": "importer-b",
  "version": "1.0.0",
  "dependencies": { "shared-dependency": "^1.0.0" }
}"#,
        );
        project
    }

    fn lockfile_bytes(project: &TempProject) -> Vec<Vec<u8>> {
        vec![std::fs::read(project.path().join("lpm.lock")).expect("read workspace lockfile")]
    }

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-host",
            "version": "1.0.0",
            "peerDependencies": { "react": "^18.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "react", "version": "18.3.1" }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "shared-dependency", "version": "1.0.0" }),
        &[],
    )
    .await;

    let sequential = workspace_fixture();
    let sequential_output = lpm_with_registry(&sequential, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_WORKSPACE_CONCURRENCY", "1")
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run sequential recursive install");
    assert!(
        sequential_output.status.success(),
        "sequential recursive install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&sequential_output.stdout),
        String::from_utf8_lossy(&sequential_output.stderr)
    );
    let resolve_ahead = workspace_fixture();
    let resolve_ahead_output = lpm_with_registry(&resolve_ahead, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args([
            "install",
            "--json",
            "--timing",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run resolve-ahead recursive install");
    assert!(
        resolve_ahead_output.status.success(),
        "resolve-ahead recursive install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&resolve_ahead_output.stdout),
        String::from_utf8_lossy(&resolve_ahead_output.stderr)
    );
    let resolve_ahead_report: serde_json::Value =
        serde_json::from_slice(&resolve_ahead_output.stdout)
            .expect("resolve-ahead install must emit JSON");
    assert_eq!(resolve_ahead_report["success"], true);
    assert_eq!(
        lockfile_bytes(&resolve_ahead),
        lockfile_bytes(&sequential),
        "resolve-ahead importer lockfiles must be byte-identical to sequential resolution"
    );
}

#[tokio::test]
async fn recursive_fresh_resolution_matches_metadata_cache_warm_resolution() {
    fn workspace_fixture() -> TempProject {
        let project = TempProject::empty(
            r#"{
  "name": "recursive-overlapping-range-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "importer-a": "workspace:*",
    "range-parent": "*",
    "shared-dependency": "1.0.0"
  }
}"#,
        );
        project.write_file(
            "packages/a/package.json",
            r#"{
  "name": "importer-a",
  "version": "1.0.0",
  "dependencies": { "shared-dependency": "*" }
}"#,
        );
        std::fs::create_dir_all(project.home().join(".lpm"))
            .expect("create isolated LPM config directory");
        std::fs::write(
            project.home().join(".lpm/config.toml"),
            "minimum-release-age-secs = 86400\nrelease-age-policy = \"strict\"\n",
        )
        .expect("write strict release-age fixture config");
        project
    }

    fn lockfile_bytes(project: &TempProject) -> Vec<Vec<u8>> {
        vec![std::fs::read(project.path().join("lpm.lock")).expect("read workspace lockfile")]
    }

    let mock = MockRegistry::start().await;
    let version_1_0_0 = make_tarball("shared-dependency", "1.0.0");
    let version_1_1_0 = make_tarball("shared-dependency", "1.1.0");
    mock.with_manifest_package(
        serde_json::json!({
            "name": "range-parent",
            "version": "1.0.0",
            "dependencies": { "shared-dependency": "*" }
        }),
        &[],
    )
    .await;
    let shared_metadata = serde_json::json!({
        "name": "shared-dependency",
        "modified": "2099-01-01T00:00:00.000Z",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "shared-dependency",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("shared-dependency", "1.0.0"),
                    "integrity": compute_integrity(&version_1_0_0),
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": "shared-dependency",
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url("shared-dependency", "1.1.0"),
                    "integrity": compute_integrity(&version_1_1_0),
                },
                "dependencies": {}
            }
        }
    });
    let shared_release_times = serde_json::json!({
        "name": "shared-dependency",
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2025-02-01T00:00:00.000Z"
        }
    });
    Mock::given(method("GET"))
        .and(path("/shared-dependency"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(shared_metadata))
        .expect(1)
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/shared-dependency"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(shared_release_times))
        .expect(1..)
        .mount(mock.server())
        .await;
    for (version, tarball) in [("1.0.0", &version_1_0_0), ("1.1.0", &version_1_1_0)] {
        mock.register_tarball_bytes("shared-dependency", version, tarball);
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(
                "shared-dependency",
                version,
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball.clone())
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }

    let project = workspace_fixture();
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let cold_output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_WORKSPACE_CONCURRENCY", "1")
        .args([
            "--json",
            "install",
            "--timing",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run cold recursive install");
    assert!(
        cold_output.status.success(),
        "cold recursive install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cold_output.stdout),
        String::from_utf8_lossy(&cold_output.stderr)
    );

    let cold_locks = lockfile_bytes(&project);
    let cold_root_lock =
        std::fs::read_to_string(project.path().join("lpm.lock")).expect("read cold root lockfile");
    assert!(
        cold_root_lock.contains("version = \"1.0.0\""),
        "the root's explicit constraint selects its own shared dependency"
    );
    let cold_member_lock = read_project_lockfile(&project, "packages/a")
        .to_toml()
        .expect("serialize cold member projection");
    assert!(
        cold_member_lock.contains("version = \"1.1.0\""),
        "the broad member fixture must select the newest shared dependency"
    );

    for relative in [
        "lpm.lock",
        "packages/a/lpm.lock",
        "node_modules",
        "packages/a/node_modules",
    ] {
        let target = project.path().join(relative);
        if target.is_dir() {
            std::fs::remove_dir_all(&target)
                .unwrap_or_else(|error| panic!("remove {}: {error}", target.display()));
        } else if target.exists() {
            std::fs::remove_file(&target)
                .unwrap_or_else(|error| panic!("remove {}: {error}", target.display()));
        }
    }

    let warm_output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .env("LPM_WORKSPACE_CONCURRENCY", "1")
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run metadata-cache-warm recursive install");
    assert!(
        warm_output.status.success(),
        "metadata-cache-warm recursive install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm_output.stdout),
        String::from_utf8_lossy(&warm_output.stderr)
    );

    assert_eq!(
        lockfile_bytes(&project),
        cold_locks,
        "metadata cache warmth must not change the resolved graph or lockfile bytes"
    );
}

#[tokio::test]
async fn legacy_metadata_cache_schema_cannot_change_install_lockfile() {
    use sha2::{Digest as _, Sha256};

    fn project_fixture() -> TempProject {
        TempProject::empty(
            r#"{
  "name": "legacy-metadata-cache-schema",
  "version": "1.0.0",
  "dependencies": { "metadata-schema-package": "1.0.0" }
}"#,
        )
    }

    // The planted entry uses the proxy route's cache key.
    fn install(project: &TempProject, registry_url: &str) -> std::process::Output {
        lpm_with_registry(project, registry_url)
            .env("LPM_NPM_ROUTE", "proxy")
            .args([
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("run metadata-schema install")
    }

    let mock = MockRegistry::start().await;
    let registry_url = mock.url();
    let package_name = "metadata-schema-package";
    let version = "1.0.0";
    let etag = "\"metadata-schema-v1\"";
    let unpacked_size = 4096;
    let tarball = make_tarball(package_name, version);
    let integrity = compute_integrity(&tarball);
    let current_metadata = serde_json::json!({
        "name": package_name,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "name": package_name,
                "version": version,
                "dist": {
                    "tarball": mock.tarball_url(package_name, version),
                    "integrity": integrity,
                    "unpackedSize": unpacked_size
                },
                "dependencies": {}
            }
        },
        "time": { version: "2025-01-01T00:00:00.000Z" }
    });
    let mut legacy_metadata = current_metadata.clone();
    legacy_metadata["versions"][version]["dist"]
        .as_object_mut()
        .expect("legacy dist metadata must be an object")
        .remove("unpackedSize");

    mock.with_batch_metadata(Vec::new()).await;
    let current_metadata_for_response = current_metadata.clone();
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package_name}")))
        .respond_with(move |request: &wiremock::Request| {
            if request.headers.get("if-none-match").is_some() {
                return ResponseTemplate::new(304);
            }
            ResponseTemplate::new(200)
                .set_body_json(&current_metadata_for_response)
                .append_header("etag", etag)
                .append_header("cache-control", "max-age=300")
        })
        .expect(2)
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(package_name, version)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .expect(2)
        .mount(mock.server())
        .await;

    let clean = project_fixture();
    let legacy = project_fixture();
    let cache_key = format!(
        "npm-worker:{}:{registry_url}:anon:{package_name}",
        registry_url.len()
    );
    let mut cache_path_hash = Sha256::new();
    cache_path_hash.update(cache_key.as_bytes());
    let cache_filename = hex::encode(cache_path_hash.finalize());
    let cache_dir = legacy.cache_dir().join("metadata");
    std::fs::create_dir_all(&cache_dir).expect("create legacy metadata cache directory");
    let cache_path = cache_dir.join(&cache_filename[..16]);
    let mut cache_entry = format!("LPM-MD-V3\n{etag}\n").into_bytes();
    cache_entry.extend(
        rmp_serde::to_vec_named(&legacy_metadata).expect("serialize legacy metadata payload"),
    );
    std::fs::write(&cache_path, cache_entry).expect("write legacy metadata cache entry");
    std::fs::File::options()
        .write(true)
        .open(&cache_path)
        .expect("open legacy metadata cache entry")
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(600)),
        )
        .expect("expire legacy metadata cache entry");

    let clean_output = install(&clean, &registry_url);
    assert!(
        clean_output.status.success(),
        "clean-cache install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&clean_output.stdout),
        String::from_utf8_lossy(&clean_output.stderr)
    );
    let legacy_output = install(&legacy, &registry_url);
    assert!(
        legacy_output.status.success(),
        "legacy-cache install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&legacy_output.stdout),
        String::from_utf8_lossy(&legacy_output.stderr)
    );

    let clean_lockfile =
        std::fs::read(clean.path().join("lpm.lock")).expect("read clean-cache install lockfile");
    let legacy_lockfile =
        std::fs::read(legacy.path().join("lpm.lock")).expect("read legacy-cache install lockfile");
    assert_eq!(
        legacy_lockfile, clean_lockfile,
        "schema-old metadata cache state must not change lockfile bytes"
    );
    let parsed = lpm_lockfile::Lockfile::read_for_project(legacy.path())
        .expect("read legacy-cache lockfile")
        .lockfile;
    assert_eq!(
        parsed.packages[0]
            .unpacked_size
            .map(std::num::NonZeroU64::get),
        Some(unpacked_size)
    );
}

#[tokio::test]
async fn forced_resolution_preserves_prior_unpacked_size_for_same_registry_artifact() {
    for route in ["direct", "proxy"] {
        assert_forced_resolution_preserves_prior_unpacked_size(route).await;
    }
}

async fn assert_forced_resolution_preserves_prior_unpacked_size(route: &str) {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let mock = MockRegistry::start().await;
    let package_name = "stable-unpacked-size";
    let version = "1.0.0";
    let unpacked_size = 8192;
    let tarball = make_tarball(package_name, version);
    let integrity = compute_integrity(&tarball);
    let metadata_with_size = serde_json::json!({
        "name": package_name,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "name": package_name,
                "version": version,
                "dist": {
                    "tarball": mock.tarball_url(package_name, version),
                    "integrity": integrity,
                    "unpackedSize": unpacked_size
                },
                "dependencies": {}
            }
        },
        "time": { version: "2025-01-01T00:00:00.000Z" }
    });
    let mut metadata_without_size = metadata_with_size.clone();
    metadata_without_size["versions"][version]["dist"]
        .as_object_mut()
        .expect("dist metadata must be an object")
        .remove("unpackedSize");

    mock.with_batch_metadata(Vec::new()).await;
    let response_index = Arc::new(AtomicUsize::new(0));
    let response_index_for_request = Arc::clone(&response_index);
    Mock::given(method("GET"))
        .and(path(match route {
            "proxy" => format!("/api/registry/{package_name}"),
            _ => format!("/{package_name}"),
        }))
        .respond_with(move |_request: &wiremock::Request| {
            let body = if response_index_for_request.fetch_add(1, Ordering::SeqCst) == 0 {
                &metadata_with_size
            } else {
                &metadata_without_size
            };
            ResponseTemplate::new(200)
                .set_body_json(body)
                .append_header("cache-control", "no-store")
        })
        .expect(2)
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(package_name, version)))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "stable-unpacked-size-project",
  "version": "1.0.0",
  "dependencies": { "stable-unpacked-size": "1.0.0" }
}"#,
    );
    let first = lpm_with_registry(&project, &mock.url())
        .env("LPM_NPM_ROUTE", route)
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run initial unpacked-size install");
    assert!(
        first.status.success(),
        "initial unpacked-size install failed on the {route} route\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );

    let second = lpm_with_registry(&project, &mock.url())
        .env("LPM_NPM_ROUTE", route)
        .args([
            "install",
            "--force",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run forced unpacked-size install");
    assert!(
        second.status.success(),
        "forced unpacked-size install failed on the {route} route\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );

    let lockfile = lpm_lockfile::Lockfile::read_for_project(project.path())
        .expect("read forced-resolution lockfile")
        .lockfile;
    let package = lockfile
        .packages
        .iter()
        .find(|package| package.name == package_name)
        .expect("stable artifact must be present in the lockfile");
    assert_eq!(
        package.unpacked_size.map(std::num::NonZeroU64::get),
        Some(unpacked_size),
        "{route} route",
    );
}

/// `lpm install --offline` puts back the root's member links and the
/// members' own installs, which link the members they depend on.
#[test]
fn offline_install_relinks_members_and_their_own_workspace_dependencies() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-offline-bfs",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{ "name": "bar", "version": "1.2.3" }"#,
    );

    let out_online = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (online)");
    assert!(
        out_online.status.success(),
        "online install failed:\n{}",
        String::from_utf8_lossy(&out_online.stderr)
    );
    let bar_dir = project.path().join("packages/bar");
    assert_root_symlink_exists(&project, "foo");
    assert_member_link_resolves_to(&project, "packages/foo", "bar", &bar_dir);

    // Wipe both; offline install must rebuild both links.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/foo/node_modules")).unwrap();
    let out_offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --offline");
    assert!(
        out_offline.status.success(),
        "offline install failed:\n{}",
        String::from_utf8_lossy(&out_offline.stderr)
    );
    assert_root_symlink_exists(&project, "foo");
    assert_member_link_resolves_to(&project, "packages/foo", "bar", &bar_dir);
    assert_root_symlink_missing(&project, "bar");
}

/// `lpm install --offline` must accept a `file:` dep against a workspace
/// member without bailing on "—offline requires a lockfile". Pre-fix
/// the F9 dedupe lived in the online-only pre_resolve, so the offline
/// fast-path saw foo as a missing root dep against the lockfile.
#[test]
fn offline_install_handles_f9_deduped_workspace_member() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-offline-f9",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );

    let out_online = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (online)");
    assert!(
        out_online.status.success(),
        "online install failed:\n{}",
        String::from_utf8_lossy(&out_online.stderr)
    );
    assert_root_symlink_exists(&project, "foo");

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let out_offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --offline");
    assert!(
        out_offline.status.success(),
        "offline install failed (F9 pre-pass should route foo to workspace_member_deps):\n\
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_offline.stdout),
        String::from_utf8_lossy(&out_offline.stderr)
    );
    let stderr = String::from_utf8_lossy(&out_offline.stderr);
    assert!(
        !stderr.contains("--offline requires a lockfile")
            && !stderr.contains("could not load the lockfile"),
        "offline install must not bail with the lockfile error:\n{stderr}"
    );
    assert_root_symlink_exists(&project, "foo");
}

/// Mixed project with one `file:` dep and one registry dep must
/// install offline after a successful online run — the lockfile
/// fast-path must accept the `directory+` source entry under
/// `accept_unsafe_sources = true` rather than bailing on it.
#[tokio::test]
async fn offline_install_mixed_registry_and_file_dep_uses_lockfile_fast_path() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-number", "1.0.0");
    mock.with_package("is-number", "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "is-number",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "is-number",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/is-number/-/is-number-1.0.0.tgz", mock.url()),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "offline-mixed",
  "dependencies": { "foo": "file:./packages/foo", "is-number": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );

    // Online install populates lockfile + per-project store.
    lpm_with_registry(&project, &mock.url())
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();
    assert_root_symlink_exists(&project, "foo");
    assert_root_symlink_exists(&project, "is-number");

    // Wipe node_modules; offline install must rebuild from lockfile + store.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let out_offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --offline");
    assert!(
        out_offline.status.success(),
        "offline install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_offline.stdout),
        String::from_utf8_lossy(&out_offline.stderr)
    );
    let stderr = String::from_utf8_lossy(&out_offline.stderr);
    assert!(
        !stderr.contains("--offline requires a lockfile"),
        "offline install must accept the directory+ lockfile entry:\n{stderr}"
    );
    assert_root_symlink_exists(&project, "foo");
    assert_root_symlink_exists(&project, "is-number");
}

#[test]
fn local_source_manifest_drift_re_resolves_online_and_fails_offline_and_frozen() {
    let project = TempProject::empty(
        r#"{
  "name": "local-source-drift",
  "dependencies": { "local": "file:./packages/local" }
}"#,
    );
    project.write_file(
        "packages/local/package.json",
        r#"{ "name": "local", "version": "1.0.0" }"#,
    );

    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove installed layout before replay");
    let initial_lockfile = project.read_file("lpm.lock");
    assert!(initial_lockfile.contains("manifest-fingerprint"));
    assert!(
        !project.file_exists("lpm.lockb"),
        "fingerprinted local sources must remove the lossy binary sidecar",
    );

    project.write_file(
        "packages/local/package.json",
        r#"{
          "name": "local",
          "version": "1.0.0",
          "dependencies": { "nested": "file:../nested" }
        }"#,
    );
    project.write_file(
        "packages/nested/package.json",
        r#"{ "name": "nested", "version": "1.0.0" }"#,
    );

    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run offline install after local-source drift");
    assert!(!offline.status.success());
    assert!(
        String::from_utf8_lossy(&offline.stderr).contains("Run `lpm install` online"),
        "offline drift error must instruct an online reconciliation:\n{}",
        String::from_utf8_lossy(&offline.stderr),
    );

    let frozen = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run frozen install after local-source drift");
    assert!(!frozen.status.success());
    assert!(
        String::from_utf8_lossy(&frozen.stderr).contains("run `lpm install` locally"),
        "frozen drift error must instruct a mutable local install:\n{}",
        String::from_utf8_lossy(&frozen.stderr),
    );

    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();
    let updated_lockfile = project.read_file("lpm.lock");
    assert_ne!(updated_lockfile, initial_lockfile);
    assert!(updated_lockfile.contains("name = \"nested\""));

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_root_symlink_exists(&project, "local");
}

#[test]
fn formatting_only_local_manifest_edit_preserves_lockfile_bytes() {
    let project = TempProject::empty(
        r#"{
  "name": "local-source-formatting",
  "dependencies": { "local": "link:./packages/local" }
}"#,
    );
    project.write_file(
        "packages/local/package.json",
        r#"{"name":"local","version":"1.0.0","dependencies":{}}"#,
    );

    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();
    let before = project.read_file("lpm.lock");

    project.write_file(
        "packages/local/package.json",
        "\u{feff}{\n  \"dependencies\": {},\n  \"version\": \"1.0.0\",\n  \"name\": \"local\"\n}\n",
    );
    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();

    assert_eq!(project.read_file("lpm.lock"), before);
}

#[test]
fn frozen_replay_rejects_local_manifest_mutation_before_materialization() {
    let project = TempProject::empty(
        r#"{
  "name": "local-source-materialization-race",
  "dependencies": { "local": "file:./packages/local" }
}"#,
    );
    project.write_file(
        "packages/local/package.json",
        r#"{ "name": "local", "version": "1.0.0" }"#,
    );
    lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove installed layout before replay");

    let marker = project.path().join("before-local-materialization");
    let resume = marker.with_extension("resume");
    let mut command = lpm_spawnable(&project);
    command
        .env("LPM_TEST_PAUSE_BEFORE_LOCAL_MATERIALIZATION", &marker)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ]);
    let mut child = command.spawn().expect("spawn paused frozen install");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for the pre-materialization marker",
        );
        assert!(
            child.try_wait().expect("inspect paused install").is_none(),
            "install exited before reaching the pre-materialization gate",
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    project.write_file(
        "packages/local/package.json",
        r#"{
          "name": "local",
          "version": "1.0.0",
          "dependencies": { "unexpected": "1.0.0" }
        }"#,
    );
    std::fs::write(&resume, b"resume").expect("release paused install");
    let output = child.wait_with_output().expect("wait for frozen install");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("changed before materialization"),
        "frozen install must reject bytes that differ from the validated manifest:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Both online and offline arms link the alias the root declares, and bar's
/// own install links foo under its canonical name, though the root
/// already links foo's folder under the alias.
#[test]
fn store_v1_rollback_links_an_aliased_member_and_a_members_own_dependency() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-alias-transitive",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "bar": "workspace:*", "aliasfoo": "file:./packages/foo" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{
  "name": "bar",
  "version": "1.0.0",
  "dependencies": { "foo": "workspace:*" }
}"#,
    );

    let out = lpm_v1_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (online)");
    assert!(
        out.status.success(),
        "install failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let foo_dir = project.path().join("packages/foo");
    assert_root_symlink_exists(&project, "bar");
    assert_root_symlink_exists(&project, "aliasfoo");
    assert_root_symlink_missing(&project, "foo");
    assert_member_link_resolves_to(&project, "packages/bar", "foo", &foo_dir);

    // Offline rebuild must produce the same set.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/bar/node_modules")).unwrap();
    let out_offline = lpm_v1_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --offline");
    assert!(
        out_offline.status.success(),
        "offline install failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_offline.stdout),
        String::from_utf8_lossy(&out_offline.stderr)
    );
    assert_root_symlink_exists(&project, "bar");
    assert_root_symlink_exists(&project, "aliasfoo");
    assert_root_symlink_missing(&project, "foo");
    assert_member_link_resolves_to(&project, "packages/bar", "foo", &foo_dir);
}

/// A workspace member referencing a non-existent member via
/// `workspace:*` must error with an actionable diagnostic — not silently
/// continue. Pins the fail-closed contract for ghost transitives.
#[test]
fn install_workspace_ghost_transitive_fails_closed_with_actionable_error() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-ghost-transitive",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "ghost": "workspace:*" }
}"#,
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "install must fail on ghost workspace transitive; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ghost")
            && stderr.contains("workspace:*")
            && stderr.contains("not a workspace member")
            && stderr.contains("Available members:"),
        "ghost workspace transitive should fail closed with an actionable error:\n{stderr}"
    );
}

/// Offline arm must enforce the same ghost-transitive rejection. After
/// a successful workspace install, editing a member's manifest to
/// introduce an invalid `workspace:*` ref must fail the next
/// `--offline` install — not silently link from stale data.
#[test]
fn offline_install_workspace_ghost_transitive_after_manifest_edit_fails_closed() {
    let project = TempProject::empty(
        r#"{
  "name": "ws-offline-ghost",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );

    let out_online = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(WORKSPACE_INSTALL_FLAGS)
        .output()
        .expect("spawn lpm install (online)");
    assert!(
        out_online.status.success(),
        "online install failed:\n{}",
        String::from_utf8_lossy(&out_online.stderr)
    );

    // Introduce a ghost transitive via manifest edit, then run offline.
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "ghost": "workspace:*" }
}"#,
    );
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    let out_offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --offline");
    assert!(
        !out_offline.status.success(),
        "offline install unexpectedly succeeded with ghost transitive:\n\
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_offline.stdout),
        String::from_utf8_lossy(&out_offline.stderr)
    );

    let stderr = String::from_utf8_lossy(&out_offline.stderr);
    assert!(
        stderr.contains("ghost")
            && stderr.contains("workspace:*")
            && stderr.contains("not a workspace member")
            && stderr.contains("Available members:"),
        "offline ghost workspace transitive should fail closed with an actionable error:\n{stderr}"
    );
}

// ─── strict-ssl=false install-start security warning ───
//
// `strict-ssl=false` in `.npmrc` is advisory (it does NOT block install)
// but the warning is a SECURITY signal that must reach CI / agent logs
// regardless of output mode. Three properties pinned: (1) install
// completes, (2) stderr carries the loud warning with source citation,
// (3) the warning fires under `--json` mode too — pre-fix it was
// silenced for the exact automation users most likely to need it.
//
// Subprocess tests because unit tests can't observe fd 1 vs fd 2
// separation — the contract under test is "warning on stderr, JSON on
// stdout, neither leaks into the other."

/// M7: a project-local `.npmrc` with `strict-ssl=false` must be
/// REFUSED (not honored) and the refusal must be surfaced with a
/// `<dir>/.npmrc:1` source citation. Pre-fix the setting was honored
/// silently — a hostile commit could disable TLS verification for
/// every teammate. Now the operator's user-level `~/.npmrc` is the
/// only place that may opt-in.
#[test]
fn install_strict_ssl_false_in_project_npmrc_is_refused_with_source_citation() {
    let project =
        TempProject::empty(r#"{"name":"strict-ssl-warn","version":"1.0.0","dependencies":{}}"#);
    project.write_file(".npmrc", "strict-ssl=false\n");
    let npmrc_abs = project.path().join(".npmrc");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        out.status.success(),
        "install with empty deps must succeed even when the project-local strict-ssl override is refused; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refused"),
        "stderr must contain the refusal marker; got:\n{stderr}"
    );
    let cite = format!("{}:1", npmrc_abs.display());
    assert!(
        stderr.contains(&cite),
        "stderr must cite the contributing source:line ({cite}); got:\n{stderr}"
    );
}

/// Same refusal + citation must fire under `--json`. JSON goes to
/// stdout; the warning is on stderr — no conflict.
#[test]
fn install_strict_ssl_false_refusal_visible_in_json_mode() {
    let project = TempProject::empty(
        r#"{"name":"strict-ssl-warn-json","version":"1.0.0","dependencies":{}}"#,
    );
    project.write_file(".npmrc", "strict-ssl=false\n");
    let npmrc_abs = project.path().join(".npmrc");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install", "--json"])
        .output()
        .expect("spawn lpm install --json");
    assert!(
        out.status.success(),
        "install --json with empty deps must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Stdout: valid JSON envelope, no warning text leaked.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("stdout must be valid JSON in --json mode: {e}\nstdout:\n{stdout}")
    });
    assert_eq!(parsed["success"], serde_json::json!(true));

    // Stderr: refusal + source citation.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refused"),
        "stderr must contain refusal warning even under --json; got:\n{stderr}"
    );
    let cite = format!("{}:1", npmrc_abs.display());
    assert!(
        stderr.contains(&cite),
        "stderr must cite source:line ({cite}) even under --json; got:\n{stderr}"
    );
}

/// Negative case: a `.npmrc` without `strict-ssl=false` must NOT emit
/// the warning. Guards against a future change that fires on `None` /
/// `Some(true)` by accident.
#[test]
fn install_no_strict_ssl_setting_emits_no_warning() {
    let project =
        TempProject::empty(r#"{"name":"strict-ssl-clean","version":"1.0.0","dependencies":{}}"#);
    project.write_file(".npmrc", "registry=https://example.com/\n");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["install"])
        .output()
        .expect("spawn lpm install");
    assert!(
        out.status.success(),
        "install must succeed with a bland .npmrc; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("TLS certificate verification is DISABLED"),
        "stderr must NOT contain the strict-ssl warning when the setting isn't \
         flipped; got:\n{stderr}"
    );
}

// ─── release-age cooldown gate ─────────────────────
//
// The install-time cooldown gate blocks recently-published packages.
// Behaviors pinned here: CLI overrides, per-install bypasses, global
// config, package.json config, exact package excludes, range fallback,
// transitive fallback, and the invariant that exact version pins do not
// bypass the cooldown.

const RELEASE_AGE_PKG: &str = "@lpm.dev/acme.widget";
const RELEASE_AGE_VERSION: &str = "1.0.0";
const RELEASE_AGE_RANGE_PKG: &str = "release-age-range-pkg";
const RELEASE_AGE_ROLLED_BACK_LATEST_PKG: &str = "release-age-rolled-back-latest-pkg";
const RELEASE_AGE_PARENT_PKG: &str = "release-age-parent-pkg";
const RELEASE_AGE_CHILD_PKG: &str = "release-age-child-pkg";
const RELEASE_AGE_ALIAS_LOCAL_PKG: &str = "release-age-alias-local";
const RELEASE_AGE_ALIAS_TARGET_PKG: &str = "release-age-alias-target";
const TRUST_DOWNGRADE_PKG: &str = "trust-drop-pkg";

/// ISO-8601 UTC timestamp `n_secs` ago. The cooldown parser accepts
/// `2025-01-01T00:00:00.000Z`-style strings.
fn iso8601_n_secs_ago(n_secs: i64) -> String {
    let dt = lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::seconds(n_secs);
    dt.to_rfc3339_milliseconds()
}

/// Mount `@lpm.dev/acme.widget@1.0.0` with the supplied `published_at`
/// timestamp. Wires single-package metadata + batch-metadata + tarball.
async fn mount_release_age_pkg(mock: &MockRegistry, published_at: &str) {
    let tarball = make_tarball(RELEASE_AGE_PKG, RELEASE_AGE_VERSION);
    mock.with_package_published_at(RELEASE_AGE_PKG, RELEASE_AGE_VERSION, &tarball, published_at)
        .await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": RELEASE_AGE_PKG,
        "dist-tags": { "latest": RELEASE_AGE_VERSION },
        "versions": {
            RELEASE_AGE_VERSION: {
                "name": RELEASE_AGE_PKG,
                "version": RELEASE_AGE_VERSION,
                "dist": {
                    "tarball": format!(
                        "{}/tarballs/{RELEASE_AGE_PKG}/-/{RELEASE_AGE_PKG}-{RELEASE_AGE_VERSION}.tgz",
                        mock.url()
                    ),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { RELEASE_AGE_VERSION: published_at }
    })])
    .await;
}

async fn mount_release_age_pkg_without_publish_time(mock: &MockRegistry) {
    let tarball = make_tarball(RELEASE_AGE_PKG, RELEASE_AGE_VERSION);
    let metadata = serde_json::json!({
        "name": RELEASE_AGE_PKG,
        "dist-tags": { "latest": RELEASE_AGE_VERSION },
        "modified": iso8601_n_secs_ago(3_600),
        "versions": {
            RELEASE_AGE_VERSION: {
                "name": RELEASE_AGE_PKG,
                "version": RELEASE_AGE_VERSION,
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_PKG, RELEASE_AGE_VERSION),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        RELEASE_AGE_PKG,
        metadata,
        &[(RELEASE_AGE_VERSION, tarball)],
    )
    .await;
}

#[tokio::test]
async fn install_default_accepts_newly_published_package_without_approval() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, None);
    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(60)).await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists(&format!("node_modules/{RELEASE_AGE_PKG}/package.json")));
}

fn release_age_lpm_config_with_policy(
    manifest_min_release_age: Option<u64>,
    excludes: &[&str],
    policy: Option<&str>,
) -> Option<serde_json::Value> {
    let mut lpm = serde_json::Map::new();
    if let Some(secs) = manifest_min_release_age {
        lpm.insert(
            "minimumReleaseAge".to_string(),
            serde_json::Value::Number(secs.into()),
        );
    }
    if !excludes.is_empty() {
        lpm.insert(
            "minimumReleaseAgeExclude".to_string(),
            serde_json::json!(excludes),
        );
    }
    if let Some(policy) = policy {
        lpm.insert(
            "minimumReleaseAgePolicy".to_string(),
            serde_json::Value::String(policy.to_string()),
        );
    }
    (!lpm.is_empty()).then_some(serde_json::Value::Object(lpm))
}

/// Write the consumer's `package.json` for the release-age tests.
/// `manifest_min_release_age` injects `lpm.minimumReleaseAge = <secs>`.
fn write_release_age_manifest_with_deps(
    project: &TempProject,
    dependencies: serde_json::Value,
    manifest_min_release_age: Option<u64>,
    excludes: &[&str],
) {
    write_release_age_manifest_with_deps_and_policy(
        project,
        dependencies,
        manifest_min_release_age,
        excludes,
        None,
    );
}

fn write_release_age_manifest_with_deps_and_policy(
    project: &TempProject,
    dependencies: serde_json::Value,
    manifest_min_release_age: Option<u64>,
    excludes: &[&str],
    policy: Option<&str>,
) {
    let mut manifest = serde_json::json!({
        "name": "release-age-test",
        "version": "1.0.0",
        "dependencies": dependencies
    });
    if let Some(lpm) =
        release_age_lpm_config_with_policy(manifest_min_release_age, excludes, policy)
    {
        manifest["lpm"] = lpm;
    }
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );
}

fn write_release_age_manifest(project: &TempProject, manifest_min_release_age: Option<u64>) {
    write_release_age_manifest_with_deps(
        project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        manifest_min_release_age,
        &[],
    );
}

/// Write `<HOME>/.lpm/config.toml` with `minimum-release-age-secs = N`.
fn write_release_age_global_config(project: &TempProject, secs: u64) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        format!("minimum-release-age-secs = {secs}\n"),
    )
    .unwrap();
}

fn write_npm_firewall_global_config(project: &TempProject, mode: &str) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        format!("[firewall]\nmode = \"{mode}\"\n"),
    )
    .unwrap();
}

fn rewrite_lockfile_registry_sources_to_public_npm(project: &TempProject) {
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&lockfile_path).unwrap();
    for package in &mut lockfile.packages {
        if package
            .source
            .as_deref()
            .is_some_and(|source| source.starts_with("registry+"))
        {
            package.source = Some(format!("registry+{}", lpm_common::NPM_REGISTRY_URL));
        }
    }
    lockfile.write_to_file(&lockfile_path).unwrap();
    let _ = std::fs::remove_file(lockfile_path.with_extension("lockb"));
}

async fn warm_public_npm_lockfile_project_for_offline_firewall(mode: &str) -> TempProject {
    let mock = MockRegistry::start().await;
    mount_ms_2_1_3(&mock).await;

    let project = TempProject::empty(
        r#"{
        "name": "offline-firewall",
        "version": "1.0.0",
        "dependencies": {
            "ms": "^2.1.3"
        }
    }"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    assertions::assert_lockfile_exists(project.path());
    rewrite_lockfile_registry_sources_to_public_npm(&project);
    write_npm_firewall_global_config(&project, mode);

    let node_modules = project.path().join("node_modules");
    if node_modules.exists() {
        std::fs::remove_dir_all(node_modules).unwrap();
    }

    project
}

fn assert_cooldown_blocked(out: &std::process::Output) {
    assert!(
        !out.status.success(),
        "install must fail with a cooldown block; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("blocked by minimumReleaseAge")
            || combined.contains("published too recently"),
        "output must name the cooldown block; got:\n{combined}"
    );
}

fn assert_cooldown_not_blocked(out: &std::process::Output) {
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("blocked by minimumReleaseAge")
            && !combined.contains("published too recently"),
        "cooldown must not fire but the block message appeared; got:\n{combined}"
    );
}

fn write_signatures_global_config(project: &TempProject, enabled: bool) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        format!("signatures = {enabled}\n"),
    )
    .unwrap();
}

fn write_trust_policy_global_config(project: &TempProject, policy: &str) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        format!("trust-policy = \"{policy}\"\n"),
    )
    .unwrap();
}

async fn mount_release_age_range_pkg(mock: &MockRegistry) {
    let v1_0_0 = make_tarball(RELEASE_AGE_RANGE_PKG, "1.0.0");
    let v1_1_0 = make_tarball(RELEASE_AGE_RANGE_PKG, "1.1.0");
    let metadata = serde_json::json!({
        "name": RELEASE_AGE_RANGE_PKG,
        "dist-tags": { "latest": "1.1.0" },
        "modified": iso8601_n_secs_ago(60),
        "versions": {
            "1.0.0": {
                "name": RELEASE_AGE_RANGE_PKG,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_RANGE_PKG, "1.0.0"),
                    "integrity": compute_integrity(&v1_0_0),
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": RELEASE_AGE_RANGE_PKG,
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_RANGE_PKG, "1.1.0"),
                    "integrity": compute_integrity(&v1_1_0),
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
        RELEASE_AGE_RANGE_PKG,
        metadata,
        &[("1.0.0", v1_0_0), ("1.1.0", v1_1_0)],
    )
    .await;
}

async fn mount_release_age_rolled_back_latest_pkg(mock: &MockRegistry) {
    let v3_0_0 = make_tarball(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "3.0.0");
    let v3_1_0 = make_tarball(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "3.1.0");
    let v4_0_0 = make_tarball(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "4.0.0");
    let metadata = serde_json::json!({
        "name": RELEASE_AGE_ROLLED_BACK_LATEST_PKG,
        "dist-tags": { "latest": "3.1.0" },
        "modified": iso8601_n_secs_ago(60),
        "versions": {
            "3.0.0": {
                "name": RELEASE_AGE_ROLLED_BACK_LATEST_PKG,
                "version": "3.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "3.0.0"),
                    "integrity": compute_integrity(&v3_0_0),
                },
                "dependencies": {}
            },
            "3.1.0": {
                "name": RELEASE_AGE_ROLLED_BACK_LATEST_PKG,
                "version": "3.1.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "3.1.0"),
                    "integrity": compute_integrity(&v3_1_0),
                },
                "dependencies": {}
            },
            "4.0.0": {
                "name": RELEASE_AGE_ROLLED_BACK_LATEST_PKG,
                "version": "4.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_ROLLED_BACK_LATEST_PKG, "4.0.0"),
                    "integrity": compute_integrity(&v4_0_0),
                },
                "dependencies": {}
            }
        },
        "time": {
            "3.0.0": iso8601_n_secs_ago(3 * 86_400),
            "3.1.0": iso8601_n_secs_ago(3_600),
            "4.0.0": iso8601_n_secs_ago(270 * 86_400)
        }
    });
    mock.with_package_metadata_and_tarballs(
        RELEASE_AGE_ROLLED_BACK_LATEST_PKG,
        metadata,
        &[("3.0.0", v3_0_0), ("3.1.0", v3_1_0), ("4.0.0", v4_0_0)],
    )
    .await;
}

async fn mount_release_age_transitive_fallback_pkgs(mock: &MockRegistry) {
    let parent_1_0_0 = make_tarball(RELEASE_AGE_PARENT_PKG, "1.0.0");
    let parent_1_1_0 = make_tarball(RELEASE_AGE_PARENT_PKG, "1.1.0");
    let child_1_0_0 = make_tarball(RELEASE_AGE_CHILD_PKG, "1.0.0");
    let child_2_0_0 = make_tarball(RELEASE_AGE_CHILD_PKG, "2.0.0");

    let parent_metadata = serde_json::json!({
        "name": RELEASE_AGE_PARENT_PKG,
        "dist-tags": { "latest": "1.1.0" },
        "modified": iso8601_n_secs_ago(2 * 86_400),
        "versions": {
            "1.0.0": {
                "name": RELEASE_AGE_PARENT_PKG,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_PARENT_PKG, "1.0.0"),
                    "integrity": compute_integrity(&parent_1_0_0),
                },
                "dependencies": { RELEASE_AGE_CHILD_PKG: "^1.0.0" }
            },
            "1.1.0": {
                "name": RELEASE_AGE_PARENT_PKG,
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_PARENT_PKG, "1.1.0"),
                    "integrity": compute_integrity(&parent_1_1_0),
                },
                "dependencies": { RELEASE_AGE_CHILD_PKG: "^2.0.0" }
            }
        },
        "time": {
            "1.0.0": iso8601_n_secs_ago(3 * 86_400),
            "1.1.0": iso8601_n_secs_ago(2 * 86_400)
        }
    });
    let child_metadata = serde_json::json!({
        "name": RELEASE_AGE_CHILD_PKG,
        "dist-tags": { "latest": "2.0.0" },
        "modified": iso8601_n_secs_ago(3_600),
        "versions": {
            "1.0.0": {
                "name": RELEASE_AGE_CHILD_PKG,
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_CHILD_PKG, "1.0.0"),
                    "integrity": compute_integrity(&child_1_0_0),
                },
                "dependencies": {}
            },
            "2.0.0": {
                "name": RELEASE_AGE_CHILD_PKG,
                "version": "2.0.0",
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_CHILD_PKG, "2.0.0"),
                    "integrity": compute_integrity(&child_2_0_0),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": iso8601_n_secs_ago(3 * 86_400),
            "2.0.0": iso8601_n_secs_ago(3_600)
        }
    });

    mock.with_package_metadata_and_tarballs(
        RELEASE_AGE_PARENT_PKG,
        parent_metadata.clone(),
        &[("1.0.0", parent_1_0_0), ("1.1.0", parent_1_1_0)],
    )
    .await;
    mock.with_package_metadata_and_tarballs(
        RELEASE_AGE_CHILD_PKG,
        child_metadata.clone(),
        &[("1.0.0", child_1_0_0), ("2.0.0", child_2_0_0)],
    )
    .await;
    mock.with_batch_metadata(vec![parent_metadata, child_metadata])
        .await;
}

async fn mount_release_age_alias_target_pkg(mock: &MockRegistry, published_at: &str) {
    let tarball = make_tarball(RELEASE_AGE_ALIAS_TARGET_PKG, RELEASE_AGE_VERSION);
    mock.with_package_published_at(
        RELEASE_AGE_ALIAS_TARGET_PKG,
        RELEASE_AGE_VERSION,
        &tarball,
        published_at,
    )
    .await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": RELEASE_AGE_ALIAS_TARGET_PKG,
        "dist-tags": { "latest": RELEASE_AGE_VERSION },
        "versions": {
            RELEASE_AGE_VERSION: {
                "name": RELEASE_AGE_ALIAS_TARGET_PKG,
                "version": RELEASE_AGE_VERSION,
                "dist": {
                    "tarball": mock.tarball_url(RELEASE_AGE_ALIAS_TARGET_PKG, RELEASE_AGE_VERSION),
                    "integrity": compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { RELEASE_AGE_VERSION: published_at }
    })])
    .await;
}

async fn mount_trust_downgrade_pkg(mock: &MockRegistry) {
    let v1_0_0 = make_tarball(TRUST_DOWNGRADE_PKG, "1.0.0");
    let v1_1_0 = make_tarball(TRUST_DOWNGRADE_PKG, "1.1.0");
    let metadata = serde_json::json!({
        "name": TRUST_DOWNGRADE_PKG,
        "dist-tags": { "latest": "1.1.0" },
        "modified": "2025-01-03T00:00:00.000Z",
        "versions": {
            "1.0.0": {
                "name": TRUST_DOWNGRADE_PKG,
                "version": "1.0.0",
                "_npmUser": {
                    "trustedPublisher": {
                        "issuer": "https://token.actions.githubusercontent.com",
                        "subject": "repo:example/trusted-package:ref:refs/heads/main"
                    }
                },
                "dist": {
                    "tarball": mock.tarball_url(TRUST_DOWNGRADE_PKG, "1.0.0"),
                    "integrity": compute_integrity(&v1_0_0),
                    "attestations": {
                        "url": "https://registry.npmjs.org/-/npm/v1/attestations/trust-drop-pkg@1.0.0",
                        "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                    }
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": TRUST_DOWNGRADE_PKG,
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url(TRUST_DOWNGRADE_PKG, "1.1.0"),
                    "integrity": compute_integrity(&v1_1_0)
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": "2025-01-01T00:00:00.000Z",
            "1.1.0": "2025-01-02T00:00:00.000Z"
        }
    });
    mock.with_package_metadata_and_tarballs(
        TRUST_DOWNGRADE_PKG,
        metadata,
        &[("1.0.0", v1_0_0), ("1.1.0", v1_1_0)],
    )
    .await;
}

async fn mount_unsigned_signature_pkg(mock: &MockRegistry) {
    let tarball = make_tarball("unsigned-pkg", "1.0.0");
    let metadata = mock.package_metadata("unsigned-pkg", "1.0.0", &tarball);
    mock.with_package_metadata("unsigned-pkg", "1.0.0", &tarball, metadata.clone())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;
}

async fn mount_signed_signature_pkg(mock: &MockRegistry) {
    let signer = RegistrySigningFixture::new();
    mock.with_registry_signing_keys(&signer).await;
    let tarball = make_tarball("signed-pkg", "1.0.0");
    let metadata = mock.signed_package_metadata("signed-pkg", "1.0.0", &tarball, &signer);
    mock.with_package_metadata("signed-pkg", "1.0.0", &tarball, metadata.clone())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;
}

async fn mount_malformed_signature_pkg(mock: &MockRegistry) {
    let signer = RegistrySigningFixture::new();
    mock.with_registry_signing_keys(&signer).await;
    let name = "malformed-signature-pkg";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let mut metadata = mock.package_metadata(name, version, &tarball);
    metadata["versions"][version]["dist"]["signatures"] =
        serde_json::json!([{ "keyid": "SHA256:test" }]);
    mock.with_package_metadata(name, version, &tarball, metadata.clone())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;
}

async fn mount_mismatched_signature_pkg(mock: &MockRegistry) {
    let signer = RegistrySigningFixture::new();
    mock.with_registry_signing_keys(&signer).await;
    let name = "mismatched-signature-pkg";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let integrity = compute_integrity(&tarball);
    let mut metadata = mock.package_metadata(name, version, &tarball);
    metadata["versions"][version]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("other-pkg", version, &integrity)]);
    mock.with_package_metadata(name, version, &tarball, metadata.clone())
        .await;
    mock.with_batch_metadata(vec![metadata]).await;
}

#[tokio::test]
async fn install_does_not_verify_registry_signatures_by_default() {
    let project = TempProject::empty(
        r#"{"name":"signatures-default","version":"1.0.0","dependencies":{"unsigned-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_unsigned_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "install must not require registry signatures unless enabled; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn install_config_signatures_true_blocks_unsigned_registry_package() {
    let project = TempProject::empty(
        r#"{"name":"signatures-enabled","version":"1.0.0","dependencies":{"unsigned-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_signatures_global_config(&project, true);
    mount_unsigned_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "signatures=true must block unsigned registry packages; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("unsigned-pkg@1.0.0") && combined.contains("missing dist.signatures"),
        "install failure must identify the unsigned package and reason; got:\n{combined}",
    );

    let json_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install --json");
    assert_eq!(json_out.status.code(), Some(1));
    let envelope = assertions::parse_json_output(&json_out.stdout);
    assert_eq!(envelope["error_code"], "install_policy", "{envelope}");
}

#[tokio::test]
async fn install_config_signatures_true_blocks_malformed_registry_signature() {
    let project = TempProject::empty(
        r#"{"name":"signatures-malformed","version":"1.0.0","dependencies":{"malformed-signature-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_signatures_global_config(&project, true);
    mount_malformed_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "signatures=true must block malformed registry signatures; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("malformed-signature-pkg@1.0.0") && combined.contains("without sig"),
        "install failure must identify the malformed signature payload; got:\n{combined}",
    );
}

#[tokio::test]
async fn install_config_signatures_true_blocks_mismatched_registry_signature() {
    let project = TempProject::empty(
        r#"{"name":"signatures-mismatched","version":"1.0.0","dependencies":{"mismatched-signature-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_signatures_global_config(&project, true);
    mount_mismatched_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "signatures=true must block mismatched registry signatures; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("mismatched-signature-pkg@1.0.0")
            && combined.contains("invalid registry signature"),
        "install failure must identify the mismatched signature; got:\n{combined}",
    );
}

/// A package published in 2020 and signed only by a key the registry retired
/// on 2025-01-29, served the way registry.npmjs.org serves it.
async fn mount_package_signed_by_a_retired_key(mock: &MockRegistry) {
    let signer = RegistrySigningFixture::new().expiring_at("2025-01-29T00:00:00.000Z");
    mock.with_registry_signing_keys(&signer).await;
    let name = "retired-key-pkg";
    let tarball = make_tarball(name, "1.0.0");
    let mut metadata = mock.signed_package_metadata(name, "1.0.0", &tarball, &signer);
    metadata["time"] = serde_json::json!({ "1.0.0": "2020-02-03T00:00:00.000Z" });
    mock.with_npm_documents(&metadata).await;
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(name, "1.0.0")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
        .mount(mock.server())
        .await;
}

#[tokio::test]
async fn install_config_signatures_true_verifies_a_range_dependency_signed_by_a_retired_key() {
    let project = TempProject::empty(
        r#"{"name":"signatures-retired-key","version":"1.0.0","dependencies":{"retired-key-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    write_signatures_global_config(&project, true);
    mount_package_signed_by_a_retired_key(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "a signature made before its key expired must verify; stderr:\n{stderr}",
    );
    assert!(
        stderr.contains("Registry signatures verified · 1 verified"),
        "got:\n{stderr}",
    );
}

#[tokio::test]
async fn install_config_signatures_true_accepts_signed_registry_package() {
    let project = TempProject::empty(
        r#"{"name":"signatures-enabled","version":"1.0.0","dependencies":{"signed-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_signatures_global_config(&project, true);
    mount_signed_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "signatures=true must allow packages with valid registry signatures; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Registry signatures verified · 1 verified"),
        "install should emit one slim signature summary when verification is enabled; got:\n{stderr}",
    );
}

#[tokio::test]
async fn install_config_signatures_true_persists_registry_signature_metadata_in_lockfile() {
    let project = TempProject::empty(
        r#"{"name":"signatures-lockfile","version":"1.0.0","dependencies":{"signed-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_signatures_global_config(&project, true);
    mount_signed_signature_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "signed install must succeed before checking lpm.lock; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("registry-published-at = \"2025-01-01T00:00:00.000Z\""),
        "lpm.lock must persist the publish timestamp used for registry signature verification:\n{lockfile}"
    );
    assert!(
        lockfile.contains("[[packages.registry-signatures]]"),
        "lpm.lock must persist registry signatures under the locked package:\n{lockfile}"
    );
    assert!(
        lockfile.contains("keyid = ") && lockfile.contains("sig = "),
        "lpm.lock must persist both registry signature fields:\n{lockfile}"
    );
}

#[tokio::test]
async fn install_range_selects_older_version_when_latest_is_inside_release_age_window() {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"release-age-range",
            "version":"1.0.0",
            "dependencies":{{"{RELEASE_AGE_RANGE_PKG}":"^1.0.0"}},
            "lpm":{{"minimumReleaseAge":86400}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_range_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "range install must fall back to the latest mature version; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let installed = project.read_file(&format!(
        "node_modules/{RELEASE_AGE_RANGE_PKG}/package.json"
    ));
    let manifest: serde_json::Value =
        serde_json::from_str(&installed).expect("installed package.json must parse");
    assert_eq!(manifest["version"], serde_json::json!("1.0.0"));
}

async fn assert_install_latest_fallback_never_exceeds_rolled_back_dist_tag(resolver: Option<&str>) {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"release-age-rolled-back-latest",
            "version":"1.0.0",
            "dependencies":{{"{RELEASE_AGE_ROLLED_BACK_LATEST_PKG}":"latest"}},
            "lpm":{{"minimumReleaseAge":86400}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_rolled_back_latest_pkg(&mock).await;

    let mut command = lpm_with_registry(&project, &mock.url());
    command.args(["install", "--no-security-summary", "--no-skills"]);
    if let Some(resolver) = resolver {
        command.env("LPM_RESOLVER", resolver);
    }
    let out = command.output().expect("spawn lpm install");

    assert!(
        out.status.success(),
        "latest install must fall back to a mature version at or below the dist-tag target; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let installed = project.read_file(&format!(
        "node_modules/{RELEASE_AGE_ROLLED_BACK_LATEST_PKG}/package.json"
    ));
    let manifest: serde_json::Value =
        serde_json::from_str(&installed).expect("installed package.json must parse");
    assert_eq!(manifest["version"], serde_json::json!("3.0.0"));
}

#[tokio::test]
async fn install_latest_fallback_never_exceeds_rolled_back_dist_tag() {
    assert_install_latest_fallback_never_exceeds_rolled_back_dist_tag(None).await;
}

#[tokio::test]
async fn install_pubgrub_latest_fallback_never_exceeds_rolled_back_dist_tag() {
    assert_install_latest_fallback_never_exceeds_rolled_back_dist_tag(Some("pubgrub")).await;
}

#[tokio::test]
async fn install_keeps_newer_parent_when_only_transitive_child_is_inside_release_age_window() {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"release-age-transitive-fallback",
            "version":"1.0.0",
            "dependencies":{{"{RELEASE_AGE_PARENT_PKG}":"^1.0.0"}},
            "lpm":{{"minimumReleaseAge":86400}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_transitive_fallback_pkgs(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "install must not downgrade a mature direct parent only because its transitive child is inside minimumReleaseAge; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let installed_parent = project.read_file(&format!(
        "node_modules/{RELEASE_AGE_PARENT_PKG}/package.json"
    ));
    let parent_manifest: serde_json::Value =
        serde_json::from_str(&installed_parent).expect("installed parent package.json must parse");
    assert_eq!(parent_manifest["version"], serde_json::json!("1.1.0"));
}

#[tokio::test]
async fn install_strict_release_age_selects_mature_transitive_path() {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"release-age-strict-transitive",
            "version":"1.0.0",
            "dependencies":{{"{RELEASE_AGE_PARENT_PKG}":"^1.0.0"}},
            "lpm":{{"minimumReleaseAge":86400,"minimumReleaseAgePolicy":"strict"}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_transitive_fallback_pkgs(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "strict release-age install should choose the mature parent/child path; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let installed_parent = project.read_file(&format!(
        "node_modules/{RELEASE_AGE_PARENT_PKG}/package.json"
    ));
    let parent_manifest: serde_json::Value =
        serde_json::from_str(&installed_parent).expect("installed parent package.json must parse");
    assert_eq!(parent_manifest["version"], serde_json::json!("1.0.0"));
}

#[tokio::test]
async fn install_strict_release_age_hydrates_platform_metadata_for_mature_optional_package() {
    const PARENT: &str = "strict-release-age-platform-parent";
    const PACKAGE: &str = "strict-release-age-native";
    const VERSION: &str = "1.0.0";

    let project = TempProject::empty(&format!(
        r#"{{
            "name":"strict-release-age-platform",
            "version":"1.0.0",
            "dependencies":{{"{PARENT}":"{VERSION}"}},
            "lpm":{{"minimumReleaseAge":86400,"minimumReleaseAgePolicy":"strict"}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));

    let parent_tarball = make_tarball(PARENT, VERSION);
    let package_tarball = make_tarball(PACKAGE, VERSION);
    let parent_abbreviated = serde_json::json!({
        "name": PARENT,
        "modified": "2025-01-01T00:00:00.000Z",
        "dist-tags": { "latest": VERSION },
        "versions": {
            VERSION: {
                "name": PARENT,
                "version": VERSION,
                "dist": {
                    "tarball": mock.tarball_url(PARENT, VERSION),
                    "integrity": compute_integrity(&parent_tarball),
                },
                "optionalDependencies": { PACKAGE: VERSION }
            }
        }
    });
    let abbreviated = serde_json::json!({
        "name": PACKAGE,
        "modified": "2025-01-01T00:00:00.000Z",
        "dist-tags": { "latest": VERSION },
        "versions": {
            VERSION: {
                "name": PACKAGE,
                "version": VERSION,
                "os": ["linux"],
                "cpu": ["arm64"],
                "dist": {
                    "tarball": mock.tarball_url(PACKAGE, VERSION),
                    "integrity": compute_integrity(&package_tarball),
                },
                "dependencies": {}
            }
        }
    });
    let parent_full = serde_json::json!({
        "name": PARENT,
        "time": { VERSION: "2025-01-01T00:00:00.000Z" },
        "versions": { VERSION: {} }
    });
    let package_full = serde_json::json!({
        "name": PACKAGE,
        "time": { VERSION: "2025-01-01T00:00:00.000Z" },
        "versions": {
            VERSION: {
                "os": ["linux"],
                "cpu": ["arm64"],
                "libc": ["glibc"]
            }
        }
    });
    for (name, install_metadata, full_metadata, full_request_count) in [
        (PARENT, parent_abbreviated, parent_full, 0),
        (PACKAGE, abbreviated, package_full, 1),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/vnd.npm.install-v1+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(install_metadata))
            .expect(1)
            .mount(mock.server())
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(full_metadata))
            .expect(full_request_count)
            .mount(mock.server())
            .await;
    }
    for (name, tarball) in [(PARENT, parent_tarball), (PACKAGE, package_tarball)] {
        mock.register_tarball_bytes(name, VERSION, &tarball);
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, VERSION)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING_DETAIL", "basic")
        .args([
            "--json",
            "install",
            "--timing",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run strict release-age install");
    assert!(
        output.status.success(),
        "strict release-age install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("timed platform hydration install should emit JSON");
    let platform_hydration = envelope["timing"]["detail"]["metadata"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["purpose"] == "platform_hydration")
        })
        .unwrap_or_else(|| {
            panic!("timing metadata should identify platform hydration work; got {envelope:#}")
        });
    assert_eq!(platform_hydration["request_count"], 1);
    assert_eq!(platform_hydration["unique_package_count"], 1);

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("strict release-age lockfile should parse");
    let package = lockfile
        .packages
        .iter()
        .find(|package| package.name == PACKAGE && package.version == VERSION)
        .expect("strict release-age package should be locked");
    assert_eq!(
        package.libc,
        ["glibc"],
        "platform metadata present only in npm's full manifest must survive release-age merging"
    );
}

/// Remove the resolver's derived projections and keep the documents they came
/// from: the cache every LPM upgrade leaves, since projections are versioned
/// with the CLI.
fn drop_cached_resolver_projections(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            drop_cached_resolver_projections(&path);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "projection")
        {
            std::fs::remove_file(&path).expect("remove cached resolver projection");
        }
    }
}

/// A strict release-age install that reaches a Linux native build through a
/// range caches npm's whole abbreviated packument, which has no `libc`. A
/// second install that pins the same version exactly must still record the
/// version document's `libc` and skip the build on a host with the other libc.
async fn assert_exact_pin_keeps_libc_after_the_abbreviated_packument_is_cached(
    pinned_install_uses_strict_release_age: bool,
) {
    const PARENT: &str = LIBC_PARENT;
    const NATIVE: &str = LIBC_NATIVE;
    const VERSION: &str = LIBC_VERSION;
    const STRICT_RELEASE_AGE: &str =
        r#","lpm":{"minimumReleaseAge":86400,"minimumReleaseAgePolicy":"strict"}"#;

    let manifest = |dependencies: &str, release_age: &str| {
        format!(r#"{{"name":"libc-exact-pin","version":"1.0.0",{dependencies}{release_age}}}"#)
    };
    let project = TempProject::empty(&manifest(
        &format!(r#""optionalDependencies":{{"{NATIVE}":"^1.0.0"}}"#),
        STRICT_RELEASE_AGE,
    ));
    let mock = MockRegistry::start().await;

    mount_parent_with_native_build_for_another_libc(&mock, 200).await;

    let install = || {
        lpm_with_registry(&project, &mock.url())
            .args([
                "--json",
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn lpm install")
    };
    let warm = install();
    assert!(
        warm.status.success(),
        "range install that caches the abbreviated packument failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr),
    );

    project.write_file(
        "package.json",
        &manifest(
            &format!(r#""dependencies":{{"{PARENT}":"{VERSION}"}}"#),
            if pinned_install_uses_strict_release_age {
                STRICT_RELEASE_AGE
            } else {
                ""
            },
        ),
    );
    std::fs::remove_file(project.path().join("lpm.lock")).expect("remove first lockfile");
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    drop_cached_resolver_projections(&project.cache_dir());
    let pinned = install();
    assert!(
        pinned.status.success(),
        "exact-pin install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&pinned.stdout),
        String::from_utf8_lossy(&pinned.stderr),
    );

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("exact-pin lockfile should parse");
    let native = lockfile
        .packages
        .iter()
        .find(|package| package.name == NATIVE && package.version == VERSION)
        .expect("the native build stays in the cross-platform lockfile");
    assert_eq!(
        native.libc,
        [LIBC_VALUE],
        "the lockfile must keep the version document's libc, not the abbreviated packument's gap"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&pinned.stdout).expect("install --json emits JSON");
    let installed: std::collections::HashSet<&str> = envelope["packages"]
        .as_array()
        .expect("packages must be an array")
        .iter()
        .filter_map(|package| package["name"].as_str())
        .collect();
    assert!(
        !installed.contains(NATIVE),
        "a build for another libc must not install"
    );
}

#[tokio::test]
async fn strict_release_age_exact_pin_keeps_libc_when_the_abbreviated_packument_is_already_cached()
{
    assert_exact_pin_keeps_libc_after_the_abbreviated_packument_is_cached(true).await;
}

#[tokio::test]
async fn default_exact_pin_keeps_libc_when_a_strict_install_already_cached_the_abbreviated_packument()
 {
    assert_exact_pin_keeps_libc_after_the_abbreviated_packument_is_cached(false).await;
}

fn locked_native(project: &TempProject) -> lpm_lockfile::LockedPackage {
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("lockfile parses");
    lockfile
        .packages
        .into_iter()
        .find(|package| package.name == LIBC_NATIVE)
        .expect("the native build stays locked")
}

#[tokio::test]
async fn install_recovers_libc_missing_from_a_version_13_lockfile_and_upgrades_it() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert!(project.read_file("lpm.lock").contains(&format!(
        "lockfile-version = {}",
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    )));
    assert_eq!(locked_native(&project).libc, [LIBC_VALUE]);
    assert_eq!(
        native_tarball_requests(&mock).await,
        0,
        "a build for another libc must not install"
    );
}

#[tokio::test]
async fn frozen_install_uses_recovered_libc_without_writing_the_version_13_lockfile() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let before = project.read_file("lpm.lock");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "frozen install failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        before,
        "a frozen install never writes lpm.lock"
    );
    assert_eq!(
        native_tarball_requests(&mock).await,
        0,
        "a build for another libc must not install"
    );
}

/// Remove every registry document and projection earlier runs cached under
/// `cache_dir`, keeping only the libc answers cache.
fn drop_cached_metadata_except_libc_answers(cache_dir: &std::path::Path) {
    fn find(dir: &std::path::Path) -> Option<std::path::PathBuf> {
        std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
            let path = entry.path();
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            if entry.file_name() == "libc-answers" {
                Some(path)
            } else {
                find(&path)
            }
        })
    }
    let answers = find(cache_dir);
    let kept = cache_dir.with_file_name("libc-answers-kept");
    if let Some(answers) = &answers {
        std::fs::rename(answers, &kept).expect("set the answers cache aside");
    }
    std::fs::remove_dir_all(cache_dir).expect("drop cached registry metadata");
    if let Some(answers) = &answers {
        std::fs::create_dir_all(answers.parent().expect("the answers cache has a parent"))
            .expect("recreate the answers cache's parent");
        std::fs::rename(&kept, answers).expect("restore the answers cache");
    }
}

fn frozen_install(project: &TempProject, mock: &MockRegistry) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen lpm install")
}

#[tokio::test]
async fn frozen_install_from_a_version_13_lockfile_is_up_to_date_once_its_tree_used_the_recovered_libc()
 {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let first = frozen_install(&project, &mock);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let asked_before = native_version_document_requests(&mock).await;
    assert!(asked_before > 0, "the first run asks the registry");
    drop_cached_metadata_except_libc_answers(&project.cache_dir());

    let second = frozen_install(&project, &mock);

    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(
        stderr.contains("Up to date"),
        "a tree built from the same recovered answers is current: {stderr}"
    );
    let asked_after = native_version_document_requests(&mock).await;
    if cfg!(unix) {
        assert_eq!(
            asked_after, asked_before,
            "the answer the first run cached is reused instead of asked for again"
        );
    } else {
        assert!(
            asked_after > asked_before,
            "answers persist only where the cache's owner and mode are checked"
        );
    }
    assert!(
        project
            .read_file("lpm.lock")
            .contains("lockfile-version = 13")
    );
}

/// Answers persist only where the cache's owner and mode are checked.
#[cfg(unix)]
#[tokio::test]
async fn offline_frozen_install_applies_the_libc_answers_an_online_install_cached() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let online = frozen_install(&project, &mock);
    assert!(
        online.status.success(),
        "{}",
        String::from_utf8_lossy(&online.stderr)
    );

    let offline = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--offline",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn offline frozen lpm install");

    let stderr = String::from_utf8_lossy(&offline.stderr);
    assert!(
        offline.status.success(),
        "the answers the online run cached keep the offline run from wanting the build it skipped: {stderr}"
    );
    assert!(!native_linked_beside_parent(&project));
}

#[tokio::test]
async fn frozen_install_repairs_a_tree_whose_install_state_predates_libc_answers() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(503).await;
    let unconfirmed = plain_install(&project, &mock);
    assert!(
        unconfirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&unconfirmed.stderr)
    );
    assert!(native_linked_beside_parent(&project));
    // The install state an older release wrote records no libc answers.
    let state_path = project.path().join(".lpm").join("install-hash");
    let state = std::fs::read_to_string(&state_path).expect("install state");
    let older: String = state
        .lines()
        .filter(|line| !line.starts_with("c:"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&state_path, older).expect("rewrite install state");
    mock.server().reset().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;

    let repaired = frozen_install(&project, &mock);

    let stderr = String::from_utf8_lossy(&repaired.stderr);
    assert!(repaired.status.success(), "{stderr}");
    assert!(!stderr.contains("Up to date"), "{stderr}");
    assert!(
        !native_linked_beside_parent(&project),
        "the build for another libc must leave the installed tree"
    );
}

#[tokio::test]
async fn install_keeps_version_13_when_the_registry_cannot_confirm_a_native_rows_libc() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(503).await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains(
            "Couldn't confirm the libc restriction of 1 Linux native package in lpm.lock"
        ),
        "{stderr}"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("lockfile-version = 13"),
        "an unverified native row must keep the older version so a later install retries: {lockfile}"
    );
    assert!(locked_native(&project).libc.is_empty());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkspaceRepairRun {
    Recursive,
    Frozen,
    Member,
    /// A recursive install that can't confirm libc, then one that can.
    RetryAfterUnconfirmed,
    /// `lpm install <pkg>` in a member, which opens its workspace transaction
    /// before the install runs.
    AddInMember,
    /// A recursive `--json` install, whose report must carry what the
    /// workspace pass recovered.
    RecursiveJson,
}

const LIBC_PURE_ADDITION: &str = "libc-pure-addition";

async fn assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
    run: WorkspaceRepairRun,
) {
    let frozen = run == WorkspaceRepairRun::Frozen;
    let project = TempProject::empty(
        r#"{"name":"libc-workspace-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"libc-workspace-app","version":"1.0.0","dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}"}}}}"#
        ),
    );
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    mock.with_package(
        LIBC_PURE_ADDITION,
        LIBC_VERSION,
        &make_tarball(LIBC_PURE_ADDITION, LIBC_VERSION),
    )
    .await;
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .args([
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn recursive lpm install")
    };
    let seed = install();
    assert!(
        seed.status.success(),
        "seeding recursive install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr),
    );

    let lockfile_path = project.path().join("lpm.lock");
    age_lockfile_to_version_13_without_libc(&project);
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_dir_all(project.path().join("packages/app/node_modules"));
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");

    if run == WorkspaceRepairRun::RetryAfterUnconfirmed {
        mock.server().reset().await;
        mount_parent_with_native_build_for_another_libc(&mock, 503).await;
        let unconfirmed = install();
        assert!(
            unconfirmed.status.success(),
            "{}",
            String::from_utf8_lossy(&unconfirmed.stderr)
        );
        assert!(
            project
                .read_file("lpm.lock")
                .contains("lockfile-version = 13")
        );
        mock.server().reset().await;
        mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    }
    let aged_text = project.read_file("lpm.lock");
    let repaired = if run == WorkspaceRepairRun::AddInMember {
        let mut add = lpm_with_registry(&project, &mock.url());
        add.current_dir(project.path().join("packages/app")).args([
            "install",
            &format!("{LIBC_PURE_ADDITION}@{LIBC_VERSION}"),
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ]);
        add.output().expect("spawn member lpm install <pkg>")
    } else if run == WorkspaceRepairRun::Member {
        let mut member = lpm_with_registry(&project, &mock.url());
        member
            .current_dir(project.path().join("packages/app"))
            .args([
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ]);
        member.output().expect("spawn member lpm install")
    } else if run == WorkspaceRepairRun::RetryAfterUnconfirmed {
        bare_install(&project)
    } else if run == WorkspaceRepairRun::RecursiveJson {
        lpm_with_registry(&project, &mock.url())
            .args([
                "--json",
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn recursive lpm install --json")
    } else if frozen {
        lpm_with_registry(&project, &mock.url())
            .args([
                "install",
                "--frozen-lockfile",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn frozen recursive lpm install")
    } else {
        install()
    };

    let stderr = String::from_utf8_lossy(&repaired.stderr);
    assert!(
        repaired.status.success(),
        "recursive install failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&repaired.stdout),
    );
    if run == WorkspaceRepairRun::RecursiveJson {
        let report: serde_json::Value =
            serde_json::from_slice(&repaired.stdout).expect("recursive install --json emits JSON");
        assert_eq!(
            report["lockfile_libc"],
            serde_json::json!({ "recovered": 1, "unconfirmed": 0 }),
            "{report:#}"
        );
    } else {
        assert!(
            stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
            "{stderr}"
        );
    }
    if frozen {
        assert_eq!(
            project.read_file("lpm.lock"),
            aged_text,
            "a frozen install never writes lpm.lock"
        );
        let again = lpm_with_registry(&project, &mock.url())
            .args([
                "--json",
                "install",
                "--frozen-lockfile",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn second frozen recursive lpm install");
        assert!(
            again.status.success(),
            "{}",
            String::from_utf8_lossy(&again.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&again.stdout).expect("recursive install --json emits JSON");
        let member = report["targets"]
            .as_array()
            .expect("targets are listed")
            .iter()
            .find(|target| target["name"] == "libc-workspace-app")
            .expect("the member is a target");
        assert_eq!(
            member["up_to_date"], true,
            "a member tree built from the same recovered answers is current: {report:#}"
        );
    } else {
        let written =
            lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("repaired union parses");
        // An add resolves the member's rows again, recording which of their
        // dependency edges are optional; a replay can't.
        let expected_version = if run == WorkspaceRepairRun::AddInMember {
            lpm_lockfile::LOCKFILE_VERSION
        } else {
            lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC
        };
        assert_eq!(written.metadata.lockfile_version, expected_version);
        assert_eq!(locked_workspace_native(&project).libc, [LIBC_VALUE]);
    }
    // An earlier unconfirmed run fetched the build into the shared store,
    // which installs never prune, so the retry checks the installed tree.
    if run == WorkspaceRepairRun::RetryAfterUnconfirmed {
        assert!(
            !native_linked_beside_parent_in(&project.path().join("packages/app/node_modules")),
            "the build for another libc must leave the installed tree"
        );
    } else {
        assert_eq!(
            native_tarball_requests(&mock).await,
            0,
            "a build for another libc must not install"
        );
    }
}

#[tokio::test]
async fn recursive_install_recovers_libc_missing_from_a_version_13_workspace_lockfile() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::Recursive,
    )
    .await;
}

#[tokio::test]
async fn frozen_recursive_install_uses_recovered_libc_without_writing_the_workspace_lockfile() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::Frozen,
    )
    .await;
}

#[tokio::test]
async fn recursive_install_retries_libc_verification_after_an_install_that_could_not_confirm_it() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::RetryAfterUnconfirmed,
    )
    .await;
}

#[tokio::test]
async fn recursive_install_json_reports_the_libc_rows_its_workspace_pass_recovered() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::RecursiveJson,
    )
    .await;
}

#[tokio::test]
async fn member_add_recovers_libc_before_its_workspace_transaction_loads_the_lockfile() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::AddInMember,
    )
    .await;
}

#[tokio::test]
async fn member_install_recovers_libc_missing_from_a_legacy_member_lockfile() {
    let project =
        TempProject::empty(r#"{"name":"libc-legacy-root","version":"1.0.0","private":true}"#);
    let app = project.path().join("packages/app");
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"libc-legacy-app","version":"1.0.0","dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}"}}}}"#
        ),
    );
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    let member_install = || {
        let mut command = lpm_with_registry(&project, &mock.url());
        command.current_dir(&app).args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ]);
        command.output().expect("spawn member lpm install")
    };
    // Before the root declares a workspace, the app installs on its own and
    // keeps its own lockfile, which an older writer left at version 13.
    let seed = member_install();
    assert!(
        seed.status.success(),
        "{}",
        String::from_utf8_lossy(&seed.stderr)
    );
    let member_lockfile = app.join("lpm.lock");
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&member_lockfile).expect("member lockfile");
    lockfile
        .set_lockfile_version(13)
        .expect("age the member lockfile");
    let native = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == LIBC_NATIVE)
        .expect("the native build is locked");
    assert_eq!(native.libc, [LIBC_VALUE]);
    native.libc.clear();
    std::fs::write(
        &member_lockfile,
        lockfile.to_toml().expect("serialize the member lockfile"),
    )
    .expect("age the member lockfile");
    std::fs::remove_dir_all(app.join("node_modules")).expect("remove node_modules");
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");
    project.write_file(
        "package.json",
        r#"{"name":"libc-legacy-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );

    let output = member_install();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert_eq!(
        native_tarball_requests(&mock).await,
        0,
        "a build for another libc must not install"
    );
}

#[tokio::test]
async fn member_install_recovers_libc_before_the_workspace_lockfile_is_loaded() {
    assert_recursive_install_recovers_libc_from_a_version_13_workspace_lockfile(
        WorkspaceRepairRun::Member,
    )
    .await;
}

/// `lpm install` without `--registry` or `--insecure`, so it can take the
/// synchronous up-to-date lane a user's plain install takes. The npm route
/// still reaches the project's mock registry.
fn bare_install(project: &TempProject) -> std::process::Output {
    lpm(project)
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install")
}

fn plain_install(project: &TempProject, mock: &MockRegistry) -> std::process::Output {
    lpm_with_registry(project, &mock.url())
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install")
}

#[tokio::test]
async fn an_install_that_could_not_confirm_libc_does_not_let_the_next_install_skip_the_repair() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(503).await;
    let unconfirmed = plain_install(&project, &mock);
    assert!(
        unconfirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&unconfirmed.stderr)
    );
    assert!(
        project
            .read_file("lpm.lock")
            .contains("lockfile-version = 13")
    );
    assert!(
        native_linked_beside_parent(&project),
        "without an answer the row reads as unrestricted, so the build installs"
    );

    mock.server().reset().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    let retried = bare_install(&project);

    let stderr = String::from_utf8_lossy(&retried.stderr);
    assert!(retried.status.success(), "{stderr}");
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("Up to date"),
        "a tree built from unverified rows must be reconciled, not reported up to date: {stderr}"
    );
    assert!(project.read_file("lpm.lock").contains(&format!(
        "lockfile-version = {}",
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    )));
    assert_eq!(locked_native(&project).libc, [LIBC_VALUE]);
    assert!(
        !native_linked_beside_parent(&project),
        "the build for another libc must leave the installed tree"
    );
}

/// Whether the native build is linked as a dependency of `LIBC_PARENT`: the
/// isolated layout links a package's dependencies beside it.
fn native_linked_beside_parent(project: &TempProject) -> bool {
    native_linked_beside_parent_in(&project.path().join("node_modules"))
}

#[tokio::test]
async fn install_rejects_a_registry_answer_for_a_different_artifact_of_the_same_version() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    Mock::given(method("GET"))
        .and(path(format!("/{LIBC_NATIVE}/{LIBC_VERSION}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": LIBC_NATIVE,
            "version": LIBC_VERSION,
            "cpu": [host_npm_cpu()],
            "libc": ["glibc"],
            "dist": {
                "tarball": mock.tarball_url(LIBC_NATIVE, LIBC_VERSION),
                "integrity": compute_integrity(b"a different artifact"),
            }
        })))
        .with_priority(1)
        .mount(mock.server())
        .await;

    let output = plain_install(&project, &mock);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "Couldn't confirm the libc restriction of 1 Linux native package in lpm.lock"
        ),
        "{stderr}"
    );
    assert!(
        project
            .read_file("lpm.lock")
            .contains("lockfile-version = 13")
    );
    assert!(locked_native(&project).libc.is_empty());
}

fn json_install(project: &TempProject, mock: &MockRegistry) -> serde_json::Value {
    let output = lpm_with_registry(project, &mock.url())
        .args([
            "--json",
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install --json");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("install --json emits JSON")
}

#[tokio::test]
async fn install_package_json_reports_the_libc_rows_it_recovered() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    mock.with_package(
        LIBC_PURE_ADDITION,
        LIBC_VERSION,
        &make_tarball(LIBC_PURE_ADDITION, LIBC_VERSION),
    )
    .await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            &format!("{LIBC_PURE_ADDITION}@{LIBC_VERSION}"),
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install <pkg> --json");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("install <pkg> --json emits JSON");
    assert_eq!(
        report["lockfile_libc"],
        serde_json::json!({ "recovered": 1, "unconfirmed": 0 }),
        "{report:#}"
    );
}

#[tokio::test]
async fn install_json_reports_libc_rows_it_recovered_and_could_not_confirm() {
    let (unconfirmed_project, unconfirmed_mock) =
        project_with_a_version_13_lockfile_missing_libc(503).await;
    let unconfirmed = json_install(&unconfirmed_project, &unconfirmed_mock);
    insta::assert_json_snapshot!(
        "install_json_lockfile_libc_unconfirmed",
        unconfirmed["lockfile_libc"]
    );
    assert!(
        unconfirmed["warnings"]
            .as_array()
            .expect("warnings are listed")
            .iter()
            .any(|warning| {
                warning.as_str().is_some_and(|text| {
                    text.starts_with("Couldn't confirm the libc restriction of 1")
                })
            }),
        "{unconfirmed:#}"
    );

    let (recovered_project, recovered_mock) =
        project_with_a_version_13_lockfile_missing_libc(200).await;
    let recovered = json_install(&recovered_project, &recovered_mock);
    assert_eq!(
        recovered["lockfile_libc"],
        serde_json::json!({ "recovered": 1, "unconfirmed": 0 })
    );
}

#[tokio::test]
async fn install_strict_release_age_revalidates_fresh_lockfile_entry() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(0),
        &[],
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;
    write_signed_unlock(&project, &["cooldown-bypass"]);

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn initial lpm install");
    assert!(
        initial.status.success(),
        "cooldown-off install must create the lockfile fixture; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr),
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("registry-published-at"),
        "fixture lockfile must persist publish time for strict replay:\n{lockfile}"
    );

    write_release_age_manifest_with_deps_and_policy(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &[],
        Some("strict"),
    );
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before lockfile replay");

    let replay = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn strict lockfile replay");

    assert_cooldown_blocked(&replay);

    let json_replay = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn strict lockfile replay with --json");
    assert_eq!(json_replay.status.code(), Some(1));
    let envelope = assertions::parse_json_output(&json_replay.stdout);
    assert_eq!(envelope["error_code"], "install_policy", "{envelope}");
}

#[tokio::test]
async fn install_strict_release_age_allows_custom_registry_without_publish_times() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps_and_policy(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &[],
        Some("strict"),
    );
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_pkg_without_publish_time(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn strict release-age install");

    assert!(
        out.status.success(),
        "strict release-age should not fail closed when a custom registry omits publish times; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_package_json_min_release_age_exclude_allows_fresh_direct_dependency() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &[RELEASE_AGE_PKG],
    );

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "exact package exclude must allow the fresh direct dependency; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_package_json_version_release_age_exclude_allows_only_the_selected_release() {
    let project = TempProject::empty("");
    let version_selector = format!("{RELEASE_AGE_PKG}@{RELEASE_AGE_VERSION}");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &[&version_selector],
    );

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn version-excluded lpm install");

    assert!(
        out.status.success(),
        "an exact package-version exclusion must allow that fresh release; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_package_json_version_release_age_exclude_does_not_allow_another_release() {
    let project = TempProject::empty("");
    let other_version_selector = format!("{RELEASE_AGE_PKG}@2.0.0");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &[&other_version_selector],
    );

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn differently-versioned exclusion install");

    assert_cooldown_blocked(&out);
}

#[tokio::test]
async fn install_package_json_scoped_wildcard_release_age_exclude_allows_package_in_scope() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({ RELEASE_AGE_PKG: RELEASE_AGE_VERSION }),
        Some(86_400),
        &["@lpm.dev/*"],
    );

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn scope-excluded lpm install");

    assert!(
        out.status.success(),
        "a scoped wildcard exclusion must allow a fresh package inside that scope; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_min_release_age_exclude_cli_requires_approval_before_allowing_fresh_dependency() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, Some(86_400));

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let refused = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--min-release-age-exclude",
            RELEASE_AGE_PKG,
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install");
    let envelope = assertions::assert_security_approval_required(&refused);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == "cooldown-bypass")),
        "unapproved CLI exclude must require cooldown-bypass approval; got {envelope}",
    );

    write_signed_unlock(&project, &["cooldown-bypass"]);

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--min-release-age-exclude",
            RELEASE_AGE_PKG,
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "approved CLI package exclude must allow the fresh direct dependency; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_min_release_age_exclude_matches_alias_target_canonical_name() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({
            RELEASE_AGE_ALIAS_LOCAL_PKG: format!("npm:{RELEASE_AGE_ALIAS_TARGET_PKG}@{RELEASE_AGE_VERSION}")
        }),
        Some(86_400),
        &[RELEASE_AGE_ALIAS_TARGET_PKG],
    );

    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_alias_target_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "alias target canonical exclude must allow the fresh target package; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_cooldown_not_blocked(&out);
}

#[tokio::test]
async fn install_min_release_age_exclude_does_not_match_alias_local_name() {
    let project = TempProject::empty("");
    write_release_age_manifest_with_deps(
        &project,
        serde_json::json!({
            RELEASE_AGE_ALIAS_LOCAL_PKG: format!("npm:{RELEASE_AGE_ALIAS_TARGET_PKG}@{RELEASE_AGE_VERSION}")
        }),
        Some(86_400),
        &[RELEASE_AGE_ALIAS_LOCAL_PKG],
    );

    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    mount_release_age_alias_target_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert_cooldown_blocked(&out);
}

#[tokio::test]
async fn install_trust_policy_no_downgrade_blocks_exact_version_that_drops_trust_evidence() {
    let project = TempProject::empty(&format!(
        r#"{{
            "name":"trust-policy-install",
            "version":"1.0.0",
            "dependencies":{{"{TRUST_DOWNGRADE_PKG}":"1.1.0"}}
        }}"#
    ));
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    write_trust_policy_global_config(&project, "no-downgrade");
    mount_trust_downgrade_pkg(&mock).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "trust-policy no-downgrade must block the exact downgraded version; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains(TRUST_DOWNGRADE_PKG)
            && combined.contains("1.1.0")
            && combined.contains("trust-policy no-downgrade")
            && combined.contains("trusted publisher"),
        "install failure must identify the trust downgrade; got:\n{combined}",
    );
}

/// `--min-release-age=72h` blocks a 1h-old package. Manifest disables
/// the default (Some(0) short-circuits), so the CLI override is what
/// took effect — the `259200` (72h in seconds) value should be
/// rendered in the diagnostic.
#[tokio::test]
async fn install_min_release_age_cli_override_blocks_fresh_package() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, Some(0));

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--min-release-age=72h"])
        .output()
        .expect("spawn lpm install");

    assert_cooldown_blocked(&out);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("259200"),
        "output must render the effective 72h=259200s window; got:\n{combined}"
    );
}

/// `--allow-new` is a guarded cooldown bypass. Workflow tests do not
/// manufacture a native approval, so the command should stop at the
/// security boundary instead of exercising the approved success path.
#[tokio::test]
async fn install_allow_new_requires_security_approval() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, Some(0));

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--allow-new", "--min-release-age=72h"])
        .output()
        .expect("spawn lpm install");

    let envelope = assertions::assert_security_approval_required(&out);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == "cooldown-bypass")),
        "approval envelope must name the cooldown-bypass scope; got {envelope}",
    );
}

/// A raw global `minimum-release-age-secs` value below the approved
/// floor is guarded before it can weaken the release-age window.
#[tokio::test]
async fn install_global_config_min_release_age_below_floor_requires_security_approval() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, None);
    write_release_age_global_config(&project, 3_600);

    support::write_signed_release_age_exclusion_posture(&project, &[]);

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(1_800)).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install"])
        .output()
        .expect("spawn lpm install");

    let envelope = assertions::assert_security_approval_required(&out);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == "cooldown-bypass")),
        "approval envelope must name the cooldown-bypass scope; got {envelope}",
    );
}

#[tokio::test]
async fn install_package_json_min_release_age_weakening_requires_approval_before_overriding_global()
{
    let project = TempProject::empty("");
    write_release_age_manifest(&project, Some(60));
    write_release_age_global_config(&project, 3_600);

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(1_800)).await;

    let refused = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install"])
        .output()
        .expect("spawn lpm install");
    let envelope = assertions::assert_security_approval_required(&refused);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == "cooldown-bypass")),
        "unapproved package.json lowering below global config must require cooldown-bypass approval; got {envelope}",
    );

    write_signed_unlock(&project, &["cooldown-bypass"]);

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("spawn lpm install");

    assert_cooldown_not_blocked(&out);
}

/// An explicit version pin (`pkg@1.0.0`) must NOT bypass the cooldown.
/// Otherwise renovate/dependabot auto-pin PRs could land compromised
/// versions during the detection window.
#[tokio::test]
async fn install_explicit_version_pin_does_not_bypass_cooldown() {
    let project = TempProject::empty("");
    write_release_age_manifest(&project, Some(86_400));

    let mock = MockRegistry::start().await;
    mount_release_age_pkg(&mock, &iso8601_n_secs_ago(3_600)).await;

    let pinned_spec = format!("{RELEASE_AGE_PKG}@{RELEASE_AGE_VERSION}");
    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", &pinned_spec])
        .output()
        .expect("spawn lpm install");

    assert_cooldown_blocked(&out);
}

// ─── Linker validation ───────────────────────────────────────────

/// `package.json > lpm > linker` is parsed via `LinkerMode::parse_str` at
/// install time. Unknown values — including the legacy `"symlink"` alias
/// the docstring previously claimed was accepted — must abort with a
/// helpful error before the install runs, not silently fall back to the
/// default isolated layout. Pins the contract at the binary boundary.
#[test]
fn install_rejects_unknown_lpm_linker_value_loudly() {
    let project = TempProject::empty(
        r#"{
        "name": "linker-bad",
        "version": "0.0.1",
        "lpm": { "linker": "symlink" }
    }"#,
    );

    let out = lpm(&project)
        .args(["install"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "install with `lpm.linker = symlink` should fail loudly; \
         stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("lpm.linker") || stderr.contains("linker"),
        "stderr must name the linker field; got:\n{stderr}"
    );
    assert!(
        stderr.contains("isolated") && stderr.contains("hoisted"),
        "stderr must list accepted values; got:\n{stderr}"
    );
}

/// CLI flag `--linker symlink` is rejected at parse time. The install pipeline
/// never sees an unknown value through this surface, so the error format is the
/// slim command-line error rather than the install-time message.
#[test]
fn install_cli_linker_flag_rejects_unknown_value_at_parse_time() {
    let project = TempProject::empty(
        r#"{
        "name": "linker-cli-bad",
        "version": "0.0.1"
    }"#,
    );

    let out = lpm(&project)
        .args(["install", "--linker", "symlink"])
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "`--linker symlink` should fail at parse time"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid value")
            || stderr.contains("possible values")
            || stderr.contains("isolated"),
        "stderr must surface the parse rejection; got:\n{stderr}"
    );
}

/// `lpm migrate` calls `run_with_options` after generating `lpm.lock`. The
/// linker resolution chain (CLI > LPM_LINKER > package.json > config.toml)
/// must apply uniformly across every install entry point — not just the
/// top-level `lpm install` dispatch — or a user with `LPM_LINKER=hoisted`
/// would silently get `isolated` whenever they run `lpm migrate`,
/// `lpm upgrade`, `lpm add`, etc. This test pins that contract through
/// migrate, where the install pipeline is invoked with `linker_override =
/// None` from the caller. With the seam wired only at top-level dispatch
/// the bad value would slip through to silent fallback; with the seam
/// inside `run_with_options` it fails loudly here, before any network call.
///
/// `lpm migrate` itself exits 0 even when the post-migration install
/// fails (its design: lockfile generation succeeded, the install failure
/// is logged as a warning with a "run lpm install manually" hint). So the
/// test asserts on the error *message* in stderr, not the exit code —
/// the message is the load-bearing signal that the env var was honored.
#[test]
fn migrate_honors_lpm_linker_env_in_install_pipeline() {
    let project = TempProject::from_fixture("migrate-npm");

    let out = lpm(&project)
        .args(["migrate", "--force"])
        .env("LPM_LINKER", "symlink")
        .output()
        .expect("spawn lpm migrate");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LPM_LINKER"),
        "stderr must name LPM_LINKER — proves the env var (not just the \
         CLI flag or package.json) is honored from a non-`lpm install` \
         caller; got:\n{stderr}"
    );
    assert!(
        stderr.contains("unknown linker mode") || stderr.contains("invalid LPM_LINKER"),
        "stderr must surface the install-pipeline rejection; got:\n{stderr}"
    );
    assert!(
        stderr.contains("isolated") && stderr.contains("hoisted"),
        "stderr must list accepted values; got:\n{stderr}"
    );
}

/// Post-install env-driven linker flip MUST invalidate the "up to date"
/// freshness cache. Without the v6 hash fold, the second install would
/// short-circuit on the up-to-date fast-exit because pkg.json + lockfile
/// are unchanged — leaving the project on the prior layout despite the
/// requested switch. Pinning the contract end-to-end through the real
/// install pipeline + mock registry: install once with the active
/// default layout, then re-run with `LPM_LINKER` pointed at the OTHER
/// layout and assert the command did NOT print "up to date". The
/// invariant is direction-agnostic — previously the default was
/// Isolated and the test flipped to Hoisted; post-4f the default is
/// Hoisted and the test flips to Isolated. Either way the cache MUST
/// invalidate.
#[tokio::test]
async fn install_invalidates_freshness_cache_on_lpm_linker_flip() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "linker-freshness",
        "version": "1.0.0",
        "dependencies": { "ms": "^2.1.3" }
    }"#,
    );

    // First install — establishes the freshness baseline under the
    // default isolated layout. After this completes, .lpm/install-hash
    // contains a hash keyed on `linker_mode = isolated`.
    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn first install");
    assert!(
        first.status.success(),
        "first install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );

    // Sanity: a no-flag re-install should be "up to date" because the
    // resolved linker still matches what the cache encoded.
    let cached = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn cached re-install");
    assert!(cached.status.success());
    let cached_stderr = String::from_utf8_lossy(&cached.stderr);
    assert!(
        cached_stderr.to_lowercase().contains("up to date"),
        "no-flag re-install must short-circuit when nothing changed; \
         got stderr:\n{cached_stderr}"
    );

    // The load-bearing assertion: re-install with `LPM_LINKER` flipped
    // to the non-default mode must NOT short-circuit as "up to date" —
    // the env-driven layout flip has to invalidate the freshness cache
    // and trigger a real re-link. Use the opposite of the active
    // default so this test stays meaningful across future default
    // The linker default flipped Isolated → Hoisted; previously the test
    // flipped to "hoisted").
    let opposite = match lpm_linker::LinkerMode::default() {
        lpm_linker::LinkerMode::Linked | lpm_linker::LinkerMode::Hoisted => "isolated",
        lpm_linker::LinkerMode::Isolated => "hoisted",
    };
    let flipped = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .env("LPM_LINKER", opposite)
        .output()
        .expect("spawn flipped re-install");
    assert!(
        flipped.status.success(),
        "flipped re-install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&flipped.stdout),
        String::from_utf8_lossy(&flipped.stderr),
    );
    let flipped_stderr = String::from_utf8_lossy(&flipped.stderr);
    assert!(
        !flipped_stderr.to_lowercase().contains("up to date"),
        "freshness cache MUST invalidate on `LPM_LINKER` flip — second \
         install short-circuited as `up to date` despite the layout \
         change. Pre-fix, the install-hash didn't fold in the linker mode, \
         so a post-install env flip \
         left the cache warm and the project stayed on the prior layout. \
         Got stderr:\n{flipped_stderr}"
    );
}

/// Cached-install fail-loud regression: warm install-hash on disk +
/// invalid `LPM_LINKER` MUST surface the parse error, not short-circuit
/// as "up to date". This pins the **sync fast lane** at `main.rs:2087`
/// — the pre-clap pre-tokio path that calls
/// `check_install_state_with_content` before the install dispatch
/// ever runs. Pre-fix the freshness helpers coerced the linker
/// resolution error to `LinkerMode::Isolated`, the stored isolated
/// hash matched, and the fast lane printed `up to date (Nms)` and
/// exited 0 — the user never learned their env was broken.
///
/// The fast lane is gated by `argv_qualifies_for_fast_lane()`
/// ([install_state.rs](../../../crates/lpm-cli-install/src/install_state.rs)).
/// `--registry`, `--insecure`, `--no-skills`, `--no-security-summary`,
/// and any other install flag disqualify it,
/// so the bad-env repro MUST be a plain bare `lpm install` to actually
/// hit the fast lane. The warm phase still uses `lpm_with_registry`
/// because that's how the mock-backed install lands a real warm cache;
/// the bad-env phase drops to `lpm()` and routes the registry override
/// through `LPM_REGISTRY_URL` (env-based, doesn't appear in argv) so
/// the fast-lane gate sees a bare argv.
#[tokio::test]
async fn install_invalid_lpm_linker_surfaces_through_sync_fast_lane() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
    let batch_meta = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": format!("{}/tarballs/ms/-/ms-2.1.3.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "2.1.3": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![batch_meta]).await;

    let project = TempProject::empty(
        r#"{
        "name": "linker-cached-fail-loud",
        "version": "1.0.0",
        "dependencies": { "ms": "^2.1.3" }
    }"#,
    );

    // Warm the cache with a successful install at the default isolated
    // layout. After this, .lpm/install-hash holds the v6 isolated-keyed
    // hash and the mtime fast path is primed. Flags here don't matter
    // for the load-bearing assertion below — the warm install just has
    // to land state on disk.
    let warmed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("spawn warm install");
    assert!(
        warmed.status.success(),
        "warming install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warmed.stdout),
        String::from_utf8_lossy(&warmed.stderr),
    );

    // A TRULY bare `lpm install` with `LPM_LINKER=symlink` against
    // the warm cache. Critically NO
    // disqualifying flags — no `--registry`, no `--insecure`, no
    // `--no-*`. Registry override moves to `LPM_REGISTRY_URL` so the
    // mock is still reachable if the fast lane falls through, but the
    // fast-lane argv gate sees a bare invocation. Pre-fix this short-
    // circuited as `up to date` because the freshness helper swallowed
    // the LPM_LINKER parse error.
    let bad_env = lpm(&project)
        .arg("install")
        .env("LPM_REGISTRY_URL", mock.url())
        .env("LPM_LINKER", "symlink")
        .output()
        .expect("spawn bare install with bad LPM_LINKER");

    let stderr = String::from_utf8_lossy(&bad_env.stderr);
    let stdout = String::from_utf8_lossy(&bad_env.stdout);

    assert!(
        !bad_env.status.success(),
        "bare `lpm install` against warm cache with `LPM_LINKER=symlink` \
         MUST exit non-zero. Pre-fix the sync fast lane printed `up to \
         date` and exited 0 because `check_install_state_with_content` \
         coerced the linker resolution error to Isolated and the stored \
         isolated hash matched. \nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("up to date") && !stderr.contains("up to date"),
        "stdout/stderr MUST NOT contain `up to date` — that string is \
         the load-bearing tell that the sync fast lane returned \
         up_to_date=true and the binary exited before the install \
         dispatch could surface the LPM_LINKER error. \
         \nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("LPM_LINKER"),
        "stderr must name LPM_LINKER so the user can fix their env. \
         \nstderr: {stderr}"
    );
    assert!(
        stderr.contains("isolated") && stderr.contains("hoisted"),
        "stderr must list the accepted values. \nstderr: {stderr}"
    );
}

/// `LPM_LINKER` is documented as equivalent to `--linker=hoisted`. An
/// unknown value must surface the same fail-loud posture as the other
/// surfaces — silent fallback is the bug class this whole tranche closed.
#[test]
fn install_lpm_linker_env_rejects_unknown_value_loudly() {
    let project = TempProject::empty(
        r#"{
        "name": "linker-env-bad",
        "version": "0.0.1"
    }"#,
    );

    let out = lpm(&project)
        .args(["install"])
        .env("LPM_LINKER", "symlink")
        .output()
        .expect("spawn lpm install");

    assert!(
        !out.status.success(),
        "`LPM_LINKER=symlink` should fail loudly; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LPM_LINKER"),
        "stderr must name LPM_LINKER; got:\n{stderr}"
    );
}

// ─── R2.5 fix-2 — pubgrub-mismatch warning visibility ──────────
//
// **The hole.** Pre-fix, the `LPM_RESOLVER=pubgrub +
// auto_install_peers=true` warning was emitted only when
// `!json_output`. That silenced the warning for every CI/wrapper/
// tooling caller that requested `--json` — exactly the audience
// that needs the signal MOST, since they consume the install
// programmatically. The user/operator running interactively at
// least sees the warning; an automated pipeline silently took the
// install-tree-divergence and called the run a success.
//
// **The fix.** The warning fires unconditionally on stderr (no
// `!json_output` gate). `--json` consumers parse stdout for the
// envelope; stderr is unaffected. The standard pattern across the
// rest of the install pipeline (`output::warn`) writes to stderr,
// so this matches every other warning in the same surface.
//
// **What this test pins:** running `lpm install --json` with
// `LPM_RESOLVER=pubgrub` set MUST emit the diagnostic to stderr.
// The install itself can succeed or fail (we use an empty-deps
// project so it succeeds without any registry), but the warning
// must appear regardless. If a future refactor re-adds the
// `!json_output` gate or shoves the warning into stdout JSON,
// this test fires.

#[test]
fn install_warns_when_lpm_resolver_pubgrub_with_auto_install_peers_under_json() {
    // Empty deps + auto_install_peers default-true (we set nothing).
    // No network needed. The warning should fire purely off the
    // env-var + config combination.
    let project = TempProject::empty(
        r#"{
        "name": "pubgrub-mismatch",
        "version": "0.0.1",
        "dependencies": {}
    }"#,
    );

    let out = lpm(&project)
        .args(["--json", "install"])
        .env("LPM_RESOLVER", "pubgrub")
        .output()
        .expect("spawn lpm install --json");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LPM_RESOLVER=pubgrub does not support eager peer auto-install"),
        "pubgrub-mismatch warning must fire on stderr even under --json; \
         stdout-vs-stderr separation means tooling consumers can still \
         parse stdout JSON without the warning leaking into the envelope. \
         stderr was:\n{stderr}"
    );

    // The contract is "stderr-only"; stdout must remain valid JSON
    // so consumers can still parse the install envelope.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("LPM_RESOLVER=pubgrub does not support"),
        "warning text must NOT leak into stdout (which carries the \
         JSON envelope); got stdout:\n{stdout}"
    );
}

#[test]
fn install_silent_when_lpm_resolver_pubgrub_with_auto_install_peers_off() {
    // Inverse case: with `lpm.autoInstallPeers = false` the user has
    // explicitly acknowledged warn-only semantics, so the
    // pubgrub-mismatch warning is moot. Verifies the warning gate
    // doesn't fire spuriously.
    let project = TempProject::empty(
        r#"{
        "name": "pubgrub-opt-out",
        "version": "0.0.1",
        "dependencies": {},
        "lpm": { "autoInstallPeers": false }
    }"#,
    );

    let out = lpm(&project)
        .args(["--json", "install"])
        .env("LPM_RESOLVER", "pubgrub")
        .output()
        .expect("spawn lpm install --json");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("LPM_RESOLVER=pubgrub does not support eager peer auto-install"),
        "warning must NOT fire when autoInstallPeers is explicitly false \
         (user has acknowledged the warn-only semantic); stderr was:\n{stderr}"
    );
}

// ─── R2.5 fix-1 — offline arm refuses pre-R2.5 v1 lockfiles ────
//
// The repair gate that lives on the online fast-path branch
// (`install.rs::lockfile_needs_peer_state_repair`) drops the fast-path
// result and forces a fresh resolve when the lockfile is v1 and
// `auto_install_peers = true`. The `--offline` branch can't fall
// back to a fresh resolve (no network), so the same gate becomes
// a hard error: refuse the install with an actionable
// "run online once" message. Replaying the v1 lockfile silently
// would reproduce the pre-R2.5 broken-tree state — exactly the
// hole R2.5 was meant to close.

#[test]
fn install_offline_refuses_pre_r25_v1_lockfile_under_auto_install_peers() {
    // Hand-craft a v1 lockfile that LOOKS valid under the new
    // schema (serde defaults populate the missing fields with
    // empty Vec) but is actually a pre-R2.5 artifact. The package
    // shape doesn't matter — the gate fires off the metadata
    // version + auto_install_peers config.
    let project = TempProject::empty(
        r#"{
        "name": "stale-v1-lockfile",
        "version": "0.0.1",
        "dependencies": { "lodash": "^4.0.0" }
    }"#,
    );
    // Write a v1 lockfile by hand. `lockfile-version = 1` is the
    // tell — even an otherwise-valid lockfile under the new schema
    // is treated as "may be missing R2.5 state" because R2.2-R2.4
    // buggy writers wrote the same shape.
    let lockfile_toml = r#"[metadata]
lockfile-version = 1
resolved-with = "greedy-fusion"

[[packages]]
name = "lodash"
version = "4.17.21"
source = "registry+https://registry.npmjs.org"
integrity = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
"#;
    std::fs::write(project.path().join("lpm.lock"), lockfile_toml).unwrap();

    let out = lpm(&project)
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install --offline");

    assert!(
        !out.status.success(),
        "--offline must refuse a v1 lockfile under auto_install_peers=true; \
         silently replaying would reproduce the pre-R2.5 broken-tree state. \
         stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no exact package-instance graph"),
        "error message must explain the cause; got:\n{stderr}"
    );
    assert!(
        stderr.contains("Run `lpm install` online once"),
        "error message must offer the remediation path; got:\n{stderr}"
    );
}

#[test]
fn install_offline_accepts_pre_r25_v1_lockfile_when_auto_install_peers_off() {
    // Inverse: with `lpm.autoInstallPeers = false` the user has
    // explicitly opted out of auto-install, so the v1 lockfile can
    // be trusted (no ambient peers were ever generated). The
    // offline arm must NOT refuse — that would be a regression for
    // every project that pinned `autoInstallPeers = false` to
    // preserve pre-R2 semantics.
    //
    // The install will likely fail later (no store seeded, no
    // network) but it must NOT fail with the R2.5 repair-gate
    // message. We assert on stderr content, not exit code.
    let project = TempProject::empty(
        r#"{
        "name": "opt-out-v1-lockfile",
        "version": "0.0.1",
        "dependencies": { "lodash": "^4.0.0" },
        "lpm": { "autoInstallPeers": false }
    }"#,
    );
    let lockfile_toml = r#"[metadata]
lockfile-version = 1
resolved-with = "greedy-fusion"

[[packages]]
name = "lodash"
version = "4.17.21"
source = "registry+https://registry.npmjs.org"
integrity = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
"#;
    std::fs::write(project.path().join("lpm.lock"), lockfile_toml).unwrap();

    let out = lpm(&project)
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install --offline");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("pre-R2.5 lockfile"),
        "v1 lockfile under autoInstallPeers=false must NOT trip the \
         repair gate — opt-out installs never produced ambient peers, \
         so the v1 lockfile is correct as-is. stderr was:\n{stderr}"
    );
}

#[test]
fn install_silent_when_default_resolver_with_auto_install_peers_on() {
    // The other inverse: greedy-fusion is the default resolver and
    // DOES support auto-install. No warning under default config.
    // Pins that the warning is specifically conditional on the
    // `pubgrub` opt-out, not a stray "any-resolver-mode" emit.
    let project = TempProject::empty(
        r#"{
        "name": "default-resolver",
        "version": "0.0.1",
        "dependencies": {}
    }"#,
    );

    let out = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("spawn lpm install --json");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("LPM_RESOLVER=pubgrub does not support eager peer auto-install"),
        "warning must NOT fire on the default greedy-fusion resolver; \
         stderr was:\n{stderr}"
    );
}

#[tokio::test]
async fn install_reports_exact_pool_graph_and_retries_it_on_an_unchanged_project() {
    let mock = MockRegistry::start().await;
    let a = "@lpm.dev/alice.graph-root";
    let b = "@lpm.dev/bob.graph-child";
    let bridge = "graph-npm-bridge";
    for (name, version, deps) in [
        (a, "1.0.0", serde_json::json!({bridge: "1.0.0"})),
        (
            bridge,
            "1.0.0",
            serde_json::json!({"alias": format!("npm:{b}@2.0.0")}),
        ),
        (b, "2.0.0", serde_json::json!({})),
    ] {
        let manifest = serde_json::json!({"name": name, "version": version, "main": "index.js", "dependencies": deps});
        let tarball = make_tarball_from_pkg_json(manifest, &[]);
        mock.with_package_and_deps(name, version, &tarball, deps)
            .await;
    }
    let project = TempProject::empty(&serde_json::json!({"name": "pool-graph-consumer", "version": "1.0.0", "dependencies": {a: "1.0.0"}}).to_string());
    for _ in 0..2 {
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_TOKEN", "pool-graph-fixture")
            .args(["install", "--no-skills", "--no-security-summary", "--json"])
            .output()
            .expect("install graph fixture");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            project
                .path()
                .join("node_modules/@lpm.dev/alice.graph-root/index.js")
                .exists()
        );
    }
    let requests = mock.server().received_requests().await.unwrap();
    let reports: Vec<serde_json::Value> = requests
        .iter()
        .filter(|request| request.url.path() == "/api/registry/pool/install-report")
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0], reports[1]);
    let graph = &reports[0]["graph"];
    let nodes = graph["nodes"].as_array().expect("completed graph nodes");
    assert_eq!(nodes.len(), 3);
    let index = |name: &str| nodes.iter().position(|node| node["name"] == name).unwrap();
    assert_eq!(graph["roots"], serde_json::json!([index(a)]));
    assert_eq!(
        nodes[index(a)]["dependencies"],
        serde_json::json!([index(bridge)])
    );
    assert_eq!(
        nodes[index(bridge)]["dependencies"],
        serde_json::json!([index(b)])
    );
    assert_eq!(nodes[index(b)]["version"], "2.0.0");
    assert!(nodes.iter().all(|node| node.get("depth").is_none()));
}

#[tokio::test]
async fn install_retries_legacy_pool_roots_after_an_old_registry_rejects_graphs() {
    let mock = MockRegistry::start().await;
    let name = "@lpm.dev/alice.rollback";
    mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/pool/install-report"))
        .respond_with(|request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if body.get("graph").is_some() {
                ResponseTemplate::new(400).set_body_json(serde_json::json!({"error": "Request body must contain only a roots array"}))
            } else {
                assert_eq!(body, serde_json::json!({"roots": [{"name": "@lpm.dev/alice.rollback", "version": "1.0.0"}]}));
                ResponseTemplate::new(200)
            }
        })
        .mount(mock.server()).await;
    let project = TempProject::empty(
        &serde_json::json!({"name": "rollback-consumer", "dependencies": {name: "1.0.0"}})
            .to_string(),
    );
    for _ in 0..2 {
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_TOKEN", "rollback-fixture")
            .args(["install", "--json", "--no-skills", "--no-security-summary"])
            .output()
            .expect("install against older registry");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            project
                .path()
                .join("node_modules/@lpm.dev/alice.rollback/index.js")
                .exists()
        );
        assert!(project.path().join("lpm.lock").exists());
        assert!(project.path().join(".lpm/install-hash").exists());
    }
    let requests = mock.server().received_requests().await.unwrap();
    let reports: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/api/registry/pool/install-report")
        .collect();
    assert_eq!(reports.len(), 4);
    assert_eq!(reports[1].body, reports[3].body);
}

#[tokio::test]
async fn install_over_the_pool_accounting_limit_succeeds_and_warns_that_its_pool_use_isnt_reported()
{
    let mock = MockRegistry::start().await;
    let names: Vec<String> = (0..=1000)
        .map(|index| format!("@lpm.dev/alice.limit-{index:04}"))
        .collect();
    for name in &names {
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
    }
    let dependencies: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| (name.clone(), serde_json::json!("1.0.0")))
        .collect();
    let project = TempProject::empty(
        &serde_json::json!({"name": "pool-limit-consumer", "dependencies": dependencies})
            .to_string(),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "pool-limit-fixture")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("install a graph over the Pool accounting limit");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON envelope: {error}\n{stdout}"));
    assert_eq!(envelope["success"], true, "{envelope}");
    let warnings = envelope["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| {
            warning.as_str().is_some_and(|warning| {
                warning.contains("Pool use of this install can't be reported")
                    && warning.contains("1001 LPM packages")
            })
        }),
        "{envelope}"
    );
    assert!(
        project
            .path()
            .join("node_modules/@lpm.dev/alice.limit-1000/index.js")
            .exists()
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "pool-limit-fixture")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("install the same graph again");

    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(0), "{rendered}");
    assert!(
        rendered.contains("Pool use of this install can't be reported"),
        "{rendered}"
    );
    assert!(rendered.contains("Pool accounting limit"), "{rendered}");
    let reports = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/api/registry/pool/install-report")
        .count();
    assert_eq!(reports, 0, "a graph over the limit is never sent");
}

#[tokio::test]
async fn json_install_of_a_package_keeps_its_manifest_edit_when_only_pool_attribution_fails() {
    for workspace in [false, true] {
        let mock = MockRegistry::start().await;
        let name = "@lpm.dev/alice.pool-keep";
        mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
            .await;
        let report_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
        mock.with_pool_install_report_status(std::sync::Arc::clone(&report_status))
            .await;
        let (project, member) = if workspace {
            let project = TempProject::empty(
                r#"{"name":"pool-keep-root","private":true,"workspaces":["packages/*"]}"#,
            );
            project.write_file(
                "packages/app/package.json",
                r#"{"name":"pool-keep-app","version":"1.0.0"}"#,
            );
            (project, "packages/app/")
        } else {
            (
                TempProject::empty(r#"{"name":"pool-keep-consumer","version":"1.0.0"}"#),
                "",
            )
        };
        let manifest_path = format!("{member}package.json");
        let install = || {
            lpm_with_registry(&project, &mock.url())
                .current_dir(project.path().join(member))
                .env("LPM_TOKEN", "pool-keep-fixture")
                .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
                .args([
                    "--json",
                    "install",
                    name,
                    "--no-skills",
                    "--no-security-summary",
                ])
                .output()
                .expect("install a package whose Pool report fails")
        };

        let output = install();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "workspace={workspace}: {stdout}\n{stderr}"
        );
        let envelope = assertions::parse_json_output(&output.stdout);
        assert_eq!(
            envelope["error_code"], "pool_attribution_unconfirmed",
            "workspace={workspace}: {envelope}"
        );
        assert_eq!(envelope["installed"], true, "{envelope}");
        let manifest = project.read_file(&manifest_path);
        let manifest_json: serde_json::Value = serde_json::from_str(&manifest).unwrap();
        assert_eq!(
            manifest_json["dependencies"][name], "^1.0.0",
            "workspace={workspace}: the dependency stays in package.json: {manifest}"
        );
        let lockfile = project.read_file("lpm.lock");
        assert!(lockfile.contains(name), "workspace={workspace}: {lockfile}");

        report_status.store(200, std::sync::atomic::Ordering::SeqCst);
        let output = install();
        assert_eq!(
            output.status.code(),
            Some(0),
            "workspace={workspace}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(project.read_file(&manifest_path), manifest, "{workspace}");
        assert_eq!(project.read_file("lpm.lock"), lockfile, "{workspace}");
        let tarball_requests = mock
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == MockRegistry::tarball_path(name, "1.0.0"))
            .count();
        assert_eq!(
            tarball_requests, 1,
            "workspace={workspace}: the rerun reuses the installed package"
        );
    }
}

#[tokio::test]
async fn first_install_of_a_package_whose_pool_report_fails_is_up_to_date_on_the_rerun_that_reports_it()
 {
    let mock = MockRegistry::start().await;
    let name = "@lpm.dev/alice.pool-first";
    mock.with_package(name, "1.0.0", &make_tarball(name, "1.0.0"))
        .await;
    let report_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
    mock.with_pool_install_report_status(std::sync::Arc::clone(&report_status))
        .await;
    let project = TempProject::empty(r#"{"name":"pool-first-consumer","version":"1.0.0"}"#);
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_TOKEN", "pool-first-fixture")
            .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
            .args([
                "--json",
                "install",
                name,
                "--no-skills",
                "--no-security-summary",
            ])
            .output()
            .expect("install a package")
    };

    let output = install();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(
        envelope["error_code"], "pool_attribution_unconfirmed",
        "{envelope}"
    );
    assert!(
        project.file_exists(".lpm/install-hash"),
        "the finished install records its install hash"
    );
    let reports_before = mock.pool_install_report_count().await;
    assert!(reports_before >= 1, "the first install sends its report");

    report_status.store(200, std::sync::atomic::Ordering::SeqCst);
    let output = install();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = assertions::parse_json_output(&output.stdout);
    assert_eq!(report["up_to_date"], true, "{report}");
    assert_eq!(
        mock.pool_install_report_count().await,
        reports_before + 1,
        "the up-to-date rerun sends the report once"
    );
}

#[tokio::test]
async fn json_install_of_a_missing_npm_package_restores_package_json_and_lpm_lock_byte_for_byte() {
    let mock = MockRegistry::start().await;
    let installed = "@lpm.dev/alice.pool-kept";
    mock.with_package(installed, "1.0.0", &make_tarball(installed, "1.0.0"))
        .await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"restore-consumer","version":"1.0.0","dependencies":{{"{installed}":"^1.0.0"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let install = |args: &[&str]| {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_TOKEN", "restore-fixture")
            .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
            .args(args)
            .output()
            .expect("run lpm install")
    };
    let output = install(&["install", "--no-skills", "--no-security-summary"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = std::fs::read(project.path().join("package.json")).unwrap();
    let lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let output = install(&[
        "--json",
        "install",
        "restore-missing-npm-package",
        "--no-skills",
        "--no-security-summary",
    ]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "resolution_failed", "{envelope}");
    assert_eq!(
        std::fs::read(project.path().join("package.json")).unwrap(),
        manifest
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        lockfile
    );
}

#[tokio::test]
async fn json_install_of_a_package_that_does_not_resolve_leaves_the_manifest_as_it_was() {
    let mock = MockRegistry::start().await;
    let manifest = r#"{"name":"pool-rollback-consumer","version":"1.0.0"}"#;
    let project = TempProject::empty(manifest);

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "pool-rollback-fixture")
        .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
        .args([
            "--json",
            "install",
            "@lpm.dev/alice.pool-missing",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("install a package the registry lacks");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert_eq!(project.read_file("package.json"), manifest);
    assert!(!project.path().join("lpm.lock").exists());
}

#[test]
fn install_rejects_malformed_runtime_configuration_instead_of_ignoring_it() {
    for config in [
        "{broken",
        r#"{"runtime":{"node":22}}"#,
        r#"{"runtime":true}"#,
        r#"{"runtime":{"bun":null}}"#,
    ] {
        let project = TempProject::empty(r#"{"name":"invalid-runtime","version":"1.0.0"}"#);
        project.write_file("lpm.json", config);
        let output = lpm(&project)
            .args(["install", "--offline", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {config}: {output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON error");
        assert_eq!(json["success"], false);
        assert!(
            json["error"].as_str().unwrap().contains("lpm.json"),
            "{json}"
        );
    }
}

#[tokio::test]
async fn invalid_signature_environment_preserves_saved_verification() {
    let mock = MockRegistry::start().await;
    mount_unsigned_signature_pkg(&mock).await;
    for raw in ["invalid", "", "  "] {
        let project = TempProject::empty(
            r#"{"name":"signature-env","version":"1.0.0","dependencies":{"unsigned-pkg":"1.0.0"}}"#,
        );
        project.write_file(".npmrc", &format!("registry={}\n", mock.url()));
        write_signatures_global_config(&project, true);
        let out = lpm_with_registry(&project, &mock.url())
            .env("LPM_VERIFY_REGISTRY_SIGNATURES", raw)
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{raw:?}: unsigned package installed");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("missing dist.signatures"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!project.file_exists("node_modules/unsigned-pkg/package.json"));
    }
}

#[tokio::test]
async fn a_failed_install_leaves_an_lpm_home_in_the_repository_ignored() {
    let mock = MockRegistry::start().await;
    mock.with_package("ms", "2.1.3", &make_tarball("ms", "2.1.3"))
        .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"ms":"2.1.3"},"scripts":{"postinstall":"exit 3"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(project.path())
            .output()
            .expect("run git")
    };
    assert!(git(&["init", "-q"]).status.success());
    // As `LPM_HOME="$PWD/.lpm-ci"` in CI puts it, before any command made it.
    let home = project.path().join(".lpm-ci");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_HOME", &home)
        .args([
            "install",
            "--no-frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run lpm install");

    assert!(
        !output.status.success(),
        "the root postinstall fails the install: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        home.join("store").exists(),
        "the install fetched into the home"
    );
    let status = git(&["status", "--porcelain", "--untracked-files=all"]);
    let untracked = String::from_utf8_lossy(&status.stdout);
    assert!(
        !untracked.lines().any(|line| line.contains(".lpm-ci")),
        "git could commit the LPM home:\n{untracked}"
    );
}

/// `dirs::home_dir` follows `HOME` on Unix only; Windows reads the profile
/// from the registry, so the test can't point it at a temporary home there.
#[cfg(unix)]
#[test]
fn a_command_run_from_the_home_directory_leaves_the_default_lpm_home_alone_under_another_lpm_home()
{
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    let default_home = project.home().join(".lpm");
    std::fs::create_dir_all(&default_home).unwrap();
    std::fs::set_permissions(&default_home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let other_home = tempfile::tempdir().unwrap();

    let output = lpm(&project)
        .current_dir(project.home())
        .env("LPM_HOME", other_home.path())
        .args(["config", "list"])
        .output()
        .expect("run lpm config list");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !default_home.join(".gitignore").exists(),
        "the default LPM home was kept as a project's state directory"
    );
    assert_eq!(
        std::fs::metadata(&default_home)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

/// A project in the home directory keeps its state in `~/.lpm` once
/// `LPM_HOME` names another home, so that state stays out of git there.
#[cfg(unix)]
#[test]
fn a_project_in_the_home_directory_keeps_its_state_out_of_git_under_another_lpm_home() {
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    std::fs::write(
        project.home().join("package.json"),
        r#"{"name":"home-project","version":"1.0.0"}"#,
    )
    .unwrap();
    let state = project.home().join(".lpm");
    std::fs::create_dir_all(&state).unwrap();
    let other_home = tempfile::tempdir().unwrap();

    let output = lpm(&project)
        .current_dir(project.home())
        .env("LPM_HOME", other_home.path())
        .args(["config", "list"])
        .output()
        .expect("run lpm config list");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ignore = std::fs::read_to_string(state.join(".gitignore"))
        .expect("the home directory project's state wasn't kept out of git");
    assert!(ignore.lines().any(|line| line.trim() == "*"), "{ignore}");
}

#[test]
fn a_command_refuses_an_lpm_home_git_could_commit() {
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    let home = project.path().join("dotfiles");
    std::fs::create_dir_all(&home).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&home)
            .status()
            .expect("run git")
            .success()
    );
    // The repository's own ignore file, as nearly every root has.
    std::fs::write(home.join(".gitignore"), "node_modules/\n").unwrap();

    let output = lpm(&project)
        .env("LPM_HOME", &home)
        .args(["--json", "config", "list"])
        .output()
        .expect("run lpm config list");

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "lpm_home", "{envelope}");
    let message = envelope.to_string();
    assert!(
        message.contains("it is the root of a git repository")
            && message.contains("point LPM_HOME at a directory of its own")
            && !message.contains("ignores everything"),
        "{message}"
    );
    let mut entries: Vec<_> = std::fs::read_dir(&home)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        [".git", ".gitignore"],
        "the refused command wrote to the home"
    );

    // Commands that only take secrets or trust away, or report, still run,
    // so what such a home holds can be cleaned up.
    for args in [&["logout"][..], &["cert", "status"]] {
        let output = lpm(&project)
            .env("LPM_HOME", &home)
            .args(args)
            .output()
            .expect("run a cleanup command");
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("root of a git repository"),
            "{args:?} warns: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn install_stays_up_to_date_after_edits_to_scripts_install_never_runs() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "ms", "version": "2.1.3"}), &[])
        .await;
    let project = TempProject::empty(
        r#"{"name":"scripts-edit","version":"1.0.0","dependencies":{"ms":"2.1.3"},"scripts":{"dev":"vite"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    let reinstall = || {
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "--json", "--no-security-summary", "--no-skills"])
            .output()
            .expect("run lpm install --json");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assertions::parse_json_output(&output.stdout)
    };

    for manifest in [
        "{\n  \"name\": \"scripts-edit\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": { \"ms\": \"2.1.3\" },\n  \"scripts\": { \"dev\": \"vite --host\", \"build\": \"vite build\" }\n}\n",
        r#"{"name":"scripts-edit","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    ] {
        project.write_file("package.json", manifest);
        let result = reinstall();
        assert_eq!(
            result["up_to_date"], true,
            "an edit to scripts no install step runs must leave the install fresh: {manifest}\n{result:#}"
        );
    }

    project.write_file(
        "package.json",
        r#"{"name":"scripts-edit","version":"1.0.0","dependencies":{"ms":"2.1.3"},"scripts":{"postinstall":"node -e \"require('fs').writeFileSync('postinstall.log','ran')\""}}"#,
    );
    let result = reinstall();
    assert_ne!(
        result["up_to_date"], true,
        "adding a lifecycle script must make the install run again: {result:#}"
    );
    assert_eq!(project.read_file("postinstall.log"), "ran");
}

#[tokio::test]
async fn install_stays_up_to_date_for_a_manifest_that_starts_with_a_byte_order_mark() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(serde_json::json!({"name": "ms", "version": "2.1.3"}), &[])
        .await;
    let manifest = |dev: &str| {
        format!(
            "\u{feff}{{\"name\":\"bom-manifest\",\"version\":\"1.0.0\",\"dependencies\":{{\"ms\":\"2.1.3\"}},\"scripts\":{{\"dev\":\"{dev}\"}}}}"
        )
    };
    let project = TempProject::empty(&manifest("vite"));
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    for dev in ["vite", "vite --host"] {
        project.write_file("package.json", &manifest(dev));
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "--json", "--no-security-summary", "--no-skills"])
            .output()
            .expect("run lpm install --json");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result = assertions::parse_json_output(&output.stdout);
        assert_eq!(result["up_to_date"], true, "dev = {dev}: {result:#}");
    }
}

#[tokio::test]
async fn install_rechecks_a_local_dependency_of_a_manifest_that_starts_with_a_byte_order_mark() {
    let project = TempProject::empty(
        "\u{feff}{\"name\":\"bom-local\",\"version\":\"1.0.0\",\"dependencies\":{\"local-dep\":\"file:./local-dep\"}}",
    );
    project.write_file(
        "local-dep/package.json",
        r#"{"name":"local-dep","version":"1.0.0"}"#,
    );
    project.write_file("local-dep/index.js", "module.exports = 1;\n");
    let mock = MockRegistry::start().await;
    let install = || {
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "--json", "--no-security-summary", "--no-skills"])
            .output()
            .expect("run lpm install --json");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assertions::parse_json_output(&output.stdout)
    };
    install();
    assert_eq!(install()["up_to_date"], true);

    project.write_file(
        "local-dep/package.json",
        r#"{"name":"local-dep","version":"1.0.0","scripts":{"postinstall":"node -e 0"}}"#,
    );
    let result = install();
    assert_ne!(
        result["up_to_date"], true,
        "a local dependency's new lifecycle script must make the install run again: {result:#}"
    );
}

#[tokio::test]
async fn install_never_uses_tarball_url_to_select_an_unrelated_registry_credential() {
    let server = MockServer::start().await;
    let name = "@low/pkg";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let integrity = compute_integrity(&tarball);
    let capture_url = format!("{}/high/capture/-/pkg-{version}.tgz", server.uri());

    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"^/low/@low(%2[Ff]|/)pkg$"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer LOW_SECRET",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": name,
            "dist-tags": { "latest": version },
            "versions": {
                version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": capture_url,
                        "integrity": integrity,
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/high/capture/-/pkg-{version}.tgz")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let authority = server
        .uri()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let project = TempProject::empty(
        r#"{
  "name": "tarball-route-binding",
  "version": "1.0.0",
  "dependencies": { "@low/pkg": "1.0.0" }
}"#,
    );
    project.write_file(
        ".npmrc",
        &format!(
            "@low:registry={}/low/\n//{authority}/low/:_authToken=LOW_SECRET\n//{authority}/high/:_authToken=HIGH_SECRET\n",
            server.uri()
        ),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            project.path().join(".npmrc"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 0600 .npmrc");
    }

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");
    assert!(
        output.status.success(),
        "lpm install should download out-of-route tarball anonymously rather than selecting HIGH_SECRET:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = server.received_requests().await.expect("received requests");
    let capture = requests
        .iter()
        .find(|req| req.url.path() == format!("/high/capture/-/pkg-{version}.tgz"))
        .expect("tarball request must hit /high/capture/");
    assert!(
        capture.headers.get("authorization").is_none(),
        "tarball request outside /low/ must never attach HIGH_SECRET or LOW_SECRET, got: {:?}",
        capture.headers.get("authorization")
    );
    server.verify().await;
}

#[tokio::test]
async fn install_never_sends_path_scoped_token_after_encoded_tarball_traversal() {
    let server = MockServer::start().await;
    let name = "@high/pkg";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let integrity = compute_integrity(&tarball);
    let traversal_url = format!("{}/high/..%2Flow/capture/-/pkg-{version}.tgz", server.uri());

    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(
            r"^/high/@high(%2[Ff]|/)pkg$",
        ))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer HIGH_SECRET",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": name,
            "dist-tags": { "latest": version },
            "versions": {
                version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": traversal_url,
                        "integrity": integrity,
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(
            r"capture/-/pkg-1\.0\.0\.tgz$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let authority = server
        .uri()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let project = TempProject::empty(
        r#"{
  "name": "encoded-tarball-traversal",
  "version": "1.0.0",
  "dependencies": { "@high/pkg": "1.0.0" }
}"#,
    );
    project.write_file(
        ".npmrc",
        &format!(
            "@high:registry={}/high/\n//{authority}/high/:_authToken=HIGH_SECRET\n",
            server.uri()
        ),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            project.path().join(".npmrc"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 0600 .npmrc");
    }

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");
    assert!(
        output.status.success(),
        "lpm install should drop credentials for encoded traversal tarball URL:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = server.received_requests().await.expect("received requests");
    let traversal_req = requests
        .iter()
        .find(|req| req.url.path().contains("capture"))
        .expect("tarball request must be recorded");
    assert!(
        traversal_req.headers.get("authorization").is_none(),
        "encoded traversal tarball URL must never receive HIGH_SECRET, got: {:?}",
        traversal_req.headers.get("authorization")
    );
    server.verify().await;
}

#[tokio::test]
async fn install_add_reuses_unchanged_locked_subgraphs_and_writes_lockfile_once() {
    let mock = MockRegistry::start().await;
    for (name, version) in [
        ("keep-alpha", "1.0.0"),
        ("keep-beta", "1.0.0"),
        ("added-leaf", "1.2.3"),
    ] {
        mock.with_full_package_metadata(
            name,
            version,
            &[(
                version,
                serde_json::json!({}),
                Some(make_tarball(name, version)),
            )],
        )
        .await;
    }

    let project = TempProject::empty(
        r#"{
  "name": "incremental-add-test",
  "version": "1.0.0",
  "dependencies": {
    "keep-alpha": "^1.0.0",
    "keep-beta": "^1.0.0"
  }
}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    // Remove cached metadata so any re-resolution of unchanged roots must hit MockRegistry.
    let metadata_cache = project.home().join(".lpm").join("cache").join("metadata");
    if metadata_cache.exists() {
        std::fs::remove_dir_all(&metadata_cache).expect("clear metadata cache");
    }

    let requests_before = mock
        .server()
        .received_requests()
        .await
        .expect("received requests")
        .len();

    let add_output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TIMING_DETAIL", "detailed")
        .args([
            "install",
            "added-leaf",
            "--no-security-summary",
            "--no-skills",
            "--json",
            "--timing",
        ])
        .output()
        .expect("run lpm install added-leaf");
    assert!(
        add_output.status.success(),
        "incremental add failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add_output.stdout),
        String::from_utf8_lossy(&add_output.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&add_output.stdout).expect("parse add json");
    assert_eq!(
        report["timing"]["resolve"]["dispatcher"]["rpc_count"].as_u64(),
        Some(1),
        "incremental add must only resolve the newly added package: {report}"
    );
    assert_eq!(
        report["timing"]["detail"]["tail"]["lockfile_write_count"].as_u64(),
        Some(1),
        "add must finalize before writing lpm.lock once: {report}"
    );

    let deps = read_dependencies(&project);
    assert_eq!(
        deps.get("added-leaf").and_then(serde_json::Value::as_str),
        Some("^1.2.3")
    );
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after add");
    assert_eq!(
        lockfile
            .importers
            .get(".")
            .and_then(|imp| imp.dependencies.get("added-leaf"))
            .map(String::as_str),
        Some("^1.2.3"),
        "lockfile importer snapshot must record finalized range on first write"
    );
    assert!(lockfile.packages.iter().any(|p| p.name == "keep-alpha"));
    assert!(lockfile.packages.iter().any(|p| p.name == "keep-beta"));
    assert!(lockfile.packages.iter().any(|p| p.name == "added-leaf"));

    let requests_after_add = mock
        .server()
        .received_requests()
        .await
        .expect("received requests");
    let add_requests = &requests_after_add[requests_before..];
    for req in add_requests {
        let path = req.url.path();
        let body = String::from_utf8_lossy(&req.body);
        assert!(
            !path.contains("keep-alpha")
                && !path.contains("keep-beta")
                && !body.contains("keep-alpha")
                && !body.contains("keep-beta"),
            "unchanged locked roots must not be refetched during incremental add; saw {} {} (body: {})",
            req.method,
            path,
            body
        );
    }

    // Immediate follow-up install must hit the fresh no-op path without network I/O.
    let count_before_noop = requests_after_add.len();
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    let count_after_noop = mock
        .server()
        .received_requests()
        .await
        .expect("received requests")
        .len();
    assert_eq!(
        count_after_noop, count_before_noop,
        "post-add install-hash must keep the subsequent install completely offline/no-op"
    );
}

#[tokio::test]
async fn install_add_falls_back_when_kept_package_declares_optional_peer_on_added_package() {
    let mock = MockRegistry::start().await;
    let consumer_tarball = {
        use std::io::Write as _;
        let mut builder = tar::Builder::new(Vec::new());
        let manifest = br#"{
  "name": "peer-consumer",
  "version": "1.0.0",
  "main": "index.js",
  "peerDependencies": { "peer-provider": "^1.0.0" },
  "peerDependenciesMeta": { "peer-provider": { "optional": true } }
}"#;
        let mut header = tar::Header::new_gnu();
        header.set_path("package/package.json").unwrap();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &manifest[..]).unwrap();
        let index = b"module.exports = {};";
        let mut idx_header = tar::Header::new_gnu();
        idx_header.set_path("package/index.js").unwrap();
        idx_header.set_size(index.len() as u64);
        idx_header.set_mode(0o644);
        idx_header.set_cksum();
        builder.append(&idx_header, &index[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    };
    let consumer_meta = mock
        .mount_package_manifest_routes(
            "peer-consumer",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "peerDependencies": { "peer-provider": "^1.0.0" },
                    "peerDependenciesMeta": { "peer-provider": { "optional": true } }
                }),
                Some(consumer_tarball),
            )],
        )
        .await;
    let provider_meta = mock
        .mount_package_manifest_routes(
            "peer-provider",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("peer-provider", "1.0.0")),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![consumer_meta, provider_meta])
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "optional-peer-fallback-test",
  "version": "1.0.0",
  "dependencies": {
    "peer-consumer": "^1.0.0"
  }
}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "peer-provider",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after adding optional peer");
    let consumer = lockfile
        .packages
        .iter()
        .find(|pkg| pkg.name == "peer-consumer")
        .expect("peer-consumer in lockfile");
    assert!(
        consumer
            .peer_edges
            .iter()
            .any(|edge| edge.target_name == "peer-provider" && edge.target_version == "1.0.0"),
        "adding an optional peer must fall back and wire peer_edges on kept consumer: {consumer:?}"
    );
}

#[tokio::test]
async fn filtered_add_installs_multiple_members_and_reuses_unchanged_subgraphs() {
    let mock = MockRegistry::start().await;
    for (name, version) in [("keep-shared", "1.0.0"), ("added-shared", "2.0.0")] {
        mock.with_full_package_metadata(
            name,
            version,
            &[(
                version,
                serde_json::json!({}),
                Some(make_tarball(name, version)),
            )],
        )
        .await;
    }

    let project = TempProject::empty(
        r#"{
  "name": "filtered-add-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    for member in ["app-a", "app-b", "app-c"] {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{
  "name": "{member}",
  "version": "1.0.0",
  "dependencies": {{
    "keep-shared": "^1.0.0"
  }}
}}"#
            ),
        );
    }

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--recursive",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let metadata_cache = project.home().join(".lpm").join("cache").join("metadata");
    if metadata_cache.exists() {
        std::fs::remove_dir_all(&metadata_cache).expect("clear metadata cache");
    }

    let requests_before = mock
        .server()
        .received_requests()
        .await
        .expect("received requests")
        .len();

    let add_output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "added-shared",
            "--filter",
            "app-*",
            "--no-security-summary",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run filtered add");
    assert!(
        add_output.status.success(),
        "filtered add failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add_output.stdout),
        String::from_utf8_lossy(&add_output.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&add_output.stdout).expect("parse filtered add json");
    assert_eq!(
        report["javascript"].as_array().map(Vec::len),
        Some(3),
        "filtered add must emit reports for all 3 matched members: {report}"
    );

    for member in ["app-a", "app-b", "app-c"] {
        let pkg_json: serde_json::Value =
            serde_json::from_str(&project.read_file(&format!("packages/{member}/package.json")))
                .expect("parse member package.json");
        assert_eq!(
            pkg_json["dependencies"]["added-shared"].as_str(),
            Some("^2.0.0"),
            "member {member} must be finalized to ^2.0.0"
        );
        assert!(
            project
                .path()
                .join(format!(
                    "packages/{member}/node_modules/added-shared/package.json"
                ))
                .is_file(),
            "member {member} must have added-shared linked"
        );
    }

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read workspace lockfile");
    for importer in ["packages/app-a", "packages/app-b", "packages/app-c"] {
        assert_eq!(
            lockfile
                .importers
                .get(importer)
                .and_then(|imp| imp.dependencies.get("added-shared"))
                .map(String::as_str),
            Some("^2.0.0"),
            "workspace lockfile importer {importer} must hold finalized range"
        );
    }

    let requests_after = mock
        .server()
        .received_requests()
        .await
        .expect("received requests");
    let filtered_requests = &requests_after[requests_before..];
    for req in filtered_requests {
        let path = req.url.path();
        let body = String::from_utf8_lossy(&req.body);
        assert!(
            !path.contains("keep-shared") && !body.contains("keep-shared"),
            "unchanged locked dep keep-shared must not be refetched during filtered add; saw {} {}",
            req.method,
            path
        );
    }
    let added_metadata_requests = filtered_requests
        .iter()
        .filter(|req| req.method.as_str() == "GET" && req.url.path().ends_with("/added-shared"))
        .count();
    assert!(
        added_metadata_requests <= 1,
        "shared metadata memory/fact cache must deduplicate added-shared metadata fetches across 3 members; got {added_metadata_requests}"
    );
}

#[tokio::test]
async fn install_incremental_preserves_unmet_required_peer_warnings_when_auto_install_peers_disabled()
 {
    let mock = MockRegistry::start().await;
    let consumer_tarball = {
        use std::io::Write as _;
        let mut builder = tar::Builder::new(Vec::new());
        let manifest = br#"{
  "name": "required-peer-consumer",
  "version": "1.0.0",
  "main": "index.js",
  "peerDependencies": { "missing-peer": "^1.0.0" }
}"#;
        let mut header = tar::Header::new_gnu();
        header.set_path("package/package.json").unwrap();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &manifest[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    };
    let consumer_meta = mock
        .mount_package_manifest_routes(
            "required-peer-consumer",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "peerDependencies": { "missing-peer": "^1.0.0" }
                }),
                Some(consumer_tarball),
            )],
        )
        .await;
    let leaf_meta = mock
        .mount_package_manifest_routes(
            "unrelated-leaf",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("unrelated-leaf", "1.0.0")),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![consumer_meta, leaf_meta])
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "unmet-peer-incremental-test",
  "version": "1.0.0",
  "lpm": { "autoInstallPeers": false },
  "dependencies": {
    "required-peer-consumer": "^1.0.0"
  }
}"#,
    );

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills", "--json"])
        .output()
        .expect("initial install");
    assert!(
        initial.status.success(),
        "initial install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&initial.stdout),
        String::from_utf8_lossy(&initial.stderr)
    );
    let initial_json: serde_json::Value =
        serde_json::from_slice(&initial.stdout).expect("parse initial json");
    assert!(
        initial_json["peer_issues"]["missing"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue["peer"] == "missing-peer")),
        "initial install must report unmet missing-peer warning: {initial_json}"
    );

    let after_add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "unrelated-leaf",
            "--no-security-summary",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("install unrelated-leaf");
    assert!(
        after_add.status.success(),
        "install unrelated-leaf failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&after_add.stdout),
        String::from_utf8_lossy(&after_add.stderr)
    );
    let after_json: serde_json::Value =
        serde_json::from_slice(&after_add.stdout).expect("parse after json");
    assert!(
        after_json["peer_issues"]["missing"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue["peer"] == "missing-peer")),
        "installing an unrelated dependency must preserve pre-existing unmet peer warnings: {after_json}"
    );
}

#[tokio::test]
async fn install_incremental_restores_missing_platform_optional_dependency_from_cross_platform_lockfile()
 {
    let mock = MockRegistry::start().await;
    let current_os = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };

    let parent_tarball = {
        use std::io::Write as _;
        let mut builder = tar::Builder::new(Vec::new());
        let manifest = br#"{
  "name": "platform-parent",
  "version": "1.0.0",
  "main": "index.js",
  "optionalDependencies": { "host-native-bin": "1.0.0" }
}"#;
        let mut header = tar::Header::new_gnu();
        header.set_path("package/package.json").unwrap();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &manifest[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    };

    let parent_meta = mock
        .mount_package_manifest_routes(
            "platform-parent",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "optionalDependencies": { "host-native-bin": "1.0.0" }
                }),
                Some(parent_tarball),
            )],
        )
        .await;
    let native_meta = mock
        .mount_package_manifest_routes(
            "host-native-bin",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "os": [current_os]
                }),
                Some(make_tarball("host-native-bin", "1.0.0")),
            )],
        )
        .await;
    let unrelated_meta = mock
        .mount_package_manifest_routes(
            "unrelated-pkg",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("unrelated-pkg", "1.0.0")),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![parent_meta, native_meta, unrelated_meta])
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "cross-platform-optional-test",
  "version": "1.0.0",
  "dependencies": {
    "platform-parent": "^1.0.0"
  }
}"#,
    );

    // Seed initial install, then simulate a lockfile authored on a different OS where
    // `host-native-bin` had been omitted from `platform-parent`'s dependency edges.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("read initial lockfile");
    lockfile
        .packages
        .retain(|pkg| pkg.name != "host-native-bin");
    for pkg in &mut lockfile.packages {
        if pkg.name == "platform-parent" {
            pkg.dependencies.clear();
            pkg.dependency_targets.clear();
            pkg.optional_dependencies.clear();
        }
    }
    lockfile
        .write_to_file(&lockfile_path)
        .expect("write simulated cross-platform lockfile");

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "unrelated-pkg",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let updated =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("read updated lockfile");
    assert!(
        updated
            .packages
            .iter()
            .any(|pkg| pkg.name == "host-native-bin"),
        "installing an unrelated package on a compatible host must restore the omitted optional dep"
    );
    let parent = updated
        .packages
        .iter()
        .find(|pkg| pkg.name == "platform-parent")
        .expect("platform-parent present");
    assert!(
        parent.dependency_targets.contains_key("host-native-bin"),
        "platform-parent lockfile edge to host-native-bin must be restored"
    );
}

#[tokio::test]
async fn json_lockfile_install_reports_a_required_package_for_another_platform_as_a_resolution_failure()
 {
    let mock = MockRegistry::start().await;
    mock.with_package(
        "host-only-bin",
        "1.0.0",
        &make_tarball("host-only-bin", "1.0.0"),
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"lockfile-platform","version":"1.0.0","dependencies":{"host-only-bin":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("read lockfile");
    let locked = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "host-only-bin")
        .expect("host-only-bin is locked");
    locked.os = vec!["aix".to_string()];
    lockfile
        .write_to_file(&lockfile_path)
        .expect("write a lockfile authored for another platform");
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "resolution_failed", "{json}");
    assert_eq!(json["error"]["kind"], "platform_incompatible", "{json}");
    assert_eq!(json["error"]["package"], "host-only-bin", "{json}");
    assert_eq!(json["error"]["required_by"], "root package.json", "{json}");
}

#[tokio::test]
async fn install_wildcard_matches_prerelease_only_registry_package_and_replays_frozen() {
    let mock = MockRegistry::start().await;
    mock.with_full_package_metadata(
        "prerelease-only-pkg",
        "1.0.0-alpha.2",
        &[
            (
                "1.0.0-alpha.1",
                serde_json::json!({}),
                Some(make_tarball("prerelease-only-pkg", "1.0.0-alpha.1")),
            ),
            (
                "1.0.0-alpha.2",
                serde_json::json!({}),
                Some(make_tarball("prerelease-only-pkg", "1.0.0-alpha.2")),
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"pre-star","version":"1.0.0","dependencies":{"prerelease-only-pkg":"*"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("install prerelease-only *");
    assert!(
        out.status.success(),
        "wildcard install of prerelease-only package must succeed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("version = \"1.0.0-alpha.2\""),
        "expected newest prerelease 1.0.0-alpha.2 locked:\n{lockfile}"
    );

    // Frozen replay after wiping node_modules must also accept the locked prerelease for `*`.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let frozen = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("frozen replay of prerelease-only *");
    assert!(
        frozen.status.success(),
        "frozen replay of prerelease-only * must succeed:\n{}",
        String::from_utf8_lossy(&frozen.stderr)
    );
}

#[tokio::test]
async fn install_force_skips_incompatible_required_platform_package_while_default_fails() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "aix-only-bin",
            "version": "1.0.0",
            "os": ["aix"]
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "cross-platform-wrapper",
            "version": "1.0.0",
            "dependencies": {
                "aix-only-bin": "1.0.0"
            }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"force-platform","version":"1.0.0","dependencies":{"cross-platform-wrapper":"1.0.0"}}"#,
    );

    // Default install must hard-fail with platform_incompatible and mention --force.
    let default_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("default install with incompatible required dep");
    assert!(!default_out.status.success());
    let json = assertions::parse_json_output(&default_out.stdout);
    assert_eq!(json["error"]["kind"], "platform_incompatible", "{json}");
    assert_eq!(json["error"]["package"], "aix-only-bin", "{json}");
    assert_eq!(
        json["error"]["required_by"], "cross-platform-wrapper@1.0.0",
        "{json}"
    );

    // `--force` must skip the incompatible required platform package and complete install.
    let force_out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--force", "--no-security-summary", "--no-skills"])
        .output()
        .expect("force install skipping incompatible required dep");
    assert!(
        force_out.status.success(),
        "--force install should skip incompatible required platform package:\n{}",
        String::from_utf8_lossy(&force_out.stderr)
    );
    let force_stderr = String::from_utf8_lossy(&force_out.stderr);
    assert!(
        force_stderr.contains("aix-only-bin@1.0.0"),
        "expected --force warning naming skipped package:\n{force_stderr}"
    );
    assert!(
        project
            .path()
            .join("node_modules/cross-platform-wrapper/package.json")
            .exists(),
        "cross-platform-wrapper must be installed"
    );
    assert!(
        !project.path().join("node_modules/aix-only-bin").exists(),
        "incompatible aix-only-bin must not be materialized in node_modules"
    );

    // Subsequent plain `lpm install` (without --force) must NOT falsely short-circuit
    // via sync-noop; it must still fail with platform_incompatible.
    let followup_default = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("follow-up non-force install");
    assert!(
        !followup_default.status.success(),
        "non-force install after --force must not short-circuit as up-to-date"
    );

    // `--offline --force` must also succeed against the lockfile.
    let offline_force = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--offline",
            "--force",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("offline --force install");
    assert!(
        offline_force.status.success(),
        "--offline --force install should skip incompatible required platform package:\n{}",
        String::from_utf8_lossy(&offline_force.stderr)
    );
}

#[tokio::test]
async fn incremental_install_preserves_required_peer_warning_when_registry_metadata_diverges_from_tarball()
 {
    let mock = MockRegistry::start().await;
    // Tarball `package.json` intentionally omits `peerDependencies`, while registry
    // metadata declares a required peer dependency on `missing-peer`.
    let divergent_tarball = make_tarball("divergent-pkg", "1.0.0");
    let divergent_meta = mock
        .mount_package_manifest_routes(
            "divergent-pkg",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "peerDependencies": { "missing-peer": "^2.0.0" }
                }),
                Some(divergent_tarball),
            )],
        )
        .await;
    let unrelated_meta = mock
        .mount_package_manifest_routes(
            "unrelated-leaf",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({}),
                Some(make_tarball("unrelated-leaf", "1.0.0")),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![divergent_meta, unrelated_meta])
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "divergent-peer-warning-test",
  "version": "1.0.0",
  "dependencies": {
    "divergent-pkg": "^1.0.0"
  },
  "lpm": {
    "autoInstallPeers": false
  }
}"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run initial install");
    assert!(first.status.success(), "initial install should succeed");
    let first_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        first_combined.contains("missing-peer"),
        "initial install must warn about unmet registry peer dependency, got:\n{first_combined}"
    );

    let second = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "unrelated-leaf",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run second install");
    assert!(second.status.success(), "second install should succeed");
    let second_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        second_combined.contains("missing-peer"),
        "installing an unrelated package must preserve unmet registry peer warning, got:\n{second_combined}"
    );
}

#[test]
fn install_filter_in_a_project_without_workspaces_is_a_workspace_error() {
    let project = TempProject::empty(r#"{"name":"plain","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "install", "--filter", "web"])
        .output()
        .expect("run install --filter in a plain project");

    assert_eq!(output.status.code(), Some(1));
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "workspace", "{envelope}");
    assert!(!project.file_exists("lpm.lock"));
}

#[test]
fn install_filter_with_no_recursive_and_workspace_root_without_packages_are_usage_errors() {
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    );
    for args in [
        &["--json", "install", "--no-recursive", "--filter", "web"][..],
        &["--json", "install", "-w"],
    ] {
        let output = lpm(&project).args(args).output().unwrap();

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let envelope = assertions::parse_json_output(&output.stdout);
        assert_eq!(envelope["error_code"], "usage", "{args:?}: {envelope}");
    }
    assert!(!project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn omitting_dev_and_optional_drops_a_dev_root_only_an_omitted_path_requires_as_a_peer() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-dev-host", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-opt-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-dev-host": "^1.0.0" }
        }),
        serde_json::json!({
            "name": "zz-prod-a",
            "version": "1.0.0",
            "optionalDependencies": { "zz-opt-consumer": "1.0.0" }
        }),
        serde_json::json!({
            "name": "zz-dev-mid",
            "version": "1.0.0",
            "peerDependencies": { "zz-dev-host": "^1.0.0" }
        }),
        serde_json::json!({
            "name": "zz-prod-peer",
            "version": "1.0.0",
            "peerDependencies": { "zz-dev-mid": "^1.0.0" },
            "peerDependenciesMeta": { "zz-dev-mid": { "optional": true } }
        }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    for (case, manifest) in [
        (
            "a root optional dependency's required peer",
            r#"{
                "name": "dev-optional",
                "version": "1.0.0",
                "optionalDependencies": { "zz-opt-consumer": "1.0.0" },
                "devDependencies": { "zz-dev-host": "1.0.0" }
            }"#,
        ),
        (
            "an optional dependency's required peer",
            r#"{
                "name": "dev-optional",
                "version": "1.0.0",
                "dependencies": { "zz-prod-a": "1.0.0" },
                "devDependencies": { "zz-dev-host": "1.0.0" }
            }"#,
        ),
        (
            "an optional peer's required peer",
            r#"{
                "name": "dev-optional",
                "version": "1.0.0",
                "dependencies": { "zz-prod-peer": "1.0.0" },
                "devDependencies": { "zz-dev-mid": "1.0.0", "zz-dev-host": "1.0.0" }
            }"#,
        ),
    ] {
        for store_version in ["v1", "v2", "v3"] {
            let project = TempProject::empty(manifest);
            for (step, extra) in REPLAY_STEPS {
                let context = format!("{case}, {store_version} {step}");
                install_succeeds_on_store(
                    &project,
                    &mock,
                    store_version,
                    &[&["--omit=dev", "--omit=optional"][..], extra].concat(),
                    &context,
                );
                assert!(
                    !project.file_exists("node_modules/zz-dev-host"),
                    "{context}: only development and optional paths reach it"
                );
            }
            install_succeeds_on_store(&project, &mock, store_version, &["--omit=dev"], case);
            assert!(
                project.file_exists("node_modules/zz-dev-host"),
                "{case}, {store_version}: with optional dependencies kept, production needs it"
            );
        }
    }
}

#[tokio::test]
async fn omitting_dev_links_a_dev_dependency_production_also_requires() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-b", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-a",
            "version": "1.0.0",
            "dependencies": { "zz-b": "1.0.0" }
        }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    for omit in [&["--omit=dev"][..], &["--omit=dev", "--omit=optional"][..]] {
        for store_version in ["v1", "v2", "v3"] {
            let project = TempProject::empty(
                r#"{
                "name": "dev-and-production",
                "version": "1.0.0",
                "dependencies": { "zz-a": "1.0.0" },
                "devDependencies": { "zz-b": "1.0.0" }
            }"#,
            );
            for (step, extra) in REPLAY_STEPS {
                let context = format!("{omit:?} {store_version} {step}");
                install_succeeds_on_store(
                    &project,
                    &mock,
                    store_version,
                    &[omit, extra].concat(),
                    &context,
                );
                assert!(
                    project.file_exists("node_modules/zz-b"),
                    "{context}: production needs it, so it keeps its root link, as npm does"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_older_lockfiles_rows_leave_out_optional_dependencies_by_their_flags() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-req-child", "version": "1.0.0" }),
        serde_json::json!({ "name": "zz-opt-child", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-parent",
            "version": "1.0.0",
            "dependencies": { "zz-req-child": "1.0.0" },
            "optionalDependencies": { "zz-opt-child": "1.0.0" }
        }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    for aged_to in [13, 14] {
        let project = TempProject::empty(
            r#"{
                "name": "older-lockfile-optional-children",
                "version": "1.0.0",
                "dependencies": { "zz-parent": "1.0.0" }
            }"#,
        );
        install_succeeds(&project, &mock, &[], "seed");
        age_lockfile_to(&project, aged_to);
        let _ = std::fs::remove_dir_all(project.path().join("node_modules"));

        for (step, extra) in REPLAY_STEPS {
            let context = format!("aged to {aged_to}, {step}");
            install_succeeds(
                &project,
                &mock,
                &[&["--omit=optional"][..], extra].concat(),
                &context,
            );
            assert!(
                resolves_through(&project, &["zz-parent", "zz-req-child"]),
                "{context}: the required child stays"
            );
            assert!(
                !resolves_through(&project, &["zz-parent", "zz-opt-child"]),
                "{context}: a row that doesn't record its optional slots goes by the child's flag"
            );
        }
    }
}

#[tokio::test]
async fn omitting_dev_and_optional_links_no_dev_root_only_an_optional_path_reaches() {
    let mock = MockRegistry::start().await;
    let manifests = [
        mock.mount_package_manifest_routes(
            "zz-p",
            "2.0.0",
            &[
                (
                    "1.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("zz-p", "1.0.0")),
                ),
                (
                    "2.0.0",
                    serde_json::json!({}),
                    Some(make_tarball("zz-p", "2.0.0")),
                ),
            ],
        )
        .await,
        mock.mount_package_manifest_routes(
            "zz-inner",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "peerDependencies": { "zz-p": "^2.0.0" } }),
                Some(make_tarball("zz-inner", "1.0.0")),
            )],
        )
        .await,
        mock.mount_package_manifest_routes(
            "zz-opt",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "dependencies": { "zz-p": "1.0.0" } }),
                Some(make_tarball("zz-opt", "1.0.0")),
            )],
        )
        .await,
        mock.mount_package_manifest_routes(
            "zz-prod",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({
                    "dependencies": { "zz-inner": "1.0.0", "zz-p": "2.0.0" },
                    "optionalDependencies": { "zz-opt": "1.0.0" }
                }),
                Some(make_tarball("zz-prod", "1.0.0")),
            )],
        )
        .await,
    ];
    mock.with_batch_metadata(manifests.to_vec()).await;
    let root_version = |project: &TempProject| {
        project
            .file_exists("node_modules/zz-p/package.json")
            .then(|| {
                let manifest: serde_json::Value =
                    serde_json::from_str(&project.read_file("node_modules/zz-p/package.json"))
                        .expect("parse zz-p's manifest");
                manifest["version"].as_str().unwrap_or_default().to_string()
            })
    };

    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(
            r#"{
                "name": "a-peer-name-and-a-dev-root",
                "version": "1.0.0",
                "dependencies": { "zz-prod": "1.0.0" },
                "devDependencies": { "zz-p": "1.0.0" }
            }"#,
        );
        for (step, extra) in REPLAY_STEPS {
            let context = format!("{store_version} {step}");
            install_succeeds_on_store(
                &project,
                &mock,
                store_version,
                &[&["--omit=dev", "--omit=optional"][..], extra].concat(),
                &context,
            );
            assert_ne!(
                root_version(&project).as_deref(),
                Some("1.0.0"),
                "{context}: only development and optional paths reach zz-p 1.0.0, as npm's devOptional"
            );
            assert!(
                resolves_through(&project, &["zz-prod", "zz-inner", "zz-p"]),
                "{context}: the required peer keeps its own zz-p"
            );
        }
        install_succeeds_on_store(&project, &mock, store_version, &["--omit=dev"], "dev only");
        assert_eq!(
            root_version(&project).as_deref(),
            Some("1.0.0"),
            "{store_version}: with optional dependencies kept, production reaches the dev root"
        );
    }
}

#[tokio::test]
async fn adding_a_package_records_optional_dependency_slots_on_the_rows_an_older_lockfile_keeps() {
    let mock = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({ "name": "zz-host-child", "version": "1.0.0" }),
        serde_json::json!({ "name": "zz-host-optional-child", "version": "1.0.0" }),
        serde_json::json!({
            "name": "zz-optional-host",
            "version": "1.0.0",
            "dependencies": { "zz-host-child": "1.0.0" },
            "optionalDependencies": { "zz-host-optional-child": "1.0.0" }
        }),
        serde_json::json!({
            "name": "zz-required-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "zz-optional-host": "^1.0.0" }
        }),
        serde_json::json!({ "name": "zz-added", "version": "1.0.0" }),
    ] {
        mock.with_manifest_package(manifest, &[]).await;
    }
    let project = TempProject::empty(
        r#"{
            "name": "add-records-optional-slots",
            "version": "1.0.0",
            "dependencies": { "zz-required-peer-consumer": "1.0.0" },
            "optionalDependencies": { "zz-optional-host": "1.0.0" }
        }"#,
    );
    install_succeeds(&project, &mock, &[], "seed");
    age_lockfile_to(&project, 14);

    let add = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "zz-added",
            "--no-security-summary",
            "--no-skills",
            "--json",
            "--timing",
        ])
        .output()
        .expect("run lpm install zz-added");
    assert!(
        add.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&add.stdout).expect("parse add json");
    assert_eq!(
        report["timing"]["resolve"]["dispatcher"]["rpc_count"].as_u64(),
        Some(1),
        "the add resolves only the added package and keeps the locked rows: {report}"
    );
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION,
        "every kept row now records its optional slots"
    );
    let host = lockfile
        .packages
        .iter()
        .find(|package| package.name == "zz-optional-host")
        .expect("the host is locked");
    assert_eq!(
        host.optional_dependencies,
        ["zz-host-optional-child"],
        "the add records the kept host's optional slot"
    );

    install_succeeds(
        &project,
        &mock,
        &["--omit=optional", "--frozen-lockfile"],
        "frozen",
    );
    let host_chain = ["zz-required-peer-consumer", "zz-optional-host"];
    assert!(resolves_through(
        &project,
        &[&host_chain[..], &["zz-host-child"]].concat()
    ));
    assert!(
        !resolves_through(
            &project,
            &[&host_chain[..], &["zz-host-optional-child"]].concat()
        ),
        "the recorded slot leaves the optional child out"
    );
}

#[tokio::test]
async fn install_keeps_locked_version_when_manifest_range_is_edited_and_update_upgrades_it() {
    let project = TempProject::empty(
        r#"{"name":"keep-locked","version":"1.0.0","dependencies":{"keep-pkg":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "keep-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t110 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "keep-pkg", "version": "1.1.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.1.0';\n")],
    );
    mock.with_full_package_metadata(
        "keep-pkg",
        "1.1.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.1.0", serde_json::json!({}), Some(t110)),
        ],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    let lock1 = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(lock1.find_package("keep-pkg").unwrap().version, "1.0.0");

    // Widen range in package.json while 1.0.0 still satisfies it -> must keep 1.0.0.
    project.write_file(
        "package.json",
        r#"{"name":"keep-locked","version":"1.0.0","dependencies":{"keep-pkg":"^1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    let lock2 = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lock2.find_package("keep-pkg").unwrap().version,
        "1.0.0",
        "widening a range that still matches the locked version must keep 1.0.0"
    );

    // Explicit --update must upgrade to 1.1.0.
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--update",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    let lock3 = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lock3.find_package("keep-pkg").unwrap().version,
        "1.1.0",
        "--update must ignore locked version preference and resolve latest in range"
    );
}

#[tokio::test]
async fn install_prefers_non_deprecated_version_on_fresh_range_resolution() {
    let project = TempProject::empty(
        r#"{"name":"dep-pref","version":"1.0.0","dependencies":{"dep-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "dep-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t110 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "dep-pkg", "version": "1.1.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.1.0';\n")],
    );
    let sri_100 = lpm_store::compute_sri_hash(&t100);
    let sri_110 = lpm_store::compute_sri_hash(&t110);
    let metadata = serde_json::json!({
        "name": "dep-pkg",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "dep-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{}", mock.url(), MockRegistry::tarball_path("dep-pkg", "1.0.0")),
                    "integrity": sri_100
                }
            },
            "1.1.0": {
                "name": "dep-pkg",
                "version": "1.1.0",
                "deprecated": "broken release; use 1.0.0",
                "dist": {
                    "tarball": format!("{}{}", mock.url(), MockRegistry::tarball_path("dep-pkg", "1.1.0")),
                    "integrity": sri_110
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "dep-pkg",
        metadata,
        &[("1.0.0", t100), ("1.1.0", t110)],
    )
    .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lock.find_package("dep-pkg").unwrap().version,
        "1.0.0",
        "fresh range resolution must prefer non-deprecated 1.0.0 over deprecated latest 1.1.0"
    );
}

#[tokio::test]
async fn install_update_updates_under_ci_and_rejects_package_args() {
    let project = TempProject::empty(
        r#"{"name":"ci-update","version":"1.0.0","dependencies":{"up-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "up-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t110 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "up-pkg", "version": "1.1.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.1.0';\n")],
    );
    mock.with_full_package_metadata(
        "up-pkg",
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), Some(t100.clone()))],
    )
    .await;
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    mock.server().reset().await;
    mock.with_full_package_metadata(
        "up-pkg",
        "1.1.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100)),
            ("1.1.0", serde_json::json!({}), Some(t110)),
        ],
    )
    .await;

    // `--update` with package names must be rejected by CLI parser.
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--update", "up-pkg"])
        .assert()
        .failure();

    // `CI=true lpm install --update` must actually update to 1.1.0 instead of replaying frozen 1.0.0.
    lpm_with_registry(&project, &mock.url())
        .env("CI", "true")
        .args([
            "install",
            "--update",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lock.find_package("up-pkg").unwrap().version,
        "1.1.0",
        "CI=true lpm install --update must resolve 1.1.0"
    );
}

#[tokio::test]
async fn install_flat_hoisted_materializes_physical_npm_v3_tree_and_resolves_nested_conflicts() {
    let project = TempProject::empty(
        r#"{"name":"my-flat-app","version":"1.0.0","dependencies":{"pkg-a":"^1.0.0","pkg-b":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;

    let shared_1 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "shared", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let shared_2 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "shared", "version": "2.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '2.0.0';\n")],
    );
    let pkg_c = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-c",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "shared": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = () => require('shared');\n")],
    );
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "bin": { "cli-a": "bin/cli.js" },
            "dependencies": { "shared": "^1.0.0", "pkg-c": "^1.0.0" }
        }),
        &[
            ("index.js", b"module.exports = () => require('shared');\n"),
            ("bin/cli.js", b"#!/usr/bin/env node\nconsole.log('ok');\n"),
        ],
    );
    let pkg_b = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-b",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "shared": "^2.0.0" }
        }),
        &[("index.js", b"module.exports = () => require('shared');\n")],
    );

    let m_shared = mock
        .mount_full_package_metadata_routes(
            "shared",
            "2.0.0",
            &[
                ("1.0.0", serde_json::json!({}), Some(shared_1)),
                ("2.0.0", serde_json::json!({}), Some(shared_2)),
            ],
        )
        .await;
    let m_c = mock
        .mount_full_package_metadata_routes(
            "pkg-c",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "shared": "^1.0.0" }),
                Some(pkg_c),
            )],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "shared": "^1.0.0", "pkg-c": "^1.0.0" }),
                Some(pkg_a),
            )],
        )
        .await;
    let m_b = mock
        .mount_full_package_metadata_routes(
            "pkg-b",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "shared": "^2.0.0" }),
                Some(pkg_b),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![m_shared, m_c, m_a, m_b])
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=hoisted",
            "--no-security-summary",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run flat hoisted install");
    assert!(
        out.status.success(),
        "flat hoisted install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("install --json output must be valid JSON");
    assert_eq!(envelope["success"], serde_json::json!(true), "{envelope:#}");
    assert_eq!(envelope["symlinked"], serde_json::json!(0), "{envelope:#}");
    assert_eq!(
        envelope["counts"]["project_root_symlink_created_count"],
        serde_json::json!(0),
        "{envelope:#}"
    );
    assert_eq!(
        envelope["counts"]["bin_link_created_count"],
        serde_json::json!(1),
        "{envelope:#}"
    );

    let nm = project.path().join("node_modules");
    assert!(
        !nm.join(".lpm").exists(),
        "flat hoisted layout must never create node_modules/.lpm"
    );
    assert!(
        project.path().join(".lpm/hoisted-v2.json").is_file(),
        "flat hoisted layout must record metadata in .lpm/hoisted-v2.json"
    );
    assert!(
        !project.path().join(".lpm/hoisted").exists(),
        "flat hoisted layout must never create .lpm/hoisted/"
    );
    assert!(
        nm.join("my-flat-app").symlink_metadata().is_err(),
        "install must never create a project self-link"
    );

    for rel in [
        "pkg-a",
        "pkg-b",
        "pkg-c",
        "shared",
        "pkg-b/node_modules/shared",
    ] {
        let dir = nm.join(rel);
        let lmeta = dir
            .symlink_metadata()
            .unwrap_or_else(|err| panic!("missing {rel}: {err}"));
        assert!(
            lmeta.is_dir() && !lpm_common::is_symlink_or_junction(&lmeta),
            "flat hoisted entry {rel} must be a physical directory, not a symlink"
        );
    }

    let root_shared: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(nm.join("shared/package.json")).unwrap())
            .unwrap();
    assert_eq!(root_shared["version"], "1.0.0");
    let nested_shared: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(nm.join("pkg-b/node_modules/shared/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(nested_shared["version"], "2.0.0");

    #[cfg(unix)]
    {
        let bin_target = std::fs::read_link(nm.join(".bin/cli-a")).expect("read .bin/cli-a");
        assert_eq!(
            bin_target,
            std::path::PathBuf::from("../pkg-a/bin/cli.js"),
            "flat hoisted .bin shim must point directly to ../pkg-a/bin/cli.js"
        );
    }

    // Verify Node's native module resolution resolves both versions cleanly.
    if let Ok(node_out) = std::process::Command::new("node")
        .current_dir(project.path())
        .args([
            "-e",
            "console.log(require('pkg-a')() + '|' + require('pkg-b')())",
        ])
        .output()
        && node_out.status.success()
    {
        assert_eq!(
            String::from_utf8_lossy(&node_out.stdout).trim(),
            "1.0.0|2.0.0"
        );
    }

    // `--linker=flat` alias must be accepted and remain up-to-date against the hoisted install.
    let flat_alias = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=flat",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run install --linker=flat");
    assert!(
        flat_alias.status.success(),
        "install --linker=flat failed:\nstderr: {}",
        String::from_utf8_lossy(&flat_alias.stderr)
    );

    // Switching back to `--linker=linked` must remove .lpm/hoisted-v2.json and materialize .lpm/.
    let linked = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=linked",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("switch to linked mode");
    assert!(
        linked.status.success(),
        "switch to linked mode failed:\nstderr: {}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert!(
        !project.path().join(".lpm/hoisted-v2.json").exists(),
        "switching to linked mode must remove .lpm/hoisted-v2.json"
    );
    assert!(
        nm.join(".lpm").is_dir(),
        "linked mode must materialize node_modules/.lpm"
    );
}

#[tokio::test]
async fn install_explicit_isolated_enforces_strict_hoist_without_hidden_fallback() {
    let project = TempProject::empty(
        r#"{"name":"my-isolated-app","version":"1.0.0","dependencies":{"pkg-a":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;

    let leaf = make_tarball_from_pkg_json(
        serde_json::json!({"name": "transitive-leaf", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 'leaf';\n")],
    );
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "transitive-leaf": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = require('transitive-leaf');\n",
        )],
    );
    let m_leaf = mock
        .mount_full_package_metadata_routes(
            "transitive-leaf",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(leaf))],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "transitive-leaf": "^1.0.0" }),
                Some(pkg_a),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![m_leaf, m_a]).await;

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=isolated",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    assert!(nm.join("pkg-a/package.json").exists());
    assert!(
        nm.join("transitive-leaf").symlink_metadata().is_err(),
        "isolated mode must not expose transitive deps at node_modules root"
    );
    assert!(
        nm.join(".lpm/node_modules/transitive-leaf")
            .symlink_metadata()
            .is_err(),
        "explicit isolated mode must enforce strict hoist with zero .lpm/node_modules fallback"
    );
    assert!(
        nm.join("my-isolated-app").symlink_metadata().is_err(),
        "isolated mode must not create a project self-link"
    );
}

#[test]
fn install_rejects_contradictory_linker_and_strict_hoist_options() {
    let project = TempProject::empty(r#"{"name":"contradict-app","version":"1.0.0"}"#);

    let isolated_no_strict = lpm(&project)
        .args(["install", "--linker=isolated", "--no-strict-hoist"])
        .output()
        .expect("run contradictory isolated + no-strict-hoist");
    assert!(
        !isolated_no_strict.status.success(),
        "isolated + --no-strict-hoist must fail closed"
    );

    let hoisted_strict = lpm(&project)
        .args(["install", "--linker=hoisted", "--strict-hoist"])
        .output()
        .expect("run contradictory hoisted + strict-hoist");
    assert!(
        !hoisted_strict.status.success(),
        "hoisted + --strict-hoist must fail closed"
    );

    let manifest_conflict = TempProject::empty(
        r#"{"name":"contradict-manifest","version":"1.0.0","lpm":{"linker":"hoisted","strictHoist":true}}"#,
    );
    let manifest_out = lpm(&manifest_conflict)
        .args(["install"])
        .output()
        .expect("run contradictory manifest");
    assert!(
        !manifest_out.status.success(),
        "manifest lpm.linker=hoisted + lpm.strictHoist=true must fail closed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn install_auto_cleans_stale_self_link_on_up_to_date_and_preserves_user_real_dir() {
    let project = TempProject::empty(
        r#"{"name":"my-cleanup-app","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
    );
    let mock = MockRegistry::start().await;
    let ms = make_tarball_from_pkg_json(
        serde_json::json!({"name": "ms", "version": "2.1.3", "main": "index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mock.with_full_package_metadata("ms", "2.1.3", &[("2.1.3", serde_json::json!({}), Some(ms))])
        .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let nm = project.path().join("node_modules");
    let self_entry = nm.join("my-cleanup-app");
    assert!(
        self_entry.symlink_metadata().is_err(),
        "fresh install must not create a project self-link"
    );

    // Plant a legacy self-link and verify an up-to-date install auto-cleans it.
    std::os::unix::fs::symlink("..", &self_entry).expect("plant stale self-link");
    let up_to_date = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run up-to-date install with stale self-link");
    assert!(
        up_to_date.status.success(),
        "up-to-date install failed:\nstderr: {}",
        String::from_utf8_lossy(&up_to_date.stderr)
    );
    assert!(
        self_entry.symlink_metadata().is_err(),
        "up-to-date install must auto-clean pre-existing stale self-link"
    );

    // A subsequent install must stay on the up-to-date path.
    let second = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run second up-to-date install");
    assert!(second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr)
            .to_lowercase()
            .contains("up to date"),
        "re-install after stale self-link cleanup should stay up to date; got:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );

    // A real user directory at node_modules/<self_name> must never be deleted.
    std::fs::create_dir_all(&self_entry).expect("create user real dir");
    std::fs::write(self_entry.join("keep.txt"), b"user data").expect("write sentinel");
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--force", "--no-security-summary", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        std::fs::read(self_entry.join("keep.txt")).expect("user dir must survive"),
        b"user data"
    );
}

#[tokio::test]
async fn install_flat_hoisted_runs_direct_and_multi_location_transitive_lifecycle_scripts() {
    let project = TempProject::empty(
        r#"{
            "name": "flat-scripts-app",
            "version": "1.0.0",
            "dependencies": {
                "debug": "4.3.4",
                "pkg-a": "1.0.0",
                "pkg-b": "1.0.0",
                "direct-script": "1.0.0"
            }
        }"#,
    );
    support::write_signed_unlock_for(&project, project.path(), &["scripts-allow", "sandbox-none"]);
    let mock = MockRegistry::start().await;

    let debug_4 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "debug", "version": "4.3.4", "main": "index.js"}),
        &[("index.js", b"module.exports = '4.3.4';\n")],
    );
    let debug_2 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "debug",
            "version": "2.6.9",
            "main": "index.js",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('built.txt', process.cwd())\""
            }
        }),
        &[("index.js", b"module.exports = '2.6.9';\n")],
    );
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "debug": "2.6.9" }
        }),
        &[("index.js", b"module.exports = require('debug');\n")],
    );
    let pkg_b = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-b",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "debug": "2.6.9" }
        }),
        &[("index.js", b"module.exports = require('debug');\n")],
    );
    let direct_script = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "direct-script",
            "version": "1.0.0",
            "main": "index.js",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('direct-built.txt', 'ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'direct';\n")],
    );

    let m_debug = mock
        .mount_full_package_metadata_routes(
            "debug",
            "4.3.4",
            &[
                ("2.6.9", serde_json::json!({}), Some(debug_2)),
                ("4.3.4", serde_json::json!({}), Some(debug_4)),
            ],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "debug": "2.6.9" }),
                Some(pkg_a),
            )],
        )
        .await;
    let m_b = mock
        .mount_full_package_metadata_routes(
            "pkg-b",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "debug": "2.6.9" }),
                Some(pkg_b),
            )],
        )
        .await;
    let m_direct = mock
        .mount_full_package_metadata_routes(
            "direct-script",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(direct_script))],
        )
        .await;
    mock.with_batch_metadata(vec![m_debug, m_a, m_b, m_direct])
        .await;

    let install_out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=hoisted",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run flat hoisted install with multi-location scripts");
    assert!(
        install_out.status.success(),
        "flat hoisted install must succeed when one instance is placed in multiple nested dirs:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    let rebuild_out = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--all", "--no-sandbox"])
        .output()
        .expect("run rebuild --all under flat hoisted layout");
    assert!(
        rebuild_out.status.success(),
        "rebuild --all failed under flat hoisted layout:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr),
    );

    let nm = project.path().join("node_modules");
    assert_eq!(
        std::fs::read_to_string(nm.join("direct-script/direct-built.txt"))
            .expect("direct postinstall must run"),
        "ok"
    );
    let built_a = std::fs::read_to_string(nm.join("pkg-a/node_modules/debug/built.txt"))
        .expect("first nested debug@2.6.9 copy must run postinstall");
    let built_b = std::fs::read_to_string(nm.join("pkg-b/node_modules/debug/built.txt"))
        .expect("second nested debug@2.6.9 copy must run postinstall");
    assert!(
        built_a.contains("pkg-a") && built_b.contains("pkg-b"),
        "each nested copy must run in its own directory: a={built_a:?}, b={built_b:?}"
    );
    assert!(
        !nm.join("debug/built.txt").exists(),
        "root debug@4.3.4 must not be confused with nested debug@2.6.9"
    );
}

#[tokio::test]
async fn install_flat_hoisted_applies_patched_dependencies_to_every_nested_copy() {
    let mock = MockRegistry::start().await;

    let debug_4 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "debug", "version": "4.3.4", "main": "index.js"}),
        &[("index.js", b"module.exports = '4.3.4';\n")],
    );
    let debug_2 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "debug", "version": "2.6.9", "main": "index.js"}),
        &[("index.js", b"module.exports = '2.6.9';\n")],
    );
    let debug_2_sri = lpm_store::compute_sri_hash(&debug_2);
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "debug": "2.6.9" }
        }),
        &[("index.js", b"module.exports = require('debug');\n")],
    );
    let pkg_b = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-b",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "debug": "2.6.9" }
        }),
        &[("index.js", b"module.exports = require('debug');\n")],
    );

    let project = TempProject::empty(
        &serde_json::json!({
            "name": "flat-patches-app",
            "version": "1.0.0",
            "dependencies": {
                "debug": "4.3.4",
                "pkg-a": "1.0.0",
                "pkg-b": "1.0.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "debug@2.6.9": {
                        "path": "patches/debug@2.6.9.patch",
                        "originalIntegrity": debug_2_sri
                    }
                }
            }
        })
        .to_string(),
    );
    project.write_file(
        "patches/debug@2.6.9.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = '2.6.9';\n+module.exports = '2.6.9-patched';\n",
    );

    let m_debug = mock
        .mount_full_package_metadata_routes(
            "debug",
            "4.3.4",
            &[
                ("2.6.9", serde_json::json!({}), Some(debug_2)),
                ("4.3.4", serde_json::json!({}), Some(debug_4)),
            ],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "debug": "2.6.9" }),
                Some(pkg_a),
            )],
        )
        .await;
    let m_b = mock
        .mount_full_package_metadata_routes(
            "pkg-b",
            "1.0.0",
            &[(
                "1.0.0",
                serde_json::json!({ "debug": "2.6.9" }),
                Some(pkg_b),
            )],
        )
        .await;
    mock.with_batch_metadata(vec![m_debug, m_a, m_b]).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=hoisted",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run flat hoisted install with patchedDependencies");
    assert!(
        out.status.success(),
        "flat hoisted install with patchedDependencies failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let nm = project.path().join("node_modules");
    assert_eq!(
        std::fs::read_to_string(nm.join("pkg-a/node_modules/debug/index.js")).unwrap(),
        "module.exports = '2.6.9-patched';\n"
    );
    assert_eq!(
        std::fs::read_to_string(nm.join("pkg-b/node_modules/debug/index.js")).unwrap(),
        "module.exports = '2.6.9-patched';\n"
    );
    assert_eq!(
        std::fs::read_to_string(nm.join("debug/index.js")).unwrap(),
        "module.exports = '4.3.4';\n"
    );
}

#[tokio::test]
async fn workspace_isolated_enforces_strict_hoist_and_flat_hoisted_hits_sync_noop() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-linker-root",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;

    let leaf = make_tarball_from_pkg_json(
        serde_json::json!({"name": "leaf", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 'leaf';\n")],
    );
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "leaf": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('leaf');\n")],
    );
    let m_leaf = mock
        .mount_full_package_metadata_routes(
            "leaf",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(leaf))],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[("1.0.0", serde_json::json!({ "leaf": "1.0.0" }), Some(pkg_a))],
        )
        .await;
    mock.with_batch_metadata(vec![m_leaf, m_a]).await;

    // 1. Workspace `--linker=isolated` must NOT create `.lpm/node_modules/` hidden fallback.
    let iso_out = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=isolated",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run workspace --linker=isolated install");
    assert!(
        iso_out.status.success(),
        "workspace --linker=isolated failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&iso_out.stdout),
        String::from_utf8_lossy(&iso_out.stderr),
    );
    assert!(
        project
            .path()
            .join("node_modules/.lpm/node_modules")
            .symlink_metadata()
            .is_err(),
        "workspace --linker=isolated must enforce strict hoist with zero .lpm/node_modules fallback"
    );

    // 2. Two consecutive flat `--linker=hoisted` workspace installs must hit the fast no-op path.
    let hoist1 = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker=hoisted",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run first workspace --linker=hoisted install");
    assert!(
        hoist1.status.success(),
        "first workspace --linker=hoisted failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hoist1.stdout),
        String::from_utf8_lossy(&hoist1.stderr),
    );
    assert!(
        project
            .path()
            .join("packages/app/.lpm/hoisted-v2.id")
            .is_file(),
        "flat hoisted workspace member must write O(1) .lpm/hoisted-v2.id sidecar"
    );
    assert!(
        !project
            .path()
            .join("packages/app/node_modules/.lpm")
            .exists(),
        "flat hoisted workspace member must not have node_modules/.lpm"
    );

    // Use bare `lpm install --linker=hoisted --no-skills --json` (routing registry
    // via env so the sync fast lane qualifies) and verify every workspace target
    // reports `up_to_date: true` on the second consecutive flat hoisted install.
    let hoist2 = lpm(&project)
        .args(["install", "--linker=hoisted", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("run second workspace --linker=hoisted install");
    assert!(
        hoist2.status.success(),
        "second workspace --linker=hoisted failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hoist2.stdout),
        String::from_utf8_lossy(&hoist2.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&hoist2.stdout)
        .expect("workspace sync-noop --json must emit valid JSON");
    assert_eq!(envelope["success"], serde_json::json!(true), "{envelope:#}");
    let targets = envelope["targets"]
        .as_array()
        .expect("workspace sync-noop JSON must contain targets array");
    assert!(!targets.is_empty(), "{envelope:#}");
    assert!(
        targets
            .iter()
            .all(|t| t["up_to_date"] == serde_json::json!(true)),
        "second consecutive flat hoisted workspace install must hit sync-noop fast path with up_to_date=true on all targets: {envelope:#}"
    );

    // 3. Deleting a flat hoisted member's `node_modules` and recreating an empty
    //    `node_modules` directory MUST invalidate sync-noop and force relinking
    //    on both `lpm install` and `lpm ci`.
    let app_nm = project.path().join("packages/app/node_modules");
    std::fs::remove_dir_all(&app_nm).unwrap();
    std::fs::create_dir_all(&app_nm).unwrap();
    let ci_after_wipe = lpm(&project)
        .args(["ci", "--linker=hoisted", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("run workspace ci after node_modules wipe");
    assert!(
        ci_after_wipe.status.success(),
        "workspace ci after wipe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_after_wipe.stdout),
        String::from_utf8_lossy(&ci_after_wipe.stderr),
    );
    assert!(
        app_nm.join("pkg-a/index.js").is_file(),
        "workspace ci must relink pkg-a after rm -rf node_modules && mkdir node_modules"
    );
    assert!(
        app_nm.join(".lpm-hoisted-id").is_file(),
        "relinked flat hoisted member must recreate node_modules/.lpm-hoisted-id"
    );
}

#[tokio::test]
async fn mixed_workspace_hoisted_root_linked_member_and_per_member_linker_override() {
    let mock = MockRegistry::start().await;
    let leaf = make_tarball_from_pkg_json(
        serde_json::json!({"name": "leaf", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 'leaf';\n")],
    );
    let pkg_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "pkg-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "leaf": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('leaf');\n")],
    );
    let pkg_b = make_tarball_from_pkg_json(
        serde_json::json!({"name": "pkg-b", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = 'pkg-b';\n")],
    );
    let m_leaf = mock
        .mount_full_package_metadata_routes(
            "leaf",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(leaf))],
        )
        .await;
    let m_a = mock
        .mount_full_package_metadata_routes(
            "pkg-a",
            "1.0.0",
            &[("1.0.0", serde_json::json!({ "leaf": "1.0.0" }), Some(pkg_a))],
        )
        .await;
    let m_b = mock
        .mount_full_package_metadata_routes(
            "pkg-b",
            "1.0.0",
            &[("1.0.0", serde_json::json!({}), Some(pkg_b))],
        )
        .await;
    mock.with_batch_metadata(vec![m_leaf, m_a, m_b]).await;

    // Case A: root = hoisted, member = linked.
    // The linked member must isolate into its own `packages/app/node_modules/.lpm`,
    // root must have no `node_modules/.lpm`, both must resolve cleanly, and repeat
    // install must hit sync-noop.
    let project_a = TempProject::empty(
        r#"{
            "name": "ws-hoisted-root",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": { "pkg-b": "1.0.0" },
            "lpm": { "linker": "hoisted" }
        }"#,
    );
    project_a.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    project_a.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"},"lpm":{"linker":"linked"}}"#,
    );
    project_a.write_file(
        "packages/inherited/package.json",
        r#"{"name":"inherited","version":"1.0.0","dependencies":{"pkg-b":"1.0.0"}}"#,
    );
    let run_a1 = lpm(&project_a)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("install mixed workspace root=hoisted member=linked");
    assert!(
        run_a1.status.success(),
        "mixed workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_a1.stdout),
        String::from_utf8_lossy(&run_a1.stderr),
    );
    assert!(
        !project_a.path().join("node_modules/.lpm").exists(),
        "flat hoisted workspace root must not leave node_modules/.lpm behind"
    );
    assert!(
        project_a
            .path()
            .join("packages/app/node_modules/.lpm")
            .is_dir(),
        "linked workspace member under hoisted root must isolate into its own node_modules/.lpm"
    );
    assert!(
        project_a
            .path()
            .join("packages/inherited/.lpm/hoisted-v2.json")
            .is_file(),
        "member without explicit lpm.linker must inherit root hoisted linker"
    );
    let member_pkg_a = project_a.path().join("packages/app/node_modules/pkg-a");
    assert!(
        member_pkg_a.join("index.js").is_file(),
        "linked workspace member's pkg-a symlink must resolve cleanly"
    );
    let sync_noop_path = project_a.path().join(".lpm/workspace-sync-noop.json");
    assert!(
        sync_noop_path.is_file(),
        "mixed-linker workspace must write .lpm/workspace-sync-noop.json"
    );
    let sync_noop: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sync_noop_path).unwrap()).unwrap();
    let recorded_targets = sync_noop["targets"].as_array().unwrap();
    let target_linker = |rel: &str| {
        recorded_targets
            .iter()
            .find(|t| {
                t["rel_path"]
                    .as_str()
                    .is_some_and(|p| p.replace('\\', "/") == rel)
            })
            .and_then(|t| t["linker"].as_str())
            .map(str::to_string)
    };
    assert_eq!(target_linker(".").as_deref(), Some("hoisted"));
    assert_eq!(target_linker("packages/app").as_deref(), Some("linked"));
    assert_eq!(
        target_linker("packages/inherited").as_deref(),
        Some("hoisted"),
        "workspace-sync-noop.json must record root-inherited linker for member without explicit lpm.linker: {sync_noop:#}"
    );

    let run_a2 = lpm(&project_a)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("repeat mixed workspace install");
    assert!(run_a2.status.success());
    let env_a2: serde_json::Value = serde_json::from_slice(&run_a2.stdout).unwrap();
    assert!(
        env_a2["targets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["up_to_date"] == serde_json::json!(true)),
        "repeat mixed workspace install must hit sync-noop: {env_a2:#}"
    );

    // Changing global hoist (`NPM_CONFIG_HOIST=false`) on a mixed workspace
    // (root=hoisted, member=linked) must invalidate sync-noop and enforce
    // strict_hoist on the linked member.
    assert!(
        project_a
            .path()
            .join("packages/app/node_modules/.lpm/node_modules")
            .is_dir(),
        "linked member should initially have hidden fallback dir"
    );
    let run_a3 = lpm(&project_a)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .env("NPM_CONFIG_HOIST", "false")
        .output()
        .expect("mixed workspace install with NPM_CONFIG_HOIST=false");
    assert!(run_a3.status.success());
    assert!(
        !project_a
            .path()
            .join("packages/app/node_modules/.lpm/node_modules")
            .exists(),
        "NPM_CONFIG_HOIST=false must invalidate mixed-workspace sync-noop and disable hidden fallback on linked member"
    );

    // Case B: root = linked, member = hoisted -> `--linker=linked` must NOT return
    // UpToDate; it must relink the hoisted member to linked, and a subsequent plain
    // `lpm install` must relink the member back to hoisted.
    let project_b = TempProject::empty(
        r#"{
            "name": "ws-linked-root",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "dependencies": { "pkg-b": "1.0.0" }
        }"#,
    );
    project_b.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    project_b.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"},"lpm":{"linker":"hoisted"}}"#,
    );
    let run_b1 = lpm(&project_b)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("install mixed workspace root=linked member=hoisted");
    assert!(run_b1.status.success());
    assert!(
        project_b
            .path()
            .join("packages/app/.lpm/hoisted-v2.json")
            .is_file(),
        "member must initially install as flat hoisted"
    );

    let run_b2 = lpm(&project_b)
        .args(["install", "--linker=linked", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("override mixed workspace with --linker=linked");
    assert!(
        run_b2.status.success(),
        "--linker=linked override failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_b2.stdout),
        String::from_utf8_lossy(&run_b2.stderr),
    );
    assert!(
        !project_b
            .path()
            .join("packages/app/.lpm/hoisted-v2.json")
            .exists(),
        "--linker=linked must relink the hoisted member to linked instead of hitting UpToDate"
    );

    // Reverting to plain `lpm install` (without --linker) must relink member back to hoisted.
    let run_b3 = lpm(&project_b)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("revert mixed workspace back to member hoisted");
    assert!(run_b3.status.success());
    assert!(
        project_b
            .path()
            .join("packages/app/.lpm/hoisted-v2.json")
            .is_file(),
        "plain install after --linker=linked override must restore member's hoisted layout"
    );

    // Contradictory CLI `--strict-hoist` against a hoisted member must NOT hit
    // sync-noop; it must fail closed with a config error.
    let run_b_bad_flag = lpm(&project_b)
        .args(["install", "--strict-hoist", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("contradictory --strict-hoist on mixed workspace with hoisted member");
    assert!(
        !run_b_bad_flag.status.success(),
        "--strict-hoist on workspace with hoisted member must fail closed instead of hitting sync-noop:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_b_bad_flag.stdout),
        String::from_utf8_lossy(&run_b_bad_flag.stderr),
    );

    // Contradictory `--no-strict-hoist` against an isolated member must also fail closed.
    project_b.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"},"lpm":{"linker":"isolated"}}"#,
    );
    let run_b_iso = lpm(&project_b)
        .args(["install", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("install mixed workspace with isolated member");
    assert!(run_b_iso.status.success());
    let run_b_bad_iso_flag = lpm(&project_b)
        .args(["install", "--no-strict-hoist", "--no-skills", "--json"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("contradictory --no-strict-hoist on mixed workspace with isolated member");
    assert!(
        !run_b_bad_iso_flag.status.success(),
        "--no-strict-hoist on workspace with isolated member must fail closed instead of hitting sync-noop:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_b_bad_iso_flag.stdout),
        String::from_utf8_lossy(&run_b_bad_iso_flag.stderr),
    );

    // Case C: workspace starts with shared `<root>/node_modules/.lpm` (`root=linked`,
    // `member=linked`). Switching root to `hoisted` and running a root-only
    // `lpm install -w pkg-b@1.0.0` must preserve `<root>/node_modules/.lpm` so
    // the linked member stays intact.
    let project_c = TempProject::empty(
        r#"{
            "name": "ws-root-w-preserve",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project_c.write_file(".npmrc", &format!("registry={}\n", mock.url()));
    project_c.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"}}"#,
    );
    let run_c1 = lpm(&project_c)
        .args(["install", "--no-skills"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("install linked workspace");
    assert!(run_c1.status.success());
    assert!(
        project_c
            .path()
            .join("packages/app/node_modules/pkg-a/index.js")
            .is_file()
    );
    project_c.write_file(
        "package.json",
        r#"{
            "name": "ws-root-w-preserve",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"],
            "lpm": { "linker": "hoisted" }
        }"#,
    );
    let run_c2 = lpm(&project_c)
        .args(["install", "-w", "pkg-b@1.0.0", "--no-skills"])
        .env("LPM_REGISTRY_URL", mock.url())
        .output()
        .expect("run root-only -w install after switching root to hoisted");
    assert!(
        run_c2.status.success(),
        "root -w install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_c2.stdout),
        String::from_utf8_lossy(&run_c2.stderr),
    );
    assert!(
        project_c
            .path()
            .join("node_modules/pkg-b/index.js")
            .is_file(),
        "root -w install must materialize pkg-b"
    );
    assert!(
        project_c
            .path()
            .join("packages/app/node_modules/pkg-a/index.js")
            .is_file(),
        "root -w hoisted install must preserve shared root .lpm store while linked members still point into it"
    );

    // `lpm doctor` on the hoisted root that intentionally kept `node_modules/.lpm`
    // for linked sibling workspace members must not warn about mixed layout.
    let doctor_c = lpm(&project_c)
        .args(["doctor", "--json"])
        .output()
        .expect("run lpm doctor on hoisted root preserving shared .lpm");
    let doctor_stdout = String::from_utf8_lossy(&doctor_c.stdout);
    assert!(
        !doctor_stdout.contains("both isolated + hoisted state present"),
        "doctor must not warn mixed layout when root .lpm is preserved for linked workspace members:\n{doctor_stdout}"
    );
}
