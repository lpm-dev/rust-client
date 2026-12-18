//! Installs that must finish however few threads tokio's blocking pool has.
//!
//! Work that holds a blocking-pool thread while it waits for other blocking
//! work deadlocks once the pool is full. A pool of one or two threads is the
//! smallest cap that exposes it.

#[allow(unused_imports)]
use crate::support;

use std::time::Duration;

use support::TempProject;
use support::lpm_with_registry;
use support::mock_registry::{MockRegistry, compute_integrity, make_tarball};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

async fn mount_registry_packages(mock: &MockRegistry, packages: &[(&str, &str)]) {
    let mut batch = Vec::with_capacity(packages.len());
    for (name, version) in packages {
        let tarball = make_tarball(name, version);
        mock.with_package(name, version, &tarball).await;
        batch.push(serde_json::json!({
            "name": name,
            "dist-tags": { "latest": version },
            "versions": {
                *version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": format!("{}/tarballs/{name}/-/{name}-{version}.tgz", mock.url()),
                        "integrity": compute_integrity(&tarball),
                    },
                    "dependencies": {}
                }
            },
            "time": { *version: "2025-01-01T00:00:00.000Z" }
        }));
    }
    mock.with_batch_metadata(batch).await;
}

/// Mounts `chain-0` → `chain-1` → … → `chain-{len - 1}`, each depending on
/// the next. Every packument is large enough to parse on the blocking pool,
/// and every one after the first answers late, so a resolver that already
/// holds a blocking thread still needs another to parse them.
async fn mount_slow_chain(mock: &MockRegistry, len: usize) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let readme = "x".repeat(100 * 1024);
    for index in 0..len {
        let name = format!("chain-{index}");
        let tarball = make_tarball(&name, "1.0.0");
        let mut metadata = mock.package_metadata(&name, "1.0.0", &tarball);
        metadata["readme"] = serde_json::json!(readme);
        if index + 1 < len {
            metadata["versions"]["1.0.0"]["dependencies"] =
                serde_json::json!({ format!("chain-{}", index + 1): "^1.0.0" });
        }
        let delay = if index == 0 { 0 } else { 200 };
        for metadata_path in [format!("/api/registry/{name}"), format!("/{name}")] {
            Mock::given(method("GET"))
                .and(path(metadata_path))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(metadata.clone())
                        .set_delay(Duration::from_millis(delay)),
                )
                .mount(mock.server())
                .await;
        }
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(&name, "1.0.0")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
            .mount(mock.server())
            .await;
    }
}

fn assert_install_succeeded(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn pubgrub_installs_finish_with_a_single_blocking_thread() {
    const CHAIN: usize = 5;
    let mock = MockRegistry::start().await;
    mount_slow_chain(&mock, CHAIN).await;
    let project = TempProject::empty(
        r#"{
  "name": "pubgrub-single-thread",
  "version": "1.0.0",
  "dependencies": { "chain-0": "^1.0.0" }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .env("LPM_MAX_BLOCKING_THREADS", "1")
        .timeout(Duration::from_secs(120))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install against the mock registry");

    assert_install_succeeded(&output, "a PubGrub install with one blocking thread");
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    for index in 0..CHAIN {
        assert!(
            lockfile.contains(&format!("chain-{index}")),
            "chain-{index} was not resolved"
        );
    }
}

#[tokio::test]
async fn pubgrub_workspace_installs_finish_with_two_blocking_threads_and_four_targets_at_once() {
    let mock = MockRegistry::start().await;
    mount_slow_chain(&mock, 4).await;
    mount_registry_packages(
        &mock,
        &[
            ("one-dep", "1.0.0"),
            ("two-dep", "1.0.0"),
            ("three-dep", "1.0.0"),
            ("four-dep", "1.0.0"),
        ],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "pubgrub-workspace-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let members = ["one", "two", "three", "four"];
    for member in members {
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name": "@fixture/{member}", "version": "1.0.0", "private": true, "dependencies": {{"chain-0": "^1.0.0", "{member}-dep": "^1.0.0"}}}}"#
            ),
        );
    }

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_RESOLVER", "pubgrub")
        .env("LPM_MAX_BLOCKING_THREADS", "2")
        .env("LPM_WORKSPACE_CONCURRENCY", "4")
        .timeout(Duration::from_secs(120))
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install against the mock registry");

    assert_install_succeeded(
        &output,
        "a PubGrub workspace install with two blocking threads",
    );
    for member in members {
        let member_dir = project.path().join("packages").join(member);
        assert!(
            member_dir
                .join("node_modules")
                .join(format!("{member}-dep"))
                .exists(),
            "{member} was not installed"
        );
    }
}

#[tokio::test]
async fn recursive_installs_and_frozen_replays_finish_with_a_single_blocking_thread() {
    let mock = MockRegistry::start().await;
    mount_registry_packages(
        &mock,
        &[
            ("shared-one", "1.0.0"),
            ("shared-two", "1.2.0"),
            ("core-only", "3.0.0"),
            ("web-only", "2.0.0"),
            ("api-only", "1.1.0"),
            ("api-extra", "4.0.0"),
        ],
    )
    .await;
    let project = TempProject::empty(
        r#"{
  "name": "single-blocking-thread-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let members: [(&str, &[&str]); 3] = [
        ("core", &["shared-one", "core-only"]),
        ("web", &["shared-one", "shared-two", "web-only"]),
        ("api", &["shared-two", "api-only", "api-extra"]),
    ];
    for (member, dependencies) in members {
        let dependencies = dependencies
            .iter()
            .map(|name| format!(r#""{name}": "*""#))
            .collect::<Vec<_>>()
            .join(", ");
        project.write_file(
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name": "@fixture/{member}", "version": "1.0.0", "private": true, "dependencies": {{ {dependencies} }}}}"#
            ),
        );
    }
    let install = |args: &[&str]| {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_MAX_BLOCKING_THREADS", "1")
            .timeout(Duration::from_secs(120))
            .args(args)
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install against the mock registry")
    };
    let assert_members_installed = |context: &str| {
        for (member, dependencies) in members {
            let node_modules = project
                .path()
                .join("packages")
                .join(member)
                .join("node_modules");
            for dependency in dependencies {
                assert!(
                    node_modules.join(dependency).join("package.json").is_file(),
                    "{context}: {member} is missing {dependency}"
                );
            }
        }
    };

    let first = install(&["install", "--recursive"]);
    assert_install_succeeded(&first, "a recursive install with one blocking thread");
    assert_members_installed("recursive install");
    for (member, _) in members {
        let member_dir = project.path().join("packages").join(member);
        std::fs::remove_dir_all(member_dir.join("node_modules")).unwrap();
        std::fs::remove_dir_all(member_dir.join(".lpm")).unwrap();
    }

    let replay = install(&["install", "--recursive", "--frozen-lockfile"]);
    assert_install_succeeded(
        &replay,
        "a frozen recursive replay with one blocking thread",
    );
    assert_members_installed("frozen recursive replay");
}
