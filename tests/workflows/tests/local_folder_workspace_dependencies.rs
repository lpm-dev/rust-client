//! Workflow contracts for a local folder copy (a `file:` dependency) that
//! depends on a workspace member: under the virtual store the copy lives in
//! the store, so the member must be linked from the copy's own entry, as a
//! live link to the member's folder that the member's own install serves.

#[allow(unused_imports)]
use crate::support;

use std::process::Output;

use support::TempProject;
use support::lpm_with_registry;
use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::symlinks_available;

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

/// How the copied folder names the workspace member.
#[derive(Clone, Copy, Debug)]
struct MemberEdge {
    field: &'static str,
    spec: &'static str,
}

const MEMBER_EDGES: [MemberEdge; 5] = [
    MemberEdge {
        field: "dependencies",
        spec: "workspace:*",
    },
    MemberEdge {
        field: "dependencies",
        spec: "file:../../../packages/lib",
    },
    MemberEdge {
        field: "dependencies",
        spec: "link:../../../packages/lib",
    },
    MemberEdge {
        field: "optionalDependencies",
        spec: "workspace:*",
    },
    MemberEdge {
        field: "peerDependencies",
        spec: "workspace:^1.0.0",
    },
];

/// A workspace whose member `app` depends on the non-member folder
/// `vendor/local/copied` through `file:`, which depends on the member `lib`
/// through `edge`. `app_dependencies` are app's other dependencies.
fn workspace(edge: MemberEdge, app_dependencies: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "copy-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 'lib';\n");
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "copied": "file:../../vendor/local/copied"{app_dependencies} }} }}"#
        ),
    );
    project.write_file(
        "vendor/local/copied/package.json",
        &format!(
            r#"{{ "name": "copied", "version": "1.0.0", "main": "index.js", "{}": {{ "@fixture/lib": "{}" }} }}"#,
            edge.field, edge.spec,
        ),
    );
    project.write_file(
        "vendor/local/copied/index.js",
        "exports.lib = require('@fixture/lib');\nexports.text = 'copied+' + exports.lib;\n",
    );
    project
}

fn install(
    project: &TempProject,
    mock: &MockRegistry,
    dir: &str,
    store_version: &str,
    args: &[&str],
) -> Output {
    lpm_with_registry(project, &mock.url())
        .env("LPM_STORE_VERSION", store_version)
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(args)
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install")
}

fn assert_succeeded(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn node_eval(project: &TempProject, dir: &str, script: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join(dir))
        .arg("-e")
        .arg(script)
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "node -e {script:?} in {dir:?} failed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn copied_text(project: &TempProject) -> String {
    node_eval(
        project,
        "packages/app",
        "process.stdout.write(require('copied').text)",
    )
}

fn remove_install_state(project: &TempProject, dir: &str) {
    for state in ["node_modules", ".lpm"] {
        let _ = std::fs::remove_dir_all(project.path().join(dir).join(state));
    }
}

#[tokio::test]
async fn a_file_folder_copy_requires_the_workspace_member_it_depends_on() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for edge in MEMBER_EDGES {
            let context = format!("{store_version}, {edge:?}");
            let project = workspace(edge, "");
            let output = install(&project, &mock, "packages/app", store_version, &[]);
            assert_succeeded(&output, &context);
            assert_eq!(copied_text(&project), "copied+lib", "{context}");
            assert!(
                project
                    .path()
                    .join("packages/app/node_modules/@fixture/lib")
                    .symlink_metadata()
                    .is_err(),
                "{context}: app doesn't declare lib, so its node_modules doesn't link it"
            );

            project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
            assert_eq!(
                copied_text(&project),
                "copied+edited",
                "{context}: the copy reaches the member's live folder"
            );

            for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, replay with {args:?}");
                remove_install_state(&project, "packages/app");
                let output = install(&project, &mock, "packages/app", store_version, args);
                assert_succeeded(&output, &step);
                assert_eq!(copied_text(&project), "copied+edited", "{step}");
            }
        }
    }
}

#[tokio::test]
async fn a_member_a_file_folder_copy_reaches_gets_its_own_install() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "lib-dep", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'lib-dep';\n")],
    )
    .await;
    for store_version in ["v2", "v3"] {
        let project = workspace(MEMBER_EDGES[0], "");
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "lib-dep": "1.0.0" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('lib-dep');\n",
        );
        let output = install(&project, &mock, "packages/app", store_version, &[]);
        assert_succeeded(&output, store_version);
        assert_eq!(copied_text(&project), "copied+lib-dep", "{store_version}");
        let app_lockfile =
            lpm_lockfile::Lockfile::read_fast(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
                .expect("read lpm.lock")
                .project_importer("packages/app")
                .expect("app's projection");
        assert!(
            app_lockfile
                .packages
                .iter()
                .all(|package| package.name != "lib-dep"),
            "{store_version}: lib's own dependency is lib's install's, not app's"
        );
        let lib = app_lockfile
            .packages
            .iter()
            .find(|package| package.name == "@fixture/lib")
            .expect("app's lockfile records the member the copy links");
        assert!(lib.dependencies.is_empty(), "{store_version}: {lib:?}");
    }
}

#[tokio::test]
async fn a_member_reached_through_a_copy_is_the_instance_the_project_links() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = workspace(MEMBER_EDGES[0], r#", "@fixture/lib": "workspace:*""#);
        project.write_file("packages/lib/index.js", LIB_SAYING_WHERE);
        let output = install(&project, &mock, "packages/app", store_version, &[]);
        assert_succeeded(&output, store_version);
        let (same, place) = lib_seen_from_app_and_copy(&project);
        assert!(same, "{store_version}: the copy's lib is app's lib");
        assert!(
            place.starts_with(project.path().join("packages/lib").canonicalize().unwrap()),
            "{store_version}: lib is linked to its folder: {}",
            place.display()
        );
    }
}

/// lib's `index.js` as an object, which only one loaded module can be,
/// saying where it was loaded from.
const LIB_SAYING_WHERE: &str =
    "module.exports = { where: __dirname, toString() { return 'lib'; } };\n";

/// Whether app and the folder it copies load one lib, and where it lives,
/// canonical, as the test's own paths are named.
fn lib_seen_from_app_and_copy(project: &TempProject) -> (bool, std::path::PathBuf) {
    let seen = node_eval(
        project,
        "packages/app",
        "const lib = require('@fixture/lib'); const reached = require('copied').lib; \
         process.stdout.write(JSON.stringify([lib === reached, lib.where, reached.where]))",
    );
    let (same, from_app, from_copy): (bool, String, String) = serde_json::from_str(&seen).unwrap();
    assert_eq!(from_app, from_copy, "{seen}");
    (same, std::fs::canonicalize(from_app).unwrap())
}

/// A workspace whose app declares the folder `packages/app/copied` in
/// `field` through `file:`; the folder depends on the member lib through
/// `workspace:*`. Under store v1 the copy's files are symlinked from where
/// they live, inside the app, so the app's own link to lib serves them.
fn workspace_with_a_copy_inside_the_app(field: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "copy-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 'lib';\n");
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{ "name": "@fixture/app", "version": "1.0.0", "{field}": {{ "copied": "file:./copied" }} }}"#
        ),
    );
    project.write_file(
        "packages/app/copied/package.json",
        r#"{ "name": "copied", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/app/copied/index.js",
        "exports.text = 'copied+' + require('@fixture/lib');\n",
    );
    project
}

#[tokio::test]
async fn a_folder_copy_under_store_v1_still_finds_the_member_through_the_projects_link() {
    if !symlinks_available() {
        return;
    }
    let mock = MockRegistry::start().await;
    let project = workspace_with_a_copy_inside_the_app("dependencies");
    let output = install(&project, &mock, "packages/app", "v1", &[]);
    assert_succeeded(&output, "v1");
    assert_eq!(copied_text(&project), "copied+lib");

    for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
        let step = format!("v1 replay with {args:?}");
        remove_install_state(&project, "packages/app");
        let output = install(&project, &mock, "packages/app", "v1", args);
        assert_succeeded(&output, &step);
        assert_eq!(copied_text(&project), "copied+lib", "{step}");
    }
}

#[tokio::test]
async fn a_virtual_store_install_over_a_store_v1_lockfile_links_the_member_a_copy_needs() {
    if !symlinks_available() {
        return;
    }
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = workspace_with_a_copy_inside_the_app("dependencies");
        assert_succeeded(&install(&project, &mock, "packages/app", "v1", &[]), "v1");
        remove_install_state(&project, "packages/app");
        let output = install(&project, &mock, "packages/app", store_version, &[]);
        assert_succeeded(&output, store_version);
        assert_eq!(copied_text(&project), "copied+lib", "{store_version}");

        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let step = format!("{store_version}, {args:?}");
            let project = workspace_with_a_copy_inside_the_app("dependencies");
            assert_succeeded(&install(&project, &mock, "packages/app", "v1", &[]), "v1");
            remove_install_state(&project, "packages/app");
            let output = install(&project, &mock, "packages/app", store_version, args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success()
                    && stderr.contains("doesn't link the workspace members the copied folder")
                    && stderr.contains("as store v1 writes it")
                    && stderr.contains("lpm install"),
                "{step}: the lockfile lacks the copy's link to lib, and says how to repair it\nstderr: {stderr}"
            );
        }
    }
}

#[tokio::test]
async fn a_store_v1_replay_leaves_out_the_member_only_an_omitted_copy_needs() {
    if !symlinks_available() {
        return;
    }
    let mock = MockRegistry::start().await;
    for args in [
        &["--omit=dev"][..],
        &["--frozen-lockfile", "--omit=dev"][..],
        &["--offline", "--omit=dev"][..],
    ] {
        let project = workspace_with_a_copy_inside_the_app("devDependencies");
        assert_succeeded(&install(&project, &mock, "packages/app", "v1", &[]), "v1");
        remove_install_state(&project, "packages/app");
        let output = install(&project, &mock, "packages/app", "v1", args);
        assert_succeeded(&output, &format!("{args:?}"));
        assert!(
            project
                .path()
                .join("packages/app/node_modules/@fixture/lib")
                .symlink_metadata()
                .is_err(),
            "{args:?}: the omitted dev copy's member isn't linked"
        );
    }
}

#[tokio::test]
async fn a_copy_reaching_a_member_with_a_local_tarball_dependency_links_the_member() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "packed-dep", "version": "1.0.0", "main": "packed.js" }),
        &[("packed.js", b"module.exports = 'tarball';\n")],
    );
    for store_version in ["v2", "v3"] {
        for edge in &MEMBER_EDGES[..3] {
            let context = format!("{store_version}, {edge:?}");
            let project = workspace(*edge, "");
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "packed-dep": "file:./packed-dep.tgz" } }"#,
            );
            std::fs::write(project.path().join("packages/lib/packed-dep.tgz"), &tarball).unwrap();
            project.write_file(
                "packages/lib/index.js",
                "module.exports = require('packed-dep');\n",
            );
            for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, {args:?}");
                remove_install_state(&project, "packages/app");
                let output = install(&project, &mock, "packages/app", store_version, args);
                assert_succeeded(&output, &step);
                assert_eq!(copied_text(&project), "copied+tarball", "{step}");
            }
        }
    }
}

#[tokio::test]
async fn strict_peer_replay_accepts_the_member_a_copy_peers_on_through_any_protocol() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for spec in [
            "workspace:^1.0.0",
            "link:../../../packages/lib",
            "file:../../../packages/lib",
        ] {
            let project = workspace(
                MemberEdge {
                    field: "peerDependencies",
                    spec,
                },
                r#"}, "lpm": { "strictPeerDependencies": true"#,
            );
            for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{store_version}, {spec}, {args:?}");
                remove_install_state(&project, "packages/app");
                let output = install(&project, &mock, "packages/app", store_version, args);
                assert_succeeded(&output, &step);
                assert_eq!(copied_text(&project), "copied+lib", "{step}");
            }
        }
    }
}

#[tokio::test]
async fn an_injected_member_links_the_member_it_reaches_without_walking_into_it() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "packed-dep", "version": "1.0.0", "main": "packed.js" }),
        &[("packed.js", b"module.exports = 'tarball';\n")],
    );
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "inject-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        // lib's local tarball is no spec app's graph can hold: only lib's own
        // install, which a link leaves to lib, reads it.
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "packed-dep": "file:./packed-dep.tgz" } }"#,
        );
        std::fs::write(project.path().join("packages/lib/packed-dep.tgz"), &tarball).unwrap();
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('packed-dep');\n",
        );
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
        );
        project.write_file(
            "packages/core/index.js",
            "module.exports = 'core+' + require('@fixture/lib');\n",
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/core": "workspace:*" }, "dependenciesMeta": { "@fixture/core": { "injected": true } } }"#,
        );
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let step = format!("{store_version}, {args:?}");
            remove_install_state(&project, "packages/app");
            let output = install(&project, &mock, "packages/app", store_version, args);
            assert_succeeded(&output, &step);
            assert_eq!(
                node_eval(
                    &project,
                    "packages/app",
                    "process.stdout.write(require('@fixture/core'))"
                ),
                "core+tarball",
                "{step}"
            );
            assert!(
                std::fs::symlink_metadata(
                    project
                        .path()
                        .join("packages/app/node_modules/@fixture/lib")
                )
                .is_err(),
                "{step}: app declares no lib, so it gets no link to it"
            );
        }
    }
}

#[tokio::test]
async fn a_copy_reaching_a_member_the_project_injects_installs_and_replays() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for edge in &MEMBER_EDGES[..3] {
            for injection in ["dependenciesMeta", "injectWorkspacePackages"] {
                let project = if injection == "dependenciesMeta" {
                    workspace(
                        *edge,
                        r#", "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true }"#,
                    )
                } else {
                    let project = workspace(*edge, r#", "@fixture/lib": "workspace:*""#);
                    project.write_file(
                        "pnpm-workspace.yaml",
                        "packages:\n  - \"packages/*\"\ninjectWorkspacePackages: true\n",
                    );
                    project
                };
                project.write_file("packages/lib/index.js", LIB_SAYING_WHERE);
                for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
                    let step = format!("{store_version}, {}, {injection}, {args:?}", edge.spec);
                    remove_install_state(&project, "packages/app");
                    let output = install(&project, &mock, "packages/app", store_version, args);
                    assert_succeeded(&output, &step);
                    assert_eq!(copied_text(&project), "copied+lib", "{step}");
                    let (same, place) = lib_seen_from_app_and_copy(&project);
                    assert!(
                        same,
                        "{step}: the copied folder reaches the copy of lib the project installs"
                    );
                    assert!(
                        !place.starts_with(
                            project.path().join("packages/lib").canonicalize().unwrap()
                        ),
                        "{step}: lib is a copy: {}",
                        place.display()
                    );
                }
            }
        }
    }
}

async fn mount_versioned_package(mock: &MockRegistry, name: &str, versions: &[&str]) {
    let mut ver_map = serde_json::Map::new();
    let mut tarballs = Vec::new();
    for &version in versions {
        let main = format!("module.exports = '{version}';\n");
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": name, "version": version, "main": "index.js" }),
            &[("index.js", main.as_bytes())],
        );
        ver_map.insert(
            version.to_string(),
            serde_json::json!({
                "name": name,
                "version": version,
                "main": "index.js",
                "dist": {
                    "tarball": mock.tarball_url(name, version),
                    "integrity": support::mock_registry::compute_integrity(&tarball),
                },
            }),
        );
        tarballs.push((version, tarball));
    }
    mock.with_package_metadata_and_tarballs(
        name,
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": versions.last().copied().unwrap() },
            "versions": ver_map,
        }),
        &tarballs,
    )
    .await;
}

#[tokio::test]
async fn file_folder_dependencies_resolve_own_versions_without_leaking_to_project_root() {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "debug-pkg", &["2.6.9", "3.2.7", "4.3.4"]).await;
    mount_versioned_package(&mock, "ms-pkg", &["2.0.0"]).await;

    // Case 1: file folder pins debug-pkg@2.6.9 while project pins debug-pkg@4.3.4.
    let project = TempProject::empty(
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "folder-a": "file:./vendor/a",
                "debug-pkg": "4.3.4"
            }
        }"#,
    );
    project.write_file(
        "vendor/a/package.json",
        r#"{
            "name": "folder-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "debug-pkg": "2.6.9",
                "ms-pkg": "2.0.0"
            }
        }"#,
    );
    project.write_file(
        "vendor/a/index.js",
        "module.exports = require('debug-pkg') + '+' + require('ms-pkg');\n",
    );

    let out = install(&project, &mock, "", "v2", &[]);
    assert_succeeded(
        &out,
        "initial install with file folder and root version conflict",
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('debug-pkg'))"),
        "4.3.4",
        "project root must keep its own declared version"
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('folder-a'))"),
        "2.6.9+2.0.0",
        "file folder must load its own pinned version instead of the project root's"
    );
    assert!(
        std::fs::symlink_metadata(project.path().join("node_modules/ms-pkg")).is_err(),
        "file folder dependency must not leak into project top-level node_modules after install"
    );
    let install_entries: Vec<String> = {
        let mut names: Vec<String> = std::fs::read_dir(project.path().join("node_modules"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        names
    };
    assert!(
        !install_entries.iter().any(|n| n.starts_with("lpm-local-")),
        "synthetic local roots must never appear in node_modules: {install_entries:?}"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert!(
        !lock
            .root_resolutions
            .keys()
            .any(|k| k.starts_with("lpm-local-")),
        "synthetic local roots must never leak into lockfile root_resolutions"
    );
    assert!(
        !lock.root_resolutions.contains_key("ms-pkg"),
        "file folder dependency must not leak into lockfile root_resolutions"
    );

    // Replay with `lpm ci` must produce the exact same node_modules and runtime behavior.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let ci_out = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path())
        .arg("ci")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run lpm ci");
    assert_succeeded(&ci_out, "lpm ci replay with file folder");
    let ci_entries: Vec<String> = {
        let mut names: Vec<String> = std::fs::read_dir(project.path().join("node_modules"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        install_entries, ci_entries,
        "lpm install and lpm ci must produce identical top-level node_modules"
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('folder-a'))"),
        "2.6.9+2.0.0",
        "lpm ci must preserve file folder's own pinned dependency version"
    );

    // Case 2: two file folders pin different versions and project declares neither.
    let two_folders = TempProject::empty(
        r#"{
            "name": "app2",
            "version": "1.0.0",
            "dependencies": {
                "folder-a": "file:./vendor/a",
                "folder-b": "file:./vendor/b"
            }
        }"#,
    );
    two_folders.write_file(
        "vendor/a/package.json",
        r#"{ "name": "folder-a", "version": "1.0.0", "main": "index.js", "dependencies": { "debug-pkg": "2.6.9" } }"#,
    );
    two_folders.write_file(
        "vendor/a/index.js",
        "module.exports = require('debug-pkg');\n",
    );
    two_folders.write_file(
        "vendor/b/package.json",
        r#"{ "name": "folder-b", "version": "1.0.0", "main": "index.js", "dependencies": { "debug-pkg": "3.2.7" } }"#,
    );
    two_folders.write_file(
        "vendor/b/index.js",
        "module.exports = require('debug-pkg');\n",
    );

    let out2 = install(&two_folders, &mock, "", "v2", &[]);
    assert_succeeded(
        &out2,
        "install with two file folders pinning distinct versions",
    );
    assert_eq!(
        node_eval(
            &two_folders,
            "",
            "process.stdout.write(require('folder-a'))"
        ),
        "2.6.9"
    );
    assert_eq!(
        node_eval(
            &two_folders,
            "",
            "process.stdout.write(require('folder-b'))"
        ),
        "3.2.7"
    );
    assert!(
        std::fs::symlink_metadata(two_folders.path().join("node_modules/debug-pkg")).is_err(),
        "undeclared folder dependency must not leak to top-level node_modules"
    );
}

#[tokio::test]
async fn injected_workspace_copy_keeps_its_own_dependency_version_when_consumer_pins_another() {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "debug-pkg", &["2.6.9", "4.3.4"]).await;

    let project = TempProject::empty(
        r#"{ "name": "inj-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "debug-pkg": "2.6.9" } }"#,
    );
    project.write_file(
        "packages/lib/index.js",
        "module.exports = require('debug-pkg');\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@fixture/app",
            "version": "1.0.0",
            "dependencies": {
                "@fixture/lib": "workspace:*",
                "debug-pkg": "4.3.4"
            },
            "dependenciesMeta": {
                "@fixture/lib": { "injected": true }
            }
        }"#,
    );

    let out = install(&project, &mock, "packages/app", "v2", &[]);
    assert_succeeded(
        &out,
        "install injected workspace copy with conflicting dep version",
    );
    assert_eq!(
        node_eval(
            &project,
            "packages/app",
            "process.stdout.write(require('debug-pkg'))"
        ),
        "4.3.4"
    );
    assert_eq!(
        node_eval(
            &project,
            "packages/app",
            "process.stdout.write(require('@fixture/lib'))"
        ),
        "2.6.9",
        "injected workspace copy must load its own pinned dependency version"
    );
}

#[tokio::test]
async fn local_file_folder_sibling_peer_scope_multi_folder_intersection_and_lpm_local_name() {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "rx-core", &["1.0.0", "3.0.0"]).await;
    mount_versioned_package(&mock, "shared-peer", &["1.0.0", "2.0.0"]).await;
    mount_versioned_package(&mock, "lpm-local-widget", &["1.0.0"]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "rx-bridge",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'bridge:' + require('rx-core');\n",
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "host-app",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "3.0.0",
                "lpm-local-widget": "1.0.0",
                "folder-a": "file:./vendor/a",
                "folder-b": "file:./vendor/b"
            }
        }"#,
    );
    project.write_file(
        "vendor/a/package.json",
        r#"{
            "name": "folder-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "1.0.0",
                "rx-bridge": "1.0.0"
            },
            "peerDependencies": {
                "shared-peer": "*"
            }
        }"#,
    );
    project.write_file(
        "vendor/a/index.js",
        "module.exports = require('rx-bridge') + '|' + require('shared-peer');\n",
    );
    project.write_file(
        "vendor/b/package.json",
        r#"{
            "name": "folder-b",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": {
                "shared-peer": "1.0.0"
            }
        }"#,
    );
    project.write_file(
        "vendor/b/index.js",
        "module.exports = require('shared-peer');\n",
    );

    let out = install(&project, &mock, "", "v2", &[]);
    assert_succeeded(
        &out,
        "install with file-folder sibling peer scope, multi-folder peer intersection, and lpm-local-* real dep",
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('rx-core'))"),
        "3.0.0",
        "host must keep rx-core@3.0.0"
    );
    assert_eq!(
        node_eval(
            &project,
            "",
            "process.stdout.write(require('lpm-local-widget'))"
        ),
        "1.0.0",
        "a real package named lpm-local-* must not be treated as a synthetic root"
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('folder-a'))"),
        "bridge:1.0.0|1.0.0",
        "file folder's own dep must act as sibling peer scope for rx-bridge, and multi-folder peer ranges must intersect to shared-peer@1.0.0"
    );
    assert_eq!(
        node_eval(&project, "", "process.stdout.write(require('folder-b'))"),
        "1.0.0",
        "folder-b must load intersected shared-peer@1.0.0"
    );
}

#[tokio::test]
async fn injected_copy_and_file_folder_peer_scope_enforces_ranges_propagates_transitively_and_chains_siblings()
 {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "rx-core", &["17.0.0", "18.0.0", "19.0.0"]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "bridge-v19",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "^19.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'v19:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "bridge-any",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'any:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "uikit-wrap",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "bridge-any": "1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'uikit(' + require('bridge-any') + ')';\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-redux",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'redux:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "mini-toolkit",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "mini-redux": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'toolkit(' + require('rx-core') + '+' + require('mini-redux') + ')';\n",
        )],
    )
    .await;

    // Part A + B: Injected workspace copy `ui` pins rx-core@17, depends on
    // `bridge-v19` (range ^19 -> must keep host's 19.0.0!) AND `uikit-wrap -> bridge-any`
    // (transitive descendant -> must receive ui's 17.0.0!).
    let ws = TempProject::empty(
        r#"{ "name": "injected-scope-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    ws.write_file(
        "packages/ui/package.json",
        r#"{
            "name": "@fixture/ui",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "bridge-v19": "1.0.0",
                "uikit-wrap": "1.0.0"
            }
        }"#,
    );
    ws.write_file(
        "packages/ui/index.js",
        "module.exports = require('bridge-v19') + '|' + require('uikit-wrap');\n",
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@fixture/app",
            "version": "1.0.0",
            "dependencies": {
                "@fixture/ui": "workspace:*",
                "rx-core": "19.0.0",
                "uikit-wrap": "1.0.0"
            },
            "dependenciesMeta": {
                "@fixture/ui": { "injected": true }
            }
        }"#,
    );
    let out_ws = install(&ws, &mock, "packages/app", "v2", &[]);
    assert_succeeded(
        &out_ws,
        "install injected workspace copy with incompatible range and transitive descendant",
    );
    assert_eq!(
        node_eval(
            &ws,
            "packages/app",
            "process.stdout.write(require('uikit-wrap'))"
        ),
        "uikit(any:19.0.0)",
        "host app's own uikit-wrap must keep host's rx-core@19.0.0"
    );
    assert_eq!(
        node_eval(
            &ws,
            "packages/app",
            "process.stdout.write(require('@fixture/ui'))"
        ),
        "v19:19.0.0|uikit(any:17.0.0)",
        "bridge-v19 must reject incompatible rx-core@17 and keep 19, while transitive uikit-wrap -> bridge-any must receive ui's rx-core@17"
    );

    // Part C: Local file: folder with chained sibling peers `{ rx-core@17, mini-redux, mini-toolkit }`
    // vs host `{ rx-core@18, mini-redux, mini-toolkit }`.
    let chained = TempProject::empty(
        r#"{
            "name": "chained-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "mini-redux": "1.0.0",
                "mini-toolkit": "1.0.0",
                "local-lib": "file:./vendor/lib"
            }
        }"#,
    );
    chained.write_file(
        "vendor/lib/package.json",
        r#"{
            "name": "local-lib",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "mini-redux": "1.0.0",
                "mini-toolkit": "1.0.0"
            }
        }"#,
    );
    chained.write_file(
        "vendor/lib/index.js",
        "module.exports = require('mini-toolkit');\n",
    );
    let out_chain = install(&chained, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_chain,
        "install local file folder with chained sibling peers",
    );
    assert_eq!(
        node_eval(
            &chained,
            "",
            "process.stdout.write(require('mini-toolkit'))"
        ),
        "toolkit(18.0.0+redux:18.0.0)",
        "host mini-toolkit must keep host rx-core@18"
    );
    assert_eq!(
        node_eval(&chained, "", "process.stdout.write(require('local-lib'))"),
        "toolkit(17.0.0+redux:17.0.0)",
        "local file folder's mini-toolkit must bind to the folder's cloned mini-redux bound to rx-core@17"
    );
}

#[tokio::test]
async fn local_folder_sibling_peer_scope_handles_multi_scope_wrappers_nested_sibling_chains_and_prunes_orphans()
 {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "rx-core", &["17.0.0", "18.0.0", "19.0.0"]).await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "bridge-any",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[("index.js", b"module.exports = require('rx-core');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrap-folder",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "bridge-any": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('bridge-any');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrap-own-18",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "rx-core": "18.0.0", "bridge-any": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('bridge-any');\n")],
    )
    .await;
    // Reverse-alphabetical nested sibling chain (`a-toolkit` peers on `z-redux`,
    // `z-redux` peers on `rx-core`) inside a wrapper `chain-wrap`.
    mock.with_manifest_package(
        serde_json::json!({
            "name": "z-redux",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'redux:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "a-toolkit",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "z-redux": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'toolkit(' + require('rx-core') + '+' + require('z-redux') + ')';\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "chain-wrap",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "a-toolkit": "1.0.0", "z-redux": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('a-toolkit');\n")],
    )
    .await;

    // Part A: Two sibling wrappers inside one folder sharing `bridge-any` under
    // different scopes (folder's `rx-core@17` vs `wrap-own-18`'s `rx-core@18`).
    let multi_scope = TempProject::empty(
        r#"{
            "name": "multi-scope-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "19.0.0",
                "bridge-any": "1.0.0",
                "local-pkg": "file:./vendor/pkg"
            }
        }"#,
    );
    multi_scope.write_file(
        "vendor/pkg/package.json",
        r#"{
            "name": "local-pkg",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "wrap-folder": "1.0.0",
                "wrap-own-18": "1.0.0"
            }
        }"#,
    );
    multi_scope.write_file(
        "vendor/pkg/index.js",
        "module.exports = require('wrap-folder') + '|' + require('wrap-own-18');\n",
    );
    let out_multi = install(&multi_scope, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_multi,
        "install folder with two wrappers sharing bridge-any under distinct scopes",
    );
    assert_eq!(
        node_eval(
            &multi_scope,
            "",
            "process.stdout.write(require('bridge-any'))"
        ),
        "19.0.0",
        "host bridge-any must keep host rx-core@19.0.0"
    );
    assert_eq!(
        node_eval(
            &multi_scope,
            "",
            "process.stdout.write(require('local-pkg'))"
        ),
        "17.0.0|18.0.0",
        "wrap-folder must get folder's rx-core@17 and wrap-own-18 must get its own rx-core@18"
    );
    lpm_lockfile::Lockfile::read_from_file(&multi_scope.path().join("lpm.lock"))
        .expect("lockfile must pass strict graph reachability validation");

    // Part B: Nested reverse-alphabetical sibling chain `chain-wrap -> {a-toolkit, z-redux}`
    // under folder `rx-core@17` alongside host `rx-core@18` + `a-toolkit` + `z-redux`.
    // Also confirms intermediate clones from multi-pass convergence are pruned before lockfile write.
    let nested = TempProject::empty(
        r#"{
            "name": "nested-chain-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "a-toolkit": "1.0.0",
                "z-redux": "1.0.0",
                "local-nested": "file:./vendor/nested"
            }
        }"#,
    );
    nested.write_file(
        "vendor/nested/package.json",
        r#"{
            "name": "local-nested",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "chain-wrap": "1.0.0"
            }
        }"#,
    );
    nested.write_file(
        "vendor/nested/index.js",
        "module.exports = require('chain-wrap');\n",
    );
    let out_nested = install(&nested, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_nested,
        "install folder with nested reverse-alphabetical sibling peer chain",
    );
    assert_eq!(
        node_eval(&nested, "", "process.stdout.write(require('a-toolkit'))"),
        "toolkit(18.0.0+redux:18.0.0)",
        "host a-toolkit must keep host rx-core@18.0.0"
    );
    assert_eq!(
        node_eval(&nested, "", "process.stdout.write(require('local-nested'))"),
        "toolkit(17.0.0+redux:17.0.0)",
        "nested chain-wrap must converge a-toolkit to z-redux bound to folder's rx-core@17.0.0"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&nested.path().join("lpm.lock"))
        .expect("lockfile must pass strict graph reachability validation with no orphaned intermediate clones");
    let toolkit_count = lock
        .packages
        .iter()
        .filter(|p| p.name == "a-toolkit")
        .count();
    assert_eq!(
        toolkit_count, 2,
        "orphaned intermediate a-toolkit clone must be pruned (expected 2 rows: host + folder)"
    );
}

#[tokio::test]
async fn local_folder_preserves_host_shared_siblings_across_passes_and_wires_mutual_peer_siblings()
{
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "rx-core", &["17.0.0", "18.0.0"]).await;

    // Reverse-alphabetical siblings (`a-toolkit` peers `z-redux` + `rx-core`, `z-redux` peers `rx-core`)
    // shared with an external host dependency `host-lib -> {a-toolkit, z-redux}` (not linked at root).
    mock.with_manifest_package(
        serde_json::json!({
            "name": "z-redux",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'redux:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "a-toolkit",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "z-redux": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'toolkit(' + require('rx-core') + '+' + require('z-redux') + ')';\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "host-lib",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "a-toolkit": "1.0.0", "z-redux": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('a-toolkit');\n")],
    )
    .await;

    // Mutually peering siblings (`cyc-a` peers `rx-core` + `cyc-b`, `cyc-b` peers `cyc-a`).
    mock.with_manifest_package(
        serde_json::json!({
            "name": "cyc-a",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "cyc-b": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.rx = () => require('rx-core');\nexports.hop = (n) => n <= 0 ? [require('rx-core')] : [require('rx-core'), ...require('cyc-b').hop(n - 1)];\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "cyc-b",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "cyc-a": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.hop = (n) => n <= 0 ? [require('cyc-a').rx()] : [require('cyc-a').rx(), ...require('cyc-a').hop(n - 1)];\n",
        )],
    )
    .await;

    // Part A: `host-lib -> {a-toolkit, z-redux}` is NOT linked at root; only `host-lib`
    // and `vendor/pkg` share `a-toolkit` / `z-redux`. Pass 1+ must NEVER mutate `host-lib`'s
    // `a-toolkit` in place.
    let shared_host = TempProject::empty(
        r#"{
            "name": "shared-host-lib",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "host-lib": "1.0.0",
                "local-pkg": "file:./vendor/pkg"
            }
        }"#,
    );
    shared_host.write_file(
        "vendor/pkg/package.json",
        r#"{
            "name": "local-pkg",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "a-toolkit": "1.0.0",
                "z-redux": "1.0.0"
            }
        }"#,
    );
    shared_host.write_file(
        "vendor/pkg/index.js",
        "module.exports = require('a-toolkit');\n",
    );
    let out_shared = install(&shared_host, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_shared,
        "install host-lib sharing siblings with local file folder",
    );
    assert_eq!(
        node_eval(
            &shared_host,
            "",
            "process.stdout.write(require('host-lib'))"
        ),
        "toolkit(18.0.0+redux:18.0.0)",
        "host-lib must retain rx-core@18.0.0 and must not be mutated in place by folder specialization"
    );
    assert_eq!(
        node_eval(
            &shared_host,
            "",
            "process.stdout.write(require('local-pkg'))"
        ),
        "toolkit(17.0.0+redux:17.0.0)",
        "local file folder must get its own rx-core@17.0.0 toolkit+redux pair"
    );
    lpm_lockfile::Lockfile::read_from_file(&shared_host.path().join("lpm.lock"))
        .expect("lockfile must pass strict graph reachability validation");

    // Part B: Mutually peering siblings `{cyc-a, cyc-b}` inside a `file:` folder
    // (`rx-core@17`) alongside host (`rx-core@18`, `cyc-a`, `cyc-b`). Every alternating
    // `a -> b -> a -> ...` hop inside the folder must stay on `17.0.0`, while host stays on `18.0.0`.
    let mutual = TempProject::empty(
        r#"{
            "name": "mutual-folder-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "cyc-a": "1.0.0",
                "cyc-b": "1.0.0",
                "local-cyc": "file:./vendor/cyc"
            }
        }"#,
    );
    mutual.write_file(
        "vendor/cyc/package.json",
        r#"{
            "name": "local-cyc",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "cyc-a": "1.0.0",
                "cyc-b": "1.0.0"
            }
        }"#,
    );
    mutual.write_file(
        "vendor/cyc/index.js",
        "module.exports = require('cyc-a').hop(6).join(',');\n",
    );
    let out_mutual = install(&mutual, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_mutual,
        "install local file folder with mutually peering sibling cycle",
    );
    assert_eq!(
        node_eval(
            &mutual,
            "",
            "process.stdout.write(require('cyc-a').hop(6).join(','))"
        ),
        "18.0.0,18.0.0,18.0.0,18.0.0,18.0.0,18.0.0,18.0.0",
        "host mutually peering siblings must stay on rx-core@18.0.0 across all alternating hops"
    );
    assert_eq!(
        node_eval(&mutual, "", "process.stdout.write(require('local-cyc'))"),
        "17.0.0,17.0.0,17.0.0,17.0.0,17.0.0,17.0.0,17.0.0",
        "folder mutually peering siblings must form a closed cohort on rx-core@17.0.0 across all alternating hops"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&mutual.path().join("lpm.lock"))
        .expect("mutual-peer folder lockfile must pass strict graph reachability validation");
    let cyc_a_count = lock.packages.iter().filter(|p| p.name == "cyc-a").count();
    let cyc_b_count = lock.packages.iter().filter(|p| p.name == "cyc-b").count();
    assert_eq!(
        cyc_a_count, 2,
        "expected exactly 2 cyc-a instances (host + folder)"
    );
    assert_eq!(
        cyc_b_count, 2,
        "expected exactly 2 cyc-b instances (host + folder)"
    );
}

#[tokio::test]
async fn local_folder_mutual_peer_cohort_skips_identical_clones_separates_versions_and_converges_nested_children()
 {
    let mock = MockRegistry::start().await;
    mount_versioned_package(&mock, "rx-core", &["17.0.0", "18.0.0"]).await;

    // 1. Conflict-free mutual peers with a dependency helper peering on rx-core.
    mock.with_manifest_package(
        serde_json::json!({
            "name": "peer-helper",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[("index.js", b"module.exports = require('rx-core');\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "same-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "peer-helper": "1.0.0" },
            "peerDependencies": { "same-b": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.val = () => require('peer-helper');\nexports.check = () => require('peer-helper') + '+' + require('same-b').val();\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "same-b",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "same-a": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.val = () => require('same-a').val();\n",
        )],
    )
    .await;

    // Part A: Identical host + `file:` folder context (`rx-core@18.0.0`, `same-a`, `same-b`)
    // must produce ZERO duplicate clones (1 same-a, 1 same-b, 1 peer-helper) and work in v1 & v2 stores.
    for store_ver in ["v2", "v1"] {
        let identical = TempProject::empty(
            r#"{
                "name": "identical-mutual-host",
                "version": "1.0.0",
                "dependencies": {
                    "rx-core": "18.0.0",
                    "same-a": "1.0.0",
                    "same-b": "1.0.0",
                    "local-same": "file:./vendor/same"
                }
            }"#,
        );
        identical.write_file(
            "vendor/same/package.json",
            r#"{
                "name": "local-same",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {
                    "rx-core": "18.0.0",
                    "same-a": "1.0.0",
                    "same-b": "1.0.0"
                }
            }"#,
        );
        identical.write_file(
            "vendor/same/index.js",
            "module.exports = require('same-a').check();\n",
        );
        let out = install(&identical, &mock, "", store_ver, &[]);
        assert_succeeded(
            &out,
            &format!("install conflict-free mutual peer folder ({store_ver})"),
        );
        assert_eq!(
            node_eval(
                &identical,
                "",
                "process.stdout.write(require('local-same'))"
            ),
            "18.0.0+18.0.0"
        );
        let lock = lpm_lockfile::Lockfile::read_from_file(&identical.path().join("lpm.lock"))
            .expect("lockfile must validate");
        assert_eq!(
            lock.packages.iter().filter(|p| p.name == "same-a").count(),
            1,
            "{store_ver}: conflict-free mutual peers must not create duplicate same-a clones"
        );
        assert_eq!(
            lock.packages.iter().filter(|p| p.name == "same-b").count(),
            1,
            "{store_ver}: conflict-free mutual peers must not create duplicate same-b clones"
        );
    }

    // 2. Two wrappers sharing `pair-a@1.0.0` paired with different `pair-b` versions (`1.0.0` vs `2.0.0`).
    mock.with_manifest_package(
        serde_json::json!({
            "name": "pair-a",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "pair-b": ">=1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.rx = () => require('rx-core');\nexports.info = () => require('rx-core') + '+' + require('pair-b').tag();\n",
        )],
    )
    .await;
    // Mount pair-b@1.0.0 and pair-b@2.0.0 via multi-version packument.
    {
        let mut versions = serde_json::Map::new();
        let mut time = serde_json::Map::new();
        for (ver, tag) in [("1.0.0", "b1"), ("2.0.0", "b2")] {
            let pkg_json = serde_json::json!({
                "name": "pair-b",
                "version": ver,
                "main": "index.js",
                "peerDependencies": { "pair-a": "^1.0.0" }
            });
            let idx = format!("exports.tag = () => '{tag}:' + require('pair-a').rx();\n");
            let tb = make_tarball_from_pkg_json(pkg_json.clone(), &[("index.js", idx.as_bytes())]);
            let integrity = support::mock_registry::compute_integrity(&tb);
            mock.register_tarball_integrity("pair-b", ver, integrity.clone());
            versions.insert(
                ver.to_string(),
                serde_json::json!({
                    "name": "pair-b",
                    "version": ver,
                    "main": "index.js",
                    "peerDependencies": { "pair-a": "^1.0.0" },
                    "dist": {
                        "tarball": mock.tarball_url("pair-b", ver),
                        "integrity": integrity
                    }
                }),
            );
            time.insert(
                ver.to_string(),
                serde_json::json!("2025-01-01T00:00:00.000Z"),
            );
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(MockRegistry::tarball_path(
                    "pair-b", ver,
                )))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .set_body_bytes(tb)
                        .insert_header("content-type", "application/octet-stream"),
                )
                .mount(mock.server())
                .await;
        }
        let meta = serde_json::json!({
            "name": "pair-b",
            "dist-tags": { "latest": "2.0.0" },
            "versions": versions,
            "time": time
        });
        mock.with_npm_documents(&meta).await;
    }
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrap-b1",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "pair-a": "1.0.0", "pair-b": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('pair-a').info();\n")],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "wrap-b2",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "pair-a": "1.0.0", "pair-b": "2.0.0" }
        }),
        &[("index.js", b"module.exports = require('pair-a').info();\n")],
    )
    .await;

    // Part B: Two wrappers inside one folder sharing `pair-a@1.0.0` with distinct
    // `pair-b@1.0.0` vs `pair-b@2.0.0` must produce distinct cohort IDs without colliding.
    let diff_pair = TempProject::empty(
        r#"{
            "name": "diff-pair-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "pair-a": "1.0.0",
                "pair-b": "2.0.0",
                "local-diff": "file:./vendor/diff"
            }
        }"#,
    );
    diff_pair.write_file(
        "vendor/diff/package.json",
        r#"{
            "name": "local-diff",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "wrap-b1": "1.0.0",
                "wrap-b2": "1.0.0"
            }
        }"#,
    );
    diff_pair.write_file(
        "vendor/diff/index.js",
        "module.exports = require('wrap-b1') + '|' + require('wrap-b2');\n",
    );
    let out_diff = install(&diff_pair, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_diff,
        "install folder with two cohorts sharing pair-a with different pair-b versions",
    );
    assert_eq!(
        node_eval(
            &diff_pair,
            "",
            "process.stdout.write(require('local-diff'))"
        ),
        "17.0.0+b1:17.0.0|17.0.0+b2:17.0.0",
        "cohorts sharing pair-a with different pair-b versions must have distinct cohort IDs"
    );
    assert_eq!(
        node_eval(
            &diff_pair,
            "",
            "process.stdout.write(require('pair-a').info())"
        ),
        "18.0.0+b2:18.0.0",
        "host pair-a must keep host rx-core@18.0.0"
    );
    lpm_lockfile::Lockfile::read_from_file(&diff_pair.path().join("lpm.lock"))
        .expect("diff-pair lockfile must validate");

    // 3. Cohort member `nest-a` depending on nested reverse-alphabetical siblings `{a-toolkit, z-redux}`.
    mock.with_manifest_package(
        serde_json::json!({
            "name": "z-redux",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*" }
        }),
        &[(
            "index.js",
            b"module.exports = 'redux:' + require('rx-core');\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "a-toolkit",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "rx-core": "*", "z-redux": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"module.exports = 'toolkit(' + require('rx-core') + '+' + require('z-redux') + ')';\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "nest-a",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "a-toolkit": "1.0.0", "z-redux": "1.0.0" },
            "peerDependencies": { "rx-core": "*", "nest-b": "^1.0.0" }
        }),
        &[(
            "index.js",
            b"exports.tk = () => require('a-toolkit');\nexports.run = () => require('a-toolkit') + '|' + require('nest-b').tk();\n",
        )],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "nest-b",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "nest-a": "^1.0.0" }
        }),
        &[("index.js", b"exports.tk = () => require('nest-a').tk();\n")],
    )
    .await;

    // Part C: Cohort member `nest-a` depending on `{a-toolkit, z-redux}` must
    // converge `a-toolkit` onto `nest-a`'s specialized `z-redux` (`rx-core@17`).
    let nested_coh = TempProject::empty(
        r#"{
            "name": "nested-cohort-host",
            "version": "1.0.0",
            "dependencies": {
                "rx-core": "18.0.0",
                "nest-a": "1.0.0",
                "nest-b": "1.0.0",
                "a-toolkit": "1.0.0",
                "z-redux": "1.0.0",
                "local-nested-coh": "file:./vendor/nested-coh"
            }
        }"#,
    );
    nested_coh.write_file(
        "vendor/nested-coh/package.json",
        r#"{
            "name": "local-nested-coh",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "rx-core": "17.0.0",
                "nest-a": "1.0.0",
                "nest-b": "1.0.0"
            }
        }"#,
    );
    nested_coh.write_file(
        "vendor/nested-coh/index.js",
        "module.exports = require('nest-a').run();\n",
    );
    let out_nested = install(&nested_coh, &mock, "", "v2", &[]);
    assert_succeeded(
        &out_nested,
        "install folder with cohort member owning nested sibling peer chain",
    );
    assert_eq!(
        node_eval(
            &nested_coh,
            "",
            "process.stdout.write(require('nest-a').run())"
        ),
        "toolkit(18.0.0+redux:18.0.0)|toolkit(18.0.0+redux:18.0.0)",
        "host nest-a must keep host rx-core@18.0.0"
    );
    assert_eq!(
        node_eval(
            &nested_coh,
            "",
            "process.stdout.write(require('local-nested-coh'))"
        ),
        "toolkit(17.0.0+redux:17.0.0)|toolkit(17.0.0+redux:17.0.0)",
        "folder cohort member nest-a must bind nested a-toolkit to its specialized z-redux(17.0.0)"
    );
    lpm_lockfile::Lockfile::read_from_file(&nested_coh.path().join("lpm.lock"))
        .expect("nested cohort lockfile must validate");
}
