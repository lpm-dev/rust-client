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
