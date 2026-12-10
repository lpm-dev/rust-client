//! Workflow contracts for a local folder copy (a `file:` dependency) that
//! depends on a workspace member: under the virtual store the copy lives in
//! the store, so the member must be linked from the copy's own entry, as a
//! live link to the member's folder that the member's own install serves.

mod support;

use std::process::Output;

use support::TempProject;
use support::lpm_with_registry;
use support::mock_registry::MockRegistry;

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
        let output = install(&project, &mock, "packages/app", store_version, &[]);
        assert_succeeded(&output, store_version);
        assert_eq!(
            node_eval(
                &project,
                "packages/app",
                "process.stdout.write(String(require('copied').lib === require('@fixture/lib')))",
            ),
            "true",
            "{store_version}: the copy's lib is app's lib"
        );
    }
}

#[tokio::test]
async fn a_folder_copy_under_store_v1_still_finds_the_member_through_the_projects_link() {
    let mock = MockRegistry::start().await;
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
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "copied": "file:./copied" } }"#,
    );
    project.write_file(
        "packages/app/copied/package.json",
        r#"{ "name": "copied", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/app/copied/index.js",
        "exports.text = 'copied+' + require('@fixture/lib');\n",
    );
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
