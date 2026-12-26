//! Workflow contracts for injected workspace dependencies: a workspace
//! dependency `dependenciesMeta.<name>.injected` or `injectWorkspacePackages`
//! marks is installed from a copy of the member's files in the store under
//! the virtual-store layouts, instead of a link to the member's folder.

#[allow(unused_imports)]
use crate::support;

use std::path::{Path, PathBuf};

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm_with_registry};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

/// Where a test with no registry package points the install: nothing may
/// reach it.
const UNREACHABLE_REGISTRY: &str = "http://127.0.0.1:1";

/// Each way an install reaches the app: from the app's own directory, and
/// from the workspace root recursively and filtered to the app.
const INSTALL_SCOPES: [(&str, &[&str]); 3] = [
    ("packages/app", &[]),
    ("", &["--recursive"]),
    ("", &["--recursive", "--filter", "@fixture/app"]),
];

/// A workspace whose app depends on lib (`workspace:*`), with `root_lpm` as
/// the root's `lpm` section and `app_extra` added to the app's manifest.
fn workspace_with(root_lpm: &str, app_extra: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{ "name": "inject-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "lpm": {{ {root_lpm} }} }}"#
    ));
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 'first';\n");
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "@fixture/lib": "workspace:*" }}{app_extra} }}"#
        ),
    );
    project
}

const LIB_INJECTED: &str = r#", "dependenciesMeta": { "@fixture/lib": { "injected": true } }"#;

fn install(
    project: &TempProject,
    registry: &str,
    dir: &str,
    store_version: &str,
    args: &[&str],
) -> std::process::Output {
    lpm_with_registry(project, registry)
        .env("LPM_STORE_VERSION", store_version)
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(args)
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install")
}

fn assert_success(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn node(project: &TempProject, dir: &str, script: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join(dir))
        .arg("-e")
        .arg(script)
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "node in {dir:?} failed: {script}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn require(project: &TempProject, dir: &str, specifier: &str) -> String {
    node(
        project,
        dir,
        &format!("process.stdout.write(String(require('{specifier}')))"),
    )
}

/// Where `dir`'s `node_modules/<name>` leads.
fn installed_at(project: &TempProject, dir: &str, name: &str) -> PathBuf {
    std::fs::canonicalize(project.path().join(dir).join("node_modules").join(name))
        .unwrap_or_else(|error| panic!("{dir}/node_modules/{name} resolves: {error}"))
}

fn member_dir(project: &TempProject, member: &str) -> PathBuf {
    std::fs::canonicalize(project.path().join("packages").join(member)).unwrap()
}

fn app_links_lib(project: &TempProject) -> bool {
    installed_at(project, "packages/app", "@fixture/lib") == member_dir(project, "lib")
}

/// The app's `lpm.lock` rows for lib, as the app's install reads them.
fn lockfile_lib_rows(project: &TempProject) -> Vec<lpm_lockfile::LockedPackage> {
    lpm_lockfile::Lockfile::read_for_project(&project.path().join("packages/app"))
        .expect("read the app's lockfile")
        .lockfile
        .packages
        .into_iter()
        .filter(|package| package.name == "@fixture/lib")
        .collect()
}

fn under(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

#[test]
fn a_dependency_marked_injected_is_installed_from_a_copy_of_the_member() {
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &context,
            );

            let installed = installed_at(&project, "packages/app", "@fixture/lib");
            let member_source = std::fs::canonicalize(project.path().join("packages/lib")).unwrap();
            let app_virtual_store =
                std::fs::canonicalize(project.path().join("packages/app/node_modules/.lpm")).ok();
            let root_virtual_store =
                std::fs::canonicalize(project.path().join("node_modules/.lpm")).ok();
            let in_virtual_store = app_virtual_store
                .as_deref()
                .is_some_and(|root| under(&installed, root))
                || root_virtual_store
                    .as_deref()
                    .is_some_and(|root| under(&installed, root))
                || under(
                    &installed,
                    &std::fs::canonicalize(project.store_dir()).unwrap(),
                );
            assert!(
                in_virtual_store && !under(&installed, &member_source),
                "{context}: app's lib is a copy in the virtual store, not {}",
                installed.display()
            );
            assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");

            project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib"),
                "first",
                "{context}: the copy keeps the files it was made from"
            );

            let rows = lockfile_lib_rows(&project);
            assert_eq!(
                rows.len(),
                1,
                "{context}: lpm.lock records the copy: {rows:?}"
            );
            assert!(
                rows[0]
                    .source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("directory+")),
                "{context}: the row names lib's folder: {rows:?}"
            );
        }
    }
}

#[test]
fn a_workspace_dependency_without_injected_stays_a_link() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(
            "",
            r#", "dependenciesMeta": { "@fixture/lib": { "injected": false } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert!(app_links_lib(&project), "{store_version}: lib is linked");
        assert!(
            lockfile_lib_rows(&project).is_empty(),
            "{store_version}: a linked member has no lockfile row"
        );
    }
}

#[test]
fn inject_workspace_packages_copies_every_workspace_dependency() {
    let settings = [
        ("lpm.injectWorkspacePackages", true),
        ("pnpm-workspace.yaml", false),
    ];
    for store_version in ["v2", "v3"] {
        for (setting, in_package_json) in settings {
            let context = format!("{store_version} with {setting}");
            let project = if in_package_json {
                workspace_with(r#""injectWorkspacePackages": true"#, "")
            } else {
                let project = workspace_with("", "");
                project.write_file(
                    "pnpm-workspace.yaml",
                    "packages:\n  - \"packages/*\"\ninjectWorkspacePackages: true\n",
                );
                project
            };
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );
            assert!(!app_links_lib(&project), "{context}: lib is copied");
            assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");
        }
    }
}

#[test]
fn injected_false_does_not_opt_out_of_inject_workspace_packages() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(
            r#""injectWorkspacePackages": true"#,
            r#", "dependenciesMeta": { "@fixture/lib": { "injected": false } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert!(!app_links_lib(&project), "{store_version}: lib is copied");
    }
}

#[test]
fn the_package_json_setting_wins_over_pnpm_workspace_yaml() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(r#""injectWorkspacePackages": false"#, "");
        project.write_file(
            "pnpm-workspace.yaml",
            "packages:\n  - \"packages/*\"\ninjectWorkspacePackages: true\n",
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert!(app_links_lib(&project), "{store_version}: lib stays linked");
    }
}

#[test]
fn a_link_dependency_stays_a_link_under_inject_workspace_packages() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(r#""injectWorkspacePackages": true"#, "");
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "link:../lib" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert!(app_links_lib(&project), "{store_version}: lib stays linked");
    }
}

#[test]
fn store_v1_links_a_dependency_marked_injected() {
    let project = workspace_with(r#""injectWorkspacePackages": true"#, LIB_INJECTED);
    assert_success(
        &install(&project, UNREACHABLE_REGISTRY, "packages/app", "v1", &[]),
        "v1",
    );
    project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
    assert_eq!(
        require(&project, "packages/app", "@fixture/lib"),
        "edited",
        "store v1 links every workspace dependency"
    );
}

#[tokio::test]
async fn an_injected_member_gets_the_consumers_instance_of_its_peer() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "react", "version": "18.0.0", "main": "index.js" }),
        &[(
            "index.js",
            b"module.exports = { instance: Symbol('react') };\n",
        )],
    )
    .await;
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", "");
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "peerDependencies": { "react": "^18.0.0" } }"#,
            );
            project.write_file(
                "packages/lib/index.js",
                "module.exports = require('react');\n",
            );
            project.write_file(
                "packages/app/package.json",
                &format!(
                    r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "@fixture/lib": "workspace:*", "react": "18.0.0" }}{LIB_INJECTED} }}"#
                ),
            );
            assert_success(
                &install(&project, &mock.url(), dir, store_version, args),
                &context,
            );
            assert!(!app_links_lib(&project), "{context}: lib is copied");
            assert_eq!(
                node(
                    &project,
                    "packages/app",
                    "process.stdout.write(String(require('@fixture/lib') === require('react')))",
                ),
                "true",
                "{context}: lib's copy shares app's react"
            );
        }
    }
}

#[test]
fn a_member_an_injected_copy_depends_on_stays_linked_unless_every_dependency_is_injected() {
    for store_version in ["v2", "v3"] {
        for (root_lpm, core_copied) in [("", false), (r#""injectWorkspacePackages": true"#, true)] {
            let context = format!("{store_version} with {root_lpm:?}");
            let project = workspace_with(root_lpm, "");
            project.write_file(
                "packages/core/package.json",
                r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js" }"#,
            );
            project.write_file("packages/core/index.js", "module.exports = {};\n");
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/core": "workspace:*" } }"#,
            );
            project.write_file(
                "packages/lib/index.js",
                "module.exports = require('@fixture/core');\n",
            );
            project.write_file(
                "packages/app/package.json",
                &format!(
                    r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "@fixture/lib": "workspace:*", "@fixture/core": "workspace:*" }}{LIB_INJECTED} }}"#
                ),
            );
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );
            assert!(!app_links_lib(&project), "{context}: lib is copied");
            // Canonicalized as `member_dir` is, so both sides name the file the
            // same way (Windows adds a `\\?\` prefix Node leaves out).
            let core_of_lib = std::fs::canonicalize(node(
                &project,
                "packages/app",
                "process.stdout.write(require('fs').realpathSync(require.resolve('@fixture/core', { paths: [require('path').dirname(require.resolve('@fixture/lib'))] })))",
            ))
            .unwrap();
            let core_folder = member_dir(&project, "core").join("index.js");
            assert_eq!(
                core_of_lib != core_folder,
                core_copied,
                "{context}: lib's copy reaches core at {}",
                core_of_lib.display()
            );
            assert_eq!(
                node(
                    &project,
                    "packages/app",
                    "process.stdout.write(String(require('@fixture/lib') === require('@fixture/core')))",
                ),
                "true",
                "{context}: lib's copy and app share one core"
            );
        }
    }
}

const APP_LINKS_LIB: &str = r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" } }"#;
const APP_COPIES_LIB: &str = r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#;

fn output_text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn marking_a_linked_member_injected_resolves_again_and_records_its_copy() {
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", "");
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &context,
            );
            assert!(app_links_lib(&project), "{context}: lib starts linked");

            project.write_file("packages/app/package.json", APP_COPIES_LIB);
            let output = install(&project, UNREACHABLE_REGISTRY, dir, store_version, args);
            assert_success(&output, &format!("{context}: after marking lib injected"));
            assert!(
                output_text(&output).contains("resolving again"),
                "{context}: the install says why it resolves again\n{}",
                output_text(&output)
            );
            assert!(!app_links_lib(&project), "{context}: lib is copied");
            assert_eq!(
                lockfile_lib_rows(&project).len(),
                1,
                "{context}: lpm.lock records lib's copy"
            );

            remove_install_state(&project, "packages/app");
            let output = install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &["--frozen-lockfile"],
            );
            assert_success(&output, &format!("{context}: frozen replay of the copy"));
            assert!(!app_links_lib(&project), "{context}: frozen keeps the copy");
        }
    }
}

#[test]
fn a_frozen_or_offline_install_refuses_a_lockfile_that_records_an_injected_member_as_a_link() {
    for store_version in ["v2", "v3"] {
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} with {args:?}");
            let project = workspace_with("", "");
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );
            let written = project.read_file("lpm.lock");

            project.write_file("packages/app/package.json", APP_COPIES_LIB);
            let output = install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                args,
            );
            assert!(
                !output.status.success(),
                "{context}: the install refuses the lockfile\n{}",
                output_text(&output)
            );
            let text = output_text(&output);
            assert!(
                text.contains("@fixture/lib") && text.contains("as a link"),
                "{context}: the error names the member and why\n{text}"
            );
            assert_eq!(
                project.read_file("lpm.lock"),
                written,
                "{context}: lpm.lock is left as it was"
            );
        }
    }
}

#[test]
fn unmarking_an_injected_member_resolves_again_and_links_it() {
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &context,
            );
            assert!(!app_links_lib(&project), "{context}: lib starts copied");

            project.write_file("packages/app/package.json", APP_LINKS_LIB);
            let output = install(&project, UNREACHABLE_REGISTRY, dir, store_version, args);
            assert_success(&output, &format!("{context}: after unmarking lib"));
            assert!(
                output_text(&output).contains("resolving again"),
                "{context}: the install says why it resolves again\n{}",
                output_text(&output)
            );
            assert!(app_links_lib(&project), "{context}: lib is linked");
            assert!(
                lockfile_lib_rows(&project).is_empty(),
                "{context}: lpm.lock no longer records lib"
            );
        }
    }
}

#[test]
fn a_frozen_or_offline_install_links_a_member_the_lockfile_records_as_an_injected_copy_and_warns() {
    for store_version in ["v2", "v3"] {
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );

            project.write_file("packages/app/package.json", APP_LINKS_LIB);
            let _ = std::fs::remove_dir_all(project.path().join("packages/app/node_modules"));
            assert!(
                project
                    .path()
                    .join("packages/app/.lpm/install-hash")
                    .exists(),
                "{context}: the copy's install left a record"
            );
            let output = install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                args,
            );
            assert_success(&output, &context);
            assert!(app_links_lib(&project), "{context}: lib is linked");
            assert!(
                output_text(&output).contains("records workspace member @fixture/lib as a copy"),
                "{context}: the install warns that lpm.lock is out of date\n{}",
                output_text(&output)
            );
            assert!(
                !project
                    .path()
                    .join("packages/app/.lpm/install-hash")
                    .exists(),
                "{context}: the install isn't recorded as up to date"
            );
        }
    }
}

fn remove_install_state(project: &TempProject, dir: &str) {
    let root = project.path().join(dir);
    let _ = std::fs::remove_dir_all(root.join("node_modules"));
    let _ = std::fs::remove_file(root.join(".lpm/install-hash"));
}

async fn registry_with_leaf() -> MockRegistry {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({ "name": "leaf", "version": "1.0.0", "main": "index.js" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    )
    .await;
    mock
}

fn lib_depends_on_leaf(project: &TempProject) {
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "leaf": "1.0.0" } }"#,
    );
    project.write_file(
        "packages/lib/index.js",
        "module.exports = require('leaf');\n",
    );
}

#[tokio::test]
async fn an_injected_copy_finds_its_own_registry_dependencies() {
    let mock = registry_with_leaf().await;
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            lib_depends_on_leaf(&project);
            assert_success(
                &install(&project, &mock.url(), dir, store_version, args),
                &context,
            );
            assert!(!app_links_lib(&project), "{context}: lib is copied");
            assert_eq!(require(&project, "packages/app", "@fixture/lib"), "leaf");
            assert!(
                !project
                    .path()
                    .join("packages/app/node_modules/leaf")
                    .exists(),
                "{context}: lib's dependency stays out of app's node_modules"
            );

            for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
                remove_install_state(&project, "packages/app");
                assert_success(
                    &install(&project, &mock.url(), "packages/app", store_version, args),
                    &format!("{context}: {args:?}"),
                );
                assert_eq!(
                    require(&project, "packages/app", "@fixture/lib"),
                    "leaf",
                    "{context}: {args:?} replays the copy and its dependency"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_frozen_install_names_the_member_a_lockfile_records_as_a_link_though_it_has_dependencies()
{
    let mock = registry_with_leaf().await;
    for store_version in ["v2", "v3"] {
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} with {args:?}");
            let project = workspace_with("", "");
            lib_depends_on_leaf(&project);
            assert_success(
                &install(&project, &mock.url(), "packages/app", store_version, &[]),
                &context,
            );

            project.write_file("packages/app/package.json", APP_COPIES_LIB);
            let output = install(&project, &mock.url(), "packages/app", store_version, args);
            assert!(!output.status.success(), "{context}: refused");
            let text = output_text(&output);
            assert!(
                text.contains("@fixture/lib") && text.contains("as a link"),
                "{context}: the error names the member and why\n{text}"
            );
        }
    }
}

#[test]
fn an_install_refreshes_an_injected_copy_after_the_members_files_change() {
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &context,
            );
            assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");

            project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &format!("{context}: after an edit"),
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib"),
                "edited",
                "{context}: the install refreshes the copy"
            );
            assert!(!app_links_lib(&project), "{context}: lib stays copied");

            project.write_file("packages/lib/extra.js", "module.exports = 'added';\n");
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &format!("{context}: after adding a file"),
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib/extra.js"),
                "added",
                "{context}: the install copies a new file"
            );
        }
    }
}

#[test]
fn an_unchanged_injected_member_leaves_the_install_up_to_date() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        let output = install(
            &project,
            UNREACHABLE_REGISTRY,
            "packages/app",
            store_version,
            &["--json"],
        );
        assert_success(&output, store_version);
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("install --json prints JSON");
        assert_eq!(result["up_to_date"], true, "{store_version}: {result}");
    }
}

#[test]
fn an_offline_install_links_an_injected_copy_of_the_members_current_files() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &["--offline"],
            ),
            store_version,
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "edited",
            "{store_version}: the offline install refreshes the copy"
        );
    }
}

#[test]
fn an_install_refreshes_a_copy_inject_workspace_packages_makes_of_a_members_own_dependency() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(r#""injectWorkspacePackages": true"#, "");
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("packages/core/index.js", "module.exports = 'first';\n");
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/core": "workspace:*" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('@fixture/core');\n",
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");

        project.write_file("packages/core/index.js", "module.exports = 'edited';\n");
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            &format!("{store_version}: after editing core"),
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "edited",
            "{store_version}: the install refreshes lib's copy of core"
        );
    }
}

#[test]
fn an_injected_member_is_installed_and_built_before_its_copy_is_made() {
    for store_version in ["v2", "v3"] {
        for (dir, args) in INSTALL_SCOPES {
            let context = format!("{store_version} in {dir:?} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built.js', 'module.exports = \\'built\\';')\"" } }"#,
            );
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &context,
            );
            assert!(
                project.path().join("packages/lib/built.js").is_file(),
                "{context}: lib's own install ran its postinstall"
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib/built.js"),
                "built",
                "{context}: app's copy holds what lib's install built"
            );

            // A project's own postinstall runs on every install, and this
            // one rewrites built.js, so the next install copies lib again.
            project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, dir, store_version, args),
                &format!("{context}: again"),
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib"),
                "edited",
                "{context}: the copy follows lib's edit"
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib/built.js"),
                "built",
                "{context}: and still holds what lib's install built"
            );
        }
    }
}

#[test]
fn uninstalling_an_injected_member_removes_its_copy_and_lockfile_row() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert_eq!(lockfile_lib_rows(&project).len(), 1, "{store_version}");

        let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/app"))
            .args(["uninstall", "@fixture/lib"])
            .output()
            .expect("run uninstall");
        assert_success(&output, &format!("{store_version}: uninstall"));
        assert!(
            !project
                .path()
                .join("packages/app/node_modules/@fixture/lib")
                .exists(),
            "{store_version}: app no longer has lib"
        );
        assert!(
            lockfile_lib_rows(&project).is_empty(),
            "{store_version}: lpm.lock no longer records lib"
        );
    }
}

#[test]
fn a_peer_marked_injected_is_installed_from_a_copy() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "peerDependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert!(!app_links_lib(&project), "{store_version}: lib is copied");
        assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");
    }
}

#[test]
fn an_injected_member_with_a_publish_directory_is_copied_from_it_once_it_is_built() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            &format!("{store_version}: before the build"),
        );
        let link = std::fs::read_link(
            project
                .path()
                .join("packages/app/node_modules/@fixture/lib"),
        )
        .unwrap_or_else(|error| panic!("{store_version}: app links lib: {error}"));
        assert!(
            link.ends_with("lib/dist"),
            "{store_version}: app links lib's publish directory until it is built: {}",
            link.display()
        );

        project.write_file(
            "packages/lib/dist/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file(
            "packages/lib/dist/index.js",
            "module.exports = 'published';\n",
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            &format!("{store_version}: after the build"),
        );
        let installed = installed_at(&project, "packages/app", "@fixture/lib");
        assert!(
            !installed.starts_with(member_dir(&project, "lib")),
            "{store_version}: lib's publish directory is copied, not linked: {}",
            installed.display()
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "published"
        );

        project.write_file(
            "packages/lib/dist/index.js",
            "module.exports = 'rebuilt';\n",
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            &format!("{store_version}: after a rebuild"),
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "rebuilt",
            "{store_version}: the install refreshes the copy of the publish directory"
        );
    }
}

#[test]
fn a_hoisted_install_copies_an_injected_member_and_refreshes_it() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        let args = ["--linker", "hoisted"];
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &args,
            ),
            store_version,
        );
        assert!(!app_links_lib(&project), "{store_version}: lib is copied");
        assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first");

        project.write_file("packages/lib/index.js", "module.exports = 'edited';\n");
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "first",
            "{store_version}: the copy keeps its files until an install"
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &args,
            ),
            &format!("{store_version}: after an edit"),
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "edited",
            "{store_version}: the install refreshes the copy"
        );
    }
}

#[test]
fn inject_workspace_packages_copies_member_chains_deeper_than_three_levels() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(r#""injectWorkspacePackages": true"#, "");
        project.write_file(
            "packages/m5/package.json",
            r#"{ "name": "@fixture/m5", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("packages/m5/index.js", "module.exports = 'm5';\n");
        for (member, dependency) in [("m4", "m5"), ("m3", "m4"), ("m2", "m3"), ("m1", "m2")] {
            project.write_file(
                &format!("packages/{member}/package.json"),
                &format!(
                    r#"{{ "name": "@fixture/{member}", "version": "1.0.0", "main": "index.js", "dependencies": {{ "@fixture/{dependency}": "workspace:*" }} }}"#
                ),
            );
            project.write_file(
                &format!("packages/{member}/index.js"),
                &format!("module.exports = '{member}>' + require('@fixture/{dependency}');\n"),
            );
        }
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/m1": "workspace:*" } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/m1"),
            "m1>m2>m3>m4>m5",
            "{store_version}: every copy in the chain has its dependency"
        );
    }
}

#[test]
fn a_workspace_root_copying_a_scripted_member_waits_for_its_postinstall() {
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "root-app", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
        );
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built.js', 'module.exports = \\'built\\';')\"" } }"#,
        );
        project.write_file("packages/lib/index.js", "module.exports = 'first';\n");
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "",
                store_version,
                &["--recursive"],
            ),
            store_version,
        );
        assert_eq!(
            require(&project, "", "@fixture/lib/built.js"),
            "built",
            "{store_version}: the root's copy holds what lib's postinstall built"
        );
    }
}

#[test]
fn uninstalling_another_dependency_keeps_an_injected_workspace_peer() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        project.write_file(
            "packages/other/package.json",
            r#"{ "name": "@fixture/other", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("packages/other/index.js", "module.exports = 'other';\n");
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/other": "workspace:*" }, "peerDependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/app"))
            .args(["uninstall", "@fixture/other"])
            .output()
            .expect("run uninstall");
        assert_success(&output, &format!("{store_version}: uninstall"));
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "first",
            "{store_version}: the copied peer stays installed"
        );
        assert_eq!(
            lockfile_lib_rows(&project).len(),
            1,
            "{store_version}: and keeps its lockfile row"
        );
        remove_install_state(&project, "packages/app");
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &["--frozen-lockfile"],
            ),
            &format!("{store_version}: frozen after the uninstall"),
        );
    }
}

#[test]
fn a_copied_members_own_workspace_dependencies_stay_out_of_the_consumers_node_modules() {
    for (root_lpm, app_extra) in [
        ("", LIB_INJECTED),
        (r#""injectWorkspacePackages": true"#, ""),
    ] {
        for store_version in ["v2", "v3"] {
            let context = format!("{store_version} with {root_lpm:?}");
            let project = workspace_with(root_lpm, app_extra);
            project.write_file(
                "packages/core/package.json",
                r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js" }"#,
            );
            project.write_file("packages/core/index.js", "module.exports = 'core';\n");
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/core": "workspace:*" } }"#,
            );
            project.write_file(
                "packages/lib/index.js",
                "module.exports = require('@fixture/core');\n",
            );
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );
            assert_eq!(require(&project, "packages/app", "@fixture/lib"), "core");
            assert!(
                std::fs::symlink_metadata(
                    project
                        .path()
                        .join("packages/app/node_modules/@fixture/core")
                )
                .is_err(),
                "{context}: app doesn't get core, which only lib declares"
            );
        }
    }
}

#[test]
fn editing_a_file_folder_a_copied_member_depends_on_refreshes_the_consumers_copy() {
    const FOO: &str = "let peer = ''; try { peer = require('peer-a'); } catch {}\nmodule.exports = 'VALUE' + peer;\n";
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        // app gives vendor-foo a peer lib doesn't, so app's copy of it is
        // its own, which only app's install refreshes.
        project.write_file(
            "vendor/peer-a/package.json",
            r#"{ "name": "peer-a", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("vendor/peer-a/index.js", "module.exports = '+a';\n");
        project.write_file(
            "vendor/foo/package.json",
            r#"{ "name": "vendor-foo", "version": "1.0.0", "main": "index.js", "peerDependencies": { "peer-a": "*" }, "peerDependenciesMeta": { "peer-a": { "optional": true } } }"#,
        );
        project.write_file("vendor/foo/index.js", &FOO.replace("VALUE", "first"));
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "vendor-foo": "file:../../vendor/foo" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('vendor-foo');\n",
        );
        project.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{ "name": "@fixture/app", "version": "1.0.0", "dependencies": {{ "@fixture/lib": "workspace:*", "peer-a": "file:../../vendor/peer-a" }}{LIB_INJECTED} }}"#
            ),
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert_eq!(require(&project, "packages/app", "@fixture/lib"), "first+a");

        project.write_file("vendor/foo/index.js", &FOO.replace("VALUE", "edited"));
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            &format!("{store_version}: after editing vendor/foo"),
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "edited+a",
            "{store_version}: the install refreshes app's copy of vendor-foo"
        );
    }
}

#[test]
fn a_workspace_install_copies_a_publish_directory_built_into_a_folder_that_existed() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
        );
        std::fs::create_dir_all(project.path().join("packages/lib/dist")).unwrap();
        // A bare install, which the workspace's up-to-date record can answer.
        let bare_install = || {
            support::lpm(&project)
                .env("LPM_STORE_VERSION", store_version)
                .arg("install")
                .output()
                .expect("run install")
        };
        assert_success(
            &bare_install(),
            &format!("{store_version}: before the build"),
        );
        project.write_file(
            "packages/lib/dist/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file(
            "packages/lib/dist/index.js",
            "module.exports = 'published';\n",
        );
        assert_success(
            &bare_install(),
            &format!("{store_version}: after the build"),
        );
        assert!(
            !installed_at(&project, "packages/app", "@fixture/lib")
                .starts_with(member_dir(&project, "lib")),
            "{store_version}: app copies lib's built publish directory"
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "published"
        );
    }
}

#[test]
fn a_frozen_or_offline_install_names_a_copied_member_whose_manifest_changed() {
    for store_version in ["v2", "v3"] {
        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} with {args:?}");
            let project = workspace_with("", LIB_INJECTED);
            assert_success(
                &install(
                    &project,
                    UNREACHABLE_REGISTRY,
                    "packages/app",
                    store_version,
                    &[],
                ),
                &context,
            );
            project.write_file(
                "packages/lib/package.json",
                r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "engines": { "node": ">=18" } }"#,
            );
            let output = install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                args,
            );
            assert!(!output.status.success(), "{context}: refused");
            let text = output_text(&output);
            assert!(
                text.contains(
                    "copy of workspace member @fixture/lib made from an older package.json"
                ),
                "{context}: the error names the member and why\n{text}"
            );
            assert!(
                !text.contains("unsafe source URL"),
                "{context}: and doesn't blame the row's source\n{text}"
            );
        }
    }
}

#[tokio::test]
async fn each_consumer_of_a_copied_member_gives_it_its_own_instance_of_their_peer() {
    let mock = MockRegistry::start().await;
    let mut versions = serde_json::Map::new();
    let mut tarballs = Vec::new();
    for version in ["18.0.0", "18.2.0"] {
        let main = format!("module.exports = {{ version: '{version}' }};\n");
        let tarball = support::mock_registry::make_tarball_from_pkg_json(
            serde_json::json!({ "name": "react", "version": version, "main": "main.js" }),
            &[("main.js", main.as_bytes())],
        );
        versions.insert(
            version.to_string(),
            serde_json::json!({
                "name": "react",
                "version": version,
                "main": "main.js",
                "dist": {
                    "tarball": mock.tarball_url("react", version),
                    "integrity": support::mock_registry::compute_integrity(&tarball),
                },
            }),
        );
        tarballs.push((version, tarball));
    }
    mock.with_package_metadata_and_tarballs(
        "react",
        serde_json::json!({
            "name": "react",
            "dist-tags": { "latest": "18.2.0" },
            "versions": versions,
        }),
        &tarballs,
    )
    .await;
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "peerDependencies": { "react": "^18.0.0" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('react');\n",
        );
        for (consumer, react) in [("app", "18.0.0"), ("web", "18.2.0")] {
            project.write_file(
                &format!("packages/{consumer}/package.json"),
                &format!(
                    r#"{{ "name": "@fixture/{consumer}", "version": "1.0.0", "dependencies": {{ "@fixture/lib": "workspace:*", "react": "{react}" }}{LIB_INJECTED} }}"#
                ),
            );
        }
        assert_success(
            &install(&project, &mock.url(), "", store_version, &["--recursive"]),
            store_version,
        );
        for (consumer, react) in [("app", "18.0.0"), ("web", "18.2.0")] {
            let dir = format!("packages/{consumer}");
            assert_eq!(
                node(
                    &project,
                    &dir,
                    "process.stdout.write(require('@fixture/lib').version + ':' + String(require('@fixture/lib') === require('react')))",
                ),
                format!("{react}:true"),
                "{store_version}: {consumer}'s copy of lib uses {consumer}'s react"
            );
        }
    }
}

#[test]
fn a_workspace_root_copying_a_publish_directory_its_member_builds_waits_for_the_build() {
    // lib's postinstall builds its publish directory, a moment after it
    // starts: on the first install (`cold`), or on a later one once it is
    // switched on (`warm`, the directory existing empty until then).
    let publish = r#"const fs = require('fs');
if (process.argv[2] === 'cold' || fs.existsSync('enable-build')) {
  setTimeout(() => {
    fs.mkdirSync('dist', { recursive: true });
    fs.writeFileSync('dist/package.json', JSON.stringify({ name: '@fixture/lib', version: '1.0.0', main: 'index.js' }));
    fs.writeFileSync('dist/index.js', "module.exports = 'built';\n");
  }, 300);
}
"#;
    for store_version in ["v2", "v3"] {
        for case in ["cold", "warm"] {
            let context = format!("{store_version} {case}");
            let project = TempProject::empty(
                r#"{ "name": "root", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
            );
            project.write_file(
                "packages/lib/package.json",
                &format!(
                    r#"{{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": {{ "directory": "dist" }}, "scripts": {{ "postinstall": "node publish.js {case}" }} }}"#
                ),
            );
            project.write_file("packages/lib/publish.js", publish);
            project.write_file(
                "packages/sib/package.json",
                r#"{ "name": "@fixture/sib", "version": "1.0.0" }"#,
            );
            let args = ["--recursive", "--workspace-concurrency", "4"];
            if case == "warm" {
                std::fs::create_dir_all(project.path().join("packages/lib/dist")).unwrap();
                assert_success(
                    &install(&project, UNREACHABLE_REGISTRY, "", store_version, &args),
                    &format!("{context}: before the build is switched on"),
                );
                project.write_file("packages/lib/enable-build", "");
            }
            assert_success(
                &install(&project, UNREACHABLE_REGISTRY, "", store_version, &args),
                &context,
            );
            let installed = installed_at(&project, "", "@fixture/lib");
            assert!(
                !under(&installed, &member_dir(&project, "lib")),
                "{context}: the root copies lib's built publish directory, not {}",
                installed.display()
            );
            assert_eq!(require(&project, "", "@fixture/lib"), "built", "{context}");
        }
    }
}

#[test]
fn members_a_copy_reaches_through_a_file_folder_or_an_alias_stay_out_of_the_consumers_node_modules()
{
    for store_version in ["v2", "v3"] {
        let project = workspace_with(r#""injectWorkspacePackages": true"#, "");
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("packages/core/index.js", "module.exports = 'core';\n");
        project.write_file(
            "vendor/mid/package.json",
            r#"{ "name": "vendor-mid", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/core": "workspace:*" } }"#,
        );
        project.write_file(
            "vendor/mid/index.js",
            "module.exports = require('@fixture/core');\n",
        );
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "dependencies": { "vendor-mid": "file:../../vendor/mid", "core-alias": "file:../core" } }"#,
        );
        project.write_file(
            "packages/lib/index.js",
            "module.exports = require('vendor-mid') + ':' + require('core-alias');\n",
        );
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/lib"),
            "core:core",
            "{store_version}"
        );
        assert!(
            std::fs::symlink_metadata(
                project
                    .path()
                    .join("packages/app/node_modules/@fixture/core")
            )
            .is_err(),
            "{store_version}: app doesn't depend on core, so its node_modules doesn't hold it"
        );
    }
}

#[test]
fn an_injected_members_unavailable_optional_git_and_tarball_dependencies_are_skipped() {
    // The proxy refuses every connection, so nothing leaves the machine.
    let offline_network = |command: &mut assert_cmd::Command| {
        for proxy in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
            command.env(proxy, "http://127.0.0.1:9");
        }
        command.env_remove("NO_PROXY").env_remove("no_proxy");
    };
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", LIB_INJECTED);
        project.write_file(
            "packages/lib/package.json",
            r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "optionalDependencies": { "gitdep": "github:example/repo#0123456789abcdef0123456789abcdef01234567", "tb": "https://example.com/tb-1.0.0.tgz" } }"#,
        );
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version} {args:?}");
            if !args.is_empty() && !project.path().join("lpm.lock").exists() {
                continue;
            }
            let mut command = lpm_with_registry(&project, UNREACHABLE_REGISTRY);
            command
                .env("LPM_STORE_VERSION", store_version)
                .current_dir(project.path().join("packages/app"))
                .arg("install")
                .args(args)
                .args(INSTALL_FLAGS);
            offline_network(&mut command);
            let output = command.output().expect("run install");
            assert_success(&output, &context);
            if args.is_empty() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                for skipped in ["optional GitHub dependency", "dependency=tb"] {
                    assert!(
                        stderr.contains(skipped),
                        "{context}: the install says it skipped {skipped}\n{stderr}"
                    );
                }
            }
            assert_eq!(
                require(&project, "packages/app", "@fixture/lib"),
                "first",
                "{context}"
            );
        }
    }
}

/// A workspace whose app injects core, which depends on the member lib
/// (linked) and on the registry package leaf. core's build writes its
/// `index.js` from `src.txt`, and the root lists the build in
/// `syncInjectedDepsAfterScripts`.
fn workspace_injecting_core_that_reaches_lib_and_leaf() -> TempProject {
    let project = workspace_with(r#""syncInjectedDepsAfterScripts": ["build"]"#, "");
    project.write_file("packages/lib/index.js", "module.exports = 'lib';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/core": "workspace:*" }, "dependenciesMeta": { "@fixture/core": { "injected": true } } }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/lib": "workspace:*", "leaf": "1.0.0" }, "scripts": { "build": "node build.js" } }"#,
    );
    project.write_file(
        "packages/core/build.js",
        "const fs = require('fs');\nconst text = JSON.stringify(fs.readFileSync('src.txt', 'utf8'));\nfs.writeFileSync('index.js', `module.exports = ${text} + '+' + require('@fixture/lib') + '+' + require('leaf');\\n`);\n",
    );
    project.write_file("packages/core/src.txt", "first");
    project.write_file(
        "packages/core/index.js",
        "module.exports = 'first+' + require('@fixture/lib') + '+' + require('leaf');\n",
    );
    project
}

#[tokio::test]
async fn an_injected_member_reaching_a_linked_member_and_a_registry_dep_replays_cleanly() {
    let mock = registry_with_leaf().await;
    for store_version in ["v2", "v3"] {
        let project = workspace_injecting_core_that_reaches_lib_and_leaf();
        assert_success(
            &install(&project, &mock.url(), "packages/app", store_version, &[]),
            store_version,
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/core"),
            "first+lib+leaf"
        );

        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version}, {args:?}");
            remove_install_state(&project, "packages/app");
            let output = install(&project, &mock.url(), "packages/app", store_version, args);
            assert_success(&output, &context);
            let text = output_text(&output);
            assert!(
                !text.contains("records workspace member") && !text.contains("resolving again"),
                "{context}: the lockfile records the copy and what it reaches\n{text}"
            );
            assert_eq!(
                require(&project, "packages/app", "@fixture/core"),
                "first+lib+leaf",
                "{context}"
            );
        }

        // The refresh after a listed script replays the app's lockfile
        // offline, as its last install ran.
        assert_success(
            &install(&project, &mock.url(), "packages/app", store_version, &[]),
            store_version,
        );
        project.write_file("packages/core/src.txt", "built");
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("packages/core"))
            .args(["run", "build"])
            .output()
            .expect("run core's build");
        assert_success(&output, &format!("{store_version}: build"));
        assert!(
            !output_text(&output).contains("records workspace member"),
            "{store_version}\n{}",
            output_text(&output)
        );
        assert_eq!(
            require(&project, "packages/app", "@fixture/core"),
            "built+lib+leaf",
            "{store_version}: the copy is refreshed with what it reaches\n{}",
            output_text(&output)
        );
    }
}

#[test]
fn omitting_dev_keeps_a_dev_injected_member_in_the_lockfile_and_replays_cleanly() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "other": "file:../../vendor/other" }, "devDependencies": { "@fixture/core": "workspace:*" }, "dependenciesMeta": { "@fixture/core": { "injected": true } } }"#,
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
            "vendor/other/package.json",
            r#"{ "name": "other", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("vendor/other/index.js", "module.exports = 'other';\n");
        assert_success(
            &install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                &[],
            ),
            store_version,
        );

        for args in [
            &["--omit=dev", "--frozen-lockfile"][..],
            &["--omit=dev", "--offline"][..],
            &["--omit=dev"][..],
        ] {
            let context = format!("{store_version}, {args:?}");
            remove_install_state(&project, "packages/app");
            let output = install(
                &project,
                UNREACHABLE_REGISTRY,
                "packages/app",
                store_version,
                args,
            );
            assert_success(&output, &context);
            let text = output_text(&output);
            assert!(
                !text.contains("records workspace member") && !text.contains("resolving again"),
                "{context}: the lockfile records what the install leaves out\n{text}"
            );
            assert!(
                std::fs::symlink_metadata(
                    project
                        .path()
                        .join("packages/app/node_modules/@fixture/core")
                )
                .is_err(),
                "{context}: the dev member stays out"
            );
            assert_eq!(
                require(&project, "packages/app", "other"),
                "other",
                "{context}"
            );
        }

        remove_install_state(&project, "packages/app");
        let output = install(
            &project,
            UNREACHABLE_REGISTRY,
            "packages/app",
            store_version,
            &["--frozen-lockfile"],
        );
        assert_success(&output, &format!("{store_version}: full frozen install"));
        assert_eq!(
            require(&project, "packages/app", "@fixture/core"),
            "core+first",
            "{store_version}: the lockfile still holds the dev member's copy"
        );
    }
}

#[tokio::test]
async fn an_injected_member_a_copied_folder_reaches_too_installs_all_its_own_dependencies() {
    let mock = registry_with_leaf().await;
    for store_version in ["v2", "v3"] {
        let project = workspace_with("", "");
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/core": "workspace:*", "copied": "file:../../vendor/copied" }, "dependenciesMeta": { "@fixture/core": { "injected": true } } }"#,
        );
        project.write_file(
            "packages/core/package.json",
            r#"{ "name": "@fixture/core", "version": "1.0.0", "main": "index.js", "dependencies": { "leaf": "1.0.0", "core-dep": "file:../../vendor/core-dep" } }"#,
        );
        project.write_file(
            "packages/core/index.js",
            "exports.where = __dirname;\nexports.text = require('leaf') + '+' + require('core-dep');\n",
        );
        project.write_file(
            "vendor/core-dep/package.json",
            r#"{ "name": "core-dep", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file("vendor/core-dep/index.js", "module.exports = 'dep';\n");
        project.write_file(
            "vendor/copied/package.json",
            r#"{ "name": "copied", "version": "1.0.0", "main": "index.js", "dependencies": { "@fixture/core": "workspace:*" } }"#,
        );
        project.write_file(
            "vendor/copied/index.js",
            "module.exports = require('@fixture/core');\n",
        );
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{store_version}, {args:?}");
            remove_install_state(&project, "packages/app");
            let output = install(&project, &mock.url(), "packages/app", store_version, args);
            assert_success(&output, &context);
            let seen = node(
                &project,
                "packages/app",
                "const core = require('@fixture/core'); const reached = require('copied'); \
                 process.stdout.write(JSON.stringify([core.text, reached.text, core === reached, core.where]))",
            );
            let [direct, through_copy, same, place]: [serde_json::Value; 4] =
                serde_json::from_str(&seen).unwrap();
            assert_eq!(direct, "leaf+dep", "{context}: {seen}");
            assert_eq!(through_copy, "leaf+dep", "{context}: {seen}");
            assert_eq!(same, true, "{context}: one copy serves both: {seen}");
            assert!(
                !std::fs::canonicalize(place.as_str().unwrap())
                    .unwrap()
                    .starts_with(member_dir(&project, "core")),
                "{context}: core is a copy: {seen}"
            );
        }
    }
}
