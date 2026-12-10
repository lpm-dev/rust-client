//! Workflow contracts for injected workspace dependencies: a workspace
//! dependency `dependenciesMeta.<name>.injected` or `injectWorkspacePackages`
//! marks is installed from a copy of the member's files in the store under
//! the virtual-store layouts, instead of a link to the member's folder.

mod support;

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
            assert!(
                under(
                    &installed,
                    &std::fs::canonicalize(project.store_dir()).unwrap()
                ),
                "{context}: app's lib is a copy in the store, not {}",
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
            let core_of_lib = node(
                &project,
                "packages/app",
                "process.stdout.write(require('fs').realpathSync(require.resolve('@fixture/core', { paths: [require('path').dirname(require.resolve('@fixture/lib'))] })))",
            );
            let core_folder = member_dir(&project, "core").join("index.js");
            assert_eq!(
                Path::new(&core_of_lib) != core_folder,
                core_copied,
                "{context}: lib's copy reaches core at {core_of_lib}"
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
            remove_install_state(&project, "packages/app");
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
