//! Workflow contracts for `link:` dependencies: a `link:` folder is a live
//! symlink to the folder in every store layout, its own dependencies and
//! peers come from the folder's own `node_modules`, and the lockfile records
//! the link without them, as pnpm does.

mod support;

use std::path::Path;
use std::process::Output;

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

/// Where the project that declares the `link:` dependency lives.
#[derive(Clone, Copy, Debug)]
enum Consumer {
    /// A standalone project at the temp root.
    Project,
    /// A workspace member at `packages/app`, installed on its own.
    Member,
}

impl Consumer {
    const ALL: [Self; 2] = [Self::Project, Self::Member];

    fn dir(self) -> &'static str {
        match self {
            Self::Project => "",
            Self::Member => "packages/app",
        }
    }

    /// The path from the consumer to the temp root's `vendor/` folder.
    fn to_vendor(self) -> &'static str {
        match self {
            Self::Project => "./vendor",
            Self::Member => "../../vendor",
        }
    }
}

/// A consumer that depends on `vendor/tool` through `spec_protocol`
/// (`link:` or `file:`), with `tool_manifest` as the folder's manifest and an
/// `index.js` exporting `"first"`. `extra_consumer` adds fields to the
/// consumer's manifest.
fn consumer_of_tool(
    consumer: Consumer,
    spec_protocol: &str,
    tool_manifest: &str,
    extra_consumer: &str,
) -> TempProject {
    let tool_spec = format!("{spec_protocol}{}/tool", consumer.to_vendor());
    let consumer_manifest = format!(
        r#"{{ "name": "consumer", "version": "1.0.0"{extra_consumer}, "dependencies": {{ "tool": "{tool_spec}" }} }}"#
    );
    let project = match consumer {
        Consumer::Project => TempProject::empty(&consumer_manifest),
        Consumer::Member => {
            let project = TempProject::empty(
                r#"{ "name": "link-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
            );
            project.write_file("packages/app/package.json", &consumer_manifest);
            project
        }
    };
    project.write_file("vendor/tool/package.json", tool_manifest);
    project.write_file("vendor/tool/index.js", "module.exports = 'first';\n");
    project
}

const TOOL: &str = r#"{ "name": "tool", "version": "1.0.0", "main": "index.js" }"#;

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

fn assert_failed(output: &Output, context: &str) {
    assert!(
        !output.status.success(),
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

fn require_text(project: &TempProject, dir: &str, specifier: &str) -> String {
    node_eval(
        project,
        dir,
        &format!("process.stdout.write(String(require('{specifier}')))"),
    )
}

fn same_directory(left: &Path, right: &Path) -> bool {
    matches!(
        (std::fs::canonicalize(left), std::fs::canonicalize(right)),
        (Ok(left), Ok(right)) if left == right
    )
}

/// Whether the consumer's `node_modules/tool` leads to the tool's folder
/// itself rather than to a copy of it.
fn tool_is_linked_to_its_folder(project: &TempProject, consumer: Consumer) -> bool {
    same_directory(
        &project
            .path()
            .join(consumer.dir())
            .join("node_modules/tool"),
        &project.path().join("vendor/tool"),
    )
}

fn remove_install_state(project: &TempProject, dir: &str) {
    for state in ["node_modules", ".lpm"] {
        let _ = std::fs::remove_dir_all(project.path().join(dir).join(state));
    }
}

/// The lockfile of the project in `dir`: its own, or a workspace member's
/// projection of the workspace's.
fn lockfile(project: &TempProject, dir: &str) -> lpm_lockfile::Lockfile {
    let root = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    if dir.is_empty() {
        return lpm_lockfile::Lockfile::read_from_file(&root).expect("read lpm.lock");
    }
    lpm_lockfile::Lockfile::read_fast(&root)
        .expect("read lpm.lock")
        .project_importer(dir)
        .expect("the member's projection")
}

fn locked_tool(project: &TempProject, dir: &str) -> lpm_lockfile::LockedPackage {
    lockfile(project, dir)
        .packages
        .into_iter()
        .find(|package| package.name == "tool")
        .expect("lpm.lock records tool")
}

#[tokio::test]
async fn a_link_folder_is_a_live_symlink_whose_edits_need_no_install() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for consumer in Consumer::ALL {
            let context = format!("{store_version}, {consumer:?}");
            let project = consumer_of_tool(consumer, "link:", TOOL, "");
            let dir = consumer.dir();
            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &context);
            assert!(
                tool_is_linked_to_its_folder(&project, consumer),
                "{context}: node_modules/tool is the folder itself"
            );
            assert_eq!(require_text(&project, dir, "tool"), "first", "{context}");

            project.write_file("vendor/tool/index.js", "module.exports = 'edited';\n");
            project.write_file("vendor/tool/extra.js", "module.exports = 'added';\n");
            assert_eq!(
                require_text(&project, dir, "tool"),
                "edited",
                "{context}: an edit reaches the consumer at once"
            );
            assert_eq!(
                require_text(&project, dir, "tool/extra.js"),
                "added",
                "{context}: a new file reaches the consumer at once"
            );

            for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, {args:?}");
                remove_install_state(&project, dir);
                let output = install(&project, &mock, dir, store_version, args);
                assert_succeeded(&output, &step);
                assert!(
                    tool_is_linked_to_its_folder(&project, consumer),
                    "{step}: a replay links the folder itself"
                );
                project.write_file("vendor/tool/extra.js", "module.exports = 'again';\n");
                assert_eq!(
                    require_text(&project, dir, "tool/extra.js"),
                    "again",
                    "{step}: edits stay live after a replay"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_link_folders_own_dependencies_and_peers_come_from_its_own_node_modules() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for consumer in Consumer::ALL {
            let context = format!("{store_version}, {consumer:?}");
            // Neither package is on the registry: the consumer's install must
            // not resolve them, as the folder's own install provides them.
            let project = consumer_of_tool(
                consumer,
                "link:",
                r#"{
  "name": "tool",
  "version": "1.0.0",
  "main": "index.js",
  "dependencies": { "tool-dep": "^1.0.0" },
  "peerDependencies": { "tool-peer": "^1.0.0" }
}"#,
                r#", "lpm": { "strictPeerDependencies": true }"#,
            );
            project.write_file(
                "vendor/tool/index.js",
                "module.exports = require('tool-dep') + '+' + require('tool-peer');\n",
            );
            for name in ["tool-dep", "tool-peer"] {
                project.write_file(
                    &format!("vendor/tool/node_modules/{name}/package.json"),
                    &format!(r#"{{ "name": "{name}", "version": "1.0.0" }}"#),
                );
                project.write_file(
                    &format!("vendor/tool/node_modules/{name}/index.js"),
                    &format!("module.exports = 'own {name}';\n"),
                );
            }
            let dir = consumer.dir();

            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &context);
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains("contains node_modules/"),
                "{context}: the folder's node_modules is what it runs with, not ignored\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                require_text(&project, dir, "tool"),
                "own tool-dep+own tool-peer",
                "{context}"
            );
            let locked = lockfile(&project, dir);
            assert!(
                locked
                    .packages
                    .iter()
                    .all(|package| package.name != "tool-dep" && package.name != "tool-peer"),
                "{context}: lpm.lock records none of the folder's own dependencies"
            );
            let tool = locked_tool(&project, dir);
            assert!(
                tool.source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("link+")),
                "{context}: {:?}",
                tool.source
            );
            assert!(
                tool.dependencies.is_empty(),
                "{context}: the link's row has no edges: {:?}",
                tool.dependencies
            );

            for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, {args:?}");
                remove_install_state(&project, dir);
                let output = install(&project, &mock, dir, store_version, args);
                assert_succeeded(&output, &step);
                assert_eq!(
                    require_text(&project, dir, "tool"),
                    "own tool-dep+own tool-peer",
                    "{step}"
                );
            }
        }
    }
}

#[tokio::test]
async fn editing_a_link_folders_dependencies_keeps_the_lockfile_current_but_not_its_version() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        let project = consumer_of_tool(Consumer::Project, "link:", TOOL, "");
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);

        project.write_file(
            "vendor/tool/package.json",
            r#"{ "name": "tool", "version": "1.0.0", "main": "index.js", "dependencies": { "not-on-the-registry": "^2.0.0" } }"#,
        );
        let output = install(&project, &mock, "", store_version, &["--frozen-lockfile"]);
        assert_succeeded(
            &output,
            &format!("{store_version}: the folder's own dependencies are its own install's"),
        );

        project.write_file(
            "vendor/tool/package.json",
            r#"{ "name": "tool", "version": "2.0.0", "main": "index.js" }"#,
        );
        let output = install(&project, &mock, "", store_version, &["--frozen-lockfile"]);
        assert_failed(
            &output,
            &format!("{store_version}: a new version of the folder is a new link"),
        );
    }
}

#[tokio::test]
async fn switching_a_dependency_between_file_and_link_makes_the_lockfile_out_of_date() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = consumer_of_tool(Consumer::Project, "file:", TOOL, "");
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: file:"));
        assert!(!tool_is_linked_to_its_folder(&project, Consumer::Project));

        for (from, to, linked) in [("file:", "link:", true), ("link:", "file:", false)] {
            let step = format!("{store_version}: {from} to {to}");
            let manifest = project.read_file("package.json").replace(from, to);
            project.write_file("package.json", &manifest);
            let output = install(&project, &mock, "", store_version, &["--frozen-lockfile"]);
            assert_failed(&output, &format!("{step}: frozen"));

            let output = install(&project, &mock, "", store_version, &[]);
            assert_succeeded(&output, &step);
            let source = locked_tool(&project, "").source.unwrap_or_default();
            let expected = if linked { "link+" } else { "directory+" };
            assert!(source.starts_with(expected), "{step}: {source}");
            assert_eq!(
                tool_is_linked_to_its_folder(&project, Consumer::Project),
                linked,
                "{step}"
            );
        }
    }
}

#[tokio::test]
async fn a_link_and_a_copy_of_one_folder_keep_separate_store_entries() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{
  "name": "consumer",
  "version": "1.0.0",
  "dependencies": { "tool": "link:./vendor/tool", "wrapper": "file:./vendor/wrapper" }
}"#,
        );
        project.write_file("vendor/tool/package.json", TOOL);
        project.write_file("vendor/tool/index.js", "module.exports = 'first';\n");
        project.write_file(
            "vendor/wrapper/package.json",
            r#"{ "name": "wrapper", "version": "1.0.0", "main": "index.js", "dependencies": { "tool": "file:../tool" } }"#,
        );
        project.write_file(
            "vendor/wrapper/index.js",
            "module.exports = require('fs').realpathSync(require.resolve('tool'));\n",
        );

        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        let folder = std::fs::canonicalize(project.path().join("vendor/tool")).unwrap();
        assert!(
            tool_is_linked_to_its_folder(&project, Consumer::Project),
            "{store_version}: the project's link: is the folder"
        );
        let wrappers_tool = require_text(&project, "", "wrapper");
        assert!(
            !Path::new(&wrappers_tool).starts_with(&folder),
            "{store_version}: the wrapper's file: dependency is a copy, not the link: {wrappers_tool}"
        );
    }
}

#[tokio::test]
async fn pruning_and_verifying_the_store_keep_a_link_folders_entry() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{
  "name": "consumer",
  "version": "1.0.0",
  "dependencies": { "wrapper": "file:./vendor/wrapper" }
}"#,
        );
        project.write_file("vendor/tool/package.json", TOOL);
        project.write_file("vendor/tool/index.js", "module.exports = 'first';\n");
        // The link sits inside a copy, so its entry is one the store reaches
        // only through another entry.
        project.write_file(
            "vendor/wrapper/package.json",
            r#"{ "name": "wrapper", "version": "1.0.0", "main": "index.js", "dependencies": { "tool": "link:../tool" } }"#,
        );
        project.write_file(
            "vendor/wrapper/index.js",
            "module.exports = require('tool');\n",
        );
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);

        let prune = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .args(["cache", "prune", "--apply", "--json", "--project"])
            .arg(project.path())
            .output()
            .expect("run cache prune");
        assert_succeeded(&prune, &format!("{store_version}: prune"));
        project.write_file("vendor/tool/index.js", "module.exports = 'edited';\n");
        assert_eq!(
            require_text(&project, "", "wrapper"),
            "edited",
            "{store_version}: prune keeps the linked entry, which still leads to the folder"
        );

        let verify = lpm(&project)
            .env("LPM_STORE_VERSION", store_version)
            .args(["--json", "store", "verify", "--deep"])
            .output()
            .expect("run store verify");
        assert_succeeded(&verify, &format!("{store_version}: store verify"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_link_folders_bins_run_from_the_projects_bin_directory_and_follow_its_edits() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for consumer in Consumer::ALL {
            let context = format!("{store_version}, {consumer:?}");
            let project = consumer_of_tool(
                consumer,
                "link:",
                r#"{ "name": "tool", "version": "1.0.0", "bin": { "tool": "cli.js" } }"#,
                "",
            );
            project.write_file(
                "vendor/tool/cli.js",
                "#!/usr/bin/env node\nprocess.stdout.write('first');\n",
            );
            let dir = consumer.dir();
            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &context);
            let run_tool = || {
                let output = std::process::Command::new(
                    project.path().join(dir).join("node_modules/.bin/tool"),
                )
                .current_dir(project.path().join(dir))
                .output()
                .expect("run the link's bin");
                assert_succeeded(&output, &context);
                String::from_utf8_lossy(&output.stdout).into_owned()
            };
            assert_eq!(run_tool(), "first", "{context}");
            project.write_file(
                "vendor/tool/cli.js",
                "#!/usr/bin/env node\nprocess.stdout.write('edited');\n",
            );
            assert_eq!(
                run_tool(),
                "edited",
                "{context}: the bin runs the folder's file"
            );
        }
    }
}

#[tokio::test]
async fn a_link_inside_a_file_folder_is_a_live_symlink_that_installs_nothing_for_it() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for consumer in Consumer::ALL {
            let context = format!("{store_version}, {consumer:?}");
            let project = consumer_of_tool(
                consumer,
                "file:",
                r#"{ "name": "tool", "version": "1.0.0", "main": "index.js", "dependencies": { "child": "link:../child" } }"#,
                "",
            );
            project.write_file(
                "vendor/tool/index.js",
                "module.exports = require('child');\n",
            );
            project.write_file(
                "vendor/child/package.json",
                r#"{ "name": "child", "version": "1.0.0", "main": "index.js", "dependencies": { "child-dep": "^1.0.0" } }"#,
            );
            project.write_file(
                "vendor/child/index.js",
                "module.exports = 'first:' + require('child-dep');\n",
            );
            project.write_file(
                "vendor/child/node_modules/child-dep/package.json",
                r#"{ "name": "child-dep", "version": "1.0.0" }"#,
            );
            project.write_file(
                "vendor/child/node_modules/child-dep/index.js",
                "module.exports = 'own';\n",
            );
            let dir = consumer.dir();

            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &context);
            assert_eq!(
                require_text(&project, dir, "tool"),
                "first:own",
                "{context}"
            );
            let locked = lockfile(&project, dir);
            let child = locked
                .packages
                .iter()
                .find(|package| package.name == "child")
                .expect("lpm.lock records the link");
            assert!(
                child
                    .source
                    .as_deref()
                    .is_some_and(|source| source.starts_with("link+"))
                    && child.dependencies.is_empty(),
                "{context}: {child:?}"
            );
            assert!(
                locked
                    .packages
                    .iter()
                    .all(|package| package.name != "child-dep"),
                "{context}: the link's own dependency is its own install's"
            );

            project.write_file(
                "vendor/child/index.js",
                "module.exports = 'edited:' + require('child-dep');\n",
            );
            assert_eq!(
                require_text(&project, dir, "tool"),
                "edited:own",
                "{context}: the copy reaches the live folder"
            );

            for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, {args:?}");
                remove_install_state(&project, dir);
                let output = install(&project, &mock, dir, store_version, args);
                assert_succeeded(&output, &step);
                assert_eq!(require_text(&project, dir, "tool"), "edited:own", "{step}");
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_link_to_a_missing_folder_is_linked_and_resolves_once_the_folder_exists() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        for consumer in Consumer::ALL {
            let context = format!("{store_version}, {consumer:?}");
            let project = consumer_of_tool(consumer, "link:", TOOL, "");
            std::fs::remove_dir_all(project.path().join("vendor/tool")).unwrap();
            let dir = consumer.dir();

            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &context);
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("does not exist"),
                "{context}: the install says the folder is missing\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let link = project.path().join(dir).join("node_modules/tool");
            assert!(
                link.symlink_metadata().is_ok(),
                "{context}: node_modules/tool is linked before the folder exists"
            );

            for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{context}, {args:?}");
                remove_install_state(&project, dir);
                let output = install(&project, &mock, dir, store_version, args);
                assert_succeeded(&output, &step);
                assert!(link.symlink_metadata().is_ok(), "{step}");
            }

            project.write_file("vendor/tool/package.json", TOOL);
            project.write_file("vendor/tool/index.js", "module.exports = 'arrived';\n");
            assert_eq!(
                require_text(&project, dir, "tool"),
                "arrived",
                "{context}: the folder is reachable once it exists, without an install"
            );
            let output = install(&project, &mock, dir, store_version, &[]);
            assert_succeeded(&output, &format!("{context}: after the folder exists"));
            assert_eq!(locked_tool(&project, dir).version, "1.0.0", "{context}");
            assert_eq!(require_text(&project, dir, "tool"), "arrived", "{context}");
        }
    }
}

#[tokio::test]
async fn a_link_folders_lifecycle_scripts_are_left_to_the_folder() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        let project = consumer_of_tool(
            Consumer::Project,
            "link:",
            r#"{
  "name": "tool",
  "version": "1.0.0",
  "main": "index.js",
  "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('ran', '')\"" }
}"#,
            "",
        );
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !printed.contains("approve-scripts"),
            "{store_version}: the consumer has no script of the folder's to approve\n{printed}"
        );
        let build_state = project.path().join(".lpm/build-state.json");
        assert!(
            !std::fs::read_to_string(&build_state).is_ok_and(|state| state.contains("\"tool\"")),
            "{store_version}: the install records no blocked script of the folder's"
        );
        assert!(
            !project.path().join("vendor/tool/ran").exists(),
            "{store_version}: the install runs no script in the folder"
        );
    }
}
