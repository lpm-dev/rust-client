//! Workflow contracts for `link:` dependencies: a `link:` folder is a live
//! symlink to the folder in every store layout, its own dependencies and
//! peers come from the folder's own `node_modules`, and the lockfile records
//! the link without them, as pnpm does.

#[allow(unused_imports)]
use crate::support;

use std::path::Path;
use std::process::Output;

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry, store_versions};
#[cfg(unix)]
use support::{write_signed_unlock, write_signed_unlock_for};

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

/// Assert a frozen install refused the lockfile as out of date, rather than
/// failing for some other reason.
fn assert_frozen_mismatch(output: &Output, context: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("Frozen lockfile mismatch"),
        "{context}\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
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
    for store_version in store_versions(&["v1", "v2", "v3"]) {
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
        assert_frozen_mismatch(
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
            assert_frozen_mismatch(&output, &format!("{step}: frozen"));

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
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.contains("does not exist"),
                    "{step}: a replay says the folder is missing too\nstderr: {stderr}"
                );
                assert!(
                    !stderr.contains("cannot prove all lifecycle packages are trusted"),
                    "{step}: the missing folder has no scripts to trust\nstderr: {stderr}"
                );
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
        // A scripted package beside the link, so the install reports the
        // scripts it holds back.
        let manifest = project.read_file("package.json").replace(
            r#""dependencies": {"#,
            r#""dependencies": { "helper": "file:./vendor/helper","#,
        );
        project.write_file("package.json", &manifest);
        project.write_file("vendor/helper/package.json", SCRIPTED_HELPER);
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !hint_names_script_of(&printed, "tool"),
            "{store_version}: the consumer has no script of the folder's to approve\n{printed}"
        );
        let build_state = std::fs::read_to_string(project.path().join(".lpm/build-state.json"))
            .unwrap_or_default();
        assert!(
            build_state.contains("\"helper\""),
            "{store_version}: the helper's script is held back: {build_state}"
        );
        assert!(
            !build_state.contains("\"tool\""),
            "{store_version}: the install records no blocked script of the folder's"
        );
        assert!(
            !project.path().join("vendor/tool/ran").exists(),
            "{store_version}: the install runs no script in the folder"
        );
    }
}

const SCRIPTED_HELPER: &str = r#"{
  "name": "helper",
  "version": "1.0.0",
  "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built', '')\"" }
}"#;

/// Whether an install's report of held-back scripts names a script of
/// `package`'s.
fn hint_names_script_of(printed: &str, package: &str) -> bool {
    let named = format!("{package}@");
    printed.lines().any(|line| {
        line.trim_start().starts_with(&named)
            && (line.contains("postinstall") || line.contains("not trusted"))
    })
}

fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[cfg(unix)]
#[tokio::test]
async fn approved_packages_build_beside_link_folders_with_scripts_without_manifests_or_folders() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{
  "name": "consumer",
  "version": "1.0.0",
  "dependencies": {
    "helper": "file:./vendor/helper",
    "tool": "link:./vendor/tool",
    "assets": "link:./vendor/assets",
    "later": "link:./vendor/later"
  }
}"#,
        );
        project.write_file("vendor/helper/package.json", SCRIPTED_HELPER);
        project.write_file(
            "vendor/tool/package.json",
            r#"{ "name": "tool", "version": "1.0.0", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('ran', '')\"" } }"#,
        );
        project.write_file("vendor/assets/logo.txt", "logo");
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        assert!(
            !hint_names_script_of(&printed(&output), "tool"),
            "{store_version}: the link's script is no install's to hold back\n{}",
            printed(&output)
        );

        write_signed_unlock(&project, &["trust-bulk-approve", "scripts-allow"]);
        let approve = lpm(&project)
            .env("LPM_STORE_VERSION", store_version)
            .args(["approve-scripts", "helper"])
            .output()
            .expect("approve the helper's script");
        assert_succeeded(&approve, &format!("{store_version}: approve"));

        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let step = format!("{store_version}, {args:?}");
            remove_install_state(&project, "");
            let output = install(&project, &mock, "", store_version, args);
            assert_succeeded(&output, &step);
            assert!(
                !printed(&output).contains("cannot prove all lifecycle packages are trusted"),
                "{step}: the links hold no script to trust\n{}",
                printed(&output)
            );
            assert!(
                project.path().join("node_modules/helper/built").exists(),
                "{step}: the approved helper builds\n{}",
                printed(&output)
            );
            assert!(!project.path().join("vendor/tool/ran").exists(), "{step}");
        }
    }
}

#[cfg(unix)]
fn rebuild(project: &TempProject, store_version: &str, args: &[&str]) -> Output {
    lpm(project)
        .env("LPM_STORE_VERSION", store_version)
        .arg("rebuild")
        .args(args)
        .output()
        .expect("run rebuild")
}

#[cfg(unix)]
#[tokio::test]
async fn a_direct_link_of_the_same_name_and_version_does_not_shadow_an_approved_copy_in_auto_build()
{
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        // A missing link folder links as version 0.0.0.
        for (linked_folder, version) in [(true, "1.0.0"), (false, "0.0.0")] {
            let step = format!("{store_version}, link folder present: {linked_folder}");
            let project = TempProject::empty(
                r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "tool": "link:./vendor/linked-tool", "wrapper": "file:./vendor/wrapper" } }"#,
            );
            project.write_file(
                "vendor/wrapper/package.json",
                r#"{ "name": "wrapper", "version": "1.0.0", "dependencies": { "tool": "file:../copied-tool" } }"#,
            );
            project.write_file(
                "vendor/copied-tool/package.json",
                &format!(
                    r#"{{ "name": "tool", "version": "{version}", "scripts": {{ "postinstall": "node -e \"require('fs').writeFileSync('built', '')\"" }} }}"#
                ),
            );
            if linked_folder {
                project.write_file(
                    "vendor/linked-tool/package.json",
                    r#"{ "name": "tool", "version": "1.0.0", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('ran', '')\"" } }"#,
                );
            }
            let output = install(&project, &mock, "", store_version, &[]);
            assert_succeeded(&output, &step);
            approve(&project, "", store_version, "tool");

            for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
                let step = format!("{step}, {args:?}");
                remove_install_state(&project, "");
                let output = install(&project, &mock, "", store_version, args);
                assert_succeeded(&output, &step);
                assert!(
                    !printed(&output).contains("cannot prove all lifecycle packages are trusted"),
                    "{step}: the link stands in for no store package\n{}",
                    printed(&output)
                );
                let wrapper = std::fs::canonicalize(project.path().join("node_modules/wrapper"))
                    .expect("wrapper is installed");
                assert!(
                    wrapper.parent().unwrap().join("tool/built").exists(),
                    "{step}: the approved copy builds\n{}",
                    printed(&output)
                );
                assert!(
                    !project.path().join("vendor/linked-tool/ran").exists(),
                    "{step}"
                );
            }
        }
    }
}

/// Approves `package`'s script in the project at `dir` under `store_version`.
#[cfg(unix)]
fn approve(project: &TempProject, dir: &str, store_version: &str, package: &str) {
    write_signed_unlock_for(
        project,
        &project.path().join(dir),
        &["trust-bulk-approve", "scripts-allow"],
    );
    let output = lpm(project)
        .current_dir(project.path().join(dir))
        .env("LPM_STORE_VERSION", store_version)
        .args(["approve-scripts", package])
        .output()
        .expect("approve the script");
    assert_succeeded(&output, &format!("{store_version}: approve {package}"));
}

/// Adds `name: spec` to the dependencies of the manifest at `dir`, keeping
/// the rest of it, the recorded approvals too.
#[cfg(unix)]
fn add_dependency(project: &TempProject, dir: &str, name: &str, spec: &str) {
    let path = project.path().join(dir).join("package.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    manifest["dependencies"][name] = spec.into();
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn an_approved_script_reads_only_the_link_folders_the_project_declares_and_names_the_rest() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        // Folders outside the project, in no protected place.
        let outside = tempfile::Builder::new()
            .prefix("lpm-links-")
            .tempdir()
            .unwrap();
        let outside = outside.path().canonicalize().unwrap();
        for name in ["shared", "copyonly"] {
            let folder = outside.join(name);
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(
                folder.join("package.json"),
                format!(r#"{{ "name": "{name}", "version": "1.0.0" }}"#),
            )
            .unwrap();
            std::fs::write(folder.join("data.txt"), name).unwrap();
        }
        let link = |name: &str| format!("link:{}", outside.join(name).display());
        let project = TempProject::empty(&format!(
            r#"{{ "name": "consumer", "version": "1.0.0", "dependencies": {{ "foo": "file:./vendor/foo", "shared": "{}" }} }}"#,
            link("shared")
        ));
        project.write_file(
            "vendor/foo/package.json",
            &format!(
                r#"{{ "name": "foo", "version": "1.0.0", "scripts": {{ "postinstall": "node probe.js" }}, "dependencies": {{ "shared": "{}", "copyonly": "{}" }} }}"#,
                link("shared"),
                link("copyonly")
            ),
        );
        project.write_file(
            "vendor/foo/probe.js",
            &format!(
                "const fs = require('fs');\n\
                 const out = [];\n\
                 for (const [name, file] of [['shared', {:?}], ['copyonly', {:?}]]) {{\n\
                   try {{ out.push(name + '=READ:' + fs.readFileSync(file, 'utf8')); }}\n\
                   catch (error) {{ out.push(name + '=BLOCKED:' + error.code); }}\n\
                 }}\n\
                 fs.writeFileSync('probe-result', out.join('\\n'));\n",
                outside.join("shared/data.txt").display().to_string(),
                outside.join("copyonly/data.txt").display().to_string()
            ),
        );
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        approve(&project, "", store_version, "foo");
        let probe = || {
            std::fs::read_to_string(project.path().join("node_modules/foo/probe-result"))
                .unwrap_or_default()
        };

        let output = rebuild(&project, store_version, &[]);
        assert_succeeded(&output, store_version);
        let result = probe();
        assert!(
            result.contains("shared=READ:shared") && result.contains("copyonly=BLOCKED:"),
            "{store_version}: the script reads the declared folder only: {result}\n{}",
            printed(&output)
        );
        let copyonly = outside.join("copyonly").display().to_string();
        assert!(
            printed(&output).lines().any(|line| {
                line.contains("can't read the linked folder")
                    && line.contains(&copyonly)
                    && line.contains("not declared by the project")
            }),
            "{store_version}: the folder withheld is named, with why\n{}",
            printed(&output)
        );

        add_dependency(&project, "", "copyonly", &link("copyonly"));
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: declare copyonly"));
        let output = rebuild(&project, store_version, &["--force"]);
        assert_succeeded(&output, &format!("{store_version}: declare copyonly"));
        let result = probe();
        assert!(
            result.contains("copyonly=READ:copyonly"),
            "{store_version}: once the project declares it, the folder is read: {result}\n{}",
            printed(&output)
        );
        assert!(
            !printed(&output).contains("can't read the linked folder"),
            "{store_version}\n{}",
            printed(&output)
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_folder_a_linked_folder_links_is_read_once_the_project_declares_it_and_named_until_then()
{
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let outside = tempfile::Builder::new()
            .prefix("lpm-links-")
            .tempdir()
            .unwrap();
        let outside = outside.path().canonicalize().unwrap();
        let link = |name: &str| format!("link:{}", outside.join(name).display());
        std::fs::create_dir_all(outside.join("shared2")).unwrap();
        std::fs::write(
            outside.join("shared2/package.json"),
            r#"{ "name": "shared2", "version": "1.0.0" }"#,
        )
        .unwrap();
        std::fs::write(
            outside.join("shared2/index.js"),
            "module.exports = 'shared2';\n",
        )
        .unwrap();
        std::fs::create_dir_all(outside.join("shared")).unwrap();
        std::fs::write(
            outside.join("shared/package.json"),
            format!(
                r#"{{ "name": "shared", "version": "1.0.0", "dependencies": {{ "shared2": "{}" }} }}"#,
                link("shared2")
            ),
        )
        .unwrap();
        std::fs::write(
            outside.join("shared/index.js"),
            "module.exports = 'shared+' + require('shared2');\n",
        )
        .unwrap();
        let project = TempProject::empty(&format!(
            r#"{{ "name": "consumer", "version": "1.0.0", "dependencies": {{ "foo": "file:./vendor/foo", "shared": "{}" }} }}"#,
            link("shared")
        ));
        project.write_file(
            "vendor/foo/package.json",
            &format!(
                r#"{{ "name": "foo", "version": "1.0.0", "scripts": {{ "postinstall": "node probe.js" }}, "dependencies": {{ "shared": "{}" }} }}"#,
                link("shared")
            ),
        );
        project.write_file(
            "vendor/foo/probe.js",
            "let out;\n\
             try { out = 'LOADED:' + require('shared'); } catch (error) { out = 'FAILED:' + error.code; }\n\
             require('fs').writeFileSync('probe-result', out);\n",
        );
        let shared = outside.join("shared").display().to_string();
        assert_succeeded(
            &install(&project, &mock, &shared, store_version, &[]),
            &format!("{store_version}: install in shared"),
        );
        assert_succeeded(
            &install(&project, &mock, "", store_version, &[]),
            store_version,
        );
        approve(&project, "", store_version, "foo");
        let probe = || {
            std::fs::read_to_string(project.path().join("node_modules/foo/probe-result"))
                .unwrap_or_default()
        };

        let output = rebuild(&project, store_version, &[]);
        assert_succeeded(&output, store_version);
        assert!(
            probe().starts_with("FAILED:"),
            "{store_version}: only shared declares shared2: {}\n{}",
            probe(),
            printed(&output)
        );
        let shared2 = outside.join("shared2").display().to_string();
        assert!(
            printed(&output).lines().any(|line| {
                line.contains("can't read the linked folder")
                    && line.contains(&shared2)
                    && line.contains("not declared by the project")
            }),
            "{store_version}: the folder shared loads is named, with why\n{}",
            printed(&output)
        );

        add_dependency(&project, "", "shared2", &link("shared2"));
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: declare shared2"));
        let output = rebuild(&project, store_version, &["--force"]);
        assert_succeeded(&output, &format!("{store_version}: declare shared2"));
        assert_eq!(
            probe(),
            "LOADED:shared+shared2",
            "{store_version}: once the project declares it, shared loads it\n{}",
            printed(&output)
        );
        assert!(
            !printed(&output).contains("can't read the linked folder"),
            "{store_version}\n{}",
            printed(&output)
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rebuild_names_the_linked_folders_scripts_cannot_read_only_when_they_run() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo" } }"#,
        );
        project.write_file(
            "vendor/foo/package.json",
            r#"{ "name": "foo", "version": "1.0.0", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built', '')\"" }, "dependencies": { "gen": "link:../gen" } }"#,
        );
        project.write_file(
            "vendor/gen/package.json",
            r#"{ "name": "gen", "version": "1.0.0" }"#,
        );
        assert_succeeded(
            &install(&project, &mock, "", store_version, &[]),
            store_version,
        );
        approve(&project, "", store_version, "foo");

        let output = rebuild(&project, store_version, &["--json"]);
        assert_succeeded(&output, &format!("{store_version}: rebuild --json"));
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("can't read the linked folder"),
            "{store_version}: JSON output carries no human line\n{}",
            printed(&output)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{store_version}: {error}\n{}", printed(&output)));
        insta::assert_json_snapshot!("rebuild_json_withheld_links", json["withheld_links"], {
            "[].folder" => "[FOLDER]",
        });

        // The package is built, so a rebuild runs no script and says nothing.
        let output = rebuild(&project, store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: rebuild again"));
        assert!(
            !printed(&output).contains("can't read the linked folder"),
            "{store_version}: no script ran\n{}",
            printed(&output)
        );
    }
}

/// Copies `from` into `to`, files and directories, keeping what `to` holds.
#[cfg(unix)]
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_approved_script_cannot_read_lpms_own_directory_linked_from_inside_the_project() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo", "lh": "link:./lpm-data/security", "lhroot": "link:./lpm-data" } }"#,
        );
        let lpm_home = project.path().canonicalize().unwrap().join("lpm-data");
        std::fs::create_dir_all(lpm_home.join("security")).unwrap();
        let secret = lpm_home.join("security/signing-secret.hex");
        project.write_file(
            "vendor/foo/package.json",
            r#"{ "name": "foo", "version": "1.0.0", "scripts": { "postinstall": "node probe.js" }, "dependencies": { "lh": "link:../../lpm-data/security", "lhroot": "link:../../lpm-data" } }"#,
        );
        project.write_file(
            "vendor/foo/probe.js",
            &format!(
                "const fs = require('fs');\n\
                 let result;\n\
                 try {{ result = 'LEAKED:' + fs.readFileSync({:?}, 'utf8'); }}\n\
                 catch (error) {{ result = 'BLOCKED:' + error.code; }}\n\
                 fs.writeFileSync('probe-result', result);\n",
                secret.display().to_string()
            ),
        );
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_HOME", &lpm_home)
            .env("LPM_STORE_VERSION", store_version)
            .arg("install")
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_succeeded(&output, store_version);
        // The approval is signed with LPM's own key, in LPM's directory.
        write_signed_unlock(&project, &["trust-bulk-approve", "scripts-allow"]);
        copy_tree(
            &project.home().join(".lpm/security"),
            &lpm_home.join("security"),
        );
        let approve = lpm(&project)
            .env("LPM_HOME", &lpm_home)
            .env("LPM_STORE_VERSION", store_version)
            .args(["approve-scripts", "foo"])
            .output()
            .expect("approve foo's script");
        assert_succeeded(&approve, &format!("{store_version}: approve"));

        let output = lpm(&project)
            .env("LPM_HOME", &lpm_home)
            .env("LPM_STORE_VERSION", store_version)
            .arg("rebuild")
            .output()
            .expect("run rebuild");
        assert_succeeded(&output, store_version);
        let result = std::fs::read_to_string(project.path().join("node_modules/foo/probe-result"))
            .unwrap_or_default();
        assert!(
            result.starts_with("BLOCKED:"),
            "{store_version}: LPM's directory stays unread: {result}\n{}",
            printed(&output)
        );
        for folder in [lpm_home.join("security"), lpm_home.clone()] {
            let folder = folder.display().to_string();
            assert!(
                printed(&output).lines().any(|line| {
                    line.contains("can't read the linked folder")
                        && line.contains(&format!("{folder}:"))
                }),
                "{store_version}: {folder} is named\n{}",
                printed(&output)
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_approved_copy_reads_the_workspace_member_it_depends_on_whatever_the_members_folder_is_named()
 {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{ "name": "@ws/app", "version": "1.0.0", "dependencies": { "foo": "file:../../vendor/foo" } }"#,
        );
        project.write_file(
            "packages/secrets/package.json",
            r#"{ "name": "@ws/dep", "version": "1.0.0", "main": "index.js" }"#,
        );
        project.write_file(
            "packages/secrets/index.js",
            "module.exports = 'member-code';",
        );
        project.write_file(
            "vendor/foo/package.json",
            r#"{ "name": "foo", "version": "1.0.0", "scripts": { "postinstall": "node probe.js" }, "dependencies": { "@ws/dep": "workspace:*" } }"#,
        );
        project.write_file(
            "vendor/foo/probe.js",
            "const fs = require('fs');\n\
             let result;\n\
             try { result = 'READ:' + require('@ws/dep'); }\n\
             catch (error) { result = 'BLOCKED:' + (error.code || error.message); }\n\
             fs.writeFileSync('probe-result', result);\n",
        );
        let output = install(&project, &mock, "packages/app", store_version, &[]);
        assert_succeeded(&output, store_version);
        approve(&project, "packages/app", store_version, "foo");

        let output = lpm(&project)
            .current_dir(project.path().join("packages/app"))
            .env("LPM_STORE_VERSION", store_version)
            .arg("rebuild")
            .output()
            .expect("run rebuild");
        assert_succeeded(&output, store_version);
        let result = std::fs::read_to_string(
            project
                .path()
                .join("packages/app/node_modules/foo/probe-result"),
        )
        .unwrap_or_default();
        assert_eq!(
            result,
            "READ:member-code",
            "{store_version}: a member is read whatever its folder is named\n{}",
            printed(&output)
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_approved_copy_whose_link_folder_is_missing_or_has_no_manifest_still_rebuilds() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        // The project declares the link too, so the script may read the
        // folder once it is there.
        let project = TempProject::empty(
            r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo", "gen": "link:./vendor/generated" } }"#,
        );
        project.write_file(
            "vendor/foo/package.json",
            r#"{ "name": "foo", "version": "1.0.0", "scripts": { "postinstall": "node -e \"require('fs').writeFileSync('built', '')\"" }, "dependencies": { "gen": "link:../generated" } }"#,
        );
        let output = install(&project, &mock, "", store_version, &[]);
        assert_succeeded(&output, store_version);
        write_signed_unlock(&project, &["trust-bulk-approve", "scripts-allow"]);
        let approve = lpm(&project)
            .env("LPM_STORE_VERSION", store_version)
            .args(["approve-scripts", "foo"])
            .output()
            .expect("approve foo's script");
        assert_succeeded(&approve, &format!("{store_version}: approve"));

        let output = rebuild(&project, store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: a missing link folder"));
        assert!(
            project.path().join("node_modules/foo/built").exists(),
            "{store_version}"
        );

        std::fs::remove_file(project.path().join("node_modules/foo/built")).unwrap();
        project.write_file("vendor/generated/README", "generated later");
        let output = rebuild(&project, store_version, &["--force"]);
        assert_succeeded(
            &output,
            &format!("{store_version}: a link folder without a manifest"),
        );
        assert!(
            project.path().join("node_modules/foo/built").exists(),
            "{store_version}"
        );
        assert!(
            !printed(&output).contains("can't read the linked folder"),
            "{store_version}: the declared folder is read, and offers no command\n{}",
            printed(&output)
        );
    }
}

#[tokio::test]
async fn a_link_folder_that_declares_dependencies_without_installing_them_is_named() {
    let mock = MockRegistry::start().await;
    for store_version in store_versions(&["v1", "v2"]) {
        for linker in ["hoisted", "isolated"] {
            let context = format!("{store_version}, {linker}");
            let project = consumer_of_tool(
                Consumer::Project,
                "link:",
                r#"{ "name": "tool", "version": "1.0.0", "dependencies": { "helper": "file:../helper" } }"#,
                "",
            );
            project.write_file(
                "vendor/helper/package.json",
                r#"{ "name": "helper", "version": "1.0.0" }"#,
            );
            let output = install(&project, &mock, "", store_version, &["--linker", linker]);
            assert_succeeded(&output, &context);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("'tool'")
                    && stderr.contains("no node_modules")
                    && stderr.contains("(helper)"),
                "{context}: the install says the link's dependencies are its own to install\nstderr: {stderr}"
            );

            // Node finds a dependency in the folder's own node_modules or in
            // one above it, as a hoisted install puts it.
            for installed_at in ["vendor/tool/node_modules", "vendor/node_modules"] {
                let step = format!("{context}, helper in {installed_at}");
                let _ = std::fs::remove_dir_all(project.path().join("vendor/tool/node_modules"));
                let _ = std::fs::remove_dir_all(project.path().join("vendor/node_modules"));
                project.write_file(
                    &format!("{installed_at}/helper/package.json"),
                    r#"{ "name": "helper", "version": "1.0.0" }"#,
                );
                remove_install_state(&project, "");
                let _ = std::fs::remove_file(project.path().join(lpm_lockfile::LOCKFILE_NAME));
                let output = install(&project, &mock, "", store_version, &["--linker", linker]);
                assert_succeeded(&output, &step);
                assert!(
                    !String::from_utf8_lossy(&output.stderr).contains("no node_modules"),
                    "{step}: a link whose dependencies Node finds isn't named\nstderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

#[tokio::test]
async fn a_direct_link_to_or_through_a_regular_file_needs_a_directory_in_every_store_layout() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for target in ["../plain.txt", "../plain.txt/inside"] {
            let context = format!("{store_version}, {target}");
            let project = TempProject::empty(r#"{ "name": "root", "version": "1.0.0" }"#);
            project.write_file("plain.txt", "not a folder\n");
            project.write_file(
                "app/package.json",
                &format!(
                    r#"{{ "name": "app", "version": "1.0.0", "dependencies": {{ "bad": "link:{target}" }} }}"#
                ),
            );
            let output = install(&project, &mock, "app", store_version, &[]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("link: requires a directory"),
                "{context}\nstderr: {stderr}"
            );
            assert!(
                std::fs::symlink_metadata(project.path().join("app/node_modules/bad")).is_err(),
                "{context}"
            );
            assert!(!project.path().join("app/lpm.lock").exists(), "{context}");

            let output = install(&project, &mock, "app", store_version, &["--json"]);
            let json: serde_json::Value =
                serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                    panic!(
                        "{context}: install --json is no JSON ({error})\nstdout: {}",
                        String::from_utf8_lossy(&output.stdout)
                    )
                });
            assert_eq!(json["error_code"], "dependency_source", "{context}: {json}");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_direct_link_that_cannot_be_read_is_a_dependency_source_error() {
    use std::os::unix::fs::PermissionsExt;
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2"] {
        let project = TempProject::empty(r#"{ "name": "root", "version": "1.0.0" }"#);
        project.write_file(
            "locked/inside/package.json",
            r#"{ "name": "bad", "version": "1.0.0" }"#,
        );
        project.write_file(
            "app/package.json",
            r#"{ "name": "app", "version": "1.0.0", "dependencies": { "bad": "link:../locked/inside" } }"#,
        );
        let locked = project.path().join("locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::metadata(locked.join("inside")).is_ok();
        let output = install(&project, &mock, "app", store_version, &["--json"]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if readable_anyway {
            eprintln!("skipped: this user reads through a folder without permissions");
            return;
        }
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "{store_version}: install --json is no JSON ({error})\nstdout: {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            });
        assert_eq!(
            json["error_code"], "dependency_source",
            "{store_version}: {json}"
        );
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|error| error.contains("unreadable")),
            "{store_version}: {json}"
        );
    }
}

#[tokio::test]
async fn doctor_reports_a_link_through_a_regular_file_as_the_link_to_a_file_install_refuses() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        let project = TempProject::empty(r#"{ "name": "root", "version": "1.0.0" }"#);
        project.write_file("plain.txt", "not a folder\n");
        project.write_file(
            "app/package.json",
            r#"{ "name": "app", "version": "1.0.0", "dependencies": { "bad": "link:../plain.txt/inside" } }"#,
        );
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .current_dir(project.path().join("app"))
            .args(["doctor", "--json"])
            .output()
            .expect("run doctor");
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "{store_version}: doctor --json is no JSON ({error})\nstdout: {}",
                    String::from_utf8_lossy(&output.stdout)
                )
            });
        let local_sources = json["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .filter(|check| {
                check["code"]
                    .as_str()
                    .is_some_and(|code| code.starts_with("local_source_"))
            })
            .map(|check| check["code"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            local_sources,
            ["local_source_link_to_file"],
            "{store_version}: {json:#}"
        );
    }
}

#[tokio::test]
async fn doctor_fails_a_file_or_link_dependency_that_names_no_path() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(
        r#"{ "name": "app", "version": "1.0.0", "dependencies": { "copied": "file:", "linked": "link:" } }"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor --json is no JSON ({error})\nstdout: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    let local_sources = json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .filter(|check| {
            check["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("local_source_"))
        })
        .map(|check| {
            (
                check["code"].as_str().unwrap(),
                check["severity"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        local_sources,
        [
            ("local_source_empty_path", "fail"),
            ("local_source_empty_path", "fail")
        ],
        "{json:#}"
    );
}

#[tokio::test]
async fn a_nested_link_to_a_regular_file_fails_the_install_before_writing_a_lockfile() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2", "v3"] {
        for target in ["../child.js", "../child.js/inside"] {
            let context = format!("{store_version}, {target}");
            let project = consumer_of_tool(
                Consumer::Project,
                "file:",
                &format!(
                    r#"{{ "name": "tool", "version": "1.0.0", "dependencies": {{ "child": "link:{target}" }} }}"#
                ),
                "",
            );
            project.write_file("vendor/child.js", "module.exports = 'file';\n");
            let output = install(&project, &mock, "", store_version, &[]);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("link: requires a directory"),
                "{context}\nstderr: {stderr}"
            );
            assert!(!project.path().join("lpm.lock").exists(), "{context}");
        }
    }
}

#[tokio::test]
async fn a_link_folders_manifest_identity_is_what_its_row_records() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        // A manifest without a name links under the dependency's name.
        let nameless =
            consumer_of_tool(Consumer::Project, "link:", r#"{ "version": "2.0.0" }"#, "");
        let output = install(&nameless, &mock, "", store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: nameless"));
        let row = locked_tool(&nameless, "");
        assert_eq!((row.name.as_str(), row.version.as_str()), ("tool", "2.0.0"));

        // A manifest removed after the install leaves the row stale.
        let removed = consumer_of_tool(Consumer::Project, "link:", TOOL, "");
        assert_succeeded(
            &install(&removed, &mock, "", store_version, &[]),
            store_version,
        );
        std::fs::rename(
            removed.path().join("vendor/tool/package.json"),
            removed.path().join("vendor/tool/package.json.bak"),
        )
        .unwrap();
        remove_install_state(&removed, "");
        let output = install(&removed, &mock, "", store_version, &["--frozen-lockfile"]);
        assert_frozen_mismatch(&output, &format!("{store_version}: the manifest went away"));
        let output = install(&removed, &mock, "", store_version, &[]);
        assert_succeeded(
            &output,
            &format!("{store_version}: relock without the manifest"),
        );
        assert_eq!(
            locked_tool(&removed, "").version,
            "0.0.0",
            "{store_version}"
        );

        // A link locked before its folder existed replays once the folder
        // appears, and says the lockfile is behind.
        let later = consumer_of_tool(Consumer::Project, "link:", TOOL, "");
        std::fs::remove_dir_all(later.path().join("vendor/tool")).unwrap();
        assert_succeeded(
            &install(&later, &mock, "", store_version, &[]),
            store_version,
        );
        later.write_file("vendor/tool/package.json", TOOL);
        later.write_file("vendor/tool/index.js", "module.exports = 'arrived';\n");
        remove_install_state(&later, "");
        let output = install(&later, &mock, "", store_version, &["--frozen-lockfile"]);
        assert_succeeded(
            &output,
            &format!("{store_version}: frozen after the folder appeared"),
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("unsafe source")
                && stderr.contains("run `lpm install` and commit lpm.lock"),
            "{store_version}\nstderr: {stderr}"
        );
        assert_eq!(
            require_text(&later, "", "tool"),
            "arrived",
            "{store_version}"
        );
        let output = install(&later, &mock, "", store_version, &[]);
        assert_succeeded(&output, &format!("{store_version}: relock"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("resolving again to record their manifests"),
            "{store_version}: the install says why it resolves again\nstderr: {stderr}"
        );
        assert_eq!(locked_tool(&later, "").version, "1.0.0", "{store_version}");
    }
}

#[tokio::test]
async fn store_v1_refuses_to_replay_a_link_whose_folder_is_gone() {
    let mock = MockRegistry::start().await;
    for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
        for keep_install_state in [false, true] {
            let context = format!("{args:?}, install state kept: {keep_install_state}");
            let project = consumer_of_tool(Consumer::Project, "link:", TOOL, "");
            assert_succeeded(&install(&project, &mock, "", "v1", &[]), &context);
            std::fs::remove_dir_all(project.path().join("vendor/tool")).unwrap();
            if !keep_install_state {
                remove_install_state(&project, "");
            }
            for attempt in ["first", "again"] {
                let output = install(&project, &mock, "", "v1", args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !output.status.success()
                        && (stderr.contains("vendor/tool") || stderr.contains(r"vendor\tool")),
                    "{context}, {attempt}: store v1 needs the folder's files\nstderr: {stderr}"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_older_lockfile_whose_link_row_reaches_a_copy_replays_with_a_repair_hint() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = consumer_of_tool(
            Consumer::Project,
            "link:",
            r#"{ "name": "tool", "version": "1.0.0", "main": "index.js", "dependencies": { "helper": "file:../helper" } }"#,
            "",
        );
        project.write_file(
            "vendor/helper/package.json",
            r#"{ "name": "helper", "version": "1.0.0" }"#,
        );
        assert_succeeded(
            &install(&project, &mock, "", store_version, &[]),
            store_version,
        );
        // An LPM CLI that copied `link:` folders recorded the folder's own
        // dependency as a row the link's row has an edge to.
        let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&lockfile_path).unwrap();
        let source = "directory+vendor/helper";
        let helper = lpm_lockfile::LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                "helper",
                "1.0.0",
                source,
                "root/tool/helper",
            )),
            name: "helper".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            manifest_fingerprint: Some(format!("sha256-{}", "0".repeat(64))),
            ..Default::default()
        };
        let slot = format!(
            "helper@{}",
            helper.source_kind().unwrap().unwrap().source_id()
        );
        let tool = lockfile
            .packages
            .iter_mut()
            .find(|package| package.name == "tool")
            .unwrap();
        tool.dependencies.push(slot);
        tool.dependency_targets
            .insert("helper".to_string(), helper.instance_id.unwrap());
        lockfile.add_package(helper);
        lockfile.write_to_file(&lockfile_path).unwrap();

        for args in [&["--frozen-lockfile"][..], &["--offline"][..]] {
            let step = format!("{store_version}, {args:?}");
            remove_install_state(&project, "");
            let output = install(&project, &mock, "", store_version, args);
            assert_succeeded(&output, &step);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("unsafe source")
                    && stderr.contains("run `lpm install` and commit lpm.lock"),
                "{step}: the replay links the folder and says how to record it\nstderr: {stderr}"
            );
            assert!(
                tool_is_linked_to_its_folder(&project, Consumer::Project),
                "{step}"
            );
        }
    }
}

#[tokio::test]
async fn store_v1_refuses_a_required_missing_link_inside_a_copy_fresh_and_replayed_alike() {
    let mock = MockRegistry::start().await;
    let refused = |output: &Output, context: &str| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr.contains(
                    "store v1 links a folder's files, so it can't link `link:` dependency 'gen'"
                ),
            "{context}: store v1 needs the folder's files\nstderr: {stderr}"
        );
    };
    let project = TempProject::empty(
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo" } }"#,
    );
    project.write_file(
        "vendor/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0", "dependencies": { "gen": "link:../generated" } }"#,
    );
    refused(&install(&project, &mock, "", "v1", &[]), "fresh");

    assert_succeeded(&install(&project, &mock, "", "v2", &[]), "v2");
    for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
        remove_install_state(&project, "");
        refused(
            &install(&project, &mock, "", "v1", args),
            &format!("replay with {args:?}"),
        );
    }
}

#[tokio::test]
async fn store_v1_replays_without_an_optional_or_omitted_link_whose_folder_is_gone() {
    let mock = MockRegistry::start().await;
    for (field, omit) in [
        ("optionalDependencies", None),
        ("optionalDependencies", Some("--omit=optional")),
        ("devDependencies", Some("--omit=dev")),
    ] {
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let context = format!("{field}, {omit:?}, {args:?}");
            let project = TempProject::empty(&format!(
                r#"{{ "name": "consumer", "version": "1.0.0", "{field}": {{ "later": "link:./vendor/later" }} }}"#
            ));
            assert_succeeded(&install(&project, &mock, "", "v2", &[]), &context);
            remove_install_state(&project, "");
            let args = args.iter().copied().chain(omit).collect::<Vec<_>>();
            let output = install(&project, &mock, "", "v1", &args);
            assert_succeeded(&output, &context);
            assert!(
                std::fs::symlink_metadata(project.path().join("node_modules/later")).is_err(),
                "{context}: a store v1 replay leaves the link out, as its fresh install does"
            );
        }
    }
}

#[tokio::test]
async fn editing_a_link_folders_files_leaves_the_install_up_to_date() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = consumer_of_tool(Consumer::Project, "link:", TOOL, "");
        assert_succeeded(
            &install(&project, &mock, "", store_version, &[]),
            store_version,
        );
        project.write_file("vendor/tool/index.js", "module.exports = 'edited';\n");
        project.write_file("vendor/tool/extra.js", "module.exports = 'added';\n");
        let output = lpm_with_registry(&project, &mock.url())
            .env("LPM_STORE_VERSION", store_version)
            .args(["--json", "install"])
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_succeeded(&output, store_version);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{store_version}: {error}: {}", printed(&output)));
        assert_eq!(
            report["up_to_date"], true,
            "{store_version}: the link is live, so its files never make the install stale: {report}"
        );
    }
}

#[tokio::test]
async fn strict_peer_replay_accepts_a_link_peer_whose_folder_does_not_exist_yet() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = consumer_of_tool(
            Consumer::Project,
            "file:",
            r#"{ "name": "tool", "version": "1.0.0", "main": "index.js", "peerDependencies": { "child": "link:../child" } }"#,
            r#", "lpm": { "strictPeerDependencies": true }"#,
        );
        project.write_file(
            "vendor/tool/index.js",
            "module.exports = require('child');\n",
        );
        for args in [&[][..], &["--frozen-lockfile"][..], &["--offline"][..]] {
            let step = format!("{store_version}, {args:?}");
            remove_install_state(&project, "");
            let output = install(&project, &mock, "", store_version, args);
            assert_succeeded(&output, &step);
        }
        project.write_file(
            "vendor/child/package.json",
            r#"{ "name": "child", "version": "1.0.0" }"#,
        );
        project.write_file("vendor/child/index.js", "module.exports = 'arrived';\n");
        assert_eq!(
            require_text(&project, "", "tool"),
            "arrived",
            "{store_version}: the copy's peer link resolves once the folder exists"
        );
    }
}
