//! Workflow contracts for `link:` dependencies: a `link:` folder is a live
//! symlink to the folder in every store layout, its own dependencies and
//! peers come from the folder's own `node_modules`, and the lockfile records
//! the link without them, as pnpm does.

mod support;

use std::path::Path;
use std::process::Output;

use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry, write_signed_unlock};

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

/// A `file:` copy `foo` with a postinstall `script`, whose own `file:`
/// dependency `bar` declares `bar_dependencies`, with the postinstall
/// approved and the build state recorded by an install under
/// `store_version`.
fn approved_copy_reaching(
    mock_url: &str,
    store_version: &str,
    script: &str,
    bar_dependencies: &str,
) -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo" } }"#,
    );
    project.write_file(
        "vendor/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0", "scripts": { "postinstall": "node probe.js" }, "dependencies": { "bar": "file:../bar" } }"#,
    );
    project.write_file("vendor/foo/probe.js", script);
    project.write_file(
        "vendor/bar/package.json",
        &format!(
            r#"{{ "name": "bar", "version": "1.0.0", "dependencies": {{ {bar_dependencies} }} }}"#
        ),
    );
    let output = lpm_with_registry(&project, mock_url)
        .env("LPM_STORE_VERSION", store_version)
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_succeeded(&output, store_version);
    write_signed_unlock(&project, &["trust-bulk-approve", "scripts-allow"]);
    let approve = lpm(&project)
        .env("LPM_STORE_VERSION", store_version)
        .args(["approve-scripts", "foo"])
        .output()
        .expect("approve foo's script");
    assert_succeeded(&approve, &format!("{store_version}: approve foo"));
    project
}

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
async fn an_approved_script_cannot_read_a_secret_folder_a_nested_link_reaches() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let home_probe = TempProject::empty("{}");
        let aws = home_probe.home().join(".aws");
        std::fs::create_dir_all(&aws).unwrap();
        std::fs::write(
            aws.join("credentials"),
            "aws_secret_access_key = PROBE-SECRET\n",
        )
        .unwrap();
        let script = format!(
            "const fs = require('fs');\n\
             let result;\n\
             try {{ result = 'LEAKED:' + fs.readFileSync({:?}, 'utf8'); }}\n\
             catch (error) {{ result = 'BLOCKED:' + error.code; }}\n\
             fs.writeFileSync('probe-result', result);\n",
            aws.join("credentials").display().to_string()
        );
        let project = approved_copy_reaching(
            &mock.url(),
            store_version,
            &script,
            &format!(r#""creds": "link:{}""#, aws.display()),
        );
        let output = rebuild(&project, store_version, &[]);
        assert_succeeded(&output, store_version);
        let result = std::fs::read_to_string(project.path().join("node_modules/foo/probe-result"))
            .unwrap_or_else(|error| {
                panic!(
                    "{store_version}: the approved script runs: {error}\n{}",
                    printed(&output)
                )
            });
        assert!(
            result.starts_with("BLOCKED:"),
            "{store_version}: a folder only a copied folder links grants the script nothing: {result}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_approved_copy_whose_link_folder_is_missing_or_has_no_manifest_still_rebuilds() {
    let mock = MockRegistry::start().await;
    for store_version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "foo": "file:./vendor/foo" } }"#,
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
    }
}

#[tokio::test]
async fn a_link_folder_that_declares_dependencies_without_installing_them_is_named() {
    let mock = MockRegistry::start().await;
    for store_version in ["v1", "v2"] {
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
                stderr.contains("tool") && stderr.contains("no node_modules"),
                "{context}: the install says the link's dependencies are its own to install\nstderr: {stderr}"
            );

            project.write_file(
                "vendor/tool/node_modules/helper/package.json",
                r#"{ "name": "helper", "version": "1.0.0" }"#,
            );
            remove_install_state(&project, "");
            let output = install(&project, &mock, "", store_version, &["--linker", linker]);
            assert_succeeded(&output, &context);
            assert!(
                !String::from_utf8_lossy(&output.stderr).contains("no node_modules"),
                "{context}: a link with its own node_modules isn't named"
            );
        }
    }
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
                    !output.status.success() && stderr.contains("vendor/tool"),
                    "{context}, {attempt}: store v1 needs the folder's files\nstderr: {stderr}"
                );
            }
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
