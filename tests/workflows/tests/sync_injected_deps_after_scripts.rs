//! Workflow contracts for `syncInjectedDepsAfterScripts`: once a script the
//! workspace lists runs in a member, the copies other projects install of
//! that member (injected workspace dependencies) are refreshed from its
//! files, without an install.

mod support;

use support::{TempProject, lpm_spawnable, lpm_with_registry};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

const UNREACHABLE_REGISTRY: &str = "http://127.0.0.1:1";

/// lib's build writes `index.js` from `src.txt`; app installs lib as a copy.
fn workspace_with(root_lpm: &str) -> TempProject {
    let project = TempProject::empty(&format!(
        r#"{{ "name": "sync-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "lpm": {{ {root_lpm} }} }}"#
    ));
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "build": "node build.js", "lint": "node build.js", "broken": "node build.js && exit 3" } }"#,
    );
    project.write_file(
        "packages/lib/build.js",
        "const fs = require('fs');\nfs.writeFileSync('index.js', `module.exports = ${JSON.stringify(fs.readFileSync('src.txt', 'utf8'))};\\n`);\n",
    );
    project.write_file("packages/lib/src.txt", "first");
    project.write_file("packages/lib/index.js", "module.exports = 'first';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project
}

const SYNC_BUILD: &str = r#""syncInjectedDepsAfterScripts": ["build"]"#;

fn install(project: &TempProject, dir: &str, store_version: &str) {
    let output = lpm_with_registry(project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", store_version)
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, &format!("{store_version}: install in {dir:?}"));
}

fn run(
    project: &TempProject,
    dir: &str,
    store_version: &str,
    args: &[&str],
) -> std::process::Output {
    lpm_with_registry(project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", store_version)
        .current_dir(project.path().join(dir))
        .arg("run")
        .args(args)
        .output()
        .expect("run lpm run")
}

fn assert_success(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn output_text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn app_sees(project: &TempProject) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join("packages/app"))
        .arg("-e")
        .arg("process.stdout.write(require('@fixture/lib'))")
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "require from app failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_listed_script_refreshes_the_members_injected_copies() {
    let settings = [
        (SYNC_BUILD, None),
        (
            "",
            Some("packages:\n  - \"packages/*\"\nsyncInjectedDepsAfterScripts:\n  - build\n"),
        ),
    ];
    for store_version in ["v2", "v3"] {
        for (root_lpm, yaml) in settings {
            let context = format!("{store_version} with {root_lpm:?} {yaml:?}");
            let project = workspace_with(root_lpm);
            if let Some(yaml) = yaml {
                project.write_file("pnpm-workspace.yaml", yaml);
            }
            install(&project, "packages/app", store_version);
            assert_eq!(app_sees(&project), "first");

            project.write_file("packages/lib/src.txt", "built");
            let output = run(&project, "packages/lib", store_version, &["build"]);
            assert_success(&output, &context);
            assert_eq!(
                app_sees(&project),
                "built",
                "{context}: app's copy is refreshed"
            );
            assert!(
                output_text(&output)
                    .contains("Refreshed the injected copy of @fixture/lib in @fixture/app"),
                "{context}: the run says what it refreshed\n{}",
                output_text(&output)
            );
            for install_line in ["Resolving dependencies", "Installing", "installed", "{"] {
                assert!(
                    !output_text(&output).contains(install_line),
                    "{context}: the refresh prints no install output\n{}",
                    output_text(&output)
                );
            }
        }
    }
}

#[test]
fn an_unlisted_or_failed_script_leaves_the_copies_as_they_were() {
    for store_version in ["v2", "v3"] {
        let project = workspace_with(SYNC_BUILD);
        install(&project, "packages/app", store_version);

        project.write_file("packages/lib/src.txt", "linted");
        assert_success(
            &run(&project, "packages/lib", store_version, &["lint"]),
            &format!("{store_version}: lint"),
        );
        assert_eq!(
            app_sees(&project),
            "first",
            "{store_version}: lint isn't listed"
        );

        project.write_file("packages/lib/src.txt", "broken");
        let output = run(&project, "packages/lib", store_version, &["broken"]);
        assert!(
            !output.status.success(),
            "{store_version}: the script fails"
        );
        assert_eq!(
            app_sees(&project),
            "first",
            "{store_version}: a failed script refreshes nothing"
        );
    }
}

#[test]
fn a_listed_script_with_json_output_keeps_the_json_and_refreshes_the_copies() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "packages/app", "v2");
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v2", &["build", "--json"]);
    assert_success(&output, "json");
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is one JSON document: {error}\n{}",
            output_text(&output)
        )
    });
    assert_eq!(app_sees(&project), "built");
}

#[test]
fn a_recursive_run_refreshes_a_members_copies_before_its_consumers_scripts_run() {
    for concurrency in ["1", "4"] {
        let project = workspace_with(SYNC_BUILD);
        let app = r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } }, "scripts": { "build": "node -e \"require('fs').writeFileSync('seen.txt', require('@fixture/lib'))\"" } }"#;
        project.write_file("packages/app/package.json", app);
        install(&project, "", "v2");
        project.write_file("packages/lib/src.txt", "built");
        let output = run(
            &project,
            "",
            "v2",
            &["build", "--all", "--workspace-concurrency", concurrency],
        );
        assert_success(&output, concurrency);
        assert_eq!(
            project.read_file("packages/app/seen.txt"),
            "built",
            "concurrency {concurrency}: app's build saw lib's fresh copy"
        );
    }
}

#[test]
fn a_listed_script_refreshes_nothing_under_store_v1() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "packages/app", "v1");
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v1", &["build"]);
    assert_success(&output, "v1");
    assert!(
        !output_text(&output).contains("Refreshed"),
        "{}",
        output_text(&output)
    );
    assert_eq!(app_sees(&project), "built", "v1 links lib");
}

#[test]
fn a_refresh_that_cannot_replay_the_consumers_lockfile_fails_the_run_and_says_what_to_do() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "packages/app", "v2");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "left-pad": "1.0.0" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v2", &["build"]);
    assert!(!output.status.success(), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(
        text.contains("refreshing its injected copy in @fixture/app failed")
            && text.contains("lpm install"),
        "{text}"
    );
}

#[test]
fn a_watched_listed_script_refreshes_the_copies_after_each_run() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file_and_sync(
        "packages/lib/lpm.json",
        r#"{ "tasks": { "build": { "inputs": ["src.txt"] } } }"#,
    );
    install(&project, "packages/app", "v2");
    project.write_file_and_sync("packages/lib/src.txt", "watched");

    let log = project.path().join("watch.log");
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/lib"))
        .env("LPM_STORE_VERSION", "v2")
        .args(["run", "build", "--watch"])
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap());
    let mut watcher = Watcher(command.spawn().unwrap());
    let wait_for = |watcher: &mut Watcher, expected: &str| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while app_sees(&project) != expected {
            assert!(
                watcher.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
                "the watch didn't refresh app's copy to {expected:?}: {}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    wait_for(&mut watcher, "watched");
    project.write_file_and_sync("packages/lib/src.txt", "rebuilt");
    wait_for(&mut watcher, "rebuilt");
}

struct Watcher(std::process::Child);

impl Drop for Watcher {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = lpm_runner::ports::terminate_child_process_tree(&mut self.0);
        }
    }
}

#[test]
fn a_listed_script_run_as_a_top_level_command_refreshes_the_copies() {
    let project = workspace_with(r#""syncInjectedDepsAfterScripts": ["compile"]"#);
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "compile": "node build.js" } }"#,
    );
    install(&project, "packages/app", "v2");
    project.write_file("packages/lib/src.txt", "compiled");
    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join("packages/lib"))
        .arg("compile")
        .output()
        .expect("run lpm compile");
    assert_success(&output, "lpm compile");
    assert_eq!(app_sees(&project), "compiled");
}

const APP_BUILD_SEES_LIB: &str = r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } }, "scripts": { "build": "node -e \"require('fs').writeFileSync('seen.txt', require('@fixture/lib'))\"" } }"#;

#[test]
fn a_parallel_workspace_run_refreshes_copies_and_keeps_every_members_output() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file("packages/app/package.json", APP_BUILD_SEES_LIB);
    // An unrelated member makes the run's graph more than one chain, so
    // members run on parallel workers, and prints while lib's copy refreshes.
    project.write_file(
        "packages/other/package.json",
        r#"{ "name": "@fixture/other", "version": "1.0.0", "scripts": { "build": "node noisy.js" } }"#,
    );
    project.write_file(
        "packages/other/noisy.js",
        "let i = 0; const t = setInterval(() => { i++; console.log('OTHER_LINE_' + i); if (i >= 60) clearInterval(t); }, 3);\n",
    );
    install(&project, "", "v2");
    project.write_file("packages/lib/src.txt", "built");

    let output = run(
        &project,
        "",
        "v2",
        &["build", "--all", "--workspace-concurrency", "4"],
    );
    assert_success(&output, "parallel run");
    assert_eq!(
        project.read_file("packages/app/seen.txt"),
        "built",
        "app's build saw lib's refreshed copy"
    );
    let text = output_text(&output);
    for line in 1..=60 {
        assert!(
            text.contains(&format!("OTHER_LINE_{line}\n")),
            "other's line {line} reached the output\n{text}"
        );
    }
}

#[test]
fn a_listed_script_a_members_own_postinstall_runs_leaves_the_workspace_install_working() {
    let project = workspace_with(SYNC_BUILD);
    let lpm = support::lpm_binary();
    project.write_file(
        "packages/lib/package.json",
        &format!(
            r#"{{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": {{ "build": "node build.js", "postinstall": "{} run build" }} }}"#,
            lpm.display()
        ),
    );
    install(&project, "packages/app", "v2");
    project.write_file("packages/lib/src.txt", "built");
    for attempt in ["once", "again"] {
        let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
            .env("LPM_STORE_VERSION", "v2")
            .args(["install", "--recursive"])
            .args(INSTALL_FLAGS)
            .output()
            .expect("run install");
        assert_success(&output, attempt);
    }
    assert_eq!(app_sees(&project), "built", "app's copy holds lib's build");
}

#[test]
fn the_first_listed_build_of_an_unbuilt_publish_directory_succeeds_and_says_how_to_copy_it() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": { "directory": "dist" }, "scripts": { "build": "node build-dist.js" } }"#,
    );
    project.write_file(
        "packages/lib/build-dist.js",
        "const fs = require('fs');\nfs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/package.json', JSON.stringify({ name: '@fixture/lib', version: '1.0.0', main: 'index.js' }));\nfs.writeFileSync('dist/index.js', \"module.exports = 'built';\\n\");\n",
    );
    install(&project, "", "v2");

    let output = run(&project, "packages/lib", "v2", &["build"]);
    assert_success(&output, "first build");
    assert_eq!(app_sees(&project), "built", "app links the built directory");
    assert!(
        output_text(&output).contains("run `lpm install`"),
        "the run says how app gets a copy\n{}",
        output_text(&output)
    );
}

#[test]
fn a_refresh_keeps_the_options_a_consumer_was_installed_with() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/devtool/package.json",
        r#"{ "name": "@fixture/devtool", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "devDependencies": { "@fixture/devtool": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--prod"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, "production install");
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v2", &["build"]);
    assert_success(&output, "build");
    assert!(
        std::fs::symlink_metadata(
            project
                .path()
                .join("packages/app/node_modules/@fixture/devtool")
        )
        .is_err(),
        "the refresh doesn't add app's dev dependencies"
    );
    assert!(
        output_text(&output).contains("run `lpm install`"),
        "the run says how to refresh app\n{}",
        output_text(&output)
    );
}

#[test]
fn a_refreshed_consumer_stays_up_to_date() {
    // On these stores both linkers share one layout, so the linker shows only
    // in the install record a refresh writes again.
    for linker in [&[][..], &["--linker", "hoisted"][..]] {
        let project = workspace_with(SYNC_BUILD);
        let install = || {
            lpm_with_registry(&project, UNREACHABLE_REGISTRY)
                .env("LPM_STORE_VERSION", "v2")
                .current_dir(project.path().join("packages/app"))
                .args(["install", "--json"])
                .args(linker)
                .args(INSTALL_FLAGS)
                .output()
                .expect("run install")
        };
        assert_success(&install(), &format!("install {linker:?}"));
        project.write_file("packages/lib/src.txt", "built");
        assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
        let output = install();
        assert_success(&output, "install after the refresh");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["up_to_date"], true, "{linker:?}: {result}");
    }
}

#[test]
fn a_failed_refresh_with_json_output_prints_one_document() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "packages/app", "v2");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "left-pad": "1.0.0" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v2", &["build", "--json"]);
    assert!(!output.status.success());
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is one JSON document: {error}\n{}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    assert_eq!(result["success"], false, "{result}");
}

#[test]
fn a_failed_refresh_under_no_bail_fails_that_member_and_the_run_goes_on() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/other/package.json",
        r#"{ "name": "@fixture/other", "version": "1.0.0", "scripts": { "build": "node -e \"require('fs').writeFileSync('ran.txt', 'yes')\"" } }"#,
    );
    install(&project, "", "v2");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "left-pad": "1.0.0" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project.write_file("packages/lib/src.txt", "built");
    for concurrency in ["1", "4"] {
        let _ = std::fs::remove_file(project.path().join("packages/other/ran.txt"));
        let output = run(
            &project,
            "",
            "v2",
            &[
                "build",
                "--all",
                "--no-bail",
                "--workspace-concurrency",
                concurrency,
            ],
        );
        assert!(!output.status.success(), "{concurrency}: the run fails");
        assert!(
            project.path().join("packages/other/ran.txt").exists(),
            "{concurrency}: an unrelated member still runs\n{}",
            output_text(&output)
        );
    }
}

#[test]
fn a_listed_task_run_as_another_tasks_dependency_refreshes_the_copies() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "build": "node build.js", "check": "node -e \"process.exit(1)\"" } }"#,
    );
    project.write_file(
        "packages/lib/lpm.json",
        r#"{ "tasks": { "check": { "dependsOn": ["build"] } } }"#,
    );
    install(&project, "packages/app", "v2");
    project.write_file("packages/lib/src.txt", "built");
    let output = run(&project, "packages/lib", "v2", &["check"]);
    assert!(!output.status.success(), "check fails");
    assert_eq!(
        app_sees(&project),
        "built",
        "build ran first and refreshed app's copy"
    );
}

#[test]
fn a_watch_cycle_refreshes_the_copies_after_a_listed_dependency_though_the_watched_task_fails() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "build": "node build.js", "check": "node -e \"process.exit(1)\"" } }"#,
    );
    project.write_file_and_sync(
        "packages/lib/lpm.json",
        r#"{ "tasks": { "build": { "inputs": ["src.txt"] }, "check": { "dependsOn": ["build"], "inputs": ["src.txt"] } } }"#,
    );
    install(&project, "packages/app", "v2");
    project.write_file_and_sync("packages/lib/src.txt", "watched");

    let log = project.path().join("watch.log");
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/lib"))
        .env("LPM_STORE_VERSION", "v2")
        .args(["run", "check", "--watch"])
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap());
    let mut watcher = Watcher(command.spawn().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while app_sees(&project) != "watched" {
        assert!(
            watcher.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
            "the watch didn't refresh app's copy: {}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
