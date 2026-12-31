//! Workflow contracts for `syncInjectedDepsAfterScripts`: once a script the
//! workspace lists runs in a member, the copies other projects install of
//! that member (injected workspace dependencies) are refreshed from its
//! files, without an install.

#[allow(unused_imports)]
use crate::support;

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

/// `lpm install` in `dir` with `args`, under store v2.
fn install_with(project: &TempProject, dir: &str, args: &[&str]) {
    let output = lpm_with_registry(project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join(dir))
        .arg("install")
        .args(args)
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, &format!("install in {dir:?} with {args:?}"));
}

/// Sets `~/.lpm/config.toml` to `content`.
fn write_global_config(project: &TempProject, content: &str) {
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(project.home().join(".lpm/config.toml"), content).unwrap();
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
    app_sees_package(project, "@fixture/lib")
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
    for misleading in ["Workspace error", "workspace configuration", "--offline"] {
        assert!(!text.contains(misleading), "says {misleading:?}\n{text}");
    }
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
    wait_until_app_sees(&project, &mut watcher, &log, "watched");
    project.write_file_and_sync("packages/lib/src.txt", "rebuilt");
    wait_until_app_sees(&project, &mut watcher, &log, "rebuilt");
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
    lib_building_on_postinstall(&project, "");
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
fn a_refresh_leaves_a_consumer_installed_without_dev_dependencies_alone_and_says_to_install_it_the_same_way()
 {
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
        output_text(&output).contains("install it again with the same options"),
        "the run says how to refresh app\n{}",
        output_text(&output)
    );
}

#[test]
fn a_refresh_keeps_a_consumers_no_engine_strict_install_working() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "vendor/old/package.json",
        r#"{ "name": "old-engine", "version": "1.0.0", "main": "index.js", "engines": { "node": "<1" } }"#,
    );
    project.write_file("vendor/old/index.js", "module.exports = 'old';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "old-engine": "file:../../vendor/old" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    install_with(&project, "packages/app", &["--no-engine-strict"]);
    project.write_file("packages/lib/src.txt", "built");
    assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
    assert_eq!(app_sees(&project), "built");
}

#[test]
fn a_refresh_keeps_a_consumers_no_strict_peer_dependencies_install_working() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "peerDependencies": { "missing-peer": "^1.0.0" }, "lpm": { "autoInstallPeers": false }, "scripts": { "build": "node build.js" } }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } }, "lpm": { "strictPeerDependencies": true, "autoInstallPeers": false } }"#,
    );
    install_with(&project, "packages/app", &["--no-strict-peer-dependencies"]);
    project.write_file("packages/lib/src.txt", "built");
    assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
    assert_eq!(app_sees(&project), "built");
}

#[test]
fn a_refresh_keeps_the_script_policy_a_consumer_was_installed_with() {
    let project = workspace_with(SYNC_BUILD);
    let marker = project.path().join("script-ran.txt");
    project.write_file(
        "vendor/dep/package.json",
        r#"{ "name": "vendor-dep", "version": "1.0.0", "main": "index.js", "scripts": { "postinstall": "node mark.js" } }"#,
    );
    project.write_file(
        "vendor/dep/mark.js",
        &format!(
            "require('fs').writeFileSync({}, 'ran');\n",
            serde_json::to_string(&marker.display().to_string()).unwrap()
        ),
    );
    project.write_file("vendor/dep/index.js", "module.exports = 'dep';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "vendor-dep": "file:../../vendor/dep" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } }, "lpm": { "scriptPolicy": "allow" } }"#,
    );
    install_with(&project, "packages/app", &["--policy=deny"]);
    project.write_file("packages/lib/src.txt", "built");
    assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
    assert_eq!(app_sees(&project), "built");
    assert!(!marker.exists(), "the refresh runs no dependency script");
}

#[test]
fn a_refresh_analyses_the_copy_as_the_consumers_install_did() {
    let project = workspace_with(SYNC_BUILD);
    write_global_config(&project, "install-time-source-analysis = true\n");
    install(&project, "packages/app", "v2");
    write_global_config(&project, "install-time-source-analysis = false\n");
    project.write_file("packages/lib/src.txt", "built");
    assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
    assert_eq!(app_sees(&project), "built");
    let copy = std::fs::canonicalize(
        project
            .path()
            .join("packages/app/node_modules/@fixture/lib"),
    )
    .unwrap();
    assert!(
        store_object_of(&project, &copy)
            .join(".lpm-security.json")
            .is_file(),
        "the refreshed copy is analysed, as app's install was"
    );
}

/// The store object a link entry's package directory `entry` was made from.
fn store_object_of(project: &TempProject, entry: &std::path::Path) -> std::path::PathBuf {
    let index = std::fs::read(entry.join("index.js")).unwrap();
    let mut pending = vec![project.store_dir()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for child in entries.flatten() {
            let path = child.path();
            if path
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_dir())
            {
                if path
                    .components()
                    .any(|component| component.as_os_str() == "objects")
                    && path.join(".integrity").is_file()
                    && std::fs::read(path.join("index.js")).is_ok_and(|bytes| bytes == index)
                {
                    return path;
                }
                pending.push(path);
            }
        }
    }
    panic!("no store object holds {}", entry.display());
}

#[test]
fn a_refresh_keeps_the_store_generation_a_consumer_was_installed_with() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "packages/app", "v3");
    let copy = || {
        std::fs::canonicalize(
            project
                .path()
                .join("packages/app/node_modules/@fixture/lib"),
        )
        .unwrap()
    };
    let before = copy();
    project.write_file("packages/lib/src.txt", "built");
    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env_remove("LPM_STORE_VERSION")
        .current_dir(project.path().join("packages/lib"))
        .args(["run", "build"])
        .output()
        .expect("run lpm run");
    assert_success(&output, "build under the default store");
    assert_eq!(
        copy(),
        before,
        "app's copy stays where its v3 install put it"
    );
    assert_eq!(app_sees(&project), "built");
}

#[test]
fn a_refresh_never_records_a_consumer_whose_lockfile_still_copies_a_member_it_now_links() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib2/package.json",
        r#"{ "name": "@fixture/lib2", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/lib2/index.js", "module.exports = 'lib2';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "@fixture/lib2": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true }, "@fixture/lib2": { "injected": true } } }"#,
    );
    install(&project, "packages/app", "v2");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "@fixture/lib2": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project.write_file("packages/lib/src.txt", "built");
    assert_success(&run(&project, "packages/lib", "v2", &["build"]), "build");
    assert!(
        !project
            .path()
            .join("packages/app/.lpm/install-hash")
            .exists(),
        "a replay that links lib2 the lockfile copies leaves no install record"
    );
    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--json"])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, "next install");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_ne!(result["up_to_date"], true, "{result}");
    assert!(
        !project.read_file("lpm.lock").contains("directory+../lib2"),
        "the next install records lib2 as a link"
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
fn a_failed_refresh_under_no_bail_blocks_the_members_that_copy_it_and_the_run_goes_on() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file("packages/app/package.json", APP_BUILD_SEES_LIB);
    // web runs its build after app's, which never runs.
    project.write_file(
        "packages/web/package.json",
        r#"{ "name": "@fixture/web", "version": "1.0.0", "dependencies": { "@fixture/app": "workspace:*" }, "scripts": { "build": "node -e \"require('fs').writeFileSync('ran.txt', 'yes')\"" } }"#,
    );
    project.write_file(
        "packages/web/lpm.json",
        r#"{ "tasks": { "build": { "dependsOn": ["^build"] } } }"#,
    );
    project.write_file(
        "packages/other/package.json",
        r#"{ "name": "@fixture/other", "version": "1.0.0", "scripts": { "build": "node -e \"require('fs').writeFileSync('ran.txt', 'yes')\"" } }"#,
    );
    install(&project, "", "v2");
    // app's lockfile no longer covers its manifest, so its refresh fails.
    let app_with_new_dependency = APP_BUILD_SEES_LIB.replace(
        r#""@fixture/lib": "workspace:*" }"#,
        r#""@fixture/lib": "workspace:*", "left-pad": "1.0.0" }"#,
    );
    project.write_file("packages/app/package.json", &app_with_new_dependency);
    project.write_file("packages/lib/src.txt", "built");
    for concurrency in ["1", "4"] {
        for ran in [
            "packages/app/seen.txt",
            "packages/web/ran.txt",
            "packages/other/ran.txt",
        ] {
            let _ = std::fs::remove_file(project.path().join(ran));
        }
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
        let text = output_text(&output);
        assert!(
            !output.status.success(),
            "{concurrency}: the run fails\n{text}"
        );
        assert!(
            !project.path().join("packages/app/seen.txt").exists(),
            "{concurrency}: app's build never runs on its stale copy\n{text}"
        );
        assert!(
            !project.path().join("packages/web/ran.txt").exists(),
            "{concurrency}: web's build, after app's, never runs\n{text}"
        );
        assert!(
            project.path().join("packages/other/ran.txt").exists(),
            "{concurrency}: an unrelated member still runs\n{text}"
        );
        assert!(
            text.contains("4 packages, 1 succeeded"),
            "{concurrency}: lib, app and web fail\n{text}"
        );
        assert!(
            text.contains("refreshing its injected copy in @fixture/app failed")
                && !text.contains(".?"),
            "{concurrency}: the failure prints whole\n{text}"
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
    wait_until_app_sees(&project, &mut watcher, &log, "watched");
}

#[test]
fn a_parallel_run_refreshes_one_members_copies_while_another_injected_member_still_builds() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/slow/package.json",
        r#"{ "name": "@fixture/slow", "version": "1.0.0", "main": "index.js", "scripts": { "build": "node build.js" } }"#,
    );
    // Writes into its folder for three seconds, then its export.
    project.write_file(
        "packages/slow/build.js",
        "const fs = require('fs');\nfs.mkdirSync('out', { recursive: true });\nconst end = Date.now() + 3000;\nlet i = 0;\nwhile (Date.now() < end) { fs.writeFileSync('out/f' + (i % 50) + '.js', 'x' + i); i++; }\nfs.writeFileSync('index.js', \"module.exports = 'slow';\\n\");\n",
    );
    project.write_file("packages/slow/index.js", "module.exports = 'first';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "@fixture/slow": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true }, "@fixture/slow": { "injected": true } }, "scripts": { "build": "node -e \"require('fs').writeFileSync('seen.txt', require('@fixture/lib') + require('@fixture/slow'))\"" } }"#,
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
        "builtslow",
        "app's build saw both members' refreshed copies"
    );
}

/// lib whose postinstall runs its listed build through the `lpm` under
/// test, the command prefixed by `wrapper`. The binary's path is quoted for
/// the shell and escaped for the manifest (a Windows path holds `\`).
fn lib_building_on_postinstall(project: &TempProject, wrapper: &str) {
    let manifest = serde_json::json!({
        "name": "@fixture/lib",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "build": "node build.js",
            "postinstall": format!(
                "{wrapper}\"{}\" run build",
                support::lpm_binary().display()
            ),
        },
    });
    project.write_file("packages/lib/package.json", &manifest.to_string());
}

#[test]
fn a_listed_build_a_filtered_install_runs_refreshes_the_consumers_outside_its_selection() {
    let project = workspace_with(SYNC_BUILD);
    lib_building_on_postinstall(&project, "");
    install(&project, "", "v2");
    project.write_file("packages/lib/src.txt", "built");
    install_with(&project, "", &["--recursive", "--filter", "@fixture/lib"]);
    assert_eq!(
        app_sees(&project),
        "built",
        "app, which the install didn't select, gets lib's build"
    );
}

/// What `require(name)` gives inside app.
fn app_sees_package(project: &TempProject, name: &str) -> String {
    app_sees_package_now(project, name)
        .unwrap_or_else(|error| panic!("require({name}) from app failed: {error}"))
}

/// What `require(name)` gives inside app right now, or node's error.
fn app_sees_package_now(project: &TempProject, name: &str) -> Result<String, String> {
    let output = std::process::Command::new("node")
        .current_dir(project.path().join("packages/app"))
        .arg("-e")
        .arg(format!("process.stdout.write(require({name:?}))"))
        .output()
        .expect("run node");
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// Polls until app's copy of lib gives `expected`, for up to 20 seconds
/// while the watch keeps running. A refresh replaces the copy and its link,
/// so a `require` during one can fail. Only the last result counts, at the
/// deadline.
fn wait_until_app_sees(
    project: &TempProject,
    watcher: &mut Watcher,
    log: &std::path::Path,
    expected: &str,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let last = match app_sees_package_now(project, "@fixture/lib") {
            Ok(seen) if seen == expected => return,
            Ok(seen) => format!("app sees {seen:?}"),
            Err(error) => format!("require from app failed: {error}"),
        };
        assert!(
            watcher.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
            "the watch didn't refresh app's copy to {expected:?} ({last}): {}",
            std::fs::read_to_string(log).unwrap_or_default()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_filtered_install_refreshes_every_member_a_consumer_injects_after_their_listed_builds() {
    let project = workspace_with(r#""syncInjectedDepsAfterScripts": ["build", "compile"]"#);
    // lib runs two listed scripts; its copy is still made again once.
    let lpm_binary = support::lpm_binary();
    let lib = serde_json::json!({
        "name": "@fixture/lib",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "build": "node build.js",
            "compile": "node build.js",
            "postinstall": format!(
                "\"{0}\" run build && \"{0}\" run compile",
                lpm_binary.display()
            ),
        },
    });
    project.write_file("packages/lib/package.json", &lib.to_string());
    let second = serde_json::json!({
        "name": "@fixture/other-lib",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "build": "node build.js",
            "postinstall": format!("\"{}\" run build", lpm_binary.display()),
        },
    });
    project.write_file("packages/other-lib/package.json", &second.to_string());
    project.write_file(
        "packages/other-lib/build.js",
        "const fs = require('fs');\nfs.writeFileSync('index.js', `module.exports = ${JSON.stringify(fs.readFileSync('src.txt', 'utf8'))};\\n`);\n",
    );
    project.write_file("packages/other-lib/src.txt", "first");
    project.write_file("packages/other-lib/index.js", "module.exports = 'first';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "@fixture/other-lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true }, "@fixture/other-lib": { "injected": true } } }"#,
    );
    install(&project, "", "v2");
    project.write_file("packages/lib/src.txt", "built");
    project.write_file("packages/other-lib/src.txt", "built too");

    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path())
        .args([
            "install",
            "--recursive",
            "--filter",
            "@fixture/lib",
            "--filter",
            "@fixture/other-lib",
        ])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, "filtered install of both libs");

    assert_eq!(
        app_sees_package(&project, "@fixture/lib"),
        "built",
        "app gets lib's build"
    );
    assert_eq!(
        app_sees_package(&project, "@fixture/other-lib"),
        "built too",
        "app also gets the second member's build"
    );
    let text = output_text(&output);
    for member in ["@fixture/lib", "@fixture/other-lib"] {
        assert_eq!(
            text.matches(&format!(
                "Refreshed the injected copy of {member} in @fixture/app"
            ))
            .count(),
            1,
            "app's copy of {member} is refreshed once: {text}"
        );
    }
}

#[test]
fn a_consumer_whose_install_a_refresh_cannot_repeat_is_reported_once_for_each_member_it_copies() {
    let project = workspace_with(SYNC_BUILD);
    let lpm_binary = support::lpm_binary();
    for name in ["lib", "other-lib"] {
        let manifest = serde_json::json!({
            "name": format!("@fixture/{name}"),
            "version": "1.0.0",
            "main": "index.js",
            "scripts": {
                "build": "node build.js",
                "postinstall": format!("\"{}\" run build", lpm_binary.display()),
            },
        });
        project.write_file(
            &format!("packages/{name}/package.json"),
            &manifest.to_string(),
        );
    }
    project.write_file(
        "packages/other-lib/build.js",
        "const fs = require('fs');\nfs.writeFileSync('index.js', `module.exports = ${JSON.stringify(fs.readFileSync('src.txt', 'utf8'))};\\n`);\n",
    );
    project.write_file("packages/other-lib/src.txt", "first");
    project.write_file("packages/other-lib/index.js", "module.exports = 'first';\n");
    project.write_file(
        "packages/devtool/package.json",
        r#"{ "name": "@fixture/devtool", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "@fixture/other-lib": "workspace:*" }, "devDependencies": { "@fixture/devtool": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true }, "@fixture/other-lib": { "injected": true } } }"#,
    );
    install(&project, "", "v2");
    install_with(&project, "packages/app", &["--prod"]);
    project.write_file("packages/lib/src.txt", "built");
    project.write_file("packages/other-lib/src.txt", "built too");

    let output = lpm_with_registry(&project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path())
        .args([
            "install",
            "--recursive",
            "--filter",
            "@fixture/lib",
            "--filter",
            "@fixture/other-lib",
        ])
        .args(INSTALL_FLAGS)
        .output()
        .expect("run install");
    assert_success(&output, "filtered install of both libs");

    let text = output_text(&output);
    for member in ["@fixture/lib", "@fixture/other-lib"] {
        assert_eq!(
            text.matches(&format!(
                "install it again with the same options to copy {member} again"
            ))
            .count(),
            1,
            "app's skip is reported once for {member}: {text}"
        );
        assert_eq!(
            app_sees_package(&project, member),
            "first",
            "app keeps its copy of {member}"
        );
    }
    assert!(
        !text.contains("Refreshed the injected copy"),
        "nothing is refreshed: {text}"
    );
}

#[cfg(unix)]
#[test]
fn a_listed_build_that_lost_its_install_marker_never_waits_for_the_install_running_it() {
    let project = workspace_with(SYNC_BUILD);
    install(&project, "", "v2");
    lib_building_on_postinstall(&project, "env -u LPM_INTERNAL_PARENT_INSTALL_LOCKS ");
    project.write_file("packages/lib/src.txt", "built");
    let mut command = support::lpm_spawnable_with_registry(&project, UNREACHABLE_REGISTRY);
    command
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--recursive"])
        .args(INSTALL_FLAGS)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut install = Watcher(command.spawn().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = install.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the install waits on its own nested refresh"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(status.success(), "the install finishes: {status}");
}

#[test]
fn a_watch_cycle_reports_a_failed_refresh_though_a_later_task_failed_too() {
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
    // app's lockfile no longer covers its manifest, so its refresh fails.
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*", "left-pad": "1.0.0" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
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
    loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("Waiting for changes") {
            assert!(
                text.contains("refreshing its injected copy in @fixture/app failed"),
                "the cycle reports the failed refresh\n{text}"
            );
            break;
        }
        assert!(
            watcher.0.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline,
            "the cycle didn't finish: {text}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_member_that_adopts_a_publish_directory_warns_its_consumers_instead_of_failing_the_build() {
    let project = workspace_with(SYNC_BUILD);
    project.write_file(
        "packages/lib/build-dist.js",
        "const fs = require('fs');\nfs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/package.json', JSON.stringify({ name: '@fixture/lib', version: '1.0.0', main: 'index.js' }));\nfs.writeFileSync('dist/index.js', \"module.exports = 'dist';\\n\");\n",
    );
    install(&project, "packages/app", "v2");
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "publishConfig": { "directory": "dist" }, "scripts": { "build": "node build-dist.js" } }"#,
    );
    let output = run(&project, "packages/lib", "v2", &["build"]);
    assert_success(&output, "the first build into the publish directory");
    assert!(
        output_text(&output).contains("run `lpm install`"),
        "{}",
        output_text(&output)
    );
}
