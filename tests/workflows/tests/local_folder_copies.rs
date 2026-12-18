//! Workflow contracts for store copies of local folders: a `file:` folder
//! under the virtual-store layouts is linked from a copy of the folder,
//! and every install path refreshes that copy from the folder's files.

#[allow(unused_imports)]
use crate::support;

use support::{TempProject, lpm_with_registry};

const INSTALL_FLAGS: &[&str] = &[
    "--no-security-summary",
    "--no-skills",
    "--no-audit-after-install",
];

/// No registry package is involved, so nothing may reach a registry.
const UNREACHABLE_REGISTRY: &str = "http://127.0.0.1:1";

fn project_with_a_file_folder() -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "consumer", "version": "1.0.0", "dependencies": { "local": "file:./packages/local" } }"#,
    );
    project.write_file(
        "packages/local/package.json",
        r#"{ "name": "local", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/local/index.js", "module.exports = 'first';\n");
    project
}

fn install(project: &TempProject, store_version: &str, args: &[&str]) -> std::process::Output {
    lpm_with_registry(project, UNREACHABLE_REGISTRY)
        .env("LPM_STORE_VERSION", store_version)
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

fn node_require(project: &TempProject, specifier: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project.path())
        .arg("-e")
        .arg(format!("process.stdout.write(require('{specifier}'))"))
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "require('{specifier}') failed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn local_is_a_copy(project: &TempProject) -> bool {
    let linked = std::fs::canonicalize(project.path().join("node_modules/local"))
        .expect("node_modules/local resolves");
    let folder = std::fs::canonicalize(project.path().join("packages/local")).unwrap();
    linked != folder
}

#[test]
fn an_install_refreshes_a_file_folder_copy_after_its_files_change() {
    for store_version in ["v2", "v3"] {
        let project = project_with_a_file_folder();
        assert_success(&install(&project, store_version, &[]), store_version);
        assert!(
            local_is_a_copy(&project),
            "{store_version}: local is copied"
        );
        assert_eq!(node_require(&project, "local"), "first");

        project.write_file("packages/local/index.js", "module.exports = 'edited';\n");
        assert_eq!(
            node_require(&project, "local"),
            "first",
            "{store_version}: the copy doesn't follow the edit before an install"
        );
        assert_success(
            &install(&project, store_version, &[]),
            &format!("{store_version}: after an edit"),
        );
        assert_eq!(
            node_require(&project, "local"),
            "edited",
            "{store_version}: the install refreshes the copy"
        );

        project.write_file("packages/local/extra.js", "module.exports = 'added';\n");
        assert_success(
            &install(&project, store_version, &[]),
            &format!("{store_version}: after adding a file"),
        );
        assert_eq!(
            node_require(&project, "local/extra.js"),
            "added",
            "{store_version}: the install copies a new file"
        );

        let output = install(&project, store_version, &["--json"]);
        assert_success(&output, &format!("{store_version}: unchanged"));
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("install --json prints JSON");
        assert_eq!(
            result["up_to_date"], true,
            "{store_version}: an unchanged folder leaves the install up to date: {result}"
        );
    }
}

#[test]
fn an_offline_install_links_a_file_folder_copy_of_its_current_files() {
    for store_version in ["v2", "v3"] {
        let project = project_with_a_file_folder();
        assert_success(&install(&project, store_version, &[]), store_version);

        project.write_file("packages/local/index.js", "module.exports = 'edited';\n");
        assert_success(
            &install(&project, store_version, &["--offline"]),
            &format!("{store_version}: offline after an edit"),
        );
        assert_eq!(
            node_require(&project, "local"),
            "edited",
            "{store_version}: the offline install refreshes the copy"
        );
    }
}

#[test]
fn an_offline_install_rebuilds_a_file_folder_copy_missing_from_the_store() {
    for store_version in ["v2", "v3"] {
        let project = project_with_a_file_folder();
        assert_success(&install(&project, store_version, &[]), store_version);

        std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
        std::fs::remove_dir_all(project.store_dir()).unwrap();
        assert_success(
            &install(&project, store_version, &["--offline"]),
            &format!("{store_version}: offline with an empty store"),
        );
        assert!(
            local_is_a_copy(&project),
            "{store_version}: local is copied"
        );
        assert_eq!(
            node_require(&project, "local"),
            "first",
            "{store_version}: the offline install copies the folder again"
        );
    }
}

#[cfg(unix)]
#[test]
fn installing_a_file_folder_never_writes_where_its_links_point() {
    for store_version in ["v2", "v3"] {
        let project = project_with_a_file_folder();
        // Source analysis writes the `.lpm-security.json` a link here names.
        std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
        std::fs::write(
            project.home().join(".lpm/config.toml"),
            "install-time-source-analysis = true\n",
        )
        .unwrap();
        let outside = project.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        for name in [".integrity", ".lpm-security.json"] {
            std::os::unix::fs::symlink(
                outside.join(name),
                project.path().join("packages/local").join(name),
            )
            .unwrap();
        }
        assert_success(&install(&project, store_version, &[]), store_version);
        assert_success(
            &install(&project, store_version, &["--offline"]),
            &format!("{store_version}: offline"),
        );
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            0,
            "{store_version}: nothing is written where the folder's links point"
        );
        assert!(
            store_copy_holds_analysis(&project, "local"),
            "{store_version}: the store's copy has its own analysis file"
        );
        assert_eq!(node_require(&project, "local"), "first");
    }
}

/// Whether a store object of the package `name` holds a `.lpm-security.json`
/// that is a file, not a link.
#[cfg(unix)]
fn store_copy_holds_analysis(project: &TempProject, name: &str) -> bool {
    let mut pending = vec![project.store_dir()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = path.symlink_metadata() else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file()
                && path
                    .file_name()
                    .is_some_and(|file| file == ".lpm-security.json")
                && std::fs::read_to_string(dir.join("package.json"))
                    .is_ok_and(|manifest| manifest.contains(&format!(r#""name": "{name}""#)))
            {
                return true;
            }
        }
    }
    false
}
