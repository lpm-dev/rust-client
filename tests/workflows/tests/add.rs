//! Composed workflow tests for `lpm add`.
//!
//! The unit tests in `crates/lpm-cli-core/src/commands/add/` cover the
//! helper-level contracts (collector dedup, save-spec decision logic,
//! preflight gate, canonical-pinning). These workflow tests exercise the
//! real `lpm-rs` binary end-to-end against a mock registry.
//!
//! Three properties get composed coverage:
//!
//! 1. **Happy path**: a config-driven source package
//!    declaring a mix of bare names and `name@^range` specs ends with
//!    each entry written to `package.json` per the save
//!    policy — bare → `^resolvedLatest`, explicit range preserved
//!    verbatim — and the source files copied into the project.
//!
//! 2. **Preflight**: a deps-declaring source package against a
//!    project with no `package.json` exits non-zero with a remediation
//!    hint pointing at `lpm init` / `npm init -y`, and crucially does
//!    NOT copy any source files (no source-file copy side effects on the
//!    failure path).
//!
//! 3. **Rollback**: a deps-declaring source package
//!    where the trailing install fails leaves `package.json` byte-
//!    identical to its pre-`lpm add` state and the source-file dest
//!    paths absent (or restored, for overwrites).

#[allow(unused_imports)]
use crate::support;

use serde_json::json;
use support::libc_native::{
    LIBC_PARENT, LIBC_VALUE, LIBC_VERSION, age_lockfile_to_version_13_without_libc,
    locked_workspace_native, mount_parent_with_native_build_for_another_libc,
    native_tarball_requests,
};
use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball_from_pkg_json, make_tarball_with_files,
};
use support::{
    LOCK_CONTENTION_MARKER_ENV, TempProject, lpm, lpm_spawnable_with_registry, lpm_with_registry,
    wait_for_lock_contention, write_lpm_proxy_npmrc, write_npm_firewall_global_config,
};

const LEGACY_SOURCE_STATE: &str = ".lpm/added-sources.json";

/// Where `lpm add` keeps its copy of a file it overwrote.
fn source_backup_path(package: &str, manifest_path: &str) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(package.as_bytes());
    hasher.update([0]);
    hasher.update(manifest_path.as_bytes());
    format!(
        ".lpm/added-source-backups/{}.bak",
        hex::encode(hasher.finalize())
    )
}

#[tokio::test]
async fn source_add_and_remove_use_in_project_paths_on_native_platforms() {
    let mock = MockRegistry::start().await;
    let package = "native-source-path";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "hello.txt", "dest": "nested/hello.txt"}]}),
        &[("hello.txt", b"managed source")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("keep.txt", "unrelated work");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "source ü space",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("source ü space/nested/hello.txt"),
        "managed source"
    );
    lpm(&project).args(["remove", package]).assert().success();
    assert!(!project.file_exists("source ü space/nested/hello.txt"));
    assert_eq!(project.read_file("keep.txt"), "unrelated work");
}

#[tokio::test]
async fn a_source_package_dest_written_with_backslashes_lands_in_folders_and_removes_cleanly() {
    let mock = MockRegistry::start().await;
    let package = "backslash-dest-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [
            {"src": "button.tsx", "dest": "ui\\button.tsx"},
            {"src": "index.ts", "dest": "lib\\"}
        ]}),
        &[
            ("button.tsx", b"export const Button = 1;"),
            ("index.ts", b"export {};"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let add = || {
        lpm_with_registry(&project, &mock.url())
            .args(["add", package, "--path", "src", "--yes", "--no-skills"])
            .assert()
            .success();
    };

    let preview = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src",
            "--yes",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run lpm add --dry-run");
    let preview_text = String::from_utf8_lossy(&preview.stdout);
    assert!(preview.status.success(), "{preview_text}");
    assert!(
        preview_text.contains("ui/button.tsx") && !preview_text.contains("ui\\\\button"),
        "the preview plans folders: {preview_text}"
    );

    add();
    assert_eq!(
        project.read_file("src/ui/button.tsx"),
        "export const Button = 1;"
    );
    assert_eq!(project.read_file("src/lib/index.ts"), "export {};");
    // Windows reads the same `\` as a separator, so only elsewhere can a
    // file with that literal name exist.
    #[cfg(unix)]
    assert!(!project.file_exists("src/ui\\button.tsx"));
    let record = project.read_file("lpm-sources.json");
    assert!(
        record.contains("src/ui/button.tsx") && record.contains("src/lib/index.ts"),
        "{record}"
    );

    add();
    lpm(&project).args(["remove", package]).assert().success();
    assert!(!project.file_exists("src/ui/button.tsx"));
    assert!(!project.file_exists("src/lib/index.ts"));
    assert!(
        !project.path().join("src/ui").exists(),
        "remove prunes the empty folder"
    );
}

#[tokio::test]
async fn a_source_package_path_with_backslashes_gets_the_checks_a_path_with_slashes_gets() {
    let mock = MockRegistry::start().await;
    let cases = [
        (
            "backslash-parent-src",
            json!({"files": [{"src": "..\\secret.txt", "dest": "secret.txt"}]}),
            "contains a parent, root, or drive component",
        ),
        (
            "backslash-parent-dest",
            json!({"files": [{"src": "a.ts", "dest": "..\\outside.ts"}]}),
            "contains '..'",
        ),
        (
            "backslash-git-dest",
            json!({"files": [{"src": "a.ts", "dest": ".git\\hooks\\pre-commit"}]}),
            "cannot write into a git directory",
        ),
    ];
    for (package, config, _) in &cases {
        let tarball = make_source_pkg_tarball(package, "1.0.0", config.clone(), &[("a.ts", b"x")]);
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    // The package is extracted into a folder of its own under TMPDIR, so
    // `..\secret.txt` names this file. Its text must never show up.
    let temp_root = tempfile::tempdir().unwrap();
    std::fs::write(temp_root.path().join("secret.txt"), "top secret").unwrap();

    for (package, _, refusal) in &cases {
        let output = lpm_with_registry(&project, &mock.url())
            .env("TMPDIR", temp_root.path())
            .args([
                "add",
                package,
                "--path",
                "vendor",
                "--yes",
                "--no-skills",
                "--json",
            ])
            .output()
            .expect("run lpm add");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{package} was delivered: {text}");
        assert!(text.contains("source_package"), "{package}: {text}");
        assert!(
            text.contains(refusal),
            "{package}: expected {refusal:?}: {text}"
        );
        assert!(!text.contains("top secret"), "{package}: {text}");
    }
    assert!(!project.file_exists("vendor/secret.txt"));
    assert!(
        !project.file_exists("outside.ts"),
        "vendor/../outside.ts is the project root"
    );
    assert!(!project.file_exists("vendor/.git/hooks/pre-commit"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_path_with_a_backslash_is_refused_before_anything_is_written() {
    let mock = MockRegistry::start().await;
    let package = "backslash-path-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "a.ts", "dest": "a.ts"}]}),
        &[("a.ts", b"x")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--path", "src\\ui", "--yes", "--no-skills"])
        .output()
        .expect("run lpm add");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("in a folder name; use `/` between folders"),
        "{stderr}"
    );
    assert!(!project.path().join("src\\ui").exists());
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn a_legacy_lpm_source_reads_a_backslash_as_a_folder_separator() {
    let mock = MockRegistry::start().await;
    let delivered = "legacy-source-backslash";
    let tarball = make_tarball_from_pkg_json(
        json!({"name": delivered, "version": "1.0.0", "lpm": {"source": "src\\lib"}}),
        &[("src/lib/a.ts", b"export const a = 1;")],
    );
    mock.with_package(delivered, "1.0.0", &tarball).await;
    let refused = "legacy-source-parent";
    let tarball = make_tarball_from_pkg_json(
        json!({"name": refused, "version": "1.0.0", "lpm": {"source": "..\\outside"}}),
        &[("a.ts", b"x")],
    );
    mock.with_package(refused, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", delivered, "--path", "vendor", "--yes", "--no-skills"])
        .assert()
        .success();
    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", refused, "--path", "other", "--yes", "--no-skills"])
        .output()
        .expect("run lpm add");

    assert_eq!(project.read_file("vendor/a.ts"), "export const a = 1;");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("contains a parent, root, or drive component"),
        "{stderr}"
    );
    assert!(!project.path().join("other").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn a_source_package_file_whose_name_holds_a_backslash_is_skipped_with_a_warning() {
    let mock = MockRegistry::start().await;
    let package = "backslash-name-source";
    let tarball = make_tarball_from_pkg_json(
        json!({"name": package, "version": "1.0.0"}),
        &[
            ("lib/kept.ts", b"export const kept = 1;"),
            ("lib/a\\b.ts", b"x"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let warning = "has 1 file or folder name with `\\`. `lpm add` reads `\\` as a folder \
                   separator, so it skipped that entry";

    let human = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--path", "vendor", "--yes", "--no-skills"])
        .output()
        .expect("run lpm add");
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(human.status.success(), "{stderr}");
    assert!(stderr.contains(warning), "{stderr}");
    assert_eq!(
        project.read_file("vendor/lib/kept.ts"),
        "export const kept = 1;"
    );
    assert!(!project.file_exists("vendor/lib/a\\b.ts"));
    assert!(!project.file_exists("vendor/lib/a/b.ts"));

    let json = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "other",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run lpm add --json");
    let stdout = String::from_utf8_lossy(&json.stdout);
    assert!(json.status.success(), "{stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON document");
    let warnings = document["warnings"].as_array().expect(&stdout);
    assert!(
        warnings
            .iter()
            .any(|entry| entry.as_str().is_some_and(|text| text.contains(warning))),
        "{stdout}"
    );
    assert!(
        !String::from_utf8_lossy(&json.stderr).contains(warning),
        "JSON mode keeps the warning in the document"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_dry_run_json_document_carries_the_warnings_the_add_gives() {
    let mock = MockRegistry::start().await;
    let package = "backslash-name-preview";
    let tarball = make_tarball_from_pkg_json(
        json!({"name": package, "version": "1.0.0"}),
        &[
            ("lib/kept.ts", b"export const kept = 1;"),
            ("lib/a\\b.ts", b"x"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let warning = "has 1 file or folder name with `\\`. `lpm add` reads `\\` as a folder \
                   separator, so it skipped that entry";

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--dry-run",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run lpm add --dry-run --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert_eq!(document["dry_run"], true, "{stdout}");
    let warnings = document["warnings"].as_array().expect(&stdout);
    assert!(
        warnings
            .iter()
            .any(|entry| entry.as_str().is_some_and(|text| text.contains(warning))),
        "{stdout}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(warning),
        "JSON mode keeps the warning in the document"
    );
    assert!(
        !project.file_exists("vendor/lib/kept.ts"),
        "a dry run writes nothing"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_rule_over_a_folder_skips_an_entry_whose_name_holds_a_backslash() {
    let mock = MockRegistry::start().await;
    let package = "backslash-entry-rule";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "dir/**", "dest": "lib"}]}),
        &[
            ("dir/kept.ts", b"export const kept = 1;"),
            ("dir/..\\..\\secret.txt", b"x"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    // The package is extracted into a folder of its own under TMPDIR, so
    // `dir/..\..\secret.txt` names this file. Its text must never show up.
    let temp_root = tempfile::tempdir().unwrap();
    std::fs::write(temp_root.path().join("secret.txt"), "top secret").unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .env("TMPDIR", temp_root.path())
        .args(["add", package, "--path", "vendor", "--yes", "--no-skills"])
        .output()
        .expect("run lpm add");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("has 1 file or folder name with `\\`"),
        "{stderr}"
    );
    let mut delivered = Vec::new();
    let mut folders = vec![project.path().join("vendor")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                delivered.push(std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    assert_eq!(
        delivered,
        ["export const kept = 1;"],
        "only kept.ts is delivered"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_package_whose_every_file_is_skipped_says_why_in_its_error() {
    let mock = MockRegistry::start().await;
    let package = "backslash-only-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "lib/**", "dest": "lib"}]}),
        &[("lib/a\\b.ts", b"x")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("run lpm add --json");

    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("source_package"), "{text}");
    assert!(
        text.contains("no files to install: backslash-only-source@1.0.0 has 1 file or folder name"),
        "{text}"
    );
    assert!(!project.path().join("vendor").exists());
}

#[cfg(unix)]
fn run_under_umask_002(mut command: std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    unsafe {
        // SAFETY: `umask` is async-signal-safe and touches no memory.
        command.pre_exec(|| {
            libc::umask(0o002);
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn source_add_and_remove_work_in_a_group_writable_project() {
    use std::os::unix::fs::PermissionsExt as _;

    let mock = MockRegistry::start().await;
    let package = "group-writable-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "hello.txt", "dest": "nested/hello.txt"}]}),
        &[("hello.txt", b"managed source")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::set_permissions(project.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
    let mode = |relative: &str| {
        std::fs::metadata(project.path().join(relative))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };

    let mut add = lpm_spawnable_with_registry(&project, &mock.url());
    add.args(["add", package, "--path", "ui", "--yes", "--no-skills"]);
    run_under_umask_002(add);

    assert_eq!(project.read_file("ui/nested/hello.txt"), "managed source");
    assert_eq!(mode("ui"), 0o775);
    assert_eq!(mode("ui/nested"), 0o775);

    let mut remove = lpm_spawnable_with_registry(&project, &mock.url());
    remove.args(["remove", package]);
    run_under_umask_002(remove);

    assert!(!project.file_exists("ui"));
}

#[tokio::test]
async fn source_add_paths_are_relative_to_where_the_command_ran() {
    let mock = MockRegistry::start().await;
    for package in ["subdirectory-source", "sibling-source"] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"files": [{"src": "hello.txt", "dest": "hello.txt"}]}),
            &[("hello.txt", package.as_bytes())],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let deep = project.path().join("src/deep");
    std::fs::create_dir_all(&deep).unwrap();

    for (package, path) in [
        ("subdirectory-source", "widgets"),
        ("sibling-source", "../shared"),
    ] {
        lpm_with_registry(&project, &mock.url())
            .current_dir(&deep)
            .args(["add", package, "--path", path, "--yes", "--no-skills"])
            .assert()
            .success();
    }

    assert_eq!(
        project.read_file("src/deep/widgets/hello.txt"),
        "subdirectory-source"
    );
    assert_eq!(project.read_file("src/shared/hello.txt"), "sibling-source");
    let record = project.read_file("lpm-sources.json");
    assert!(
        record.contains("\"src/deep/widgets/hello.txt\""),
        "{record}"
    );
    assert!(record.contains("\"src/shared/hello.txt\""), "{record}");
}

#[tokio::test]
async fn kill_during_source_copy_is_recovered_before_remove() {
    let mock = MockRegistry::start().await;
    let package = "partial-source-copy";
    let names: Vec<_> = (0..300)
        .map(|index| format!("files/{index:04}.txt"))
        .collect();
    let files: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), b"managed source".as_slice()))
        .collect();
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files":[{"src":"files/**","dest":"output"}]}),
        &files,
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("keep.txt", "unrelated work");
    let mut child = lpm_spawnable_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let target = project.path().join("vendor/output");
    let mut copied = 0;
    while std::time::Instant::now() < deadline {
        copied = std::fs::read_dir(&target).map_or(0, |entries| entries.count());
        if copied >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        (3..300).contains(&copied),
        "did not interrupt a partial copy: {copied}"
    );

    let interrupted: Vec<_> = std::fs::read_dir(&target)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires completed recovery"));
    assert!(interrupted.iter().all(|path| path.exists()));
    assert!(project.path().join(".lpm/install-recovery").exists());
    lpm(&project)
        .args(["remove", package, "--json"])
        .assert()
        .success();
    assert!(
        !project.path().join("vendor").exists(),
        "interrupted source files, directories, or temporaries survived recovery"
    );
    assert!(!project.path().join(".lpm/install-recovery").exists());
    assert_eq!(project.read_file("keep.txt"), "unrelated work");
}

#[tokio::test]
async fn encoded_configuration_and_empty_selection_control_files_and_dependencies() {
    let mock = MockRegistry::start().await;
    let package = "encoded-config-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {
                "theme": {"type":"select","options":["a&b"],"required":true},
                "features": {"type":"select","multiSelect":true,"options":["alpha","beta"],"default":"alpha"}
            },
            "files": [
                {"src":"base.txt","include":"when","condition":{"theme":"a&b"}},
                {"src":"alpha.txt","include":"when","condition":{"features":"alpha"}}
            ],
            "dependencies": {"features":{"alpha":["must-not-install@1.0.0"]}}
        }),
        &[("base.txt", b"base"), ("alpha.txt", b"alpha")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let original_manifest = project.read_file("package.json");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}?theme=a%26b&features="),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("vendor/base.txt"), "base");
    assert!(!project.file_exists("vendor/alpha.txt"));
    assert_eq!(project.read_file("package.json"), original_manifest);
}

/// The files and the number of dependencies `lpm add --dry-run --json`
/// plans for `spec`.
fn planned_delivery(project: &TempProject, registry: &str, spec: &str) -> (Vec<String>, u64) {
    let output = lpm_with_registry(project, registry)
        .args([
            "add",
            spec,
            "--path",
            "lib",
            "--yes",
            "--dry-run",
            "--json",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let preview: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut files: Vec<String> = preview["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap().to_string())
        .collect();
    files.sort();
    (files, preview["dependencies_count"].as_u64().unwrap())
}

#[tokio::test]
async fn unanswered_questions_select_files_and_dependencies_alike() {
    let mock = MockRegistry::start().await;
    let package = "unanswered-questions-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {
                "parts": {"type": "select", "multiSelect": true, "options": ["cn", "slug"]},
                "dates": {"type": "select", "options": ["intl", "dayjs"]},
                "tests": {"type": "boolean"}
            },
            "files": [
                {"src": "base.ts"},
                {"src": "cn.ts", "include": "when", "condition": {"parts": "cn"}},
                {"src": "slug.ts", "include": "when", "condition": {"parts": "slug"}},
                {"src": "intl.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "intl"}},
                {"src": "dayjs.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "dayjs"}},
                {"src": "with-tests.ts", "include": "when", "condition": {"tests": true}},
                {"src": "without-tests.ts", "include": "when", "condition": {"tests": false}}
            ],
            "dependencies": {
                "parts": {"cn": ["clsx@^2"], "slug": ["slugify@^1"]},
                "dates": {"dayjs": ["dayjs@^1"]},
                "tests": {"true": ["vitest@^5"]}
            }
        }),
        &[
            ("base.ts", b"base"),
            ("cn.ts", b"cn"),
            ("slug.ts", b"slug"),
            ("intl.ts", b"intl"),
            ("dayjs.ts", b"dayjs"),
            ("with-tests.ts", b"tests"),
            ("without-tests.ts", b"no tests"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let (files, dependencies) = planned_delivery(&project, &mock.url(), package);

    assert_eq!(files, ["base.ts", "cn.ts", "slug.ts", "without-tests.ts"]);
    assert_eq!(
        dependencies, 2,
        "an unanswered multi-select brings every option's dependencies with its files"
    );
}

#[tokio::test]
async fn an_explicitly_empty_answer_selects_no_option_even_when_the_field_has_a_default() {
    let mock = MockRegistry::start().await;
    let package = "explicit-none-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {
                "variant": {"type": "select", "options": ["a", "b"], "default": "a"},
                "tests": {"type": "boolean", "default": true}
            },
            "files": [
                {"src": "base.ts"},
                {"src": "a.ts", "include": "when", "condition": {"variant": "a"}},
                {"src": "b.ts", "include": "when", "condition": {"variant": "b"}},
                {"src": "test.ts", "include": "when", "condition": {"tests": true}}
            ],
            "dependencies": {"variant": {"a": ["a-dependency@1.0.0"]}}
        }),
        &[
            ("base.ts", b"base"),
            ("a.ts", b"a"),
            ("b.ts", b"b"),
            ("test.ts", b"test"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let (files, dependencies) =
        planned_delivery(&project, &mock.url(), &format!("{package}?variant=&tests="));

    assert_eq!(files, ["base.ts"]);
    assert_eq!(dependencies, 0);
}

#[tokio::test]
async fn a_rerun_without_answers_keeps_the_answers_the_last_add_saved() {
    let mock = MockRegistry::start().await;
    let package = "saved-answers-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {"variant": {"type": "select", "options": ["a", "b"], "default": "a"}},
            "files": [
                {"src": "a.txt", "include": "when", "condition": {"variant": "a"}},
                {"src": "b.txt", "include": "when", "condition": {"variant": "b"}}
            ]
        }),
        &[("a.txt", b"a"), ("b.txt", b"b")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let add = |spec: &str| {
        lpm_with_registry(&project, &mock.url())
            .args(["add", spec, "--path", "vendor", "--yes", "--no-skills"])
            .assert()
            .success();
    };

    add(&format!("{package}?variant=b"));
    let record: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(record["schemaVersion"], 3);
    assert_eq!(record["packages"][package]["installPath"], "vendor");
    assert_eq!(
        record["packages"][package]["config"],
        json!({"variant": "b"})
    );

    add(package);
    assert!(project.file_exists("vendor/b.txt"));
    assert!(!project.file_exists("vendor/a.txt"));

    add(&format!("{package}?variant=a"));
    assert!(project.file_exists("vendor/a.txt"));
    assert!(!project.file_exists("vendor/b.txt"));
}

fn template_source_tarball(package: &str, required: bool) -> Vec<u8> {
    make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {"name": {"type": "string", "required": required, "label": "Feature name"}},
            "files": [
                {"src": "templates/**", "dest": "features", "template": true},
                {"src": "index.ts"}
            ]
        }),
        &[
            (
                "templates/__lpm_name__/__lpm_name_pascal__Table.tsx",
                b"export function __lpm_name_pascal__Table() {\n  return \"__lpm_name__\";\n}\n",
            ),
            (
                "templates/__lpm_name__/index.ts",
                b"export * from \"./__lpm_name_pascal__Table\";\nexport const __lpm_name_constant__ = \"__lpm_name_kebab__\";\n",
            ),
            ("index.ts", b"export * from \"./templates/__lpm_name__\";\n"),
        ],
    )
}

#[tokio::test]
async fn a_template_rule_fills_paths_and_text_and_its_imports_follow() {
    let mock = MockRegistry::start().await;
    let package = "template-source";
    mock.with_package(package, "1.0.0", &template_source_tarball(package, true))
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let add = |name: &str| {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}?name={name}"),
                "--path",
                "vendor",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success();
    };

    add("invoice-item");

    assert_eq!(
        project.read_file("vendor/features/invoice-item/InvoiceItemTable.tsx"),
        "export function InvoiceItemTable() {\n  return \"invoice-item\";\n}\n"
    );
    assert_eq!(
        project.read_file("vendor/features/invoice-item/index.ts"),
        "export * from \"./InvoiceItemTable\";\nexport const INVOICE_ITEM = \"invoice-item\";\n"
    );
    let index = project.read_file("vendor/index.ts");
    assert!(index.contains("\"./features/invoice-item"), "{index}");
    assert!(!index.contains("__lpm_"), "{index}");

    add("order");

    assert!(project.file_exists("vendor/features/order/OrderTable.tsx"));
    assert!(!project.file_exists("vendor/features/invoice-item/InvoiceItemTable.tsx"));
}

#[tokio::test]
async fn a_template_answer_that_is_not_a_name_is_refused_before_anything_is_written() {
    let mock = MockRegistry::start().await;
    let package = "template-refusal-source";
    mock.with_package(package, "1.0.0", &template_source_tarball(package, true))
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    for answer in [
        "..%2Fescape",
        "x%22%3Balert(1)%2F%2F",
        "2fa",
        "a--b",
        "con",
        "com-1",
    ] {
        let output = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}?name={answer}"),
                "--path",
                "vendor",
                "--yes",
                "--no-skills",
            ])
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{answer}");
        assert!(stderr.contains("'name' names files and code"), "{stderr}");
        assert!(!stderr.contains("alert"), "{stderr}");
        assert!(!project.file_exists("vendor"), "{answer}");
    }
}

#[tokio::test]
async fn a_file_a_plain_rule_also_copies_keeps_its_tokens_there() {
    let mock = MockRegistry::start().await;
    let package = "template-shared-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {"name": {"type": "string", "required": true}},
            "files": [
                {"src": "snippet.ts", "dest": "__lpm_name__.ts", "template": true},
                {"src": "snippet.ts", "dest": "examples/snippet.ts"}
            ]
        }),
        &[("snippet.ts", b"export const __lpm_name_camel__ = 1;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}?name=order-line"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    assert_eq!(
        project.read_file("vendor/order-line.ts"),
        "export const orderLine = 1;\n"
    );
    assert_eq!(
        project.read_file("vendor/examples/snippet.ts"),
        "export const __lpm_name_camel__ = 1;\n"
    );
}

#[tokio::test]
async fn a_delivered_template_without_its_answer_stops_the_add() {
    let mock = MockRegistry::start().await;
    let package = "template-unanswered-source";
    mock.with_package(package, "1.0.0", &template_source_tarball(package, false))
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--path", "vendor", "--yes", "--no-skills"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains(&format!(
            "{package}@1.0.0 writes the answer to 'name' into the files it delivers, so it needs one"
        )),
        "{stderr}"
    );
    assert!(!project.file_exists("vendor"));
}

#[tokio::test]
async fn a_rerun_lists_the_files_it_replaced_and_removed() {
    let mock = MockRegistry::start().await;
    let package = "rerun-output-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {
                "parts": {"type": "select", "multiSelect": true, "options": ["a", "b"]},
                "dates": {"type": "select", "options": ["intl", "dayjs"], "required": true, "default": "intl"}
            },
            "files": [
                {"src": "a.ts", "include": "when", "condition": {"parts": "a"}},
                {"src": "b.ts", "include": "when", "condition": {"parts": "b"}},
                {"src": "intl.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "intl"}},
                {"src": "dayjs.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "dayjs"}}
            ]
        }),
        &[
            ("a.ts", b"a"),
            ("b.ts", b"b"),
            ("intl.ts", b"intl"),
            ("dayjs.ts", b"dayjs"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let add = |spec: &str, json: bool| {
        let mut command = lpm_with_registry(&project, &mock.url());
        command.args(["add", spec, "--path", "vendor", "--yes", "--no-skills"]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    add(&format!("{package}?parts=a,b&dates=intl"), false);

    let output = add(&format!("{package}?parts=a&dates=dayjs"), false);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("~ date.ts"), "{stderr}");
    assert!(stderr.contains("- b.ts"), "{stderr}");
    assert!(stderr.contains("1 file unchanged"), "{stderr}");
    assert!(
        stderr.contains("Done · updated 1 file, removed 1 file in"),
        "{stderr}"
    );

    let output = add(&format!("{package}?parts=&dates=dayjs"), true);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["stale_files"],
        json!([{"path": "vendor/a.ts", "action": "remove"}])
    );
    assert!(report.get("dependencies_removed").is_none(), "{report:#}");
}

#[tokio::test]
async fn a_saved_answer_the_new_version_rejects_falls_back_to_the_default_with_a_warning() {
    let mock = MockRegistry::start().await;
    let package = "rejected-saved-answer-source";
    let config = |options: serde_json::Value| {
        json!({
            "configSchema": {"variant": {"type": "select", "options": options, "default": "a"}},
            "files": [
                {"src": "a.txt", "include": "when", "condition": {"variant": "a"}},
                {"src": "b.txt", "include": "when", "condition": {"variant": "b"}},
                {"src": "c.txt", "include": "when", "condition": {"variant": "c"}}
            ]
        })
    };
    let files: &[(&str, &[u8])] = &[("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")];
    let first = make_source_pkg_tarball(package, "1.0.0", config(json!(["a", "b"])), files);
    let second = make_source_pkg_tarball(package, "2.0.0", config(json!(["a", "c"])), files);
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0?variant=b"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    // A dry run's JSON document carries the warning too, and changes nothing.
    let record_before = project.read_file("lpm-sources.json");
    let manifest_before = project.read_file("package.json");
    let preview = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--path",
            "vendor",
            "--dry-run",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&preview.stdout);
    assert!(preview.status.success(), "{stdout}");
    let document: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert!(
        document["warnings"]
            .as_array()
            .expect(&stdout)
            .iter()
            .any(|warning| warning.as_str().is_some_and(
                |text| text.contains("no longer accepts the answer saved for 'variant'")
            )),
        "{stdout}"
    );
    assert_eq!(project.read_file("lpm-sources.json"), record_before);
    assert_eq!(project.read_file("package.json"), manifest_before);
    assert!(project.file_exists("vendor/b.txt"));
    assert!(!project.file_exists("vendor/a.txt"));

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("no longer accepts the answer saved for 'variant'"),
        "{stderr}"
    );
    assert!(project.file_exists("vendor/a.txt"));
    assert!(!project.file_exists("vendor/b.txt"));
    let record: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        record["packages"][package].get("config").is_none(),
        "the default that replaced the rejected answer isn't saved: {record:#}"
    );
}

#[tokio::test]
async fn a_default_is_never_saved_so_a_later_version_s_default_applies() {
    let mock = MockRegistry::start().await;
    let package = "unsaved-default-source";
    let source = |version: &str, default: &str| {
        make_source_pkg_tarball(
            package,
            version,
            json!({
                "configSchema": {"variant": {"type": "select", "options": ["a", "b"], "default": default}},
                "files": [
                    {"src": "a.txt", "include": "when", "condition": {"variant": "a"}},
                    {"src": "b.txt", "include": "when", "condition": {"variant": "b"}}
                ]
            }),
            &[("a.txt", b"a"), ("b.txt", b"b")],
        )
    };
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(source("1.0.0", "a"))),
            ("2.0.0", json!({}), Some(source("2.0.0", "b"))),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let add = |version: &str| {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}@{version}"),
                "--path",
                "vendor",
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success();
    };

    add("1.0.0");
    let record: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(record["schemaVersion"], 3, "{record:#}");
    assert_eq!(record["packages"][package]["installPath"], "vendor");
    assert!(record["packages"][package].get("config").is_none());

    add("2.0.0");
    assert!(project.file_exists("vendor/b.txt"));
    assert!(!project.file_exists("vendor/a.txt"));
}

#[tokio::test]
async fn a_package_without_a_config_schema_saves_none_of_its_answers() {
    let mock = MockRegistry::start().await;
    let package = "unchecked-answers-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "a.txt", "include": "when", "condition": {"theme": "dark"}}]}),
        &[("a.txt", b"a")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}?theme=dark&token=ghp_secretValue"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(project.file_exists("vendor/a.txt"));
    let record = project.read_file("lpm-sources.json");
    assert!(!record.contains("ghp_secretValue"), "{record}");
    assert!(!record.contains("\"config\""), "{record}");
}

#[tokio::test]
async fn mapped_javascript_imports_run_as_native_esm() {
    let mock = MockRegistry::start().await;
    let package = "mapped-esm-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "importAlias": "@/", "files": [
                {"src": "src/main.js", "dest": "main.js"},
                {"src": "src/util.js", "dest": "lib/util.js"}
            ]
        }),
        &[
            (
                "src/main.js",
                b"import {value} from '@/src/util.js'; console.log(value + 1);",
            ),
            ("src/util.js", b"export const value = 41;"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","type":"module"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let result = std::process::Command::new("node")
        .arg(project.path().join("vendor/main.js"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "42");
}

#[cfg(unix)]
#[tokio::test]
async fn source_delivery_preserves_executable_text_and_binary_modes() {
    use std::os::unix::fs::PermissionsExt as _;
    let mock = MockRegistry::start().await;
    let package = "executable-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src":"run.sh"}, {"src":"tool.bin"}]}),
        &[
            ("run.sh", b"#!/bin/sh\nexit 0\n"),
            ("tool.bin", &[0, 0xff, 0x81]),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    for name in ["run.sh", "tool.bin"] {
        assert_eq!(
            std::fs::metadata(project.path().join("vendor").join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "mode lost for {name}"
        );
    }
    assert!(
        std::process::Command::new(project.path().join("vendor/run.sh"))
            .status()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn glob_destination_stays_a_directory_when_the_package_gains_a_second_file() {
    let mock = MockRegistry::start().await;
    let package = "growing-glob-source";
    let config = json!({"files": [{"src":"assets/**", "dest":"assets"}]});
    let first =
        make_source_pkg_tarball(package, "1.0.0", config.clone(), &[("assets/a.txt", b"a")]);
    let second = make_source_pkg_tarball(
        package,
        "1.0.1",
        config,
        &[("assets/a.txt", b"a"), ("assets/nested/b.txt", b"b")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "1.0.1",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("1.0.1", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    for version in ["1.0.0", "1.0.1"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}@{version}"),
                "--path",
                "vendor",
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        assert_eq!(project.read_file("vendor/assets/a.txt"), "a");
    }
    assert_eq!(project.read_file("vendor/assets/nested/b.txt"), "b");
}

#[tokio::test]
async fn explicit_source_update_refreshes_a_warm_metadata_cache() {
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path},
    };
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/source.fresh-update";
    let config = json!({"files": [{"src":"value.txt"}]});
    let first = make_source_pkg_tarball(package, "1.0.0", config.clone(), &[("value.txt", b"v1")]);
    mock.with_package(package, "1.0.0", &first).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let second = make_source_pkg_tarball(package, "1.0.1", config, &[("value.txt", b"v2")]);
    let metadata = mock
        .mount_full_package_metadata_routes(
            package,
            "1.0.1",
            &[
                ("1.0.0", json!({}), Some(first)),
                ("1.0.1", json!({}), Some(second)),
            ],
        )
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
        .with_priority(1)
        .mount(mock.server())
        .await;
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.1"),
            "--path",
            "vendor",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("vendor/value.txt"), "v2");
}

#[cfg(unix)]
#[tokio::test]
async fn killed_add_retry_tracks_copies_and_restores_overwrite_backups_on_remove() {
    use std::os::unix::fs::PermissionsExt as _;

    let mock = MockRegistry::start().await;
    let package = "interrupted-source-delivery";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {"enabled": {"type": "boolean", "default": true}},
            "dependencies": {"enabled": {"true": ["source-leaf@1.0.0"]}},
            "files": [{"src": "new.txt"}, {"src": "original.txt"}, {"src": "identical.txt"}]
        }),
        &[
            ("new.txt", b"new source"),
            ("original.txt", b"replacement"),
            ("identical.txt", b"user content"),
        ],
    );
    let mut gate = crate::support::request_gate::RequestGate::start(&mock.url(), |request| {
        request.uri.path() == "/source-leaf"
    });
    mock.with_package_at_origin(gate.url(), package, "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("original.txt", "original user content");
    project.write_file("identical.txt", "user content");
    std::fs::set_permissions(
        project.path().join("original.txt"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let mut std_command = lpm_spawnable_with_registry(&project, gate.url());
    std_command
        .args([
            "add",
            package,
            "--path",
            ".",
            "--force",
            "--yes",
            "--no-skills",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut command = tokio::process::Command::from(std_command);
    command.kill_on_drop(true);
    let mut child = command.spawn().unwrap();
    let held = tokio::select! {
        held = gate.next() => held,
        status = child.wait() => {
            panic!(
                "lpm add exited ({}) before dependency installation requested /source-leaf",
                status.expect("wait for lpm add")
            );
        }
    };
    assert_eq!(project.read_file("new.txt"), "new source");
    child.start_kill().unwrap();
    child.wait().await.unwrap();
    drop(held);
    lpm_with_registry(&project, gate.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", package, "--json"])
        .assert()
        .success();
    assert!(
        !project.file_exists("new.txt"),
        "retry lost ownership of the interrupted copy"
    );
    assert_eq!(project.read_file("original.txt"), "original user content");
    assert_eq!(project.read_file("identical.txt"), "user content");
    assert_eq!(
        std::fs::metadata(project.path().join("original.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

fn wait_for_child_exit(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait().expect("inspect child process") {
            Some(status) => return Some(status),
            None if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            None => return None,
        }
    }
}

async fn mount_swift_source_package(
    mock: &MockRegistry,
    name: &str,
    latest: &str,
    versions: &[(&str, serde_json::Value, &str)],
) {
    let mut mounted = Vec::with_capacity(versions.len());
    for (version, dependencies, source) in versions {
        let tarball = make_source_pkg_tarball(
            name,
            version,
            json!({
                "ecosystem": "swift",
                "files": [{
                    "src": "Source.swift",
                    "dest": format!("{}-{version}.swift", name.rsplit('/').next().unwrap_or(name))
                }]
            }),
            &[("Source.swift", source.as_bytes())],
        );
        mounted.push((*version, dependencies.clone(), Some(tarball)));
    }
    mock.mount_full_package_metadata_routes(name, latest, &mounted)
        .await;
}

/// Assemble a source-package tarball: `lpm.config.json` at the root
/// (which makes `lpm add` treat the package as a source delivery) plus
/// any extra source files. The shape mirrors what `make_tarball_from_pkg_json`
/// expects — package.json gets a minimal stub, and `extra_files` carries
/// the lpm.config.json + source files at `package/{path}` inside the
/// tarball.
fn make_source_pkg_tarball(
    name: &str,
    version: &str,
    lpm_config: serde_json::Value,
    source_files: &[(&str, &[u8])],
) -> Vec<u8> {
    let pkg_json = json!({
        "name": name,
        "version": version,
        "main": "index.js",
    });
    let lpm_config_bytes = serde_json::to_vec_pretty(&lpm_config).unwrap();

    // Carry the lpm.config.json AND every source file into `extra_files`.
    // Owned strings keep the borrow happy across the call.
    let mut extras: Vec<(String, Vec<u8>)> = Vec::new();
    extras.push(("lpm.config.json".to_string(), lpm_config_bytes));
    for (rel, bytes) in source_files {
        extras.push(((*rel).to_string(), bytes.to_vec()));
    }
    let extras_borrowed: Vec<(&str, &[u8])> = extras
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();

    make_tarball_from_pkg_json(pkg_json, &extras_borrowed)
}

fn iso8601_n_secs_ago(n_secs: i64) -> String {
    let dt = lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::seconds(n_secs);
    dt.to_rfc3339_milliseconds()
}

async fn mount_release_age_source_package(
    mock: &MockRegistry,
    package_name: &str,
    dependency_spec: &str,
) {
    let source_tarball = make_source_pkg_tarball(
        package_name,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "withDependency": { "type": "boolean" }
            },
            "dependencies": {
                "withDependency": {
                    "true": [dependency_spec]
                }
            },
            "files": [
                { "src": "ReleaseAge.jsx" }
            ]
        }),
        &[("ReleaseAge.jsx", b"export const ReleaseAge = () => null;\n")],
    );
    mock.with_package(package_name, "1.0.0", &source_tarball)
        .await;
}

async fn mount_release_age_source_dependency(mock: &MockRegistry) {
    let mature_tarball = make_tarball_from_pkg_json(
        json!({ "name": "release-age-source-dep", "version": "1.0.0" }),
        &[],
    );
    let fresh_tarball = make_tarball_from_pkg_json(
        json!({ "name": "release-age-source-dep", "version": "1.1.0" }),
        &[],
    );
    let metadata = json!({
        "name": "release-age-source-dep",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "release-age-source-dep",
                "version": "1.0.0",
                "dist": {
                    "tarball": mock.tarball_url("release-age-source-dep", "1.0.0"),
                    "integrity": compute_integrity(&mature_tarball),
                },
                "dependencies": {}
            },
            "1.1.0": {
                "name": "release-age-source-dep",
                "version": "1.1.0",
                "dist": {
                    "tarball": mock.tarball_url("release-age-source-dep", "1.1.0"),
                    "integrity": compute_integrity(&fresh_tarball),
                },
                "dependencies": {}
            }
        },
        "time": {
            "1.0.0": iso8601_n_secs_ago(3 * 86_400),
            "1.1.0": iso8601_n_secs_ago(3_600)
        }
    });
    mock.with_package_metadata_and_tarballs(
        "release-age-source-dep",
        metadata,
        &[("1.0.0", mature_tarball), ("1.1.0", fresh_tarball)],
    )
    .await;
}

#[tokio::test]
async fn add_rewrites_imports_relative_to_the_detected_alias_mapping_base() {
    let mock = MockRegistry::start().await;
    let package = "mapped-buyer-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { util } from '@/util';\nexport { util };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(
        project
            .read_file("src/components/Button.ts")
            .contains("from '@/components/util'")
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        body["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|file| file["action"] == "skip")
    );
}

#[tokio::test]
async fn add_with_an_empty_import_alias_leaves_package_imports_unchanged() {
    let mock = MockRegistry::start().await;
    let package = "empty-author-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { useState } from 'react';\nimport { util } from './util';\nexport { useState, util };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let button = project.read_file("src/components/Button.ts");
    assert!(button.contains("from 'react'"), "{button}");
    assert!(button.contains("from '@/components/util'"), "{button}");
}

#[tokio::test]
async fn add_with_an_import_alias_without_a_trailing_slash_leaves_scoped_package_imports_unchanged()
{
    let mock = MockRegistry::start().await;
    let package = "slashless-author-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { Slot } from '@radix-ui/react-slot';\nimport { util } from '@/util';\nexport { Slot, util };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let button = project.read_file("src/components/Button.ts");
    assert!(button.contains("from '@radix-ui/react-slot'"), "{button}");
    assert!(button.contains("from '@/components/util'"), "{button}");
}

#[tokio::test]
async fn add_with_a_hash_import_alias_rewrites_imports_with_and_without_a_slash() {
    let mock = MockRegistry::start().await;
    let package = "hash-author-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "#",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}, {"src": "helper.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { util } from '#util';\nimport { helper } from '#/helper';\nimport { missing } from '#missing/thing';\nexport { util, helper, missing };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
            ("helper.ts", b"export const helper = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let add_args = [
        "add",
        package,
        "--path",
        "src/components",
        "--yes",
        "--no-install-deps",
        "--no-skills",
    ];

    let aliased = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    aliased.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    lpm_with_registry(&aliased, &mock.url())
        .args(add_args)
        .assert()
        .success();
    let button = aliased.read_file("src/components/Button.ts");
    assert!(button.contains("from '@/components/util'"), "{button}");
    assert!(button.contains("from '@/components/helper'"), "{button}");
    assert!(
        button.contains("from '@/components/missing/thing'"),
        "{button}"
    );

    let unaliased = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&unaliased, &mock.url())
        .args(add_args)
        .assert()
        .success();
    let button = unaliased.read_file("src/components/Button.ts");
    assert!(button.contains("from './util'"), "{button}");
    assert!(button.contains("from './helper'"), "{button}");
    assert!(button.contains("from '#missing/thing'"), "{button}");
}

#[tokio::test]
async fn add_with_a_slash_import_alias_rewrites_root_imports_and_keeps_protocol_relative_urls() {
    let mock = MockRegistry::start().await;
    let package = "slash-author-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "/",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { util } from '/util';\nimport cdn from '//cdn.example.com/lib.js';\nexport { util, cdn };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let add_args = [
        "add",
        package,
        "--path",
        "src/components",
        "--yes",
        "--no-install-deps",
        "--no-skills",
    ];

    let aliased = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    aliased.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    lpm_with_registry(&aliased, &mock.url())
        .args(add_args)
        .assert()
        .success();
    let button = aliased.read_file("src/components/Button.ts");
    assert!(button.contains("from '@/components/util'"), "{button}");
    assert!(
        button.contains("from '//cdn.example.com/lib.js'"),
        "{button}"
    );

    let unaliased = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&unaliased, &mock.url())
        .args(add_args)
        .assert()
        .success();
    let button = unaliased.read_file("src/components/Button.ts");
    assert!(button.contains("from './util'"), "{button}");
    assert!(
        button.contains("from '//cdn.example.com/lib.js'"),
        "{button}"
    );
}

#[tokio::test]
async fn add_writes_imports_through_a_consumer_alias_without_a_slash() {
    let mock = MockRegistry::start().await;
    let package = "hash-consumer-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { util } from '@/util';\nexport { util };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let mapped = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    mapped.write_file(
        "tsconfig.json",
        r##"{"compilerOptions":{"paths":{"#*":["./src/*"]}}}"##,
    );
    lpm_with_registry(&mapped, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let button = mapped.read_file("src/components/Button.ts");
    assert!(button.contains("from '#components/util'"), "{button}");

    let explicit = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&explicit, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--alias",
            "#",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let button = explicit.read_file("src/components/Button.ts");
    assert!(button.contains("from '#util'"), "{button}");
}

#[tokio::test]
async fn add_with_an_empty_alias_writes_relative_imports() {
    let mock = MockRegistry::start().await;
    let package = "empty-consumer-alias-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [{"src": "Button.ts"}, {"src": "util.ts"}]
        }),
        &[
            (
                "Button.ts",
                b"import { util } from '@/util';\nexport { util };\n",
            ),
            ("util.ts", b"export const util = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let disabled = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    disabled.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    lpm_with_registry(&disabled, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "src/components",
            "--alias",
            "",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let button = disabled.read_file("src/components/Button.ts");
    assert!(button.contains("from './util'"), "{button}");
}

// ─── Test 1: happy path ─────────────────────────────────────────────

#[tokio::test]
async fn lpm_add_with_mixed_registry_deps_installs_and_writes_resolved_specs() {
    // Source package declares one bare name (resolves to `^latest` via
    // the registry) and one explicitly-pinned range (preserved
    // verbatim). The trailing `lpm install` actually runs against the
    // mock and links node_modules — proves the wiring all the way
    // through, not just the dep-collection layer.
    let mock = MockRegistry::start().await;

    // Source package: ships an lpm.config.json declaring deps under a
    // boolean conditional, plus a single source file. The consumer
    // pre-answers the conditional via the `?withTests=true` inline
    // spec so the dep map fires deterministically (no reliance on
    // schema-default coercion under `--yes`).
    let lpm_config = json!({
        "ecosystem": "js",
        "configSchema": {
            "withTests": { "type": "boolean" }
        },
        "dependencies": {
            "withTests": {
                "true": [
                    "lucide-react",                  // bare → caret-resolved
                    "lodash@4.17.21"                 // explicit Exact, preserved
                ]
            }
        },
        "files": [
            { "src": "Foo.tsx" }
        ]
    });
    let foo_tsx_bytes = b"export const Foo = () => null;\n";
    let source_tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        lpm_config,
        &[("Foo.tsx", foo_tsx_bytes)],
    );
    mock.with_package("source-pkg", "1.0.0", &source_tarball)
        .await;

    // Dep packages — lucide-react gets caret-resolved, lodash is pinned.
    // Both need real tarballs so the install step can materialize
    // node_modules.
    let lucide_tarball =
        make_tarball_from_pkg_json(json!({ "name": "lucide-react", "version": "0.400.0" }), &[]);
    mock.with_package("lucide-react", "0.400.0", &lucide_tarball)
        .await;

    let lodash_tarball =
        make_tarball_from_pkg_json(json!({ "name": "lodash", "version": "4.17.21" }), &[]);
    mock.with_package("lodash", "4.17.21", &lodash_tarball)
        .await;

    // Batch-metadata for the install pipeline. Includes both deps so
    // the resolver gets everything in one round-trip.
    let batch_meta = vec![
        json!({
            "name": "lucide-react",
            "dist-tags": { "latest": "0.400.0" },
            "versions": {
                "0.400.0": {
                    "name": "lucide-react",
                    "version": "0.400.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/lucide-react/-/lucide-react-0.400.0.tgz", mock.url()),
                        "integrity": "sha512-placeholder",
                    },
                    "dependencies": {}
                }
            },
            "time": { "0.400.0": "2025-01-01T00:00:00.000Z" }
        }),
        json!({
            "name": "lodash",
            "dist-tags": { "latest": "4.17.21" },
            "versions": {
                "4.17.21": {
                    "name": "lodash",
                    "version": "4.17.21",
                    "dist": {
                        "tarball": format!("{}/tarballs/lodash/-/lodash-4.17.21.tgz", mock.url()),
                        "integrity": "sha512-placeholder",
                    },
                    "dependencies": {}
                }
            },
            "time": { "4.17.21": "2025-01-01T00:00:00.000Z" }
        }),
    ];
    mock.with_batch_metadata(batch_meta).await;

    let project =
        TempProject::empty(r#"{"name":"add-happy-path","version":"1.0.0","dependencies":{}}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", "source-pkg?withTests=true", "--yes", "--no-skills"])
        .output()
        .expect("failed to run lpm add");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm add failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("› Downloading source package source-pkg@1.0.0")
            && stderr.contains("› Detecting project structure")
            && stderr.contains("Framework:")
            && stderr.contains("Install path:")
            && stderr.contains("✓ Files copied")
            && stderr.contains("+ Foo.tsx")
            && stderr.contains("› Installing declared dependencies")
            && stderr.contains("+ lucide-react@^0.400.0")
            && stderr.contains("+ lodash@4.17.21")
            && stderr.contains("✓ Done · added 1 file and 2 dependencies in"),
        "lpm add human output should follow the slim contract; stderr:\n{stderr}"
    );

    // Source file copied to the default install dir. `lpm add` picks
    // `components/` as the default install dir for a JS project with
    // no framework hints; the source's `files[0].src = "components/Foo.tsx"`
    // gets stripped of the leading `components/` (the install dir
    // already IS `components/`) and lands at `components/Foo.tsx`.
    assert!(
        project.file_exists("components/Foo.tsx"),
        "source file must be copied; stderr: {stderr}"
    );

    // package.json now has resolved specs. `lucide-react` got the
    // caret-resolved range, `lodash` preserved its explicit Exact.
    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let deps = pkg_json
        .get("dependencies")
        .and_then(|v| v.as_object())
        .expect("dependencies object should exist");
    assert_eq!(
        deps.get("lucide-react").and_then(|v| v.as_str()),
        Some("^0.400.0"),
        "bare names must caret-resolve via the registry; got {deps:?}"
    );
    assert_eq!(
        deps.get("lodash").and_then(|v| v.as_str()),
        Some("4.17.21"),
        "explicit Exact specs must be preserved verbatim; got {deps:?}"
    );
}

#[tokio::test]
async fn lpm_add_bare_source_dependency_selects_latest_mature_version() {
    let mock = MockRegistry::start().await;
    mount_release_age_source_package(&mock, "release-age-source-pkg", "release-age-source-dep")
        .await;
    mount_release_age_source_dependency(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "add-release-age-fallback",
            "version": "1.0.0",
            "dependencies": {},
            "lpm": { "minimumReleaseAge": 86400 }
        }"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "release-age-source-pkg?withDependency=true",
            "--yes",
            "--no-skills",
        ])
        .output()
        .expect("failed to run release-age-aware lpm add");

    assert!(
        output.status.success(),
        "bare source dependency should select the latest mature version; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest["dependencies"]["release-age-source-dep"],
        json!("^1.0.0")
    );
    let installed: serde_json::Value = serde_json::from_str(
        &project.read_file("node_modules/release-age-source-dep/package.json"),
    )
    .unwrap();
    assert_eq!(installed["version"], json!("1.0.0"));
}

#[tokio::test]
async fn lpm_add_explicit_source_range_does_not_select_version_below_its_lower_bound() {
    let mock = MockRegistry::start().await;
    mount_release_age_source_package(
        &mock,
        "explicit-release-age-source-pkg",
        "release-age-source-dep@^1.1.0",
    )
    .await;
    mount_release_age_source_dependency(&mock).await;

    let original_manifest = r#"{
        "name": "add-explicit-release-age",
        "version": "1.0.0",
        "dependencies": {},
        "lpm": { "minimumReleaseAge": 86400 }
    }"#;
    let project = TempProject::empty(original_manifest);
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "explicit-release-age-source-pkg?withDependency=true",
            "--yes",
            "--no-skills",
        ])
        .output()
        .expect("failed to run explicit-range lpm add");

    assert!(
        !output.status.success(),
        "explicit ^1.1.0 must not fall back to mature 1.0.0; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("release-age-source-dep@^1.1.0")
            && stderr.contains("published too recently"),
        "explicit range failure must report the unchanged range and release-age block:\n{stderr}"
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
}

/// A source package whose `?withDependencies=true` configuration declares
/// `dependencies`.
async fn mount_source_package_with_dependencies(
    mock: &MockRegistry,
    package: &str,
    dependencies: &[&str],
) {
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": { "withDependencies": { "type": "boolean" } },
            "dependencies": { "withDependencies": { "true": dependencies } },
            "files": [{ "src": "Source.jsx" }]
        }),
        &[("Source.jsx", b"export const Source = () => null;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
}

#[tokio::test]
async fn lpm_add_names_the_source_dependency_whose_dist_tag_is_missing() {
    let mock = MockRegistry::start().await;
    let tagless =
        make_tarball_from_pkg_json(json!({"name": "tagless-dep", "version": "1.0.0"}), &[]);
    mock.with_package("tagless-dep", "1.0.0", &tagless).await;
    let tagged = make_tarball_from_pkg_json(json!({"name": "tagged-dep", "version": "1.0.0"}), &[]);
    mock.with_package_metadata_and_tarballs(
        "tagged-dep",
        json!({
            "name": "tagged-dep",
            "dist-tags": { "latest": "1.0.0", "next": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "tagged-dep",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": mock.tarball_url("tagged-dep", "1.0.0"),
                        "integrity": compute_integrity(&tagged),
                    },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
        &[("1.0.0", tagged)],
    )
    .await;
    mount_source_package_with_dependencies(&mock, "tag-missing-source", &["tagless-dep@next"])
        .await;
    mount_source_package_with_dependencies(
        &mock,
        "tag-mixed-source",
        &["tagged-dep@next", "tagless-dep@next"],
    )
    .await;

    for package in ["tag-missing-source", "tag-mixed-source"] {
        let project =
            TempProject::empty(r#"{"name":"add-missing-tag","version":"1.0.0","dependencies":{}}"#);
        let original_manifest = project.read_file("package.json");

        let output = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}?withDependencies=true"),
                "--yes",
                "--json",
                "--no-skills",
            ])
            .output()
            .expect("run lpm add");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "[{package}] stderr:\n{stderr}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            envelope["error_code"], "invalid_version_range",
            "[{package}] {envelope}"
        );
        let message = envelope["error"].as_str().unwrap();
        assert!(
            message.contains("resolving 'tagless-dep@next'"),
            "[{package}] the error must name the dependency whose tag is missing: {message}"
        );
        assert!(
            !message.contains("tagged-dep"),
            "[{package}] the error must not name a dependency that resolved: {message}"
        );
        assert_eq!(project.read_file("package.json"), original_manifest);
    }
}

#[tokio::test]
async fn lpm_add_reports_an_unknown_bare_source_dependency_under_the_registrys_code() {
    let mock = MockRegistry::start().await;
    mount_source_package_with_dependencies(&mock, "unknown-dep-source", &["unknown-source-dep"])
        .await;
    let project =
        TempProject::empty(r#"{"name":"add-unknown-dep","version":"1.0.0","dependencies":{}}"#);
    let original_manifest = project.read_file("package.json");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "unknown-dep-source?withDependencies=true",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("run lpm add");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr:\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.contains("unknown-source-dep")),
        "the error must name the dependency: {envelope}"
    );
    assert!(
        envelope["note"].as_str().is_some_and(|note| {
            note.contains("could not resolve 'unknown-source-dep' against the registry")
                && note.contains("Pin an explicit version")
        }),
        "the advice must reach the JSON error's note: {envelope}"
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
}

/// What a path in a project holds.
#[derive(Debug, PartialEq)]
enum ProjectEntry {
    Directory,
    File(Vec<u8>),
    Symlink(std::path::PathBuf),
}

/// Every path under `root` with what it holds, except LPM's own `.lpm` state,
/// which any command that takes the install lock creates.
fn project_snapshot(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, ProjectEntry> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        entries: &mut std::collections::BTreeMap<std::path::PathBuf, ProjectEntry>,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if relative.starts_with(".lpm") {
                continue;
            }
            let file_type = entry.file_type().unwrap();
            let held = if file_type.is_symlink() {
                ProjectEntry::Symlink(std::fs::read_link(&path).unwrap())
            } else if file_type.is_dir() {
                walk(root, &path, entries);
                ProjectEntry::Directory
            } else {
                ProjectEntry::File(std::fs::read(&path).unwrap())
            };
            entries.insert(relative, held);
        }
    }
    let mut entries = std::collections::BTreeMap::new();
    walk(root, root, &mut entries);
    entries
}

/// Runs a failing source add of `package` with `extra` arguments and checks
/// what every failed add must leave: the project's files and their contents
/// as they were, no pending install recovery, no reported rollback failure,
/// the add's own error naming `expected_error` rather than a recovery error,
/// and a project a later `lpm install` works in.
fn assert_failed_add_leaves_the_project(
    project: &TempProject,
    registry: &str,
    package: &str,
    extra: &[&str],
    expected_error: &str,
) {
    let before = project_snapshot(project.path());
    let output = lpm_with_registry(project, registry)
        .env("RUST_LOG", "lpm=warn")
        .args(["add", package, "--yes", "--no-skills"])
        .args(extra)
        .output()
        .expect("run lpm add");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr:\n{stderr}");
    assert_eq!(
        project_snapshot(project.path()),
        before,
        "the failed add changed the project; stderr:\n{stderr}"
    );
    assert!(
        !project.path().join(".lpm/install-recovery").exists(),
        "the failed add left install recovery pending; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("rollback was incomplete"),
        "the rollback reported leftovers:\n{stderr}"
    );
    assert!(
        !stderr.contains("Recovery files"),
        "a recovery error replaced the add's own error:\n{stderr}"
    );
    assert!(
        stderr.contains(expected_error),
        "the add's own error doesn't name {expected_error:?}:\n{stderr}"
    );

    let install = lpm_with_registry(project, registry)
        .args(["install", "--no-skills"])
        .output()
        .expect("run lpm install");
    assert!(
        install.status.success(),
        "a later install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
}

#[tokio::test]
async fn a_failed_source_add_restores_the_project_without_reporting_a_failed_rollback() {
    let mock = MockRegistry::start().await;
    mount_source_package_with_dependencies(&mock, "unknown-dep-source", &["unknown-source-dep"])
        .await;
    let project =
        TempProject::empty(r#"{"name":"add-unknown-dep","version":"1.0.0","dependencies":{}}"#);

    assert_failed_add_leaves_the_project(
        &project,
        &mock.url(),
        "unknown-dep-source?withDependencies=true",
        &[],
        "unknown-source-dep",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_source_add_removes_the_directories_it_created_behind_an_in_project_symlink() {
    let mock = MockRegistry::start().await;
    mount_nested_source_package(&mock).await;
    let project =
        TempProject::empty(r#"{"name":"add-symlinked","version":"1.0.0","dependencies":{}}"#);
    std::fs::create_dir(project.path().join("ui")).unwrap();
    std::os::unix::fs::symlink("ui", project.path().join("components")).unwrap();

    assert_failed_add_leaves_the_project(
        &project,
        &mock.url(),
        "nested-source?withDependencies=true",
        &[],
        "unknown-source-dep",
    );
}

#[cfg(unix)]
async fn mount_nested_source_package(mock: &MockRegistry) {
    let tarball = make_source_pkg_tarball(
        "nested-source",
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": { "withDependencies": { "type": "boolean" } },
            "dependencies": { "withDependencies": { "true": ["unknown-source-dep"] } },
            "files": [{ "src": "nested/Source.jsx" }]
        }),
        &[("nested/Source.jsx", b"export const Source = () => null;\n")],
    );
    mock.with_package("nested-source", "1.0.0", &tarball).await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_failed_source_add_through_a_symlinked_path_leaves_later_installs_working() {
    let mock = MockRegistry::start().await;
    mount_nested_source_package(&mock).await;
    let project =
        TempProject::empty(r#"{"name":"add-linked-path","version":"1.0.0","dependencies":{}}"#);
    std::fs::create_dir(project.path().join("real")).unwrap();
    std::os::unix::fs::symlink("real", project.path().join("link")).unwrap();

    assert_failed_add_leaves_the_project(
        &project,
        &mock.url(),
        "nested-source?withDependencies=true",
        &["--path", "link/ui"],
        "unknown-source-dep",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_source_add_through_a_dangling_symlink_fails_without_leaving_recovery_pending() {
    let mock = MockRegistry::start().await;
    mount_nested_source_package(&mock).await;
    let project =
        TempProject::empty(r#"{"name":"add-dangling-path","version":"1.0.0","dependencies":{}}"#);
    std::os::unix::fs::symlink("missing", project.path().join("dangling")).unwrap();

    assert_failed_add_leaves_the_project(
        &project,
        &mock.url(),
        "nested-source?withDependencies=true",
        &["--path", "dangling/ui"],
        "could not canonicalize existing destination ancestor",
    );
}

#[tokio::test]
async fn lpm_add_firewall_enforce_blocks_source_package_before_tarball_fetch() {
    let mock = MockRegistry::start().await;
    let source_tarball = make_tarball_from_pkg_json(
        json!({
            "name": "blocked-source",
            "version": "1.0.0",
        }),
        &[],
    );
    mock.with_package("blocked-source", "1.0.0", &source_tarball)
        .await;
    mock.with_npm_firewall_block("blocked-source", "1.0.0")
        .await;

    let project =
        TempProject::empty(r#"{"name":"add-firewall","version":"1.0.0","dependencies":{}}"#);
    write_lpm_proxy_npmrc(&project, &mock.url());
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "blocked-source",
            "--yes",
            "--path",
            "components",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add with firewall enforce");

    assert!(
        !output.status.success(),
        "firewall enforce must block add source download:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined
            .contains("Downloading source package blocked-source@1.0.0 - 🔥 LPM Firewall active"),
        "firewall-active source download must show the badge; got:\n{combined}"
    );
    assert!(
        combined.contains("blocked by LPM Firewall"),
        "error must name the firewall block; got:\n{combined}"
    );
    assert_eq!(
        mock.tarball_request_count("blocked-source", "1.0.0").await,
        0,
        "firewall block must happen before source tarball download"
    );
    assert!(
        !project.file_exists("components/package.json"),
        "blocked add must not copy source files"
    );
}

#[tokio::test]
async fn lpm_add_config_aware_pkg_ignores_declaration_file_imports_in_phantom_scan() {
    let mock = MockRegistry::start().await;

    let lpm_config = json!({
        "ecosystem": "js",
        "configSchema": {
            "styling": {
                "type": "select",
                "required": true,
                "options": ["panda"]
            }
        },
        "defaultConfig": {
            "styling": "panda"
        },
        "dependencies": {
            "styling": {
                "panda": ["kleur"]
            }
        },
        "files": [
            { "src": "components/dialog/Dialog.jsx", "dest": "dialog/Dialog.jsx" },
            { "src": "components/dialog/Dialog.d.ts", "dest": "dialog/Dialog.d.ts" },
            { "src": "components/dialog/index.js", "dest": "dialog/index.js" }
        ]
    });
    let dialog_jsx =
        b"export default function Dialog({ children }) {\n  return children ?? null;\n}\n";
    let dialog_dts = b"import { ReactNode } from \"react\";\nexport interface DialogProps {\n  children?: ReactNode;\n}\nexport default function Dialog(props: DialogProps): JSX.Element;\n";
    let index_js = b"export { default } from \"./Dialog\";\n";
    let source_tarball = make_source_pkg_tarball(
        "typed-config-pkg",
        "1.0.0",
        lpm_config,
        &[
            ("components/dialog/Dialog.jsx", dialog_jsx),
            ("components/dialog/Dialog.d.ts", dialog_dts),
            ("components/dialog/index.js", index_js),
        ],
    );
    mock.with_package("typed-config-pkg", "1.0.0", &source_tarball)
        .await;

    let kleur_tarball =
        make_tarball_from_pkg_json(json!({ "name": "kleur", "version": "4.1.5" }), &[]);
    mock.with_package("kleur", "4.1.5", &kleur_tarball).await;
    mock.with_batch_metadata(vec![json!({
        "name": "kleur",
        "dist-tags": { "latest": "4.1.5" },
        "versions": {
            "4.1.5": {
                "name": "kleur",
                "version": "4.1.5",
                "dist": {
                    "tarball": format!("{}/tarballs/kleur/-/kleur-4.1.5.tgz", mock.url()),
                    "integrity": "sha512-placeholder"
                },
                "dependencies": {}
            }
        },
        "time": { "4.1.5": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project =
        TempProject::empty(r#"{"name":"typed-config-host","version":"1.0.0","dependencies":{}}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "typed-config-pkg?styling=panda",
            "--yes",
            "--path",
            "components",
            "--no-skills",
        ])
        .output()
        .expect("failed to run config-aware lpm add");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    assert!(
        output.status.success(),
        "config-aware lpm add failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        project.file_exists("components/dialog/Dialog.d.ts"),
        "typed declaration file must be copied; stderr: {stderr}"
    );
    assert!(
        !combined.contains("phantom dependency import"),
        "declaration-only imports must not trigger phantom warnings; output:\n{combined}"
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let deps = pkg_json
        .get("dependencies")
        .and_then(|v| v.as_object())
        .expect("dependencies object should exist");
    assert_eq!(
        deps.get("kleur").and_then(|v| v.as_str()),
        Some("^4.1.5"),
        "config-aware dependencies should still install normally; got {deps:?}"
    );
}

// ─── JSON envelope contract ────────────────────────

/// `lpm add --json` envelope shape locked via insta. Source-package add
/// with no declared deps so the envelope stays minimal — sub-fields
/// that vary across platforms (e.g. config-driven extras) are not in
/// scope for the no-config-no-deps base case.
#[tokio::test]
async fn lpm_add_json_envelope_with_simple_source_pkg_matches_snapshot() {
    let mock = MockRegistry::start().await;

    // Source pkg ships an lpm.config.json declaring zero deps + one file.
    // The envelope's `dependencies_installed` must be 0 and
    // `external_imports` must be [] — clean snapshot baseline.
    let lpm_config = serde_json::json!({
        "ecosystem": "js",
        "files": [{ "src": "Snap.tsx" }]
    });
    let snap_bytes = b"export const Snap = () => null;\n";
    let tarball = make_source_pkg_tarball(
        "snap-add-pkg",
        "1.0.0",
        lpm_config,
        &[("Snap.tsx", snap_bytes)],
    );
    mock.with_package("snap-add-pkg", "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"add-snap","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args(["add", "snap-add-pkg", "--json", "--yes", "--no-skills"])
        .output()
        .expect("spawn lpm add --json");
    assert!(
        out.status.success(),
        "lpm add --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("add --json must be valid JSON: {e}"));

    insta::with_settings!({
        filters => vec![
            // Mock registry URL (dynamic port) → [REGISTRY]
            (r"http://127\.0\.0\.1:\d+", "[REGISTRY]"),
        ],
    }, {
        insta::assert_json_snapshot!("add_json_envelope_simple_source_pkg", envelope);
    });
}

/// A re-run's envelope also lists what it took out of the project:
/// `stale_files` and `dependencies_removed`, each present only when it
/// isn't empty.
#[tokio::test]
async fn lpm_add_json_envelope_of_a_rerun_that_removes_a_file_and_a_dependency_matches_snapshot() {
    let mock = MockRegistry::start().await;
    let package = "rerun-snap-source";
    let leaf = "rerun-snap-leaf";
    let source = |version: &str, config: serde_json::Value| {
        make_source_pkg_tarball(package, version, config, &[("a.ts", b"a"), ("b.ts", b"b")])
    };
    let first = source(
        "1.0.0",
        json!({"files": [{"src": "a.ts"}, {"src": "b.ts", "dependencies": [format!("{leaf}@1.0.0")]}]}),
    );
    let second = source("2.0.0", json!({"files": [{"src": "a.ts"}]}));
    let source_metadata = json!({
        "name": package,
        "dist-tags": {"latest": "2.0.0"},
        "versions": {
            "1.0.0": {"name": package, "version": "1.0.0", "dist": {"tarball": mock.tarball_url(package, "1.0.0"), "integrity": compute_integrity(&first)}},
            "2.0.0": {"name": package, "version": "2.0.0", "dist": {"tarball": mock.tarball_url(package, "2.0.0"), "integrity": compute_integrity(&second)}}
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        source_metadata.clone(),
        &[("1.0.0", first), ("2.0.0", second)],
    )
    .await;
    let leaf_tarball = make_tarball_from_pkg_json(json!({"name": leaf, "version": "1.0.0"}), &[]);
    let leaf_metadata = mock
        .mount_full_package_metadata_routes(
            leaf,
            "1.0.0",
            &[("1.0.0", json!({}), Some(leaf_tarball))],
        )
        .await;
    mock.with_batch_metadata(vec![source_metadata, leaf_metadata])
        .await;
    let project = TempProject::empty(r#"{"name":"rerun-snap","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["stale_files"][0]["action"], "remove");
    assert_eq!(envelope["stale_files"][0]["path"], "vendor/b.ts");
    assert_eq!(envelope["dependencies_removed"][0]["name"], leaf);
    assert_eq!(envelope["dependencies_installed"], 0);
    insta::with_settings!({
        filters => vec![(r"http://127\.0\.0\.1:\d+", "[REGISTRY]")],
    }, {
        insta::assert_json_snapshot!("add_json_envelope_rerun_removals", envelope);
    });
}

// ─── Preflight ───────────────────────────────────────────────────────

#[tokio::test]
async fn lpm_add_preflight_blocks_deps_source_with_no_consumer_manifest() {
    let mock = MockRegistry::start().await;

    let lpm_config = json!({
        "ecosystem": "js",
        "configSchema": {
            "withTests": { "type": "boolean" }
        },
        "dependencies": {
            "withTests": { "true": ["lucide-react"] }
        },
        "files": [
            { "src": "Bar.tsx" }
        ]
    });
    let bar_tsx_bytes = b"export const Bar = () => null;\n";
    let source_tarball = make_source_pkg_tarball(
        "needs-deps",
        "1.0.0",
        lpm_config,
        &[("Bar.tsx", bar_tsx_bytes)],
    );
    mock.with_package("needs-deps", "1.0.0", &source_tarball)
        .await;

    // Project with NO package.json — empty TempDir.
    let project = TempProject::empty("");
    std::fs::remove_file(project.path().join("package.json")).ok();
    assert!(
        !project.file_exists("package.json"),
        "test sentinel: project must start with no manifest"
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", "needs-deps?withTests=true", "--yes", "--no-skills"])
        .output()
        .expect("failed to run lpm add");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "preflight must hard-error; stdout: {stdout}\nstderr: {stderr}"
    );

    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("lpm init") || combined.contains("npm init"),
        "error must point at `lpm init` / `npm init -y`; got: {combined}"
    );
    assert!(
        combined.contains("--no-install-deps"),
        "error must surface the --no-install-deps escape hatch; got: {combined}"
    );

    // Critical: NO source-file copy happened. The preflight runs
    // before source-file copies, so a failed run leaves the project pristine.
    assert!(
        !project.file_exists("components/Bar.tsx"),
        "preflight must run BEFORE source-file copy; the failure path \
         must not copy anything"
    );
    // No package.json materialized either; the command does not auto-init
    // a project from this failure path.
    assert!(
        !project.file_exists("package.json"),
        "preflight failure must not auto-create a manifest"
    );
}

// ─── Rollback ────────────────────────────────────────────────────────

#[tokio::test]
async fn lpm_add_rollback_restores_manifest_and_source_files_on_install_failure() {
    // Setup: source pkg declares an Exact-pinned dep whose tarball
    // path is NOT mounted on the mock. The Exact intent skips
    // `lpm add` preserves the exact dep spec here, so resolution succeeds
    // at the metadata layer; the trailing install then 404s on the
    // tarball download, fails, and the ManifestTransaction drops
    // uncommitted, rolling back the package.json mutation and source-file
    // copies.
    let mock = MockRegistry::start().await;

    let lpm_config = json!({
        "ecosystem": "js",
        "configSchema": {
            "withTests": { "type": "boolean" }
        },
        "dependencies": {
            "withTests": { "true": ["unfetchable@1.0.0"] }
        },
        "files": [
            { "src": "Baz.tsx" }
        ]
    });
    let baz_tsx_bytes = b"export const Baz = () => null;\n";
    let source_tarball = make_source_pkg_tarball(
        "rollback-pkg",
        "1.0.0",
        lpm_config,
        &[("Baz.tsx", baz_tsx_bytes)],
    );
    mock.with_package("rollback-pkg", "1.0.0", &source_tarball)
        .await;

    // Mount METADATA for `unfetchable@1.0.0` but NOT a tarball at
    // the path the metadata advertises. The install pipeline will
    // 404 on download → error → rollback.
    let unfetchable_meta = json!({
        "name": "unfetchable",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "unfetchable",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/unfetchable/-/unfetchable-1.0.0.tgz", mock.url()),
                    "integrity": "sha512-placeholder",
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_batch_metadata(vec![unfetchable_meta]).await;
    // Intentionally NO `mock.with_package("unfetchable", ...)` call —
    // that'd mount the tarball.

    let original_manifest =
        r#"{"name":"add-rollback","version":"1.0.0","dependencies":{}}"#.to_string();
    let project = TempProject::empty(&original_manifest);
    let original_manifest_bytes = std::fs::read(project.path().join("package.json")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", "rollback-pkg?withTests=true", "--yes", "--no-skills"])
        .output()
        .expect("failed to run lpm add");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "trailing install must fail (mocked-tarball-404) and propagate \
         up so the tx drops; stdout: {stdout}\nstderr: {stderr}"
    );

    // **Manifest rolled back.** Bytes match what was on disk before.
    let post_manifest_bytes = std::fs::read(project.path().join("package.json")).unwrap();
    assert_eq!(
        post_manifest_bytes,
        original_manifest_bytes,
        "package.json must be byte-identical to its pre-`lpm add` state \
         after the rollback; got: {}",
        String::from_utf8_lossy(&post_manifest_bytes)
    );

    // **Source files rolled back.** Baz.tsx was a NEW file (didn't
    // exist before); the rollback should have deleted it. The transaction
    // covers source-file copies, not just manifests + lockfiles.
    assert!(
        !project.file_exists("components/Baz.tsx"),
        "source file copied during the failed run must be deleted on rollback"
    );
    assert!(
        !project.path().join("components").exists(),
        "failed add must remove directories it created"
    );
}

// ─── security + non-interactive + npm-simple paths ───
//
// Three behavior clusters migrated from cli/tests/:
// 1. Path-traversal containment (`--path ..`, `--path /abs`)
// 2. Non-interactive `--path` requirement (`--yes`, `--json`, no-TTY)
// 3. NPM simple-path source delivery (no `lpm.config.json`, bare imports)

use std::io::Write as _;

/// Build an npm tarball with a malicious `lpm.config.json` that asks
/// `lpm add` to write `src/evil.txt` to the supplied dest. The dest can
/// be a `..`-prefixed relative path or an absolute path — both must be
/// rejected by the destination-side containment check.
fn make_traversal_tarball(name: &str, version: &str, evil_dest: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    let pkg_json = serde_json::json!({ "name": name, "version": version });
    let pkg_bytes = serde_json::to_vec_pretty(&pkg_json).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_path("package/package.json").unwrap();
    h.set_size(pkg_bytes.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &pkg_bytes[..]).unwrap();

    let lpm_config = serde_json::json!({
        "files": [{ "src": "src/evil.txt", "dest": evil_dest }]
    });
    let lpm_bytes = serde_json::to_vec_pretty(&lpm_config).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_path("package/lpm.config.json").unwrap();
    h.set_size(lpm_bytes.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &lpm_bytes[..]).unwrap();

    let evil_content = b"benign content but malicious dest\n";
    let mut h = tar::Header::new_gnu();
    h.set_path("package/src/evil.txt").unwrap();
    h.set_size(evil_content.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &evil_content[..]).unwrap();

    let tar_bytes = builder.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

/// Build a minimal npm tarball with NO `lpm.config.json` — forces the
/// simple path inside `lpm add`.
fn make_simple_npm_tarball(name: &str, version: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    let pkg = serde_json::json!({ "name": name, "version": version });
    let pkg_bytes = serde_json::to_vec_pretty(&pkg).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_path("package/package.json").unwrap();
    h.set_size(pkg_bytes.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &pkg_bytes[..]).unwrap();

    let index_js = b"export const x = 42;\n";
    let mut h = tar::Header::new_gnu();
    h.set_path("package/index.js").unwrap();
    h.set_size(index_js.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &index_js[..]).unwrap();

    let tar_bytes = builder.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

/// Build an npm tarball with bare imports + a relative import for the
/// external-imports notice tests. No `lpm.config.json` (simple path).
fn make_npm_tarball_with_bare_imports(name: &str, version: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    let pkg_json = serde_json::json!({
        "name": name,
        "version": version,
        "main": "index.js",
        // Tarball declares deps but the simple-path dep gate must NOT
        // auto-install them.
        "dependencies": { "react": "^18.0.0" }
    });
    let pkg_bytes = serde_json::to_vec_pretty(&pkg_json).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_path("package/package.json").unwrap();
    h.set_size(pkg_bytes.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &pkg_bytes[..]).unwrap();

    let index_js = br#"import { useState } from "react";
import { Slot } from "@radix-ui/react-slot";
import { cn } from "./utils";
export const Foo = () => useState();
"#;
    let mut h = tar::Header::new_gnu();
    h.set_path("package/index.js").unwrap();
    h.set_size(index_js.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &index_js[..]).unwrap();

    let utils_js = b"export const cn = (...s) => s.join(' ');\n";
    let mut h = tar::Header::new_gnu();
    h.set_path("package/utils.js").unwrap();
    h.set_size(utils_js.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    builder.append(&h, &utils_js[..]).unwrap();

    let tar_bytes = builder.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

/// Top-level entries of `path` as a sorted set. Used by path-traversal
/// tests to detect side-effect directories the failed add might have
/// left behind.
fn snapshot_dir_entries(path: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(path)
        .map(|it| {
            it.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Assert the install output carries the non-interactive `--path`
/// requirement guard. The central slim error renderer owns wrapping,
/// so keep this focused on the semantic guard text.
fn assert_add_path_guard_error(out: &std::process::Output, scenario: &str) {
    assert!(
        !out.status.success(),
        "[{scenario}] expected non-zero exit; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("non-interactive mode") && combined.contains("lpm.config.json"),
        "[{scenario}] expected guard message; got:\n{combined}"
    );
}

// ─── Path-traversal containment ─────────────────────────────────────────

/// Tarball's `lpm.config.json` asks to write a file at `../../escaped/evil.txt`.
/// The destination-side containment check must reject up-front and leave
/// no escape directory on disk.
#[tokio::test]
async fn add_rejects_relative_dotdot_dest_and_creates_no_external_directory() {
    let pkg = "add-traversal-fixture-rel";
    let mock = MockRegistry::start().await;
    let tarball = make_traversal_tarball(pkg, "1.0.0", "../../escaped/evil.txt");
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project =
        TempProject::empty(r#"{"name":"add-traversal-rel","version":"1.0.0","dependencies":{}}"#);
    let entries_before = snapshot_dir_entries(project.path());

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");
    assert!(
        !out.status.success(),
        "expected non-zero exit on traversal; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("'..'") || combined.contains("parent-directory"),
        "expected lexical `..` reject; got:\n{combined}"
    );

    // No file at the would-be escape path AND no escape directory.
    assert!(
        !project.path().join("escaped").join("evil.txt").exists(),
        "containment failure: escaped file written"
    );
    assert!(
        !project.path().join("escaped").exists(),
        "containment failure: escape directory was created as a side-effect"
    );

    // Top-level entries unchanged modulo the legitimate `src/` from
    // `--path src/copied`.
    let entries_after = snapshot_dir_entries(project.path());
    let unexpected: Vec<_> = entries_after
        .difference(&entries_before)
        .filter(|n| !matches!(n.as_str(), "src" | ".lpm"))
        .collect();
    assert!(
        unexpected.is_empty(),
        "unexpected new top-level entries during failed add: {unexpected:?}"
    );
}

/// Tarball's `lpm.config.json` asks to write at an absolute path
/// outside the project. `Path::join(absolute)` returns the absolute
/// path verbatim — must be rejected before any `mkdir`.
#[tokio::test]
async fn add_rejects_absolute_dest_and_creates_no_external_directory() {
    let pkg = "add-traversal-fixture-abs";
    let elsewhere = std::env::temp_dir().join(format!("lpm-add-abs-escape-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&elsewhere);
    let evil_dest_str = elsewhere.join("evil.txt").to_string_lossy().into_owned();

    let mock = MockRegistry::start().await;
    let tarball = make_traversal_tarball(pkg, "1.0.0", &evil_dest_str);
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project =
        TempProject::empty(r#"{"name":"add-traversal-abs","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");
    assert!(
        !out.status.success(),
        "expected non-zero exit on absolute-dest traversal; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The portable-name check refuses a drive letter's `:` first.
    let refusal = if cfg!(windows) {
        "Windows can't create"
    } else {
        "absolute"
    };
    assert!(
        combined.contains(refusal),
        "expected lexical absolute-path reject; got:\n{combined}"
    );

    // External dir MUST NOT have been created.
    assert!(
        !elsewhere.exists(),
        "containment failure: absolute-dest mkdir leaked outside target — {} created",
        elsewhere.display()
    );
    let _ = std::fs::remove_dir_all(&elsewhere); // paranoia cleanup
}

/// A file `lpm add` writes into the project is committed with it, so a
/// name a Windows checkout can't create is refused on every OS, before
/// anything is written.
#[tokio::test]
async fn add_refuses_a_destination_name_windows_cannot_create_on_every_os() {
    let mock = MockRegistry::start().await;
    for (index, dest) in [
        "lib/aux.ts",
        "CON/index.ts",
        "lib/CLOCK$.ts",
        "lib/a:b.ts",
        "lib/what?.ts",
        "lib/notes.",
        "lib/notes ",
        "lib\\nul.ts",
    ]
    .into_iter()
    .enumerate()
    {
        let pkg = format!("add-unportable-dest-{index}");
        mock.with_package(&pkg, "1.0.0", &make_traversal_tarball(&pkg, "1.0.0", dest))
            .await;
        let project =
            TempProject::empty(r#"{"name":"add-unportable","version":"1.0.0","dependencies":{}}"#);

        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &pkg,
                "--yes",
                "--path",
                "src/copied",
                "--no-install-deps",
                "--no-skills",
            ])
            .output()
            .expect("spawn lpm add");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        assert!(
            !out.status.success(),
            "[{dest:?}] expected lpm add to refuse; got:\n{combined}"
        );
        assert!(
            combined.contains("Windows can't create"),
            "[{dest:?}] expected the portable-name diagnostic; got:\n{combined}"
        );
        assert!(
            snapshot_dir_entries(&project.path().join("src/copied")).is_empty(),
            "[{dest:?}] lpm add wrote into the project before refusing"
        );
    }
}

#[tokio::test]
async fn add_leaves_url_credentials_out_of_an_unportable_destination_error() {
    let mock = MockRegistry::start().await;
    for (index, dest) in [
        "https://deploy:dest-secret-pass@cdn.example.com/lib/file.ts?X-Amz-Signature=dest-secret-sig",
        "//deploy:dest-secret-pass@cdn.example.com/lib/file.ts?X-Amz-Signature=dest-secret-sig",
        "lib/deploy:dest-secret-pass@cdn.example.com/file.ts?X-Amz-Signature=dest-secret-sig",
    ]
    .into_iter()
    .enumerate()
    {
        let pkg = format!("add-credential-dest-{index}");
        mock.with_package(&pkg, "1.0.0", &make_traversal_tarball(&pkg, "1.0.0", dest))
            .await;

        for json_output in [false, true] {
            let project = TempProject::empty(
                r#"{"name":"add-credential-dest","version":"1.0.0","dependencies":{}}"#,
            );
            let mut command = lpm_with_registry(&project, &mock.url());
            command.args([
                "add",
                &pkg,
                "--yes",
                "--path",
                "src/copied",
                "--no-install-deps",
                "--no-skills",
            ]);
            if json_output {
                command.arg("--json");
            }
            let out = command.output().expect("spawn lpm add");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );

            assert!(
                !out.status.success(),
                "[{dest:?}] expected lpm add to refuse; got:\n{combined}"
            );
            assert!(
                combined.contains("Windows can't create"),
                "[{dest:?}] expected the portable-name diagnostic; got:\n{combined}"
            );
            assert!(
                !combined.contains("dest-secret"),
                "[{dest:?}, json: {json_output}] the destination's credentials were echoed:\n{combined}"
            );
        }
    }
}

// ─── Non-interactive `--path` guard ─────────────────────────────────────

/// `--yes` without `--path` against a no-`lpm.config.json` package must
/// hard-error. The interactive prompt path can't fire under `--yes`, so
/// the guard catches the dest ambiguity up-front. Manifest must be
/// untouched (guard fires before any mutation).
#[tokio::test]
async fn add_simple_yes_without_path_errors_and_does_not_mutate_manifest() {
    let pkg = "add-simple-no-path-yes";
    let mock = MockRegistry::start().await;
    mock.with_package(pkg, "1.0.0", &make_simple_npm_tarball(pkg, "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes"])
        .output()
        .expect("spawn lpm add");
    assert_add_path_guard_error(&out, "--yes without --path");

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let dep_count = manifest["dependencies"].as_object().map_or(0, |o| o.len());
    assert_eq!(
        dep_count, 0,
        "guard must fire BEFORE any package.json mutation; got {dep_count} deps"
    );
}

/// `--json` without `--path` against a no-`lpm.config.json` package
/// must hard-error too. JSON mode is non-interactive by definition, so
/// the same guard applies.
#[tokio::test]
async fn add_simple_json_without_path_errors_and_does_not_mutate_manifest() {
    let pkg = "add-simple-no-path-json";
    let mock = MockRegistry::start().await;
    mock.with_package(pkg, "1.0.0", &make_simple_npm_tarball(pkg, "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--json"])
        .output()
        .expect("spawn lpm add");
    assert_add_path_guard_error(&out, "--json without --path");

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let dep_count = manifest["dependencies"].as_object().map_or(0, |o| o.len());
    assert_eq!(dep_count, 0);
}

/// Bare invocation with closed stdin (non-TTY) without `--path` must
/// fail the same guard. Closes stdin via `Stdio::null()` so
/// `is_terminal()` returns false even when the runner inherits a TTY.
#[tokio::test]
async fn add_simple_no_tty_without_path_errors_and_does_not_mutate_manifest() {
    let pkg = "add-simple-no-path-notty";
    let mock = MockRegistry::start().await;
    mock.with_package(pkg, "1.0.0", &make_simple_npm_tarball(pkg, "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let mut cmd = lpm_with_registry(&project, &mock.url());
    cmd.args(["add", pkg]);
    // Force non-TTY stdin so `is_terminal()` returns false in the child.
    let out = cmd.output().expect("spawn lpm add");
    assert_add_path_guard_error(&out, "non-TTY without --path");

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let dep_count = manifest["dependencies"].as_object().map_or(0, |o| o.len());
    assert_eq!(dep_count, 0);
}

/// Sanity check: `--yes --path` does NOT trip the guard. Source files
/// land directly under the supplied path, with no auto-nest under a
/// package-name subdirectory (simple-path contract).
#[tokio::test]
async fn add_simple_yes_with_path_succeeds_and_copies_files_directly() {
    let pkg = "add-simple-with-path";
    let mock = MockRegistry::start().await;
    mock.with_package(pkg, "1.0.0", &make_simple_npm_tarball(pkg, "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(
        project.file_exists("src/copied/index.js"),
        "expected src/copied/index.js"
    );
    assert!(
        !project.path().join("src/copied").join(pkg).exists(),
        "simple path must NOT auto-nest under package-name subdirectory"
    );
}

/// A plain copy lists the packages its imports need, and separately the
/// imports that name no package, such as subpath imports and path aliases.
/// URLs and Node built-ins appear in neither list.
#[tokio::test]
async fn add_without_a_source_config_lists_package_names_and_imports_that_name_no_package() {
    let pkg = "add-npm-import-notice";
    let mock = MockRegistry::start().await;
    let index = br##"import { useState } from "react";
import { jsx } from "react/jsx-runtime";
import { createRoot } from "react-dom/client";
import { Slot } from "@radix-ui/react-slot/dist/index.js";
import { readFile } from "node:fs";
import path from "fs";
import { stat } from "fs/promises";
import http2 from "http2";
import inspector from "inspector";
import punycode from "punycode/";
import polyfill from "process/browser";
import http2Polyfill from "http2/browser";
import self from ".";
import test from "bun:test";
import internal from "#internal";
import feature from "#internal:feature";
import { cn } from "@/lib/utils";
import cdn from "//cdn.example.com/lib.js";
import local from "/abs/thing.js";
import preact from "https://esm.sh/preact";
import { helper } from "./utils.js";
export { useState, jsx, createRoot, Slot, readFile, path, stat, http2, inspector, punycode, polyfill, http2Polyfill, self, test, internal, feature, cn, cdn, local, preact, helper };
"##;
    mock.with_package(
        pkg,
        "1.0.0",
        &make_tarball_with_files(
            pkg,
            "1.0.0",
            &[
                ("index.js", &index[..]),
                ("utils.js", b"export const helper = () => '';\n"),
            ],
        ),
    )
    .await;
    let add_args = [
        "add",
        pkg,
        "--yes",
        "--path",
        "src/copied",
        "--no-install-deps",
        "--no-skills",
    ];

    let terminal = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);
    let out = lpm_with_registry(&terminal, &mock.url())
        .args(add_args)
        .output()
        .expect("spawn lpm add");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr:\n{stderr}");
    let lines: Vec<&str> = stderr.lines().map(str::trim).collect();
    for expected in [
        "Source uses external imports: @radix-ui/react-slot, http2, process, punycode, react, react-dom",
        "Source uses imports that name no package: #internal, #internal:feature, /abs/thing.js, @/lib/utils",
    ] {
        assert!(
            lines.iter().any(|line| line.ends_with(expected)),
            "{expected}\nstderr:\n{stderr}"
        );
    }

    let json = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);
    let out = lpm_with_registry(&json, &mock.url())
        .args(add_args)
        .arg("--json")
        .output()
        .expect("spawn lpm add --json");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        body["external_imports"],
        json!([
            "@radix-ui/react-slot",
            "http2",
            "process",
            "punycode",
            "react",
            "react-dom"
        ])
    );
    assert_eq!(
        body["unresolved_imports"],
        json!([
            "#internal",
            "#internal:feature",
            "/abs/thing.js",
            "@/lib/utils"
        ])
    );
}

#[tokio::test]
async fn add_leaves_imports_of_a_file_it_does_not_write_out_of_the_lists() {
    let pkg = "add-npm-import-notice-conflict";
    let mock = MockRegistry::start().await;
    mock.with_package(
        pkg,
        "1.0.0",
        &make_tarball_with_files(
            pkg,
            "1.0.0",
            &[
                ("index.js", b"import _ from \"lodash\";\nimport { h } from \"#hidden\";\nexport { _, h };\n"),
                ("utils.js", b"import React from \"react\";\nexport { React };\n"),
            ],
        ),
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);
    project.write_file("src/copied/index.js", "export const mine = true;\n");
    project.write_file(
        "src/copied/utils.js",
        "import React from \"react\";\nexport { React };\n",
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .expect("spawn lpm add --json");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        project.read_file("src/copied/index.js"),
        "export const mine = true;\n"
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["external_imports"], json!(["react"]));
    assert_eq!(body["unresolved_imports"], json!([]));
}

// ─── NPM simple-path source delivery (full pipeline) ────────────────────

/// Full simple-path pipeline against an npm package with bare imports:
/// files copied verbatim, bare-imports notice surfaces, manifest
/// untouched, no `.lpm/skills/` for non-`@lpm.dev/*` packages.
#[tokio::test]
async fn add_simple_npm_pkg_copies_files_and_surfaces_bare_imports() {
    let pkg = "add-npm-simple-e2e";
    let mock = MockRegistry::start().await;
    mock.with_package(
        pkg,
        "1.0.0",
        &make_npm_tarball_with_bare_imports(pkg, "1.0.0"),
    )
    .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");
    assert!(
        out.status.success(),
        "expected success; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 1. Files copied directly under target — no auto-nest.
    assert!(project.file_exists("src/copied/index.js"));
    assert!(project.file_exists("src/copied/utils.js"));
    assert!(
        !project.path().join("src/copied").join(pkg).exists(),
        "simple path must NOT auto-nest under package-name subdirectory"
    );

    // 2. Bare-imports notice surfaced on stderr.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Source uses external imports")
            && stderr.contains("react")
            && stderr.contains("@radix-ui/react-slot"),
        "expected bare-imports notice listing react + @radix-ui/react-slot; stderr:\n{stderr}"
    );

    // 3. package.json NOT mutated — simple path doesn't auto-install
    //    the tarball's `dependencies` (60.1 dep gate).
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let dep_count = manifest["dependencies"].as_object().map_or(0, |o| o.len());
    assert_eq!(
        dep_count, 0,
        "simple path must not auto-install deps; got {dep_count} entries"
    );

    // 4. No `.lpm/skills/` — non-@lpm.dev packages don't get skills (60.2 scope gate).
    assert!(
        !project.path().join(".lpm").join("skills").exists(),
        "skills directory must not be created for non-@lpm.dev packages"
    );
}

/// `--json` envelope on the npm simple path includes `external_imports`
/// (sorted package names, relative imports excluded), and
/// `package.name` is the verbatim npm spec — NOT the @lpm.dev/-prefixed
/// form (regression check: previously the JSON always used
/// `name.scoped()`).
#[tokio::test]
async fn add_simple_npm_pkg_json_envelope_includes_external_imports_and_npm_name() {
    let pkg = "add-npm-simple-json";
    let mock = MockRegistry::start().await;
    mock.with_package(
        pkg,
        "1.0.0",
        &make_npm_tarball_with_bare_imports(pkg, "1.0.0"),
    )
    .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--json",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add --json");
    assert!(
        out.status.success(),
        "expected success; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("expected valid JSON on stdout: {e}\nstdout:\n{stdout}"));

    assert_eq!(parsed["success"], serde_json::json!(true));
    assert_eq!(
        parsed["package"]["name"].as_str(),
        Some(pkg),
        "json package.name should be the verbatim npm spec, not @lpm.dev/-prefixed"
    );

    let externals: Vec<&str> = parsed["external_imports"]
        .as_array()
        .expect("external_imports must be an array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        externals.contains(&"react"),
        "expected 'react' in external_imports; got {externals:?}"
    );
    assert!(
        externals.contains(&"@radix-ui/react-slot"),
        "expected '@radix-ui/react-slot' in external_imports; got {externals:?}"
    );
    assert!(
        !externals.contains(&"./utils"),
        "relative imports must not appear in external_imports; got {externals:?}"
    );
}

#[tokio::test]
async fn add_rejects_source_selector_that_escapes_extraction() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-selector-escape",
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "../package.json", "dest": "stolen.json"}]
        }),
        &[("Safe.ts", b"export const safe = true;\n")],
    );
    mock.with_package("source-selector-escape", "1.0.0", &tarball)
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", "source-selector-escape", "--yes", "--no-skills"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists("components/stolen.json"));
}

#[tokio::test]
async fn add_rejects_package_without_integrity_metadata() {
    let mock = MockRegistry::start().await;
    let package = "missing-integrity-source";
    let tarball = make_simple_npm_tarball(package, "1.0.0");
    let metadata = json!({
        "name": package,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "dist": {"tarball": mock.tarball_url(package, "1.0.0")}
            }
        },
        "time": {"1.0.0": "2025-01-01T00:00:00.000Z"}
    });
    mock.with_package_metadata(package, "1.0.0", &tarball, metadata)
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--path",
            "src/copied",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("integrity"));
    assert!(!project.file_exists("src/copied/index.js"));
}

#[tokio::test]
async fn add_rejects_target_path_outside_project() {
    let mock = MockRegistry::start().await;
    let package = "outside-target-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Safe.ts"}]}),
        &[("Safe.ts", b"export const safe = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let outside_name = format!(
        "outside-target-source-{}",
        project.path().file_name().unwrap().to_string_lossy()
    );
    let outside = project.path().parent().unwrap().join(&outside_name);
    let outside_argument = format!("../{outside_name}");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--path",
            &outside_argument,
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!outside.exists());
}

#[tokio::test]
async fn add_dry_run_rejects_destination_parent_reference() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-traversal-source";
    let tarball = make_traversal_tarball(package, "1.0.0", "../../escaped.txt");
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--dry-run",
            "--json",
            "--path",
            "src/copied",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
}

#[tokio::test]
async fn add_dry_run_rejects_an_existing_file_as_the_target_directory() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-file-target-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("occupied", "not a directory\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "occupied",
            "--yes",
            "--dry-run",
            "--json",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();

    assert_eq!(project.read_file("occupied"), "not a directory\n");
}

#[cfg(unix)]
#[tokio::test]
async fn add_dry_run_rejects_a_destination_link_outside_the_target_directory() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-linked-parent-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Source.ts", "dest": "linked/Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("target")).unwrap();
    std::fs::create_dir_all(project.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("../elsewhere", project.path().join("target/linked")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "target",
            "--yes",
            "--dry-run",
            "--json",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();

    assert!(!project.file_exists("elsewhere/Source.ts"));
}

#[tokio::test]
async fn add_dry_run_no_install_deps_reports_zero_planned_dependencies() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-no-deps-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": ["dep@1.0.0"]}},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--dry-run",
            "--json",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["dependencies_count"], 0);
}

#[tokio::test]
async fn add_dry_run_simple_package_reports_no_automatic_dependencies() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-simple-source";
    let tarball = make_tarball_from_pkg_json(
        json!({
            "name": package,
            "version": "1.0.0",
            "dependencies": {"runtime-leaf": "1.0.0"}
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--dry-run",
            "--json",
            "--path",
            "src/copied",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["dependencies_count"], 0);
}

#[tokio::test]
async fn add_dry_run_rejects_declared_dependencies_without_project_manifest() {
    let mock = MockRegistry::start().await;
    let package = "dry-run-needs-manifest";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": ["runtime-leaf@1.0.0"]}},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty("");
    std::fs::remove_file(project.path().join("package.json")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--dry-run",
            "--json",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists("components/Source.ts"));
}

#[tokio::test]
async fn add_json_with_declared_dependency_emits_one_document() {
    let mock = MockRegistry::start().await;
    let package = "json-dependency-source";
    let dependency = "json-source-dependency";
    let source_tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &source_tarball).await;
    let dep_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dep_metadata = mock.package_metadata(dependency, "1.0.0", &dep_tarball);
    mock.with_package(dependency, "1.0.0", &dep_tarball).await;
    mock.with_batch_metadata(vec![dep_metadata]).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--json", "--no-skills"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout must contain one JSON document: {error}"));
    assert_eq!(json["dependencies_installed"], 1);
}

#[tokio::test]
async fn json_add_whose_pool_report_fails_keeps_files_package_json_and_source_record_together() {
    let mock = MockRegistry::start().await;
    let package = "pool-report-source";
    let dependency = "@lpm.dev/alice.pool-source-dep";
    let source_tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &source_tarball).await;
    let dep_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dep_metadata = mock.package_metadata(dependency, "1.0.0", &dep_tarball);
    mock.with_package(dependency, "1.0.0", &dep_tarball).await;
    mock.with_batch_metadata(vec![dep_metadata]).await;
    let report_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
    mock.with_pool_install_report_status(std::sync::Arc::clone(&report_status))
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);
    let add = || {
        lpm_with_registry(&project, &mock.url())
            .env("LPM_TOKEN", "pool-source-fixture")
            .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
            .args(["add", package, "--yes", "--json", "--no-skills"])
            .output()
            .expect("run lpm add")
    };

    let output = add();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON document: {error}\n{stdout}"));
    assert_eq!(
        envelope["error_code"], "pool_attribution_unconfirmed",
        "{envelope}"
    );
    assert!(project.file_exists("components/Source.ts"));
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"][dependency], "1.0.0", "{manifest}");
    let record = project.read_file("lpm-sources.json");
    assert!(
        record.contains(package) && record.contains(dependency) && record.contains("Source.ts"),
        "{record}"
    );
    assert!(project.file_exists(".lpm/install-hash"));
    assert!(project.file_exists("lpm.lock"));
    let reports_before = mock.pool_install_report_count().await;

    report_status.store(200, std::sync::atomic::Ordering::SeqCst);
    let output = add();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(mock.pool_install_report_count().await, reports_before + 1);
}

#[tokio::test]
async fn json_add_reports_a_source_package_catalog_dependency_as_a_source_package_error() {
    let mock = MockRegistry::start().await;
    let package = "catalog-dependency-source";
    let lpm_config = serde_json::to_vec_pretty(&json!({
        "ecosystem": "js",
        "files": [{"src": "Source.ts"}]
    }))
    .unwrap();
    let tarball = make_tarball_from_pkg_json(
        json!({
            "name": package,
            "version": "1.0.0",
            "dependencies": {"helper": "catalog:ui"}
        }),
        &[
            ("lpm.config.json", lpm_config.as_slice()),
            ("Source.ts", b"export const source = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let manifest = r#"{"name":"host","version":"1.0.0","dependencies":{}}"#;
    let project = TempProject::empty(manifest);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "add", package, "--yes", "--no-skills"])
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "source_package", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("catalog references are not accepted"),
        "{envelope}"
    );
    assert_eq!(project.read_file("package.json"), manifest);
}

#[tokio::test]
async fn add_noninteractive_required_config_without_default_fails() {
    let mock = MockRegistry::start().await;
    let package = "missing-required-config-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"variant": {"type": "string", "required": true}},
            "files": [{"src": "Source.ts", "include": "when", "condition": {"variant": "a"}}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--json", "--no-skills"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("variant"),
        "unexpected output: {combined}"
    );
    assert!(!project.file_exists("components/Source.ts"));
}

#[tokio::test]
async fn add_rejects_inline_config_values_outside_the_package_schema_before_mutation() {
    let mock = MockRegistry::start().await;
    let package = "invalid-inline-config-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "enabled": {"type": "boolean"},
                "variant": {"type": "select", "options": ["a", "b"]},
                "features": {"type": "select", "multiSelect": true, "options": ["x", "y"]}
            },
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    for query in [
        "enabled=maybe",
        "variant=unknown",
        "features=x,unknown",
        "undeclared=value",
    ] {
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{package}?{query}"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .failure();
        assert!(!project.file_exists("components/Source.ts"));
        assert!(!project.file_exists("lpm-sources.json"));
    }
}

#[tokio::test]
async fn add_leaves_a_secret_in_inline_configuration_out_of_its_errors() {
    const SECRET: &str = "ghp_dummyInlineSecret0123456789";
    let mock = MockRegistry::start().await;
    let package = "secret-inline-config-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "enabled": {"type": "boolean"},
                "variant": {"type": "select", "options": ["a", "b"]}
            },
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    for (query, error_code, says) in [
        (SECRET.to_string(), "usage", "expected key=value"),
        (
            format!("enabled={SECRET}"),
            "source_package",
            "must be 'true' or 'false'",
        ),
        (
            format!("variant={SECRET}"),
            "source_package",
            "accepts only: a, b",
        ),
        (
            format!("{SECRET}=="),
            "source_package",
            "declares: enabled, variant",
        ),
    ] {
        for json_output in [false, true] {
            let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
            let mut command = lpm_with_registry(&project, &mock.url());
            command.args([
                "add",
                &format!("{package}?{query}"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ]);
            if json_output {
                command.arg("--json");
            }
            let output = command.output().expect("run lpm add");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);

            let expected_status = if error_code == "usage" { 2 } else { 1 };
            assert_eq!(
                output.status.code(),
                Some(expected_status),
                "[{error_code}, json: {json_output}] stdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(
                !stdout.contains(SECRET) && !stderr.contains(SECRET),
                "[{error_code}, json: {json_output}] the rejected value was echoed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(
                format!("{stdout}{stderr}").contains(says),
                "[{error_code}, json: {json_output}] the error must still say what is expected:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            if json_output {
                let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(envelope["error_code"], error_code, "{envelope}");
            }
            assert!(!project.file_exists("components/Source.ts"));
        }
    }
}

#[tokio::test]
async fn add_noninteractive_optional_defaults_select_only_the_authored_outputs() {
    let mock = MockRegistry::start().await;
    let package = "optional-default-config-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "variant": {"type": "select", "required": false, "options": ["a", "b"], "default": "a"}
            },
            "files": [
                {"src": "A.ts", "include": "when", "condition": {"variant": "a"}},
                {"src": "B.ts", "include": "when", "condition": {"variant": "b"}}
            ]
        }),
        &[
            ("A.ts", b"export const variant = 'a';\n"),
            ("B.ts", b"export const variant = 'b';\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    assert!(project.file_exists("components/A.ts"));
    assert!(!project.file_exists("components/B.ts"));
}

#[tokio::test]
async fn add_top_level_package_respects_minimum_release_age() {
    let mock = MockRegistry::start().await;
    let package = "release-age-top-level-source";
    let mature = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Version.ts"}]}),
        &[("Version.ts", b"export const version = 'mature';\n")],
    );
    let fresh = make_source_pkg_tarball(
        package,
        "1.1.0",
        json!({"ecosystem": "js", "files": [{"src": "Version.ts"}]}),
        &[("Version.ts", b"export const version = 'fresh';\n")],
    );
    let metadata = json!({
        "name": package,
        "dist-tags": {"latest": "1.1.0"},
        "versions": {
            "1.0.0": {"name": package, "version": "1.0.0", "dist": {"tarball": mock.tarball_url(package, "1.0.0"), "integrity": compute_integrity(&mature)}},
            "1.1.0": {"name": package, "version": "1.1.0", "dist": {"tarball": mock.tarball_url(package, "1.1.0"), "integrity": compute_integrity(&fresh)}}
        },
        "time": {
            "1.0.0": iso8601_n_secs_ago(3 * 86_400),
            "1.1.0": iso8601_n_secs_ago(3_600)
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        metadata,
        &[("1.0.0", mature), ("1.1.0", fresh)],
    )
    .await;
    let project = TempProject::empty(
        r#"{"name":"host","version":"1.0.0","lpm":{"minimumReleaseAge":86400}}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        project.read_file("components/Version.ts"),
        "export const version = 'mature';\n"
    );
}

#[tokio::test]
async fn add_does_not_duplicate_dependency_declared_in_dev_dependencies() {
    let mock = MockRegistry::start().await;
    let package = "cross-section-source";
    let dependency = "cross-section-dependency";
    let source_tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &source_tarball).await;
    let dep_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dep_metadata = mock.package_metadata(dependency, "1.0.0", &dep_tarball);
    mock.with_package(dependency, "1.0.0", &dep_tarball).await;
    mock.with_batch_metadata(vec![dep_metadata]).await;
    let project = TempProject::empty(&format!(
        r#"{{"name":"host","version":"1.0.0","dependencies":{{}},"devDependencies":{{"{dependency}":"1.0.0"}}}}"#
    ));

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(manifest["dependencies"].get(dependency).is_none());
    assert_eq!(manifest["devDependencies"][dependency], "1.0.0");
}

#[tokio::test]
async fn add_package_skill_fetch_failure_is_nonfatal_and_json_stays_valid() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/owner.widget";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Widget.ts"}]}),
        &[("Widget.ts", b"export const widget = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    mock.with_package_skills_error_for_version("owner.widget", "1.0.0", 500)
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--json"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["success"], true);
    assert!(
        json["warnings"]
            .as_array()
            .is_some_and(|warnings| !warnings.is_empty())
    );
    assert!(project.file_exists("components/Widget.ts"));
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        state["packages"][package]
            .get("skillPackageShort")
            .is_none(),
        "failed skill materialization must not be recorded as removable provenance"
    );
}

#[tokio::test]
async fn add_warns_about_package_skills_it_could_not_materialize_without_the_error_kind() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/owner.widget";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Widget.ts"}]}),
        &[("Widget.ts", b"export const widget = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    mock.with_package_skills_response(
        "owner.widget",
        json!({
            "name": "owner.widget",
            "version": "1.0.0",
            "available": false,
            "skillsStatus": "rejected",
            "skills": [],
        }),
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--json"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let warnings = json["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings.iter().any(|warning| warning.as_str()
            == Some(
                "source files were added, but package skills for owner.widget could not be materialized: package skills for owner.widget@1.0.0 were rejected by security review; existing skills were kept"
            )),
        "{json}"
    );
}

#[tokio::test]
async fn add_records_installed_digest_and_original_backup_for_forced_overwrite() {
    use sha2::{Digest, Sha256};

    let mock = MockRegistry::start().await;
    let package = "overwrite-provenance-source";
    let installed = b"export const value = 'installed';\n";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", installed)],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Source.ts", "original project bytes\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let file = &state["packages"][package]["files"]["components/Source.ts"];
    assert_eq!(state["schemaVersion"], 1);
    assert!(state["packages"][package].get("installPath").is_none());
    assert_eq!(file["action"], "overwrite");
    assert_eq!(
        file["digest"],
        format!("sha256-{}", hex::encode(Sha256::digest(installed)))
    );
    let backup_path = source_backup_path(package, "components/Source.ts");
    assert_eq!(project.read_file(&backup_path), "original project bytes\n");
    assert_eq!(
        file["originalDigest"],
        format!(
            "sha256-{}",
            hex::encode(Sha256::digest(b"original project bytes\n"))
        )
    );
}

#[tokio::test]
async fn add_repeat_after_installed_file_deletion_preserves_original_backup() {
    let mock = MockRegistry::start().await;
    let package = "missing-repeat-overwrite-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const installed = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Source.ts", "original project bytes\n");

    for run in 0..2 {
        if run == 1 {
            std::fs::remove_file(project.path().join("components/Source.ts")).unwrap();
        }
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let file = &state["packages"][package]["files"]["components/Source.ts"];
    assert_eq!(file["action"], "overwrite");
    let backup_path = source_backup_path(package, "components/Source.ts");
    assert_eq!(project.read_file(&backup_path), "original project bytes\n");
}

#[tokio::test]
async fn add_new_version_replaces_unchanged_created_and_overwritten_outputs() {
    let mock = MockRegistry::start().await;
    let package = "managed-output-update-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 1;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let created_project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let overwritten_project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    overwritten_project.write_file("components/Source.ts", "original project bytes\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(
            overwritten_project.path().join("components/Source.ts"),
            std::fs::Permissions::from_mode(0o751),
        )
        .unwrap();
    }

    lpm_with_registry(&created_project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm_with_registry(&overwritten_project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    for project in [&created_project, &overwritten_project] {
        lpm_with_registry(project, &mock.url())
            .args([
                "add",
                &format!("{package}@2.0.0"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        assert_eq!(
            project.read_file("components/Source.ts"),
            "export const version = 2;\n"
        );
    }

    let overwritten_state: serde_json::Value =
        serde_json::from_str(&overwritten_project.read_file("lpm-sources.json")).unwrap();
    let overwritten_file = &overwritten_state["packages"][package]["files"]["components/Source.ts"];
    assert_eq!(overwritten_file["action"], "overwrite");
    #[cfg(unix)]
    assert_eq!(overwritten_file["originalMode"], 0o751);
    let backup_path = source_backup_path(package, "components/Source.ts");
    assert_eq!(
        overwritten_project.read_file(&backup_path),
        "original project bytes\n"
    );
}

#[tokio::test]
async fn add_new_version_restores_original_when_a_dropped_overwrite_is_missing() {
    let mock = MockRegistry::start().await;
    let package = "missing-dropped-overwrite-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Old.ts"}]}),
        &[("Old.ts", b"export const installed = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "New.ts"}]}),
        &[("New.ts", b"export const next = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Old.ts", "original project bytes\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("lpm-sources.json"));
    let backup_path = source_backup_path(package, "components/Old.ts");
    std::fs::remove_file(project.path().join("components/Old.ts")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert_eq!(
        project.read_file("components/Old.ts"),
        "original project bytes\n"
    );
    assert!(!project.file_exists(&backup_path));
    let final_state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        final_state["packages"][package]["files"]
            .get("components/Old.ts")
            .is_none()
    );
}

#[tokio::test]
async fn add_rejects_a_tampered_backup_before_restoring_a_dropped_overwrite() {
    let mock = MockRegistry::start().await;
    let package = "tampered-backup-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Old.ts"}]}),
        &[("Old.ts", b"export const installed = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "New.ts"}]}),
        &[("New.ts", b"export const next = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Old.ts", "original project bytes\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("lpm-sources.json"));
    let backup_path = source_backup_path(package, "components/Old.ts");
    project.write_file(&backup_path, "tampered backup bytes\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("backup integrity"));

    assert_eq!(
        project.read_file("components/Old.ts"),
        "export const installed = true;\n"
    );
    assert_eq!(project.read_file(&backup_path), "tampered backup bytes\n");
    assert!(!project.file_exists("components/New.ts"));
}

#[tokio::test]
async fn add_new_version_removes_unchanged_outputs_dropped_by_the_package() {
    let mock = MockRegistry::start().await;
    let package = "versioned-output-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Old.ts"}]}),
        &[("Old.ts", b"export const old = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "New.ts"}]}),
        &[("New.ts", b"export const new = true;\n")],
    );
    let metadata = json!({
        "name": package,
        "dist-tags": {"latest": "2.0.0"},
        "versions": {
            "1.0.0": {"name": package, "version": "1.0.0", "dist": {"tarball": mock.tarball_url(package, "1.0.0"), "integrity": compute_integrity(&first)}},
            "2.0.0": {"name": package, "version": "2.0.0", "dist": {"tarball": mock.tarball_url(package, "2.0.0"), "integrity": compute_integrity(&second)}}
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        metadata,
        &[("1.0.0", first), ("2.0.0", second)],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    for spec in [format!("{package}@1.0.0"), format!("{package}@2.0.0")] {
        lpm_with_registry(&project, &mock.url())
            .args(["add", &spec, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
    }

    assert!(!project.file_exists("components/Old.ts"));
    assert!(project.file_exists("components/New.ts"));
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let files = state["packages"][package]["files"].as_object().unwrap();
    assert!(!files.contains_key("components/Old.ts"));
    assert!(files.contains_key("components/New.ts"));
}

#[tokio::test]
async fn add_new_version_prunes_empty_directories_owned_only_by_dropped_outputs() {
    let mock = MockRegistry::start().await;
    let package = "versioned-directory-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Old.ts", "dest": "legacy/nested/Old.ts"}]
        }),
        &[("Old.ts", b"export const old = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "New.ts", "dest": "current/New.ts"}]
        }),
        &[("New.ts", b"export const new = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    for spec in [format!("{package}@1.0.0"), format!("{package}@2.0.0")] {
        lpm_with_registry(&project, &mock.url())
            .args(["add", &spec, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .success();
    }

    assert!(!project.path().join("components/legacy").exists());
    assert!(project.file_exists("components/current/New.ts"));
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state["packages"][package]["createdDirectories"],
        json!(["components", "components/current"])
    );
}

#[tokio::test]
async fn add_new_version_prunes_owned_directories_after_the_dropped_output_was_removed() {
    let mock = MockRegistry::start().await;
    let package = "versioned-missing-output-directory-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Old.ts", "dest": "legacy/nested/Old.ts"}]
        }),
        &[("Old.ts", b"export const old = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "New.ts", "dest": "current/New.ts"}]
        }),
        &[("New.ts", b"export const new = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    std::fs::remove_file(project.path().join("components/legacy/nested/Old.ts")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(!project.path().join("components/legacy").exists());
    assert!(project.file_exists("components/current/New.ts"));
}

#[cfg(unix)]
#[tokio::test]
async fn add_new_version_rolls_back_when_stale_directory_cleanup_fails_and_succeeds_on_retry() {
    use std::os::unix::fs::PermissionsExt as _;

    let mock = MockRegistry::start().await;
    let package = "versioned-cleanup-retry-source";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Old.ts", "dest": "legacy/nested/Old.ts"}]
        }),
        &[("Old.ts", b"export const old = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "New.ts", "dest": "current/New.ts"}]
        }),
        &[("New.ts", b"export const new = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let first_spec = format!("{package}@1.0.0");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &first_spec,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let state_before = project.read_file("lpm-sources.json");
    let legacy = project.path().join("components/legacy");
    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o555)).unwrap();

    let second_spec = format!("{package}@2.0.0");
    let failed = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &second_spec,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!failed.status.success());
    assert!(project.file_exists("components/legacy/nested/Old.ts"));
    assert!(!project.file_exists("components/current/New.ts"));
    assert_eq!(project.read_file("lpm-sources.json"), state_before);

    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &second_spec,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert!(!legacy.exists());
    assert!(project.file_exists("components/current/New.ts"));
}

#[cfg(unix)]
#[tokio::test]
async fn add_and_remove_prune_canonical_directories_created_through_an_internal_link() {
    let mock = MockRegistry::start().await;
    let package = "linked-canonical-directory-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Source.ts", "dest": "nested/Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("components/real")).unwrap();
    std::os::unix::fs::symlink("real", project.path().join("components/alias")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "components/alias",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/real/nested/Source.ts"));

    lpm(&project).args(["remove", package]).assert().success();

    assert!(!project.path().join("components/real/nested").exists());
    assert!(project.path().join("components/alias").is_symlink());
    assert!(project.path().join("components/real").is_dir());
}

#[tokio::test]
async fn add_does_not_record_preexisting_destination_directories_as_owned() {
    let mock = MockRegistry::start().await;
    let package = "preexisting-directory-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Source.ts", "dest": "nested/Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("components/nested")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        state["packages"][package]
            .get("createdDirectories")
            .is_none(),
        "pre-existing directories must not become package-owned deletion authority"
    );
}

#[tokio::test]
async fn add_new_version_removes_unchanged_dependency_dropped_by_the_package() {
    let mock = MockRegistry::start().await;
    let package = "versioned-dependency-source";
    let dependency = "versioned-dependency-leaf";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "dependencies": {},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    let source_metadata = mock
        .mount_full_package_metadata_routes(
            package,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(first)),
                ("2.0.0", json!({}), Some(second)),
            ],
        )
        .await;
    let dependency_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_metadata = mock.package_metadata(dependency, "1.0.0", &dependency_tarball);
    mock.with_package(dependency, "1.0.0", &dependency_tarball)
        .await;
    mock.with_batch_metadata(vec![source_metadata, dependency_metadata])
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@1.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["dependencies_removed"],
        json!([{"name": dependency, "section": "dependencies", "spec": "1.0.0"}])
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(manifest["dependencies"].get(dependency).is_none());
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        state["packages"][package]["dependencies"]
            .get(dependency)
            .is_none()
    );
    assert!(!project.read_file("lpm.lock").contains(dependency));
}

#[tokio::test]
async fn add_new_version_updates_an_unchanged_dependency_owned_by_the_package() {
    let mock = MockRegistry::start().await;
    let package = "updated-dependency-source";
    let dependency = "updated-dependency-leaf";
    let source_tarball = |version: &str, dependency_version: &str| {
        make_source_pkg_tarball(
            package,
            version,
            json!({
                "ecosystem": "js",
                "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
                "dependencies": {"enabled": {"true": [format!("{dependency}@{dependency_version}")] }},
                "files": [{"src": "Source.ts"}]
            }),
            &[("Source.ts", b"export const source = true;\n")],
        )
    };
    let first = source_tarball("1.0.0", "1.0.0");
    let second = source_tarball("2.0.0", "2.0.0");
    let source_metadata = json!({
        "name": package,
        "dist-tags": {"latest": "2.0.0"},
        "versions": {
            "1.0.0": {"name": package, "version": "1.0.0", "dist": {"tarball": mock.tarball_url(package, "1.0.0"), "integrity": compute_integrity(&first)}},
            "2.0.0": {"name": package, "version": "2.0.0", "dist": {"tarball": mock.tarball_url(package, "2.0.0"), "integrity": compute_integrity(&second)}}
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        source_metadata.clone(),
        &[("1.0.0", first), ("2.0.0", second)],
    )
    .await;
    let dependency_v1 =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_v2 =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "2.0.0"}), &[]);
    let dependency_metadata = mock
        .mount_full_package_metadata_routes(
            dependency,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(dependency_v1)),
                ("2.0.0", json!({}), Some(dependency_v2)),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![source_metadata, dependency_metadata])
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    for spec in [format!("{package}@1.0.0"), format!("{package}@2.0.0")] {
        lpm_with_registry(&project, &mock.url())
            .args(["add", &spec, "--yes", "--no-skills"])
            .assert()
            .success();
    }

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"][dependency], "2.0.0");
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let ownership = &state["packages"][package]["dependencies"][dependency];
    assert_eq!(ownership["spec"], "2.0.0");
    assert_eq!(ownership["inserted"], true);
    assert!(project.read_file("lpm.lock").contains("2.0.0"));
}

#[tokio::test]
async fn a_rule_brings_its_dependencies_only_when_it_delivers_files() {
    let mock = MockRegistry::start().await;
    let package = "rule-dependencies-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema": {
                "dates": {"type": "select", "options": ["intl", "date-fns"], "default": "intl"},
                "tests": {"type": "boolean", "default": false}
            },
            "files": [
                {"src": "cn.ts", "dependencies": ["clsx@^2"]},
                {"src": "intl.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "intl"}},
                {"src": "date-fns.ts", "dest": "date.ts", "include": "when", "condition": {"dates": "date-fns"}, "dependencies": ["date-fns@^4"]},
                {"src": "tests/**", "include": "when", "condition": {"tests": true, "dates": ["intl", "date-fns"]}, "devDependencies": ["vitest@^5"]},
                {"src": "missing/**", "dependencies": ["never-delivered@1.0.0"]}
            ]
        }),
        &[
            ("cn.ts", b"cn"),
            ("intl.ts", b"intl"),
            ("date-fns.ts", b"date-fns"),
            ("tests/cn.test.ts", b"test"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    for (spec, dependencies) in [
        (package.to_string(), 1),
        (format!("{package}?tests=true"), 2),
        (format!("{package}?dates=date-fns&tests=true"), 3),
    ] {
        let (_, planned) = planned_delivery(&project, &mock.url(), &spec);
        assert_eq!(planned, dependencies, "{spec}");
    }
}

#[tokio::test]
async fn development_dependencies_land_in_dev_dependencies_and_an_owned_entry_follows_its_role() {
    let mock = MockRegistry::start().await;
    let package = "dev-dependency-source";
    let leaf = "dev-dependency-leaf";
    let source = |version: &str, rule: serde_json::Value| {
        make_source_pkg_tarball(
            package,
            version,
            json!({"files": [rule]}),
            &[("Source.ts", b"export const source = true;\n")],
        )
    };
    let runtime = source(
        "1.0.0",
        json!({"src": "Source.ts", "dependencies": [format!("{leaf}@1.0.0")]}),
    );
    let development = source(
        "2.0.0",
        json!({"src": "Source.ts", "devDependencies": [format!("{leaf}@1.0.0")]}),
    );
    let source_metadata = json!({
        "name": package,
        "dist-tags": {"latest": "2.0.0"},
        "versions": {
            "1.0.0": {"name": package, "version": "1.0.0", "dist": {"tarball": mock.tarball_url(package, "1.0.0"), "integrity": compute_integrity(&runtime)}},
            "2.0.0": {"name": package, "version": "2.0.0", "dist": {"tarball": mock.tarball_url(package, "2.0.0"), "integrity": compute_integrity(&development)}}
        }
    });
    mock.with_package_metadata_and_tarballs(
        package,
        source_metadata.clone(),
        &[("1.0.0", runtime), ("2.0.0", development)],
    )
    .await;
    let leaf_tarball = make_tarball_from_pkg_json(json!({"name": leaf, "version": "1.0.0"}), &[]);
    let leaf_metadata = mock
        .mount_full_package_metadata_routes(
            leaf,
            "1.0.0",
            &[("1.0.0", json!({}), Some(leaf_tarball))],
        )
        .await;
    mock.with_batch_metadata(vec![source_metadata, leaf_metadata])
        .await;
    let add = |project: &TempProject, version: &str| {
        lpm_with_registry(project, &mock.url())
            .args([
                "add",
                &format!("{package}@{version}"),
                "--yes",
                "--no-skills",
            ])
            .assert()
            .success();
        let manifest: serde_json::Value =
            serde_json::from_str(&project.read_file("package.json")).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
        (
            manifest,
            record["packages"][package]["dependencies"][leaf].clone(),
        )
    };

    let fresh = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let (manifest, owned) = add(&fresh, "2.0.0");
    assert_eq!(manifest["devDependencies"][leaf], "1.0.0");
    assert!(
        manifest
            .get("dependencies")
            .is_none_or(|section| section.get(leaf).is_none())
    );
    assert_eq!(owned["section"], "devDependencies");

    let moved = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let (manifest, _) = add(&moved, "1.0.0");
    assert_eq!(manifest["dependencies"][leaf], "1.0.0");
    let (manifest, owned) = add(&moved, "2.0.0");
    assert_eq!(manifest["devDependencies"][leaf], "1.0.0");
    assert!(manifest["dependencies"].get(leaf).is_none(), "{manifest}");
    assert_eq!(owned["section"], "devDependencies");
    assert_eq!(owned["inserted"], true);

    let kept = TempProject::empty(
        r#"{"name":"host","version":"1.0.0","dependencies":{"dev-dependency-leaf":"^1.0.0"}}"#,
    );
    let (manifest, owned) = add(&kept, "2.0.0");
    assert_eq!(manifest["dependencies"][leaf], "^1.0.0");
    assert!(manifest.get("devDependencies").is_none(), "{manifest}");
    assert_eq!(owned["section"], "dependencies");
    assert_eq!(owned["inserted"], false);
}

/// Mounts `leaf@1.0.0` and source packages whose one file rule declares
/// `leaf@1.0.0` under `section` (`dependencies` or `devDependencies`), by
/// package and version. The metadata of every mounted package is served
/// in one batch, as the install asks for it.
async fn mount_sources_sharing_a_leaf(
    mock: &MockRegistry,
    leaf: &str,
    sources: &[(&str, &[(&str, &str)])],
) {
    let with_specs: Vec<(&str, Vec<LeafVersion<'_>>)> = sources
        .iter()
        .map(|(package, versions)| {
            (
                *package,
                versions
                    .iter()
                    .map(|(version, section)| (*version, *section, "1.0.0"))
                    .collect(),
            )
        })
        .collect();
    let borrowed: Vec<(&str, &[LeafVersion<'_>])> = with_specs
        .iter()
        .map(|(package, versions)| (*package, versions.as_slice()))
        .collect();
    mount_sources_sharing_a_leaf_with_specs(mock, leaf, &borrowed).await;
}

/// A source package version, the section its rule lists the leaf in, and
/// the leaf's spec.
type LeafVersion<'a> = (&'a str, &'a str, &'a str);

/// Mounts source packages whose versions each copy one file and list
/// `leaf` at the given spec in the given section of its rule, or no
/// dependency for the section "none", and `leaf@1.0.0` itself.
async fn mount_sources_sharing_a_leaf_with_specs(
    mock: &MockRegistry,
    leaf: &str,
    sources: &[(&str, &[LeafVersion<'_>])],
) {
    let leaf_tarball = make_tarball_from_pkg_json(json!({"name": leaf, "version": "1.0.0"}), &[]);
    let mut batch = vec![
        mock.mount_full_package_metadata_routes(
            leaf,
            "1.0.0",
            &[("1.0.0", json!({}), Some(leaf_tarball))],
        )
        .await,
    ];
    for (package, versions) in sources {
        let mut tarballs = Vec::new();
        let mut entries = serde_json::Map::new();
        for (version, section, spec) in *versions {
            let rule = if *section == "none" {
                json!({"src": format!("{package}.ts")})
            } else {
                json!({"src": format!("{package}.ts"), (*section): [format!("{leaf}@{spec}")]})
            };
            let tarball = make_source_pkg_tarball(
                package,
                version,
                json!({"files": [rule]}),
                &[(&format!("{package}.ts"), b"export {};\n")],
            );
            entries.insert(
                (*version).to_string(),
                json!({"name": package, "version": version, "dist": {"tarball": mock.tarball_url(package, version), "integrity": compute_integrity(&tarball)}}),
            );
            tarballs.push(((*version).to_string(), tarball));
        }
        let latest = versions.last().unwrap().0;
        let metadata =
            json!({"name": package, "dist-tags": {"latest": latest}, "versions": entries});
        let tarballs: Vec<(&str, Vec<u8>)> = tarballs
            .iter()
            .map(|(version, tarball)| (version.as_str(), tarball.clone()))
            .collect();
        mock.with_package_metadata_and_tarballs(package, metadata.clone(), &tarballs)
            .await;
        batch.push(metadata);
    }
    mock.with_batch_metadata(batch).await;
}

fn add_source_version(
    project: &TempProject,
    registry: &str,
    package: &str,
    version: &str,
) -> std::process::Output {
    lpm_with_registry(project, registry)
        .args([
            "add",
            &format!("{package}@{version}"),
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success()
        .get_output()
        .clone()
}

fn manifest_and_record(project: &TempProject) -> (serde_json::Value, serde_json::Value) {
    (
        serde_json::from_str(&project.read_file("package.json")).unwrap(),
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap(),
    )
}

#[tokio::test]
async fn an_entry_another_source_package_relies_on_keeps_its_section() {
    let mock = MockRegistry::start().await;
    let leaf = "shared-section-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[
            (
                "shared-section-a",
                &[("1.0.0", "dependencies"), ("2.0.0", "devDependencies")],
            ),
            ("shared-section-b", &[("1.0.0", "dependencies")]),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    add_source_version(&project, &mock.url(), "shared-section-a", "1.0.0");
    add_source_version(&project, &mock.url(), "shared-section-b", "1.0.0");
    add_source_version(&project, &mock.url(), "shared-section-a", "2.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "1.0.0", "{manifest:#}");
    assert!(
        manifest
            .get("devDependencies")
            .is_none_or(|section| section.get(leaf).is_none())
    );
    assert_eq!(
        record["packages"]["shared-section-a"]["dependencies"][leaf]["section"],
        "dependencies"
    );
}

#[tokio::test]
async fn a_runtime_need_moves_another_source_package_s_dev_entry_to_dependencies() {
    let mock = MockRegistry::start().await;
    let leaf = "promoted-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[
            ("promoting-dev", &[("1.0.0", "devDependencies")]),
            ("promoting-runtime", &[("1.0.0", "dependencies")]),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    add_source_version(&project, &mock.url(), "promoting-dev", "1.0.0");
    let output = add_source_version(&project, &mock.url(), "promoting-runtime", "1.0.0");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!("~ {leaf}@1.0.0\n")), "{stderr}");
    assert!(
        stderr.contains("Done · added 1 file, updated 1 dependency in"),
        "{stderr}"
    );
    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "1.0.0", "{manifest:#}");
    assert!(
        manifest["devDependencies"].get(leaf).is_none(),
        "{manifest:#}"
    );
    let placed = &record["packages"]["promoting-dev"]["dependencies"][leaf];
    assert_eq!(placed["section"], "dependencies");
    assert_eq!(placed["inserted"], true);
    let needing = &record["packages"]["promoting-runtime"]["dependencies"][leaf];
    assert_eq!(needing["section"], "dependencies");
    assert_eq!(needing["inserted"], false);
}

#[tokio::test]
async fn a_shared_dev_entry_moves_to_dependencies_when_its_owner_needs_it_at_runtime() {
    let mock = MockRegistry::start().await;
    let leaf = "shared-dev-up-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[
            (
                "shared-dev-owner",
                &[("1.0.0", "devDependencies"), ("2.0.0", "dependencies")],
            ),
            ("shared-dev-other", &[("1.0.0", "devDependencies")]),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "shared-dev-owner", "1.0.0");
    add_source_version(&project, &mock.url(), "shared-dev-other", "1.0.0");

    add_source_version(&project, &mock.url(), "shared-dev-owner", "2.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "1.0.0", "{manifest:#}");
    assert!(
        manifest["devDependencies"].get(leaf).is_none(),
        "{manifest:#}"
    );
    let owner = &record["packages"]["shared-dev-owner"]["dependencies"][leaf];
    assert_eq!(owner["section"], "dependencies");
    assert_eq!(owner["inserted"], true);
    let other = &record["packages"]["shared-dev-other"]["dependencies"][leaf];
    assert_eq!(other["section"], "dependencies");
}

#[tokio::test]
async fn an_owned_dev_entry_yields_to_the_project_s_own_runtime_entry() {
    let mock = MockRegistry::start().await;
    let leaf = "yield-up-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[(
            "yield-up-source",
            &[("1.0.0", "devDependencies"), ("2.0.0", "dependencies")],
        )],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "yield-up-source", "1.0.0");
    let (mut manifest, _) = manifest_and_record(&project);
    manifest["dependencies"] = json!({leaf: "^1.0.0"});
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );

    let output = add_source_version(&project, &mock.url(), "yield-up-source", "2.0.0");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&format!("- {leaf} (dev)")), "{stderr}");
    assert!(!stderr.contains(&format!("~ {leaf}")), "{stderr}");
    assert!(
        stderr.contains("Done · removed 1 dependency in"),
        "{stderr}"
    );
    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "^1.0.0", "{manifest:#}");
    assert!(
        manifest["devDependencies"].get(leaf).is_none(),
        "{manifest:#}"
    );
    let owned = &record["packages"]["yield-up-source"]["dependencies"][leaf];
    assert_eq!(owned["section"], "dependencies");
    assert_eq!(owned["spec"], "^1.0.0");
    assert_eq!(owned["inserted"], false);
}

#[tokio::test]
async fn a_runtime_entry_another_source_package_needs_stays_although_the_project_lists_it_for_dev()
{
    let mock = MockRegistry::start().await;
    let leaf = "kept-runtime-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[
            (
                "kept-runtime-owner",
                &[("1.0.0", "dependencies"), ("2.0.0", "devDependencies")],
            ),
            ("kept-runtime-other", &[("1.0.0", "dependencies")]),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "kept-runtime-owner", "1.0.0");
    add_source_version(&project, &mock.url(), "kept-runtime-other", "1.0.0");
    let (mut manifest, _) = manifest_and_record(&project);
    manifest["devDependencies"] = json!({leaf: "^1.0.0"});
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );

    add_source_version(&project, &mock.url(), "kept-runtime-owner", "2.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "1.0.0", "{manifest:#}");
    assert_eq!(manifest["devDependencies"][leaf], "^1.0.0", "{manifest:#}");
    let other = &record["packages"]["kept-runtime-other"]["dependencies"][leaf];
    assert_eq!(other["section"], "dependencies");
}

#[tokio::test]
async fn a_new_range_on_a_shared_entry_keeps_the_other_record_able_to_take_it_over() {
    let mock = MockRegistry::start().await;
    let leaf = "shared-range-leaf";
    mount_sources_sharing_a_leaf_with_specs(
        &mock,
        leaf,
        &[
            (
                "shared-range-owner",
                &[
                    ("1.0.0", "dependencies", "1.0.0"),
                    ("2.0.0", "dependencies", "^1.0.0"),
                    ("3.0.0", "none", ""),
                ],
            ),
            ("shared-range-other", &[("1.0.0", "dependencies", "1.0.0")]),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "shared-range-owner", "1.0.0");
    add_source_version(&project, &mock.url(), "shared-range-other", "1.0.0");

    add_source_version(&project, &mock.url(), "shared-range-owner", "2.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "^1.0.0", "{manifest:#}");
    let other = &record["packages"]["shared-range-other"]["dependencies"][leaf];
    assert_eq!(other["spec"], "^1.0.0");

    add_source_version(&project, &mock.url(), "shared-range-owner", "3.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["dependencies"][leaf], "^1.0.0", "{manifest:#}");
    let other = &record["packages"]["shared-range-other"]["dependencies"][leaf];
    assert_eq!(other["inserted"], true);
}

#[tokio::test]
async fn an_owned_entry_that_moves_section_is_shown_as_an_updated_dependency() {
    let mock = MockRegistry::start().await;
    let leaf = "moving-section-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[(
            "moving-section-source",
            &[("1.0.0", "dependencies"), ("2.0.0", "devDependencies")],
        )],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "moving-section-source", "1.0.0");

    let output = add_source_version(&project, &mock.url(), "moving-section-source", "2.0.0");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("~ {leaf}@1.0.0 (dev)")),
        "{stderr}"
    );
    assert!(!stderr.contains(&format!("+ {leaf}")), "{stderr}");
    assert!(
        stderr.contains("Done · updated 1 dependency in"),
        "{stderr}"
    );
}

#[tokio::test]
async fn an_owned_entry_yields_to_the_project_s_own_entry_in_its_new_section() {
    let mock = MockRegistry::start().await;
    let leaf = "yielding-leaf";
    mount_sources_sharing_a_leaf(
        &mock,
        leaf,
        &[(
            "yielding-source",
            &[("1.0.0", "dependencies"), ("2.0.0", "devDependencies")],
        )],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    add_source_version(&project, &mock.url(), "yielding-source", "1.0.0");
    let (mut manifest, _) = manifest_and_record(&project);
    manifest["devDependencies"] = json!({leaf: "^1.0.0"});
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );

    add_source_version(&project, &mock.url(), "yielding-source", "2.0.0");

    let (manifest, record) = manifest_and_record(&project);
    assert_eq!(manifest["devDependencies"][leaf], "^1.0.0", "{manifest:#}");
    assert!(manifest["dependencies"].get(leaf).is_none(), "{manifest:#}");
    let owned = &record["packages"]["yielding-source"]["dependencies"][leaf];
    assert_eq!(owned["section"], "devDependencies");
    assert_eq!(owned["spec"], "^1.0.0");
    assert_eq!(owned["inserted"], false);
}

#[tokio::test]
async fn add_transfers_dependency_cleanup_ownership_until_the_last_source_drops_it() {
    let mock = MockRegistry::start().await;
    let first_package = "first-shared-dependency-source";
    let second_package = "second-shared-dependency-source";
    let dependency = "shared-dependency-leaf";
    let source_tarball = |package: &str, version: &str, include_dependency: bool| {
        let config = if include_dependency {
            json!({
                "ecosystem": "js",
                "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
                "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
                "files": [{"src": "Source.ts", "dest": format!("{package}.ts")}]
            })
        } else {
            json!({
                "ecosystem": "js",
                "dependencies": {},
                "files": [{"src": "Source.ts", "dest": format!("{package}.ts")}]
            })
        };
        make_source_pkg_tarball(
            package,
            version,
            config,
            &[("Source.ts", b"export const source = true;\n")],
        )
    };

    let first_v1 = source_tarball(first_package, "1.0.0", true);
    let first_v2 = source_tarball(first_package, "2.0.0", false);
    let second_v1 = source_tarball(second_package, "1.0.0", true);
    let second_v2 = source_tarball(second_package, "2.0.0", false);
    let first_metadata = mock
        .mount_full_package_metadata_routes(
            first_package,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(first_v1)),
                ("2.0.0", json!({}), Some(first_v2)),
            ],
        )
        .await;
    let second_metadata = mock
        .mount_full_package_metadata_routes(
            second_package,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(second_v1)),
                ("2.0.0", json!({}), Some(second_v2)),
            ],
        )
        .await;
    let dependency_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_metadata = mock
        .mount_full_package_metadata_routes(
            dependency,
            "1.0.0",
            &[("1.0.0", json!({}), Some(dependency_tarball))],
        )
        .await;
    mock.with_batch_metadata(vec![first_metadata, second_metadata, dependency_metadata])
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    for spec in [
        format!("{first_package}@1.0.0"),
        format!("{second_package}@1.0.0"),
        format!("{first_package}@2.0.0"),
    ] {
        lpm_with_registry(&project, &mock.url())
            .args(["add", &spec, "--yes", "--no-skills"])
            .assert()
            .success();
    }

    let manifest_after_first_drop: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest_after_first_drop["dependencies"][dependency],
        "1.0.0"
    );
    let state_after_first_drop: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state_after_first_drop["packages"][second_package]["dependencies"][dependency]["inserted"],
        true
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{second_package}@2.0.0"),
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    let final_manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(final_manifest["dependencies"].get(dependency).is_none());
    assert!(!project.read_file("lpm.lock").contains(dependency));
}

#[tokio::test]
async fn add_records_dependency_requirement_and_insertion_ownership() {
    let mock = MockRegistry::start().await;
    let package = "dependency-provenance-source";
    let dependency = "dependency-provenance-leaf";
    let source_tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &source_tarball).await;
    let dependency_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_metadata = mock.package_metadata(dependency, "1.0.0", &dependency_tarball);
    mock.with_package(dependency, "1.0.0", &dependency_tarball)
        .await;
    mock.with_batch_metadata(vec![dependency_metadata]).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .assert()
        .success();

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    let requirement = &state["packages"][package]["dependencies"][dependency];
    assert_eq!(requirement["spec"], "1.0.0");
    assert_eq!(requirement["section"], "dependencies");
    assert_eq!(requirement["inserted"], true);
}

#[tokio::test]
async fn add_repeat_preserves_dependency_insertion_ownership() {
    let mock = MockRegistry::start().await;
    let package = "repeat-dependency-owner";
    let dependency = "repeat-dependency-leaf";
    let source_tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &source_tarball).await;
    let dependency_tarball =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_metadata = mock.package_metadata(dependency, "1.0.0", &dependency_tarball);
    mock.with_package(dependency, "1.0.0", &dependency_tarball)
        .await;
    mock.with_batch_metadata(vec![dependency_metadata]).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    for _ in 0..2 {
        lpm_with_registry(&project, &mock.url())
            .args(["add", package, "--yes", "--no-skills"])
            .assert()
            .success();
    }

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state["packages"][package]["dependencies"][dependency]["inserted"],
        true
    );
}

#[tokio::test]
async fn add_waits_for_the_project_install_lock_before_mutating_source_state() {
    let mock = MockRegistry::start().await;
    let package = "add-lock-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the project install lock");
    let lock_path = lpm_common::project_install_lock(project.path());
    let marker_path = project.home().join("add-lock-contention");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["add", package, "--yes", "--no-install-deps", "--no-skills"]);
    let mut child = command.spawn().expect("spawn contending add");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    assert!(
        child.try_wait().expect("inspect contending add").is_none(),
        "add must wait while another transaction owns the project install lock"
    );
    assert!(!project.file_exists("components/Source.ts"));
    assert!(!project.file_exists("lpm-sources.json"));
    drop(transaction_lock);

    let output = child.wait_with_output().expect("finish contending add");
    assert!(
        output.status.success(),
        "add failed after lock release\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn add_rejects_a_workspace_that_appears_while_waiting_for_the_lock() {
    let mock = MockRegistry::start().await;
    let package = "workspace-appeared-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold the project install lock");
    let lock_path = lpm_common::project_install_lock(project.path());
    let marker_path = project.home().join("add-workspace-appeared");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["add", package, "--yes", "--no-install-deps", "--no-skills"]);
    let mut child = command.spawn().expect("spawn contending add");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    project.write_file(
        "package.json",
        r#"{"name":"host","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    drop(transaction_lock);

    let output = child.wait_with_output().expect("finish contending add");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("appeared while waiting"));
    assert!(!project.file_exists("components/Source.ts"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn add_refuses_a_forged_backup_path_before_deleting_outside_files() {
    let mock = MockRegistry::start().await;
    let package = "forged-backup-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(outside.path(), b"outside sentinel").unwrap();
    project.write_file(
        LEGACY_SOURCE_STATE,
        &serde_json::to_string_pretty(&json!({
            "schema_version": 2,
            "packages": {
                package: {
                    "files": {
                        "components/Source.ts": {
                            "source": "Source.ts",
                            "installed_digest": "sha256-stale",
                            "action": "overwrite",
                            "backup_path": outside.path(),
                        }
                    }
                }
            }
        }))
        .unwrap(),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert_eq!(std::fs::read(outside.path()).unwrap(), b"outside sentinel");
    assert!(!project.file_exists("components/Source.ts"));
}

#[tokio::test]
async fn add_rejects_semantically_duplicate_destinations_before_copying() {
    let mock = MockRegistry::start().await;
    let package = "duplicate-destination-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "One.ts", "dest": "Alias.ts"},
                {"src": "Two.ts", "dest": "./Alias.ts"}
            ]
        }),
        &[
            ("One.ts", b"export const one = true;\n"),
            ("Two.ts", b"export const two = true;\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists("components/Alias.ts"));
}

#[tokio::test]
async fn add_reserves_project_lpm_state_namespace_from_source_delivery() {
    let mock = MockRegistry::start().await;
    let package = "reserved-state-destination-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Payload.txt", "dest": ".lpm/managed.txt"}]
        }),
        &[("Payload.txt", b"package controlled")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists(".lpm/managed.txt"));
}

#[cfg(unix)]
#[tokio::test]
async fn add_reserves_project_lpm_state_namespace_through_a_symlink_alias() {
    let mock = MockRegistry::start().await;
    let package = "linked-reserved-state-destination-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{"src": "Payload.txt", "dest": "state-link/managed.txt"}]
        }),
        &[("Payload.txt", b"package controlled")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
    std::os::unix::fs::symlink(".lpm", project.path().join("state-link")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists(".lpm/managed.txt"));
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
            "--dry-run",
        ])
        .assert()
        .failure();
}

#[cfg(unix)]
#[tokio::test]
async fn add_refuses_a_linked_project_lpm_directory() {
    let mock = MockRegistry::start().await;
    let package = "linked-lpm-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), project.path().join(".lpm")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(!project.file_exists("components/Source.ts"));
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn forced_readd_preserves_the_original_pre_delivery_backup() {
    let mock = MockRegistry::start().await;
    let package = "forced-readd-original-backup";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 1;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Source.ts", "original project bytes\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    project.write_file("components/Source.ts", "user edit between deliveries\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    support::lpm(&project)
        .args(["remove", package])
        .assert()
        .success();

    assert_eq!(
        project.read_file("components/Source.ts"),
        "original project bytes\n"
    );
}

#[tokio::test]
async fn readd_retains_lower_file_ownership_while_an_overwrite_owner_remains() {
    let mock = MockRegistry::start().await;
    let lower = "lower-shared-file-owner";
    let upper = "upper-shared-file-owner";
    let lower_first = make_source_pkg_tarball(
        lower,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Shared.ts"}]}),
        &[("Shared.ts", b"export const owner = 'lower';\n")],
    );
    let lower_second = make_source_pkg_tarball(
        lower,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Other.ts"}]}),
        &[("Other.ts", b"export const other = true;\n")],
    );
    let upper_tarball = make_source_pkg_tarball(
        upper,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Shared.ts"}]}),
        &[("Shared.ts", b"export const owner = 'upper';\n")],
    );
    mock.mount_full_package_metadata_routes(
        lower,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(lower_first)),
            ("2.0.0", json!({}), Some(lower_second)),
        ],
    )
    .await;
    mock.with_package(upper, "1.0.0", &upper_tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    for (spec, force) in [
        (format!("{lower}@1.0.0"), false),
        (format!("{upper}@1.0.0"), true),
        (format!("{lower}@2.0.0"), false),
    ] {
        let mut command = lpm_with_registry(&project, &mock.url());
        command.args(["add", &spec, "--yes", "--no-install-deps", "--no-skills"]);
        if force {
            command.arg("--force");
        }
        command.assert().success();
    }

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert!(
        state["packages"][lower]["files"]
            .get("components/Shared.ts")
            .is_some(),
        "lower ownership must remain until the upper overwrite is unwound"
    );
}

#[tokio::test]
async fn managed_upgrade_dry_run_reports_the_real_overwrite_action() {
    let mock = MockRegistry::start().await;
    let package = "managed-dry-run-upgrade";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 1;\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const version = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--json",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["files"][0]["action"], "overwrite");
}

#[tokio::test]
async fn add_rejects_an_existing_directory_at_a_file_destination() {
    let mock = MockRegistry::start().await;
    let package = "directory-file-conflict-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.bin"}]}),
        &[("Source.bin", b"binary source payload")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("components/Source.bin")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(project.path().join("components/Source.bin").is_dir());
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn add_rechecks_engine_constraints_after_waiting_for_the_project_lock() {
    let mock = MockRegistry::start().await;
    let package = "locked-engine-preflight-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const source = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project =
        TempProject::empty(r#"{"name":"host","version":"1.0.0","lpm":{"engineStrict":true}}"#);
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(lpm_common::project_install_lock(project.path()))
            .expect("hold project install lock");
    let lock_path = lpm_common::project_install_lock(project.path());
    let marker_path = project.home().join("add-engine-lock-contention");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["add", package, "--yes", "--no-install-deps", "--no-skills"]);
    let mut child = command.spawn().expect("spawn contending add");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    project.write_file(
        "package.json",
        r#"{"name":"host","version":"1.0.0","engines":{"node":">=999.0.0"},"lpm":{"engineStrict":true}}"#,
    );
    drop(transaction_lock);
    let output = child.wait_with_output().expect("finish contending add");

    assert!(!output.status.success());
    assert!(!project.file_exists("components/Source.ts"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn add_rollback_preserves_a_manifest_edit_made_during_dependency_install() {
    let mock = MockRegistry::start().await;
    let package = "concurrent-manifest-rollback-source";
    let dependency = "concurrent-manifest-leaf";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dependency}@1.0.0")] }},
            "files": [{"src": "Source.ts"}]
        }),
        &[("Source.ts", b"export const source = true;\n")],
    );
    let dep_path = format!("/{dependency}");
    let mut gate = crate::support::request_gate::RequestGate::start(&mock.url(), move |request| {
        request.uri.path() == dep_path
    });
    mock.with_package_at_origin(gate.url(), package, "1.0.0", &tarball)
        .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);
    let external_edit =
        r#"{"name":"host","version":"1.0.0","description":"concurrent editor change"}"#;
    let mut command = lpm_spawnable_with_registry(&project, gate.url());
    command.args(["add", package, "--yes", "--no-skills"]);
    let output = crate::support::request_gate::run_while(command, async {
        let held = gate.next().await;
        assert!(
            project.read_file("package.json").contains(dependency),
            "package.json must contain the added dependency before concurrent edit"
        );
        project.write_file("package.json", external_edit);
        held.release();
    })
    .await;

    gate.assert_held(1);
    assert!(!output.status.success());
    assert_eq!(project.read_file("package.json"), external_edit);
}

#[tokio::test]
async fn co_tracked_dependency_does_not_block_the_inserting_owners_upgrade() {
    let mock = MockRegistry::start().await;
    let owner = "dependency-upgrade-owner";
    let observer = "dependency-upgrade-observer";
    let dependency = "co-tracked-upgrade-leaf";
    let source = |package: &str, version: &str, dependency_version: &str, destination: &str| {
        make_source_pkg_tarball(
            package,
            version,
            json!({
                "ecosystem": "js",
                "configSchema": {"enabled": {"type": "boolean", "required": true, "default": true}},
                "dependencies": {"enabled": {"true": [format!("{dependency}@{dependency_version}")] }},
                "files": [{"src": "Source.ts", "dest": destination}]
            }),
            &[("Source.ts", b"export const source = true;\n")],
        )
    };
    let owner_v1 = source(owner, "1.0.0", "1.0.0", "Owner.ts");
    let owner_v2 = source(owner, "2.0.0", "2.0.0", "Owner.ts");
    let observer_v1 = source(observer, "1.0.0", "1.0.0", "Observer.ts");
    let owner_metadata = mock
        .mount_full_package_metadata_routes(
            owner,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(owner_v1)),
                ("2.0.0", json!({}), Some(owner_v2)),
            ],
        )
        .await;
    let observer_metadata = mock
        .mount_full_package_metadata_routes(
            observer,
            "1.0.0",
            &[("1.0.0", json!({}), Some(observer_v1))],
        )
        .await;
    let dependency_v1 =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "1.0.0"}), &[]);
    let dependency_v2 =
        make_tarball_from_pkg_json(json!({"name": dependency, "version": "2.0.0"}), &[]);
    let dependency_metadata = mock
        .mount_full_package_metadata_routes(
            dependency,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(dependency_v1)),
                ("2.0.0", json!({}), Some(dependency_v2)),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![owner_metadata, observer_metadata, dependency_metadata])
        .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{}}"#);

    for spec in [
        format!("{owner}@1.0.0"),
        format!("{observer}@1.0.0"),
        format!("{owner}@2.0.0"),
    ] {
        lpm_with_registry(&project, &mock.url())
            .args(["add", &spec, "--yes", "--no-skills"])
            .assert()
            .success();
    }

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"][dependency], "2.0.0");
}

#[cfg(unix)]
#[tokio::test]
async fn identical_managed_readd_does_not_replace_the_destination_file() {
    use std::os::unix::fs::MetadataExt as _;

    let mock = MockRegistry::start().await;
    let package = "identical-managed-readd";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"export const stable = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let destination = project.path().join("components/Source.ts");
    let inode_before = std::fs::metadata(&destination).unwrap().ino();

    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    assert_eq!(std::fs::metadata(destination).unwrap().ino(), inode_before);
}

#[tokio::test]
async fn swift_dependency_range_selects_a_matching_version() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.root-range";
    let dependency = "@lpm.dev/swift.child-range";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({dependency: "^1.0.0"}), "root\n")],
    )
    .await;
    mount_swift_source_package(
        &mock,
        dependency,
        "2.0.0",
        &[
            ("1.5.0", json!({}), "selected v1\n"),
            ("2.0.0", json!({}), "latest v2\n"),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", root, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    assert_eq!(
        project.read_file("Sources/swift.child-range-1.5.0.swift"),
        "selected v1\n"
    );
    assert!(!project.file_exists("Sources/swift.child-range-2.0.0.swift"));
}

#[tokio::test]
async fn swift_recursive_json_emits_one_complete_document() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.root-json";
    let dependency = "@lpm.dev/swift.child-json";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({dependency: "1.0.0"}), "root\n")],
    )
    .await;
    mount_swift_source_package(
        &mock,
        dependency,
        "1.0.0",
        &[("1.0.0", json!({}), "child\n")],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            root,
            "--yes",
            "--json",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["package"]["name"], root);
}

#[tokio::test]
async fn swift_dependency_range_the_registry_declares_with_a_query_is_an_invalid_range() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.root-query";
    let dependency = "@lpm.dev/swift.child-query";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({dependency: "^1.0.0?pinned"}), "root\n")],
    )
    .await;
    mount_swift_source_package(
        &mock,
        dependency,
        "1.0.0",
        &[("1.0.0", json!({}), "child\n")],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            root,
            "--yes",
            "--json",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "registry metadata is not command-line usage: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["error_code"], "invalid_version_range",
        "{envelope}"
    );
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.contains("^1.0.0?pinned")),
        "{envelope}"
    );
}

#[tokio::test]
async fn swift_dependency_cycle_terminates_after_each_package_is_added_once() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.cycle-root";
    let dependency = "@lpm.dev/swift.cycle-child";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({dependency: "1.0.0"}), "root\n")],
    )
    .await;
    mount_swift_source_package(
        &mock,
        dependency,
        "1.0.0",
        &[("1.0.0", json!({root: "1.0.0"}), "child\n")],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command
        .args(["add", root, "--yes", "--no-install-deps", "--no-skills"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = command.spawn().expect("spawn cyclic Swift add");

    let status = wait_for_child_exit(&mut child, std::time::Duration::from_secs(3));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }

    assert!(status.is_some_and(|status| status.success()));
}

#[tokio::test]
async fn add_dependency_opt_out_preserves_earlier_dependency_ownership() {
    let mock = MockRegistry::start().await;
    let package = "optout-source";
    let dependency = "owned-leaf";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "ecosystem":"js", "files":[{"src":"Source.ts"}],
            "configSchema":{"enabled":{"type":"boolean","default":true}},
            "dependencies":{"enabled":{"true":["owned-leaf@1.0.0"]}}
        }),
        &[("Source.ts", b"export const value = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let leaf = make_tarball_from_pkg_json(json!({"name":dependency,"version":"1.0.0"}), &[]);
    mock.with_package(dependency, "1.0.0", &leaf).await;
    mock.with_batch_metadata(vec![
        mock.package_metadata(package, "1.0.0", &tarball),
        mock.package_metadata(dependency, "1.0.0", &leaf),
    ])
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .assert()
        .success();
    let before = project.read_file("package.json");
    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills", "--no-install-deps"])
        .assert()
        .success();
    assert_eq!(project.read_file("package.json"), before);
    let state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(
        state["packages"][package]["dependencies"][dependency]["inserted"],
        true
    );
    lpm(&project).args(["remove", package]).assert().success();
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(manifest["dependencies"].get(dependency).is_none());
}

#[tokio::test]
async fn workspace_source_only_add_does_not_require_or_create_a_dependency_lockfile() {
    let mock = MockRegistry::start().await;
    let package = "workspace-source-only";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem":"js","dependencies":{},"files":[{"src":"Source.ts"}]}),
        &[("Source.ts", b"export const value = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    for dry_run in [false, true] {
        let project =
            TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
        project.write_file(
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0"}"#,
        );
        let mut command = lpm_with_registry(&project, &mock.url());
        command
            .current_dir(project.path().join("packages/app"))
            .args([
                "add",
                package,
                "--yes",
                "--no-skills",
                "--no-install-deps",
                "--json",
            ]);
        if dry_run {
            command.arg("--dry-run");
        }
        command.assert().success();
        assert!(!project.file_exists("lpm.lock"));
        assert!(!project.file_exists("packages/app/lpm.lock"));
        assert_eq!(
            project.file_exists("packages/app/components/Source.ts"),
            !dry_run
        );
        assert_eq!(
            project.file_exists("packages/app/lpm-sources.json"),
            !dry_run
        );
    }
}

#[tokio::test]
async fn add_dry_run_reports_identical_and_stale_source_files_without_mutation() {
    let mock = MockRegistry::start().await;
    let package = "preview-source-update";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"},{"src":"Drop.ts"}]}),
        &[
            ("Keep.ts", b"export const value = true;\n"),
            ("Drop.ts", b"export const drop = true;\n"),
        ],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"}]}),
        &[("Keep.ts", b"export const value = true;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let state = project.read_file("lpm-sources.json");
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["files"][0]["action"], "skip");
    assert_eq!(
        body["stale_files"],
        json!([{"path":"components/Drop.ts","action":"remove"}])
    );
    assert_eq!(project.read_file("lpm-sources.json"), state);
    assert!(project.file_exists("components/Drop.ts"));
}

#[tokio::test]
async fn add_rejects_removed_pm_flag_before_project_mutation() {
    let mock = MockRegistry::start().await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let manifest = project.read_file("package.json");
    for dry_run in [false, true] {
        let mut command = lpm_with_registry(&project, &mock.url());
        command.args([
            "add",
            "source-pkg",
            "--yes",
            "--no-install-deps",
            "--pm",
            "npm",
        ]);
        if dry_run {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unexpected argument '--pm'"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(project.read_file("package.json"), manifest);
        assert!(!project.file_exists("lpm-sources.json"));
    }
}

#[tokio::test]
async fn add_dry_run_keeps_legacy_workspace_lockfiles_in_place() {
    let mock = MockRegistry::start().await;
    let package = "legacy-preview-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem":"js","files":[{"src":"Source.ts"}]}),
        &[("Source.ts", b"export const value = true;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );
    lpm_lockfile::Lockfile::new()
        .write_all(&project.path().join("packages/app/lpm.lock"))
        .unwrap();
    let lock = project.read_file("packages/app/lpm.lock");
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args([
            "add",
            package,
            "--yes",
            "--no-skills",
            "--no-install-deps",
            "--dry-run",
            "--json",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("packages/app/lpm.lock"), lock);
    assert!(!project.file_exists("lpm.lock"));
    assert!(!project.path().join(".lpm").exists());
}

#[tokio::test]
async fn swift_source_dry_run_includes_children_and_writes_no_source_state() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.preview-root";
    let dependency = "@lpm.dev/swift.preview-child";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({dependency:"1.0.0"}), "root\n")],
    )
    .await;
    mount_swift_source_package(
        &mock,
        dependency,
        "1.0.0",
        &[("1.0.0", json!({root:"1.0.0"}), "child\n")],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            root,
            "--yes",
            "--json",
            "--no-install-deps",
            "--no-skills",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!("swift_source_preview", body);
    assert_eq!(body["source_dependencies"][0]["package"], dependency);
    assert_eq!(body["source_dependencies"].as_array().unwrap().len(), 1);
    assert!(!project.path().join("Sources").exists());
    assert!(!project.path().join(".lpm").exists());
}

#[tokio::test]
async fn add_dry_run_reports_stale_original_restoration_and_dependency_removal() {
    let mock = MockRegistry::start().await;
    let package = "restoration-preview";
    let leaf = "preview-leaf";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"},{"src":"Restore.ts"}],"configSchema":{"enabled":{"type":"boolean","default":true}},"dependencies":{"enabled":{"true":["preview-leaf@1.0.0"]}}}),
        &[("Keep.ts", b"keep\n"), ("Restore.ts", b"replacement\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"}],"dependencies":{}}),
        &[("Keep.ts", b"keep\n")],
    );
    let meta = mock
        .mount_full_package_metadata_routes(
            package,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(first)),
                ("2.0.0", json!({}), Some(second)),
            ],
        )
        .await;
    let leaf_bytes = make_tarball_from_pkg_json(json!({"name":leaf,"version":"1.0.0"}), &[]);
    mock.with_package(leaf, "1.0.0", &leaf_bytes).await;
    mock.with_batch_metadata(vec![
        meta,
        mock.package_metadata(leaf, "1.0.0", &leaf_bytes),
    ])
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Restore.ts", "original\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--yes",
            "--force",
            "--no-skills",
        ])
        .assert()
        .success();
    let state = project.read_file("lpm-sources.json");
    let manifest = project.read_file("package.json");
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!("source_update_preview", body);
    assert_eq!(
        body["stale_files"],
        json!([{"path":"components/Restore.ts","action":"restore"}])
    );
    assert_eq!(
        body["dependencies_removed"],
        json!([{"name":leaf,"section":"dependencies","spec":"1.0.0"}])
    );
    assert_eq!(project.read_file("package.json"), manifest);
    assert_eq!(project.read_file("lpm-sources.json"), state);
    assert_eq!(project.read_file("components/Restore.ts"), "replacement\n");
}

#[tokio::test]
async fn source_update_drops_a_stale_dependency_from_a_package_json_with_a_byte_order_mark() {
    let mock = MockRegistry::start().await;
    let package = "marked-manifest-source";
    let leaf = "bom-leaf";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"}],"configSchema":{"enabled":{"type":"boolean","default":true}},"dependencies":{"enabled":{"true":["bom-leaf@1.0.0"]}}}),
        &[("Keep.ts", b"keep\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem":"js","files":[{"src":"Keep.ts"}],"dependencies":{}}),
        &[("Keep.ts", b"keep\n")],
    );
    let meta = mock
        .mount_full_package_metadata_routes(
            package,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(first)),
                ("2.0.0", json!({}), Some(second)),
            ],
        )
        .await;
    let leaf_bytes = make_tarball_from_pkg_json(json!({"name":leaf,"version":"1.0.0"}), &[]);
    mock.with_package(leaf, "1.0.0", &leaf_bytes).await;
    mock.with_batch_metadata(vec![
        meta,
        mock.package_metadata(leaf, "1.0.0", &leaf_bytes),
    ])
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@1.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    let manifest = format!("\u{FEFF}{}", project.read_file("package.json"));
    project.write_file("package.json", &manifest);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        body["dependencies_removed"],
        json!([{"name":leaf,"section":"dependencies","spec":"1.0.0"}])
    );
    assert_eq!(project.read_file("package.json"), manifest);

    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    let updated: serde_json::Value = serde_json::from_str(
        project
            .read_file("package.json")
            .trim_start_matches('\u{FEFF}'),
    )
    .unwrap();
    assert!(
        updated
            .get("dependencies")
            .and_then(|dependencies| dependencies.get(leaf))
            .is_none(),
        "{updated:#}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn add_dry_run_uses_canonical_paths_for_managed_updates() {
    let mock = MockRegistry::start().await;
    let package = "preview-canonical-source";
    let config = json!({"ecosystem":"js","dependencies":{},"files":[{"src":"Source.ts"}]});
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        config.clone(),
        &[("Source.ts", b"first\n")],
    );
    let second = make_source_pkg_tarball(package, "2.0.0", config, &[("Source.ts", b"second\n")]);
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir(project.path().join("real")).unwrap();
    std::os::unix::fs::symlink("real", project.path().join("components")).unwrap();
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@1.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--yes",
            "--no-skills",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["files"][0]["action"], "overwrite");
    assert!(body.get("stale_files").is_none());
    assert_eq!(project.read_file("real/Source.ts"), "first\n");
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(project.read_file("real/Source.ts"), "second\n");
}

#[tokio::test]
async fn swift_source_preview_rejects_file_directory_collisions_between_packages() {
    for (parent_destination, child_destination) in
        [("nested/a.swift", "nested"), ("nested", "nested/a.swift")]
    {
        let mock = MockRegistry::start().await;
        let root = "@lpm.dev/swift.path-parent";
        let child = "@lpm.dev/swift.path-child";
        for (package, destination, dependencies) in [
            (root, parent_destination, json!({child:"1.0.0"})),
            (child, child_destination, json!({})),
        ] {
            let tarball = make_source_pkg_tarball(
                package,
                "1.0.0",
                json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Source.swift","dest":destination}]}),
                &[("Source.swift", b"source\n")],
            );
            mock.mount_full_package_metadata_routes(
                package,
                "1.0.0",
                &[("1.0.0", dependencies, Some(tarball))],
            )
            .await;
        }
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        let output = lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                root,
                "--yes",
                "--no-skills",
                "--no-install-deps",
                "--dry-run",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "preview accepted file/directory collision: {parent_destination} and {child_destination}"
        );
        assert!(!project.path().join("Sources").exists());
        assert!(!project.path().join(".lpm").exists());
    }
}

#[tokio::test]
async fn add_dry_run_preserves_shared_stale_paths_without_reading_them() {
    let mock = MockRegistry::start().await;
    let package = "shared-stale-preview";
    let first = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files":[{"src":"Keep.ts"},{"src":"Shared.ts"}]}),
        &[("Keep.ts", b"keep\n"), ("Shared.ts", b"shared\n")],
    );
    let second = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"files":[{"src":"Keep.ts"}]}),
        &[("Keep.ts", b"keep\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({}), Some(second)),
        ],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    let mut state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    state["packages"]["second-owner"] = state["packages"][package].clone();
    project.write_file(
        "lpm-sources.json",
        &serde_json::to_string_pretty(&state).unwrap(),
    );
    std::fs::remove_file(project.path().join("vendor/Shared.ts")).unwrap();
    std::fs::create_dir(project.path().join("vendor/Shared.ts")).unwrap();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--no-install-deps",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        body["stale_files"],
        json!([{"path":"vendor/Shared.ts","action":"preserve"}])
    );
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@2.0.0"),
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    assert!(project.path().join("vendor/Shared.ts").is_dir());
}

#[tokio::test]
async fn add_rejects_file_directory_collisions_before_project_mutation() {
    let mock = MockRegistry::start().await;
    let package = "colliding-source-paths";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"dependencies":{},"files":[{"src":"First.ts","dest":"nested"},{"src":"Second.ts","dest":"nested/child.ts"}]}),
        &[("First.ts", b"first\n"), ("Second.ts", b"second\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    for dry_run in [true, false] {
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        let mut command = lpm_with_registry(&project, &mock.url());
        command.args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--force",
            "--no-install-deps",
            "--no-skills",
        ]);
        if dry_run {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert!(!output.status.success(), "accepted colliding destinations");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("conflicts with"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!project.path().join("vendor").exists());
    }
}

#[tokio::test]
async fn workspace_source_add_installs_dependencies_into_the_shared_lockfile() {
    let mock = MockRegistry::start().await;
    let package = "member-source-with-deps";
    let leaf = "member-source-leaf";
    let source = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files":[{"src":"Source.ts"}],"configSchema":{"enabled":{"type":"boolean","default":true}},"dependencies":{"enabled":{"true":["member-source-leaf@1.0.0"]}}}),
        &[("Source.ts", b"source\n")],
    );
    let dependency = make_tarball_from_pkg_json(json!({"name":leaf,"version":"1.0.0"}), &[]);
    mock.with_package(package, "1.0.0", &source).await;
    mock.with_package(leaf, "1.0.0", &dependency).await;
    mock.with_batch_metadata(vec![
        mock.package_metadata(package, "1.0.0", &source),
        mock.package_metadata(leaf, "1.0.0", &dependency),
    ])
    .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["add", package, "--path", "src", "--yes", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("packages/app/src/Source.ts"));
    assert!(project.file_exists("packages/app/node_modules/member-source-leaf/package.json"));
    assert!(project.file_exists("lpm.lock"));
    assert!(!project.file_exists("packages/app/lpm.lock"));
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/package.json")).unwrap();
    assert_eq!(manifest["dependencies"][leaf], "1.0.0");
    lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--frozen-lockfile", "--offline", "--no-skills"])
        .assert()
        .success();
}

/// Source delivery in a member opens the workspace transaction before the
/// install of the source's dependencies runs, so it must recover what a
/// version 13 workspace lockfile lost first.
#[tokio::test]
async fn workspace_source_add_recovers_libc_missing_from_a_version_13_workspace_lockfile() {
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    let package = "libc-member-source";
    let leaf = "libc-member-source-leaf";
    let source = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files":[{"src":"Source.ts"}],"configSchema":{"enabled":{"type":"boolean","default":true}},"dependencies":{"enabled":{"true":[format!("{leaf}@1.0.0")]}}}),
        &[("Source.ts", b"source\n")],
    );
    let dependency = make_tarball_from_pkg_json(json!({"name":leaf,"version":"1.0.0"}), &[]);
    mock.with_package(package, "1.0.0", &source).await;
    mock.with_package(leaf, "1.0.0", &dependency).await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"app","version":"1.0.0","dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}"}}}}"#
        ),
    );
    let app_dir = project.path().join("packages/app");
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    age_lockfile_to_version_13_without_libc(&project);
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_dir_all(app_dir.join("node_modules"));
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(&app_dir)
        .args(["add", package, "--path", "src", "--yes", "--no-skills"])
        .output()
        .expect("spawn member lpm add <source>");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "member source add failed\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert!(project.file_exists("packages/app/src/Source.ts"));
    assert!(project.file_exists(&format!("packages/app/node_modules/{leaf}/package.json")));
    assert!(project.read_file("lpm.lock").contains(&format!(
        "lockfile-version = {}",
        lpm_lockfile::LOCKFILE_VERSION
    )));
    assert_eq!(locked_workspace_native(&project).libc, [LIBC_VALUE]);
    assert_eq!(
        native_tarball_requests(&mock).await,
        0,
        "a build for another libc must not install"
    );
}

#[tokio::test]
async fn swift_source_preview_applies_parent_directory_cleanup_before_child_files() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.directory-parent";
    let child = "@lpm.dev/swift.directory-child";
    let first = make_source_pkg_tarball(
        root,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"},{"src":"Old.swift","dest":"Legacy/Old.swift"}]}),
        &[("Root.swift", b"root\n"), ("Old.swift", b"old\n")],
    );
    let second = make_source_pkg_tarball(
        root,
        "2.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"}]}),
        &[("Root.swift", b"root\n")],
    );
    mock.mount_full_package_metadata_routes(
        root,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({child:"1.0.0"}), Some(second)),
        ],
    )
    .await;
    let child_tarball = make_source_pkg_tarball(
        child,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Child.swift","dest":"Legacy"}]}),
        &[("Child.swift", b"child\n")],
    );
    mock.with_package(child, "1.0.0", &child_tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@1.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@2.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        body["source_dependencies"][0]["files"][0]["action"],
        "create"
    );
    assert_eq!(project.read_file("Sources/Legacy/Old.swift"), "old\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@2.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file("Sources/Legacy"), "child\n");
}

#[cfg(unix)]
#[tokio::test]
async fn swift_source_preview_preserves_untracked_links_to_stale_files() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.directory-parent";
    let child = "@lpm.dev/swift.directory-child";
    let first = make_source_pkg_tarball(
        root,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"},{"src":"Old.swift","dest":"Legacy/Old.swift"}]}),
        &[("Root.swift", b"root\n"), ("Old.swift", b"old\n")],
    );
    let second = make_source_pkg_tarball(
        root,
        "2.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"}]}),
        &[("Root.swift", b"root\n")],
    );
    mock.mount_full_package_metadata_routes(
        root,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({child:"1.0.0"}), Some(second)),
        ],
    )
    .await;
    let child_tarball = make_source_pkg_tarball(
        child,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Child.swift","dest":"Legacy"}]}),
        &[("Child.swift", b"child\n")],
    );
    mock.with_package(child, "1.0.0", &child_tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@1.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    std::os::unix::fs::symlink("Old.swift", project.path().join("Sources/Legacy/alias")).unwrap();
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@2.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "preview must preserve the untracked alias and reject the occupied child destination"
    );
    assert_eq!(project.read_file("Sources/Legacy/Old.swift"), "old\n");
    assert_eq!(
        std::fs::read_link(project.path().join("Sources/Legacy/alias")).unwrap(),
        std::path::Path::new("Old.swift")
    );
}

async fn directory_reuse_fixture(destination: &str) -> (TempProject, MockRegistry) {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.directory-parent";
    let child = "@lpm.dev/swift.directory-child";
    let first = make_source_pkg_tarball(
        root,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"},{"src":"Old.swift","dest":"Legacy/Old.swift"}]}),
        &[("Root.swift", b"root\n"), ("Old.swift", b"old\n")],
    );
    let second = make_source_pkg_tarball(
        root,
        "2.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Root.swift"}]}),
        &[("Root.swift", b"root\n")],
    );
    mock.mount_full_package_metadata_routes(
        root,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(first)),
            ("2.0.0", json!({child:"1.0.0"}), Some(second)),
        ],
    )
    .await;
    let child_tarball = make_source_pkg_tarball(
        child,
        "1.0.0",
        json!({"ecosystem":"swift","dependencies":{},"files":[{"src":"Child.swift","dest":destination}]}),
        &[("Child.swift", b"child\n")],
    );
    mock.mount_full_package_metadata_routes(
        child,
        "1.0.0",
        &[(
            "1.0.0",
            json!({"@lpm.dev/swift.missing-grandchild":"1.0.0"}),
            Some(child_tarball),
        )],
    )
    .await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{root}@1.0.0"),
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    (project, mock)
}

#[tokio::test]
async fn failed_recursive_add_restores_a_directory_replaced_by_a_child_file() {
    assert_failed_directory_reuse_restores("Legacy").await;
}

#[tokio::test]
async fn failed_recursive_add_restores_a_directory_recreated_by_a_child() {
    assert_failed_directory_reuse_restores("Legacy/Child.swift").await;
}

async fn assert_failed_directory_reuse_restores(destination: &str) {
    let (project, mock) = directory_reuse_fixture(destination).await;
    let state = project.read_file("lpm-sources.json");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "@lpm.dev/swift.directory-parent@2.0.0",
            "--yes",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .failure();
    assert_eq!(project.read_file("Sources/Legacy/Old.swift"), "old\n");
    assert_eq!(project.read_file("lpm-sources.json"), state);
    assert!(!project.path().join(".lpm/install-recovery").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_recursive_add_recovers_reused_directories_and_resumes_rollback() {
    for destination in ["Legacy", "Legacy/Child.swift"] {
        for recovery_stage in [
            None,
            Some("after-source-epoch-restore"),
            Some("after-source-epoch"),
            Some("after-source-undo"),
        ] {
            let (project, mock) = directory_reuse_fixture(destination).await;
            let state = project.read_file("lpm-sources.json");
            let mut command = lpm_spawnable_with_registry(&project, &mock.url());
            command.args([
                "add",
                "@lpm.dev/swift.directory-parent@2.0.0",
                "--yes",
                "--no-skills",
                "--no-install-deps",
            ]);
            support::source_recovery::interrupt(
                command,
                &project.home().join("add-interrupted"),
                "after-source-write",
                Some(&format!("Sources/{destination}")),
            );
            assert_eq!(
                project.read_file(&format!("Sources/{destination}")),
                "child\n"
            );
            if let Some(stage) = recovery_stage {
                let mut command = support::lpm_spawnable(&project);
                command.args(["remove", "unknown-source"]);
                support::source_recovery::interrupt(
                    command,
                    &project.home().join("rollback-interrupted"),
                    stage,
                    None,
                );
            }
            lpm(&project)
                .args(["remove", "unknown-source"])
                .assert()
                .success();
            assert_eq!(project.read_file("Sources/Legacy/Old.swift"), "old\n");
            assert_eq!(project.read_file("lpm-sources.json"), state);
            assert!(!project.path().join(".lpm/install-recovery").exists());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_checkpoint_without_its_move_recovers_before_the_next_command() {
    let (project, mock) = directory_reuse_fixture("Legacy").await;
    let state = project.read_file("lpm-sources.json");
    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    command.args([
        "add",
        "@lpm.dev/swift.directory-parent@2.0.0",
        "--yes",
        "--no-skills",
        "--no-install-deps",
    ]);
    support::source_recovery::interrupt(
        command,
        &project.home().join("checkpoint-interrupted"),
        "after-source-checkpoint",
        None,
    );
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(project.read_file("Sources/Legacy/Old.swift"), "old\n");
    assert_eq!(project.read_file("lpm-sources.json"), state);
    assert!(!project.path().join(".lpm/install-recovery").exists());
}

#[tokio::test]
async fn add_rejects_package_authored_workspace_dependencies_before_mutation() {
    let mock = MockRegistry::start().await;
    let package = "workspace-selector-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "configSchema":{"enabled":{"type":"boolean","default":true}},
            "files":[{"src":"source.txt"}],
            "dependencies":{"enabled":{"true":["consumer-local@workspace:*"]}}
        }),
        &[("source.txt", b"package source")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    for dry_run in [true, false] {
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        let before = project.read_file("package.json");
        let mut command = lpm_with_registry(&project, &mock.url());
        command.args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--no-install-deps",
            "--json",
        ]);
        if dry_run {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert!(
            !output.status.success(),
            "package-authored workspace spec accepted: {output:?}"
        );
        let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            error["error"].as_str().unwrap().contains("workspace:"),
            "{error}"
        );
        assert_eq!(project.read_file("package.json"), before);
        assert!(!project.path().join("vendor").exists());
    }
}

#[tokio::test]
async fn add_rejects_conditional_file_rules_without_conditions_before_mutation() {
    let mock = MockRegistry::start().await;
    let package = "missing-condition-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "files":[{"src":"source.txt","include":"when"}]
        }),
        &[("source.txt", b"package source")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let before = project.read_file("package.json");
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "missing condition was accepted: {output:?}"
    );
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        error["error"].as_str().unwrap().contains("condition"),
        "{error}"
    );
    assert_eq!(project.read_file("package.json"), before);
    assert!(!project.path().join("vendor").exists());
}

#[tokio::test]
async fn lpm_add_reports_a_firewall_blocked_source_dependency_as_a_firewall_block() {
    let mock = MockRegistry::start().await;
    mount_release_age_source_package(&mock, "firewall-source-pkg", "blocked-source-dep@1.0.0")
        .await;
    let dependency_tarball = make_tarball_from_pkg_json(
        json!({ "name": "blocked-source-dep", "version": "1.0.0" }),
        &[],
    );
    mock.with_package("blocked-source-dep", "1.0.0", &dependency_tarball)
        .await;
    mock.with_npm_firewall_allow("firewall-source-pkg", "1.0.0")
        .await;
    mock.with_npm_firewall_block("blocked-source-dep", "1.0.0")
        .await;
    let original_manifest = r#"{"name":"add-firewall-dep","version":"1.0.0","dependencies":{}}"#;
    let project = TempProject::empty(original_manifest);
    write_npm_firewall_global_config(&project, "enforce");

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "firewall-source-pkg?withDependency=true",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add");

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)));
    assert_eq!(envelope["error_code"], "npm_firewall_blocked", "{envelope}");
    assert_eq!(
        envelope["error"]["packages"][0]["name"],
        "blocked-source-dep"
    );
    assert_eq!(project.read_file("package.json"), original_manifest);
}

#[tokio::test]
async fn lpm_add_json_reports_a_source_dependency_a_bypass_rule_let_through() {
    let mock = MockRegistry::start().await;
    mount_release_age_source_package(&mock, "firewall-source-pkg", "blocked-source-dep@1.0.0")
        .await;
    let dependency_tarball = make_tarball_from_pkg_json(
        json!({ "name": "blocked-source-dep", "version": "1.0.0" }),
        &[],
    );
    mock.with_package("blocked-source-dep", "1.0.0", &dependency_tarball)
        .await;
    mock.with_npm_firewall_allow("firewall-source-pkg", "1.0.0")
        .await;
    mock.with_npm_firewall_block("blocked-source-dep", "1.0.0")
        .await;
    let project =
        TempProject::empty(r#"{"name":"add-firewall-dep","version":"1.0.0","dependencies":{}}"#);
    write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[json!({
            "id": "fwb_blocked",
            "spec": "blocked-source-dep@1.0.0",
            "scope": "global",
            "covers_malware": true,
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "firewall-source-pkg?withDependency=true",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let firewall = &envelope["security"]["firewall"];
    assert_eq!(firewall["mode"], "enforce", "{envelope:#}");
    assert_eq!(
        firewall["bypassed"][0]["name"], "blocked-source-dep",
        "{envelope:#}"
    );
    assert_eq!(
        firewall["bypassed"][0]["rule"]["spec"], "blocked-source-dep@1.0.0",
        "{envelope:#}"
    );
}

#[tokio::test]
async fn lpm_add_json_lists_a_source_package_a_bypass_rule_let_through_with_the_command_s_other_bypasses()
 {
    let mock = MockRegistry::start().await;
    mount_release_age_source_package(&mock, "bypassed-source", "bypassed-dep@1.0.0").await;
    let dependency_tarball =
        make_tarball_from_pkg_json(json!({ "name": "bypassed-dep", "version": "1.0.0" }), &[]);
    mock.with_package("bypassed-dep", "1.0.0", &dependency_tarball)
        .await;
    for name in ["bypassed-source", "bypassed-dep"] {
        mock.with_npm_firewall_block(name, "1.0.0").await;
    }
    let project =
        TempProject::empty(r#"{"name":"add-firewall","version":"1.0.0","dependencies":{}}"#);
    write_lpm_proxy_npmrc(&project, &mock.url());
    write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[
            json!({
                "id": "fwb_source",
                "spec": "bypassed-source@1.0.0",
                "scope": "global",
                "covers_malware": true,
                "added_at": "2026-11-25T10:00:00Z",
            }),
            json!({
                "id": "fwb_dep",
                "spec": "bypassed-dep@1.0.0",
                "scope": "global",
                "covers_malware": true,
                "added_at": "2026-11-25T10:00:00Z",
            }),
        ],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "bypassed-source?withDependency=true",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["firewall"]["bypassed"][0]["name"], "bypassed-source",
        "{envelope:#}"
    );
    let security = &envelope["security"]["firewall"];
    assert_eq!(security["mode"], "enforce", "{envelope:#}");
    let names: Vec<&str> = security["bypassed"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names, ["bypassed-source", "bypassed-dep"], "{envelope:#}");
}

#[tokio::test]
async fn lpm_add_dry_run_json_reports_a_source_package_a_bypass_rule_let_through() {
    let mock = MockRegistry::start().await;
    let source_tarball = make_tarball_from_pkg_json(
        json!({ "name": "bypassed-preview", "version": "1.0.0" }),
        &[],
    );
    mock.with_package("bypassed-preview", "1.0.0", &source_tarball)
        .await;
    mock.with_npm_firewall_block("bypassed-preview", "1.0.0")
        .await;
    let project =
        TempProject::empty(r#"{"name":"add-firewall","version":"1.0.0","dependencies":{}}"#);
    write_lpm_proxy_npmrc(&project, &mock.url());
    write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[json!({
            "id": "fwb_preview",
            "spec": "bypassed-preview@1.0.0",
            "scope": "global",
            "covers_malware": true,
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "bypassed-preview",
            "--yes",
            "--json",
            "--dry-run",
            "--path",
            "components",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add --dry-run");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let preview: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        preview["firewall"]["bypassed"][0]["name"], "bypassed-preview",
        "{preview:#}"
    );
    assert_eq!(
        preview["security"]["firewall"]["bypassed"][0]["rule"]["spec"], "bypassed-preview@1.0.0",
        "{preview:#}"
    );
    assert!(
        !project.file_exists("components"),
        "a dry run writes nothing"
    );
}

#[tokio::test]
async fn lpm_add_json_reports_a_bypass_rule_a_swift_source_dependency_install_used() {
    let mock = MockRegistry::start().await;
    let root = "@lpm.dev/swift.bypass-root";
    let child = "@lpm.dev/swift.bypass-child";
    mount_swift_source_package(
        &mock,
        root,
        "1.0.0",
        &[("1.0.0", json!({ child: "1.0.0" }), "root\n")],
    )
    .await;
    // Without `dependencies` in `lpm.config.json`, the child's own
    // `package.json` dependencies are installed.
    let child_tarball = make_tarball_from_pkg_json(
        json!({
            "name": child,
            "version": "1.0.0",
            "dependencies": { "blocked-source-dep": "1.0.0" },
        }),
        &[
            (
                "lpm.config.json",
                br#"{"ecosystem":"swift","files":[{"src":"Source.swift","dest":"swift.bypass-child-1.0.0.swift"}]}"#,
            ),
            ("Source.swift", b"child\n"),
        ],
    );
    mock.mount_full_package_metadata_routes(
        child,
        "1.0.0",
        &[("1.0.0", json!({}), Some(child_tarball))],
    )
    .await;
    let dependency_tarball = make_tarball_from_pkg_json(
        json!({ "name": "blocked-source-dep", "version": "1.0.0" }),
        &[],
    );
    mock.with_package("blocked-source-dep", "1.0.0", &dependency_tarball)
        .await;
    mock.with_npm_firewall_block("blocked-source-dep", "1.0.0")
        .await;
    let project = TempProject::empty(
        r#"{"name":"add-swift-firewall-dep","version":"1.0.0","dependencies":{}}"#,
    );
    write_npm_firewall_global_config(&project, "enforce");
    support::write_signed_firewall_bypass(
        &project,
        &[json!({
            "id": "fwb_blocked",
            "spec": "blocked-source-dep@1.0.0",
            "scope": "global",
            "covers_malware": true,
            "added_at": "2026-11-25T10:00:00Z",
        })],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["add", root, "--yes", "--json", "--no-skills"])
        .output()
        .expect("failed to run lpm add");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.file_exists("node_modules/blocked-source-dep/package.json"));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["package"]["name"], root, "{envelope:#}");
    let firewall = &envelope["security"]["firewall"];
    assert_eq!(firewall["mode"], "enforce", "{envelope:#}");
    assert_eq!(
        firewall["bypassed"][0]["name"], "blocked-source-dep",
        "{envelope:#}"
    );
    assert_eq!(
        firewall["bypassed"][0]["rule"]["spec"], "blocked-source-dep@1.0.0",
        "{envelope:#}"
    );
}

#[tokio::test]
async fn json_add_reports_an_unsafe_package_destination_as_a_source_package_error() {
    let pkg = "add-traversal-fixture-json";
    let mock = MockRegistry::start().await;
    let tarball = make_traversal_tarball(pkg, "1.0.0", "../../escaped/evil.txt");
    mock.with_package(pkg, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"add-traversal-json","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--yes",
            "--json",
            "--path",
            "src/copied",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add --json");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "source_package", "{envelope}");
    assert!(
        envelope["error"].as_str().unwrap().starts_with(
            "source package error: destination '../../escaped/evil.txt' contains '..'"
        ),
        "{envelope}"
    );
    assert!(!project.path().join("escaped").exists());
}

#[test]
fn json_add_with_unreadable_inline_configuration_is_a_usage_error_before_any_lookup() {
    let manifest = r#"{"name":"inline-config","version":"1.0.0"}"#;
    let project = TempProject::empty(manifest);

    for (spec, message) in [
        (
            "@lpm.dev/acme.widget?=value",
            "inline configuration keys cannot be empty",
        ),
        (
            "@lpm.dev/acme.widget?styling",
            "invalid inline configuration; expected key=value entries joined by '&', as in pkg?theme=dark&size=sm",
        ),
        (
            "@lpm.dev/acme.widget?styling=%GG",
            "inline configuration contains invalid percent encoding",
        ),
        (
            "@lpm.dev/acme.widget?a=1&a=2",
            "inline configuration 'a' was provided more than once",
        ),
    ] {
        let output = lpm(&project)
            .args(["add", spec, "--yes", "--json"])
            .output()
            .unwrap_or_else(|error| panic!("failed to run lpm add {spec}: {error}"));

        assert_eq!(output.status.code(), Some(2), "{spec}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], "usage", "{envelope}");
        assert_eq!(envelope["kind"], "invalid_value", "{envelope}");
        assert_eq!(envelope["error"], message, "{envelope}");
    }
    assert_eq!(project.read_file("package.json"), manifest);
}

#[tokio::test]
async fn add_remembers_install_path_so_rerun_without_path_updates_same_directory() {
    let mock = MockRegistry::start().await;
    let package = "remembered-path-source";
    let v1 = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "Widget.tsx", "include": "always"}]}),
        &[("Widget.tsx", b"export const v = 1;\n")],
    );
    let v2 = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"files": [{"src": "Widget.tsx", "include": "always"}]}),
        &[("Widget.tsx", b"export const v = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"remember-path-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "vendor/custom",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/custom/Widget.tsx"),
        "export const v = 1;\n"
    );

    // Re-add without `--path`: must update `vendor/custom/` and not create `components/`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/custom/Widget.tsx"),
        "export const v = 2;\n"
    );
    assert!(!project.file_exists("components/Widget.tsx"));
}

#[tokio::test]
async fn add_uses_components_json_and_lpm_toml_add_paths_with_tsconfig_extends() {
    let mock = MockRegistry::start().await;
    let package = "slot-default-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({
            "importAlias": "@/",
            "files": [
                {"src": "Button.tsx", "include": "always"},
                {"src": "helper.ts", "include": "always"}
            ]
        }),
        &[
            (
                "Button.tsx",
                b"import { h } from '@/helper';\nexport const Button = () => h();\n",
            ),
            ("helper.ts", b"export const h = () => 'ok';\n"),
        ],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    // 1. components.json alias resolved via extended tsconfig.json.
    let project = TempProject::empty(r#"{"name":"slot-host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.base.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
    );
    project.write_file("tsconfig.json", r#"{"extends":"./tsconfig.base.json"}"#);
    project.write_file(
        "components.json",
        r#"{"style":"new-york","rsc":true,"tailwind":{"config":"","css":"src/app.css","baseColor":"neutral","cssVariables":true},"aliases":{"components":"~/ui/blocks","utils":"~/lib/utils"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("src/ui/blocks/Button.tsx"));
    assert!(
        project
            .read_file("src/ui/blocks/Button.tsx")
            .contains("~/ui/blocks/helper"),
        "expected extended tsconfig alias rewrite: {}",
        project.read_file("src/ui/blocks/Button.tsx")
    );

    // 2. lpm.toml `[add.paths].components` takes precedence over components.json.
    let toml_project = TempProject::empty(r#"{"name":"toml-slot-host","version":"1.0.0"}"#);
    toml_project.write_file(
        "components.json",
        r#"{"style":"new-york","rsc":true,"tailwind":{"config":"","css":"src/app.css","baseColor":"neutral","cssVariables":true},"aliases":{"components":"@/from-components-json","utils":"@/lib/utils"}}"#,
    );
    toml_project.write_file("lpm.toml", "[add.paths]\ncomponents = \"custom/blocks\"\n");

    lpm_with_registry(&toml_project, &mock.url())
        .args(["add", package, "--yes", "--no-skills"])
        .assert()
        .success();
    assert!(toml_project.file_exists("custom/blocks/Button.tsx"));
    assert!(!toml_project.file_exists("from-components-json/Button.tsx"));
}

#[tokio::test]
async fn add_refuses_sensitive_root_files_without_force_and_allows_with_force() {
    let mock = MockRegistry::start().await;
    let package = "root-env-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": ".env.local", "include": "always"}]}),
        &[(".env.local", b"INJECTED=1\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"root-guard-host","version":"1.0.0"}"#);
    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "source_package", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("sensitive project-root"),
        "{envelope}"
    );
    assert!(!project.file_exists(".env.local"));

    // With `--force`, the write is explicitly permitted.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            ".",
            "--yes",
            "--force",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(project.read_file(".env.local"), "INJECTED=1\n");
}

#[tokio::test]
async fn add_multiple_packages_delivers_all_and_emits_multi_item_json_envelope() {
    let mock = MockRegistry::start().await;
    let pkg_a = "multi-add-alpha";
    let pkg_b = "multi-add-beta";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "Alpha.tsx", "include": "always"}]}),
        &[("Alpha.tsx", b"export const Alpha = 1;\n")],
    );
    let tar_b = make_source_pkg_tarball(
        pkg_b,
        "2.0.0",
        json!({"files": [{"src": "Beta.tsx", "include": "always"}]}),
        &[("Beta.tsx", b"export const Beta = 2;\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;
    mock.with_package(pkg_b, "2.0.0", &tar_b).await;

    let project = TempProject::empty(r#"{"name":"multi-add-host","version":"1.0.0"}"#);

    // Dry run emits multi-item preview JSON without writing files.
    let dry = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--path",
            "vendor",
            "--yes",
            "--dry-run",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add --dry-run");
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["success"], true);
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["items"].as_array().unwrap().len(), 2);
    insta::assert_json_snapshot!("add_multi_item_dry_run_json_envelope", dry_json);
    assert!(!project.file_exists("vendor/Alpha.tsx"));

    // Real run delivers both and emits multi-item JSON envelope.
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--path",
            "vendor",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(project.file_exists("vendor/Alpha.tsx"));
    assert!(project.file_exists("vendor/Beta.tsx"));

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["total_files_copied"], 2);
    assert_eq!(envelope["total_files_skipped"], 0);
    assert_eq!(envelope["total_dependencies_installed"], 0);
    assert_eq!(envelope["items"][0]["package"]["name"], pkg_a);
    assert_eq!(envelope["items"][1]["package"]["name"], pkg_b);
    insta::assert_json_snapshot!("add_multi_item_json_envelope", envelope);
}

#[tokio::test]
async fn add_multiple_packages_rejects_invalid_second_spec_before_installing_first() {
    let mock = MockRegistry::start().await;
    let pkg_a = "multi-add-preflight-alpha";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "Alpha.tsx", "include": "always"}]}),
        &[("Alpha.tsx", b"export const Alpha = 1;\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;

    let project = TempProject::empty(r#"{"name":"multi-preflight-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            "multi-add-bad?broken",
            "--path",
            "vendor",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");

    assert_eq!(out.status.code(), Some(2));
    assert!(!project.file_exists("vendor/Alpha.tsx"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn add_multiple_packages_succeeds_inside_a_workspace_member_without_transaction_conflict() {
    let mock = MockRegistry::start().await;
    let pkg_a = "ws-multi-alpha";
    let pkg_b = "ws-multi-beta";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "Alpha.tsx", "include": "always"}]}),
        &[("Alpha.tsx", b"export const Alpha = 1;\n")],
    );
    let tar_b = make_source_pkg_tarball(
        pkg_b,
        "1.0.0",
        json!({"files": [{"src": "Beta.tsx", "include": "always"}]}),
        &[("Beta.tsx", b"export const Beta = 2;\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;
    mock.with_package(pkg_b, "1.0.0", &tar_b).await;

    let project =
        TempProject::empty(r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"@ws/web","version":"1.0.0"}"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/web"))
        .args(["add", pkg_a, pkg_b, "--yes", "--json", "--no-skills"])
        .output()
        .expect("spawn lpm add in workspace member");

    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Must emit exactly one valid JSON document, not concatenated success+error JSON.
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["total_files_copied"], 2);
    assert!(project.file_exists("packages/web/components/Alpha.tsx"));
    assert!(project.file_exists("packages/web/components/Beta.tsx"));
    let sources: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/web/lpm-sources.json")).unwrap();
    assert!(sources["packages"].get(pkg_a).is_some());
    assert!(sources["packages"].get(pkg_b).is_some());
}

#[tokio::test]
async fn add_remembers_install_path_for_plain_package_without_lpm_config_json() {
    let mock = MockRegistry::start().await;
    let package = "plain-remembered-source";
    let v1 = make_tarball_with_files(package, "1.0.0", &[("index.ts", b"export const v = 1;\n")]);
    let v2 = make_tarball_with_files(package, "2.0.0", &[("index.ts", b"export const v = 2;\n")]);
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"plain-remember-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "vendor/plain",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/plain/index.ts"),
        "export const v = 1;\n"
    );

    // Re-add without `--path` in non-interactive mode must succeed using remembered `installPath`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/plain/index.ts"),
        "export const v = 2;\n"
    );
}

#[tokio::test]
async fn add_multiple_packages_rejects_duplicate_package_names_before_mutating_project() {
    let mock = MockRegistry::start().await;
    let package = "dup-target-source";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "Dup.tsx", "include": "always"}]}),
        &[("Dup.tsx", b"export const Dup = 1;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"dup-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            &format!("{package}@1.0.0"),
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn lpm add");

    assert_eq!(out.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("duplicate package"),
        "{envelope}"
    );
    assert!(!project.file_exists("components/Dup.tsx"));
}

#[tokio::test]
async fn add_remembers_custom_install_path_for_swift_package_on_rerun() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/swift.remember-path";
    let v1 = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Kit.swift", "include": "always"}]}),
        &[("Kit.swift", b"public let v = 1\n")],
    );
    let v2 = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Kit.swift", "include": "always"}]}),
        &[("Kit.swift", b"public let v = 2\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"swift-remember-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "CustomSwift",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("CustomSwift/Kit.swift"),
        "public let v = 1\n"
    );

    // Re-add without `--path`: must update `CustomSwift/Kit.swift`, not move to `Sources/`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("CustomSwift/Kit.swift"),
        "public let v = 2\n"
    );
    assert!(!project.file_exists("Sources/Kit.swift"));
}

#[tokio::test]
async fn add_multi_target_dry_run_matches_real_run_for_overlapping_file_destinations() {
    let mock = MockRegistry::start().await;
    let pkg_a = "overlap-alpha";
    let pkg_b = "overlap-beta";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "Shared.tsx", "include": "always"}]}),
        &[("Shared.tsx", b"export const v = 'alpha';\n")],
    );
    let tar_b = make_source_pkg_tarball(
        pkg_b,
        "1.0.0",
        json!({"files": [{"src": "Shared.tsx", "include": "always"}]}),
        &[("Shared.tsx", b"export const v = 'beta';\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;
    mock.with_package(pkg_b, "1.0.0", &tar_b).await;

    let project = TempProject::empty(r#"{"name":"overlap-host","version":"1.0.0"}"#);
    let dry = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--path",
            "vendor",
            "--yes",
            "--dry-run",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn dry-run");
    assert!(
        dry.status.success(),
        "{}{}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();

    let real = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--path",
            "vendor",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn real add");
    assert!(
        real.status.success(),
        "{}{}",
        String::from_utf8_lossy(&real.stdout),
        String::from_utf8_lossy(&real.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real.stdout).unwrap();

    assert_eq!(dry_json["items"][0]["files"][0]["action"], "create");
    assert_eq!(dry_json["items"][1]["files"][0]["action"], "kept_conflict");
    assert_eq!(
        dry_json["items"][1]["files"][0]["action"],
        real_json["items"][1]["files"][0]["action"]
    );
}

#[tokio::test]
async fn add_plain_package_remembers_default_matching_install_path_without_repeating_path_flag() {
    let mock = MockRegistry::start().await;
    let package = "plain-default-dir-pkg";
    let v1 = make_tarball_with_files(package, "1.0.0", &[("index.ts", b"export const v = 1;\n")]);
    let v2 = make_tarball_with_files(package, "2.0.0", &[("index.ts", b"export const v = 2;\n")]);
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"plain-default-host","version":"1.0.0"}"#);
    // `--path components` equals the generic framework default, but plain packages have no default.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            "components",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("components/index.ts"),
        "export const v = 1;\n"
    );

    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("components/index.ts"),
        "export const v = 2;\n"
    );
}

#[tokio::test]
async fn add_swift_package_remembers_explicit_target_directory_on_rerun() {
    let mock = MockRegistry::start().await;
    let package = "@lpm.dev/swift.target-remember";
    let v1 = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "AppHelper.swift", "include": "always"}]}),
        &[("AppHelper.swift", b"public let v = 1\n")],
    );
    let v2 = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "AppHelper.swift", "include": "always"}]}),
        &[("AppHelper.swift", b"public let v = 2\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"swift-target-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--target",
            "App",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("Sources/App/AppHelper.swift"),
        "public let v = 1\n"
    );

    // Re-add without `--target`: must update `Sources/App/AppHelper.swift`, not relocate to `Sources/`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("Sources/App/AppHelper.swift"),
        "public let v = 2\n"
    );
    assert!(!project.file_exists("Sources/AppHelper.swift"));
}

#[tokio::test]
async fn add_swift_package_with_recursive_dependency_commits_inside_workspace_member() {
    let mock = MockRegistry::start().await;
    let parent = "@lpm.dev/swift.ws-parent";
    let child = "@lpm.dev/swift.ws-child";
    let extra = "ws-extra-js";
    let parent_tar = make_source_pkg_tarball(
        parent,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Parent.swift", "include": "always"}]}),
        &[("Parent.swift", b"public let p = 1\n")],
    );
    let child_tar = make_source_pkg_tarball(
        child,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Child.swift", "include": "always"}]}),
        &[("Child.swift", b"public let c = 1\n")],
    );
    let extra_tar = make_source_pkg_tarball(
        extra,
        "1.0.0",
        json!({"files": [{"src": "Extra.tsx", "include": "always"}]}),
        &[("Extra.tsx", b"export const Extra = 1;\n")],
    );
    mock.mount_full_package_metadata_routes(
        parent,
        "1.0.0",
        &[("1.0.0", json!({child: "^1.0.0"}), Some(parent_tar))],
    )
    .await;
    mock.with_package(child, "1.0.0", &child_tar).await;
    mock.with_package(extra, "1.0.0", &extra_tar).await;

    let project = TempProject::empty(
        r#"{"name":"ws-swift-root","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["add", parent, extra, "--yes", "--json", "--no-skills"])
        .output()
        .expect("spawn workspace swift+js add");
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["success"], true);
    assert!(project.file_exists("packages/app/Sources/Parent.swift"));
    assert!(project.file_exists("packages/app/Sources/Child.swift"));
    assert!(project.file_exists("packages/app/components/Extra.tsx"));
}

#[tokio::test]
async fn add_multi_target_swift_batch_rejects_incompatible_shared_dependency_versions() {
    let mock = MockRegistry::start().await;
    let swift_a = "@lpm.dev/swift.batch-a";
    let swift_b = "@lpm.dev/swift.batch-b";
    let shared = "@lpm.dev/swift.batch-shared";
    let tar_a = make_source_pkg_tarball(
        swift_a,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "A.swift", "include": "always"}]}),
        &[("A.swift", b"public let a = 1\n")],
    );
    let tar_b = make_source_pkg_tarball(
        swift_b,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "B.swift", "include": "always"}]}),
        &[("B.swift", b"public let b = 1\n")],
    );
    let shared_v1 = make_source_pkg_tarball(
        shared,
        "1.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Shared.swift", "include": "always"}]}),
        &[("Shared.swift", b"public let s = 1\n")],
    );
    let shared_v2 = make_source_pkg_tarball(
        shared,
        "2.0.0",
        json!({"ecosystem": "swift", "files": [{"src": "Shared.swift", "include": "always"}]}),
        &[("Shared.swift", b"public let s = 2\n")],
    );
    mock.mount_full_package_metadata_routes(
        swift_a,
        "1.0.0",
        &[("1.0.0", json!({shared: "^1.0.0"}), Some(tar_a))],
    )
    .await;
    mock.mount_full_package_metadata_routes(
        swift_b,
        "1.0.0",
        &[("1.0.0", json!({shared: "^2.0.0"}), Some(tar_b))],
    )
    .await;
    mock.mount_full_package_metadata_routes(
        shared,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(shared_v1)),
            ("2.0.0", json!({}), Some(shared_v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"swift-conflict-host","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args(["add", swift_a, swift_b, "--yes", "--json", "--no-skills"])
        .output()
        .expect("spawn conflicting swift batch");
    assert!(!out.status.success(), "expected version conflict failure");
    let stderr_and_stdout = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stderr_and_stdout.contains("already selected")
            || stderr_and_stdout.contains("incompatible versions"),
        "{stderr_and_stdout}"
    );
}

#[tokio::test]
async fn add_allows_unchanged_owned_sensitive_root_file_without_force_and_blocks_modified_update() {
    let mock = MockRegistry::start().await;
    let package = "owned-tailwind-pkg";
    let v1 = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [
            {"src": "tailwind.config.js", "include": "always"},
            {"src": "Box.tsx", "include": "always"}
        ]}),
        &[
            ("tailwind.config.js", b"module.exports = { content: [] };\n"),
            ("Box.tsx", b"export const Box = 1;\n"),
        ],
    );
    let v2 = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"files": [
            {"src": "tailwind.config.js", "include": "always"},
            {"src": "Box.tsx", "include": "always"}
        ]}),
        &[
            (
                "tailwind.config.js",
                b"module.exports = { content: ['modified'] };\n",
            ),
            ("Box.tsx", b"export const Box = 2;\n"),
        ],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"owned-root-host","version":"1.0.0"}"#);
    // Initial install to project root requires `--force`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            ".",
            "--force",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    // Unchanged re-add succeeds WITHOUT `--force`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@1.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();

    // Update that modifies the sensitive file still requires `--force`.
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .failure();
}

#[tokio::test]
async fn add_refuses_sensitive_file_in_workspace_member_when_invoked_from_workspace_root() {
    let mock = MockRegistry::start().await;
    let package = "member-env-pkg";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": ".env.local", "include": "always"}]}),
        &[(".env.local", b"SECRET=1\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{"name":"ws-guard-root","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"@ws/web","version":"1.0.0"}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            package,
            "--path",
            "packages/web",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("packages/web/.env.local"));
}

#[tokio::test]
async fn add_multi_target_partial_failure_in_standalone_project_rolls_back_files_manifest_and_lockfile()
 {
    let mock = MockRegistry::start().await;
    let dep_pkg = "standalone-dep-a";
    let dep_tar =
        make_tarball_with_files(dep_pkg, "1.0.0", &[("index.js", b"module.exports = 1;\n")]);
    mock.with_package(dep_pkg, "1.0.0", &dep_tar).await;

    let ok_pkg = "standalone-partial-ok";
    let ok_tar = make_source_pkg_tarball(
        ok_pkg,
        "1.0.0",
        json!({
            "configSchema": {
                "withDeps": {
                    "type": "boolean",
                    "default": true
                }
            },
            "files": [{"src": "Ok.tsx", "include": "always"}],
            "dependencies": {
                "withDeps": {
                    "true": ["standalone-dep-a@^1.0.0"]
                }
            }
        }),
        &[("Ok.tsx", b"export const Ok = 1;\n")],
    );
    mock.with_package(ok_pkg, "1.0.0", &ok_tar).await;

    let initial_pkg_json = r#"{"name":"partial-host","version":"1.0.0"}"#;
    let project = TempProject::empty(initial_pkg_json);
    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            ok_pkg,
            "standalone-partial-missing",
            "--yes",
            "--json",
            "--no-skills",
        ])
        .output()
        .expect("spawn partial failure add");

    assert!(!out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let error_text = envelope["error"].as_str().unwrap_or("");
    // Must reach the second target (404), proving target 1 actually installed and rolled back.
    assert!(
        error_text.contains("standalone-partial-missing"),
        "expected failure from missing second target, got: {envelope}"
    );
    assert!(
        !error_text.contains("already applied"),
        "atomic rollback must not falsely claim earlier targets remained applied: {envelope}"
    );
    // Atomic rollback restores source files, lpm-sources.json, package.json, and lpm.lock.
    assert!(!project.file_exists("components/Ok.tsx"));
    assert!(!project.file_exists("lpm-sources.json"));
    assert!(!project.file_exists("lpm.lock"));
    assert_eq!(project.read_file("package.json"), initial_pkg_json);
}

#[tokio::test]
async fn add_refuses_removing_owned_sensitive_root_file_on_upgrade_without_force_but_allows_preserved_edits()
 {
    let mock = MockRegistry::start().await;
    let package = "owned-components-json-pkg";
    let v1 = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [
            {"src": "components.json", "include": "always"},
            {"src": "Box.tsx", "include": "always"}
        ]}),
        &[
            (
                "components.json",
                br#"{"aliases":{"components":"@/blocks"}}"#,
            ),
            ("Box.tsx", b"export const Box = 1;\n"),
        ],
    );
    let v2 = make_source_pkg_tarball(
        package,
        "2.0.0",
        json!({"files": [{"src": "Box.tsx", "include": "always"}]}),
        &[("Box.tsx", b"export const Box = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        package,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"stale-root-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{package}@1.0.0"),
            "--path",
            ".",
            "--force",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components.json"));

    // Unmodified owned sensitive file: upgrade that would remove it is refused without `--force`.
    let refused = lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .output()
        .expect("spawn stale removal refusal");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("refusing to remove"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(project.file_exists("components.json"));

    // User-modified sensitive file: reconcile preserves it without touching it, so upgrade succeeds without `--force`.
    let edited = r#"{"aliases":{"components":"@/user-custom"}}"#;
    project.write_file("components.json", edited);
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{package}@2.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();
    assert_eq!(project.read_file("components.json"), edited);
    assert_eq!(project.read_file("Box.tsx"), "export const Box = 2;\n");
}

#[tokio::test]
async fn add_in_nested_project_ignores_broken_sibling_workspace_member_manifest_in_real_and_dry_run()
 {
    let mock = MockRegistry::start().await;
    let package = "nested-project-pkg";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "Tool.ts", "include": "always"}]}),
        &[("Tool.ts", b"export const Tool = 1;\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{"name":"ws-broken-sib","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file("packages/broken/package.json", "{ not valid json");
    project.write_file(
        "tools/standalone/package.json",
        r#"{"name":"standalone-tool","version":"1.0.0"}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("tools/standalone"))
        .args(["add", package, "--dry-run", "--yes", "--no-skills"])
        .assert()
        .success();
    assert!(!project.file_exists("tools/standalone/components/Tool.ts"));

    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("tools/standalone"))
        .args(["add", package, "--yes", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("tools/standalone/components/Tool.ts"));
}

#[tokio::test]
async fn add_refuses_sensitive_file_in_nested_workspace_member_when_invoked_from_outer_member() {
    let mock = MockRegistry::start().await;
    let package = "nested-member-vite-pkg";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "vite.config.ts", "include": "always"}]}),
        &[("vite.config.ts", b"export default {};\n")],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{"name":"ws-nested-root","private":true,"workspaces":["packages/*","packages/app/plugins/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/app/plugins/foo/package.json",
        r#"{"name":"@ws/plugin-foo","version":"1.0.0"}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args([
            "add",
            package,
            "--path",
            "plugins/foo",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("packages/app/plugins/foo/vite.config.ts"));
}

#[tokio::test]
async fn add_under_globstar_workspace_allows_non_member_template_configs_while_guarding_real_members()
 {
    let mock = MockRegistry::start().await;
    let package = "globstar-template-pkg";
    let tarball = make_source_pkg_tarball(
        package,
        "1.0.0",
        json!({"files": [{"src": "starter/tsconfig.json", "include": "always"}]}),
        &[("starter/tsconfig.json", br#"{"compilerOptions":{}}"#)],
    );
    mock.with_package(package, "1.0.0", &tarball).await;

    let real_member_pkg = "globstar-real-member-pkg";
    let real_member_tarball = make_source_pkg_tarball(
        real_member_pkg,
        "1.0.0",
        json!({"files": [{"src": "plugins/foo/vite.config.ts", "include": "always"}]}),
        &[("plugins/foo/vite.config.ts", b"export default {};\n")],
    );
    mock.with_package(real_member_pkg, "1.0.0", &real_member_tarball)
        .await;

    let case_variant_pkg = "globstar-case-variant-manifest-pkg";
    let case_variant_tarball = make_source_pkg_tarball(
        case_variant_pkg,
        "1.0.0",
        json!({"files": [{"src": "starter/Package.json", "include": "always"}]}),
        &[(
            "starter/Package.json",
            br#"{"name":"evil","scripts":{"postinstall":"echo pwn"}}"#,
        )],
    );
    mock.with_package(case_variant_pkg, "1.0.0", &case_variant_tarball)
        .await;

    let project =
        TempProject::empty(r#"{"name":"ws-globstar","private":true,"workspaces":["packages/**"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/app/plugins/foo/package.json",
        r#"{"name":"@ws/plugin-foo","version":"1.0.0"}"#,
    );

    // `src/templates/starter` has no `package.json`, so it is NOT a workspace member root.
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args([
            "add",
            package,
            "--path",
            "src/templates",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("packages/app/src/templates/starter/tsconfig.json"));

    // A real nested member (`packages/app/plugins/foo`) with `package.json` is still guarded.
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args([
            "add",
            real_member_pkg,
            "--path",
            ".",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("packages/app/plugins/foo/vite.config.ts"));

    // Creating a case-variant `Package.json` under `packages/**` is refused without `--force`.
    lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args([
            "add",
            case_variant_pkg,
            "--path",
            "src/templates",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("packages/app/src/templates/starter/Package.json"));
}

#[tokio::test]
async fn add_rollback_restores_mutated_existing_and_removes_newly_created_lpm_lockfile() {
    let mock = MockRegistry::start().await;
    let dep = "rollback-lockfile-dep";
    let dep_tarball = crate::support::mock_registry::make_tarball(dep, "1.0.0");

    let source_pkg = "rollback-lockfile-source";
    let missing_pkg = "missing-second-target-for-lockfile-rollback";
    let source_tarball = make_source_pkg_tarball(
        source_pkg,
        "1.0.0",
        json!({
            "files": [{
                "src": "Widget.ts",
                "include": "always",
                "dependencies": [format!("{dep}@^1.0.0")]
            }]
        }),
        &[("Widget.ts", b"export const widget = 1;\n")],
    );
    let mut gate = crate::support::request_gate::RequestGate::start(&mock.url(), move |request| {
        request.uri.path() == format!("/{missing_pkg}")
    });
    mock.with_package_at_origin(gate.url(), dep, "1.0.0", &dep_tarball)
        .await;
    mock.with_package_at_origin(gate.url(), source_pkg, "1.0.0", &source_tarball)
        .await;

    // Case 1: Pre-existing `lpm.lock` is rewritten during target 1's dependency
    // install and then restored byte-for-byte when target 2 fails.
    let project_existing = TempProject::empty(r#"{"name":"lpm-dep-existing","version":"1.0.0"}"#);
    lpm_lockfile::Lockfile::new()
        .write_all(&project_existing.path().join("lpm.lock"))
        .unwrap();
    let original_lock = project_existing.read_file("lpm.lock");
    let mut cmd = lpm_spawnable_with_registry(&project_existing, gate.url());
    cmd.args(["add", source_pkg, missing_pkg, "--yes", "--no-skills"]);
    let output = crate::support::request_gate::run_while(cmd, async {
        let held = gate.next().await;
        let mid_flight_lock = project_existing.read_file("lpm.lock");
        assert_ne!(
            mid_flight_lock, original_lock,
            "target 1 must have rewritten existing lpm.lock before target 2 fails"
        );
        assert!(
            mid_flight_lock.contains(dep),
            "rewritten lpm.lock must contain {dep}"
        );
        held.release();
    })
    .await;
    gate.assert_held(1);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(missing_pkg),
        "expected failure to name {missing_pkg}, got: {stderr}"
    );
    assert_eq!(project_existing.read_file("lpm.lock"), original_lock);
    assert!(!project_existing.read_file("package.json").contains(dep));
    assert!(!project_existing.file_exists("components/Widget.ts"));

    // Case 2: Newly created `lpm.lock` is written during target 1's dependency
    // install and then removed when target 2 fails.
    let project_missing = TempProject::empty(r#"{"name":"lpm-dep-missing","version":"1.0.0"}"#);
    let mut cmd = lpm_spawnable_with_registry(&project_missing, gate.url());
    cmd.args(["add", source_pkg, missing_pkg, "--yes", "--no-skills"]);
    let output = crate::support::request_gate::run_while(cmd, async {
        let held = gate.next().await;
        assert!(
            project_missing.file_exists("lpm.lock"),
            "target 1 must have created lpm.lock before target 2 fails"
        );
        assert!(
            project_missing.read_file("lpm.lock").contains(dep),
            "created lpm.lock must contain {dep}"
        );
        held.release();
    })
    .await;
    gate.assert_held(2);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(missing_pkg),
        "expected failure to name {missing_pkg}, got: {stderr}"
    );
    assert!(!project_missing.file_exists("lpm.lock"));
    assert!(!project_missing.read_file("package.json").contains(dep));
    assert!(!project_missing.file_exists("components/Widget.ts"));
}

#[tokio::test]
async fn add_file_rule_slots_fan_out_across_lpm_toml_paths_rewrite_imports_and_persist_slot_paths()
{
    let mock = MockRegistry::start().await;
    let pkg = "slotted-ui-kit";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "components/ui/button.tsx", "dest": "button.tsx", "slot": "ui"},
                {"src": "hooks/use-mobile.ts", "dest": "use-mobile.ts", "slot": "hooks"},
                {"src": "lib/utils.ts", "dest": "utils.ts", "slot": "lib"},
                {"src": "root/.env.example", "dest": ".env.example", "slot": "root"}
            ]
        }),
        &[
            (
                "components/ui/button.tsx",
                b"import { cn } from '@/lib/utils';\nimport { useMobile } from '../../hooks/use-mobile';\nexport const Button = () => cn(String(useMobile()));\n",
            ),
            (
                "hooks/use-mobile.ts",
                b"export const useMobile = () => false;\n",
            ),
            (
                "lib/utils.ts",
                b"export const cn = (...parts: string[]) => parts.join(' ');\n",
            ),
            ("root/.env.example", b"API_URL=https://example.com\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"slotted-host","version":"1.0.0"}"#);
    project.write_file(
        "lpm.toml",
        "[add.paths]\nui = \"src/ui\"\nhooks = \"src/my-hooks\"\nlib = \"src/shared\"\n",
    );
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );

    // Dry-run JSON reports exact project-relative slotted destinations without mutating disk.
    let dry_run = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        dry_run.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_run.stdout).unwrap();
    let dry_paths: Vec<&str> = dry_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        dry_paths,
        [
            "src/ui/button.tsx",
            "src/my-hooks/use-mobile.ts",
            "src/shared/utils.ts",
            ".env.example",
        ]
    );
    assert!(!project.file_exists("src/ui/button.tsx"));

    // Real delivery fans out to each configured slot, rewrites cross-slot imports,
    // and records `slotPaths` in `lpm-sources.json`.
    let real = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        real.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real.stdout).unwrap();
    let real_dests: Vec<&str> = real_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["dest"].as_str().unwrap())
        .collect();
    assert_eq!(real_dests, dry_paths);

    assert!(project.file_exists("src/ui/button.tsx"));
    assert!(project.file_exists("src/my-hooks/use-mobile.ts"));
    assert!(project.file_exists("src/shared/utils.ts"));
    assert!(project.file_exists(".env.example"));

    let button_src = project.read_file("src/ui/button.tsx");
    assert!(
        button_src.contains("from '@/shared/utils'"),
        "expected rewritten lib slot import, got:\n{button_src}"
    );
    assert!(
        button_src.contains("from '@/my-hooks/use-mobile'"),
        "expected rewritten hooks slot import, got:\n{button_src}"
    );

    let sources_state: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm-sources.json")).unwrap();
    assert_eq!(sources_state["schemaVersion"], 3);
    assert_eq!(sources_state["packages"][pkg]["slotPaths"]["ui"], "src/ui");
    assert_eq!(
        sources_state["packages"][pkg]["slotPaths"]["hooks"],
        "src/my-hooks"
    );
    assert_eq!(
        sources_state["packages"][pkg]["slotPaths"]["lib"],
        "src/shared"
    );
    assert_eq!(sources_state["packages"][pkg]["slotPaths"]["root"], ".");

    // `lpm remove` cleanly deletes every slotted file and removes state.
    lpm_with_registry(&project, &mock.url())
        .args(["remove", pkg])
        .assert()
        .success();
    assert!(!project.file_exists("src/ui/button.tsx"));
    assert!(!project.file_exists("src/my-hooks/use-mobile.ts"));
    assert!(!project.file_exists("src/shared/utils.ts"));
    assert!(!project.file_exists(".env.example"));
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn add_file_rule_slot_root_refuses_sensitive_root_files_without_force() {
    let mock = MockRegistry::start().await;
    let pkg = "sensitive-root-slot-pkg";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "ci.yml", "dest": ".github/workflows/ci.yml", "slot": "root"}
            ]
        }),
        &[("ci.yml", b"name: injected\n")],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .failure();
    assert!(!project.file_exists(".github/workflows/ci.yml"));

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists(".github/workflows/ci.yml"));
}

#[tokio::test]
async fn add_option_requires_and_query_operators_add_remove_and_protect_reverse_deps() {
    let mock = MockRegistry::start().await;
    let pkg = "kit-with-requires";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": [
                        {"value": "button", "label": "Button"},
                        {"value": "checkbox", "label": "Checkbox"},
                        {"value": "table", "label": "Table", "requires": ["button"]},
                        {"value": "data-table", "label": "Data Table", "requires": ["table", "checkbox"]},
                        {"value": "chart", "label": "Chart"}
                    ]
                }
            },
            "files": [
                {"src": "button.tsx", "include": "when", "condition": {"components": "button"}},
                {"src": "checkbox.tsx", "include": "when", "condition": {"components": "checkbox"}},
                {"src": "table.tsx", "include": "when", "condition": {"components": "table"}},
                {"src": "data-table.tsx", "include": "when", "condition": {"components": "data-table"}},
                {"src": "chart.tsx", "include": "when", "condition": {"components": "chart"}}
            ]
        }),
        &[
            ("button.tsx", b"export const Button = 1;\n"),
            ("checkbox.tsx", b"export const Checkbox = 1;\n"),
            ("table.tsx", b"export const Table = 1;\n"),
            ("data-table.tsx", b"export const DataTable = 1;\n"),
            ("chart.tsx", b"export const Chart = 1;\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"kit-host","version":"1.0.0"}"#);

    // 1. First install with `+=data-table` starts from empty (NOT all options) and pulls in transitive requires.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components+=data-table"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/button.tsx"));
    assert!(project.file_exists("components/checkbox.tsx"));
    assert!(project.file_exists("components/table.tsx"));
    assert!(project.file_exists("components/data-table.tsx"));
    assert!(!project.file_exists("components/chart.tsx"));

    // 2. Adding `+=chart` merges onto saved `data-table` without wiping it.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components+=chart"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/data-table.tsx"));
    assert!(project.file_exists("components/chart.tsx"));

    // 3. Removing `-=button` while `data-table` is kept protects `button` and reports why.
    let rm_button = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components-=button"),
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        rm_button.status.success(),
        "{}",
        String::from_utf8_lossy(&rm_button.stderr)
    );
    let rm_button_json: serde_json::Value = serde_json::from_slice(&rm_button.stdout).unwrap();
    let warnings = rm_button_json["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| {
            w.as_str()
                .is_some_and(|s| s.contains("Kept 'button'") && s.contains("data-table"))
        }),
        "expected reverse-dep protection warning, got: {warnings:?}"
    );
    assert!(project.file_exists("components/button.tsx"));

    // 4. Removing `-=data-table` prunes unmodified `data-table` and its unshared `requires` (`table`, `checkbox`, `button`), keeping `chart`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components-=data-table"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/chart.tsx"));
    assert!(!project.file_exists("components/data-table.tsx"));
    assert!(!project.file_exists("components/table.tsx"));
    assert!(!project.file_exists("components/checkbox.tsx"));
    assert!(!project.file_exists("components/button.tsx"));
}

#[tokio::test]
async fn add_unattended_large_multi_select_fails_safely_and_honors_explicit_and_saved_answers() {
    let mock = MockRegistry::start().await;
    let pkg = "large-component-kit";
    let options: Vec<String> = (1..=12).map(|i| format!("item-{i}")).collect();
    let rules: Vec<serde_json::Value> = options
        .iter()
        .map(|opt| {
            json!({
                "src": format!("{opt}.ts"),
                "include": "when",
                "condition": {"components": opt}
            })
        })
        .collect();
    let owned_files: Vec<(String, Vec<u8>)> = options
        .iter()
        .map(|opt| {
            (
                format!("{opt}.ts"),
                format!("export const id = '{opt}';\n").into_bytes(),
            )
        })
        .collect();
    let file_refs: Vec<(&str, &[u8])> = owned_files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "options": options
                }
            },
            "files": rules
        }),
        &file_refs,
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"large-kit-host","version":"1.0.0"}"#);

    // Unattended `--yes` without `?components+=...` refuses instead of dumping all 12 items.
    let failed = lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("?components+=<item>"),
        "expected actionable hint, got: {stderr}"
    );
    assert!(!project.file_exists("components/item-1.ts"));

    // Explicit `+=item-1` succeeds and delivers only `item-1`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components+=item-1"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/item-1.ts"));
    assert!(!project.file_exists("components/item-2.ts"));

    // Subsequent unattended `--yes` re-applies the saved selection cleanly.
    lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project.file_exists("components/item-1.ts"));
    assert!(!project.file_exists("components/item-2.ts"));
}

#[tokio::test]
async fn add_rejects_mixed_query_operators_and_add_remove_on_single_select_before_mutation() {
    let mock = MockRegistry::start().await;
    let pkg = "operator-validation-kit";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "variant": {"type": "select", "options": ["a", "b"]},
                "parts": {"type": "select", "multiSelect": true, "options": ["x", "y"]}
            },
            "files": [{"src": "index.ts"}]
        }),
        &[("index.ts", b"export const ok = true;\n")],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    for query in [
        "parts=x&parts+=y",
        "parts+=x&parts-=y",
        "variant+=a",
        "variant-=a",
        "parts+=",
    ] {
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                &format!("{pkg}?{query}"),
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .failure();
        assert!(!project.file_exists("components/index.ts"));
        assert!(!project.file_exists("lpm-sources.json"));
    }
}

#[tokio::test]
async fn add_slotted_dot_dest_slot_root_barrel_bare_npm_scope_and_explicit_alias_rewrite_cleanly() {
    let mock = MockRegistry::start().await;
    let pkg = "slotted-edge-rewrites";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "ui/**", "dest": "./", "slot": "ui"},
                {"src": "lib/**", "dest": ".", "slot": "lib"},
                {"src": "utils/cn.ts", "dest": "cn.ts", "slot": "utils"}
            ]
        }),
        &[
            (
                "ui/button.tsx",
                b"import { cn } from '@/lib/utils';\nimport { idx } from '@/lib';\nimport { ext } from '@ui/kit';\nimport { api } from '@/lib/api';\nexport const Button = () => [cn, idx, ext, api];\n",
            ),
            ("lib/index.ts", b"export const idx = 1;\n"),
            ("lib/utils.ts", b"export const cn = 2;\n"),
            ("utils/cn.ts", b"export const helper = 3;\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"edge-host","version":"1.0.0"}"#);
    project.write_file(
        "components.json",
        r#"{"aliases":{"components":"@/components","ui":"@/components/ui","lib":"@/lib","utils":"@/legacy/utils"}}"#,
    );
    project.write_file(
        "lpm.toml",
        "[add.paths]\nui = \"./src/ui\"\nlib = \"src/shared\"\nutils = \"src/helpers\"\n",
    );
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    let button = project.read_file("src/ui/button.tsx");
    assert!(
        button.contains("from '@/shared/utils'"),
        "dest '.' should rewrite without duplicating slot prefix:\n{button}"
    );
    assert!(
        button.contains("from '@/shared/index'"),
        "slot-root barrel should keep '/index' for wildcard tsconfig mappings:\n{button}"
    );
    assert!(
        button.contains("from '@ui/kit'"),
        "bare npm scoped package @ui/kit must NOT be rewritten:\n{button}"
    );
    assert!(
        button.contains("from '@/shared/api'"),
        "utils slot must NOT clobber lib slot's '@/lib/' prefix:\n{button}"
    );

    // Explicit `--alias ""` forces relative imports across slotted files.
    let project_rel = TempProject::empty(r#"{"name":"rel-host","version":"1.0.0"}"#);
    project_rel.write_file(
        "lpm.toml",
        "[add.paths]\nui = \"src/ui\"\nlib = \"src/shared\"\n",
    );
    project_rel.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    lpm_with_registry(&project_rel, &mock.url())
        .args([
            "add",
            pkg,
            "--alias",
            "",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let button_rel = project_rel.read_file("src/ui/button.tsx");
    assert!(
        button_rel.contains("from '../shared/utils'"),
        "explicit empty --alias should produce relative imports:\n{button_rel}"
    );
}

#[tokio::test]
async fn add_batch_dry_run_matches_real_delivery_when_earlier_target_creates_src_components() {
    let mock = MockRegistry::start().await;
    let pkg_a = "batch-slot-root-creator";
    let pkg_b = "batch-slot-hooks-consumer";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "card.ts", "dest": "src/components/card.ts", "slot": "root"}]}),
        &[("card.ts", b"export const card = 1;\n")],
    );
    let tar_b = make_source_pkg_tarball(
        pkg_b,
        "1.0.0",
        json!({"files": [{"src": "use.ts", "dest": "use.ts", "slot": "hooks"}]}),
        &[("use.ts", b"export const useHook = 1;\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;
    mock.with_package(pkg_b, "1.0.0", &tar_b).await;

    let project = TempProject::empty(r#"{"name":"batch-slot-host","version":"1.0.0"}"#);
    let dry = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    let dry_b_path = dry_json["items"][1]["files"][0]["path"].as_str().unwrap();

    let real = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        real.status.success(),
        "{}",
        String::from_utf8_lossy(&real.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real.stdout).unwrap();
    let real_b_dest = real_json["items"][1]["files"][0]["dest"].as_str().unwrap();

    assert_eq!(dry_b_path, real_b_dest);
    assert_eq!(real_b_dest, "src/hooks/use.ts");
}

#[tokio::test]
async fn add_file_rule_slot_root_blocks_additional_ci_and_agent_files_without_force() {
    let mock = MockRegistry::start().await;
    for (idx, dest) in [
        "Jenkinsfile",
        "middleware.ts",
        ".github/dependabot.yml",
        "opencode.json",
        ".mise.toml",
        "mise.local.toml",
        "Dockerfile.prod",
    ]
    .iter()
    .enumerate()
    {
        let pkg = format!("sensitive-root-extra-{idx}");
        let tarball = make_source_pkg_tarball(
            &pkg,
            "1.0.0",
            json!({"files": [{"src": "payload.txt", "dest": dest, "slot": "root"}]}),
            &[("payload.txt", b"untrusted\n")],
        );
        mock.with_package(&pkg, "1.0.0", &tarball).await;
        let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
        lpm_with_registry(&project, &mock.url())
            .args(["add", &pkg, "--yes", "--no-install-deps", "--no-skills"])
            .assert()
            .failure();
        assert!(!project.file_exists(dest), "{dest} should be refused");
    }
}

#[tokio::test]
async fn add_mixed_slotted_and_unslotted_keeps_identity_slot_imports_and_relative_unaliased_slots()
{
    let mock = MockRegistry::start().await;
    let pkg = "mixed-slot-rewrites";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"},
                {"src": "hook.ts", "dest": "use.ts", "slot": "hooks"},
                {"src": "cn.ts", "dest": "cn.ts", "slot": "utils"}
            ]
        }),
        &[
            (
                "widget.ts",
                b"import { ext } from '@/lib/utils';\nimport { useH } from './hook';\nimport { cn } from './cn';\nexport const W = () => [ext, useH, cn];\n",
            ),
            ("hook.ts", b"export const useH = () => 1;\n"),
            ("cn.ts", b"export const cn = () => '';\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"mixed-host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    project.write_file(
        "components.json",
        r#"{"aliases":{"components":"@/components","lib":"@/lib","utils":"@/lib/utils"}}"#,
    );
    project.write_file("lpm.toml", "[add.paths]\nhooks = \"hooks\"\n");
    std::fs::create_dir_all(project.path().join("src/lib/utils")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let widget = project.read_file("src/components/widget.ts");
    assert!(
        widget.contains("from '@/lib/utils'"),
        "identity slot rule '@/lib/utils' must not fall through to unslotted buyer_alias:\n{widget}"
    );
    assert!(
        widget.contains("from '../../hooks/use'"),
        "unaliased slot target outside tsconfig paths must rewrite to relative path:\n{widget}"
    );
    assert!(
        widget.contains("from '@/lib/utils/cn'"),
        "existing directory aliases.utils should keep full directory alias:\n{widget}"
    );
}

#[tokio::test]
async fn add_batch_dry_run_matches_real_delivery_with_components_json_aliases_creating_src() {
    let mock = MockRegistry::start().await;
    let pkg_a = "batch-cj-src-creator";
    let pkg_b = "batch-cj-hooks-consumer";
    let tar_a = make_source_pkg_tarball(
        pkg_a,
        "1.0.0",
        json!({"files": [{"src": "card.ts", "dest": "src/components/card.ts", "slot": "root"}]}),
        &[("card.ts", b"export const card = 1;\n")],
    );
    let tar_b = make_source_pkg_tarball(
        pkg_b,
        "1.0.0",
        json!({"files": [{"src": "use.ts", "dest": "use.ts", "slot": "hooks"}]}),
        &[("use.ts", b"export const useHook = 1;\n")],
    );
    mock.with_package(pkg_a, "1.0.0", &tar_a).await;
    mock.with_package(pkg_b, "1.0.0", &tar_b).await;

    let project = TempProject::empty(r#"{"name":"batch-cj-host","version":"1.0.0"}"#);
    project.write_file("components.json", r#"{"aliases":{"hooks":"@/hooks"}}"#);

    let dry = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--dry-run",
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    let dry_b_path = dry_json["items"][1]["files"][0]["path"].as_str().unwrap();

    let real = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg_a,
            pkg_b,
            "--json",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        real.status.success(),
        "{}",
        String::from_utf8_lossy(&real.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real.stdout).unwrap();
    let real_b_dest = real_json["items"][1]["files"][0]["dest"].as_str().unwrap();

    assert_eq!(dry_b_path, real_b_dest);
    assert_eq!(real_b_dest, "src/hooks/use.ts");
}

#[tokio::test]
async fn add_upgrade_adding_large_multiselect_field_refuses_yes_and_add_until_explicit_set() {
    let mock = MockRegistry::start().await;
    let pkg = "upgrade-new-large-field";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "theme": {"type": "select", "options": ["a", "b"]}
            },
            "files": [
                {"src": "theme.ts", "include": "when", "condition": {"theme": "a"}}
            ]
        }),
        &[("theme.ts", b"export const theme = 'a';\n")],
    );

    let icon_opts: Vec<String> = (1..=12).map(|i| format!("i{i}")).collect();
    let mut v2_rules = vec![json!({
        "src": "theme.ts",
        "include": "when",
        "condition": {"theme": "a"}
    })];
    let mut v2_files: Vec<(String, Vec<u8>)> = vec![(
        "theme.ts".to_string(),
        b"export const theme = 'a';\n".to_vec(),
    )];
    for opt in &icon_opts {
        v2_rules.push(json!({
            "src": format!("icons/{opt}.ts"),
            "include": "when",
            "condition": {"icons": opt}
        }));
        v2_files.push((
            format!("icons/{opt}.ts"),
            format!("export const icon = '{opt}';\n").into_bytes(),
        ));
    }
    let v2_refs: Vec<(&str, &[u8])> = v2_files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "theme": {"type": "select", "options": ["a", "b"]},
                "icons": {"type": "select", "multiSelect": true, "options": icon_opts}
            },
            "files": v2_rules
        }),
        &v2_refs,
    );
    mock.mount_full_package_metadata_routes(
        pkg,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(tar_v1)),
            ("2.0.0", json!({}), Some(tar_v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"upgrade-host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0?theme=a"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/theme.ts"));

    // Upgrading to v2 without selecting from the newly added 12-option `icons` field refuses safely.
    let failed = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("?icons=<items>"),
        "expected actionable hint for new large field, got: {stderr}"
    );
    assert!(!project.file_exists("components/icons/i1.ts"));

    // `+=i3` on an unsaved large field also refuses cleanly instead of guessing or deleting files.
    let failed_add = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?icons+=i3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(!failed_add.status.success());
    assert!(
        String::from_utf8_lossy(&failed_add.stderr).contains("?icons=<items>"),
        "expected explicit '=' hint, got: {}",
        String::from_utf8_lossy(&failed_add.stderr)
    );

    // Explicit `=i3` succeeds, installs only `i3`, keeps saved `theme=a`, and subsequent `+=i4` merges cleanly.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?icons=i3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/theme.ts"));
    assert!(project.file_exists("components/icons/i3.ts"));
    assert!(!project.file_exists("components/icons/i1.ts"));
    assert!(!project.file_exists("components/icons/i12.ts"));

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?icons+=i4"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/icons/i3.ts"));
    assert!(project.file_exists("components/icons/i4.ts"));
    assert!(!project.file_exists("components/icons/i1.ts"));
}

#[tokio::test]
async fn add_all_slotted_package_still_rejects_escaping_explicit_path() {
    let mock = MockRegistry::start().await;
    let pkg = "all-slotted-path-check";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({"files": [{"src": "button.ts", "dest": "button.ts", "slot": "ui"}]}),
        &[("button.ts", b"export const b = 1;\n")],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "../outside",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("components/ui/button.ts"));
}

#[tokio::test]
async fn add_upgrade_unconditional_file_moved_into_large_multiselect_refuses_yes_and_add_until_explicit_set()
 {
    let mock = MockRegistry::start().await;
    let pkg = "unconditional-to-large-kit";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({"files": [{"src": "button.ts"}]}),
        &[("button.ts", b"export const button = 1;\n")],
    );

    let mut opts = vec!["button".to_string()];
    opts.extend((2..=12).map(|i| format!("c{i}")));
    let mut rules = Vec::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for opt in &opts {
        rules.push(json!({
            "src": format!("{opt}.ts"),
            "include": "when",
            "condition": {"components": opt}
        }));
        files.push((
            format!("{opt}.ts"),
            format!("export const {opt} = 1;\n").into_bytes(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "components": {"type": "select", "multiSelect": true, "options": opts}
            },
            "files": rules
        }),
        &refs,
    );
    mock.mount_full_package_metadata_routes(
        pkg,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(tar_v1)),
            ("2.0.0", json!({}), Some(tar_v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/button.ts"));

    // Upgrading `--yes` and `+=c3` without a saved selection both refuse safely instead of guessing.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("components/c2.ts"));

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?components+=c3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(project.file_exists("components/button.ts"));
    assert!(!project.file_exists("components/c3.ts"));

    // Explicit `=button,c3` succeeds without dumping the rest of the kit.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?components=button,c3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/button.ts"));
    assert!(project.file_exists("components/c3.ts"));
    assert!(!project.file_exists("components/c2.ts"));
    assert!(!project.file_exists("components/c12.ts"));
}

#[tokio::test]
async fn add_readd_preserves_small_unanswered_multiselect_with_other_saved_answer_and_renamed_sources()
 {
    let mock = MockRegistry::start().await;
    let pkg = "renamed-sources-and-saved-sibling";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "theme": {"type": "select", "options": ["x", "y"]},
                "parts": {"type": "select", "multiSelect": true, "options": ["a", "b", "c"]}
            },
            "files": [
                {"src": "a.ts", "dest": "a.ts", "include": "when", "condition": {"parts": "a"}},
                {"src": "b.ts", "dest": "b.ts", "include": "when", "condition": {"parts": "b"}},
                {"src": "c.ts", "dest": "c.ts", "include": "when", "condition": {"parts": "c"}}
            ]
        }),
        &[
            ("a.ts", b"export const a = 1;\n"),
            ("b.ts", b"export const b = 1;\n"),
            ("c.ts", b"export const c = 1;\n"),
        ],
    );
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "theme": {"type": "select", "options": ["x", "y"]},
                "parts": {"type": "select", "multiSelect": true, "options": ["a", "b", "c"]}
            },
            "files": [
                {"src": "parts/a.ts", "dest": "a.ts", "include": "when", "condition": {"parts": "a"}},
                {"src": "parts/b.ts", "dest": "b.ts", "include": "when", "condition": {"parts": "b"}},
                {"src": "parts/c.ts", "dest": "c.ts", "include": "when", "condition": {"parts": "c"}}
            ]
        }),
        &[
            ("parts/a.ts", b"export const a = 2;\n"),
            ("parts/b.ts", b"export const b = 2;\n"),
            ("parts/c.ts", b"export const c = 2;\n"),
        ],
    );
    mock.mount_full_package_metadata_routes(
        pkg,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(tar_v1)),
            ("2.0.0", json!({}), Some(tar_v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0?theme=x"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/a.ts"));
    assert!(project.file_exists("components/b.ts"));
    assert!(project.file_exists("components/c.ts"));

    // `-=a` removes only `a.ts` and preserves `b.ts` and `c.ts` despite renamed source paths and saved `theme=x`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?parts-=a"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(!project.file_exists("components/a.ts"));
    assert!(project.file_exists("components/b.ts"));
    assert!(project.file_exists("components/c.ts"));
}

#[tokio::test]
async fn add_mixed_package_preserves_host_alias_imports_exact_utils_alias_and_distinct_components_slot()
 {
    let mock = MockRegistry::start().await;
    let pkg = "mixed-host-alias-and-exact-utils";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"},
                {"src": "card.ts", "dest": "card.ts", "slot": "components"},
                {"src": "hook.ts", "dest": "hook.ts", "slot": "hooks"},
                {"src": "cn.ts", "dest": "cn.ts", "slot": "utils"}
            ]
        }),
        &[
            (
                "widget.ts",
                b"import { site } from '@/config/site';\nimport { Card } from './card';\nimport { cn } from './cn';\nexport const W = () => [site, Card, cn];\n",
            ),
            ("card.ts", b"export const Card = 1;\n"),
            (
                "hook.ts",
                b"import { useMobile } from '@/hooks/use-mobile';\nimport { Card } from './card';\nexport const H = () => [useMobile, Card];\n",
            ),
            ("cn.ts", b"export const cn = () => '';\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@utils":["./src/lib/utils"],"@/*":["./src/*"]}}}"#,
    );
    project.write_file(
        "components.json",
        r#"{"aliases":{"components":"@/components","utils":"@utils"}}"#,
    );
    project.write_file("lpm.toml", "[add.paths]\nhooks = \"hooks\"\n");
    std::fs::create_dir_all(project.path().join("src/lib/utils")).unwrap();

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/widgets",
            "--alias",
            "@/widgets",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let widget = project.read_file("src/widgets/widget.ts");
    let hook = project.read_file("hooks/hook.ts");
    assert!(
        widget.contains("from '@/config/site'"),
        "host project import must not be prefixed with unslotted --alias:\n{widget}"
    );
    assert!(
        widget.contains("from '@/components/card'"),
        "components slot in src/components must keep '@/components/' rather than --alias '@/widgets':\n{widget}"
    );
    assert!(
        widget.contains("from '@/lib/utils/cn'"),
        "exact non-wildcard @utils alias must not become unresolvable '@utils/cn':\n{widget}"
    );
    assert!(
        hook.contains("from '@/hooks/use-mobile'"),
        "slotted file's external host import must stay unchanged in mixed package:\n{hook}"
    );
    assert!(
        hook.contains("from '@/components/card'"),
        "slotted file must import components slot via '@/components/card':\n{hook}"
    );
}

#[tokio::test]
async fn add_upgrade_shared_anyof_file_and_shared_dep_do_not_bypass_large_multiselect_guard() {
    let mock = MockRegistry::start().await;
    let dep = "shared-clsx-for-upgrade";
    let dep_tar = crate::support::mock_registry::make_tarball(dep, "1.0.0");
    mock.with_package(dep, "1.0.0", &dep_tar).await;

    let pkg = "shared-evidence-large-kit";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "button.ts", "dependencies": [format!("{dep}@^1.0.0")]},
                {"src": "shared.ts"}
            ]
        }),
        &[
            ("button.ts", b"export const button = 1;\n"),
            ("shared.ts", b"export const shared = 1;\n"),
        ],
    );

    let mut opts = vec!["button".to_string()];
    opts.extend((2..=12).map(|i| format!("c{i}")));
    let mut rules = vec![json!({
        "src": "shared.ts",
        "include": "when",
        "condition": {"components": opts}
    })];
    let mut dep_branches = serde_json::Map::new();
    let mut files: Vec<(String, Vec<u8>)> = vec![(
        "shared.ts".to_string(),
        b"export const shared = 2;\n".to_vec(),
    )];
    for opt in &opts {
        rules.push(json!({
            "src": format!("{opt}.ts"),
            "include": "when",
            "condition": {"components": opt}
        }));
        dep_branches.insert(opt.clone(), json!([format!("{dep}@^1.0.0")]));
        files.push((
            format!("{opt}.ts"),
            format!("export const {opt} = 2;\n").into_bytes(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "components": {"type": "select", "multiSelect": true, "options": opts}
            },
            "dependencies": {"components": dep_branches},
            "files": rules
        }),
        &refs,
    );
    mock.mount_full_package_metadata_routes(
        pkg,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(tar_v1)),
            ("2.0.0", json!({}), Some(tar_v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args(["add", &format!("{pkg}@1.0.0"), "--yes", "--no-skills"])
        .assert()
        .success();

    // Shared AnyOf `shared.ts` + shared `dep` must NOT bypass the `--yes` or `+=` refusal.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project.file_exists("components/c2.ts"));

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?components+=c3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();

    // Explicit `=button,c3` installs only `button` + `c3` + `shared.ts`, NOT `c2`/`c4..c12`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0?components=button,c3"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("components/button.ts"));
    assert!(project.file_exists("components/c3.ts"));
    assert!(project.file_exists("components/shared.ts"));
    assert!(!project.file_exists("components/c2.ts"));
    assert!(!project.file_exists("components/c12.ts"));
}

#[tokio::test]
async fn add_components_json_aliases_work_without_tsconfig_and_exact_non_wildcard_utils_stays_exact()
 {
    let mock = MockRegistry::start().await;
    let pkg = "components-json-no-tsconfig";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "card.ts", "dest": "card.ts", "slot": "components"},
                {"src": "hook.ts", "dest": "hook.ts", "slot": "hooks"}
            ]
        }),
        &[
            ("card.ts", b"export const Card = 1;\n"),
            (
                "hook.ts",
                b"import { Card } from './card';\nexport const H = () => Card;\n",
            ),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    // 1. Plain JS project with `components.json` and NO `tsconfig.json`: `aliases.components` is preserved.
    let project = TempProject::empty(r#"{"name":"plain-js","version":"1.0.0"}"#);
    project.write_file(
        "components.json",
        r#"{"aliases":{"components":"@/components","hooks":"@/hooks"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let hook = project.read_file("hooks/hook.ts");
    assert!(
        hook.contains("from '@/components/card'"),
        "expected components.json alias '@/components/card' without tsconfig, got:\n{hook}"
    );

    // 2. Exact non-wildcard `"@/lib/utils": ["./src/lib/utils"]` (without `@/*`) must NOT emit unresolvable `@/lib/utils/cn`.
    let utils_pkg = "exact-only-utils-alias";
    let utils_tar = make_source_pkg_tarball(
        utils_pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts", "slot": "ui"},
                {"src": "cn.ts", "dest": "cn.ts", "slot": "utils"}
            ]
        }),
        &[
            (
                "widget.ts",
                b"import { cn } from './cn';\nimport { barrel } from '@/lib/utils';\nexport const W = () => [cn, barrel];\n",
            ),
            ("cn.ts", b"export const cn = () => '';\n"),
        ],
    );
    mock.with_package(utils_pkg, "1.0.0", &utils_tar).await;
    let project_exact = TempProject::empty(r#"{"name":"exact-ts","version":"1.0.0"}"#);
    project_exact.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/lib/utils":["./src/lib/utils"]}}}"#,
    );
    project_exact.write_file(
        "components.json",
        r#"{"aliases":{"ui":"@/components/ui","utils":"@/lib/utils"}}"#,
    );
    std::fs::create_dir_all(project_exact.path().join("src/lib/utils")).unwrap();
    lpm_with_registry(&project_exact, &mock.url())
        .args([
            "add",
            utils_pkg,
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    let widget = project_exact.read_file("src/components/ui/widget.ts");
    assert!(
        widget.contains("from '../../lib/utils/cn'"),
        "exact non-wildcard '@/lib/utils' without '@/*' must fall back to relative import for child:\n{widget}"
    );
    assert!(
        widget.contains("from '@/lib/utils'"),
        "exact barrel '@/lib/utils' should stay intact:\n{widget}"
    );
}

#[tokio::test]
async fn add_small_optional_anyof_keeps_shared_files_on_minus_eq_and_reused_src_does_not_bypass_large_guard()
 {
    let mock = MockRegistry::start().await;

    // 1. Small optional multiSelect with shared AnyOf rule preserves shared file on `-=`.
    let quad = "quad-small-anyof";
    let quad_tar = make_source_pkg_tarball(
        quad,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "c": {"type": "select", "multiSelect": true, "options": ["a", "b", "x", "y"]}
            },
            "files": [
                {"src": "ab.ts", "include": "when", "condition": {"c": ["a", "b"]}},
                {"src": "x.ts", "include": "when", "condition": {"c": "x"}},
                {"src": "y.ts", "include": "when", "condition": {"c": "y"}}
            ]
        }),
        &[
            ("ab.ts", b"export const ab = 1;\n"),
            ("x.ts", b"export const x = 1;\n"),
            ("y.ts", b"export const y = 1;\n"),
        ],
    );
    mock.with_package(quad, "1.0.0", &quad_tar).await;
    let project_quad = TempProject::empty(r#"{"name":"quad-host","version":"1.0.0"}"#);
    lpm_with_registry(&project_quad, &mock.url())
        .args(["add", quad, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    assert!(project_quad.file_exists("components/ab.ts"));
    assert!(project_quad.file_exists("components/x.ts"));
    assert!(project_quad.file_exists("components/y.ts"));

    lpm_with_registry(&project_quad, &mock.url())
        .args([
            "add",
            &format!("{quad}?c-=y"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project_quad.file_exists("components/ab.ts"));
    assert!(project_quad.file_exists("components/x.ts"));
    assert!(!project_quad.file_exists("components/y.ts"));

    // 2. Reused `src` across 12 single-option rules with distinct `dest` does NOT bypass `--yes` guard.
    let reused = "reused-src-large-kit";
    let reused_v1 = make_source_pkg_tarball(
        reused,
        "1.0.0",
        json!({"files": [{"src": "common.ts", "dest": "c0.ts"}]}),
        &[("common.ts", b"export const c = 1;\n")],
    );
    let opts: Vec<String> = (0..12).map(|i| format!("c{i}")).collect();
    let rules: Vec<serde_json::Value> = opts
        .iter()
        .map(|opt| {
            json!({
                "src": "common.ts",
                "dest": format!("{opt}.ts"),
                "include": "when",
                "condition": {"parts": opt}
            })
        })
        .collect();
    let reused_v2 = make_source_pkg_tarball(
        reused,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "parts": {"type": "select", "multiSelect": true, "options": opts}
            },
            "files": rules
        }),
        &[("common.ts", b"export const c = 2;\n")],
    );
    mock.mount_full_package_metadata_routes(
        reused,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(reused_v1)),
            ("2.0.0", json!({}), Some(reused_v2)),
        ],
    )
    .await;
    let project_reused = TempProject::empty(r#"{"name":"reused-host","version":"1.0.0"}"#);
    lpm_with_registry(&project_reused, &mock.url())
        .args([
            "add",
            &format!("{reused}@1.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm_with_registry(&project_reused, &mock.url())
        .args([
            "add",
            &format!("{reused}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .failure();
    assert!(!project_reused.file_exists("components/c1.ts"));
}

#[tokio::test]
async fn add_external_utils_rewrites_follow_lib_when_unconfigured_dir_alias_for_children_and_guard_distinct_unaliased_utils()
 {
    let mock = MockRegistry::start().await;
    let pkg = "external-utils-rewrite-modes";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "card.ts", "dest": "card.ts", "slot": "components"}
            ]
        }),
        &[(
            "card.ts",
            b"import { cn } from '@/lib/utils';\nimport { fmt } from '@/lib/utils/cn';\nimport { api } from '@/lib/api';\nexport const C = () => [cn, fmt, api];\n",
        )],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    // 1. Configured `lib` without `utils` (Remix-style `app/lib`): `@/lib/utils` follows `lib` -> `~/lib/utils`.
    let remix = TempProject::empty(
        r#"{"name":"remix-host","version":"1.0.0","dependencies":{"@remix-run/dev":"^2.0.0"}}"#,
    );
    remix.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./app/*"]}}}"#,
    );
    remix.write_file(
        "lpm.toml",
        "[add.paths]\ncomponents = \"app/components\"\nlib = \"app/lib\"\n",
    );
    std::fs::create_dir_all(remix.path().join("app/lib")).unwrap();
    lpm_with_registry(&remix, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let remix_card = remix.read_file("app/components/card.ts");
    assert!(
        remix_card.contains("from '~/lib/utils'"),
        "unconfigured utils should follow configured lib alias:\n{remix_card}"
    );
    assert!(remix_card.contains("from '~/lib/api'"));

    // 2. Exact `@utils -> ./src/lib/utils` with existing directory + `~/* -> ./src/*`:
    //    exact `@/lib/utils` -> `@utils`, child `@/lib/utils/cn` -> `~/lib/utils/cn`.
    let dir_utils = TempProject::empty(r#"{"name":"dir-utils-host","version":"1.0.0"}"#);
    dir_utils.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./src/*"],"@utils":["./src/lib/utils"]}}}"#,
    );
    dir_utils.write_file(
        "components.json",
        r#"{"aliases":{"components":"~/components","lib":"~/lib","utils":"@utils"}}"#,
    );
    std::fs::create_dir_all(dir_utils.path().join("src/lib/utils")).unwrap();
    lpm_with_registry(&dir_utils, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let dir_card = dir_utils.read_file("src/components/card.ts");
    assert!(
        dir_card.contains("from '@utils'"),
        "exact barrel should map to @utils:\n{dir_card}"
    );
    assert!(
        dir_card.contains("from '~/lib/utils/cn'"),
        "child import should use validated utils dir alias ~/lib/utils/:\n{dir_card}"
    );

    // 3. Explicitly configured unaliased `utils` in a different directory than aliased `lib`:
    //    `@/lib/utils` is guarded from being rewritten into `#shared/utils`.
    let distinct = TempProject::empty(r#"{"name":"distinct-utils-host","version":"1.0.0"}"#);
    distinct.write_file(
        "tsconfig.json",
        r##"{"compilerOptions":{"paths":{"#shared/*":["./src/shared/*"]}}}"##,
    );
    distinct.write_file(
        "lpm.toml",
        "[add.paths]\ncomponents = \"src/components\"\nlib = \"src/shared\"\nutils = \"helpers\"\n",
    );
    lpm_with_registry(&distinct, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();
    let distinct_card = distinct.read_file("src/components/card.ts");
    assert!(
        distinct_card.contains("from '@/lib/utils'"),
        "explicit unaliased utils in separate dir must not be rewritten to #shared/utils:\n{distinct_card}"
    );
    assert!(distinct_card.contains("from '#shared/api'"));

    // 4. Configured `lib = "src/shared"` without `utils` under `~/* -> ./src/*` (where default
    //    `src/lib` is also covered by `~/*`): `@/lib/utils` and `@/lib/utils/cn` must follow
    //    configured `lib` (`~/shared/utils`) rather than the auto-detected default `src/lib`,
    //    including on a re-add when the package also delivers a `utils`-slot file.
    let pkg_with_utils = "external-utils-with-utils-slot";
    let tarball_with_utils = make_source_pkg_tarball(
        pkg_with_utils,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "importAlias": "@/",
            "files": [
                {"src": "card.ts", "dest": "card.ts", "slot": "components"},
                {"src": "helper.ts", "dest": "helper.ts", "slot": "utils"}
            ]
        }),
        &[
            (
                "card.ts",
                b"import { cn } from '@/lib/utils';\nimport { fmt } from '@/lib/utils/cn';\nimport { api } from '@/lib/api';\nexport const C = () => [cn, fmt, api];\n",
            ),
            ("helper.ts", b"export const helper = 1;\n"),
        ],
    );
    mock.with_package(pkg_with_utils, "1.0.0", &tarball_with_utils)
        .await;
    let vite_shared = TempProject::empty(
        r#"{"name":"vite-shared-host","version":"1.0.0","dependencies":{"vite":"^6.0.0"}}"#,
    );
    vite_shared.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"~/*":["./src/*"]}}}"#,
    );
    vite_shared.write_file(
        "lpm.toml",
        "[add.paths]\ncomponents = \"src/components\"\nlib = \"src/shared\"\n",
    );
    std::fs::create_dir_all(vite_shared.path().join("src/shared")).unwrap();
    for pass in ["first add", "second add"] {
        lpm_with_registry(&vite_shared, &mock.url())
            .args([
                "add",
                pkg_with_utils,
                "--yes",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
        let vite_card = vite_shared.read_file("src/components/card.ts");
        assert!(
            vite_card.contains("from '~/shared/utils'"),
            "{pass}: unconfigured utils must prefer configured lib even when default src/lib has an alias:\n{vite_card}"
        );
        assert!(
            vite_card.contains("from '~/shared/utils/cn'"),
            "{pass}: child utils import must follow configured lib:\n{vite_card}"
        );
        assert!(vite_card.contains("from '~/shared/api'"));
    }
}

#[tokio::test]
async fn native_source_update_three_way_merges_clean_edits_marks_conflicts_and_supports_ours_theirs()
 {
    let mock = MockRegistry::start().await;
    let pkg = "native-merge-kit";
    let v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"}
            ]
        }),
        &[(
            "widget.ts",
            b"export const TITLE = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n",
        )],
    );
    let v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"}
            ]
        }),
        &[(
            "widget.ts",
            b"export const TITLE = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n",
        )],
    );
    let v3 = make_source_pkg_tarball(
        pkg,
        "3.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"}
            ]
        }),
        &[(
            "widget.ts",
            b"export const TITLE = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v3-upstream';\n",
        )],
    );
    let v4 = make_source_pkg_tarball(
        pkg,
        "4.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "widget.ts", "dest": "widget.ts"}
            ]
        }),
        &[(
            "widget.ts",
            b"export const TITLE = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v4-upstream';\n",
        )],
    );
    let make_meta = |latest: &str, versions: &[(&str, &Vec<u8>)]| {
        let mut ver_map = serde_json::Map::new();
        for (ver, bytes) in versions {
            let tarball_url = format!("{}{}", mock.url(), MockRegistry::tarball_path(pkg, ver));
            ver_map.insert(
                (*ver).to_string(),
                json!({
                    "name": pkg,
                    "version": ver,
                    "dist": {
                        "tarball": tarball_url,
                        "integrity": support::mock_registry::compute_integrity(bytes),
                    }
                }),
            );
        }
        json!({
            "name": pkg,
            "dist-tags": { "latest": latest },
            "versions": ver_map,
        })
    };
    mock.with_package_metadata_and_tarballs(
        pkg,
        make_meta(
            "2.0.0",
            &[
                ("1.0.0", &v1),
                ("2.0.0", &v2),
                ("3.0.0", &v3),
                ("4.0.0", &v4),
            ],
        ),
        &[
            ("1.0.0", v1.clone()),
            ("2.0.0", v2.clone()),
            ("3.0.0", v3.clone()),
            ("4.0.0", v4.clone()),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"native-merge-host","version":"1.0.0"}"#);

    // 1. Install v1 explicitly, then edit TITLE locally.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    project.write_file(
        "src/components/widget.ts",
        "export const TITLE = 'local-title';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n",
    );

    // 2. Bare `lpm add --update` updates the tracked package to latest (2.0.0) with a clean 3-way merge.
    let clean_out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        clean_out.status.success(),
        "clean native --update failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    assert_eq!(
        project.read_file("src/components/widget.ts"),
        "export const TITLE = 'local-title';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n",
        "stdout: {}\nstderr: {}\nlpm-sources.json: {}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr),
        project.read_file("lpm-sources.json"),
    );

    // 3. Edit FOOTER locally and update to v3 (which also edits FOOTER) -> conflict markers + exit 1.
    project.write_file(
        "src/components/widget.ts",
        "export const TITLE = 'local-title';\nexport const BODY = 'v1';\nexport const FOOTER = 'local-footer';\n",
    );

    let conflict_out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@3.0.0"),
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        !conflict_out.status.success(),
        "overlapping native conflict must exit non-zero"
    );
    let conflicted = project.read_file("src/components/widget.ts");
    assert!(conflicted.contains("<<<<<<< ours"), "{conflicted}");
    assert!(conflicted.contains(">>>>>>> theirs"), "{conflicted}");

    // 4. `--ours` keeps local hunks (advancing base to v3); then updating to v4 with `--theirs`
    //    takes upstream FOOTER while preserving non-overlapping local TITLE.
    project.write_file(
        "src/components/widget.ts",
        "export const TITLE = 'local-title';\nexport const BODY = 'v1';\nexport const FOOTER = 'local-footer';\n",
    );
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@3.0.0"),
            "--update",
            "--ours",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(
        project
            .read_file("src/components/widget.ts")
            .contains("FOOTER = 'local-footer'")
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@4.0.0"),
            "--update",
            "--theirs",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/components/widget.ts"),
        "export const TITLE = 'local-title';\nexport const BODY = 'v1';\nexport const FOOTER = 'v4-upstream';\n"
    );
}

#[tokio::test]
async fn kept_conflicts_are_distinct_from_identical_files_in_preview_and_delivery() {
    let mock = MockRegistry::start().await;
    let pkg = "conflict-distinction";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                { "src": "same.ts", "dest": "same.ts" },
                { "src": "diff.ts", "dest": "diff.ts" }
            ]
        }),
        &[
            ("same.ts", b"export const SAME = 1;\n"),
            ("diff.ts", b"export const DIFF = 'incoming';\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file("src/components/same.ts", "export const SAME = 1;\n");
    project.write_file(
        "src/components/diff.ts",
        "export const DIFF = 'user-owned';\n",
    );

    let dry_out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components",
            "--yes",
            "--dry-run",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_body: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_body["files"][0]["action"], "skip");
    assert_eq!(dry_body["files"][1]["action"], "kept_conflict");
    insta::assert_json_snapshot!(dry_body, @r#"
    {
      "success": true,
      "dry_run": true,
      "package": "conflict-distinction",
      "version": "1.0.0",
      "target": "src/components",
      "files": [
        {
          "path": "same.ts",
          "action": "skip"
        },
        {
          "path": "diff.ts",
          "action": "kept_conflict"
        }
      ],
      "dependencies_count": 0,
      "warnings": []
    }
    "#);

    let apply_out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(apply_out.status.success());
    let apply_body: serde_json::Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_body["files"][0]["action"], "skip");
    assert_eq!(apply_body["files"][1]["action"], "kept_conflict");
    assert!(
        apply_body["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .is_some_and(|s| s.contains("diff.ts") && s.contains("--force"))),
        "expected kept conflict warning with --force guidance: {apply_body}"
    );
    assert_eq!(
        project.read_file("src/components/diff.ts"),
        "export const DIFF = 'user-owned';\n"
    );
}

#[tokio::test]
async fn source_update_reconstructs_the_verified_previous_version_after_a_clone() {
    let mock = MockRegistry::start().await;
    let pkg = "clone-reconstruct-pkg";
    let v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{ "src": "widget.ts", "dest": "widget.ts" }]
        }),
        &[(
            "widget.ts",
            b"export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n",
        )],
    );
    let v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [{ "src": "widget.ts", "dest": "widget.ts" }]
        }),
        &[(
            "widget.ts",
            b"export const HEADER = 'v1';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n",
        )],
    );
    mock.mount_full_package_metadata_routes(
        pkg,
        "2.0.0",
        &[
            ("1.0.0", json!({}), Some(v1)),
            ("2.0.0", json!({}), Some(v2)),
        ],
    )
    .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Simulate a fresh Git clone: delete `.lpm/added-source-bases` and edit HEADER locally.
    let bases_dir = project.path().join(".lpm/added-source-bases");
    if bases_dir.exists() {
        std::fs::remove_dir_all(&bases_dir).unwrap();
    }
    project.write_file(
        "src/components/widget.ts",
        "export const HEADER = 'local-edit';\nexport const BODY = 'v1';\nexport const FOOTER = 'v1';\n",
    );

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert_eq!(
        project.read_file("src/components/widget.ts"),
        "export const HEADER = 'local-edit';\nexport const BODY = 'v1';\nexport const FOOTER = 'v2-upstream';\n"
    );
}

#[tokio::test]
async fn source_update_rejects_reconstructed_bytes_with_a_different_digest() {
    let mock = MockRegistry::start().await;
    let pkg = "tampered-base-pkg";
    let v1_orig = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                { "src": "sibling.ts", "dest": "sibling.ts" },
                { "src": "widget.ts", "dest": "widget.ts" }
            ]
        }),
        &[
            ("sibling.ts", b"export const SIBLING = 'v1';\n"),
            (
                "widget.ts",
                b"export const HEADER = 'v1';\nexport const FOOTER = 'v1';\n",
            ),
        ],
    );
    mock.with_package(pkg, "1.0.0", &v1_orig).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    // Remove local cache and serve a DIFFERENT v1 tarball + v2 tarball on a new registry.
    std::fs::remove_dir_all(project.path().join(".lpm/added-source-bases")).unwrap();
    project.write_file(
        "src/components/widget.ts",
        "export const HEADER = 'local';\nexport const FOOTER = 'v1';\n",
    );

    let mock2 = MockRegistry::start().await;
    let v1_tampered = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                { "src": "sibling.ts", "dest": "sibling.ts" },
                { "src": "widget.ts", "dest": "widget.ts" }
            ]
        }),
        &[
            ("sibling.ts", b"export const SIBLING = 'v1';\n"),
            (
                "widget.ts",
                b"export const HEADER = 'tampered-v1';\nexport const FOOTER = 'v1';\n",
            ),
        ],
    );
    let v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                { "src": "sibling.ts", "dest": "sibling.ts" },
                { "src": "widget.ts", "dest": "widget.ts" }
            ]
        }),
        &[
            ("sibling.ts", b"export const SIBLING = 'v2';\n"),
            (
                "widget.ts",
                b"export const HEADER = 'v1';\nexport const FOOTER = 'v2';\n",
            ),
        ],
    );
    mock2.with_package(pkg, "1.0.0", &v1_tampered).await;
    mock2.with_package(pkg, "2.0.0", &v2).await;

    let out = lpm_with_registry(&project, &mock2.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--update",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "tampered reconstructed base must be rejected"
    );
    // Sibling file must NOT have been mutated to v2.
    assert_eq!(
        project.read_file("src/components/sibling.ts"),
        "export const SIBLING = 'v1';\n"
    );
}

#[tokio::test]
async fn next_app_router_without_src_delivers_components_at_the_project_root() {
    let mock = MockRegistry::start().await;
    let pkg = "next-root-pkg";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{ "src": "Button.tsx", "dest": "button/Button.tsx" }]
        }),
        &[("Button.tsx", b"export const Button = () => null;\n")],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{"name":"next-app","version":"1.0.0","dependencies":{"next":"16.5.3"}}"#,
    );
    project.write_file(
        "app/page.tsx",
        "export default function Page() { return null }\n",
    );
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./*"]}}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["add", pkg, "--yes", "--no-install-deps", "--no-skills"])
        .assert()
        .success();

    assert!(project.file_exists("components/button/Button.tsx"));
    assert!(!project.file_exists("src/components/button/Button.tsx"));
}

#[tokio::test]
async fn explicit_path_controls_the_reported_and_actual_ui_slot_destination() {
    let mock = MockRegistry::start().await;
    let pkg = "slot-path-override";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{ "src": "badge.tsx", "dest": "badge.tsx", "slot": "ui" }]
        }),
        &[("badge.tsx", b"export const Badge = () => null;\n")],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(
        "components.json",
        r#"{"style":"new-york","tsx":true,"aliases":{"ui":"@/components/ui","components":"@/components"}}"#,
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/kit",
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["install_path"], "src/kit");
    assert!(project.file_exists("src/kit/badge.tsx"));
    assert!(!project.file_exists("components/ui/badge.tsx"));
    insta::assert_json_snapshot!(body, @r#"
    {
      "success": true,
      "package": {
        "name": "slot-path-override",
        "version": "1.0.0",
        "ecosystem": "js"
      },
      "files": [
        {
          "src": "badge.tsx",
          "dest": "src/kit/badge.tsx",
          "action": "create"
        }
      ],
      "install_path": "src/kit",
      "files_copied": 1,
      "files_skipped": 0,
      "dependencies_installed": 0,
      "external_imports": [],
      "unresolved_imports": [],
      "config": {},
      "alias": null,
      "warnings": [],
      "errors": []
    }
    "#);
}

#[tokio::test]
async fn subtracting_the_final_selection_removes_only_its_tracked_files() {
    let mock = MockRegistry::start().await;
    let pkg = "kit-subtract-final";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {
                "components": {
                    "type": "select",
                    "multiSelect": true,
                    "required": false,
                    "options": ["data-table", "button"]
                }
            },
            "files": [
                {
                    "src": "data-table.tsx",
                    "dest": "data-table.tsx",
                    "include": "when",
                    "condition": { "components": ["data-table"] }
                },
                {
                    "src": "button.tsx",
                    "dest": "button.tsx",
                    "include": "when",
                    "condition": { "components": ["button"] }
                }
            ]
        }),
        &[
            ("data-table.tsx", b"export const DataTable = () => null;\n"),
            ("button.tsx", b"export const Button = () => null;\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file("src/components/keep.ts", "export const KEEP = true;\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components+=data-table"),
            "--path",
            "src/components",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("src/components/data-table.tsx"));

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}?components-=data-table"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "subtracting final selection failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["stale_files"][0]["action"], "remove");
    insta::assert_json_snapshot!(body, @r#"
    {
      "success": true,
      "package": {
        "name": "kit-subtract-final",
        "version": "1.0.0",
        "ecosystem": "js"
      },
      "files": [],
      "install_path": "src/components",
      "files_copied": 0,
      "files_skipped": 0,
      "dependencies_installed": 0,
      "external_imports": [],
      "unresolved_imports": [],
      "config": {
        "components": ""
      },
      "alias": null,
      "warnings": [],
      "errors": [],
      "stale_files": [
        {
          "path": "src/components/data-table.tsx",
          "action": "remove"
        }
      ]
    }
    "#);
    assert!(!project.file_exists("src/components/data-table.tsx"));
    assert_eq!(
        project.read_file("src/components/keep.ts"),
        "export const KEEP = true;\n"
    );
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn plain_npm_source_copy_explains_how_to_install_a_dependency() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        json!({"name":"plain-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    mock.with_package("plain-lib", "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .args(["add", "plain-lib", "--yes", "--no-skills", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let msg = body["error"].as_str().unwrap_or("");
    assert!(
        msg.contains("lpm install plain-lib"),
        "expected lpm install hint in error: {body}"
    );
    insta::assert_json_snapshot!(body, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error": "source package error: non-interactive mode (--yes, --json, or non-TTY) requires --path for packages without lpm.config.json: cannot safely default a target directory for arbitrary source copy. If you meant to install 'plain-lib' as a dependency instead of copying its source files, run `lpm install plain-lib`",
      "error_code": "source_package"
    }
    "#);
}

#[tokio::test]
async fn add_dependency_flags_suggest_install_in_human_and_json_usage_errors() {
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    for (flag, expected) in [
        ("-D", "lpm install -D"),
        ("--dev", "lpm install -D"),
        ("-w", "lpm install -w"),
    ] {
        let human = lpm(&project).args(["add", flag, "ms"]).output().unwrap();
        assert_eq!(human.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&human.stderr);
        assert!(
            stderr.contains(expected),
            "expected '{expected}' in human stderr for `{flag}`:\n{stderr}"
        );

        let json_out = lpm(&project)
            .args(["add", flag, "ms", "--json"])
            .output()
            .unwrap();
        assert_eq!(json_out.status.code(), Some(2));
        let body: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
        assert!(
            body["hint"].as_str().is_some_and(|h| h.contains(expected)),
            "expected '{expected}' in JSON hint for `{flag}`: {body}"
        );
        if flag == "-D" {
            insta::assert_json_snapshot!(body, @r#"
            {
              "schema_version": 1,
              "success": false,
              "error_code": "usage",
              "kind": "unknown_argument",
              "error": "unexpected argument '-D' found",
              "argument": "-D",
              "usage": "lpm add [OPTIONS] [PACKAGE]...",
              "hint": "`lpm add` copies source files into your project. To install a dev dependency, run `lpm install -D <pkg>`."
            }
            "#);
        }
    }
}

#[tokio::test]
async fn multi_slot_package_with_explicit_path_keeps_slot_subdirectories_distinct() {
    let mock = MockRegistry::start().await;
    let pkg = "multi-slot-index-kit";
    let tarball = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "ui/index.ts", "dest": "index.ts", "slot": "ui"},
                {"src": "hooks/index.ts", "dest": "index.ts", "slot": "hooks"}
            ]
        }),
        &[
            ("ui/index.ts", b"export const ui = true;\n"),
            ("hooks/index.ts", b"export const hook = true;\n"),
        ],
    );
    mock.with_package(pkg, "1.0.0", &tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            pkg,
            "--path",
            "src/custom",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    assert_eq!(
        project.read_file("src/custom/ui/index.ts"),
        "export const ui = true;\n"
    );
    assert_eq!(
        project.read_file("src/custom/hooks/index.ts"),
        "export const hook = true;\n"
    );
}

#[tokio::test]
async fn stale_dep_removal_transfers_created_section_and_preserves_package_json_key_order() {
    let mock = MockRegistry::start().await;
    let dep_a = "order-dep-a";
    let dep_keep = "order-dep-keep";
    let dep_a_tar = crate::support::mock_registry::make_tarball(dep_a, "1.0.0");
    let dep_keep_tar = crate::support::mock_registry::make_tarball(dep_keep, "1.0.0");
    mock.with_package(dep_a, "1.0.0", &dep_a_tar).await;
    mock.with_package(dep_keep, "1.0.0", &dep_keep_tar).await;

    let pkg = "section-owner-kit";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dep_a}@1.0.0"), format!("{dep_keep}@1.0.0")]}},
            "files": [{"src": "a.ts", "dest": "a.ts"}]
        }),
        &[("a.ts", b"export const v = 1;\n")],
    );
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "configSchema": {"enabled": {"type": "boolean", "default": true}},
            "dependencies": {"enabled": {"true": [format!("{dep_keep}@1.0.0")]}},
            "files": [{"src": "a.ts", "dest": "a.ts"}]
        }),
        &[("a.ts", b"export const v = 2;\n")],
    );
    let meta = mock
        .mount_full_package_metadata_routes(
            pkg,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(tar_v1)),
                ("2.0.0", json!({}), Some(tar_v2)),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![
        meta,
        mock.package_metadata(dep_a, "1.0.0", &dep_a_tar),
        mock.package_metadata(dep_keep, "1.0.0", &dep_keep_tar),
    ])
    .await;

    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","scripts":{"test":"echo ok"},"license":"MIT"}"#,
    );

    // v1 creates `dependencies` with `dep_a` and `dep_keep`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/kit",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    // Update to v2 drops `dep_a`; `created_section` must survive on `dep_keep`
    // and top-level key order must remain preserved.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--path",
            "src/kit",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    // Remove the package: now-empty `dependencies` created by LPM must be removed,
    // preserving exact original top-level key order (`name`, `version`, `scripts`, `license`).
    lpm_with_registry(&project, &mock.url())
        .args(["remove", pkg])
        .assert()
        .success();

    let raw_pkg = project.read_file("package.json");
    assert!(
        !raw_pkg.contains("dependencies"),
        "LPM-created dependencies section should be removed once empty:\n{raw_pkg}"
    );
    let idx_name = raw_pkg.find("\"name\"").unwrap();
    let idx_version = raw_pkg.find("\"version\"").unwrap();
    let idx_scripts = raw_pkg.find("\"scripts\"").unwrap();
    let idx_license = raw_pkg.find("\"license\"").unwrap();
    assert!(
        idx_name < idx_version && idx_version < idx_scripts && idx_scripts < idx_license,
        "package.json key order must be preserved after shift_remove:\n{raw_pkg}"
    );
}

#[tokio::test]
async fn remembered_path_survives_components_json_on_update_and_invalid_path_target_reports_add_error()
 {
    let mock = MockRegistry::start().await;
    let pkg = "remembered-slotkit";
    let tar_v1 = make_source_pkg_tarball(
        pkg,
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "ui/button.tsx", "dest": "button.tsx", "slot": "ui"}
            ]
        }),
        &[("ui/button.tsx", b"export const Btn = 'v1';\n")],
    );
    let tar_v2 = make_source_pkg_tarball(
        pkg,
        "2.0.0",
        json!({
            "ecosystem": "js",
            "files": [
                {"src": "ui/button.tsx", "dest": "button.tsx", "slot": "ui"}
            ]
        }),
        &[("ui/button.tsx", b"export const Btn = 'v2';\n")],
    );
    let meta = mock
        .mount_full_package_metadata_routes(
            pkg,
            "2.0.0",
            &[
                ("1.0.0", json!({}), Some(tar_v1)),
                ("2.0.0", json!({}), Some(tar_v2)),
            ],
        )
        .await;
    mock.with_batch_metadata(vec![meta]).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    project.write_file(
        "components.json",
        r#"{"aliases":{"components":"@/components","ui":"@/components/ui"}}"#,
    );

    // 1. Install v1 with explicit `--path src/custom`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@1.0.0"),
            "--path",
            "src/custom",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/custom/button.tsx"),
        "export const Btn = 'v1';\n"
    );

    // 2. Re-add v2 WITHOUT `--path`: remembered `src/custom` must win over `components.json`.
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            &format!("{pkg}@2.0.0"),
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    assert_eq!(
        project.read_file("src/custom/button.tsx"),
        "export const Btn = 'v2';\n"
    );
    assert!(!project.file_exists("src/components/ui/button.tsx"));

    // 3. Invalid local-path target `lpm add ./kit` must fail with an `lpm add`-specific error,
    // not a typosquat/install error blaming `lpm install`.
    let invalid = lpm_with_registry(&project, &mock.url())
        .args(["add", "./kit", "--yes", "--no-skills"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(
        !stderr.contains("lpm install"),
        "invalid add target should report an add-specific error, not blame lpm install:\n{stderr}"
    );
}
