#[allow(unused_imports)]
use crate::support;

use serde_json::json;
use sha2::{Digest, Sha256};
use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{
    LOCK_CONTENTION_MARKER_ENV, TempProject, lpm, lpm_spawnable, lpm_with_registry,
    wait_for_lock_contention,
};

/// The source package record: `lpm-sources.json`, or the earlier
/// `.lpm/added-sources.json` an older version wrote until a write replaces it.
fn source_record_text(project: &TempProject) -> String {
    if project.file_exists("lpm-sources.json") {
        project.read_file("lpm-sources.json")
    } else {
        project.read_file(".lpm/added-sources.json")
    }
}

fn read_source_record(project: &TempProject) -> serde_json::Value {
    serde_json::from_str(&source_record_text(project)).unwrap()
}

fn source_record_exists(project: &TempProject) -> bool {
    project.file_exists("lpm-sources.json") || project.file_exists(".lpm/added-sources.json")
}

/// Where `lpm add` keeps its copy of a file it overwrote.
fn source_backup_path(package: &str, manifest_path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(package.as_bytes());
    hasher.update([0]);
    hasher.update(manifest_path.as_bytes());
    format!(
        ".lpm/added-source-backups/{}.bak",
        hex::encode(hasher.finalize())
    )
}

fn digest(content: &[u8]) -> String {
    format!("sha256-{}", hex::encode(Sha256::digest(content)))
}

fn write_source_state(project: &TempProject, packages: serde_json::Value) {
    project.write_file(
        ".lpm/added-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schema_version": 2,
            "packages": packages,
        }))
        .unwrap(),
    );
}

fn write_source_state_v3(project: &TempProject, packages: serde_json::Value) {
    project.write_file(
        ".lpm/added-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schema_version": 3,
            "packages": packages,
        }))
        .unwrap(),
    );
}

fn source_file_key(files: &serde_json::Value, path: &str) -> String {
    files
        .as_object()
        .expect("tracked files object")
        .keys()
        .find(|key| std::path::Path::new(key) == std::path::Path::new(path))
        .unwrap_or_else(|| panic!("missing tracked source file {path}: {files}"))
        .clone()
}

fn created_file(content: &[u8]) -> serde_json::Value {
    json!({
        "installed_digest": digest(content),
        "action": "create",
    })
}

fn write_materialized_package_skill(
    project: &TempProject,
    package: &str,
    skill: &str,
    content: &str,
) {
    let directory = format!(".lpm/skills/{package}");
    project.write_file(&format!("{directory}/{skill}.md"), content);
    project.write_file(
        &format!("{directory}/.lpm-package-skills.json"),
        &serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "package": package,
            "version": "1.0.0",
            "skills": {
                skill: hex::encode(Sha256::digest(content.as_bytes()))
            }
        }))
        .unwrap(),
    );
}

fn write_owned_cursor_link(project: &TempProject, package: &str, skill: &str) {
    let rules = project.path().join(".cursor/rules");
    std::fs::create_dir_all(&rules).unwrap();
    let link = rules.join(format!("{package}--{skill}.md"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(format!("../../.lpm/skills/{package}/{skill}.md"), link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(
        project
            .path()
            .join(format!(".lpm/skills/{package}/{skill}.md")),
        link,
    )
    .unwrap();
}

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

    let mut extras: Vec<(String, Vec<u8>)> = Vec::new();
    extras.push(("lpm.config.json".to_string(), lpm_config_bytes));
    for (rel, bytes) in source_files {
        extras.push(((*rel).to_string(), bytes.to_vec()));
    }
    let extras_borrowed: Vec<(&str, &[u8])> = extras
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();

    make_tarball_from_pkg_json(pkg_json, &extras_borrowed)
}

#[test]
fn remove_json_cleans_source_package_paths_and_editor_links() {
    let project = TempProject::empty(r#"{"name":"remove-test","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "build", "# Widget skill\n");
    project.write_file(
        "components/widget/index.ts",
        "export const widget = true;\n",
    );
    write_owned_cursor_link(&project, "owner.widget", "build");
    write_source_state(
        &project,
        json!({
            "@lpm.dev/owner.widget": {
                "files": {
                    "components/widget/index.ts": created_file(b"export const widget = true;\n")
                },
                "skillPackageShort": "owner.widget"
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "owner.widget", "--json"])
        .output()
        .expect("failed to run lpm remove --json");

    assert!(
        output.status.success(),
        "lpm remove --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("remove --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["package"], serde_json::json!("owner.widget"));
    let editor_path = ".cursor/rules/owner.widget--build.md";
    assert_eq!(
        std::path::Path::new(envelope["removed"][2].as_str().unwrap()),
        std::path::Path::new(editor_path),
    );
    envelope["removed"][2] = json!(editor_path);
    assert_eq!(
        envelope["removed"],
        serde_json::json!([
            "components/widget/index.ts",
            ".lpm/skills/owner.widget/",
            ".cursor/rules/owner.widget--build.md"
        ])
    );

    insta::assert_json_snapshot!("remove_json_envelope_cleans_source_package_paths", envelope);

    assert!(
        !project.file_exists(".lpm/skills/owner.widget/build.md"),
        "remove must delete the package skills directory"
    );
    assert!(
        !project.file_exists("components/widget/index.ts"),
        "remove must delete copied source files from common target directories"
    );
    assert!(
        !project.file_exists(".cursor/rules/owner.widget--build.md"),
        "remove must clean editor-integrated Cursor skill links for the package"
    );
}

#[test]
fn json_remove_refuses_a_source_record_from_a_newer_lpm_as_a_source_package_error() {
    let project = TempProject::empty(r#"{"name":"remove-test","version":"1.0.0"}"#);
    let record = r#"{"schemaVersion":99,"packages":{}}"#;
    project.write_file("lpm-sources.json", record);

    let output = lpm(&project)
        .args(["remove", "owner.widget", "--json"])
        .output()
        .expect("failed to run lpm remove --json");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "source_package", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("uses schema version 99"),
        "{envelope}"
    );
    assert_eq!(project.read_file("lpm-sources.json"), record);
}

#[test]
fn remove_human_output_uses_slim_done_line_and_stderr_only_paths() {
    let project = TempProject::empty(r#"{"name":"remove-test","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "build", "# Widget skill\n");
    project.write_file(
        "components/widget/index.ts",
        "export const widget = true;\n",
    );
    write_owned_cursor_link(&project, "owner.widget", "build");
    write_source_state(
        &project,
        json!({
            "@lpm.dev/owner.widget": {
                "files": {
                    "components/widget/index.ts": created_file(b"export const widget = true;\n")
                },
                "skillPackageShort": "owner.widget"
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "owner.widget"])
        .output()
        .expect("failed to run lpm remove");

    assert!(
        output.status.success(),
        "lpm remove failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human remove should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Removing tracked source files for owner.widget"),
        "remove should start with the slim removal phase, got:\n{stderr}"
    );
    assert!(
        stderr.contains("- .lpm/skills/owner.widget/")
            && stderr.contains("- components/widget/index.ts")
            && stderr.contains("- .cursor/rules/owner.widget--build.md")
            && stderr.contains("✓ Removed package skill directory"),
        "remove should report every removed path on stderr, got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Done · removed 3 paths in "),
        "remove should use the timed slim terminus, got:\n{stderr}"
    );
    assert!(
        stderr.contains(".lpm/skills/owner.widget/")
            && stderr.contains("components/widget/index.ts"),
        "remove should keep the removed path list on stderr, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from remove stderr, got:\n{stderr}"
    );
}

#[test]
fn rm_alias_uses_slim_warning_and_exits_zero_when_no_files_match() {
    let project = TempProject::empty(r#"{"name":"remove-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["rm", "owner.widget"])
        .output()
        .expect("failed to run lpm rm");

    assert!(
        output.status.success(),
        "lpm rm must exit zero when nothing matches"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human rm should not write to stdout when nothing matches, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("! No tracked source files found for owner.widget"),
        "expected slim missing-files warning, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from rm stderr, got:\n{stderr}"
    );
}

#[tokio::test]
async fn remove_reverses_manifest_tracked_custom_path_add_for_bare_package() {
    let mock = MockRegistry::start().await;
    let source_tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{ "src": "Foo.tsx" }]
        }),
        &[("Foo.tsx", b"export const Foo = () => null;\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &source_tarball)
        .await;

    let project =
        TempProject::empty(r#"{"name":"remove-test","version":"1.0.0","dependencies":{}}"#);

    let add_output = lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--path",
            "custom/widgets",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm add for manifest-backed remove test");

    assert!(
        add_output.status.success(),
        "lpm add failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add_output.stdout),
        String::from_utf8_lossy(&add_output.stderr),
    );
    assert!(
        project.file_exists("custom/widgets/Foo.tsx"),
        "add must copy the source file into the custom path before remove runs"
    );

    let remove_output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("failed to run lpm remove --json after add");

    assert!(
        remove_output.status.success(),
        "lpm remove --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove_output.stdout),
        String::from_utf8_lossy(&remove_output.stderr),
    );

    let stdout = String::from_utf8_lossy(&remove_output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("remove --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["package"], serde_json::json!("source-pkg"));
    assert!(
        envelope["removed"]
            .as_array()
            .is_some_and(|removed| removed.iter().any(|value| value
                .as_str()
                .is_some_and(|path| std::path::Path::new(path)
                    == std::path::Path::new("custom/widgets/Foo.tsx")))),
        "remove must report the manifest-tracked custom file path, got: {envelope}"
    );
    assert!(
        !project.file_exists("custom/widgets/Foo.tsx"),
        "remove must delete the manifest-tracked custom path file"
    );
    assert!(
        !project.path().join("custom/widgets").exists() && !project.path().join("custom").exists(),
        "remove must prune only the empty directories created by the matching add"
    );
}

#[test]
fn remove_without_source_state_preserves_unowned_matching_directories_and_skills() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/source-pkg/index.ts", "user source\n");
    project.write_file(".lpm/skills/source-pkg/guide.md", "user skill\n");

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("run remove without source state");

    assert!(output.status.success());
    assert_eq!(
        project.read_file("components/source-pkg/index.ts"),
        "user source\n"
    );
    assert_eq!(
        project.read_file(".lpm/skills/source-pkg/guide.md"),
        "user skill\n"
    );
}

#[test]
fn remove_rejects_an_absolute_tracked_path_without_deleting_outside_the_project() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("outside.ts");
    std::fs::write(&outside_file, b"outside\n").unwrap();
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    (outside_file.to_string_lossy().to_string()): created_file(b"outside\n"),
                }
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("run remove with forged absolute path");

    assert!(!output.status.success());
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"outside\n");
}

#[test]
fn remove_rejects_forged_directory_ownership_before_mutating_files() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("managed/Source.ts", "managed\n");
    std::fs::create_dir(project.path().join("user-owned")).unwrap();
    project.write_file(
        ".lpm/added-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schema_version": 3,
            "packages": {
                "source-pkg": {
                    "files": {
                        "managed/Source.ts": created_file(b"managed\n")
                    },
                    "createdDirectories": ["managed", "user-owned"]
                }
            }
        }))
        .unwrap(),
    );
    let state_before = source_record_text(&project);

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove with forged directory ownership");

    assert!(!output.status.success());
    assert_eq!(project.read_file("managed/Source.ts"), "managed\n");
    assert!(project.path().join("user-owned").is_dir());
    assert_eq!(source_record_text(&project), state_before);
}

#[test]
fn remove_preserves_an_owned_directory_when_its_tracked_descendant_is_already_missing() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir(project.path().join("user-owned")).unwrap();
    write_source_state_v3(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "user-owned/missing.ts": created_file(b"managed\n")
                },
                "createdDirectories": ["user-owned"]
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert!(project.path().join("user-owned").is_dir());
}

#[cfg(unix)]
#[test]
fn remove_rolls_back_when_owned_directory_cleanup_fails_and_succeeds_on_retry() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("legacy/nested/Source.ts", "managed\n");
    write_source_state_v3(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "legacy/nested/Source.ts": created_file(b"managed\n")
                },
                "createdDirectories": ["legacy", "legacy/nested"]
            }
        }),
    );
    let state_before = source_record_text(&project);
    let legacy = project.path().join("legacy");
    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o555)).unwrap();

    let first = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove while the owned parent is not writable");

    assert!(!first.status.success());
    assert_eq!(project.read_file("legacy/nested/Source.ts"), "managed\n");
    assert_eq!(source_record_text(&project), state_before);

    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert!(!legacy.exists());
    assert!(!source_record_exists(&project));
}

#[test]
fn remove_transfers_shared_directory_ownership_before_the_original_owner() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("shared/nested/value.ts", "shared\n");
    write_source_state_v3(
        &project,
        json!({
            "source-a": {
                "files": {"shared/nested/value.ts": created_file(b"shared\n")},
                "createdDirectories": ["shared", "shared/nested"]
            },
            "source-b": {
                "files": {"shared/nested/value.ts": created_file(b"shared\n")}
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    let state: serde_json::Value = read_source_record(&project);
    assert_eq!(
        state["packages"]["source-b"]["createdDirectories"],
        json!(["shared", "shared/nested"])
    );

    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();
    assert!(!project.path().join("shared").exists());
}

#[test]
fn remove_cleans_shared_directories_when_the_non_owner_is_removed_first() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("shared/nested/value.ts", "shared\n");
    write_source_state_v3(
        &project,
        json!({
            "source-a": {
                "files": {"shared/nested/value.ts": created_file(b"shared\n")},
                "createdDirectories": ["shared", "shared/nested"]
            },
            "source-b": {
                "files": {"shared/nested/value.ts": created_file(b"shared\n")}
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();
    assert!(project.file_exists("shared/nested/value.ts"));

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    assert!(!project.path().join("shared").exists());
}

#[test]
fn remove_retained_files_keep_only_their_relevant_directory_ownership() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("owned/kept/user-edited.ts", "user edit\n");
    project.write_file("owned/removed/managed.ts", "managed\n");
    write_source_state_v3(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "owned/kept/user-edited.ts": created_file(b"original managed\n"),
                    "owned/removed/managed.ts": created_file(b"managed\n")
                },
                "createdDirectories": ["owned", "owned/kept", "owned/removed"]
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    let state: serde_json::Value = read_source_record(&project);
    assert_eq!(
        state["packages"]["source-pkg"]["createdDirectories"],
        json!(["owned", "owned/kept"])
    );
    assert!(project.file_exists("owned/kept/user-edited.ts"));
    assert!(!project.path().join("owned/removed").exists());
}

#[cfg(unix)]
#[test]
fn remove_rejects_a_linked_tracked_parent_without_deleting_the_link_target() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("outside.ts"), b"outside\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), project.path().join("linked")).unwrap();
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "linked/outside.ts": created_file(b"outside\n"),
                }
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("run remove through linked parent");

    assert!(!output.status.success());
    assert_eq!(
        std::fs::read(outside.path().join("outside.ts")).unwrap(),
        b"outside\n"
    );
}

#[test]
fn remove_preserves_a_tracked_created_file_that_the_user_modified() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/Source.ts", "user edit\n");
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "components/Source.ts": created_file(b"installed\n"),
                }
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("remove modified source");

    assert!(output.status.success());
    assert_eq!(project.read_file("components/Source.ts"), "user edit\n");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["preserved"], json!(["components/Source.ts"]));
}

#[test]
fn remove_preserves_version_one_files_without_destructive_provenance() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/legacy.ts", "legacy\n");
    project.write_file(
        ".lpm/added-sources.json",
        r#"{"schema_version":1,"packages":{"source-pkg":{"files":["components/legacy.ts"]}}}"#,
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove version-one state");

    assert!(output.status.success());
    assert_eq!(project.read_file("components/legacy.ts"), "legacy\n");
}

#[tokio::test]
async fn remove_restores_the_original_file_after_a_tracked_overwrite() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(
            project.path().join("custom/Source.ts"),
            std::fs::Permissions::from_mode(0o751),
        )
        .unwrap();
    }
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = std::fs::metadata(project.path().join("custom/Source.ts"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o751);
    }
}

#[tokio::test]
async fn remove_preserves_a_tracked_overwrite_that_the_user_modified() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    project.write_file("custom/Source.ts", "user edit\n");
    let state_before = source_record_text(&project);

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("remove modified overwrite");

    assert!(output.status.success());
    assert_eq!(project.read_file("custom/Source.ts"), "user edit\n");
    let state_after: serde_json::Value = read_source_record(&project);
    let state_before: serde_json::Value = serde_json::from_str(&state_before).unwrap();
    let files_before = &state_before["packages"]["source-pkg"]["files"];
    let key = source_file_key(files_before, "custom/Source.ts");
    assert_eq!(
        state_after["packages"]["source-pkg"]["files"][&key],
        files_before[&key]
    );
}

#[tokio::test]
async fn remove_rejects_a_tampered_overwrite_backup_before_mutating_the_destination() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    let state: serde_json::Value = read_source_record(&project);
    let files = &state["packages"]["source-pkg"]["files"];
    let key = source_file_key(files, "custom/Source.ts");
    let backup = &source_backup_path("source-pkg", "custom/Source.ts");
    assert!(files[&key]["originalDigest"].is_string());
    project.write_file(backup, "tampered\n");

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove with tampered backup");

    assert!(!output.status.success());
    assert_eq!(project.read_file("custom/Source.ts"), "installed\n");
    assert_eq!(project.read_file(backup), "tampered\n");
}

#[tokio::test]
async fn remove_restores_the_original_when_the_managed_overwrite_is_missing() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    std::fs::remove_file(project.path().join("custom/Source.ts")).unwrap();

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
}

#[tokio::test]
async fn remove_rejects_a_forged_overwrite_backup_path_before_mutating_files() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    let outside = tempfile::tempdir().unwrap();
    let outside_backup = outside.path().join("outside.bak");
    std::fs::write(&outside_backup, b"outside\n").unwrap();
    // Only the earlier `.lpm/added-sources.json` recorded backup paths.
    let record = read_source_record(&project);
    let file = &record["packages"]["source-pkg"]["files"]["custom/Source.ts"];
    std::fs::remove_file(project.path().join("lpm-sources.json")).unwrap();
    project.write_file(
        ".lpm/added-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schema_version": 3,
            "packages": {"source-pkg": {"files": {"custom/Source.ts": {
                "source": file["source"],
                "installed_digest": file["digest"],
                "action": "overwrite",
                "backup_path": outside_backup,
                "backup_digest": file["originalDigest"],
            }}}}
        }))
        .unwrap(),
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove with forged backup path");

    assert!(!output.status.success());
    assert_eq!(project.read_file("custom/Source.ts"), "installed\n");
    assert_eq!(std::fs::read(&outside_backup).unwrap(), b"outside\n");
}

#[test]
fn remove_reads_the_earlier_record_and_replaces_it_with_lpm_sources_json() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/a.ts", "a\n");
    project.write_file("components/b.ts", "b\n");
    write_source_state_v3(
        &project,
        json!({
            "source-a": {"files": {"components/a.ts": created_file(b"a\n")}},
            "source-b": {"files": {"components/b.ts": created_file(b"b\n")}},
        }),
    );

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();

    assert!(!project.file_exists("components/a.ts"));
    assert!(!project.file_exists(".lpm/added-sources.json"));
    let record = read_source_record(&project);
    assert_eq!(record["schemaVersion"], 1);
    assert_eq!(
        record["packages"]["source-b"]["files"]["components/b.ts"]["digest"],
        digest(b"b\n")
    );
}

#[tokio::test]
async fn remove_keeps_an_overwritten_file_whose_original_is_on_another_machine() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    project.write_file("custom/Created.ts", "unrelated\n");
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    std::fs::remove_dir_all(project.path().join(".lpm/added-source-backups")).unwrap();

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("remove without the local backup");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("custom/Source.ts"), "installed\n");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["originalsElsewhere"],
        json!(["custom/Source.ts"]),
        "{envelope}"
    );
    assert!(!source_record_exists(&project));
}

#[test]
fn remove_preserves_a_file_still_tracked_by_another_source_package() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("components/shared.ts", "shared\n");
    write_source_state(
        &project,
        json!({
            "source-a": {"files": {"components/shared.ts": created_file(b"shared\n")}},
            "source-b": {"files": {"components/shared.ts": created_file(b"shared\n")}},
        }),
    );

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();

    assert_eq!(project.read_file("components/shared.ts"), "shared\n");
    let state: serde_json::Value = read_source_record(&project);
    assert!(state["packages"].get("source-a").is_none());
    assert!(
        state["packages"]["source-b"]["files"]
            .get("components/shared.ts")
            .is_some()
    );
}

#[tokio::test]
async fn remove_unwinds_overlapping_overwrites_in_reverse_delivery_order() {
    let mock = MockRegistry::start().await;
    let lower_tarball = make_source_pkg_tarball(
        "source-a",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"lower\n")],
    );
    let upper_tarball = make_source_pkg_tarball(
        "source-b",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"upper\n")],
    );
    mock.with_package("source-a", "1.0.0", &lower_tarball).await;
    mock.with_package("source-b", "1.0.0", &upper_tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");

    for package in ["source-a", "source-b"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--path",
                "custom",
                "--no-skills",
                "--no-install-deps",
            ])
            .assert()
            .success();
    }

    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();
    assert_eq!(project.read_file("custom/Source.ts"), "lower\n");

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
}

#[test]
fn remove_preflight_failure_keeps_earlier_tracked_files_and_state_unchanged() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("a.ts", "first\n");
    std::fs::create_dir(project.path().join("z-directory")).unwrap();
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "a.ts": created_file(b"first\n"),
                    "z-directory": created_file(b"not a file"),
                }
            }
        }),
    );
    let original_state = source_record_text(&project);

    let output = lpm(&project)
        .args(["remove", "source-pkg"])
        .output()
        .expect("remove with invalid later path");

    assert!(!output.status.success());
    assert_eq!(project.read_file("a.ts"), "first\n");
    assert_eq!(source_record_text(&project), original_state);
}

#[test]
fn remove_deletes_an_unchanged_exclusively_owned_dependency() {
    let project = TempProject::empty(
        r#"{"name":"host","version":"1.0.0","dependencies":{"dep":"^1.0.0","kept":"^2.0.0"}}"#,
    );
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "dependencies": {
                    "dep": {"spec": "^1.0.0", "section": "dependencies", "inserted": true}
                }
            }
        }),
    );

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("remove source-owned dependency");
    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["dependenciesRemoved"], json!(["dep"]));
    insta::assert_json_snapshot!("remove_json_deletes_source_owned_dependency", envelope);

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(manifest["dependencies"].get("dep").is_none());
    assert_eq!(manifest["dependencies"]["kept"], "^2.0.0");
}

#[test]
fn remove_deletes_an_owned_dependency_from_a_package_json_with_a_byte_order_mark() {
    let project = TempProject::empty(
        "\u{FEFF}{\"name\":\"host\",\"version\":\"1.0.0\",\"dependencies\":{\"dep\":\"^1.0.0\",\"kept\":\"^2.0.0\"}}",
    );
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "dependencies": {
                    "dep": {"spec": "^1.0.0", "section": "dependencies", "inserted": true}
                }
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    let manifest: serde_json::Value = serde_json::from_str(
        project
            .read_file("package.json")
            .trim_start_matches('\u{FEFF}'),
    )
    .unwrap();
    assert!(manifest["dependencies"].get("dep").is_none());
    assert_eq!(manifest["dependencies"]["kept"], "^2.0.0");
}

#[test]
fn remove_preserves_a_source_owned_dependency_that_the_user_changed() {
    let project =
        TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{"dep":"^2.0.0"}}"#);
    write_source_state(
        &project,
        json!({
            "source-pkg": {
                "dependencies": {
                    "dep": {"spec": "^1.0.0", "section": "dependencies", "inserted": true}
                }
            }
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"]["dep"], "^2.0.0");
}

#[test]
fn remove_transfers_dependency_ownership_to_another_source_package() {
    let project =
        TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{"dep":"^1.0.0"}}"#);
    write_source_state(
        &project,
        json!({
            "source-a": {"dependencies": {"dep": {
                "spec": "^1.0.0", "section": "dependencies", "inserted": true
            }}},
            "source-b": {"dependencies": {"dep": {
                "spec": "^1.0.0", "section": "dependencies", "inserted": false
            }}},
        }),
    );

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["dependencies"]["dep"], "^1.0.0");
    let state: serde_json::Value = read_source_record(&project);
    assert_eq!(
        state["packages"]["source-b"]["dependencies"]["dep"]["inserted"],
        true
    );
}

#[test]
fn remove_rejects_a_skill_directory_not_bound_to_the_recorded_package() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file(".lpm/skills/owner.victim/guide.md", "victim\n");
    write_source_state(
        &project,
        json!({
            "@lpm.dev/owner.source": {"skillPackageShort": "owner.victim"}
        }),
    );

    let output = lpm(&project)
        .args(["remove", "@lpm.dev/owner.source"])
        .output()
        .expect("remove with forged skill identity");

    assert!(!output.status.success());
    assert_eq!(
        project.read_file(".lpm/skills/owner.victim/guide.md"),
        "victim\n"
    );
}

#[test]
fn remove_waits_for_the_same_project_install_lock_as_add() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("tracked.ts", "tracked\n");
    write_source_state(
        &project,
        json!({
            "source-pkg": {"files": {"tracked.ts": created_file(b"tracked\n")}}
        }),
    );
    let lock_path = lpm_common::project_install_lock(project.path());
    let transaction_lock = lpm_common::acquire_exclusive_lock(&lock_path).unwrap();
    let marker_path = project.home().join("remove-lock-contention");
    let mut command = lpm_spawnable(&project);
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["remove", "source-pkg"]);
    let mut child = command.spawn().expect("spawn contending remove");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    assert!(project.file_exists("tracked.ts"));
    drop(transaction_lock);

    let output = child.wait_with_output().expect("finish contending remove");
    assert!(output.status.success());
    assert!(!project.file_exists("tracked.ts"));
}

#[test]
fn remove_from_a_workspace_member_waits_for_the_workspace_install_lock() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );
    project.write_file("packages/app/tracked.ts", "tracked\n");
    project.write_file(
        "packages/app/.lpm/added-sources.json",
        &serde_json::to_string_pretty(&json!({
            "schema_version": 2,
            "packages": {
                "source-pkg": {"files": {"tracked.ts": created_file(b"tracked\n")}}
            }
        }))
        .unwrap(),
    );
    let lock_path = lpm_common::project_install_lock(project.path());
    let transaction_lock = lpm_common::acquire_exclusive_lock(&lock_path).unwrap();
    let marker_path = project.home().join("workspace-remove-lock-contention");
    let mut command = lpm_spawnable(&project);
    command.current_dir(project.path().join("packages/app"));
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["remove", "source-pkg"]);
    let mut child = command.spawn().expect("spawn workspace-member remove");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    assert!(project.file_exists("packages/app/tracked.ts"));
    drop(transaction_lock);

    let output = child
        .wait_with_output()
        .expect("finish workspace-member remove");
    assert!(output.status.success());
    assert!(!project.file_exists("packages/app/tracked.ts"));
}

#[test]
fn remove_rejects_a_workspace_that_appears_while_waiting_for_the_lock() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("tracked.ts", "tracked\n");
    write_source_state(
        &project,
        json!({
            "source-pkg": {"files": {"tracked.ts": created_file(b"tracked\n")}}
        }),
    );
    let lock_path = lpm_common::project_install_lock(project.path());
    let transaction_lock = lpm_common::acquire_exclusive_lock(&lock_path).unwrap();
    let marker_path = project.home().join("remove-workspace-appeared");
    let mut command = lpm_spawnable(&project);
    command.env(LOCK_CONTENTION_MARKER_ENV, &marker_path);
    command.args(["remove", "source-pkg"]);
    let mut child = command.spawn().expect("spawn contending remove");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    project.write_file(
        "package.json",
        r#"{"name":"host","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    drop(transaction_lock);

    let output = child.wait_with_output().expect("finish contending remove");
    assert!(!output.status.success());
    assert!(project.file_exists("tracked.ts"));
    assert!(source_record_exists(&project));
}

#[tokio::test]
async fn remove_lower_create_owner_before_upper_overwrite_preserves_complete_cleanup() {
    let mock = MockRegistry::start().await;
    for (package, content) in [("source-a", b"lower\n"), ("source-b", b"upper\n")] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
            &[("Source.ts", content)],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    for package in ["source-a", "source-b"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--path",
                "custom",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();

    assert!(!project.file_exists("custom/Source.ts"));
    assert!(!source_record_exists(&project));
}

#[tokio::test]
async fn remove_lower_overwrite_owner_before_upper_overwrite_restores_original_content() {
    let mock = MockRegistry::start().await;
    for (package, content) in [("source-a", b"lower\n"), ("source-b", b"upper\n")] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
            &[("Source.ts", content)],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    for package in ["source-a", "source-b"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--path",
                "custom",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    assert!(!source_record_exists(&project));
}

async fn overwrite_chain_with_one_local_copy(missing: &str) -> TempProject {
    let mock = MockRegistry::start().await;
    for (package, content) in [("source-a", b"lower\n"), ("source-b", b"upper\n")] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
            &[("Source.ts", content)],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    for package in ["source-a", "source-b"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--path",
                "custom",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }
    std::fs::remove_file(
        project
            .path()
            .join(source_backup_path(missing, "custom/Source.ts")),
    )
    .unwrap();
    project
}

#[tokio::test]
async fn removing_an_overwrite_owner_whose_copy_is_elsewhere_leaves_the_next_owner_consistent() {
    let project = overwrite_chain_with_one_local_copy("source-a").await;

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    let output = lpm(&project)
        .args(["remove", "source-b", "--json"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["originalsElsewhere"],
        json!(["custom/Source.ts"]),
        "{envelope}"
    );
    assert_eq!(project.read_file("custom/Source.ts"), "upper\n");
    assert!(!source_record_exists(&project));
}

#[tokio::test]
async fn removing_an_overwrite_owner_hands_its_original_to_the_next_owner_without_a_copy() {
    let project = overwrite_chain_with_one_local_copy("source-b").await;

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    assert!(!source_record_exists(&project));
    assert!(
        !project.file_exists(&source_backup_path("source-a", "custom/Source.ts")),
        "no copy is left behind"
    );
}

#[test]
fn remove_owned_dependency_invalidates_the_install_hash() {
    let project =
        TempProject::empty(r#"{"name":"host","version":"1.0.0","dependencies":{"dep":"^1.0.0"}}"#);
    project.write_file(".lpm/install-hash", "stale\n");
    write_source_state(
        &project,
        json!({
            "source-pkg": {"dependencies": {"dep": {
                "spec": "^1.0.0", "section": "dependencies", "inserted": true
            }}}
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert!(!project.file_exists(".lpm/install-hash"));
}

#[test]
fn remove_rejects_a_package_skill_directory_with_untracked_content() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "guide", "managed\n");
    project.write_file(".lpm/skills/owner.widget/user-notes.md", "user\n");
    write_source_state(
        &project,
        json!({
            "@lpm.dev/owner.widget": {"skillPackageShort": "owner.widget"}
        }),
    );

    let output = lpm(&project)
        .args(["remove", "owner.widget"])
        .output()
        .expect("remove package with mixed skill ownership");

    assert!(!output.status.success());
    assert_eq!(
        project.read_file(".lpm/skills/owner.widget/user-notes.md"),
        "user\n"
    );
    assert!(source_record_exists(&project));
}

#[test]
fn remove_deletes_only_editor_links_declared_by_the_package_skill_manifest() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "guide", "managed\n");
    write_owned_cursor_link(&project, "owner.widget", "guide");
    project.write_file(
        ".cursor/rules/owner.widget--user-notes.md",
        "untracked user link\n",
    );
    write_source_state(
        &project,
        json!({
            "@lpm.dev/owner.widget": {"skillPackageShort": "owner.widget"}
        }),
    );

    lpm(&project)
        .args(["remove", "owner.widget"])
        .assert()
        .success();

    assert!(!project.file_exists(".cursor/rules/owner.widget--guide.md"));
    assert_eq!(
        project.read_file(".cursor/rules/owner.widget--user-notes.md"),
        "untracked user link\n"
    );
}

/// The package `lpm add` delivered is also a dependency, whose install
/// materializes the same skills: removing the delivered source keeps them.
#[test]
fn remove_keeps_the_skills_of_a_package_that_is_still_a_dependency() {
    for (name, spec) in [
        ("@lpm.dev/owner.widget", "^1.0.0"),
        ("widget", "npm:@lpm.dev/owner.widget@^1.0.0"),
    ] {
        let project = TempProject::empty(
            &json!({"name": "host", "version": "1.0.0", "dependencies": {name: spec}}).to_string(),
        );
        write_materialized_package_skill(&project, "owner.widget", "guide", "managed\n");
        write_owned_cursor_link(&project, "owner.widget", "guide");
        write_source_state(
            &project,
            json!({
                "@lpm.dev/owner.widget": {"skillPackageShort": "owner.widget"}
            }),
        );

        lpm(&project)
            .args(["remove", "owner.widget"])
            .assert()
            .success();

        assert_eq!(
            project.read_file(".lpm/skills/owner.widget/guide.md"),
            "managed\n",
            "{spec}"
        );
        assert!(project.file_exists(".cursor/rules/owner.widget--guide.md"));
        assert!(!source_record_exists(&project));
    }
}

#[test]
fn remove_preserves_a_preexisting_directory_after_its_last_managed_file_is_deleted() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("custom/preexisting")).unwrap();
    project.write_file("custom/preexisting/Source.ts", "managed\n");
    write_source_state(
        &project,
        json!({
            "source-pkg": {"files": {
                "custom/preexisting/Source.ts": created_file(b"managed\n")
            }}
        }),
    );

    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();

    assert!(project.path().join("custom/preexisting").is_dir());
}

#[test]
fn remove_preserves_user_cursor_rules_with_tracked_skill_names() {
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "build", "skill\n");
    project.write_file(".cursor/rules/owner.widget--build.md", "my own rule\n");
    write_source_state(
        &project,
        json!({"@lpm.dev/owner.widget":{"files":{},"skillPackageShort":"owner.widget"}}),
    );
    lpm(&project)
        .args(["remove", "owner.widget"])
        .assert()
        .success();
    assert_eq!(
        project.read_file(".cursor/rules/owner.widget--build.md"),
        "my own rule\n"
    );
}

#[cfg(unix)]
#[test]
fn remove_preserves_foreign_cursor_links_with_tracked_skill_names() {
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "build", "skill\n");
    project.write_file(".cursor/rules/other.md", "other rule\n");
    std::os::unix::fs::symlink(
        "other.md",
        project.path().join(".cursor/rules/owner.widget--build.md"),
    )
    .unwrap();
    write_source_state(
        &project,
        json!({"@lpm.dev/owner.widget":{"files":{},"skillPackageShort":"owner.widget"}}),
    );
    lpm(&project)
        .args(["remove", "owner.widget"])
        .assert()
        .success();
    assert_eq!(
        std::fs::read_link(project.path().join(".cursor/rules/owner.widget--build.md")).unwrap(),
        std::path::Path::new("other.md")
    );
}

fn interrupted_removal_fixture() -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"owned-dep":"^1.0.0"}}"#,
    );
    project.write_file("vendor/nested/source.ts", "managed source\n");
    project.write_file(".lpm/install-hash", "stale hash");
    write_source_state_v3(
        &project,
        json!({"source-pkg":{
            "files":{"vendor/nested/source.ts":created_file(b"managed source\n")},
            "createdDirectories":["vendor", "vendor/nested"],
            "dependencies":{"owned-dep":{"spec":"^1.0.0","section":"dependencies","inserted":true}}
        }}),
    );
    project
}

fn interrupt_removal(project: &TempProject, stage: &str) {
    let mut command = lpm_spawnable(project);
    command.args(["remove", "source-pkg", "--json"]);
    support::source_recovery::interrupt(
        command,
        &project.home().join("source-interrupted"),
        stage,
        None,
    );
}

#[test]
fn interrupted_source_removal_recovers_quarantined_files_before_the_next_command() {
    for stage in [
        "after-source-move",
        "after-source-state",
        "after-source-directory",
    ] {
        let project = interrupted_removal_fixture();
        let state = source_record_text(&project);
        let manifest = project.read_file("package.json");
        #[cfg(unix)]
        let directory_inode = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(project.path().join("vendor/nested"))
                .unwrap()
                .ino()
        };
        interrupt_removal(&project, stage);
        lpm(&project)
            .args(["remove", "unknown-source"])
            .assert()
            .success();
        assert_eq!(
            project.read_file("vendor/nested/source.ts"),
            "managed source\n",
            "{stage}"
        );
        assert_eq!(source_record_text(&project), state, "{stage}");
        assert_eq!(project.read_file("package.json"), manifest, "{stage}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                std::fs::metadata(project.path().join("vendor/nested"))
                    .unwrap()
                    .ino(),
                directory_inode,
                "{stage}"
            );
        }
        assert!(!project.path().join(".lpm/install-recovery").exists());
    }
}

#[test]
fn remove_preserves_user_cursor_directories_with_tracked_skill_names() {
    let project = TempProject::empty(r#"{"name":"consumer","version":"1.0.0"}"#);
    write_materialized_package_skill(&project, "owner.widget", "build", "skill\n");
    project.write_file(
        ".cursor/rules/owner.widget--build.md/user.md",
        "my own rule\n",
    );
    write_source_state(
        &project,
        json!({"@lpm.dev/owner.widget":{"files":{},"skillPackageShort":"owner.widget"}}),
    );
    lpm(&project)
        .args(["remove", "owner.widget"])
        .assert()
        .success();
    assert_eq!(
        project.read_file(".cursor/rules/owner.widget--build.md/user.md"),
        "my own rule\n"
    );
}

#[test]
fn committed_source_removal_survives_interruption_before_archive_cleanup() {
    let project = interrupted_removal_fixture();
    interrupt_removal(&project, "after-source-commit");
    assert!(!project.file_exists("vendor/nested/source.ts"));
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert!(!project.path().join("vendor").exists());
    assert!(!source_record_exists(&project));
    assert!(!project.path().join(".lpm/install-recovery").exists());
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(manifest["dependencies"]["owned-dep"].is_null());
}

#[test]
fn source_recovery_resumes_after_a_second_interruption() {
    for stage in [
        "after-source-undo",
        "after-source-epoch-restore",
        "after-source-epoch",
    ] {
        let project = interrupted_removal_fixture();
        let state = source_record_text(&project);
        interrupt_removal(&project, "after-source-directory");
        let mut command = lpm_spawnable(&project);
        command.args(["remove", "unknown-source"]);
        support::source_recovery::interrupt(
            command,
            &project.home().join("recovery-interrupted"),
            stage,
            None,
        );
        lpm(&project)
            .args(["remove", "unknown-source"])
            .assert()
            .success();
        assert_eq!(
            project.read_file("vendor/nested/source.ts"),
            "managed source\n",
            "{stage}"
        );
        assert_eq!(source_record_text(&project), state, "{stage}");
        assert!(!project.path().join(".lpm/install-recovery").exists());
    }
}

#[test]
fn interrupted_removal_preserves_later_user_edits_until_reconciled() {
    let project = interrupted_removal_fixture();
    interrupt_removal(&project, "after-source-move");
    project.write_file("vendor/nested/source.ts", "later user edit\n");
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .failure();
    assert_eq!(
        project.read_file("vendor/nested/source.ts"),
        "later user edit\n"
    );
    assert!(project.path().join(".lpm/install-recovery").is_dir());
    std::fs::rename(
        project.path().join("vendor/nested/source.ts"),
        project.path().join("saved-user-edit.ts"),
    )
    .unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/nested/source.ts"),
        "managed source\n"
    );
    assert_eq!(project.read_file("saved-user-edit.ts"), "later user edit\n");
}

#[test]
fn interrupted_removal_rejects_journal_paths_outside_the_project() {
    let project = interrupted_removal_fixture();
    interrupt_removal(&project, "after-source-move");
    let journal = project
        .path()
        .join(".lpm/install-recovery/moves/move-00000000000000000000.json");
    let original = std::fs::read(&journal).unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&original).unwrap();
    record["source"] = json!("../outside.ts");
    std::fs::write(&journal, serde_json::to_vec(&record).unwrap()).unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .failure();
    assert!(!project.file_exists("vendor/nested/source.ts"));
    std::fs::write(&journal, original).unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/nested/source.ts"),
        "managed source\n"
    );
}

#[cfg(unix)]
#[test]
fn interrupted_removal_does_not_follow_a_replaced_source_parent() {
    let project = interrupted_removal_fixture();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("source.ts"), "outside\n").unwrap();
    interrupt_removal(&project, "after-source-move");
    std::fs::rename(
        project.path().join("vendor/nested"),
        project.path().join("vendor/saved"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), project.path().join("vendor/nested")).unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_to_string(outside.path().join("source.ts")).unwrap(),
        "outside\n"
    );
    std::fs::remove_file(project.path().join("vendor/nested")).unwrap();
    std::fs::rename(
        project.path().join("vendor/saved"),
        project.path().join("vendor/nested"),
    )
    .unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(
        project.read_file("vendor/nested/source.ts"),
        "managed source\n"
    );
}

#[test]
fn interrupted_workspace_member_removal_recovers_under_the_root_lock() {
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"owned-dep":"^1.0.0"}}"#,
    );
    project.write_file("packages/app/source.ts", "managed\n");
    project.write_file("packages/app/.lpm/added-sources.json", &serde_json::to_string(&json!({"schema_version":3,"packages":{"source-pkg":{"files":{"source.ts":created_file(b"managed\n")},"dependencies":{"owned-dep":{"spec":"^1.0.0","section":"dependencies","inserted":true}}}}})).unwrap());
    let mut command = lpm_spawnable(&project);
    command
        .current_dir(project.path().join("packages/app"))
        .args(["remove", "source-pkg"]);
    support::source_recovery::interrupt(
        command,
        &project.home().join("member-interrupted"),
        "after-source-state",
        None,
    );
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(project.read_file("packages/app/source.ts"), "managed\n");
    assert!(!project.path().join(".lpm/install-recovery").exists());
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/package.json")).unwrap();
    assert_eq!(manifest["dependencies"]["owned-dep"], "^1.0.0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_backup_promotion_restores_shared_ownership_before_retry() {
    let mock = MockRegistry::start().await;
    for (package, content) in [("source-a", b"lower\n"), ("source-b", b"upper\n")] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
            &[("Source.ts", content)],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    for package in ["source-a", "source-b"] {
        lpm_with_registry(&project, &mock.url())
            .args([
                "add",
                package,
                "--yes",
                "--force",
                "--path",
                "custom",
                "--no-install-deps",
                "--no-skills",
            ])
            .assert()
            .success();
    }

    let state = source_record_text(&project);
    let mut command = lpm_spawnable(&project);
    command.args(["remove", "source-a"]);
    support::source_recovery::interrupt(
        command,
        &project.home().join("promotion-interrupted"),
        "after-source-state",
        None,
    );
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(source_record_text(&project), state);
    assert_eq!(project.read_file("custom/Source.ts"), "upper\n");
    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    assert!(!source_record_exists(&project));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_original_restoration_restores_backup_content_and_modes() {
    let mock = MockRegistry::start().await;
    let tarball = make_source_pkg_tarball(
        "source-pkg",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"installed\n")],
    );
    mock.with_package("source-pkg", "1.0.0", &tarball).await;
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "original\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            project.path().join("custom/Source.ts"),
            std::fs::Permissions::from_mode(0o751),
        )
        .unwrap();
    }
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-pkg",
            "--yes",
            "--force",
            "--path",
            "custom",
            "--no-skills",
            "--no-install-deps",
        ])
        .assert()
        .success();
    let state: serde_json::Value = read_source_record(&project);
    let files = &state["packages"]["source-pkg"]["files"];
    let key = source_file_key(files, "custom/Source.ts");
    let backup = &source_backup_path("source-pkg", "custom/Source.ts");
    assert!(files[&key]["originalDigest"].is_string());
    let state_before = source_record_text(&project);
    let mut command = lpm_spawnable(&project);
    command.args(["remove", "source-pkg"]);
    support::source_recovery::interrupt(
        command,
        &project.home().join("restore-interrupted"),
        if cfg!(unix) {
            "after-source-restore"
        } else {
            "after-source-state"
        },
        None,
    );
    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(project.read_file("custom/Source.ts"), "installed\n");
    assert_eq!(project.read_file(backup), "original\n");
    assert_eq!(source_record_text(&project), state_before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(project.path().join(backup))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    lpm(&project)
        .args(["remove", "source-pkg"])
        .assert()
        .success();
    assert_eq!(project.read_file("custom/Source.ts"), "original\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(project.path().join("custom/Source.ts"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o751
        );
    }
}

#[test]
fn committed_archive_cleanup_preserves_later_user_additions() {
    let project = interrupted_removal_fixture();
    interrupt_removal(&project, "after-source-commit");
    let archive = std::fs::read_dir(project.path().join(".lpm"))
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".source-remove-")
        })
        .unwrap()
        .path();
    std::fs::write(archive.join("user.txt"), "later addition\n").unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_to_string(archive.join("user.txt")).unwrap(),
        "later addition\n"
    );
    assert!(!project.file_exists("vendor/nested/source.ts"));
    std::fs::rename(
        archive.join("user.txt"),
        project.path().join("saved-user.txt"),
    )
    .unwrap();
    lpm(&project)
        .args(["remove", "unknown-source"])
        .assert()
        .success();
    assert_eq!(project.read_file("saved-user.txt"), "later addition\n");
    assert!(!project.path().join(".lpm/install-recovery").exists());
}

#[test]
fn json_remove_refuses_forged_directory_ownership_as_a_source_package_error() {
    let project = TempProject::empty(r#"{"name":"host","version":"1.0.0"}"#);
    project.write_file("managed/Source.ts", "managed\n");
    std::fs::create_dir(project.path().join("user-owned")).unwrap();
    write_source_state_v3(
        &project,
        json!({
            "source-pkg": {
                "files": {
                    "managed/Source.ts": created_file(b"managed\n")
                },
                "createdDirectories": ["managed", "user-owned"]
            }
        }),
    );
    let state_before = source_record_text(&project);

    let output = lpm(&project)
        .args(["remove", "source-pkg", "--json"])
        .output()
        .expect("remove --json with forged directory ownership");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "source_package", "{envelope}");
    assert_eq!(project.read_file("managed/Source.ts"), "managed\n");
    assert_eq!(source_record_text(&project), state_before);
}

#[tokio::test]
async fn native_force_add_identical_tracked_file_removes_cleanly() {
    let mock = MockRegistry::start().await;
    for package in ["source-a", "source-b"] {
        let tarball = make_source_pkg_tarball(
            package,
            "1.0.0",
            json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
            &[("Source.ts", b"export const SAME = true;\n")],
        );
        mock.with_package(package, "1.0.0", &tarball).await;
    }

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-a",
            "--path",
            "custom",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-b",
            "--path",
            "custom",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();

    assert!(
        !project.file_exists("custom/Source.ts"),
        "removing both native owners of an identical tracked file must delete it"
    );
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn native_force_add_identical_file_and_subsequent_update_restores_user_original() {
    let mock = MockRegistry::start().await;
    let a_tarball = make_source_pkg_tarball(
        "source-a",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"// X\n")],
    );
    let b1_tarball = make_source_pkg_tarball(
        "source-b",
        "1.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"// X\n")],
    );
    let b2_tarball = make_source_pkg_tarball(
        "source-b",
        "2.0.0",
        json!({"ecosystem": "js", "files": [{"src": "Source.ts"}]}),
        &[("Source.ts", b"// Y\n")],
    );
    mock.with_package("source-a", "1.0.0", &a_tarball).await;
    mock.with_package("source-b", "1.0.0", &b1_tarball).await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    project.write_file("custom/Source.ts", "// USER\n");

    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-a",
            "--path",
            "custom",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "source-b",
            "--path",
            "custom",
            "--force",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    let mock2 = MockRegistry::start().await;
    mock2.with_package("source-b", "2.0.0", &b2_tarball).await;
    lpm_with_registry(&project, &mock2.url())
        .args([
            "add",
            "source-b@2.0.0",
            "--path",
            "custom",
            "--yes",
            "--no-install-deps",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm(&project)
        .args(["remove", "source-b"])
        .assert()
        .success();
    lpm(&project)
        .args(["remove", "source-a"])
        .assert()
        .success();

    assert_eq!(project.read_file("custom/Source.ts"), "// USER\n");
    assert!(!project.file_exists("lpm-sources.json"));
}

#[tokio::test]
async fn removing_the_last_owned_dev_dependency_restores_the_original_manifest() {
    let mock = MockRegistry::start().await;
    let dep_tarball = make_tarball_from_pkg_json(
        json!({"name":"types-helper","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    let dep_meta = mock
        .mount_full_package_metadata_routes(
            "types-helper",
            "1.0.0",
            &[("1.0.0", json!({}), Some(dep_tarball))],
        )
        .await;
    mock.with_batch_metadata(vec![dep_meta]).await;

    let src_tarball = make_source_pkg_tarball(
        "dev-dep-widget",
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{
                "src": "widget.ts",
                "dest": "widget.ts",
                "devDependencies": ["types-helper@^1.0.0"]
            }]
        }),
        &[("widget.ts", b"export const widget = 1;\n")],
    );
    mock.with_package("dev-dep-widget", "1.0.0", &src_tarball)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "dev-dep-widget",
            "--path",
            "src/components",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    let pkg_after_add: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(pkg_after_add["devDependencies"]["types-helper"], "^1.0.0");

    let remove_out = lpm(&project)
        .args(["remove", "dev-dep-widget", "--json"])
        .output()
        .unwrap();
    assert!(
        remove_out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove_out.stdout),
        String::from_utf8_lossy(&remove_out.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&remove_out.stdout).unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["dependenciesRemoved"], json!(["types-helper"]));
    insta::assert_json_snapshot!(body, @r#"
    {
      "success": true,
      "package": "dev-dep-widget",
      "removed": [
        "src/components/widget.ts"
      ],
      "dependenciesRemoved": [
        "types-helper"
      ]
    }
    "#);

    let pkg_after_remove: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg_after_remove.get("devDependencies").is_none(),
        "empty LPM-created devDependencies section must be removed: {pkg_after_remove}"
    );
}

#[tokio::test]
async fn existing_empty_dev_dependencies_survive_source_add_and_remove() {
    let mock = MockRegistry::start().await;
    let dep_tarball = make_tarball_from_pkg_json(
        json!({"name":"types-keep","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 1;\n")],
    );
    let dep_meta = mock
        .mount_full_package_metadata_routes(
            "types-keep",
            "1.0.0",
            &[("1.0.0", json!({}), Some(dep_tarball))],
        )
        .await;
    mock.with_batch_metadata(vec![dep_meta]).await;

    let src_tarball = make_source_pkg_tarball(
        "dev-dep-keep-empty",
        "1.0.0",
        json!({
            "ecosystem": "js",
            "files": [{
                "src": "widget.ts",
                "dest": "widget.ts",
                "devDependencies": ["types-keep@^1.0.0"]
            }]
        }),
        &[("widget.ts", b"export const widget = 1;\n")],
    );
    mock.with_package("dev-dep-keep-empty", "1.0.0", &src_tarball)
        .await;

    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0","devDependencies":{}}"#);
    lpm_with_registry(&project, &mock.url())
        .args([
            "add",
            "dev-dep-keep-empty",
            "--path",
            "src/components",
            "--yes",
            "--no-skills",
        ])
        .assert()
        .success();

    lpm(&project)
        .args(["remove", "dev-dep-keep-empty"])
        .assert()
        .success();

    let pkg_after_remove: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        pkg_after_remove.get("devDependencies"),
        Some(&json!({})),
        "pre-existing empty user devDependencies must survive: {pkg_after_remove}"
    );
}
