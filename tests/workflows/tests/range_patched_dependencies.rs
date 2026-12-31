#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, compute_integrity, make_tarball_from_pkg_json};
use support::{TempProject, lpm, lpm_with_registry};

const INSTALL_ARGS: &[&str] = &["install", "--no-skills", "--no-audit-after-install"];

type VersionFixture<'a> = (&'a str, serde_json::Value, &'a [(&'a str, &'a [u8])]);

async fn publish_custom_versions(
    mock: &MockRegistry,
    name: &str,
    versions: &[VersionFixture<'_>],
) -> std::collections::HashMap<String, String> {
    let mut versions_map = serde_json::Map::new();
    let mut tarballs = Vec::with_capacity(versions.len());
    let mut integrities = std::collections::HashMap::with_capacity(versions.len());
    let mut latest = "";
    for (ver, mut manifest, extra_files) in versions.iter().cloned() {
        latest = ver;
        let obj = manifest.as_object_mut().expect("manifest object");
        obj.insert("name".to_string(), serde_json::json!(name));
        obj.insert("version".to_string(), serde_json::json!(ver));
        obj.entry("main".to_string())
            .or_insert_with(|| serde_json::json!("lib.js"));
        let tgz = make_tarball_from_pkg_json(manifest.clone(), extra_files);
        let integrity = compute_integrity(&tgz);
        integrities.insert(ver.to_string(), integrity.clone());
        let tarball_url = mock.tarball_url(name, ver);
        manifest.as_object_mut().unwrap().insert(
            "dist".to_string(),
            serde_json::json!({
                "tarball": tarball_url,
                "integrity": integrity,
            }),
        );
        versions_map.insert(ver.to_string(), manifest);
        tarballs.push((ver, tgz));
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": serde_json::Value::Object(versions_map),
    });
    mock.with_package_metadata_and_tarballs(name, metadata, &tarballs)
        .await;
    integrities
}

fn run_install(project: &TempProject, mock: &MockRegistry, extra: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = INSTALL_ARGS.to_vec();
    args.extend_from_slice(extra);
    lpm_with_registry(project, &mock.url())
        .args(&args)
        .output()
        .expect("spawn lpm install")
}

#[tokio::test]
async fn patch_range_authoring_and_commit_writes_range_key_and_records_v16_applied() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "range-patch-author",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "^1.0.0" }
        }"#,
    );
    let out = run_install(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stage_out = lpm(&project)
        .args(["--json", "patch", "demo-lib", "--range", "^1.0.0"])
        .output()
        .expect("spawn lpm patch --range");
    assert!(
        stage_out.status.success(),
        "lpm patch --range failed: {}",
        String::from_utf8_lossy(&stage_out.stderr)
    );
    let stage_json: serde_json::Value =
        serde_json::from_slice(&stage_out.stdout).expect("parse patch json");
    assert_eq!(stage_json["key"], "demo-lib@^1.0.0");
    let staging_dir = stage_json["staging_dir"].as_str().unwrap();
    let package_dir = stage_json["package_dir"].as_str().unwrap();

    std::fs::write(
        std::path::Path::new(package_dir).join("lib.js"),
        "module.exports = 'patched-by-range';\n",
    )
    .unwrap();

    let commit_out = lpm(&project)
        .args(["--json", "patch-commit", staging_dir])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        commit_out.status.success(),
        "lpm patch-commit failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let commit_json: serde_json::Value =
        serde_json::from_slice(&commit_out.stdout).expect("parse commit json");
    assert_eq!(commit_json["key"], "demo-lib@^1.0.0");
    let patch_file = commit_json["patch_file"].as_str().unwrap();
    assert!(
        !patch_file.contains(['^', '~', '*', '<', '>', '|', ' ']),
        "range patch filename must be Windows-safe: {patch_file}"
    );
    assert!(project.path().join(patch_file).is_file());

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let entry = &pkg_json["lpm"]["patchedDependencies"]["demo-lib@^1.0.0"];
    assert_eq!(entry["path"], patch_file);
    assert!(
        entry.get("originalIntegrity").is_none(),
        "range patch in package.json must omit originalIntegrity: {entry}"
    );

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION
    );
    let locked_patch = lockfile
        .patches
        .get("demo-lib@^1.0.0")
        .expect("lockfile must record range patch");
    assert!(locked_patch.original_integrity.is_none());
    assert!(
        locked_patch.applied.contains_key("1.2.0"),
        "lockfile range patch must record applied.1.2.0: {locked_patch:?}"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let replay = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        replay.status.success(),
        "frozen replay failed: {}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let installed_lib =
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/lib.js")).unwrap();
    assert_eq!(installed_lib, "module.exports = 'patched-by-range';\n");
}

#[tokio::test]
async fn single_range_patch_applies_to_two_installed_versions_and_replays_frozen_and_offline() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[
            (
                "1.2.0",
                serde_json::json!({}),
                &[
                    ("lib.js", b"module.exports = 'original';\n"),
                    ("ver.txt", b"1.2.0\n"),
                ],
            ),
            (
                "1.3.0",
                serde_json::json!({}),
                &[
                    ("lib.js", b"module.exports = 'original';\n"),
                    ("ver.txt", b"1.3.0\n"),
                ],
            ),
        ],
    )
    .await;
    publish_custom_versions(
        &mock,
        "holder",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "demo-lib": "1.3.0" } }),
            &[(
                "lib.js",
                b"const d = require('demo-lib');\nmodule.exports = d;\n",
            )],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "dual-range-patch",
            "version": "1.0.0",
            "dependencies": {
                "demo-lib": "1.2.0",
                "holder": "1.0.0"
            }
        }"#,
    );
    let out = run_install(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stage_out = lpm(&project)
        .args(["--json", "patch", "demo-lib@1.2.0", "--range", "^1.0.0"])
        .output()
        .expect("spawn lpm patch");
    assert!(stage_out.status.success());
    let stage_json: serde_json::Value = serde_json::from_slice(&stage_out.stdout).unwrap();
    std::fs::write(
        std::path::Path::new(stage_json["package_dir"].as_str().unwrap()).join("lib.js"),
        "module.exports = 'patched-both';\n",
    )
    .unwrap();
    let commit_out = lpm(&project)
        .args([
            "--json",
            "patch-commit",
            stage_json["staging_dir"].as_str().unwrap(),
        ])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        commit_out.status.success(),
        "{}",
        String::from_utf8_lossy(&commit_out.stderr)
    );

    let install_patched = run_install(&project, &mock, &[]);
    assert!(
        install_patched.status.success(),
        "patched install failed: {}",
        String::from_utf8_lossy(&install_patched.stderr)
    );

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let patch_rec = lockfile.patches.get("demo-lib@^1.0.0").unwrap();
    assert_eq!(
        patch_rec.applied.len(),
        2,
        "expected both 1.2.0 and 1.3.0 in applied: {patch_rec:?}"
    );
    assert_ne!(
        patch_rec.applied["1.2.0"].original_integrity,
        patch_rec.applied["1.3.0"].original_integrity
    );

    let root_lib =
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/lib.js")).unwrap();
    assert_eq!(root_lib, "module.exports = 'patched-both';\n");

    let check_nested = |label: &str| {
        let node_out = std::process::Command::new("node")
            .current_dir(project.path())
            .args([
                "-e",
                "console.log(require('demo-lib') + '|' + require('holder'))",
            ])
            .output()
            .expect("run node");
        assert!(
            node_out.status.success(),
            "{label}: node failed: {}",
            String::from_utf8_lossy(&node_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&node_out.stdout).trim(),
            "patched-both|patched-both",
            "{label}: both 1.2.0 and 1.3.0 must load patched bytes"
        );
    };
    check_nested("fresh install");

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let frozen = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        frozen.status.success(),
        "frozen replay failed: {}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    check_nested("frozen replay");

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let offline = run_install(&project, &mock, &["--offline"]);
    assert!(
        offline.status.success(),
        "offline replay failed: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
    check_nested("offline replay");
}

#[tokio::test]
async fn patch_precedence_prefers_exact_over_range_over_unversioned_and_rejects_overlap() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[
            (
                "1.2.0",
                serde_json::json!({}),
                &[
                    ("lib.js", b"module.exports = 'original';\n"),
                    ("v.txt", b"1.2.0\n"),
                ],
            ),
            (
                "1.3.0",
                serde_json::json!({}),
                &[
                    ("lib.js", b"module.exports = 'original';\n"),
                    ("v.txt", b"1.3.0\n"),
                ],
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                &[
                    ("lib.js", b"module.exports = 'original';\n"),
                    ("v.txt", b"2.0.0\n"),
                ],
            ),
        ],
    )
    .await;
    publish_custom_versions(
        &mock,
        "holder-13",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "demo-lib": "1.3.0" } }),
            &[("lib.js", b"module.exports = require('demo-lib');\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "holder-20",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "demo-lib": "2.0.0" } }),
            &[("lib.js", b"module.exports = require('demo-lib');\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "precedence-app",
            "version": "1.0.0",
            "dependencies": {
                "demo-lib": "1.2.0",
                "holder-13": "1.0.0",
                "holder-20": "1.0.0"
            }
        }"#,
    );
    let initial = run_install(&project, &mock, &[]);
    assert!(initial.status.success());

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let v12_integrity = lockfile
        .packages
        .iter()
        .find(|p| p.name == "demo-lib" && p.version == "1.2.0")
        .unwrap()
        .integrity
        .clone()
        .unwrap();

    project.write_file(
        "patches/exact.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'from-exact';\n",
    );
    project.write_file(
        "patches/range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'from-range';\n",
    );
    project.write_file(
        "patches/unversioned.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'from-unversioned';\n",
    );
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "precedence-app",
            "version": "1.0.0",
            "dependencies": {
                "demo-lib": "1.2.0",
                "holder-13": "1.0.0",
                "holder-20": "1.0.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@1.2.0": {
                        "path": "patches/exact.patch",
                        "originalIntegrity": v12_integrity
                    },
                    "demo-lib@^1.0.0": {
                        "path": "patches/range.patch"
                    },
                    "demo-lib": {
                        "path": "patches/unversioned.patch"
                    }
                }
            }
        }))
        .unwrap(),
    );

    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    let out = run_install(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "precedence install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node_out = std::process::Command::new("node")
        .current_dir(project.path())
        .args([
            "-e",
            "console.log([require('demo-lib'), require('holder-13'), require('holder-20')].join('|'))",
        ])
        .output()
        .expect("run node");
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "from-exact|from-range|from-unversioned"
    );

    // Overlapping ranges must fail with an Ambiguous error.
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "precedence-app",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.3.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/range.patch" },
                    "demo-lib@>=1.2.0 <2.0.0": { "path": "patches/unversioned.patch" }
                }
            }
        }))
        .unwrap(),
    );
    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    let overlap = run_install(&project, &mock, &["--json"]);
    assert!(!overlap.status.success(), "overlapping ranges must fail");
    let err_json: serde_json::Value = serde_json::from_slice(&overlap.stdout).unwrap();
    assert_eq!(err_json["error_code"], "ambiguous", "{err_json}");
}

#[tokio::test]
async fn frozen_and_offline_installs_fail_closed_on_missing_or_drifted_range_applied_integrity() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "frozen-integrity-check",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "^1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    let ok = run_install(&project, &mock, &[]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Tamper applied integrity in lpm.lock.
    let lockfile_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_from_file(&lockfile_path).unwrap();
    lf.patches
        .get_mut("demo-lib@^1.0.0")
        .unwrap()
        .applied
        .get_mut("1.2.0")
        .unwrap()
        .original_integrity = "sha512-TAMPERED".to_string();
    lf.write_all(&lockfile_path).unwrap();

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let frozen_drifted = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        !frozen_drifted.status.success(),
        "frozen install must fail when applied integrity drifts"
    );
    let offline_drifted = run_install(&project, &mock, &["--offline"]);
    assert!(
        !offline_drifted.status.success(),
        "offline install must fail when applied integrity drifts"
    );

    // Missing applied entry in lpm.lock must also fail closed.
    lf.patches
        .get_mut("demo-lib@^1.0.0")
        .unwrap()
        .applied
        .clear();
    lf.write_all(&lockfile_path).unwrap();
    let frozen_missing = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        !frozen_missing.status.success(),
        "frozen install must fail when applied.<ver> is missing"
    );
    let offline_missing = run_install(&project, &mock, &["--offline"]);
    assert!(
        !offline_missing.status.success(),
        "offline install must fail when applied.<ver> is missing"
    );
}

#[tokio::test]
async fn range_patch_fails_closed_when_newly_matched_version_context_drifts() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[
            (
                "1.2.0",
                serde_json::json!({}),
                &[("lib.js", b"module.exports = 'original';\n")],
            ),
            (
                "1.4.0",
                serde_json::json!({}),
                &[("lib.js", b"module.exports = 'completely-rewritten';\n")],
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "drift-check",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Upgrade to 1.4.0 whose context no longer matches the patch hunk.
    project.write_file(
        "package.json",
        r#"{
            "name": "drift-check",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.4.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    let out = run_install(&project, &mock, &[]);
    assert!(
        !out.status.success(),
        "range patch must fail closed on context drift instead of silently skipping"
    );
}

#[tokio::test]
async fn allow_unused_patches_controls_unmatched_patches_and_blocks_tampering_and_traversal() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 1;\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "unused-patch-app",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "ghost@^1.0.0": { "path": "patches/ghost.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/ghost.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-a\n+b\n",
    );

    // Default allowUnusedPatches=false must fail.
    let fail_default = run_install(&project, &mock, &[]);
    assert!(
        !fail_default.status.success(),
        "unused patch must fail by default"
    );

    // Enabling allowUnusedPatches via pnpm-workspace.yaml succeeds and surfaces unused_patches.
    project.write_file("pnpm-workspace.yaml", "allowUnusedPatches: true\n");
    let ok_json = run_install(&project, &mock, &["--json"]);
    assert!(
        ok_json.status.success(),
        "allowUnusedPatches via pnpm-workspace.yaml failed: {}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok_json.stdout).unwrap();
    let unused_contract = serde_json::json!({
        "patches_count": parsed["patches_count"],
        "applied_patches": parsed["applied_patches"],
        "unused_patches": parsed["unused_patches"],
    });
    insta::assert_json_snapshot!("unused_patches_install_json_contract", unused_contract);
    assert_eq!(
        parsed["unused_patches"],
        serde_json::json!(["ghost@^1.0.0"])
    );

    // Tampering with the unused patch file must still fail frozen lockfile verification.
    project.write_file(
        "patches/ghost.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-a\n+TAMPERED\n",
    );
    let tampered_frozen = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        !tampered_frozen.status.success(),
        "tampered unused patch must fail frozen lockfile check even with allowUnusedPatches"
    );

    // Path traversal on an unused patch must still fail even with allowUnusedPatches=true.
    project.write_file(
        "package.json",
        r#"{
            "name": "unused-patch-app",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.0.0" },
            "lpm": {
                "allowUnusedPatches": true,
                "patchedDependencies": {
                    "ghost@^1.0.0": { "path": "../escape.patch" }
                }
            }
        }"#,
    );
    let traversal = run_install(&project, &mock, &[]);
    assert!(
        !traversal.status.success(),
        "path traversal on unused patch must fail even with allowUnusedPatches"
    );

    // Empty project with allowUnusedPatches=true succeeds, writes lockfile patches, and replays frozen.
    let empty_project = TempProject::empty(
        r#"{
            "name": "empty-unused-patch",
            "version": "1.0.0",
            "lpm": {
                "allowUnusedPatches": true,
                "patchedDependencies": {
                    "ghost@^1.0.0": { "path": "patches/ghost.patch" }
                }
            }
        }"#,
    );
    empty_project.write_file(
        "patches/ghost.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-a\n+b\n",
    );
    let empty_ok = run_install(&empty_project, &mock, &["--json"]);
    assert!(
        empty_ok.status.success(),
        "empty project with allowUnusedPatches failed: {}",
        String::from_utf8_lossy(&empty_ok.stderr)
    );
    let empty_json: serde_json::Value = serde_json::from_slice(&empty_ok.stdout).unwrap();
    assert_eq!(
        empty_json["unused_patches"],
        serde_json::json!(["ghost@^1.0.0"])
    );
    let empty_frozen = run_install(&empty_project, &mock, &["--frozen-lockfile"]);
    assert!(
        empty_frozen.status.success(),
        "frozen replay of empty project with allowUnusedPatches failed: {}",
        String::from_utf8_lossy(&empty_frozen.stderr)
    );
}

#[tokio::test]
async fn patch_remove_deletes_range_and_unversioned_entries_and_lockfile_records() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "patch-remove-range",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    let remove_out = lpm(&project)
        .args(["--json", "patch-remove", "demo-lib@^1.0.0"])
        .output()
        .expect("spawn lpm patch-remove");
    assert!(
        remove_out.status.success(),
        "patch-remove range failed: {}",
        String::from_utf8_lossy(&remove_out.stderr)
    );
    assert!(!project.path().join("patches/demo-range.patch").exists());
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert!(lockfile.patches.is_empty());
}

#[tokio::test]
async fn failed_frozen_replay_without_applied_integrity_never_corrupts_shared_v2_store_patch() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let shared_home = tempfile::tempdir().unwrap();
    let shared_lpm_home = shared_home.path().join("lpm-home");
    std::fs::create_dir_all(&shared_lpm_home).unwrap();

    let project_a = TempProject::empty(
        r#"{
            "name": "project-a",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    let patch_text = "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched-a';\n";
    project_a.write_file("patches/demo-range.patch", patch_text);

    let out_a = lpm_with_registry(&project_a, &mock.url())
        .env("LPM_HOME", &shared_lpm_home)
        .args(INSTALL_ARGS)
        .output()
        .expect("install project A");
    assert!(
        out_a.status.success(),
        "project A install failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'patched-a';\n"
    );

    let project_b = TempProject::empty(&project_a.read_file("package.json"));
    project_b.write_file("patches/demo-range.patch", patch_text);
    let mut lock_b =
        lpm_lockfile::Lockfile::read_from_file(&project_a.path().join("lpm.lock")).unwrap();
    lock_b
        .patches
        .get_mut("demo-lib@^1.0.0")
        .unwrap()
        .applied
        .clear();
    lock_b
        .write_to_file(&project_b.path().join("lpm.lock"))
        .unwrap();

    let out_b = lpm_with_registry(&project_b, &mock.url())
        .env("LPM_HOME", &shared_lpm_home)
        .args(INSTALL_ARGS)
        .arg("--frozen-lockfile")
        .output()
        .expect("frozen install project B");
    assert!(
        !out_b.status.success(),
        "project B frozen install without applied.1.2.0 must fail"
    );
    let err_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        err_b.contains("no locked baseline integrity"),
        "expected missing locked baseline error, got: {err_b}"
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'patched-a';\n",
        "project A's patched v2 link entry must remain intact after project B fails"
    );
}

#[tokio::test]
async fn mutable_install_rejects_baseline_drift_when_range_patch_applied_integrity_already_locked()
{
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "mutable-drift",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    lockfile
        .patches
        .get_mut("demo-lib@^1.0.0")
        .unwrap()
        .applied
        .get_mut("1.2.0")
        .unwrap()
        .original_integrity = "sha512-tampered-baseline".to_string();
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();

    let drifted = run_install(&project, &mock, &[]);
    assert!(
        !drifted.status.success(),
        "mutable install must fail closed when locked applied.1.2.0 integrity drifts"
    );
    let stderr = String::from_utf8_lossy(&drifted.stderr);
    assert!(
        stderr.contains("patch baseline drift"),
        "expected baseline drift error, got: {stderr}"
    );
}

#[tokio::test]
async fn warm_mutable_install_revalidates_tampered_patch_file_instead_of_returning_up_to_date() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "warm-revalidation",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Tamper with the patch file on disk without touching package.json.
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'tampered';\n",
    );

    let warm = run_install(&project, &mock, &["--json"]);
    assert!(
        !warm.status.success(),
        "warm mutable install must detect tampered patch file instead of returning up_to_date"
    );
}

#[tokio::test]
async fn query_against_self_diff_treats_unchanged_range_patch_as_unchanged() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "query-diff-range",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());
    let baseline = project.path().join("baseline.lock");
    std::fs::copy(project.path().join("lpm.lock"), &baseline).unwrap();

    let query_out = lpm(&project)
        .args([
            "--json",
            "query",
            ":changed(patch)",
            "--against",
            baseline.to_str().unwrap(),
        ])
        .output()
        .expect("spawn lpm query");
    assert!(
        query_out.status.success(),
        "lpm query failed: {}",
        String::from_utf8_lossy(&query_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&query_out.stdout).unwrap();
    assert_eq!(
        parsed["count"], 0,
        "self-diff against identical range-patched lockfile must report zero patch changes: {parsed}"
    );
}

#[tokio::test]
async fn allow_unused_patches_in_pnpm_workspace_without_patches_preserves_frozen_lockfile() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "no-patches-allow-unused",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" }
        }"#,
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Enabling allowUnusedPatches in pnpm-workspace.yaml when no patches exist must not break frozen replay.
    project.write_file("pnpm-workspace.yaml", "allowUnusedPatches: true\n");
    let frozen = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        frozen.status.success(),
        "allowUnusedPatches with zero patches must not break frozen lockfile: {}",
        String::from_utf8_lossy(&frozen.stderr)
    );
}

#[tokio::test]
async fn omit_dev_install_seeds_omitted_range_patch_baseline_for_subsequent_full_frozen_replay() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "prod-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'prod';\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "dev-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "omit-dev-range-patch",
            "version": "1.0.0",
            "dependencies": { "prod-lib": "1.0.0" },
            "devDependencies": { "dev-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "dev-lib@^1.0.0": { "path": "patches/dev-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/dev-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched-dev';\n",
    );

    let omit_out = run_install(&project, &mock, &["--omit=dev"]);
    assert!(
        omit_out.status.success(),
        "--omit=dev install failed: {}",
        String::from_utf8_lossy(&omit_out.stderr)
    );

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let patch_rec = lockfile.patches.get("dev-lib@^1.0.0").unwrap();
    assert!(
        patch_rec.applied.contains_key("1.2.0"),
        "--omit=dev must seed applied.1.2.0 from locked package integrity: {patch_rec:?}"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let full_frozen = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        full_frozen.status.success(),
        "full frozen replay after --omit=dev failed: {}",
        String::from_utf8_lossy(&full_frozen.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/dev-lib/lib.js")).unwrap(),
        "module.exports = 'patched-dev';\n"
    );
}

#[tokio::test]
async fn lpm_migrate_with_pnpm_range_patch_writes_valid_lockfile_and_applies_patch() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let seed = TempProject::empty(
        r#"{
            "name": "seed-integrity",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" }
        }"#,
    );
    assert!(run_install(&seed, &mock, &[]).status.success());
    let seed_lock = lpm_lockfile::Lockfile::read_from_file(&seed.path().join("lpm.lock")).unwrap();
    let integrity = seed_lock.packages[0].integrity.clone().unwrap();

    let project = TempProject::empty(
        r#"{
            "name": "migrate-range-patch",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "^1.0.0" },
            "pnpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": "patches/demo-lib.patch"
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-lib.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'migrated-range';\n",
    );
    project.write_file(
        "pnpm-lock.yaml",
        &format!(
            "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      demo-lib:\n        specifier: ^1.0.0\n        version: 1.2.0\n\npackages:\n  demo-lib@1.2.0:\n    resolution: {{integrity: {integrity}}}\n\nsnapshots:\n  demo-lib@1.2.0: {{}}\n"
        ),
    );

    let migrate_out = lpm_with_registry(&project, &mock.url())
        .args(["migrate", "--no-install"])
        .output()
        .expect("spawn lpm migrate");
    assert!(
        migrate_out.status.success(),
        "lpm migrate --no-install with range patch failed: {}",
        String::from_utf8_lossy(&migrate_out.stderr)
    );

    let migrated_lock =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let patch_rec = migrated_lock
        .patches
        .get("demo-lib@^1.0.0")
        .expect("migrated lockfile must keep range patch record");
    assert!(patch_rec.original_integrity.is_none());
    assert_eq!(
        patch_rec
            .applied
            .get("1.2.0")
            .map(|a| a.original_integrity.as_str()),
        Some(integrity.as_str())
    );
}

#[tokio::test]
async fn failed_frozen_install_on_second_project_preserves_other_projects_shared_v2_patched_packages()
 {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "aaa-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'aaa-original';\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'demo-original';\n")],
        )],
    )
    .await;

    let shared_lpm_home = tempfile::tempdir().unwrap();
    let project_a = TempProject::empty(
        r#"{
            "name": "project-a-multi",
            "version": "1.0.0",
            "dependencies": { "aaa-lib": "1.0.0", "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "aaa-lib@^1.0.0": { "path": "patches/aaa.patch" },
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    project_a.write_file(
        "patches/aaa.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'aaa-original';\n+module.exports = 'aaa-patched';\n",
    );
    project_a.write_file(
        "patches/demo.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'demo-original';\n+module.exports = 'demo-patched';\n",
    );
    let out_a = lpm_with_registry(&project_a, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install"])
        .output()
        .expect("install project A");
    assert!(
        out_a.status.success(),
        "project A install failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'demo-patched';\n"
    );

    // Case 1: Project B shares demo-lib, has baseline drift on aaa-lib.
    let project_b = TempProject::empty(&project_a.read_file("package.json"));
    project_b.write_file(
        "patches/aaa.patch",
        &project_a.read_file("patches/aaa.patch"),
    );
    project_b.write_file(
        "patches/demo.patch",
        &project_a.read_file("patches/demo.patch"),
    );
    let mut lock_b =
        lpm_lockfile::Lockfile::read_from_file(&project_a.path().join("lpm.lock")).unwrap();
    lock_b
        .patches
        .get_mut("aaa-lib@^1.0.0")
        .unwrap()
        .applied
        .get_mut("1.0.0")
        .unwrap()
        .original_integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_string();
    lock_b
        .write_all(&project_b.path().join("lpm.lock"))
        .unwrap();

    let out_b_drift = lpm_with_registry(&project_b, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install", "--frozen-lockfile"])
        .output()
        .expect("install project B drift");
    assert!(
        !out_b_drift.status.success(),
        "project B drifted frozen install must fail"
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'demo-patched';\n",
        "project A's shared patched demo-lib must stay intact after project B baseline drift failure"
    );

    // Case 2: Project C shares demo-lib, has an invalid hunk on aaa-lib with a matching patch sha256.
    let project_c = TempProject::empty(&project_a.read_file("package.json"));
    let bad_hunk = "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'nonexistent-context';\n+module.exports = 'aaa-bad';\n";
    project_c.write_file("patches/aaa.patch", bad_hunk);
    project_c.write_file(
        "patches/demo.patch",
        &project_a.read_file("patches/demo.patch"),
    );
    let mut lock_c =
        lpm_lockfile::Lockfile::read_from_file(&project_a.path().join("lpm.lock")).unwrap();
    use sha2::{Digest, Sha256};
    let bad_sha = format!(
        "sha256-{}",
        hex::encode(Sha256::digest(bad_hunk.as_bytes()))
    );
    lock_c.patches.get_mut("aaa-lib@^1.0.0").unwrap().sha256 = bad_sha;
    lock_c
        .write_all(&project_c.path().join("lpm.lock"))
        .unwrap();

    let out_c_hunk = lpm_with_registry(&project_c, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install", "--frozen-lockfile"])
        .output()
        .expect("install project C bad hunk");
    assert!(
        !out_c_hunk.status.success(),
        "project C invalid-hunk frozen install must fail"
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'demo-patched';\n",
        "project A's shared patched demo-lib must stay intact after project C invalid-hunk failure"
    );
}

#[tokio::test]
async fn patch_commit_rejects_range_overlapping_another_locked_version() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[
            (
                "1.2.0",
                serde_json::json!({}),
                &[("lib.js", b"module.exports = 'v1.2';\n")],
            ),
            (
                "1.3.0",
                serde_json::json!({}),
                &[("lib.js", b"module.exports = 'v1.3';\n")],
            ),
        ],
    )
    .await;
    publish_custom_versions(
        &mock,
        "holder-13",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "demo-lib": "1.3.0" } }),
            &[("index.js", b"module.exports = require('demo-lib');\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "commit-overlap-other-version",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0", "holder-13": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@~1.3.0": { "path": "patches/demo-13.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-13.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'v1.3';\n+module.exports = 'v1.3-patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    let stage = lpm(&project)
        .args(["--json", "patch", "demo-lib@1.2.0", "--range", "^1.0.0"])
        .output()
        .expect("stage range patch");
    assert!(
        stage.status.success(),
        "staging range patch failed: {}",
        String::from_utf8_lossy(&stage.stderr)
    );
    let stage_json: serde_json::Value = serde_json::from_slice(&stage.stdout).unwrap();
    let edit_dir = std::path::PathBuf::from(stage_json["staging_dir"].as_str().unwrap());
    std::fs::write(
        edit_dir.join("node_modules/demo-lib/lib.js"),
        "module.exports = 'v1.2-patched';\n",
    )
    .unwrap();

    let commit = lpm(&project)
        .args(["patch-commit", edit_dir.to_str().unwrap()])
        .output()
        .expect("patch-commit overlapping range");
    assert!(
        !commit.status.success(),
        "patch-commit must reject a range overlapping an existing range on another locked version"
    );
    let stderr = String::from_utf8_lossy(&commit.stderr);
    assert!(
        stderr.contains("ambiguous"),
        "expected ambiguity diagnostic, got: {stderr}"
    );
}

#[tokio::test]
async fn patch_commit_and_patch_remove_keep_allow_unused_patches_snapshot_valid_for_frozen_replay()
{
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "allow-unused-commit-remove",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "allowUnusedPatches": true
            }
        }"#,
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Add the first patch via patch + patch-commit, then replay frozen immediately.
    let stage = lpm(&project)
        .args(["--json", "patch", "demo-lib@1.2.0", "--range", "^1.0.0"])
        .output()
        .expect("stage first patch");
    assert!(stage.status.success());
    let stage_json: serde_json::Value = serde_json::from_slice(&stage.stdout).unwrap();
    let edit_dir = std::path::PathBuf::from(stage_json["staging_dir"].as_str().unwrap());
    std::fs::write(
        edit_dir.join("node_modules/demo-lib/lib.js"),
        "module.exports = 'patched';\n",
    )
    .unwrap();

    let commit = lpm(&project)
        .args(["patch-commit", edit_dir.to_str().unwrap()])
        .output()
        .expect("commit first patch");
    assert!(
        commit.status.success(),
        "patch-commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );

    let frozen_after_commit = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        frozen_after_commit.status.success(),
        "frozen replay after adding first patch with allowUnusedPatches failed: {}",
        String::from_utf8_lossy(&frozen_after_commit.stderr)
    );

    // Remove the last patch via patch-remove, then replay frozen immediately.
    let remove = lpm(&project)
        .args(["patch-remove", "demo-lib@^1.0.0"])
        .output()
        .expect("remove last patch");
    assert!(
        remove.status.success(),
        "patch-remove failed: {}",
        String::from_utf8_lossy(&remove.stderr)
    );

    let frozen_after_remove = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        frozen_after_remove.status.success(),
        "frozen replay after removing last patch with allowUnusedPatches failed: {}",
        String::from_utf8_lossy(&frozen_after_remove.stderr)
    );
}

#[tokio::test]
async fn warm_install_heals_reverted_patch_output_and_empty_install_clears_patch_state() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "warm-heal-and-empty-cleanup",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/demo-range.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());
    assert!(project.path().join(".lpm/patch-state.json").is_file());

    // Revert the installed patched file back to original bytes and verify a warm install heals it.
    let installed_lib =
        std::fs::canonicalize(project.path().join("node_modules/demo-lib/lib.js")).unwrap();
    std::fs::write(&installed_lib, "module.exports = 'original';\n").unwrap();
    let warm = run_install(&project, &mock, &["--json"]);
    assert!(warm.status.success());
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'patched';\n",
        "warm install must re-apply and heal externally reverted patch output"
    );

    // Remove the sole patch registration via patch-remove and remove the sole dependency, then install.
    let remove_patch = lpm(&project)
        .args(["patch-remove", "demo-lib@^1.0.0"])
        .output()
        .expect("patch-remove sole patch");
    assert!(
        remove_patch.status.success(),
        "patch-remove failed: {}",
        String::from_utf8_lossy(&remove_patch.stderr)
    );
    project.write_file(
        "package.json",
        r#"{
            "name": "warm-heal-and-empty-cleanup",
            "version": "1.0.0"
        }"#,
    );
    let empty_out = run_install(&project, &mock, &[]);
    assert!(
        empty_out.status.success(),
        "empty install failed: {}",
        String::from_utf8_lossy(&empty_out.stderr)
    );
    assert!(
        !project.path().join(".lpm/patch-state.json").exists(),
        "empty install after removing last patch must delete stale patch-state.json"
    );
}

#[tokio::test]
async fn omit_dev_overlap_and_readonly_node_modules_preserve_other_projects_shared_v2_patch() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'demo-original';\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "dev-only",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("lib.js", b"module.exports = 'dev-original';\n")],
        )],
    )
    .await;

    let shared_lpm_home = tempfile::tempdir().unwrap();
    let project_a = TempProject::empty(
        r#"{
            "name": "shared-a",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    project_a.write_file(
        "patches/demo.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'demo-original';\n+module.exports = 'demo-patched';\n",
    );
    let out_a = lpm_with_registry(&project_a, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install"])
        .output()
        .expect("install project A");
    assert!(out_a.status.success());

    // Case 1: Project B runs mutable `--omit=dev` with overlapping range patches on omitted dev-only.
    let project_b = TempProject::empty(
        r#"{
            "name": "shared-b-omit",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "devDependencies": { "dev-only": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" },
                    "dev-only@^1.0.0": { "path": "patches/dev.patch" },
                    "dev-only@>=1.1.0": { "path": "patches/dev.patch" }
                }
            }
        }"#,
    );
    project_b.write_file(
        "patches/demo.patch",
        &project_a.read_file("patches/demo.patch"),
    );
    project_b.write_file(
        "patches/dev.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'dev-original';\n+module.exports = 'dev-patched';\n",
    );
    let out_b = lpm_with_registry(&project_b, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install", "--omit=dev"])
        .output()
        .expect("install project B omit dev overlap");
    assert!(
        !out_b.status.success(),
        "overlapping omitted dev range patch must fail"
    );
    assert_eq!(
        std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'demo-patched';\n",
        "project A's shared patched demo-lib must remain patched after project B --omit=dev failure"
    );

    // Case 2: Project C fails creating root symlinks in a read-only node_modules.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let project_c = TempProject::empty(&project_a.read_file("package.json"));
        project_c.write_file(
            "patches/demo.patch",
            &project_a.read_file("patches/demo.patch"),
        );
        std::fs::copy(
            project_a.path().join("lpm.lock"),
            project_c.path().join("lpm.lock"),
        )
        .unwrap();
        let ro_nm = project_c.path().join("node_modules");
        std::fs::create_dir_all(&ro_nm).unwrap();
        std::fs::set_permissions(&ro_nm, std::fs::Permissions::from_mode(0o555)).unwrap();

        let out_c = lpm_with_registry(&project_c, &mock.url())
            .env("LPM_HOME", shared_lpm_home.path())
            .args(["install", "--frozen-lockfile"])
            .output()
            .expect("install project C read-only node_modules");
        let _ = std::fs::set_permissions(&ro_nm, std::fs::Permissions::from_mode(0o755));
        assert!(
            !out_c.status.success(),
            "frozen install into read-only node_modules must fail"
        );
        assert_eq!(
            std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
            "module.exports = 'demo-patched';\n",
            "project A's shared patched demo-lib must remain patched after project C read-only node_modules failure"
        );
    }
}

#[tokio::test]
async fn patched_project_with_out_of_range_optional_peer_and_two_peer_versions_keeps_authoritative_peers()
 {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "peer-pkg",
        &[
            ("1.0.0", serde_json::json!({}), &[("index.js", b"1\n")]),
            ("2.0.0", serde_json::json!({}), &[("index.js", b"2\n")]),
        ],
    )
    .await;
    publish_custom_versions(
        &mock,
        "holder-two",
        &[(
            "1.0.0",
            serde_json::json!({ "dependencies": { "peer-pkg": "2.0.0" } }),
            &[("index.js", b"module.exports = 2;\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "optional-peer-consumer",
        &[(
            "1.0.0",
            serde_json::json!({
                "peerDependencies": { "peer-pkg": "^3.0.0" },
                "peerDependenciesMeta": { "peer-pkg": { "optional": true } }
            }),
            &[("lib.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "patched-authoritative-peers",
            "version": "1.0.0",
            "dependencies": {
                "peer-pkg": "1.0.0",
                "holder-two": "1.0.0",
                "optional-peer-consumer": "1.0.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "optional-peer-consumer@^1.0.0": { "path": "patches/consumer.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/consumer.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );

    let out = run_install(&project, &mock, &[]);
    assert!(
        out.status.success(),
        "patched install with unmatched optional peer and two installed versions must succeed using authoritative peer context: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join("node_modules/optional-peer-consumer/lib.js")
        )
        .unwrap(),
        "module.exports = 'patched';\n"
    );

    // Warm lockfile replay must also keep authoritative peer context and patched bytes.
    let warm = run_install(&project, &mock, &[]);
    assert!(
        warm.status.success(),
        "warm patched replay with unmatched optional peer must succeed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join("node_modules/optional-peer-consumer/lib.js")
        )
        .unwrap(),
        "module.exports = 'patched';\n"
    );
}

#[tokio::test]
async fn patched_v2_entry_heals_deleted_unpatched_sibling_and_refreshes_edited_file_dependency() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[
                ("lib.js", b"module.exports = 'original';\n"),
                ("sibling.js", b"module.exports = 'sibling-original';\n"),
            ],
        )],
    )
    .await;

    let shared_lpm_home = tempfile::tempdir().unwrap();
    let project_a = TempProject::empty(
        r#"{
            "name": "tree-heal-a",
            "version": "1.0.0",
            "dependencies": { "demo-lib": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                }
            }
        }"#,
    );
    project_a.write_file(
        "patches/demo.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    let out_a = lpm_with_registry(&project_a, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install"])
        .output()
        .expect("install project A");
    assert!(out_a.status.success());

    // Delete an unpatched sibling file from the shared v2 patched entry.
    let sibling_path =
        std::fs::canonicalize(project_a.path().join("node_modules/demo-lib/sibling.js")).unwrap();
    std::fs::remove_file(&sibling_path).unwrap();

    // Project B sharing the store with tree integrity must detect the missing sibling and heal it.
    let project_b = TempProject::empty(&project_a.read_file("package.json"));
    project_b.write_file(
        "patches/demo.patch",
        &project_a.read_file("patches/demo.patch"),
    );
    std::fs::copy(
        project_a.path().join("lpm.lock"),
        project_b.path().join("lpm.lock"),
    )
    .unwrap();
    let out_b = lpm_with_registry(&project_b, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--frozen-lockfile"])
        .output()
        .expect("install project B tree integrity");
    assert!(
        out_b.status.success(),
        "project B tree-integrity frozen install failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project_b.path().join("node_modules/demo-lib/sibling.js")).unwrap(),
        "module.exports = 'sibling-original';\n",
        "deleted unpatched sibling file in patched v2 entry must be healed"
    );
    assert_eq!(
        std::fs::read_to_string(project_b.path().join("node_modules/demo-lib/lib.js")).unwrap(),
        "module.exports = 'patched';\n"
    );

    // Case 2: Patched `file:` local dependency editing an unpatched source file refreshes cleanly.
    let local_project = TempProject::empty(
        r#"{
            "name": "file-patch-refresh",
            "version": "1.0.0",
            "dependencies": { "local-lib": "file:./local-lib" },
            "lpm": {
                "patchedDependencies": {
                    "local-lib@^1.0.0": { "path": "patches/local.patch" }
                }
            }
        }"#,
    );
    local_project.write_file(
        "local-lib/package.json",
        r#"{"name":"local-lib","version":"1.0.0"}"#,
    );
    local_project.write_file("local-lib/lib.js", "module.exports = 'original';\n");
    local_project.write_file("local-lib/other.js", "module.exports = 'v1';\n");
    local_project.write_file(
        "patches/local.patch",
        "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&local_project, &mock, &[]).status.success());
    assert_eq!(
        std::fs::read_to_string(local_project.path().join("node_modules/local-lib/other.js"))
            .unwrap(),
        "module.exports = 'v1';\n"
    );

    // Edit the unpatched source file inside `file:./local-lib` and re-install.
    local_project.write_file("local-lib/other.js", "module.exports = 'v2';\n");
    let refresh = run_install(&local_project, &mock, &[]);
    assert!(
        refresh.status.success(),
        "re-installing patched file: dependency after editing unpatched file failed: {}",
        String::from_utf8_lossy(&refresh.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(local_project.path().join("node_modules/local-lib/other.js"))
            .unwrap(),
        "module.exports = 'v2';\n",
        "patched file: dependency must refresh edited unpatched source files"
    );
    assert_eq!(
        std::fs::read_to_string(local_project.path().join("node_modules/local-lib/lib.js"))
            .unwrap(),
        "module.exports = 'patched';\n"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn failed_second_project_finalize_preserves_shared_v2_patch_across_integrity_policy_switches_and_sibling_heals()
 {
    use std::os::unix::fs::PermissionsExt;

    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[
                ("lib.js", b"module.exports = 'demo-original';\n"),
                ("sibling.js", b"module.exports = 'sibling-original';\n"),
            ],
        )],
    )
    .await;

    for (policy_a, policy_b, delete_sibling) in [
        ("source", "tree", false),
        ("tree", "source", false),
        ("tree", "tree", true),
    ] {
        let shared_lpm_home = tempfile::tempdir().unwrap();
        let project_a = TempProject::empty(
            r#"{
                "name": "policy-switch-a",
                "version": "1.0.0",
                "dependencies": { "demo-lib": "1.2.0" },
                "lpm": {
                    "patchedDependencies": {
                        "demo-lib@^1.0.0": { "path": "patches/demo.patch" }
                    }
                }
            }"#,
        );
        project_a.write_file(
            "patches/demo.patch",
            "--- a/lib.js\n+++ b/lib.js\n@@ -1 +1 @@\n-module.exports = 'demo-original';\n+module.exports = 'demo-patched';\n",
        );
        let out_a = lpm_with_registry(&project_a, &mock.url())
            .env("LPM_HOME", shared_lpm_home.path())
            .env("LPM_V2_OBJECT_INTEGRITY", policy_a)
            .args(["install"])
            .output()
            .expect("install project A");
        assert!(
            out_a.status.success(),
            "project A install ({policy_a}) failed: {}",
            String::from_utf8_lossy(&out_a.stderr)
        );

        if delete_sibling {
            let sibling =
                std::fs::canonicalize(project_a.path().join("node_modules/demo-lib/sibling.js"))
                    .unwrap();
            std::fs::remove_file(&sibling).unwrap();
        }

        let project_b = TempProject::empty(&project_a.read_file("package.json"));
        project_b.write_file(
            "patches/demo.patch",
            &project_a.read_file("patches/demo.patch"),
        );
        std::fs::copy(
            project_a.path().join("lpm.lock"),
            project_b.path().join("lpm.lock"),
        )
        .unwrap();
        let ro_nm = project_b.path().join("node_modules");
        std::fs::create_dir_all(&ro_nm).unwrap();
        std::fs::set_permissions(&ro_nm, std::fs::Permissions::from_mode(0o555)).unwrap();

        let out_b = lpm_with_registry(&project_b, &mock.url())
            .env("LPM_HOME", shared_lpm_home.path())
            .env("LPM_V2_OBJECT_INTEGRITY", policy_b)
            .args(["install", "--frozen-lockfile"])
            .output()
            .expect("install project B with read-only node_modules");

        // Restore permissions before assertions so tempdir cleanup succeeds.
        let _ = std::fs::set_permissions(&ro_nm, std::fs::Permissions::from_mode(0o755));

        assert!(
            !out_b.status.success(),
            "project B install ({policy_a} -> {policy_b}, delete_sibling={delete_sibling}) should fail on read-only node_modules"
        );
        let stderr_b = String::from_utf8_lossy(&out_b.stderr).to_ascii_lowercase();
        assert!(
            stderr_b.contains("permission denied") || stderr_b.contains("read-only"),
            "project B must fail due to read-only node_modules, got: {stderr_b}"
        );
        assert_eq!(
            std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js")).unwrap(),
            "module.exports = 'demo-patched';\n",
            "project A must retain patched bytes after project B failed finalize ({policy_a} -> {policy_b}, delete_sibling={delete_sibling})"
        );
        if delete_sibling {
            let _ = std::fs::remove_file(project_a.path().join(".lpm/install-hash"));
            let heal_a = lpm_with_registry(&project_a, &mock.url())
                .env("LPM_HOME", shared_lpm_home.path())
                .env("LPM_V2_OBJECT_INTEGRITY", policy_b)
                .args(["install", "--frozen-lockfile"])
                .output()
                .expect("reinstall project A to heal deleted sibling");
            assert!(
                heal_a.status.success(),
                "project A reinstall must heal deleted sibling: {}",
                String::from_utf8_lossy(&heal_a.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/lib.js"))
                    .unwrap(),
                "module.exports = 'demo-patched';\n",
                "project A must keep patched bytes after healing deleted sibling"
            );
            assert_eq!(
                std::fs::read_to_string(project_a.path().join("node_modules/demo-lib/sibling.js"))
                    .unwrap(),
                "module.exports = 'sibling-original';\n",
                "healed unpatched sibling must also be restored when local entry was re-sealed"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn failed_reverted_v2_patch_repair_does_not_partially_mutate_shared_entry() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "two-file-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[
                ("a.js", b"module.exports = 'a-original';\n"),
                ("b.js", b"module.exports = 'b-original';\n"),
            ],
        )],
    )
    .await;

    let big_line = "x".repeat(200 * 1024);
    let patch_text = format!(
        "--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-module.exports = 'a-original';\n+module.exports = 'a-patched';\n--- a/b.js\n+++ b/b.js\n@@ -1 +1 @@\n-module.exports = 'b-original';\n+module.exports = '{big_line}';\n"
    );

    let shared_lpm_home = tempfile::tempdir().unwrap();
    let project = TempProject::empty(
        r#"{
            "name": "reverted-repair-atomic",
            "version": "1.0.0",
            "dependencies": { "two-file-lib": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "two-file-lib@^1.0.0": { "path": "patches/two-file.patch" }
                }
            }
        }"#,
    );
    project.write_file("patches/two-file.patch", &patch_text);

    let initial = lpm_with_registry(&project, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install"])
        .output()
        .expect("initial install");
    assert!(
        initial.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );

    // Revert both patched files in the shared v2 link entry back to pristine bytes.
    let shared_a =
        std::fs::canonicalize(project.path().join("node_modules/two-file-lib/a.js")).unwrap();
    let shared_b =
        std::fs::canonicalize(project.path().join("node_modules/two-file-lib/b.js")).unwrap();
    std::fs::write(&shared_a, "module.exports = 'a-original';\n").unwrap();
    std::fs::write(&shared_b, "module.exports = 'b-original';\n").unwrap();

    // Run a warm frozen install on the same project under a 64 KiB RLIMIT_FSIZE
    // cap so writing the second file (200 KiB) fails with SIGXFSZ or EFBIG.
    // Because repair runs in private staging before atomic swap, the first file
    // MUST remain pristine rather than leaving the entry half-patched.
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
    let mut cmd = support::lpm_spawnable_with_registry(&project, &mock.url());
    cmd.env("LPM_HOME", shared_lpm_home.path())
        .args(["install", "--frozen-lockfile"]);
    // SAFETY: `setrlimit` is async-signal-safe and mutates only the child
    // process's own `RLIMIT_FSIZE` right before `exec`.
    unsafe {
        cmd.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 65_536,
                rlim_max: 65_536,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let failed_repair = cmd.output().expect("run repair under RLIMIT_FSIZE");
    let stderr_text = String::from_utf8_lossy(&failed_repair.stderr).to_ascii_lowercase();
    let hit_fsize_limit = failed_repair.status.signal() == Some(libc::SIGXFSZ)
        || stderr_text.contains("file too large")
        || stderr_text.contains("efbig");
    assert!(
        !failed_repair.status.success() && hit_fsize_limit,
        "repair under 64 KiB RLIMIT_FSIZE must fail via SIGXFSZ/EFBIG when patching 200 KiB file; status={:?} stdout={} stderr={}",
        failed_repair.status,
        String::from_utf8_lossy(&failed_repair.stdout),
        String::from_utf8_lossy(&failed_repair.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&shared_a).unwrap(),
        "module.exports = 'a-original';\n",
        "failed repair must NOT leave first file patched while second file stays pristine"
    );
    assert_eq!(
        std::fs::read_to_string(&shared_b).unwrap(),
        "module.exports = 'b-original';\n"
    );

    // Without the file-size cap, the next install atomically heals both files.
    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
    let healed = lpm_with_registry(&project, &mock.url())
        .env("LPM_HOME", shared_lpm_home.path())
        .args(["install", "--frozen-lockfile"])
        .output()
        .expect("normal warm install heals reverted entry");
    assert!(
        healed.status.success(),
        "normal warm install should atomically repair reverted entry: {}",
        String::from_utf8_lossy(&healed.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&shared_a).unwrap(),
        "module.exports = 'a-patched';\n"
    );
    assert_eq!(
        std::fs::read_to_string(&shared_b).unwrap(),
        format!("module.exports = '{big_line}';\n")
    );
}

#[tokio::test]
async fn refused_upgrade_of_an_exact_patched_package_leaves_node_modules_unchanged() {
    let mock = MockRegistry::start().await;
    let integrities = publish_custom_versions(
        &mock,
        "demo-lib",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                &[("index.js", b"module.exports = 'v1-original';\n")],
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                &[("index.js", b"module.exports = 'v2-original';\n")],
            ),
        ],
    )
    .await;
    let integrity_v1 = &integrities["1.0.0"];

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "exact-patch-upgrade-guard",
            "version": "1.0.0",
            "dependencies": {{ "demo-lib": "^1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "demo-lib@1.0.0": {{
                        "path": "patches/demo-lib@1.0.0.patch",
                        "originalIntegrity": "{integrity_v1}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/demo-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'v1-original';\n+module.exports = 'v1-patched';\n",
    );
    let initial = run_install(&project, &mock, &[]);
    assert!(
        initial.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/index.js")).unwrap(),
        "module.exports = 'v1-patched';\n"
    );

    let upgrade = lpm_with_registry(&project, &mock.url())
        .args(["install", "demo-lib@2.0.0"])
        .output()
        .expect("run refused upgrade");
    assert!(
        !upgrade.status.success(),
        "upgrading past an exact-pin patch must refuse"
    );
    let stderr = String::from_utf8_lossy(&upgrade.stderr);
    assert!(
        stderr.contains("lpm patch demo-lib@2.0.0") && stderr.contains("lpm patch-remove"),
        "error must suggest re-patching or patch-remove, got:\n{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/index.js")).unwrap(),
        "module.exports = 'v1-patched';\n",
        "node_modules must remain untouched on refused upgrade"
    );
}

#[tokio::test]
async fn install_drops_a_patch_whose_entry_was_deleted_from_package_json() {
    let mock = MockRegistry::start().await;
    let integrities = publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;
    let integrity = &integrities["1.0.0"];

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "hand-removed-patch",
            "version": "1.0.0",
            "dependencies": {{ "demo-lib": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "demo-lib@1.0.0": {{
                        "path": "patches/demo-lib@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/demo-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/index.js")).unwrap(),
        "module.exports = 'patched';\n"
    );

    // Delete the patch entry from package.json by hand.
    project.write_file(
        "package.json",
        r#"{"name":"hand-removed-patch","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}}"#,
    );
    let reinstall = run_install(&project, &mock, &[]);
    assert!(
        reinstall.status.success(),
        "mutable install must reconcile hand-deleted patch entry: {}",
        String::from_utf8_lossy(&reinstall.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/index.js")).unwrap(),
        "module.exports = 'original';\n",
        "relink must restore unpatched package contents"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert!(
        lock.patches.is_empty(),
        "lockfile patch record must be removed"
    );
}

#[tokio::test]
async fn install_records_a_patch_entry_added_by_hand() {
    let mock = MockRegistry::start().await;
    let integrities = publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;
    let integrity = &integrities["1.0.0"];

    let project = TempProject::empty(
        r#"{"name":"hand-added-patch","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}}"#,
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Add patch file and package.json entry by hand.
    project.write_file(
        "patches/demo-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'hand-patched';\n",
    );
    project.write_file(
        "package.json",
        &format!(
            r#"{{
            "name": "hand-added-patch",
            "version": "1.0.0",
            "dependencies": {{ "demo-lib": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "demo-lib@1.0.0": {{
                        "path": "patches/demo-lib@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
        ),
    );

    let reinstall = run_install(&project, &mock, &[]);
    assert!(
        reinstall.status.success(),
        "mutable install must accept hand-added patch entry: {}",
        String::from_utf8_lossy(&reinstall.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/demo-lib/index.js")).unwrap(),
        "module.exports = 'hand-patched';\n"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert!(lock.patches.contains_key("demo-lib@1.0.0"));
}

#[tokio::test]
async fn frozen_install_still_refuses_a_patch_entry_missing_from_package_json() {
    let mock = MockRegistry::start().await;
    let integrities = publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;
    let integrity = &integrities["1.0.0"];

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "frozen-removed-patch",
            "version": "1.0.0",
            "dependencies": {{ "demo-lib": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "demo-lib@1.0.0": {{
                        "path": "patches/demo-lib@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/demo-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    project.write_file(
        "package.json",
        r#"{"name":"frozen-removed-patch","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}}"#,
    );
    let frozen = run_install(&project, &mock, &["--frozen-lockfile"]);
    assert!(
        !frozen.status.success(),
        "frozen install must refuse mismatch"
    );
    let stderr = String::from_utf8_lossy(&frozen.stderr);
    assert!(
        stderr.contains("lpm patch-remove demo-lib@1.0.0"),
        "hint must suggest lpm patch-remove <selector>, got:\n{stderr}"
    );
}

#[tokio::test]
async fn patch_remove_cleans_a_patch_recorded_only_in_the_lockfile() {
    let mock = MockRegistry::start().await;
    let integrities = publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'original';\n")],
        )],
    )
    .await;
    let integrity = &integrities["1.0.0"];

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "lockfile-only-patch-remove",
            "version": "1.0.0",
            "dependencies": {{ "demo-lib": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "demo-lib@1.0.0": {{
                        "path": "patches/demo-lib@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/demo-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'patched';\n",
    );
    assert!(run_install(&project, &mock, &[]).status.success());

    // Remove only from package.json, leaving lpm.lock and patches/ behind.
    project.write_file(
        "package.json",
        r#"{"name":"lockfile-only-patch-remove","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}}"#,
    );
    let remove = lpm(&project)
        .args(["patch-remove", "demo-lib@1.0.0"])
        .output()
        .expect("run patch-remove");
    assert!(
        remove.status.success(),
        "patch-remove must clean lockfile-only patch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr),
    );
    assert!(!project.path().join("patches/demo-lib@1.0.0.patch").exists());
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert!(lock.patches.is_empty());
}

#[tokio::test]
async fn patch_exact_version_without_a_lockfile_stages_the_installed_package() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "demo-lib",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'hello';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"exact-without-lock","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}}"#,
    );
    assert!(run_install(&project, &mock, &[]).status.success());
    let _ = std::fs::remove_file(project.path().join("lpm.lock"));
    let _ = std::fs::remove_file(project.path().join("lpm.lockb"));

    let stage = lpm(&project)
        .args(["--json", "patch", "demo-lib@1.0.0"])
        .output()
        .expect("stage exact patch without lockfile");
    assert!(
        stage.status.success(),
        "exact patch without lockfile must stage installed package:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&stage.stdout),
        String::from_utf8_lossy(&stage.stderr),
    );
    let payload: serde_json::Value = serde_json::from_slice(&stage.stdout).unwrap();
    let staging_dir = std::path::PathBuf::from(payload["staging_dir"].as_str().unwrap());
    assert!(staging_dir.join("node_modules/demo-lib/index.js").is_file());
    let _ = std::fs::remove_dir_all(&staging_dir);
}

#[tokio::test]
async fn patch_at_workspace_root_finds_a_members_dependency() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "member-only-dep",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'member-dep';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"member-only-dep":"1.0.0"}}"#,
    );

    let home = tempfile::tempdir().unwrap();
    let install = lpm_with_registry(&project, &mock.url())
        .env("LPM_HOME", home.path())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let stage = lpm(&project)
        .env("LPM_HOME", home.path())
        .args(["--json", "patch", "member-only-dep"])
        .output()
        .expect("stage member dependency from workspace root");
    assert!(
        stage.status.success(),
        "lpm patch at workspace root must find a member's dependency:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&stage.stdout),
        String::from_utf8_lossy(&stage.stderr),
    );
    let payload: serde_json::Value = serde_json::from_slice(&stage.stdout).unwrap();
    let staging_dir = std::path::PathBuf::from(payload["staging_dir"].as_str().unwrap());
    assert!(
        staging_dir
            .join("node_modules/member-only-dep/index.js")
            .is_file()
    );
    let _ = std::fs::remove_dir_all(&staging_dir);
}

#[tokio::test]
async fn offline_prod_install_honors_omitted_dev_dependency_patch() {
    let mock = MockRegistry::start().await;
    let sris = publish_custom_versions(
        &mock,
        "dev-patched",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await;
    publish_custom_versions(
        &mock,
        "prod-plain",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'prod';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "offline-prod-omitted-patch",
            "version": "1.0.0",
            "dependencies": {{ "prod-plain": "1.0.0" }},
            "devDependencies": {{ "dev-patched": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "dev-patched@1.0.0": {{
                        "path": "patches/dev-patched@1.0.0.patch",
                        "originalIntegrity": "{}"
                    }}
                }}
            }}
        }}"#,
        sris["1.0.0"]
    ));
    project.write_file(
        "patches/dev-patched@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );

    let first = run_install(&project, &mock, &[]);
    assert!(
        first.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let offline_prod = run_install(
        &project,
        &mock,
        &["--prod", "--offline", "--frozen-lockfile"],
    );
    assert!(
        offline_prod.status.success(),
        "offline --prod install must honor omitted devDependency patch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline_prod.stdout),
        String::from_utf8_lossy(&offline_prod.stderr),
    );
    assert!(
        project
            .path()
            .join("node_modules/prod-plain/index.js")
            .is_file(),
        "prod dependency must be installed"
    );
    assert!(
        !project.path().join("node_modules/dev-patched").exists(),
        "dev dependency must remain omitted under --prod"
    );
}

#[tokio::test]
async fn patch_remove_by_bare_name_prefers_registered_range_entry_without_false_ambiguity() {
    let mock = MockRegistry::start().await;
    publish_custom_versions(
        &mock,
        "range-leaf",
        &[(
            "1.2.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "bare-range-remove",
            "version": "1.0.0",
            "dependencies": { "range-leaf": "1.2.0" },
            "lpm": {
                "patchedDependencies": {
                    "range-leaf@^1.0.0": { "path": "patches/range-leaf@^1.0.0-abc12345.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/range-leaf@^1.0.0-abc12345.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );

    let first = run_install(&project, &mock, &[]);
    assert!(
        first.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let remove = lpm(&project)
        .args(["patch-remove", "range-leaf"])
        .output()
        .expect("patch-remove by bare name");
    assert!(
        remove.status.success(),
        "bare patch-remove must resolve registered range entry without false ambiguity:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr),
    );
    assert!(
        !project
            .path()
            .join("patches/range-leaf@^1.0.0-abc12345.patch")
            .exists(),
        "registered range patch file must be removed"
    );
}

#[test]
fn patch_remove_skips_pnpm_patched_dependencies_file() {
    let project = TempProject::empty(
        r#"{
            "name": "pnpm-owned-patch",
            "version": "1.0.0",
            "pnpm": {
                "patchedDependencies": {
                    "pnpm-lib@1.0.0": "patches/pnpm-lib@1.0.0.patch"
                }
            }
        }"#,
    );
    project.write_file(
        "patches/pnpm-lib@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-a\n+b\n",
    );

    let remove = lpm(&project)
        .args(["patch-remove", "pnpm-lib@1.0.0"])
        .output()
        .expect("patch-remove on pnpm-managed patch");
    assert!(
        !remove.status.success(),
        "patch-remove must not claim or delete pnpm-managed patch files"
    );
    assert!(
        project
            .path()
            .join("patches/pnpm-lib@1.0.0.patch")
            .is_file(),
        "pnpm-managed patch file must remain untouched on disk"
    );
}

#[tokio::test]
async fn patch_remove_in_workspace_member_refuses_inherited_workspace_root_patch() {
    let mock = MockRegistry::start().await;
    let sris = publish_custom_versions(
        &mock,
        "root-patched",
        &[(
            "1.0.0",
            serde_json::json!({}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "root-patched@1.0.0": {{
                        "path": "patches/root-patched@1.0.0.patch",
                        "originalIntegrity": "{}"
                    }}
                }}
            }}
        }}"#,
        sris["1.0.0"]
    ));
    project.write_file(
        "patches/root-patched@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"root-patched":"1.0.0"}}"#,
    );

    let install = run_install(&project, &mock, &[]);
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let remove = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["patch-remove", "root-patched@1.0.0"])
        .output()
        .expect("patch-remove inherited root patch from member");
    assert!(
        !remove.status.success(),
        "patch-remove in member must refuse inherited workspace-root patch instead of falsely succeeding"
    );
    let stderr = String::from_utf8_lossy(&remove.stderr);
    assert!(
        stderr.contains("workspace root"),
        "refusal must point the user to the workspace root, got:\n{stderr}"
    );
    assert!(
        project
            .path()
            .join("patches/root-patched@1.0.0.patch")
            .is_file(),
        "workspace root patch file must remain intact"
    );
}

#[test]
fn patch_remove_preserves_pnpm_workspace_yaml_patch_file() {
    let project = TempProject::empty(r#"{"name":"pnpm-yaml-app","version":"1.0.0"}"#);
    project.write_file(
        "pnpm-workspace.yaml",
        "patchedDependencies:\n  yaml-leaf@1.0.0: patches/yaml-leaf@1.0.0.patch\n",
    );
    project.write_file(
        "patches/yaml-leaf@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+new\n",
    );

    let remove = lpm(&project)
        .args(["patch-remove", "yaml-leaf"])
        .output()
        .expect("patch-remove against pnpm-workspace.yaml patch file");
    assert!(
        !remove.status.success(),
        "patch-remove must not delete a file referenced by pnpm-workspace.yaml patchedDependencies"
    );
    assert!(
        project
            .path()
            .join("patches/yaml-leaf@1.0.0.patch")
            .is_file(),
        "pnpm-workspace.yaml patch file must remain intact"
    );
}

#[tokio::test]
async fn patch_remove_in_workspace_member_refuses_ambiguous_inherited_root_patches() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let sris = publish_custom_versions(
        &mock,
        "multi-root-leaf",
        &[
            (
                "1.0.0",
                serde_json::json!({}),
                &[("index.js", b"module.exports = 'orig-1';\n")],
            ),
            (
                "2.0.0",
                serde_json::json!({}),
                &[("index.js", b"module.exports = 'orig-2';\n")],
            ),
        ],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "ws-root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "multi-root-leaf@1.0.0": {{
                        "path": "patches/multi-root-leaf@1.0.0.patch",
                        "originalIntegrity": "{sri1}"
                    }},
                    "multi-root-leaf@2.0.0": {{
                        "path": "patches/multi-root-leaf@2.0.0.patch",
                        "originalIntegrity": "{sri2}"
                    }}
                }}
            }}
        }}"#,
        sri1 = sris["1.0.0"],
        sri2 = sris["2.0.0"],
    ));
    project.write_file(
        "patches/multi-root-leaf@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig-1';\n+module.exports = 'patched-1';\n",
    );
    project.write_file(
        "patches/multi-root-leaf@2.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig-2';\n+module.exports = 'patched-2';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"multi-root-leaf":"1.0.0"}}"#,
    );
    // An untracked local file under the member's patches/ must NOT be targeted
    // when multiple inherited root patches exist for the bare package name.
    project.write_file(
        "packages/app/patches/multi-root-leaf@1.0.0.patch",
        "member-local-untracked\n",
    );

    let remove = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["patch-remove", "multi-root-leaf"])
        .output()
        .expect("patch-remove bare name with multiple inherited root patches");
    assert!(
        !remove.status.success(),
        "patch-remove in member must refuse ambiguous inherited workspace-root patches"
    );
    let stderr = String::from_utf8_lossy(&remove.stderr);
    assert!(
        stderr.contains("workspace root"),
        "refusal must point the user to the workspace root, got:\n{stderr}"
    );
    assert!(
        project
            .path()
            .join("packages/app/patches/multi-root-leaf@1.0.0.patch")
            .is_file(),
        "member-local untracked file must not be deleted when inherited root patches are ambiguous"
    );
}
