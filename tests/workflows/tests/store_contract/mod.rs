use super::*;
use std::path::{Path, PathBuf};

fn run_install(project: &TempProject, path: &Path, version: &str) {
    let output = lpm(project)
        .current_dir(path)
        .env("LPM_STORE_VERSION", version)
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "install failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn verify(project: &TempProject, path: &Path) -> (bool, serde_json::Value) {
    let output = lpm(project)
        .current_dir(path)
        .args(["store", "verify", "--deep", "--json"])
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.success(), report)
}

fn write_archive(path: &Path, marker: &str) {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut builder = tar::Builder::new(&mut encoder);
        for (name, bytes) in [
            (
                "package.json",
                br#"{"name":"store-identity-fixture","version":"1.0.0"}"#.as_slice(),
            ),
            ("marker.txt", marker.as_bytes()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/{name}"), bytes)
                .unwrap();
        }
        builder.finish().unwrap();
    }
    encoder.flush().unwrap();
    std::fs::write(path, encoder.finish().unwrap()).unwrap();
}

fn two_source_projects(version: &str) -> (TempProject, PathBuf, PathBuf) {
    let project = TempProject::empty(r#"{"name":"fixture"}"#);
    let paths: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|name| {
            let dir = project.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            write_archive(&dir.join(format!("{name}.tgz")), name);
            std::fs::write(
                dir.join("package.json"),
                serde_json::json!({
                    "name": format!("project-{name}"),
                    "dependencies": { format!("fixture-{name}"): format!("file:./{name}.tgz") }
                })
                .to_string(),
            )
            .unwrap();
            run_install(&project, &dir, version);
            dir
        })
        .collect();
    (project, paths[0].clone(), paths[1].clone())
}

#[test]
fn deep_verify_distinguishes_source_artifacts_shared_between_projects() {
    for version in ["v2", "v3"] {
        let (project, a, b) = two_source_projects(version);
        for path in [&a, &b, project.path()] {
            let (success, report) = verify(&project, path);
            assert!(success, "{version}: {report}");
            assert_eq!(report["corrupted"], 0);
        }
    }
}

#[test]
fn deep_verify_distinguishes_same_coordinate_root_aliases() {
    for version in ["v2", "v3"] {
        let project = TempProject::empty(
            r#"{"name":"fixture","dependencies":{"@test/first":"file:./a.tgz","second":"file:./b.tgz"}}"#,
        );
        write_archive(&project.path().join("a.tgz"), "a");
        write_archive(&project.path().join("b.tgz"), "b");
        run_install(&project, project.path(), version);
        let (success, report) = verify(&project, project.path());
        assert!(success, "{version}: {report}");
    }
}

#[test]
fn deep_verify_rejects_a_root_retargeted_to_another_valid_artifact() {
    let (project, a, b) = two_source_projects("v2");
    let link = a.join("node_modules/fixture-a");
    let other = b.join("node_modules/fixture-b").canonicalize().unwrap();
    lpm_common::symlink::remove_symlink_or_junction_entry(&link).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(&other, &link).unwrap();
    let (success, report) = verify(&project, &a);
    assert!(!success, "{report}");
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue.as_str().unwrap().contains("integrity mismatch")),
        "{report}"
    );
}

#[test]
fn reinstall_repairs_deleted_package_local_dependency_links() {
    for version in ["v2", "v3"] {
        for (parent_name, local_name, child_name) in [
            ("parent", "child", "child"),
            ("parent", "@scope/alias", "child"),
            ("parent", "parent", "parent"),
            ("@scope/parent", "@scope/parent", "@scope/parent"),
        ] {
            let project = TempProject::empty(
                r#"{"name":"fixture","dependencies":{"entry":"file:./parent-src"}}"#,
            );
            project.write_file("parent-src/package.json", &serde_json::json!({
                "name":parent_name,"version":"1.0.0","dependencies":{local_name:"file:../child-src"}
            }).to_string());
            project.write_file(
                "child-src/package.json",
                &serde_json::json!({"name":child_name,"version":"2.0.0"}).to_string(),
            );
            project.write_file("child-src/index.js", "module.exports = 1");
            run_install(&project, project.path(), version);
            let parent = project
                .path()
                .join("node_modules/entry")
                .canonicalize()
                .unwrap();
            let link = if local_name == parent_name {
                parent.join("node_modules").join(local_name)
            } else {
                let node_modules = if parent_name.starts_with('@') {
                    parent.parent().unwrap().parent().unwrap()
                } else {
                    parent.parent().unwrap()
                };
                node_modules.join(local_name)
            };
            let expected = link.canonicalize().unwrap();
            lpm_common::symlink::remove_symlink_or_junction_entry(&link).unwrap();
            std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
            run_install(&project, project.path(), version);
            assert_eq!(
                link.canonicalize().unwrap(),
                expected,
                "{version}: {local_name}"
            );
        }
    }
}

#[test]
fn deep_verify_reports_unmatched_lockfile_records_without_installed_links() {
    let (project, a, _) = two_source_projects("v2");
    std::fs::remove_dir_all(a.join("node_modules")).unwrap();
    let (success, report) = verify(&project, &a);
    assert!(success, "{report}");
    assert_eq!(
        report["lockfile_comparison"],
        serde_json::json!({
            "status": "partial", "packages": 1, "compared_packages": 0, "uncompared_packages": 1
        })
    );
    assert_eq!(report["v2_objects"]["checked"], 2, "{report}");
    let rehashed = report["v2_objects"]["content_rehashed"]
        .as_u64()
        .unwrap_or_default();
    let metadata_only = report["v2_objects"]["metadata_only"]
        .as_u64()
        .unwrap_or_default();
    assert_eq!(rehashed + metadata_only, 2, "{report}");
    insta::assert_json_snapshot!("store_verify_unmatched_lockfile_json_envelope", report, {
        ".bytes_integrity_recomputed" => "[PLATFORM_DEFAULT]",
        ".v2_objects.content_rehashed" => "[PLATFORM_DEFAULT]",
        ".v2_objects.metadata_only" => "[PLATFORM_DEFAULT]",
    });
}

#[test]
fn deep_verify_checks_legacy_registry_integrity_through_installed_links() {
    let project = TempProject::empty(r#"{"name":"fixture"}"#);
    seed_v1_entry(&project, "legacy", "1.0.0", true);
    let expected = v2_sri_and_segment(b"expected").0;
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.metadata.lockfile_version = 12;
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "legacy".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(expected.clone()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "legacy".into(),
        lpm_lockfile::LockedRootResolution {
            package: "legacy".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            ..Default::default()
        },
    );
    project.write_file("lpm.lock", &lockfile.to_toml().unwrap());
    std::fs::create_dir(project.path().join("node_modules")).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &v1_entry_dir(&project, "legacy", "1.0.0"),
        &project.path().join("node_modules/legacy"),
    )
    .unwrap();
    let marker = v1_entry_dir(&project, "legacy", "1.0.0").join(".integrity");
    std::fs::write(&marker, expected).unwrap();
    let (success, report) = verify(&project, project.path());
    assert!(success, "{report}");
    assert_eq!(report["lockfile_comparison"]["compared_packages"], 1);
    std::fs::write(marker, v2_sri_and_segment(b"other").0).unwrap();
    let (success, report) = verify(&project, project.path());
    assert!(!success, "{report}");
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue.as_str().unwrap().contains("integrity mismatch")),
        "{report}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deep_verify_does_not_bind_an_unrelated_v1_coordinate_to_a_virtual_install() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_package("legacy", "1.0.0", &npm_tarball("legacy", "1.0.0"))
        .await;
    let project = TempProject::empty(r#"{"name":"fixture","dependencies":{"legacy":"1.0.0"}}"#);
    seed_v1_entry(&project, "legacy", "1.0.0", true);
    std::fs::write(
        v1_entry_dir(&project, "legacy", "1.0.0").join(".integrity"),
        v2_sri_and_segment(b"other-registry").0,
    )
    .unwrap();
    let output = support::lpm_with_registry(&project, &registry.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (success, report) = verify(&project, project.path());
    assert!(success, "{report}");
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_install_downloads_the_object_when_only_an_unrelated_v1_coordinate_is_stored() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_package("legacy", "1.0.0", &npm_tarball("legacy", "1.0.0"))
        .await;
    let project = TempProject::empty(r#"{"name":"fixture","dependencies":{"legacy":"1.0.0"}}"#);
    let install = || {
        support::lpm_with_registry(&project, &registry.url())
            .env("LPM_STORE_VERSION", "v2")
            .args(["install", "--no-security-summary"])
            .output()
            .unwrap()
    };
    let first = install();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    std::fs::remove_dir_all(store_root(&project).join("v2")).unwrap();
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    seed_v1_entry(&project, "legacy", "1.0.0", true);
    std::fs::write(
        v1_entry_dir(&project, "legacy", "1.0.0").join(".integrity"),
        v2_sri_and_segment(b"other-registry").0,
    )
    .unwrap();

    let locked = install();

    assert!(
        locked.status.success(),
        "{}",
        String::from_utf8_lossy(&locked.stderr)
    );
    assert_eq!(registry.tarball_request_count("legacy", "1.0.0").await, 2);
    let (success, report) = verify(&project, project.path());
    assert!(success, "{report}");
}

#[test]
fn deep_verify_does_not_claim_comparison_without_a_stored_marker() {
    let project = TempProject::empty(r#"{"name":"fixture","dependencies":{"legacy":"1.0.0"}}"#);
    seed_v1_entry(&project, "legacy", "1.0.0", true);
    std::fs::remove_file(v1_entry_dir(&project, "legacy", "1.0.0").join(".integrity")).unwrap();
    let expected = v2_sri_and_segment(b"expected").0;
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.metadata.lockfile_version = 12;
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "legacy".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(expected),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "legacy".into(),
        lpm_lockfile::LockedRootResolution {
            package: "legacy".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            ..Default::default()
        },
    );
    project.write_file("lpm.lock", &lockfile.to_toml().unwrap());
    std::fs::create_dir(project.path().join("node_modules")).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &v1_entry_dir(&project, "legacy", "1.0.0"),
        &project.path().join("node_modules/legacy"),
    )
    .unwrap();
    let (success, report) = verify(&project, project.path());
    assert!(success, "{report}");
    assert_eq!(
        report["lockfile_comparison"]["status"], "partial",
        "{report}"
    );
}

#[test]
fn deep_verify_rejects_unreadable_legacy_integrity_markers() {
    let project = TempProject::empty(r#"{"name":"fixture"}"#);
    seed_v1_entry(&project, "legacy", "1.0.0", true);
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.metadata.lockfile_version = 12;
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "legacy".into(),
        version: "1.0.0".into(),
        integrity: Some(v2_sri_and_segment(b"expected").0),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "legacy".into(),
        lpm_lockfile::LockedRootResolution {
            package: "legacy".into(),
            version: "1.0.0".into(),
            ..Default::default()
        },
    );
    project.write_file("lpm.lock", &lockfile.to_toml().unwrap());
    std::fs::create_dir(project.path().join("node_modules")).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &v1_entry_dir(&project, "legacy", "1.0.0"),
        &project.path().join("node_modules/legacy"),
    )
    .unwrap();
    let marker = v1_entry_dir(&project, "legacy", "1.0.0").join(".integrity");
    for bytes in [vec![0xff], vec![b'a'; 16 * 1024 * 1024 + 1]] {
        std::fs::write(&marker, bytes).unwrap();
        let (success, report) = verify(&project, project.path());
        assert!(!success, "{report}");
        assert!(
            report["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|issue| issue
                    .as_str()
                    .unwrap()
                    .contains("unreadable integrity marker")),
            "{report}"
        );
        assert_eq!(
            report["lockfile_comparison"]["status"], "partial",
            "{report}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn deep_verify_follows_scoped_dependency_and_peer_links() {
    for version in ["v2", "v3"] {
        for peer in [false, true] {
            let registry = support::mock_registry::MockRegistry::start().await;
            let local = if peer {
                "store-identity-fixture"
            } else {
                "@scope/slot"
            };
            let mut parent = serde_json::json!({"name":"@scope/parent","version":"1.0.0"});
            if peer {
                parent["peerDependencies"] = serde_json::json!({local:"1.0.0"});
            } else {
                parent["dependencies"] =
                    serde_json::json!({local:"npm:store-identity-fixture@1.0.0"});
            }
            registry.with_manifest_package(parent, &[]).await;
            registry
                .with_manifest_package(
                    serde_json::json!({"name":"store-identity-fixture","version":"1.0.0"}),
                    &[("marker.txt", b"registry")],
                )
                .await;
            let mut manifest = serde_json::json!({"name":"fixture", "dependencies": {
                "@scope/parent":"1.0.0", "replacement":"file:./b.tgz"
            }});
            if peer {
                manifest["dependencies"][local] = serde_json::json!("1.0.0");
            }
            let project = TempProject::empty(&manifest.to_string());
            write_archive(&project.path().join("b.tgz"), "archive");
            let output = support::lpm_with_registry(&project, &registry.url())
                .env("LPM_STORE_VERSION", version)
                .args(["install", "--no-security-summary"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let (success, report) = verify(&project, project.path());
            assert!(success, "{version} peer={peer}: {report}");
            assert_eq!(
                report["lockfile_comparison"]["status"], "complete",
                "{report}"
            );
            let lockfile =
                lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
            let locked_parent = lockfile
                .packages
                .iter()
                .find(|package| package.name == "@scope/parent")
                .unwrap();
            let targets = if peer {
                &locked_parent.peer_targets
            } else {
                &locked_parent.dependency_targets
            };
            assert!(targets.contains_key(local));
            let parent = project
                .path()
                .join("node_modules/@scope/parent")
                .canonicalize()
                .unwrap();
            let link = parent.parent().unwrap().parent().unwrap().join(local);
            let other = project
                .path()
                .join("node_modules/replacement")
                .canonicalize()
                .unwrap();
            assert_ne!(link.canonicalize().unwrap(), other);
            lpm_common::symlink::remove_symlink_or_junction_entry(&link).unwrap();
            lpm_common::symlink::create_dir_symlink_or_junction(&other, &link).unwrap();
            let (success, report) = verify(&project, project.path());
            assert!(!success, "{version} peer={peer}: {report}");
            assert!(
                report["issues"].as_array().unwrap().iter().any(|issue| {
                    let issue = issue.as_str().unwrap();
                    issue.contains("integrity mismatch")
                        || issue.contains("conflicting lockfile integrity")
                }),
                "{report}"
            );
        }
    }
}

#[test]
fn deep_verify_does_not_replace_ambiguous_dependency_slots_with_peers() {
    let project = TempProject::empty(r#"{"name":"fixture","dependencies":{"parent":"1.0.0"}}"#);
    seed_v2_entry(&project, "parent", "1.0.0");
    seed_v2_entry(&project, "slot", "1.0.0");
    let links = store_root(&project).join("v2/links");
    let parent = links.join("parent@1.0.0+0123456789abcdef/node_modules/parent");
    let child = links.join("slot@1.0.0+0123456789abcdef/node_modules/slot");
    std::fs::create_dir(project.path().join("node_modules")).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &parent,
        &project.path().join("node_modules/parent"),
    )
    .unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &child,
        &parent.parent().unwrap().join("slot"),
    )
    .unwrap();
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.metadata.lockfile_version = 11;
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "parent".into(),
        version: "1.0.0".into(),
        dependencies: vec!["slot@1.0.0".into()],
        peers: vec!["slot@2.0.0".into()],
        ..Default::default()
    });
    for (version, source) in [
        ("1.0.0", "registry+https://registry-a.example"),
        ("1.0.0", "registry+https://registry-b.example"),
        ("2.0.0", "registry+https://registry-a.example"),
    ] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "slot".into(),
            version: version.into(),
            source: Some(source.into()),
            integrity: Some(v2_sri_and_segment(&npm_tarball("slot", version)).0),
            ..Default::default()
        });
    }
    lockfile.root_resolutions.insert(
        "parent".into(),
        lpm_lockfile::LockedRootResolution {
            package: "parent".into(),
            version: "1.0.0".into(),
            ..Default::default()
        },
    );
    project.write_file("lpm.lock", &lockfile.to_toml().unwrap());
    let (success, report) = verify(&project, project.path());
    assert!(success, "{report}");
    assert_eq!(report["lockfile_comparison"]["status"], "partial");
}

#[test]
fn fast_store_verify_and_post_clean_verify_json_contracts() {
    let project = TempProject::empty(
        r#"{"name":"fast-verify-fixture","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#,
    );
    write_archive(&project.path().join("a.tgz"), "payload-a");
    run_install(&project, project.path(), "v2");

    // Default (fast) `lpm store verify --json` must verify project-local entries and v2 objects.
    let fast_out = lpm(&project)
        .current_dir(project.path())
        .args(["store", "verify", "--json"])
        .output()
        .unwrap();
    assert!(
        fast_out.status.success(),
        "fast store verify must pass on healthy project-local install:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fast_out.stdout),
        String::from_utf8_lossy(&fast_out.stderr),
    );
    let fast_report: serde_json::Value = serde_json::from_slice(&fast_out.stdout).unwrap();
    assert_eq!(fast_report["success"], serde_json::json!(true));
    assert_eq!(fast_report["entries_verified"], serde_json::json!(1));
    assert_eq!(fast_report["v2_objects"]["checked"], serde_json::json!(1));
    assert_eq!(fast_report["corrupted"], serde_json::json!(0));
    insta::assert_json_snapshot!("store_verify_fast_project_local_json_envelope", fast_report);

    // `lpm store clean` followed by `lpm store verify --deep --json` must NOT report
    // intact self-contained project-local installs as corrupted.
    let clean_out = lpm(&project)
        .current_dir(project.path())
        .args(["store", "clean", "--json"])
        .output()
        .unwrap();
    assert!(
        clean_out.status.success(),
        "store clean failed: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let (after_clean_ok, after_clean_report) = verify(&project, project.path());
    assert!(
        after_clean_ok,
        "store verify --deep after store clean must pass for intact project-local installs: {after_clean_report}"
    );
    assert_eq!(after_clean_report["success"], serde_json::json!(true));
    assert_eq!(after_clean_report["corrupted"], serde_json::json!(0));
    assert_eq!(after_clean_report["verified"], serde_json::json!(0));
    assert_eq!(after_clean_report["entries_verified"], serde_json::json!(0));
    assert_eq!(
        after_clean_report["bytes_integrity_recomputed"],
        serde_json::json!(false)
    );
    assert_eq!(
        after_clean_report["cache_evicted_entries"],
        serde_json::json!(1)
    );
    insta::assert_json_snapshot!(
        "store_verify_deep_after_clean_cache_evicted_json_envelope",
        after_clean_report
    );

    // Human output must report cache-evicted entries honestly without claiming
    // their contents were verified or remain intact.
    let human_after_clean = lpm(&project)
        .current_dir(project.path())
        .args(["store", "verify", "--deep"])
        .output()
        .unwrap();
    assert!(human_after_clean.status.success());
    let human_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&human_after_clean.stdout),
        String::from_utf8_lossy(&human_after_clean.stderr),
    );
    assert!(
        human_combined.contains("not verified") && human_combined.contains("global cache evicted"),
        "human output must report cache-evicted entries as unverified:\n{human_combined}"
    );
    assert!(
        !human_combined.contains("remain intact")
            && !human_combined.contains("Checked every referenced object hash"),
        "human output must not claim cache-evicted entries were hash-verified or remain intact:\n{human_combined}"
    );

    // Repopulate with `--force`, then empty the v2 object dir: fast verify must fail.
    let force_out = lpm(&project)
        .current_dir(project.path())
        .args(["install", "--force", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        force_out.status.success(),
        "reinstall --force failed: {}",
        String::from_utf8_lossy(&force_out.stderr)
    );
    let objects_dir = store_root(&project).join("v2/objects");
    let obj_dir = std::fs::read_dir(&objects_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
        })
        .expect("repopulated v2 object directory");
    for entry in std::fs::read_dir(&obj_dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
        }
    }
    let broken_fast = lpm(&project)
        .current_dir(project.path())
        .args(["store", "verify", "--json"])
        .output()
        .unwrap();
    assert!(
        !broken_fast.status.success(),
        "fast store verify must fail on emptied v2 object:\n{}",
        String::from_utf8_lossy(&broken_fast.stdout)
    );
    let broken_report: serde_json::Value = serde_json::from_slice(&broken_fast.stdout).unwrap();
    assert_eq!(broken_report["success"], serde_json::json!(false));
    assert!(broken_report["corrupted"].as_u64().unwrap_or(0) >= 1);

    // Deleting an owned graph directory from `node_modules/.lpm/` must be flagged
    // via ProjectOwnershipManifest reconciliation rather than silently skipped.
    let repair_out = lpm(&project)
        .current_dir(project.path())
        .args(["install", "--force", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(repair_out.status.success());
    let local_lpm = project.path().join("node_modules/.lpm");
    let graph_dir = std::fs::read_dir(&local_lpm)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n != "node_modules")
        })
        .expect("project-local graph directory");
    std::fs::remove_dir_all(&graph_dir).unwrap();
    let missing_graph_verify = lpm(&project)
        .current_dir(project.path())
        .args(["store", "verify", "--json"])
        .output()
        .unwrap();
    assert!(
        !missing_graph_verify.status.success(),
        "deleting an owned graph dir in node_modules/.lpm must fail store verify:\n{}",
        String::from_utf8_lossy(&missing_graph_verify.stdout)
    );
    let missing_report: serde_json::Value =
        serde_json::from_slice(&missing_graph_verify.stdout).unwrap();
    assert_eq!(missing_report["success"], serde_json::json!(false));
    assert!(
        missing_report["issues"]
            .as_array()
            .is_some_and(|issues| issues
                .iter()
                .any(|i| i.as_str().is_some_and(|s| s.contains("ownership manifest")))),
        "expected ownership manifest mismatch issue: {missing_report}"
    );
}

#[test]
fn store_verify_deep_tolerates_metadata_only_changes_and_fix_refuses_tampered_object() {
    let project = TempProject::empty(
        r#"{"name":"meta-and-fix","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#,
    );
    write_archive(&project.path().join("a.tgz"), "module.exports = 1;\n");
    run_install(&project, project.path(), "v2");

    let objects_dir = store_root(&project).join("v2/objects");
    let obj_dir = std::fs::read_dir(&objects_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
        })
        .expect("v2 object directory");
    let marker_file = obj_dir.join("marker.txt");

    // Metadata-only change (touch) preserving read-only posture must pass `--deep` with content rehashing.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let orig_mode = std::fs::symlink_metadata(&marker_file)
            .unwrap()
            .permissions()
            .mode();
        std::fs::set_permissions(&marker_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&marker_file)
            .unwrap()
            .set_modified(future)
            .unwrap();
        std::fs::set_permissions(&marker_file, std::fs::Permissions::from_mode(orig_mode)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        std::fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .open(&marker_file)
            .unwrap()
            .set_modified(future)
            .unwrap();
    }

    let (ok, report) = verify(&project, project.path());
    assert!(ok, "metadata-only change must pass deep verify: {report}");
    assert_eq!(
        report["v2_objects"]["content_rehashed"],
        serde_json::json!(1)
    );
    assert_eq!(report["v2_objects"]["metadata_only"], serde_json::json!(0));
    assert_eq!(
        report["bytes_integrity_recomputed"],
        serde_json::json!(true)
    );

    // Tamper with file contents: `--fix` must detect corruption and MUST NOT write `.lpm-security.json`.
    let sec_cache = obj_dir.join(".lpm-security.json");
    let _ = std::fs::remove_file(&sec_cache);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&marker_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .open(&marker_file)
            .unwrap();
        lpm_common::owner_only::protect_file(&file).unwrap();
    }
    std::fs::write(&marker_file, "eval('tampered');\n").unwrap();
    let fix_out = lpm(&project)
        .current_dir(project.path())
        .args(["store", "verify", "--fix", "--json"])
        .output()
        .unwrap();
    assert!(
        !fix_out.status.success(),
        "store verify --fix must fail on tampered object"
    );
    let fix_report: serde_json::Value = serde_json::from_slice(&fix_out.stdout).unwrap();
    assert_eq!(fix_report["success"], serde_json::json!(false));
    assert_eq!(fix_report["securityReanalyzed"], serde_json::json!(0));
    assert!(
        !sec_cache.exists(),
        "store verify --fix must not write .lpm-security.json for a tampered object"
    );
}

#[test]
fn cache_prune_max_age_retains_new_objects_and_sweeps_abandoned_staging_dirs() {
    let project = TempProject::empty(
        r#"{"name":"prune-age-fixture","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#,
    );
    let proj_sub = project.path().join("app");
    std::fs::create_dir(&proj_sub).unwrap();
    write_archive(&proj_sub.join("a.tgz"), "payload-age");
    std::fs::write(
        proj_sub.join("package.json"),
        r#"{"name":"prune-age-app","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#,
    )
    .unwrap();
    run_install(&project, &proj_sub, "v2");

    // Delete the project so the 1-second-old store object is unreferenced.
    std::fs::remove_dir_all(&proj_sub).unwrap();

    // Plant an aged abandoned object staging dir under `v2/objects/`.
    let objects_dir = store_root(&project).join("v2/objects");
    let aged_tmp = objects_dir.join("sha512-killed.tmp.0123456789abcdef");
    std::fs::create_dir_all(&aged_tmp).unwrap();
    std::fs::write(aged_tmp.join("partial.js"), b"interrupted").unwrap();
    let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(aged_tmp.join("partial.js"))
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    #[cfg(unix)]
    {
        std::fs::File::open(&aged_tmp)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let prune_out = lpm(&project)
        .args(["cache", "prune", "--max-age", "30d", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(
        prune_out.status.success(),
        "cache prune --max-age failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prune_out.stdout),
        String::from_utf8_lossy(&prune_out.stderr),
    );
    let prune_report: serde_json::Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(prune_report["success"], serde_json::json!(true));
    assert_eq!(prune_report["object_entries_total"], serde_json::json!(1));
    assert_eq!(
        prune_report["object_entries_orphaned"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "brand-new object must be retained under --max-age 30d: {prune_report}"
    );
    assert!(
        !aged_tmp.exists(),
        "aged abandoned objects/*.tmp.* directory must be swept by cache prune --apply"
    );
}

#[cfg(unix)]
#[test]
fn readonly_store_allows_verify_prune_dryrun_and_warm_install_while_blocking_writes() {
    use std::os::unix::fs::PermissionsExt as _;

    if lpm_common::current_uid() == 0 {
        return;
    }

    let project = TempProject::empty("{}");
    let p1 = project.path().join("p1");
    let p2 = project.path().join("p2");
    std::fs::create_dir_all(&p1).unwrap();
    std::fs::create_dir_all(&p2).unwrap();
    write_archive(&p1.join("a.tgz"), "readonly-payload");
    std::fs::copy(p1.join("a.tgz"), p2.join("a.tgz")).unwrap();
    let pkg_json =
        r#"{"name":"ro-app","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#;
    std::fs::write(p1.join("package.json"), pkg_json).unwrap();
    std::fs::write(p2.join("package.json"), pkg_json).unwrap();
    run_install(&project, &p1, "v2");

    // Recursively strip write permissions from `$LPM_HOME/store`.
    fn chmod_tree_readonly(dir: &Path, writable: bool) {
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.is_dir() {
                if writable {
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
                }
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for e in entries.flatten() {
                        chmod_tree_readonly(&e.path(), writable);
                    }
                }
                if !writable {
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555));
                }
            } else if meta.is_file() {
                let mode = if writable { 0o644 } else { 0o444 };
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
            }
        }
    }

    let store_dir = store_root(&project);
    // Pre-create `store/v2/build-entry-locks` and drift the cached object's
    // directory mtime before locking the store read-only so the warm install
    // below exercises the timestamp-refresh path and proves it neither chmods
    // `build-entry-locks` back to `0700` nor creates `adopt-*.lock` files.
    let v2_dir = store_dir.join("v2");
    let objects_dir = v2_dir.join("objects");
    let meta_dir = objects_dir.join(".lpm-object-meta");
    let locks_dir = v2_dir.join("build-entry-locks");
    std::fs::create_dir_all(&locks_dir).unwrap();
    if let Some(obj_dir) = std::fs::read_dir(&objects_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
        })
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let probe = obj_dir.join(".drift-before-readonly");
        std::fs::write(&probe, b"").unwrap();
        std::fs::remove_file(&probe).unwrap();
    }

    chmod_tree_readonly(&store_dir, false);
    struct RestoreTree(PathBuf);
    impl Drop for RestoreTree {
        fn drop(&mut self) {
            chmod_tree_readonly(&self.0, true);
        }
    }
    let _restore = RestoreTree(store_dir);

    let snapshot_dir = |d: &Path| {
        let mode = std::fs::symlink_metadata(d).unwrap().permissions().mode() & 0o777;
        let mut entries: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        entries.sort();
        (mode, entries)
    };
    let watched_dirs = [&v2_dir, &objects_dir, &meta_dir, &locks_dir];
    let before_snapshots: Vec<_> = watched_dirs.iter().map(|d| snapshot_dir(d)).collect();
    for (dir, (mode, _)) in watched_dirs.iter().zip(&before_snapshots) {
        assert_eq!(
            *mode,
            0o555,
            "precondition: {} must be 0555 before read-only runs",
            dir.display()
        );
    }

    let verify_out = lpm(&project)
        .current_dir(&p1)
        .args(["store", "verify", "--deep", "--json"])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "store verify --deep must succeed on read-only store:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );

    let prune_dry = lpm(&project)
        .args(["cache", "prune", "--json"])
        .output()
        .unwrap();
    assert!(
        prune_dry.status.success(),
        "cache prune dry-run must succeed on read-only store:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prune_dry.stdout),
        String::from_utf8_lossy(&prune_dry.stderr),
    );

    let query_out = lpm(&project)
        .current_dir(&p1)
        .args(["ls", "--json"])
        .output()
        .unwrap();
    assert!(
        query_out.status.success(),
        "read-only query (`lpm ls --json`) must succeed on read-only store:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&query_out.stdout),
        String::from_utf8_lossy(&query_out.stderr),
    );

    let warm_install = lpm(&project)
        .current_dir(&p2)
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        warm_install.status.success(),
        "warm install from read-only store must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_install.stdout),
        String::from_utf8_lossy(&warm_install.stderr),
    );
    // Warm install on a read-only store (even with a drifted object mtime)
    // must preserve 0555 directory modes and leave directory contents untouched.
    for (dir, before) in watched_dirs.iter().zip(&before_snapshots) {
        let after = snapshot_dir(dir);
        assert_eq!(
            after,
            *before,
            "read-only warm install must not chmod or create files in {}",
            dir.display()
        );
    }
    // Cloned project `node_modules/` from a read-only store must be owner-writable
    // and cleanly removable (`rm -rf node_modules`), including on macOS APFS clonefile.
    std::fs::remove_dir_all(p2.join("node_modules"))
        .expect("node_modules cloned from a read-only store must be cleanly removable");

    // `store verify --fix` is a mutating path and must fail closed on a read-only store.
    let fix_out = lpm(&project)
        .current_dir(&p1)
        .args(["store", "verify", "--fix"])
        .output()
        .unwrap();
    assert!(
        !fix_out.status.success(),
        "store verify --fix must fail closed on a read-only store"
    );

    // Exclusive mutators must still fail closed on a read-only store.
    let clean_out = lpm(&project).args(["store", "clean"]).output().unwrap();
    assert!(
        !clean_out.status.success(),
        "store clean must fail closed on a read-only store"
    );
    let prune_apply = lpm(&project)
        .args(["cache", "prune", "--apply"])
        .output()
        .unwrap();
    assert!(
        !prune_apply.status.success(),
        "cache prune --apply must fail closed on a read-only store"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_lpm_home_is_accepted_by_store_verify_and_global_list() {
    let project = TempProject::empty(
        r#"{"name":"sym-home-proj","version":"1.0.0","dependencies":{"fixture-a":"file:./a.tgz"}}"#,
    );
    write_archive(&project.path().join("a.tgz"), "sym-home-payload");
    let real_lpm_home = project.home().join("real-lpm-home");
    let sym_lpm_home = project.home().join("sym-lpm-home");
    std::fs::create_dir_all(&real_lpm_home).unwrap();
    std::os::unix::fs::symlink(&real_lpm_home, &sym_lpm_home).unwrap();

    let install_out = lpm(&project)
        .current_dir(project.path())
        .env("LPM_HOME", &sym_lpm_home)
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "install through symlinked LPM_HOME failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let verify_out = lpm(&project)
        .current_dir(project.path())
        .env("LPM_HOME", &sym_lpm_home)
        .args(["store", "verify", "--json"])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "store verify must accept symlinked LPM_HOME:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );

    let global_out = lpm(&project)
        .current_dir(project.path())
        .env("LPM_HOME", &sym_lpm_home)
        .args(["global", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        global_out.status.success(),
        "global list must accept symlinked LPM_HOME:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&global_out.stdout),
        String::from_utf8_lossy(&global_out.stderr),
    );
}

#[test]
fn global_remove_on_local_link_returns_unlink_guidance_json_contract() {
    let project = TempProject::empty("{}");
    let cli_dir = project.path().join("my-local-cli");
    std::fs::create_dir_all(cli_dir.join("bin")).unwrap();
    std::fs::write(
        cli_dir.join("package.json"),
        r#"{"name":"linked-tool","version":"1.0.0","bin":{"linked-tool":"bin/cli.js"}}"#,
    )
    .unwrap();
    std::fs::write(
        cli_dir.join("bin/cli.js"),
        "#!/usr/bin/env node\nconsole.log('ok');\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            cli_dir.join("bin/cli.js"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let link_out = lpm(&project)
        .args(["global", "link", cli_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        link_out.status.success(),
        "global link failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&link_out.stdout),
        String::from_utf8_lossy(&link_out.stderr),
    );

    let rm_out = lpm(&project)
        .args(["global", "remove", "linked-tool", "--json"])
        .output()
        .unwrap();
    assert!(!rm_out.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&rm_out.stdout).unwrap();
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("global"));
    let err_msg = envelope["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("lpm global unlink linked-tool"),
        "error must point to `lpm global unlink`: {envelope}"
    );
    assert!(
        !err_msg.contains("manifest may be poisoned"),
        "error must not claim manifest may be poisoned: {envelope}"
    );
    insta::assert_json_snapshot!("global_remove_local_link_error_json_envelope", envelope);
}

#[tokio::test]
async fn ci_detects_evicts_and_repairs_incomplete_restored_store_objects() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let registry = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "restore-check-pkg",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[
            ("index.js", b"module.exports = require('./lib/helper');\n"),
            ("lib/helper.js", b"module.exports = 'complete-helper';\n"),
        ],
    );
    let metadata = serde_json::json!({
        "name": "restore-check-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "restore-check-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": registry.tarball_url("restore-check-pkg", "1.0.0"),
                    "shasum": hex::encode(Integrity::from_bytes(HashAlgorithm::Sha1, &tarball).hash),
                    "integrity": lpm_store::compute_sri_hash(&tarball),
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    for meta_path in ["/api/registry/restore-check-pkg", "/restore-check-pkg"] {
        Mock::given(method("GET"))
            .and(path(meta_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
            .mount(registry.server())
            .await;
    }
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(
            "restore-check-pkg",
            "1.0.0",
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball.clone())
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(registry.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"ci-restore-proj","version":"1.0.0","dependencies":{"restore-check-pkg":"1.0.0"}}"#,
    );
    let install_out = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "initial install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let objects_dir = store_root(&project).join("v2/objects");
    let obj_dir = std::fs::read_dir(&objects_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
        })
        .expect("v2 object directory");

    // Simulate an incomplete CI cache restore where `lib/` is missing while
    // `package.json` and `.lpm-object-meta/<sri>.json` remain, WITH
    // `LPM_TRUST_RESTORED_STORE=1`.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_dir_all(obj_dir.join("lib")).unwrap();
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    // Online `lpm ci` must detect the incomplete object, evict it, re-download it,
    // and install the complete package tree.
    let ci_online = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .env("LPM_TRUST_RESTORED_STORE", "1")
        .args(["ci", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci_online.status.success(),
        "online lpm ci must re-download incomplete restored store object:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_online.stdout),
        String::from_utf8_lossy(&ci_online.stderr),
    );
    let helper_installed = project
        .path()
        .join("node_modules/restore-check-pkg/lib/helper.js");
    assert_eq!(
        std::fs::read_to_string(&helper_installed).unwrap(),
        "module.exports = 'complete-helper';\n",
        "repaired ci install must contain complete lib/helper.js"
    );

    // Now damage the restored object again and run `lpm ci --offline`: must hard-fail
    // instead of installing a broken package.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_dir_all(obj_dir.join("lib")).unwrap();
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    let ci_offline = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .env("LPM_TRUST_RESTORED_STORE", "1")
        .args(["ci", "--offline", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !ci_offline.status.success(),
        "offline lpm ci must hard-fail when the restored store object is incomplete:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_offline.stdout),
        String::from_utf8_lossy(&ci_offline.stderr),
    );
}

#[tokio::test]
async fn install_tarball_shipping_root_ds_store_succeeds_cold_warm_restored_and_hoisted() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let registry = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "ships-ds-store",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[
            (".DS_Store", b"shipped-macos-metadata"),
            ("index.js", b"module.exports = 'ok-ds';\n"),
        ],
    );
    let metadata = serde_json::json!({
        "name": "ships-ds-store",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "ships-ds-store",
                "version": "1.0.0",
                "dist": {
                    "tarball": registry.tarball_url("ships-ds-store", "1.0.0"),
                    "shasum": hex::encode(Integrity::from_bytes(HashAlgorithm::Sha1, &tarball).hash),
                    "integrity": lpm_store::compute_sri_hash(&tarball),
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    for meta_path in ["/api/registry/ships-ds-store", "/ships-ds-store"] {
        Mock::given(method("GET"))
            .and(path(meta_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
            .mount(registry.server())
            .await;
    }
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path("ships-ds-store", "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball.clone())
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(registry.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"ds-app","version":"1.0.0","dependencies":{"ships-ds-store":"1.0.0"}}"#,
    );

    // Cold install.
    let cold = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .args(["install", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        cold.status.success(),
        "cold install of package shipping .DS_Store failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr),
    );

    // Warm offline install under LPM_TRUST_RESTORED_STORE=1 must NOT evict the object.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let warm_restored = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .env("LPM_TRUST_RESTORED_STORE", "1")
        .args(["ci", "--offline", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        warm_restored.status.success(),
        "warm restored offline ci for package shipping .DS_Store must not evict object:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_restored.stdout),
        String::from_utf8_lossy(&warm_restored.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/ships-ds-store/index.js"))
            .unwrap(),
        "module.exports = 'ok-ds';\n"
    );

    // Warm offline install under `--linker=hoisted` must also succeed cleanly.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let warm_hoisted = lpm_with_registry(&project, &registry.url())
        .current_dir(project.path())
        .env("LPM_TRUST_RESTORED_STORE", "1")
        .args([
            "install",
            "--offline",
            "--linker=hoisted",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        warm_hoisted.status.success(),
        "warm hoisted offline install for package shipping .DS_Store must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_hoisted.stdout),
        String::from_utf8_lossy(&warm_hoisted.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/ships-ds-store/index.js"))
            .unwrap(),
        "module.exports = 'ok-ds';\n"
    );
}
