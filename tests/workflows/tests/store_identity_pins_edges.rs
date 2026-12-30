//! Workflow tests covering store object identity binding, lockfile pins,
//! concurrent manifest edits, release journal recovery, registry protocol edges,
//! workspace resolution, config reporting, and structured install warnings.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball, make_tarball_from_pkg_json,
};
use support::request_gate::RequestGate;
use support::{TempProject, lpm, lpm_with_registry};

const BASE_ARGS: &[&str] = &["--no-security-summary", "--no-skills"];

fn parse_json(bytes: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(bytes);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("expected JSON output, got error {e}:\n{text}"))
}

async fn mount_package_versions(mock: &MockRegistry, name: &str, versions: &[(&str, &[u8])]) {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    let mut tarballs = Vec::with_capacity(versions.len());
    let latest = versions.last().expect("at least one version").0;
    for &(ver, bytes) in versions {
        let tarball_url = mock.tarball_url(name, ver);
        let integrity = compute_integrity(bytes);
        versions_map.insert(
            ver.to_string(),
            serde_json::json!({
                "name": name,
                "version": ver,
                "dist": {
                    "tarball": tarball_url,
                    "integrity": integrity,
                },
                "dependencies": {}
            }),
        );
        time_map.insert(
            ver.to_string(),
            serde_json::Value::String("2025-01-01T00:00:00.000Z".into()),
        );
        tarballs.push((ver, bytes.to_vec()));
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
        "time": time_map,
    });
    mock.with_package_metadata_and_tarballs(name, metadata, &tarballs)
        .await;
}

#[tokio::test]
async fn warm_store_refuses_lock_row_carrying_another_packages_hash() {
    let mock = MockRegistry::start().await;
    let alpha_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "alpha", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'alpha';\n")],
    );
    let beta_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "beta", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'beta';\n")],
    );
    let alpha_sri = compute_integrity(&alpha_tgz);
    mock.with_package("alpha", "1.0.0", &alpha_tgz).await;
    mock.with_package("beta", "1.0.0", &beta_tgz).await;

    // Project 1 warms the shared store with alpha@1.0.0.
    let project1 = TempProject::empty(
        r#"{"name":"proj-1","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    lpm_with_registry(&project1, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Project 2 shares Project 1's LPM_HOME, declares beta@1.0.0, and has a lockfile
    // whose beta row points at alpha's SRI hash.
    let project2 = TempProject::empty(
        r#"{"name":"proj-2","version":"1.0.0","dependencies":{"beta":"1.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project1.path().join("lpm.lock"))
        .expect("read project1 lockfile");
    for pkg in &mut lockfile.packages {
        if pkg.name == "alpha" {
            pkg.name = "beta".to_string();
            pkg.tarball = Some(mock.tarball_url("beta", "1.0.0"));
            pkg.integrity = Some(alpha_sri.clone());
        }
    }
    if let Some(root_imp) = lockfile.importers.get_mut(".") {
        root_imp.dependencies.remove("alpha");
        root_imp
            .dependencies
            .insert("beta".to_string(), "1.0.0".to_string());
    }
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("beta", "beta", "1.0.0")]);
    lockfile
        .write_to_file(&project2.path().join("lpm.lock"))
        .unwrap();

    let output = lpm_with_registry(&project2, &mock.url())
        .env("LPM_HOME", project1.home().join(".lpm"))
        .args(["ci", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci");
    assert!(
        !output.status.success(),
        "warm store must not reuse alpha's cached object for beta's mismatched lock row:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !project2.file_exists("node_modules/beta/index.js")
            || project2.read_file("node_modules/beta/index.js") != "module.exports = 'alpha';\n",
        "alpha's bytes must never be linked under node_modules/beta"
    );
}

#[tokio::test]
async fn warm_store_refuses_lock_row_carrying_another_versions_hash() {
    let mock = MockRegistry::start().await;
    let v1_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "ver-pkg", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'v1';\n")],
    );
    let v2_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "ver-pkg", "version": "2.0.0"}),
        &[("index.js", b"module.exports = 'v2';\n")],
    );
    let v1_sri = compute_integrity(&v1_tgz);
    mount_package_versions(&mock, "ver-pkg", &[("1.0.0", &v1_tgz), ("2.0.0", &v2_tgz)]).await;

    let project1 = TempProject::empty(
        r#"{"name":"ver-proj-1","version":"1.0.0","dependencies":{"ver-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project1, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let project2 = TempProject::empty(
        r#"{"name":"ver-proj-2","version":"1.0.0","dependencies":{"ver-pkg":"2.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project1.path().join("lpm.lock"))
        .expect("read project1 lockfile");
    for pkg in &mut lockfile.packages {
        if pkg.name == "ver-pkg" {
            pkg.version = "2.0.0".to_string();
            pkg.tarball = Some(mock.tarball_url("ver-pkg", "2.0.0"));
            pkg.integrity = Some(v1_sri.clone());
        }
    }
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("ver-pkg", "ver-pkg", "2.0.0")]);
    lockfile
        .write_to_file(&project2.path().join("lpm.lock"))
        .unwrap();

    let output = lpm_with_registry(&project2, &mock.url())
        .env("LPM_HOME", project1.home().join(".lpm"))
        .args(["ci", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci");
    assert!(
        !output.status.success(),
        "warm store must not reuse ver-pkg@1.0.0 for a ver-pkg@2.0.0 lock row:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn offline_ci_reports_unverified_store_identity() {
    let mock = MockRegistry::start().await;
    let alpha_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "alpha-off", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'alpha-off';\n")],
    );
    let alpha_sri = compute_integrity(&alpha_tgz);
    mock.with_package("alpha-off", "1.0.0", &alpha_tgz).await;

    let project1 = TempProject::empty(
        r#"{"name":"off-1","version":"1.0.0","dependencies":{"alpha-off":"1.0.0"}}"#,
    );
    lpm_with_registry(&project1, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let project2 = TempProject::empty(
        r#"{"name":"off-2","version":"1.0.0","dependencies":{"beta-off":"1.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project1.path().join("lpm.lock"))
        .expect("read project1 lockfile");
    for pkg in &mut lockfile.packages {
        if pkg.name == "alpha-off" {
            pkg.name = "beta-off".to_string();
            pkg.tarball = Some(mock.tarball_url("beta-off", "1.0.0"));
            pkg.integrity = Some(alpha_sri.clone());
        }
    }
    if let Some(root_imp) = lockfile.importers.get_mut(".") {
        root_imp.dependencies.remove("alpha-off");
        root_imp
            .dependencies
            .insert("beta-off".to_string(), "1.0.0".to_string());
    }
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("beta-off", "beta-off", "1.0.0")]);
    lockfile
        .write_to_file(&project2.path().join("lpm.lock"))
        .unwrap();

    let output = lpm_with_registry(&project2, &mock.url())
        .env("LPM_HOME", project1.home().join(".lpm"))
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run offline lpm ci");
    assert!(!output.status.success(), "offline ci must fail");
    let json = parse_json(&output.stdout);
    assert_eq!(
        json["error_code"].as_str(),
        Some("store_object_identity_unverified"),
        "expected store_object_identity_unverified error code, got:\n{json}"
    );
}

#[tokio::test]
async fn tarball_whose_manifest_name_differs_installs_after_one_download() {
    let mock = MockRegistry::start().await;
    let renamed_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "legacy-inner-name", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'renamed';\n")],
    );
    mock.with_package("published-alias", "1.0.0", &renamed_tgz)
        .await;

    let project = TempProject::empty(
        r#"{"name":"rename-app","version":"1.0.0","dependencies":{"published-alias":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    // Subsequent offline replay must succeed without re-downloading because the
    // first verified cold download bound `published-alias@1.0.0` on the record.
    let output = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run offline ci replay");
    assert!(
        output.status.success(),
        "offline replay of renamed tarball must succeed after one download:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("node_modules/published-alias/index.js"),
        "module.exports = 'renamed';\n"
    );
}

#[tokio::test]
async fn removing_unrelated_dependency_keeps_locked_direct_version() {
    let mock = MockRegistry::start().await;
    let alpha_1 = make_tarball("alpha-pin", "1.0.0");
    let beta_1 = make_tarball("beta-pin", "1.0.0");
    mock.with_package("alpha-pin", "1.0.0", &alpha_1).await;
    mock.with_package("beta-pin", "1.0.0", &beta_1).await;

    let project = TempProject::empty(
        r#"{"name":"direct-pin-app","version":"1.0.0","dependencies":{"alpha-pin":"^1.0.0","beta-pin":"^1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Publish alpha-pin@1.1.0 on a fresh mock registry so the resolver sees a newer satisfying version.
    let mock2 = MockRegistry::start().await;
    let alpha_1_1 = make_tarball("alpha-pin", "1.1.0");
    mount_package_versions(
        &mock2,
        "alpha-pin",
        &[("1.0.0", &alpha_1), ("1.1.0", &alpha_1_1)],
    )
    .await;

    // Remove the unrelated dependency beta-pin and re-install.
    project.write_file(
        "package.json",
        r#"{"name":"direct-pin-app","version":"1.0.0","dependencies":{"alpha-pin":"^1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock2.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let alpha = lockfile
        .packages
        .iter()
        .find(|p| p.name == "alpha-pin")
        .expect("alpha-pin in lockfile");
    assert_eq!(
        alpha.version, "1.0.0",
        "removing an unrelated dependency must keep alpha-pin pinned at 1.0.0"
    );
}

#[tokio::test]
async fn transitive_edge_keeps_locked_version_when_newer_copy_is_locked() {
    let mock1 = MockRegistry::start().await;
    let shared_1_0 = make_tarball("shared-leaf", "1.0.0");
    let shared_1_2 = make_tarball("shared-leaf", "1.2.0");
    let parent_a = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "parent-a",
            "version": "1.0.0",
            "dependencies": { "shared-leaf": "^1.0.0" }
        }),
        &[],
    );
    let parent_b = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "parent-b",
            "version": "1.0.0",
            "dependencies": { "shared-leaf": "^1.2.0" }
        }),
        &[],
    );
    let extra = make_tarball("extra-pkg", "1.0.0");

    // Step 1: only shared-leaf@1.0.0 exists when parent-a is locked first.
    mock1
        .with_package("shared-leaf", "1.0.0", &shared_1_0)
        .await;
    mock1
        .with_package_and_deps(
            "parent-a",
            "1.0.0",
            &parent_a,
            serde_json::json!({ "shared-leaf": "^1.0.0" }),
        )
        .await;
    mock1.with_package("extra-pkg", "1.0.0", &extra).await;

    let project = TempProject::empty(
        r#"{"name":"edge-pin-app","version":"1.0.0","dependencies":{"parent-a":"1.0.0","extra-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock1.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Step 2: shared-leaf@1.2.0 and parent-b arrive; adding parent-b locks shared-leaf@1.2.0
    // alongside parent-a's edge to shared-leaf@1.0.0.
    let mock2 = MockRegistry::start().await;
    mount_package_versions(
        &mock2,
        "shared-leaf",
        &[("1.0.0", &shared_1_0), ("1.2.0", &shared_1_2)],
    )
    .await;
    mock2
        .with_package_and_deps(
            "parent-a",
            "1.0.0",
            &parent_a,
            serde_json::json!({ "shared-leaf": "^1.0.0" }),
        )
        .await;
    mock2
        .with_package_and_deps(
            "parent-b",
            "1.0.0",
            &parent_b,
            serde_json::json!({ "shared-leaf": "^1.2.0" }),
        )
        .await;
    mock2.with_package("extra-pkg", "1.0.0", &extra).await;

    project.write_file(
        "package.json",
        r#"{"name":"edge-pin-app","version":"1.0.0","dependencies":{"parent-a":"1.0.0","parent-b":"1.0.0","extra-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock2.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let lock_after_add =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let pa = lock_after_add
        .packages
        .iter()
        .find(|p| p.name == "parent-a")
        .expect("parent-a locked");
    assert!(
        pa.dependencies.iter().any(|d| d == "shared-leaf@1.0.0"),
        "parent-a must remain pinned to shared-leaf@1.0.0 when parent-b adds shared-leaf@1.2.0, got: {:?}",
        pa.dependencies
    );

    // Step 3: removing extra-pkg must STILL keep parent-a pinned to shared-leaf@1.0.0.
    project.write_file(
        "package.json",
        r#"{"name":"edge-pin-app","version":"1.0.0","dependencies":{"parent-a":"1.0.0","parent-b":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock2.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let lock_after_remove =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    let pa_after = lock_after_remove
        .packages
        .iter()
        .find(|p| p.name == "parent-a")
        .expect("parent-a locked");
    assert!(
        pa_after
            .dependencies
            .iter()
            .any(|d| d == "shared-leaf@1.0.0"),
        "parent-a must stay pinned to shared-leaf@1.0.0 after removing unrelated dep, got: {:?}",
        pa_after.dependencies
    );
}

#[tokio::test]
async fn manifest_edit_during_add_is_kept_and_package_is_added() {
    let mock = MockRegistry::start().await;
    let mut gate = RequestGate::start(&mock.url(), |req| req.uri.path().ends_with(".tgz"));
    let pkg_tgz = make_tarball("live-add", "1.0.0");
    mock.with_package_at_origin(gate.url(), "live-add", "1.0.0", &pkg_tgz)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "concurrent-edit-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#,
    );

    let child = support::lpm_spawnable_with_registry(&project, gate.url())
        .args(["install", "live-add", "--json"])
        .args(BASE_ARGS)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lpm install live-add");

    let held = gate.next().await;

    // Wait for pre-fetch manifest publication to finish writing package.json
    // while the tarball request remains paused so the concurrent edit lands
    // deterministically during the download phase rather than mid-rename.
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut saw_pre_fetch_write = false;
    while std::time::Instant::now() < wait_deadline {
        if project.read_file("package.json").contains("\"live-add\"") {
            saw_pre_fetch_write = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        saw_pre_fetch_write,
        "pre-fetch manifest publication must write package.json before releasing the tarball gate"
    );

    // Concurrently edit package.json while the tarball download is paused.
    project.write_file(
        "package.json",
        r#"{
  "name": "concurrent-edit-app",
  "version": "1.0.0",
  "description": "edited-during-install",
  "dependencies": {}
}
"#,
    );

    held.release();
    let output = child.wait_with_output().expect("wait for lpm install");
    assert!(
        output.status.success(),
        "concurrent manifest edit during add must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest["description"].as_str(),
        Some("edited-during-install"),
        "user's concurrent edit must be preserved"
    );
    assert_eq!(
        manifest["dependencies"]["live-add"].as_str(),
        Some("^1.0.0"),
        "newly added package must be written to package.json"
    );
}

#[test]
fn version_abort_and_install_recovery_handle_pending_release_journal() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let project = TempProject::empty(
        r#"{
  "name": "journal-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#,
    );
    let original_bytes = std::fs::read(project.path().join("package.json")).unwrap();
    let original_sha = hex::encode(sha2::Sha256::digest(&original_bytes));
    let updated_bytes = br#"{
  "name": "journal-app",
  "version": "1.0.1",
  "dependencies": {}
}
"#;
    let updated_sha = hex::encode(sha2::Sha256::digest(updated_bytes));

    #[cfg(unix)]
    let (path_encoding, encoded_path) = (
        "unix-bytes-v1",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"package.json"),
    );
    #[cfg(windows)]
    let (path_encoding, encoded_path) = {
        let wide: Vec<u8> = "package.json"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        (
            "windows-utf16le-v1",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wide),
        )
    };

    let journal = serde_json::json!({
        "schema_version": 1,
        "transaction_id": "0123456789abcdef0123456789abcdef",
        "operation": {
            "kind": "version",
            "fingerprint": hex::encode(sha2::Sha256::digest(b"version-journal-test"))
        },
        "state": "applying",
        "path_encoding": path_encoding,
        "entries": [{
            "path": encoded_path,
            "original_sha256": original_sha,
            "original_base64": base64::engine::general_purpose::STANDARD.encode(&original_bytes),
            "updated_sha256": updated_sha,
        }]
    });
    let state_dir = project.path().join(".lpm/release-apply");
    let journal_path = state_dir.join("journal.json");

    let write_private_journal = |bytes: &[u8]| {
        std::fs::create_dir_all(&state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(&journal_path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    };
    let journal_bytes = serde_json::to_vec(&journal).unwrap();

    // Case 1: manifest already reverted to original -> `lpm install` silently clears orphaned journal.
    write_private_journal(&journal_bytes);

    lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
    assert!(
        !journal_path.exists(),
        "lpm install must silently clear an orphaned journal when manifests match original bytes"
    );

    // Case 2: manifest is still at updated bytes -> `lpm install` refuses and names `lpm version --abort`.
    std::fs::write(project.path().join("package.json"), updated_bytes).unwrap();
    write_private_journal(&journal_bytes);

    let blocked = lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm install with active modified journal");
    assert!(!blocked.status.success());
    let blocked_json = parse_json(&blocked.stdout);
    assert!(
        blocked_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("lpm version --abort"),
        "error must direct user to `lpm version --abort`, got:\n{blocked_json}"
    );

    // Case 3: `lpm version --abort` drops the journal while keeping current files.
    let abort = lpm(&project)
        .args(["version", "--abort", "--json"])
        .output()
        .expect("run lpm version --abort");
    assert!(
        abort.status.success(),
        "lpm version --abort must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&abort.stdout),
        String::from_utf8_lossy(&abort.stderr),
    );
    assert!(!journal_path.exists(), "journal must be removed by --abort");
    assert_eq!(
        std::fs::read(project.path().join("package.json")).unwrap(),
        updated_bytes,
        "--abort must keep current manifest bytes untouched"
    );
}

#[tokio::test]
async fn scoped_packument_request_encodes_slash() {
    let mock = MockRegistry::start().await;
    let scoped_tgz = make_tarball("@acme/scoped-lib", "1.0.0");
    let tarball_url = mock.tarball_url("@acme/scoped-lib", "1.0.0");
    let integrity = compute_integrity(&scoped_tgz);

    let metadata = serde_json::json!({
        "name": "@acme/scoped-lib",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "@acme/scoped-lib",
                "version": "1.0.0",
                "dist": { "tarball": tarball_url, "integrity": integrity },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_npm_documents(&metadata).await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(MockRegistry::tarball_path(
            "@acme/scoped-lib",
            "1.0.0",
        )))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(scoped_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"scoped-req-app","version":"1.0.0","dependencies":{"@acme/scoped-lib":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("@acme:registry={}/\n", mock.url()));

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("received requests");
    assert!(
        requests
            .iter()
            .any(|req| req.url.path() == "/@acme%2fscoped-lib"),
        "expected encoded scoped packument path /@acme%2fscoped-lib; saw paths: {:?}",
        requests
            .iter()
            .map(|r| r.url.path().to_string())
            .collect::<Vec<_>>()
    );
    assert!(
        !requests
            .iter()
            .any(|req| req.url.path() == "/@acme/scoped-lib"),
        "must not send unencoded /@acme/scoped-lib packument request"
    );
}

#[tokio::test]
async fn shasum_only_package_downloads_tarball_once() {
    let mock = MockRegistry::start().await;
    let tgz = make_tarball("weak-hash-pkg", "1.0.0");
    let sha1_integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha1,
        &tgz,
    );
    let shasum = hex::encode(&sha1_integrity.hash);
    let tarball_path = MockRegistry::tarball_path("weak-hash-pkg", "1.0.0");
    let tarball_url = mock.tarball_url("weak-hash-pkg", "1.0.0");

    let metadata = serde_json::json!({
        "name": "weak-hash-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "weak-hash-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": tarball_url,
                    "shasum": shasum
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    mock.with_package_metadata_and_tarballs("weak-hash-pkg", metadata, &[("1.0.0", tgz)])
        .await;

    let project = TempProject::empty(
        r#"{"name":"weak-hash-app","version":"1.0.0","dependencies":{"weak-hash-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("received requests");
    let tarball_hits = requests
        .iter()
        .filter(|req| req.url.path() == tarball_path)
        .count();
    assert_eq!(
        tarball_hits, 1,
        "shasum-only package must be downloaded once, not twice (saw {tarball_hits} downloads)"
    );
}

#[tokio::test]
async fn optional_dependency_with_failing_tarball_is_skipped() {
    let mock = MockRegistry::start().await;
    let required_tgz = make_tarball("req-ok", "1.0.0");
    let failing_tgz = make_tarball("opt-broken", "1.0.0");
    mock.with_package("req-ok", "1.0.0", &required_tgz).await;

    let integrity = compute_integrity(&failing_tgz);
    let tarball_path = "/api/registry/opt-broken/-/opt-broken-1.0.0.tgz";
    let metadata = serde_json::json!({
        "name": "opt-broken",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "opt-broken",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{tarball_path}", mock.url()),
                    "integrity": integrity
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/opt-broken", "/opt-broken"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(metadata.clone()))
            .mount(mock.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(tarball_path))
        .respond_with(wiremock::ResponseTemplate::new(503).set_body_string("upstream error"))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"opt-fail-app","version":"1.0.0","dependencies":{"req-ok":"1.0.0"},"optionalDependencies":{"opt-broken":"1.0.0"}}"#,
    );
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm install");
    assert!(
        output.status.success(),
        "optional 503 download failure must be skipped:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    assert!(
        details
            .iter()
            .any(|w| w["code"].as_str() == Some("optional_download_failed")),
        "expected optional_download_failed warning detail, got:\n{json}"
    );
    assert!(project.file_exists("node_modules/req-ok/package.json"));
    assert!(!project.file_exists("node_modules/opt-broken"));
}

#[tokio::test]
async fn optional_parent_is_removed_when_its_required_platform_dependency_is_skipped() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "foreign-native",
            "version": "1.0.0",
            "os": ["aix"]
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-wrapper",
            "version": "1.0.0",
            "dependencies": { "foreign-native": "1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({"name": "main-ok", "version": "1.0.0"}),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"opt-prune-app","version":"1.0.0","dependencies":{"main-ok":"1.0.0"},"optionalDependencies":{"opt-wrapper":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    assert!(project.file_exists("node_modules/main-ok/package.json"));
    assert!(
        !project.file_exists("node_modules/opt-wrapper"),
        "optional ancestor whose required platform dep was skipped must also be pruned"
    );
}

#[test]
fn strict_peers_fails_for_missing_peer_of_workspace_member() {
    let project = TempProject::empty(
        r#"{
  "name": "strict-ws-root",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "ws-lib": "workspace:*"
  },
  "lpm": {
    "autoInstallPeers": false
  }
}"#,
    );
    project.write_file(
        "packages/ws-lib/package.json",
        r#"{
  "name": "ws-lib",
  "version": "1.0.0",
  "peerDependencies": {
    "missing-peer": "^1.0.0"
  }
}"#,
    );

    let output = lpm(&project)
        .args(["install", "--strict-peer-dependencies", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run strict peers install");
    assert!(
        !output.status.success(),
        "strict peers must fail when a workspace member has a missing required peer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    assert_eq!(
        json["error_code"].as_str(),
        Some("peer_dependency"),
        "expected peer_dependency error code, got:\n{json}"
    );
    assert!(
        json["error"]
            .as_str()
            .unwrap_or("")
            .contains("missing-peer"),
        "error must name missing-peer, got:\n{json}"
    );
}

#[test]
fn install_json_lists_engine_mismatch_warning() {
    let project = TempProject::empty(
        r#"{
  "name": "engine-warn-app",
  "version": "1.0.0",
  "engines": {
    "node": ">=999.0.0"
  },
  "lpm": {
    "engineStrict": false
  },
  "dependencies": {}
}"#,
    );

    let output = lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with engine mismatch");
    assert!(
        output.status.success(),
        "soft engine mismatch must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    assert!(
        details
            .iter()
            .any(|w| w["code"].as_str() == Some("engine_mismatch")),
        "expected engine_mismatch in warning_details:\n{json}"
    );
    assert!(
        json["warnings"].as_array().is_some_and(|w| w
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains(">=999.0.0"))),
        "expected engine mismatch text in warnings[]:\n{json}"
    );
    let redacted = serde_json::json!({
        "has_engine_range": json["warnings"].as_array().unwrap().iter().any(|s| s.as_str().unwrap_or("").contains(">=999.0.0")),
        "warning_codes": details.iter().map(|w| w["code"].clone()).collect::<Vec<_>>(),
    });
    insta::assert_json_snapshot!(redacted, @r#"
    {
      "has_engine_range": true,
      "warning_codes": [
        "engine_mismatch"
      ]
    }
    "#);
}

#[test]
fn install_json_lists_missing_link_folder_warning() {
    let project = TempProject::empty(
        r#"{
  "name": "missing-link-app",
  "version": "1.0.0",
  "dependencies": {
    "ghost-tool": "link:./does-not-exist"
  }
}"#,
    );

    let output = lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with missing link folder");
    assert!(
        output.status.success(),
        "missing link folder install must succeed with warning:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    let link_warning = details
        .iter()
        .find(|w| w["code"].as_str() == Some("link_target_missing"))
        .unwrap_or_else(|| panic!("expected link_target_missing warning detail, got:\n{json}"));
    assert_eq!(link_warning["dependency"].as_str(), Some("ghost-tool"));
    let redacted = serde_json::json!({
        "code": link_warning["code"],
        "dependency": link_warning["dependency"],
        "has_warning_text": json["warnings"].as_array().unwrap().iter().any(|s| s.as_str().unwrap_or("").contains("ghost-tool")),
    });
    insta::assert_json_snapshot!(redacted, @r#"
    {
      "code": "link_target_missing",
      "dependency": "ghost-tool",
      "has_warning_text": true
    }
    "#);
}

#[tokio::test]
async fn package_extensions_overlap_warns_instead_of_registry_error() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "ms-dep", "version": "2.1.3"}),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "debug-like",
            "version": "4.3.7",
            "dependencies": { "ms-dep": "^2.1.3" }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ext-warn-app",
  "version": "1.0.0",
  "dependencies": {
    "debug-like": "^4.0.0"
  },
  "lpm": {
    "packageExtensions": {
      "debug-like@^4.0.0": {
        "dependencies": {
          "ms-dep": "2.0.0"
        }
      }
    }
  }
}"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with overlapping packageExtensions");
    assert!(
        output.status.success(),
        "overlapping lpm.packageExtensions must skip additively with warning:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    let ext_warning = details
        .iter()
        .find(|w| w["code"].as_str() == Some("package_extension_conflict"))
        .unwrap_or_else(|| {
            panic!("expected package_extension_conflict warning detail, got:\n{json}")
        });
    assert_eq!(ext_warning["package"].as_str(), Some("debug-like"));
    assert_eq!(ext_warning["version"].as_str(), Some("4.3.7"));
    let redacted = serde_json::json!({
        "code": ext_warning["code"],
        "package": ext_warning["package"],
        "version": ext_warning["version"],
    });
    insta::assert_json_snapshot!(redacted, @r#"
    {
      "code": "package_extension_conflict",
      "package": "debug-like",
      "version": "4.3.7"
    }
    "#);
}

#[test]
fn install_refuses_project_state_inside_lpm_home() {
    let project =
        TempProject::empty(r#"{"name":"home-collision-app","version":"1.0.0","dependencies":{}}"#);
    let colliding_home = project.path().join(".lpm");
    std::fs::create_dir_all(&colliding_home).unwrap();

    for subcmd in ["install", "ci"] {
        let output = lpm(&project)
            .env("LPM_HOME", &colliding_home)
            .args([subcmd, "--json"])
            .args(BASE_ARGS)
            .output()
            .expect("run command with colliding LPM_HOME");
        assert!(
            !output.status.success(),
            "`lpm {subcmd}` must refuse when project .lpm is LPM_HOME:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[test]
fn fetch_rejects_unknown_libc_and_suggests_glibc() {
    let project =
        TempProject::empty(r#"{"name":"fetch-plat-app","version":"1.0.0","dependencies":{}}"#);
    let output = lpm(&project)
        .args(["fetch", "--platform", "linux-x64-gnu", "--json"])
        .output()
        .expect("run lpm fetch with invalid libc");
    assert!(!output.status.success(), "linux-x64-gnu must be rejected");
    let json = parse_json(&output.stdout);
    let msg = json["error"].as_str().unwrap_or("");
    assert!(
        msg.contains("glibc"),
        "error for `gnu` libc must suggest `glibc`, got: {msg}"
    );
}

#[test]
fn parent_folder_tarball_declared_in_manifest_installs() {
    let outer = tempfile::tempdir().unwrap();
    let lib_dir = outer.path().join("lib");
    std::fs::create_dir_all(&lib_dir).unwrap();
    let tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "parent-tgz", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'from-parent';\n")],
    );
    std::fs::write(lib_dir.join("parent-tgz-1.0.0.tgz"), &tgz).unwrap();

    let project = TempProject::empty_in(
        outer.path(),
        r#"{"name":"parent-tgz-app","version":"1.0.0","dependencies":{"parent-tgz":"file:../lib/parent-tgz-1.0.0.tgz"}}"#,
    );

    lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
    assert_eq!(
        project.read_file("node_modules/parent-tgz/index.js"),
        "module.exports = 'from-parent';\n"
    );

    // Warm replay via `lpm ci` must also succeed.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    lpm(&project)
        .args(["ci", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
    assert_eq!(
        project.read_file("node_modules/parent-tgz/index.js"),
        "module.exports = 'from-parent';\n"
    );
}

#[test]
fn lockfile_only_parent_folder_tarball_is_refused() {
    let outer = tempfile::tempdir().unwrap();
    let lib_dir = outer.path().join("lib");
    std::fs::create_dir_all(&lib_dir).unwrap();
    let tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "sneaky-tgz", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'sneaky';\n")],
    );
    let sri = compute_integrity(&tgz);
    std::fs::write(lib_dir.join("sneaky-tgz-1.0.0.tgz"), &tgz).unwrap();

    let project = TempProject::empty_in(
        outer.path(),
        r#"{"name":"sneaky-app","version":"1.0.0","dependencies":{}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::default();
    lockfile.packages.push(lpm_lockfile::LockedPackage {
        name: "sneaky-tgz".to_string(),
        version: "1.0.0".to_string(),
        source: Some("tarball+file:../lib/sneaky-tgz-1.0.0.tgz".to_string()),
        integrity: Some(sri),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[("sneaky-tgz", "sneaky-tgz", "1.0.0")],
    );
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();

    let output = lpm(&project)
        .args(["ci", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci with lockfile-only parent tarball");
    assert!(
        !output.status.success(),
        "lockfile-only parent-folder tarball must be refused:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(!project.file_exists("node_modules/sneaky-tgz"));
}

#[tokio::test]
async fn adding_dependency_preserves_sorted_order_and_reports_promoted_transitive() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "middle-pkg", "version": "1.0.0"}),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "alpha-dep",
            "version": "1.0.0",
            "dependencies": { "middle-pkg": "^1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({"name": "zeta-dep", "version": "1.0.0"}),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "sorted-add-app",
  "version": "1.0.0",
  "dependencies": {
    "alpha-dep": "^1.0.0",
    "zeta-dep": "^1.0.0"
  }
}
"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Now add `middle-pkg`, which was already installed transitively via `alpha-dep`.
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "middle-pkg"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm install middle-pkg");
    assert!(
        output.status.success(),
        "adding previously transitive dep must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("middle-pkg@1.0.0") && stderr.contains("added 1 package"),
        "promoted transitive dependency must be reported as added in install summary:\n{stderr}"
    );

    // Verify sorted insertion in package.json text: alpha-dep < middle-pkg < zeta-dep.
    let manifest_text = project.read_file("package.json");
    let pos_alpha = manifest_text.find("\"alpha-dep\"").unwrap();
    let pos_middle = manifest_text.find("\"middle-pkg\"").unwrap();
    let pos_zeta = manifest_text.find("\"zeta-dep\"").unwrap();
    assert!(
        pos_alpha < pos_middle && pos_middle < pos_zeta,
        "middle-pkg must be inserted in sorted order between alpha-dep and zeta-dep:\n{manifest_text}"
    );
}

#[test]
fn workspace_root_sharing_member_name_prefers_member() {
    let project = TempProject::empty(
        r#"{
  "name": "solid-like",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/solid/package.json",
        r#"{"name":"solid-like","version":"1.2.3","main":"index.js"}"#,
    );
    project.write_file(
        "packages/solid/index.js",
        "module.exports = 'from-member';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"demo-app","version":"1.0.0","dependencies":{"solid-like":"workspace:*"}}"#,
    );

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("install workspace member when root shares target name");
    assert!(
        output.status.success(),
        "workspace:* must prefer non-root member when root shares its name:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        project.read_file("packages/app/node_modules/solid-like/index.js"),
        "module.exports = 'from-member';\n"
    );
}

#[test]
fn publish_config_link_directory_false_links_member_root() {
    let project = TempProject::empty(
        r#"{
  "name": "link-dir-root",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "ui-lib": "workspace:*"
  }
}"#,
    );
    project.write_file(
        "packages/ui-lib/package.json",
        r#"{
  "name": "ui-lib",
  "version": "1.0.0",
  "main": "src/index.js",
  "publishConfig": {
    "directory": "dist",
    "linkDirectory": false
  }
}"#,
    );
    project.write_file("packages/ui-lib/src/index.js", "module.exports = 'src';\n");
    project.write_file(
        "packages/ui-lib/dist/package.json",
        r#"{"name":"ui-lib","version":"1.0.0"}"#,
    );

    lpm(&project)
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let linked_target = std::fs::canonicalize(project.path().join("node_modules/ui-lib")).unwrap();
    let member_root = std::fs::canonicalize(project.path().join("packages/ui-lib")).unwrap();
    assert_eq!(
        linked_target, member_root,
        "publishConfig.linkDirectory: false must link the member folder rather than publishConfig.directory"
    );
}

#[test]
fn config_list_reports_workspace_save_policy_and_warns_ignored_member_keys() {
    let project = TempProject::empty(
        r#"{
  "name": "save-policy-ws",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file("lpm.toml", "save-prefix = \"~\"\n");
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );
    project.write_file("packages/app/lpm.toml", "save-exact = true\n");

    let output = lpm(&project)
        .env_remove("LPM_KEY_STORAGE")
        .current_dir(project.path().join("packages/app"))
        .args(["config", "list", "--json"])
        .output()
        .expect("run lpm config list --json");
    assert!(
        output.status.success(),
        "config list --json must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json = parse_json(&output.stdout);
    let entries = json["entries"].as_array().expect("entries array");
    let save_prefix = entries
        .iter()
        .find(|e| e["key"].as_str() == Some("save-prefix"))
        .expect("save-prefix entry");
    let save_exact = entries
        .iter()
        .find(|e| e["key"].as_str() == Some("save-exact"))
        .expect("save-exact entry");
    assert_eq!(save_prefix["value"].as_str(), Some("~"));
    assert_eq!(save_prefix["source"].as_str(), Some("workspace lpm.toml"));
    assert_eq!(save_exact["value"].as_bool(), Some(false));
    let warnings = json["warnings"].as_array().expect("warnings array");
    assert!(
        warnings.iter().any(
            |w| w["code"].as_str() == Some("workspace_member_save_config_ignored")
                && w["key"].as_str() == Some("save-exact")
        ),
        "expected workspace_member_save_config_ignored warning for save-exact:\n{json}"
    );
}

#[tokio::test]
async fn uninstalling_only_required_peer_consumer_removes_automatic_peer_root() {
    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({"name": "shared-peer", "version": "1.0.0"}),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "req-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "shared-peer": "^1.0.0" }
        }),
        &[],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "opt-peer-consumer",
            "version": "1.0.0",
            "peerDependencies": { "shared-peer": "^1.0.0" },
            "peerDependenciesMeta": { "shared-peer": { "optional": true } }
        }),
        &[],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ambient-peer-app",
  "version": "1.0.0",
  "dependencies": {
    "req-peer-consumer": "1.0.0",
    "opt-peer-consumer": "1.0.0"
  }
}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
    assert!(
        project.file_exists("node_modules/shared-peer/package.json"),
        "automatic peer must be installed while required consumer exists"
    );

    lpm_with_registry(&project, &mock.url())
        .args(["uninstall", "req-peer-consumer", "--json"])
        .output()
        .expect("run lpm uninstall");
    assert!(
        !project.file_exists("node_modules/shared-peer"),
        "automatic peer root must be removed once no required peer consumer remains"
    );
    assert!(project.file_exists("node_modules/opt-peer-consumer/package.json"));
}

#[tokio::test]
async fn force_after_conflict_never_leaves_placeholder() {
    use sha2::Digest as _;

    let project = TempProject::empty(
        r#"{
  "name": "placeholder-force-app",
  "version": "1.0.0",
  "dependencies": {
    "ghost-dep": "*"
  }
}
"#,
    );
    let original = r#"{
  "name": "placeholder-force-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#;
    // Plant an interrupted install-recovery record whose `written` hash does not
    // match the current on-disk file (simulating a concurrent user edit alongside
    // a stale `"*"` placeholder).
    let current_with_user_edit = r#"{
  "name": "placeholder-force-app",
  "version": "1.0.0",
  "description": "user-edit",
  "dependencies": {
    "ghost-dep": "*",
    "user-wildcard": "*"
  }
}
"#;
    project.write_file("package.json", current_with_user_edit);
    let rec_dir = project.path().join(".lpm/install-recovery");
    std::fs::create_dir_all(&rec_dir).unwrap();
    let rec_name = format!(
        "{}.json",
        hex::encode(sha2::Sha256::digest(b"package.json"))
    );
    let staged_bytes =
        br#"{"name":"placeholder-force-app","version":"1.0.0","dependencies":{"ghost-dep":"*"}}"#;
    let written_digest: [u8; 32] = sha2::Sha256::digest(staged_bytes).into();
    let record = serde_json::json!({
        "schema_version": 1,
        "path": "package.json",
        "original": original,
        "written": [written_digest.to_vec()],
        "staged_placeholders": [{"section": "dependencies", "name": "ghost-dep"}]
    });
    std::fs::write(rec_dir.join(rec_name), serde_json::to_vec(&record).unwrap()).unwrap();

    // Pre-mount user-wildcard so `lpm install --force` can resolve the user's kept entry.
    let mock = MockRegistry::start().await;
    let wildcard_tgz = make_tarball("user-wildcard", "1.0.0");
    mock.with_package("user-wildcard", "1.0.0", &wildcard_tgz)
        .await;

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--force", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest["description"].as_str(),
        Some("user-edit"),
        "user edit should be kept when --force clears recovery"
    );
    assert!(
        manifest["dependencies"].get("ghost-dep").is_none(),
        "--force must strip recorded placeholder dependency:\n{manifest}"
    );
    assert_eq!(
        manifest["dependencies"]["user-wildcard"].as_str(),
        Some("*"),
        "--force must preserve user's own wildcard dependency:\n{manifest}"
    );
}

#[test]
fn version_recovers_pending_install_recovery_before_reading_manifest() {
    use sha2::Digest as _;

    let original = r#"{
  "name": "version-recovery-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#;
    let staged = r#"{
  "name": "version-recovery-app",
  "version": "1.0.0",
  "dependencies": {
    "ghost-dep": "*"
  }
}
"#;
    let project = TempProject::empty(staged);
    let rec_dir = project.path().join(".lpm/install-recovery");
    std::fs::create_dir_all(&rec_dir).unwrap();
    let rec_name = format!(
        "{}.json",
        hex::encode(sha2::Sha256::digest(b"package.json"))
    );
    let written_digest: [u8; 32] = sha2::Sha256::digest(staged.as_bytes()).into();
    let record = serde_json::json!({
        "schema_version": 1,
        "path": "package.json",
        "original": original,
        "written": [written_digest.to_vec()]
    });
    std::fs::write(rec_dir.join(rec_name), serde_json::to_vec(&record).unwrap()).unwrap();

    lpm(&project)
        .args(["version", "patch", "--no-git-tag-version", "--json"])
        .assert()
        .success();

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["version"].as_str(), Some("1.0.1"));
    assert!(
        manifest["dependencies"].get("ghost-dep").is_none(),
        "lpm version must recover pending install-recovery before reading/bumping package.json:\n{manifest}"
    );
}

#[cfg(unix)]
#[test]
fn sigint_during_version_restores_manifest() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(
        r#"{
  "name": "sigint-version-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#,
    );
    // Initialize a real git repo first so `lpm version patch` runs git commit.
    let git_init = std::process::Command::new("git")
        .current_dir(project.path())
        .args(["init", "-q"])
        .status()
        .expect("git init");
    assert!(git_init.success());
    for args in [
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["add", "package.json"][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(project.path())
            .args(args)
            .status()
            .expect("git setup");
        assert!(status.success());
    }

    // Create a git shim that signals readiness on `git commit` and waits so we
    // can deliver SIGINT deterministically while the release journal is active.
    let real_git = std::process::Command::new("which")
        .arg("git")
        .output()
        .expect("locate git");
    let real_git = String::from_utf8_lossy(&real_git.stdout).trim().to_string();
    let shim_dir = tempfile::tempdir().unwrap();
    let ready_marker = project.path().join(".git-commit-started");
    let shim_path = shim_dir.path().join("git");
    std::fs::write(
        &shim_path,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"commit\" ]; then\n    touch '{}'\n    exec sleep 30\n  fi\ndone\nexec '{}' \"$@\"\n",
            ready_marker.display(),
            real_git,
        ),
    )
    .unwrap();
    std::fs::set_permissions(&shim_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        shim_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let child = support::lpm_spawnable(&project)
        .env("PATH", path_env)
        .args(["version", "patch"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lpm version patch");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !ready_marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        ready_marker.exists(),
        "timed out waiting for lpm version to reach git commit"
    );

    // Deliver SIGINT to the lpm process.
    let pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }

    let output = child.wait_with_output().expect("wait for lpm version");
    assert_eq!(
        output.status.code(),
        Some(130),
        "interrupted lpm version should exit 130:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest["version"].as_str(),
        Some("1.0.0"),
        "SIGINT during lpm version must roll back package.json to 1.0.0"
    );
    assert!(
        !project
            .path()
            .join(".lpm/release-apply/journal.json")
            .exists(),
        "SIGINT rollback must clean up the pending release journal"
    );
}

#[tokio::test]
async fn lockfile_sha512_pin_rejects_mismatched_shasum_and_unhashed_metadata_during_add() {
    for omit_hash in [false, true] {
        let mock1 = MockRegistry::start().await;
        let alpha_good = make_tarball_from_pkg_json(
            serde_json::json!({"name": "alpha", "version": "1.0.0"}),
            &[("index.js", b"module.exports = 'good';\n")],
        );
        let beta_tgz = make_tarball("beta", "1.0.0");
        mock1.with_package("alpha", "1.0.0", &alpha_good).await;
        mock1.with_package("beta", "1.0.0", &beta_tgz).await;

        let project = TempProject::empty(
            r#"{"name":"pin-check-app","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
        );
        lpm_with_registry(&project, &mock1.url())
            .args(["install", "--json"])
            .args(BASE_ARGS)
            .assert()
            .success();

        let original_lockfile = project.read_file("lpm.lock");
        let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
        let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));

        // Fresh isolated LPM_HOME so alpha@1.0.0 is cold and must be fetched again,
        // while a second registry serves altered bytes for alpha@1.0.0 with shasum-only
        // or missing dist integrity metadata.
        let mock2 = MockRegistry::start().await;
        let alpha_other = make_tarball_from_pkg_json(
            serde_json::json!({"name": "alpha", "version": "1.0.0"}),
            &[("index.js", b"module.exports = 'altered';\n")],
        );
        let other_shasum = hex::encode(
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha1,
                &alpha_other,
            )
            .hash,
        );
        let alpha_tarball_path = "/api/registry/alpha/-/alpha-1.0.0.tgz";
        let alpha_dist = if omit_hash {
            serde_json::json!({
                "tarball": format!("{}{alpha_tarball_path}", mock2.url())
            })
        } else {
            serde_json::json!({
                "tarball": format!("{}{alpha_tarball_path}", mock2.url()),
                "shasum": other_shasum
            })
        };
        let alpha_meta = serde_json::json!({
            "name": "alpha",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "alpha",
                    "version": "1.0.0",
                    "dist": alpha_dist,
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        });
        for p in ["/api/registry/alpha", "/alpha"] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(p))
                .respond_with(
                    wiremock::ResponseTemplate::new(200).set_body_json(alpha_meta.clone()),
                )
                .mount(mock2.server())
                .await;
        }
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(alpha_tarball_path))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(alpha_other.clone())
                    .insert_header("content-type", "application/gzip"),
            )
            .mount(mock2.server())
            .await;
        mock2.with_package("beta", "1.0.0", &beta_tgz).await;

        let fresh_home = tempfile::tempdir().unwrap();
        let output = lpm_with_registry(&project, &mock2.url())
            .env("LPM_HOME", fresh_home.path().join(".lpm"))
            .args(["install", "beta@1.0.0", "--json"])
            .args(BASE_ARGS)
            .output()
            .expect("run lpm install beta@1.0.0");
        assert!(
            !output.status.success(),
            "adding beta@1.0.0 must fail when locked alpha@1.0.0 bytes differ (omit_hash={omit_hash}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            combined.to_ascii_lowercase().contains("integrity"),
            "expected integrity mismatch error (omit_hash={omit_hash}), got:\n{combined}"
        );
        assert_eq!(
            project.read_file("lpm.lock"),
            original_lockfile,
            "lpm.lock must remain unchanged after failed integrity check (omit_hash={omit_hash})"
        );
    }
}

#[tokio::test]
async fn warm_store_rejects_tarball_whose_manifest_claims_another_package() {
    let mock = MockRegistry::start().await;
    // Tarball served under `other-pkg@9.0.0` whose internal package.json declares `left@1.0.0`.
    let mismatched_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "left", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'from-other-pkg';\n")],
    );
    let real_left_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "left", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'real-left';\n")],
    );
    let mismatched_sri = compute_integrity(&mismatched_tgz);
    mock.with_package("other-pkg", "9.0.0", &mismatched_tgz)
        .await;
    mock.with_package("left", "1.0.0", &real_left_tgz).await;

    // Warm store with `other-pkg@9.0.0`.
    let warmer = TempProject::empty(
        r#"{"name":"warmer","version":"1.0.0","dependencies":{"other-pkg":"9.0.0"}}"#,
    );
    lpm_with_registry(&warmer, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Consumer locks `left@1.0.0` to `other-pkg`'s integrity hash.
    let consumer = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"left":"1.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&warmer.path().join("lpm.lock"))
        .expect("read warmer lockfile");
    for pkg in &mut lockfile.packages {
        if pkg.name == "other-pkg" {
            pkg.name = "left".to_string();
            pkg.version = "1.0.0".to_string();
            pkg.tarball = Some(mock.tarball_url("left", "1.0.0"));
            pkg.integrity = Some(mismatched_sri.clone());
        }
    }
    if let Some(root_imp) = lockfile.importers.get_mut(".") {
        root_imp.dependencies.remove("other-pkg");
        root_imp
            .dependencies
            .insert("left".to_string(), "1.0.0".to_string());
    }
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("left", "left", "1.0.0")]);
    lockfile
        .write_to_file(&consumer.path().join("lpm.lock"))
        .unwrap();

    // Both `lpm ci` (online) and `lpm install --offline` must reject reusing `other-pkg`'s object for `left@1.0.0`.
    let offline_out = lpm(&consumer)
        .env("LPM_HOME", warmer.home().join(".lpm"))
        .args(["install", "--offline", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run offline install");
    assert!(
        !offline_out.status.success(),
        "offline install must reject object verified only for other-pkg@9.0.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline_out.stdout),
        String::from_utf8_lossy(&offline_out.stderr),
    );
    let ci_out = lpm_with_registry(&consumer, &mock.url())
        .env("LPM_HOME", warmer.home().join(".lpm"))
        .args(["ci", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci");
    assert!(
        !ci_out.status.success(),
        "lpm ci must reject object verified only for other-pkg@9.0.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr),
    );
}

#[tokio::test]
async fn workspace_ci_warm_replay_rejects_cross_package_hash_substitution() {
    let mock = MockRegistry::start().await;
    let alpha_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "alpha", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'alpha';\n")],
    );
    let beta_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "beta", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'beta';\n")],
    );
    let alpha_sri = compute_integrity(&alpha_tgz);
    mock.with_package("alpha", "1.0.0", &alpha_tgz).await;
    mock.with_package("beta", "1.0.0", &beta_tgz).await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-warm-identity",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"beta":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Substitute alpha's integrity hash onto beta's lockfile row in workspace lockfile.
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read workspace lockfile");
    let mut projected_b = lockfile
        .project_importer("packages/b")
        .expect("project packages/b importer");
    for pkg in &mut projected_b.packages {
        if pkg.name == "beta" {
            pkg.integrity = Some(alpha_sri.clone());
        }
    }
    lockfile
        .replace_importer("packages/b", projected_b)
        .expect("replace packages/b importer with substituted integrity");
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();

    // Clean node_modules so workspace warm replay runs from the warm store.
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_dir_all(project.path().join("packages/a/node_modules"));
    let _ = std::fs::remove_dir_all(project.path().join("packages/b/node_modules"));

    let out = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run workspace lpm ci --offline");
    assert!(
        !out.status.success(),
        "workspace warm replay must reject cross-package hash substitution:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn file_cas_v3_persists_verified_identity_for_offline_replay_and_rejects_mismatched_manifest()
{
    let mock = MockRegistry::start().await;
    let renamed_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "internal-name", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'v3-ok';\n")],
    );
    let renamed_sri = compute_integrity(&renamed_tgz);
    mock.with_package("published-v3", "1.0.0", &renamed_tgz)
        .await;

    let project = TempProject::empty(
        r#"{"name":"v3-replay-app","version":"1.0.0","dependencies":{"published-v3":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Offline reinstall under v3 must succeed because `verified_for` persisted in the sidecar.
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    lpm(&project)
        .env("LPM_STORE_VERSION", "v3")
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Another project requesting `internal-name@1.0.0` with the same hash must be rejected
    // under v3 because the object is bound only to `published-v3@1.0.0`.
    let consumer = TempProject::empty(
        r#"{"name":"v3-consumer","version":"1.0.0","dependencies":{"internal-name":"1.0.0"}}"#,
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read v3 lockfile");
    for pkg in &mut lockfile.packages {
        if pkg.name == "published-v3" {
            pkg.name = "internal-name".to_string();
            pkg.integrity = Some(renamed_sri.clone());
        }
    }
    if let Some(root_imp) = lockfile.importers.get_mut(".") {
        root_imp.dependencies.remove("published-v3");
        root_imp
            .dependencies
            .insert("internal-name".to_string(), "1.0.0".to_string());
    }
    support::finalize_exact_lockfile_fixture(
        &mut lockfile,
        &[("internal-name", "internal-name", "1.0.0")],
    );
    lockfile
        .write_to_file(&consumer.path().join("lpm.lock"))
        .unwrap();

    let out = lpm(&consumer)
        .env("LPM_HOME", project.home().join(".lpm"))
        .env("LPM_STORE_VERSION", "v3")
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run v3 offline ci");
    assert!(
        !out.status.success(),
        "v3 file-CAS must reject unverified identity even when tarball manifest name matches:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn workspace_member_preserves_locked_transitive_edge_pin_when_adding_dependency() {
    let mock1 = MockRegistry::start().await;
    let leaf_100 = make_tarball("ws-leaf", "1.0.0");
    let leaf_110 = make_tarball("ws-leaf", "1.1.0");
    let parent_100 = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "ws-parent",
            "version": "1.0.0",
            "dependencies": { "ws-leaf": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = 'parent';\n")],
    );
    let extra_100 = make_tarball("ws-extra", "1.0.0");
    mock1.with_package("ws-leaf", "1.0.0", &leaf_100).await;
    mock1
        .with_package_and_deps(
            "ws-parent",
            "1.0.0",
            &parent_100,
            serde_json::json!({"ws-leaf": "^1.0.0"}),
        )
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-edge-pin-root",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"ws-parent":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock1.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // Now publish ws-leaf@1.1.0 and ws-extra@1.0.0 on a second registry and add ws-extra to packages/app.
    let mock2 = MockRegistry::start().await;
    mount_package_versions(
        &mock2,
        "ws-leaf",
        &[("1.0.0", &leaf_100), ("1.1.0", &leaf_110)],
    )
    .await;
    mock2
        .with_package_and_deps(
            "ws-parent",
            "1.0.0",
            &parent_100,
            serde_json::json!({"ws-leaf": "^1.0.0"}),
        )
        .await;
    mock2.with_package("ws-extra", "1.0.0", &extra_100).await;

    lpm_with_registry(&project, &mock2.url())
        .args(["install", "ws-extra@1.0.0", "--filter", "@ws/app", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read workspace lockfile");
    let leaf_versions: Vec<&str> = lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .filter(|pkg| pkg.name == "ws-leaf")
        .map(|pkg| pkg.version.as_str())
        .collect();
    assert!(
        !leaf_versions.is_empty() && leaf_versions.iter().all(|&v| v == "1.0.0"),
        "workspace member transitive edge pin must keep ws-leaf at 1.0.0, got: {leaf_versions:?}"
    );
}

#[tokio::test]
async fn optional_transient_failure_keeps_lockfile_names_ancestor_and_retries_after_recovery() {
    let mock1 = MockRegistry::start().await;
    let req_tgz = make_tarball("opt-req-ok", "1.0.0");
    let native_tgz = make_tarball("opt-native", "1.0.0");
    let wrap_tgz = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "opt-wrap",
            "version": "1.0.0",
            "dependencies": { "opt-native": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('opt-native');\n")],
    );
    mock1.with_package("opt-req-ok", "1.0.0", &req_tgz).await;
    mock1
        .with_package_and_deps(
            "opt-wrap",
            "1.0.0",
            &wrap_tgz,
            serde_json::json!({"opt-native": "1.0.0"}),
        )
        .await;

    let native_sri = compute_integrity(&native_tgz);
    let native_path = "/api/registry/opt-native/-/opt-native-1.0.0.tgz";
    let native_meta = serde_json::json!({
        "name": "opt-native",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "opt-native",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{native_path}", mock1.url()),
                    "integrity": native_sri
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/opt-native", "/opt-native"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(native_meta.clone()))
            .mount(mock1.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(native_path))
        .respond_with(wiremock::ResponseTemplate::new(404).set_body_string("not found"))
        .mount(mock1.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"opt-retry-app","version":"1.0.0","dependencies":{"opt-req-ok":"1.0.0"},"optionalDependencies":{"opt-wrap":"1.0.0"}}"#,
    );
    let first = lpm_with_registry(&project, &mock1.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run first install with failing optional tarball");
    assert!(
        first.status.success(),
        "optional 404 tarball failure must be skipped:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    let first_json = parse_json(&first.stdout);
    let details = first_json["warning_details"]
        .as_array()
        .expect("warning_details array");
    assert!(
        details
            .iter()
            .any(|w| w["code"].as_str() == Some("optional_download_failed")
                && w["package"].as_str() == Some("opt-native")),
        "expected optional_download_failed for opt-native:\n{first_json}"
    );
    assert!(
        details
            .iter()
            .any(|w| w["code"].as_str() == Some("optional_download_failed")
                && w["package"].as_str() == Some("opt-wrap")),
        "expected optional_download_failed naming affected optional ancestor opt-wrap:\n{first_json}"
    );
    // Lockfile must retain opt-wrap and opt-native despite the transient failure.
    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("read lockfile after transient optional skip");
    assert!(
        lockfile.packages.iter().any(|p| p.name == "opt-native")
            && lockfile.packages.iter().any(|p| p.name == "opt-wrap"),
        "lpm.lock must retain transiently skipped optional packages"
    );
    assert!(
        !project.path().join(".lpm/install-hash").exists(),
        "install-hash must not be marked fresh after skipping failed optional downloads"
    );

    // Once the registry recovers and serves opt-native, a plain `lpm install` must retry and install both.
    let mock2 = MockRegistry::start().await;
    mock2.with_package("opt-req-ok", "1.0.0", &req_tgz).await;
    mock2.with_package("opt-native", "1.0.0", &native_tgz).await;
    mock2
        .with_package_and_deps(
            "opt-wrap",
            "1.0.0",
            &wrap_tgz,
            serde_json::json!({"opt-native": "1.0.0"}),
        )
        .await;

    lpm_with_registry(&project, &mock2.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
    assert!(
        project.file_exists("node_modules/opt-wrap/package.json"),
        "subsequent lpm install must install recovered optional ancestor opt-wrap"
    );
}

#[test]
fn version_abort_refuses_to_drop_release_apply_journal() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let original = r#"{
  "name": "release-journal-guard",
  "version": "1.0.0",
  "dependencies": {}
}
"#;
    let updated = r#"{
  "name": "release-journal-guard",
  "version": "1.1.0",
  "dependencies": {}
}
"#;
    let project = TempProject::empty(updated);
    let journal_dir = project.path().join(".lpm/release-apply");
    std::fs::create_dir_all(&journal_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let orig_sha = hex::encode(sha2::Sha256::digest(original.as_bytes()));
    let upd_sha = hex::encode(sha2::Sha256::digest(updated.as_bytes()));
    #[cfg(unix)]
    let (path_encoding, encoded_path) = (
        "unix-bytes-v1",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"package.json"),
    );
    #[cfg(windows)]
    let (path_encoding, encoded_path) = {
        let wide: Vec<u8> = "package.json"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        (
            "windows-utf16le-v1",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wide),
        )
    };
    let journal = serde_json::json!({
        "schema_version": 1,
        "transaction_id": "11111111222233334444555566667777",
        "operation": {
            "kind": "release_apply",
            "fingerprint": hex::encode(sha2::Sha256::digest(b"release-op"))
        },
        "state": "applying",
        "path_encoding": path_encoding,
        "entries": [{
            "path": encoded_path,
            "original_sha256": orig_sha,
            "original_base64": base64::engine::general_purpose::STANDARD.encode(original.as_bytes()),
            "updated_sha256": upd_sha
        }]
    });
    let journal_path = journal_dir.join("journal.json");
    std::fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let abort_out = lpm(&project)
        .args(["version", "--abort"])
        .output()
        .expect("run lpm version --abort");
    assert!(
        !abort_out.status.success(),
        "lpm version --abort must refuse to drop a release_apply journal:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&abort_out.stdout),
        String::from_utf8_lossy(&abort_out.stderr),
    );
    let stderr = String::from_utf8_lossy(&abort_out.stderr);
    assert!(
        stderr.contains("lpm release apply"),
        "expected recovery guidance naming `lpm release apply`, got:\n{stderr}"
    );
    assert!(
        journal_dir.join("journal.json").exists(),
        "release_apply journal must remain intact after rejected `lpm version --abort`"
    );
}

#[cfg(unix)]
#[test]
fn sigint_during_real_git_pre_commit_hook_releases_index_lock_and_rolls_back() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(
        r#"{
  "name": "sigint-hook-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#,
    );
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["add", "package.json"][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(project.path())
            .args(args)
            .status()
            .expect("git setup");
        assert!(status.success());
    }

    // Install a real Git pre-commit hook that signals readiness while Git holds `.git/index.lock`.
    let ready_marker = project.path().join(".hook-started");
    let hook_path = project.path().join(".git/hooks/pre-commit");
    std::fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec sleep 30\n",
            ready_marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let child = support::lpm_spawnable(&project)
        .args(["version", "patch"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lpm version patch");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !ready_marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        ready_marker.exists(),
        "timed out waiting for git pre-commit hook to start"
    );

    let pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }

    let output = child.wait_with_output().expect("wait for lpm version");
    assert_eq!(
        output.status.code(),
        Some(130),
        "interrupted lpm version should exit 130:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !project.path().join(".git/index.lock").exists(),
        "SIGTERM cancellation must let Git release .git/index.lock cleanly"
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(manifest["version"].as_str(), Some("1.0.0"));
    assert!(
        !project
            .path()
            .join(".lpm/release-apply/journal.json")
            .exists(),
        "rollback after pre-commit hook cancellation must remove release journal"
    );
}

#[tokio::test]
async fn conflicting_package_extensions_rules_do_not_report_registry_error_code() {
    let mock = MockRegistry::start().await;
    let one_tgz = make_tarball("ext-one", "1.0.0");
    let two_100 = make_tarball("ext-two", "1.0.0");
    let two_200 = make_tarball("ext-two", "2.0.0");
    mock.with_package("ext-one", "1.0.0", &one_tgz).await;
    mount_package_versions(
        &mock,
        "ext-two",
        &[("1.0.0", &two_100), ("2.0.0", &two_200)],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ext-conflict-app",
  "version": "1.0.0",
  "dependencies": { "ext-one": "1.0.0" },
  "lpm": {
    "packageExtensions": {
      "ext-one@*": { "dependencies": { "ext-two": "^1.0.0" } },
      "ext-one@^1.0.0": { "dependencies": { "ext-two": "^2.0.0" } }
    }
  }
}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with conflicting packageExtensions");
    assert!(
        !out.status.success(),
        "conflicting packageExtensions rules must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let json = parse_json(&out.stdout);
    assert_ne!(
        json["error_code"].as_str(),
        Some("registry"),
        "conflicting packageExtensions must not report error_code 'registry':\n{json}"
    );
    assert_eq!(json["error_code"].as_str(), Some("package_json"));
}

#[tokio::test]
async fn home_matching_project_dir_without_lpm_home_env_is_allowed_across_repeated_installs() {
    let mock = MockRegistry::start().await;
    let dep_tgz = make_tarball("container-dep", "1.0.0");
    mock.with_package("container-dep", "1.0.0", &dep_tgz).await;

    let project = TempProject::empty(
        r#"{"name":"container-app","version":"1.0.0","dependencies":{"container-dep":"1.0.0"}}"#,
    );
    // Container layout: HOME == project dir, LPM_HOME unset. First install populates
    // `<project>/.lpm/store`, and repeated `lpm install` + `lpm ci` must keep working.
    for args in [
        &["install", "--json"][..],
        &["install", "--json"][..],
        &["ci", "--json"][..],
    ] {
        let ok = lpm_with_registry(&project, &mock.url())
            .env("HOME", project.path())
            .env_remove("LPM_HOME")
            .args(args)
            .args(BASE_ARGS)
            .output()
            .expect("run command in container-style HOME=project dir");
        assert!(
            ok.status.success(),
            "HOME=<project> with unset LPM_HOME must succeed for {args:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ok.stdout),
            String::from_utf8_lossy(&ok.stderr),
        );
    }

    // Explicit LPM_HOME=<project>/.lpm must still be refused.
    let refused = lpm_with_registry(&project, &mock.url())
        .env("LPM_HOME", project.path().join(".lpm"))
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with explicit LPM_HOME=<project>/.lpm");
    assert!(
        !refused.status.success(),
        "explicit LPM_HOME=<project>/.lpm must remain refused:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr),
    );
}

#[tokio::test]
async fn install_json_lists_dependency_engine_mismatch_warning_when_engine_strict_false() {
    let mock = MockRegistry::start().await;
    let dep_tgz = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "engine-dep",
            "version": "1.0.0",
            "engines": { "node": ">=999.0.0" }
        }),
        &[("index.js", b"module.exports = 1;\n")],
    );
    let tarball_path = "/api/registry/engine-dep/-/engine-dep-1.0.0.tgz";
    let dep_sri = compute_integrity(&dep_tgz);
    let metadata = serde_json::json!({
        "name": "engine-dep",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "engine-dep",
                "version": "1.0.0",
                "engines": { "node": ">=999.0.0" },
                "dist": {
                    "tarball": format!("{}{tarball_path}", mock.url()),
                    "integrity": dep_sri
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/engine-dep", "/engine-dep"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(metadata.clone()))
            .mount(mock.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(tarball_path))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(dep_tgz)
                .insert_header("content-type", "application/gzip"),
        )
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"dep-engine-app","version":"1.0.0","dependencies":{"engine-dep":"1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-engine-strict", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install --no-engine-strict --json");
    assert!(
        out.status.success(),
        "install with --no-engine-strict should succeed with warning:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let json = parse_json(&out.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    assert!(
        details
            .iter()
            .any(|w| w["code"].as_str() == Some("engine_mismatch")
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("engine-dep"))),
        "expected dependency engine_mismatch warning in --json warning_details:\n{json}"
    );
}

#[tokio::test]
async fn file_cas_v3_verified_sidecar_survives_store_verify_and_cache_prune() {
    let mock = MockRegistry::start().await;
    let renamed_tgz = make_tarball_from_pkg_json(
        serde_json::json!({"name": "internal-v3-name", "version": "1.0.0"}),
        &[("index.js", b"module.exports = 'v3-sidecar';\n")],
    );
    mock.with_package("published-v3-gc", "1.0.0", &renamed_tgz)
        .await;

    let project = TempProject::empty(
        r#"{"name":"v3-gc-app","version":"1.0.0","dependencies":{"published-v3-gc":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();

    // `lpm store verify` must accept the v3 `.verified.json` sidecar cleanly.
    let verify_out = lpm(&project)
        .env("LPM_STORE_VERSION", "v3")
        .args(["store", "verify", "--json"])
        .output()
        .expect("run lpm store verify");
    assert!(
        verify_out.status.success(),
        "lpm store verify must accept v3 verified-for sidecars:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );

    // `lpm cache prune --apply` must preserve live `.verified.json` sidecars.
    let prune_out = lpm(&project)
        .env("LPM_STORE_VERSION", "v3")
        .args(["cache", "prune", "--apply", "--json"])
        .output()
        .expect("run lpm cache prune --apply");
    assert!(
        prune_out.status.success(),
        "lpm cache prune --apply must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prune_out.stdout),
        String::from_utf8_lossy(&prune_out.stderr),
    );

    // Offline replay must still succeed because `.verified.json` was preserved.
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    lpm(&project)
        .env("LPM_STORE_VERSION", "v3")
        .args(["ci", "--offline", "--json"])
        .args(BASE_ARGS)
        .assert()
        .success();
}

#[tokio::test]
async fn optional_peer_download_failure_and_public_hoist_pattern_link_cleanly() {
    let mock = MockRegistry::start().await;
    let hoisted_child_tgz = make_tarball("hoist-me-helper", "1.0.0");
    let consumer_tgz = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "peer-host-consumer",
            "version": "1.0.0",
            "dependencies": { "hoist-me-helper": "1.0.0" },
            "peerDependencies": { "opt-peer-404": "1.0.0" },
            "peerDependenciesMeta": { "opt-peer-404": { "optional": true } }
        }),
        &[("index.js", b"module.exports = 'ok';\n")],
    );
    let broken_peer_tgz = make_tarball("opt-peer-404", "1.0.0");
    let broken_peer_sri = compute_integrity(&broken_peer_tgz);
    let broken_peer_path = "/api/registry/opt-peer-404/-/opt-peer-404-1.0.0.tgz";

    mock.with_package("hoist-me-helper", "1.0.0", &hoisted_child_tgz)
        .await;
    let consumer_sri = compute_integrity(&consumer_tgz);
    let consumer_path = "/api/registry/peer-host-consumer/-/peer-host-consumer-1.0.0.tgz";
    let consumer_meta = serde_json::json!({
        "name": "peer-host-consumer",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "peer-host-consumer",
                "version": "1.0.0",
                "dependencies": { "hoist-me-helper": "1.0.0" },
                "peerDependencies": { "opt-peer-404": "1.0.0" },
                "peerDependenciesMeta": { "opt-peer-404": { "optional": true } },
                "dist": {
                    "tarball": format!("{}{consumer_path}", mock.url()),
                    "integrity": consumer_sri
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/peer-host-consumer", "/peer-host-consumer"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(consumer_meta.clone()))
            .mount(mock.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(consumer_path))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(consumer_tgz)
                .insert_header("content-type", "application/gzip"),
        )
        .mount(mock.server())
        .await;

    let broken_meta = serde_json::json!({
        "name": "opt-peer-404",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "opt-peer-404",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{broken_peer_path}", mock.url()),
                    "integrity": broken_peer_sri
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/opt-peer-404", "/opt-peer-404"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(broken_meta.clone()))
            .mount(mock.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(broken_peer_path))
        .respond_with(wiremock::ResponseTemplate::new(404).set_body_string("gone"))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "opt-peer-hoist-app",
  "version": "1.0.0",
  "dependencies": { "peer-host-consumer": "1.0.0" },
  "optionalDependencies": { "opt-peer-404": "1.0.0" }
}"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "publicHoistPattern:\n  - \"*hoist-me*\"\n",
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .args(BASE_ARGS)
        .output()
        .expect("run install with failing optional peer and publicHoistPattern");
    assert!(
        out.status.success(),
        "optional peer 404 must prune peer edges and link cleanly:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(project.file_exists("node_modules/peer-host-consumer/package.json"));
    assert!(
        project.file_exists("node_modules/hoist-me-helper/package.json"),
        "publicHoistPattern root link must survive optional download pruning"
    );
    assert!(!project.file_exists("node_modules/opt-peer-404"));
}

#[test]
fn version_abort_clears_corrupt_journal_and_preserves_release_apply_commit_receipt() {
    use sha2::Digest as _;

    // 1. Corrupt/unparseable journal must still be clearable by `lpm version --abort`.
    let project = TempProject::empty(r#"{"name":"corrupt-journal-app","version":"1.0.0"}"#);
    let journal_dir = project.path().join(".lpm/release-apply");
    std::fs::create_dir_all(&journal_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let journal_path = journal_dir.join("journal.json");
    std::fs::write(&journal_path, b"{not-valid-json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    lpm(&project)
        .args(["version", "--abort", "--json"])
        .assert()
        .success();
    assert!(
        !journal_path.exists(),
        "lpm version --abort must clear an unparseable corrupt journal"
    );

    // 2. Standalone `release_apply` commit.json receipt must NOT be dropped by `lpm version --abort`.
    let commit_path = journal_dir.join("commit.json");
    let commit = serde_json::json!({
        "schema_version": 1,
        "journal_sha256": hex::encode(sha2::Sha256::digest(b"release-commit")),
        "operation": {
            "kind": "release_apply",
            "fingerprint": hex::encode(sha2::Sha256::digest(b"release-op"))
        }
    });
    std::fs::write(&commit_path, serde_json::to_vec(&commit).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&commit_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = lpm(&project)
        .args(["version", "--abort"])
        .output()
        .expect("run lpm version --abort against release_apply commit.json");
    assert!(
        !out.status.success(),
        "lpm version --abort must refuse to drop a release_apply commit.json receipt:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        commit_path.exists(),
        "release_apply commit.json receipt must remain intact"
    );

    // 3. Legacy `commit.json` omitting `operation` must also be preserved.
    let legacy_commit = serde_json::json!({
        "schema_version": 1,
        "journal_sha256": hex::encode(sha2::Sha256::digest(b"legacy-release-commit"))
    });
    std::fs::write(&commit_path, serde_json::to_vec(&legacy_commit).unwrap()).unwrap();
    let out = lpm(&project)
        .args(["version", "--abort"])
        .output()
        .expect("run lpm version --abort against legacy commit.json");
    assert!(
        !out.status.success(),
        "lpm version --abort must refuse to drop a legacy commit.json without operation:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        commit_path.exists(),
        "legacy commit.json must remain intact"
    );
    std::fs::remove_file(&commit_path).unwrap();

    // 4. Newer unsupported schema_version journal must NOT be dropped.
    let newer_journal = serde_json::json!({
        "schema_version": 99,
        "operation": {
            "kind": "version",
            "fingerprint": hex::encode(sha2::Sha256::digest(b"newer-op"))
        }
    });
    std::fs::write(&journal_path, serde_json::to_vec(&newer_journal).unwrap()).unwrap();
    let out = lpm(&project)
        .args(["version", "--abort"])
        .output()
        .expect("run lpm version --abort against newer schema journal");
    assert!(
        !out.status.success(),
        "lpm version --abort must refuse unsupported schema_version:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        journal_path.exists(),
        "unsupported schema_version journal must remain intact"
    );

    // 5. Partially damaged `release_apply` journal must NOT be dropped.
    let damaged_release = serde_json::json!({
        "schema_version": 1,
        "operation": {
            "kind": "release_apply"
        }
    });
    std::fs::write(&journal_path, serde_json::to_vec(&damaged_release).unwrap()).unwrap();
    let out = lpm(&project)
        .args(["version", "--abort"])
        .output()
        .expect("run lpm version --abort against damaged release_apply journal");
    assert!(
        !out.status.success(),
        "lpm version --abort must refuse damaged release_apply journal:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        journal_path.exists(),
        "damaged release_apply journal must remain intact"
    );
}

#[tokio::test]
async fn concurrent_edit_during_failing_download_reverts_only_staged_entry_and_leaves_no_pending_recovery()
 {
    let mock = MockRegistry::start().await;
    let mut gate = RequestGate::start(&mock.url(), |req| req.uri.path().ends_with(".tgz"));
    let expected_tgz = make_tarball("fail-add", "1.0.0");
    let tampered_tgz = make_tarball("fail-add", "9.9.9");
    let expected_sri = {
        use base64::Engine as _;
        use sha2::Digest as _;
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&expected_tgz))
        )
    };
    let tarball_path = "/fail-add/-/fail-add-1.0.0.tgz";
    let meta = serde_json::json!({
        "name": "fail-add",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "fail-add",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{tarball_path}", gate.url()),
                    "integrity": expected_sri
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    for p in ["/api/registry/fail-add", "/fail-add"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(meta.clone()))
            .mount(mock.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(tarball_path))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(tampered_tgz))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "fail-concurrent-edit-app",
  "version": "1.0.0",
  "dependencies": {}
}
"#,
    );

    let child = support::lpm_spawnable_with_registry(&project, gate.url())
        .args(["install", "fail-add", "--json"])
        .args(BASE_ARGS)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn lpm install fail-add");

    let held = gate.next().await;

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut saw_pre_fetch_write = false;
    while std::time::Instant::now() < wait_deadline {
        if project.read_file("package.json").contains("\"fail-add\"") {
            saw_pre_fetch_write = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        saw_pre_fetch_write,
        "pre-fetch write must land before concurrent edit"
    );

    // Concurrently edit package.json while keeping the newly written staged dep
    // (simulating an editor reloading/saving with an added description).
    project.write_file(
        "package.json",
        r#"{
  "name": "fail-concurrent-edit-app",
  "version": "1.0.0",
  "description": "kept-after-failure",
  "dependencies": {
    "fail-add": "^1.0.0"
  }
}
"#,
    );

    held.release();
    let output = child.wait_with_output().expect("wait for failing install");
    assert!(
        !output.status.success(),
        "tampered tarball download must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        manifest["description"].as_str(),
        Some("kept-after-failure"),
        "user's concurrent edit must survive rollback"
    );
    assert!(
        manifest["dependencies"].get("fail-add").is_none(),
        "failed install's staged dependency must be reverted on rollback: {manifest}"
    );
    assert!(
        !project.path().join(".lpm/install-recovery").exists(),
        "reconciled failure rollback must not leave a pending recovery journal"
    );

    // Subsequent bare install must succeed without any pending recovery conflict.
    let retry = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .args(BASE_ARGS)
        .output()
        .expect("run follow-up bare install");
    assert!(
        retry.status.success(),
        "follow-up install must succeed cleanly:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&retry.stdout),
        String::from_utf8_lossy(&retry.stderr),
    );
}

#[tokio::test]
async fn overlap_fetch_recovery_from_stale_404_tarball_url_persists_served_url_in_lockfile() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mock = MockRegistry::start().await;
    let pkg_tgz = make_tarball("stale-url-pkg", "1.0.0");
    let slow_tgz = make_tarball("slow-dep", "1.0.0");
    let sri_of = |bytes: &[u8]| {
        use base64::Engine as _;
        use sha2::Digest as _;
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
        )
    };
    let pkg_sri = sri_of(&pkg_tgz);
    let slow_sri = sri_of(&slow_tgz);
    let good_path = "/stale-url-pkg/-/stale-url-pkg-1.0.0.tgz";
    let stale_path = "/stale-missing/stale-url-pkg-1.0.0.tgz";
    let slow_path = "/slow-dep/-/slow-dep-1.0.0.tgz";
    let expected_good_url = format!("{}{good_path}", mock.url());
    let stale_url = format!("{}{stale_path}", mock.url());

    // First packument response serves the stale 404 tarball URL and depends on
    // `slow-dep` so online resolution keeps running while overlap fetch downloads
    // `stale-url-pkg`, hits 404, refreshes metadata, and extracts from `good_path`.
    let stale_meta = serde_json::json!({
        "name": "stale-url-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "stale-url-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": stale_url,
                    "integrity": pkg_sri
                },
                "dependencies": {
                    "slow-dep": "1.0.0"
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    let fresh_meta = serde_json::json!({
        "name": "stale-url-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "stale-url-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": expected_good_url,
                    "integrity": pkg_sri
                },
                "dependencies": {
                    "slow-dep": "1.0.0"
                }
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });
    let slow_meta = serde_json::json!({
        "name": "slow-dep",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "slow-dep",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}{slow_path}", mock.url()),
                    "integrity": slow_sri
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });

    let meta_hits = Arc::new(AtomicUsize::new(0));
    let stale_hits = Arc::new(AtomicUsize::new(0));
    let meta_hits_for_responder = Arc::clone(&meta_hits);
    let stale_meta_clone = stale_meta.clone();
    let fresh_meta_clone = fresh_meta.clone();
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path_regex(
            r"^(/api/registry)?/stale-url-pkg$",
        ))
        .respond_with(move |_req: &wiremock::Request| {
            let n = meta_hits_for_responder.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                wiremock::ResponseTemplate::new(200).set_body_json(stale_meta_clone.clone())
            } else {
                wiremock::ResponseTemplate::new(200).set_body_json(fresh_meta_clone.clone())
            }
        })
        .mount(mock.server())
        .await;
    for p in ["/api/registry/slow-dep", "/slow-dep"] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(p))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_millis(200))
                    .set_body_json(slow_meta.clone()),
            )
            .mount(mock.server())
            .await;
    }
    let stale_hits_for_responder = Arc::clone(&stale_hits);
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(stale_path))
        .respond_with(move |_req: &wiremock::Request| {
            stale_hits_for_responder.fetch_add(1, Ordering::SeqCst);
            wiremock::ResponseTemplate::new(404).set_body_string("not found")
        })
        .mount(mock.server())
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(good_path))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(pkg_tgz))
        .mount(mock.server())
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(slow_path))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(slow_tgz))
        .mount(mock.server())
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "stale-url-app",
  "version": "1.0.0",
  "dependencies": { "stale-url-pkg": "1.0.0" }
}
"#,
    );
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_FETCH_OVERLAP_MIN_SELECTED", "1")
        .args(["install"])
        .args(BASE_ARGS)
        .output()
        .expect("run install recovering from stale 404 tarball URL");
    assert!(
        out.status.success(),
        "install must recover from stale 404 URL:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        stale_hits.load(Ordering::SeqCst) >= 1,
        "test must exercise 404 recovery against the stale URL"
    );
    let repaired_lock = project.read_file("lpm.lock");
    assert!(
        repaired_lock.contains(&expected_good_url) && !repaired_lock.contains(&stale_url),
        "lockfile must replace stale 404 URL with served URL:\n{repaired_lock}"
    );
}

#[tokio::test]
async fn uninstall_package_declared_in_dev_and_peer_dependencies_respects_auto_install_peers() {
    let mock = MockRegistry::start().await;
    let react_tgz = make_tarball("react", "17.0.2");
    mock.with_package("react", "17.0.2", &react_tgz).await;

    // 1. autoInstallPeers: true -> uninstalling react from devDependencies
    //    keeps react as an ambient peer root and leaves a valid lockfile.
    let project_auto = TempProject::empty(
        r#"{
  "name": "lib-auto-peer",
  "version": "1.0.0",
  "devDependencies": { "react": "17.0.2" },
  "peerDependencies": { "react": ">=17" },
  "lpm": { "autoInstallPeers": true }
}
"#,
    );
    lpm_with_registry(&project_auto, &mock.url())
        .args(["install"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let uninstall_auto = lpm_with_registry(&project_auto, &mock.url())
        .args(["uninstall", "react"])
        .output()
        .expect("run lpm uninstall react with autoInstallPeers=true");
    assert!(
        uninstall_auto.status.success(),
        "uninstall with autoInstallPeers=true must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninstall_auto.stdout),
        String::from_utf8_lossy(&uninstall_auto.stderr),
    );
    assert!(
        project_auto.file_exists("node_modules/react/package.json"),
        "retained root peer must remain installed under autoInstallPeers=true"
    );
    let ci_auto = lpm_with_registry(&project_auto, &mock.url())
        .args(["ci", "--offline"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci after uninstall with autoInstallPeers=true");
    assert!(
        ci_auto.status.success(),
        "lpm ci must accept lockfile after uninstall with autoInstallPeers=true:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_auto.stdout),
        String::from_utf8_lossy(&ci_auto.stderr),
    );

    // 2. autoInstallPeers: false -> uninstalling react from devDependencies
    //    prunes react from lockfile and node_modules without failing validation.
    let project_manual = TempProject::empty(
        r#"{
  "name": "lib-manual-peer",
  "version": "1.0.0",
  "devDependencies": { "react": "17.0.2" },
  "peerDependencies": { "react": ">=17" },
  "lpm": { "autoInstallPeers": false }
}
"#,
    );
    lpm_with_registry(&project_manual, &mock.url())
        .args(["install"])
        .args(BASE_ARGS)
        .assert()
        .success();

    let uninstall_manual = lpm_with_registry(&project_manual, &mock.url())
        .args(["uninstall", "react"])
        .output()
        .expect("run lpm uninstall react with autoInstallPeers=false");
    assert!(
        uninstall_manual.status.success(),
        "uninstall with autoInstallPeers=false must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninstall_manual.stdout),
        String::from_utf8_lossy(&uninstall_manual.stderr),
    );
    assert!(
        !project_manual.file_exists("node_modules/react/package.json"),
        "uninstalled devDep must be pruned from node_modules when autoInstallPeers=false"
    );
    let ci_manual = lpm_with_registry(&project_manual, &mock.url())
        .args(["ci", "--offline"])
        .args(BASE_ARGS)
        .output()
        .expect("run lpm ci after uninstall with autoInstallPeers=false");
    assert!(
        ci_manual.status.success(),
        "lpm ci must accept lockfile after uninstall with autoInstallPeers=false:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_manual.stdout),
        String::from_utf8_lossy(&ci_manual.stderr),
    );
}
