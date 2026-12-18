//! Workflow tests for lockfile-only `lpm fetch`.

#[path = "fetch_contract/mod.rs"]
mod fetch_contract;
#[allow(unused_imports)]
use crate::support;

use support::libc_native::{
    LIBC_NATIVE, LIBC_PARENT, LIBC_VERSION, host_npm_cpu, native_linked_beside_parent_in,
    native_tarball_requests, native_version_document_requests,
    project_with_a_version_13_lockfile_missing_libc,
};
use support::mock_registry::{
    MockRegistry, compute_integrity, make_tarball, make_tarball_with_files,
};
use support::{TempProject, lpm, lpm_with_registry, write_npm_firewall_global_config};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PACKAGE_JSON: &str = r#"{
  "name": "fetch-app",
  "version": "1.0.0",
  "dependencies": { "ms": "^2.1.3" }
}"#;

async fn mount_ms(mock: &MockRegistry) {
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
}

async fn seed_lockfile(mock: &MockRegistry) -> String {
    let project = TempProject::empty(PACKAGE_JSON);
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run seed install");

    assert!(
        output.status.success(),
        "seed install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    project.read_file("lpm.lock")
}

fn project_with_lockfile(lockfile: &str) -> TempProject {
    let project = TempProject::empty(PACKAGE_JSON);
    std::fs::remove_file(project.path().join("package.json")).expect("remove package.json");
    project.write_file("lpm.lock", lockfile);
    project
}

fn project_with_single_fetch_artifact(
    name: &str,
    version: &str,
    source: String,
    integrity: String,
    tarball: Option<String>,
) -> TempProject {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: name.to_string(),
        version: version.to_string(),
        source: Some(source),
        integrity: Some(integrity),
        tarball,
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[(name, name, version)]);
    let project = TempProject::empty(r#"{"name":"fetch-auth","version":"1.0.0"}"#);
    project.write_file(
        "lpm.lock",
        &lockfile.to_toml().expect("serialize fetch lockfile"),
    );
    project
}

fn package_object_dir(project: &TempProject, name: &str, version: &str) -> std::path::PathBuf {
    let integrity = compute_integrity(&make_tarball(name, version));
    lpm_store::v2::StoreV2Paths::at(project.store_dir().join("v2"))
        .object_dir(&integrity)
        .expect("fixture integrity must address a valid v2 object path")
}

fn rewrite_lockfile_registry_sources_to_public_npm(project: &TempProject) {
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile should parse");
    for package in &mut lockfile.packages {
        if package
            .source
            .as_deref()
            .is_some_and(|source| source.starts_with("registry+"))
        {
            package.source = Some(format!("registry+{}", lpm_common::NPM_REGISTRY_URL));
        }
    }
    lockfile
        .write_to_file(&lockfile_path)
        .expect("rewrite lockfile registry source");
    let _ = std::fs::remove_file(lockfile_path.with_extension("lockb"));
}

fn rewrite_lockfile_registry_source_to_legacy_public_npm_tarball(project: &TempProject) {
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile should parse");
    let package = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "ms" && package.version == "2.1.3")
        .expect("seed lockfile should contain ms@2.1.3");
    package.source = None;
    package.tarball = Some(format!(
        "{}/ms/-/ms-2.1.3.tgz",
        lpm_common::NPM_REGISTRY_URL.trim_end_matches('/')
    ));
    let instance_id = package.instance_id.expect("seed instance id");
    if let Some(root) = lockfile
        .root_resolutions
        .values_mut()
        .find(|root| root.instance_id == Some(instance_id))
    {
        root.source = None;
    }
    lockfile
        .write_to_file(&lockfile_path)
        .expect("rewrite lockfile as legacy public npm tarball row");
    let _ = std::fs::remove_file(lockfile_path.with_extension("lockb"));
}

fn rewrite_lockfile_registry_source_to_canonical_public_npm_tarball(project: &TempProject) {
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile should parse");
    let package = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "ms" && package.version == "2.1.3")
        .expect("seed lockfile should contain ms@2.1.3");
    package.source = Some(format!(
        "tarball+{}/ms/-/ms-2.1.3.tgz",
        lpm_common::NPM_REGISTRY_URL.trim_end_matches('/')
    ));
    package.tarball = None;
    let instance_id = package.instance_id.expect("seed instance id");
    if let Some(root) = lockfile
        .root_resolutions
        .values_mut()
        .find(|root| root.instance_id == Some(instance_id))
    {
        root.source = package.source.clone();
    }
    lockfile
        .write_to_file(&lockfile_path)
        .expect("rewrite lockfile as canonical public npm tarball row");
    let _ = std::fs::remove_file(lockfile_path.with_extension("lockb"));
}

async fn tarball_request_count(mock: &MockRegistry, name: &str, version: &str) -> usize {
    let path = MockRegistry::tarball_path(name, version);
    mock.server()
        .received_requests()
        .await
        .expect("request log must be available")
        .into_iter()
        .filter(|request| request.url.path() == path)
        .count()
}

#[tokio::test]
async fn fetch_reads_lockfile_without_manifest_and_enables_offline_frozen_install() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(
        output.status.success(),
        "lpm fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project.file_exists("package.json"),
        "lpm fetch must not require or recreate package.json"
    );
    assert!(
        !project.file_exists("node_modules"),
        "lpm fetch must not link node_modules"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lockfile,
        "lpm fetch must not rewrite lpm.lock"
    );
    assert!(
        package_object_dir(&project, "ms", "2.1.3")
            .join("package.json")
            .is_file(),
        "lpm fetch must populate the package store"
    );

    project.write_file("package.json", PACKAGE_JSON);
    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline frozen install");

    assert!(
        offline.status.success(),
        "offline frozen install should consume fetch-warmed store:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline.stdout),
        String::from_utf8_lossy(&offline.stderr)
    );
}

/// The container build the Docker guide describes: `lpm fetch` from the
/// lockfile, then an offline frozen install. A lockfile LPM 0.90.0 wrote lost
/// a Linux native row's `libc`, so fetch must recover it before choosing what
/// the platform needs, and leave the answer for the offline install.
#[tokio::test]
async fn fetch_saves_recovered_libc_for_the_offline_install_and_still_stores_every_locked_build() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let aged = project.read_file("lpm.lock");

    let report = fetch_json(&project, &mock).await;
    assert_eq!(
        report["lockfile_libc"],
        serde_json::json!({ "recovered": 1, "unconfirmed": 0 }),
        "{report:#}"
    );
    // The offline install that follows may not have the answer, so fetch keeps
    // every build the lockfile as written can select.
    assert_eq!(
        fetched_status(&report, LIBC_NATIVE),
        "fetched",
        "{report:#}"
    );
    assert_eq!(native_tarball_requests(&mock).await, 1);
    assert_eq!(
        project.read_file("lpm.lock"),
        aged,
        "lpm fetch never writes lpm.lock"
    );
    let again = lpm_with_registry(&project, &mock.url())
        .arg("fetch")
        .output()
        .expect("failed to run lpm fetch again");
    let again_stderr = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success(), "{again_stderr}");
    assert!(
        again_stderr.contains("Run `lpm install` and commit lpm.lock to record it"),
        "fetch says the lockfile still needs the restriction: {again_stderr}"
    );

    let offline = offline_frozen_install(&project);
    let stderr = String::from_utf8_lossy(&offline.stderr);
    assert!(offline.status.success(), "{stderr}");
    // Answers persist only where the cache's owner and mode are checked.
    if cfg!(unix) {
        assert!(!stderr.contains("No cached libc restriction"), "{stderr}");
        assert!(
            !native_linked_beside_parent_in(&project.path().join("node_modules")),
            "the offline install applies the answer fetch saved"
        );
    }
}

#[tokio::test]
async fn fetch_stores_the_builds_an_offline_install_needs_when_it_cannot_save_libc_answers() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    // Answers reached under other certificate settings are never saved.
    std::fs::write(project.home().join(".npmrc"), "strict-ssl=false\n").expect("write ~/.npmrc");

    let report = fetch_json(&project, &mock).await;
    assert_eq!(report["lockfile_libc"]["recovered"], 1, "{report:#}");

    let offline = offline_frozen_install(&project);
    assert!(
        offline.status.success(),
        "the offline install finds every build it may need: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
}

#[tokio::test]
async fn fetch_stores_the_builds_an_offline_install_needs_when_only_the_store_is_carried_over() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;

    let report = fetch_json(&project, &mock).await;
    assert_eq!(report["lockfile_libc"]["recovered"], 1, "{report:#}");
    // A CI cache or a Docker stage that carries only the store.
    std::fs::remove_dir_all(project.cache_dir()).expect("drop the cache directory");

    let offline = offline_frozen_install(&project);
    assert!(
        offline.status.success(),
        "the offline install finds every build it may need: {}",
        String::from_utf8_lossy(&offline.stderr)
    );
}

#[tokio::test]
async fn fetch_asks_about_libc_only_for_builds_its_target_can_use() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let other_cpu = if host_npm_cpu() == "arm64" {
        "x64"
    } else {
        "arm64"
    };

    let fetch = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "fetch",
            "--platform",
            &format!("linux/{other_cpu}/glibc"),
        ])
        .output()
        .expect("failed to run lpm fetch for another CPU");

    assert!(
        fetch.status.success(),
        "{}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fetch.stdout).expect("lpm fetch --json emits JSON");
    assert_eq!(
        fetched_status(&report, LIBC_NATIVE),
        "skipped",
        "{report:#}"
    );
    assert!(report.get("lockfile_libc").is_none(), "{report:#}");
    assert_eq!(
        native_version_document_requests(&mock).await,
        0,
        "a build for another CPU never installs, so its libc is not worth a request"
    );
}

#[tokio::test]
async fn failed_fetch_json_keeps_the_libc_report() {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    write_npm_firewall_global_config(&project, "enforce");
    mock.with_npm_firewall_block(LIBC_PARENT, LIBC_VERSION)
        .await;

    let fetch = lpm_with_registry(&project, &mock.url())
        .args(["--json", "fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(!fetch.status.success(), "the firewall blocks the fetch");
    let envelope: serde_json::Value =
        serde_json::from_slice(&fetch.stdout).expect("a failed fetch --json emits JSON");
    assert_eq!(envelope["success"], false, "{envelope:#}");
    assert_eq!(
        envelope["lockfile_libc"],
        serde_json::json!({ "recovered": 1, "unconfirmed": 0 }),
        "{envelope:#}"
    );
}

async fn fetch_json(project: &TempProject, mock: &MockRegistry) -> serde_json::Value {
    let fetch = lpm_with_registry(project, &mock.url())
        .args(["--json", "fetch"])
        .output()
        .expect("failed to run lpm fetch");
    assert!(
        fetch.status.success(),
        "lpm fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fetch.stdout),
        String::from_utf8_lossy(&fetch.stderr)
    );
    serde_json::from_slice(&fetch.stdout).expect("lpm fetch --json emits JSON")
}

fn fetched_status<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    &report["packages"]
        .as_array()
        .expect("packages are listed")
        .iter()
        .find(|package| package["name"] == name)
        .unwrap_or_else(|| panic!("{name} is listed: {report:#}"))["status"]
}

fn offline_frozen_install(project: &TempProject) -> std::process::Output {
    lpm_with_registry(project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run offline frozen install")
}

#[tokio::test]
async fn fetch_public_registry_tarball_never_sends_the_lpm_bearer() {
    let mock = MockRegistry::start().await;
    let name = "public-fetch-package";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let tarball_path = format!("/{name}/-/{name}-{version}.tgz");
    let tarball_url = format!("https://registry.npmjs.org{tarball_path}");
    Mock::given(method("GET"))
        .and(path(&tarball_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = project_with_single_fetch_artifact(
        name,
        version,
        "registry+https://registry.npmjs.org".to_string(),
        compute_integrity(&tarball),
        Some(tarball_url),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--token", "lpm-session-secret", "fetch"])
        .output()
        .expect("fetch public registry tarball");
    assert!(
        output.status.success(),
        "public fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = mock.server().received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        1,
        "canonical public registry tarball hint must skip metadata lookup"
    );
    let tarball_request = requests
        .iter()
        .find(|request| request.url.path() == tarball_path)
        .expect("fetch must request the tarball");
    assert!(
        tarball_request.headers.get("Authorization").is_none(),
        "a public registry tarball request disclosed the LPM bearer"
    );
}

#[tokio::test]
async fn fetch_remote_tarball_ignores_lpm_and_matching_npmrc_bearers() {
    let server = MockServer::start().await;
    let name = "remote-fetch-package";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let tarball_path = "/remote-fetch-package-1.0.0.tgz";
    Mock::given(method("GET"))
        .and(path(tarball_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let server_uri = server.uri();
    let tarball_url = format!("{server_uri}{tarball_path}");
    let project = project_with_single_fetch_artifact(
        name,
        version,
        format!("tarball+{tarball_url}"),
        compute_integrity(&tarball),
        None,
    );
    let host = server_uri.trim_start_matches("http://");
    project.write_private_file(
        ".npmrc",
        &format!("//{host}/:_authToken=remote-origin-secret\n"),
    );

    let output = lpm(&project)
        .args(["--token", "lpm-session-secret", "fetch"])
        .output()
        .expect("fetch remote tarball");
    assert!(
        output.status.success(),
        "remote fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].headers.get("Authorization").is_none(),
        "a remote tarball request disclosed an Authorization header"
    );
}

#[tokio::test]
async fn fetch_lpm_registry_tarball_keeps_the_lpm_bearer() {
    let mock = MockRegistry::start().await;
    let name = "@lpm.dev/owner.private-fetch-package";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let tarball_path =
        "/api/registry/@lpm.dev/owner.private-fetch-package/-/private-fetch-package-1.0.0.tgz";
    let tarball_url = format!("{}{tarball_path}", mock.url());
    Mock::given(method("GET"))
        .and(path(tarball_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = project_with_single_fetch_artifact(
        name,
        version,
        format!("registry+{}", mock.url()),
        compute_integrity(&tarball),
        Some(tarball_url),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--token", "lpm-session-secret", "fetch"])
        .output()
        .expect("fetch private LPM registry tarball");
    assert!(
        output.status.success(),
        "private LPM fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = mock.server().received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .headers
            .get("Authorization")
            .is_some_and(|value| value.as_bytes() == b"Bearer lpm-session-secret"),
        "a private LPM tarball request did not carry the LPM bearer"
    );
}

#[tokio::test]
async fn fetch_custom_registry_tarball_uses_its_npmrc_bearer() {
    let server = MockServer::start().await;
    let name = "custom-fetch-package";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let tarball_path = "/custom-fetch-package/-/custom-fetch-package-1.0.0.tgz";
    Mock::given(method("GET"))
        .and(path(tarball_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let tarball_url = format!("{}{tarball_path}", server.uri());
    let project = project_with_single_fetch_artifact(
        name,
        version,
        format!("registry+{}", server.uri()),
        compute_integrity(&tarball),
        Some(tarball_url),
    );
    let host = server.uri().trim_start_matches("http://").to_string();
    project.write_private_file(
        ".npmrc",
        &format!(
            "registry={}/\n//{host}/:_authToken=custom-registry-secret\n",
            server.uri()
        ),
    );

    let output = lpm(&project)
        .args(["--token", "lpm-session-secret", "fetch"])
        .output()
        .expect("fetch custom registry tarball");
    assert!(
        output.status.success(),
        "custom fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .headers
            .get("Authorization")
            .is_some_and(|value| value.as_bytes() == b"Bearer custom-registry-secret")
    );
}

#[tokio::test]
async fn fetch_materializes_commit_pinned_github_source_with_security_analysis() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let archive = make_tarball_with_files(
        "wa-sqlite",
        "1.0.9",
        &[("index.js", b"module.exports = 'fetch-ok';\n")],
    );
    let integrity = compute_integrity(&archive);
    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
        .expect(1)
        .mount(&github)
        .await;

    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(lpm_common::PackageInstanceId::derive(
            "wa-sqlite",
            "1.0.9",
            &format!("git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}"),
            "fixture/fetch-github",
        )),
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "wa-sqlite".to_string(),
        version: "1.0.9".to_string(),
        source: Some(format!(
            "git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}"
        )),
        integrity: Some(integrity.clone()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("wa-sqlite", "wa-sqlite", "1.0.9")]);
    let project = TempProject::empty(r#"{"name":"fetch-github-fixture","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).expect("remove package manifest");
    project.write_file(
        "lpm.lock",
        &lockfile
            .to_toml()
            .expect("serialize GitHub lockfile fixture"),
    );

    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["fetch"])
        .output()
        .expect("run lpm fetch for GitHub source");

    assert!(
        output.status.success(),
        "GitHub fetch must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let object_dir = lpm_store::v2::StoreV2Paths::at(project.store_dir().join("v2"))
        .object_dir(&integrity)
        .expect("GitHub archive integrity should address the v2 object");
    assert!(object_dir.join("package.json").is_file());
    assert!(object_dir.join(".lpm-security.json").is_file());
}

#[tokio::test]
async fn fetch_rejects_github_archive_that_does_not_match_lockfile_integrity() {
    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    let archive = make_tarball("wa-sqlite", "1.0.9");
    let archive_integrity = compute_integrity(&archive);
    let github = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
        .expect(1)
        .mount(&github)
        .await;

    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(lpm_common::PackageInstanceId::derive(
            "wa-sqlite",
            "1.0.9",
            &format!("git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}"),
            "fixture/fetch-github-mismatch",
        )),
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "wa-sqlite".to_string(),
        version: "1.0.9".to_string(),
        source: Some(format!(
            "git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}"
        )),
        integrity: Some(compute_integrity(b"different archive bytes")),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("wa-sqlite", "wa-sqlite", "1.0.9")]);
    let project = TempProject::empty(r#"{"name":"fetch-github-mismatch","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).expect("remove package manifest");
    project.write_file(
        "lpm.lock",
        &lockfile
            .to_toml()
            .expect("serialize mismatched GitHub lockfile fixture"),
    );

    let output = lpm(&project)
        .env("LPM_GITHUB_CODELOAD_BASE_URL", github.uri())
        .args(["fetch"])
        .output()
        .expect("run lpm fetch with mismatched GitHub integrity");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .to_ascii_lowercase()
            .contains("integrity"),
        "GitHub integrity rejection must identify the mismatch; stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let object_dir = lpm_store::v2::StoreV2Paths::at(project.store_dir().join("v2"))
        .object_dir(&archive_integrity)
        .expect("actual GitHub archive integrity should address a potential v2 object");
    assert!(!object_dir.exists());
}

#[tokio::test]
async fn fetch_uses_store_cache_without_downloading_again() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let first = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run first lpm fetch");
    assert!(
        first.status.success(),
        "first fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let after_first = tarball_request_count(&mock, "ms", "2.1.3").await;

    let second = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run cached lpm fetch");
    assert!(
        second.status.success(),
        "cached fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    let after_second = tarball_request_count(&mock, "ms", "2.1.3").await;

    assert_eq!(
        after_second, after_first,
        "cached lpm fetch must not issue another tarball request"
    );
}

#[tokio::test]
async fn fetch_sha256_lockfile_warms_reusable_offline_store() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile should parse");
    let tarball = make_tarball("ms", "2.1.3");
    let sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tarball).to_string();
    lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "ms" && package.version == "2.1.3")
        .expect("seed lockfile should contain ms@2.1.3")
        .integrity = Some(sha256);
    lockfile
        .write_to_file(&lockfile_path)
        .expect("rewrite lockfile with SHA-256 integrity");
    let _ = std::fs::remove_file(lockfile_path.with_extension("lockb"));
    let requests_before_fetch = tarball_request_count(&mock, "ms", "2.1.3").await;

    for attempt in ["first", "second"] {
        let output = lpm_with_registry(&project, &mock.url())
            .args(["fetch"])
            .output()
            .expect("run lpm fetch");
        assert!(
            output.status.success(),
            "{attempt} SHA-256 fetch failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        tarball_request_count(&mock, "ms", "2.1.3").await,
        requests_before_fetch + 1,
        "the second SHA-256 fetch must reuse the warmed object"
    );

    project.write_file("package.json", PACKAGE_JSON);
    let offline = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run offline frozen install");
    assert!(
        offline.status.success(),
        "offline frozen install must consume the SHA-256 fetch cache:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline.stdout),
        String::from_utf8_lossy(&offline.stderr)
    );
}

#[tokio::test]
async fn fetch_firewall_enforce_blocks_public_npm_lockfile_package_before_tarball_fetch() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);
    rewrite_lockfile_registry_sources_to_public_npm(&project);
    write_npm_firewall_global_config(&project, "enforce");
    mock.with_npm_firewall_block("ms", "2.1.3").await;
    let tarball_requests_before = mock.tarball_request_count("ms", "2.1.3").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch with firewall enforce");

    assert!(
        !output.status.success(),
        "firewall enforce must block fetch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Fetching 1 package(s) from lpm.lock - 🔥 LPM Firewall active"),
        "firewall-active fetch must show the badge; got:\n{combined}"
    );
    assert!(
        combined.contains("blocked by LPM Firewall"),
        "error must name the firewall block; got:\n{combined}"
    );
    assert_eq!(
        mock.tarball_request_count("ms", "2.1.3").await,
        tarball_requests_before,
        "firewall block must happen before fetch downloads tarballs"
    );
    assert!(
        !package_object_dir(&project, "ms", "2.1.3").exists(),
        "blocked fetch must not populate the package store"
    );
}

#[tokio::test]
async fn fetch_firewall_enforce_blocks_legacy_public_npm_tarball_before_download() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);
    rewrite_lockfile_registry_source_to_legacy_public_npm_tarball(&project);
    write_npm_firewall_global_config(&project, "enforce");
    mock.with_npm_firewall_block("ms", "2.1.3").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch with legacy public npm tarball");

    assert!(
        !output.status.success(),
        "firewall enforce must block legacy fetch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by LPM Firewall"),
        "error must name the firewall block; got:\n{combined}"
    );
    assert!(
        !package_object_dir(&project, "ms", "2.1.3").exists(),
        "blocked legacy fetch must not populate the package store"
    );
}

#[tokio::test]
async fn fetch_firewall_enforce_blocks_canonical_public_npm_tarball_before_download() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);
    rewrite_lockfile_registry_source_to_canonical_public_npm_tarball(&project);
    write_npm_firewall_global_config(&project, "enforce");
    mock.with_npm_firewall_block("ms", "2.1.3").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch with canonical public npm tarball");

    assert!(
        !output.status.success(),
        "firewall enforce must block canonical npm tarball fetch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by LPM Firewall"),
        "error must name the firewall block; got:\n{combined}"
    );
    assert!(
        !package_object_dir(&project, "ms", "2.1.3").exists(),
        "blocked canonical npm tarball fetch must not populate the package store"
    );
}

#[tokio::test]
async fn fetch_hard_errors_when_locked_integrity_is_missing() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let lockfile_path = project.path().join("lpm.lock");
    let mut parsed =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile parses");
    parsed.packages[0].integrity = None;
    parsed
        .write_to_file(&lockfile_path)
        .expect("write lockfile without integrity");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(
        !output.status.success(),
        "fetch must reject remote packages without integrity"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("missing integrity"),
        "error must name missing integrity, got:\n{stderr}"
    );
    assert!(
        !package_object_dir(&project, "ms", "2.1.3").exists(),
        "failed fetch must not populate the store"
    );
}

#[tokio::test]
async fn fetch_rejects_integrity_mismatch_before_storing_bytes() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let lockfile_path = project.path().join("lpm.lock");
    let mut parsed =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile parses");
    parsed.packages[0].integrity = Some(compute_integrity(b"different bytes"));
    parsed
        .write_to_file(&lockfile_path)
        .expect("write lockfile with mismatched integrity");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(
        !output.status.success(),
        "fetch must reject integrity mismatches"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("integrity mismatch"),
        "error must name the integrity mismatch, got:\n{stderr}"
    );
    assert!(
        !package_object_dir(&project, "ms", "2.1.3").exists(),
        "integrity mismatch must not populate the store"
    );
}

#[tokio::test]
async fn fetch_platform_option_skips_incompatible_lockfile_entries() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let native_tarball = make_tarball("native-musl", "1.0.0");
    let lockfile_path = project.path().join("lpm.lock");
    let mut parsed =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile parses");
    let mut native = parsed.packages[0].clone();
    native.name = "native-musl".to_string();
    native.version = "1.0.0".to_string();
    native.instance_id = Some(lpm_common::PackageInstanceId::derive(
        &native.name,
        &native.version,
        native.source.as_deref().expect("registry source"),
        "fixture/native-musl",
    ));
    native.integrity = Some(compute_integrity(&native_tarball));
    native.tarball = Some(mock.tarball_url("native-musl", "1.0.0"));
    native.os = vec!["linux".to_string()];
    native.cpu = vec!["x64".to_string()];
    native.libc = vec!["musl".to_string()];
    parsed.add_package(native);
    for package in &mut parsed.packages {
        package.instance_id = None;
        package.dependency_targets.clear();
        package.peer_targets.clear();
    }
    for root in parsed.root_resolutions.values_mut() {
        root.instance_id = None;
    }
    parsed.metadata.lockfile_version = 12;
    parsed
        .write_to_file(&lockfile_path)
        .expect("write lockfile with platform package");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch", "--platform", "darwin/arm64", "--json"])
        .output()
        .expect("failed to run lpm fetch --platform");

    assert!(
        output.status.success(),
        "platform fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fetch JSON parses");
    assert_eq!(json["counts"]["fetched"], serde_json::json!(1));
    assert_eq!(json["counts"]["skipped"], serde_json::json!(1));
    assert!(
        !package_object_dir(&project, "native-musl", "1.0.0").exists(),
        "incompatible platform package must not be fetched"
    );
}

#[tokio::test]
async fn fetch_json_envelope_reports_lockfile_counts() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let project = project_with_lockfile(&lockfile);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch", "--platform", "linux/x64/glibc", "--json"])
        .output()
        .expect("failed to run lpm fetch --json");
    assert!(
        output.status.success(),
        "fetch --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fetch --json must be valid JSON");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["counts"]["fetched"], serde_json::json!(1));
    assert_eq!(envelope["packages"][0]["name"], serde_json::json!("ms"));

    insta::with_settings!({
        filters => vec![
            (r#""elapsed_ms": \d+"#, r#""elapsed_ms": "[ELAPSED]""#),
        ],
    }, {
        insta::assert_json_snapshot!("fetch_json_envelope_reports_lockfile_counts", envelope);
    });
}

#[tokio::test]
async fn fetch_downloads_shared_contextual_artifact_once_and_reports_each_instance() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("shared-artifact", "1.0.0");
    mock.with_package("shared-artifact", "1.0.0", &tarball)
        .await;
    let integrity = compute_integrity(&tarball);
    let source = format!("registry+{}", mock.url());
    let tarball_url = mock.tarball_url("shared-artifact", "1.0.0");
    let first_id = lpm_common::PackageInstanceId::derive(
        "shared-artifact",
        "1.0.0",
        &source,
        "root/first/shared-artifact",
    );
    let second_id = lpm_common::PackageInstanceId::derive(
        "shared-artifact",
        "1.0.0",
        &source,
        "root/second/shared-artifact",
    );
    let mut lockfile = lpm_lockfile::Lockfile::new();
    for instance_id in [first_id, second_id] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "shared-artifact".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.clone()),
            integrity: Some(integrity.clone()),
            tarball: Some(tarball_url.clone()),
            ..Default::default()
        });
    }
    for (local_name, instance_id) in [("first", first_id), ("second", second_id)] {
        lockfile.root_resolutions.insert(
            local_name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "shared-artifact".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.clone()),
            },
        );
    }
    let project = TempProject::empty(r#"{"name":"fetch-shared","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).expect("remove package manifest");
    project.write_file(
        "lpm.lock",
        &lockfile.to_toml().expect("serialize exact lockfile"),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch", "--json"])
        .output()
        .expect("run lpm fetch");

    assert!(
        output.status.success(),
        "fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        mock.tarball_request_count("shared-artifact", "1.0.0").await,
        1,
        "contextual rows for one artifact must share one download"
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fetch JSON parses");
    assert_eq!(envelope["counts"]["total"], serde_json::json!(2));
    assert_eq!(envelope["counts"]["fetched"], serde_json::json!(2));
    assert_eq!(
        envelope["packages"].as_array().map(Vec::len),
        Some(2),
        "reporting remains per lockfile instance"
    );
    let warm = lpm_with_registry(&project, &mock.url())
        .args(["fetch", "--json"])
        .output()
        .unwrap();
    assert!(
        warm.status.success(),
        "{}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
    assert_eq!(envelope["counts"]["cached"], 2);
    assert_eq!(envelope["counts"]["fetched"], 0);
    assert_eq!(
        mock.tarball_request_count("shared-artifact", "1.0.0").await,
        1
    );
}

#[tokio::test]
async fn fetch_firewall_monitor_continues_after_oidc_exchange_failure_but_enforce_stops() {
    for status in [401, 503] {
        for mode in ["monitor", "enforce"] {
            let mock = MockRegistry::start().await;
            mount_ms(&mock).await;
            let lockfile = seed_lockfile(&mock).await;
            let project = project_with_lockfile(&lockfile);
            rewrite_lockfile_registry_sources_to_public_npm(&project);
            write_npm_firewall_global_config(&project, mode);
            Mock::given(method("POST"))
                .and(path("/api/registry/-/token/oidc"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_json(serde_json::json!({
                        "error": "OIDC exchange unavailable"
                    })),
                )
                .expect(1)
                .mount(mock.server())
                .await;
            let before = mock.tarball_request_count("ms", "2.1.3").await;
            let output = lpm_with_registry(&project, &mock.url())
                .env("LPM_OIDC_TOKEN", "unusable-ci-assertion")
                .arg("fetch")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                mode == "monitor",
                "{mode}/{status}: {stderr}"
            );
            assert_eq!(
                package_object_dir(&project, "ms", "2.1.3").is_dir(),
                mode == "monitor"
            );
            if mode == "enforce" {
                assert_eq!(mock.tarball_request_count("ms", "2.1.3").await, before);
            }
            assert!(stderr.contains("OIDC"), "{stderr}");
        }
    }
}

const SIGNED_QUERY: &str = "sig=dummy-signature&expires=600";

#[tokio::test]
async fn fetch_looks_up_a_package_whose_lockfile_keeps_no_tarball_url() {
    let mock = MockRegistry::start().await;
    mock.with_package_at_a_url_with_query(
        "ms",
        "2.1.3",
        &make_tarball("ms", "2.1.3"),
        SIGNED_QUERY,
    )
    .await;
    let lockfile = seed_lockfile(&mock).await;
    assert!(!lockfile.contains("tarball ="), "{lockfile}");
    let project = project_with_lockfile(&lockfile);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        package_object_dir(&project, "ms", "2.1.3")
            .join("package.json")
            .is_file()
    );
}

#[tokio::test]
async fn fetch_does_not_download_from_a_locked_url_with_a_query() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let served = mock.tarball_url("ms", "2.1.3");
    assert!(lockfile.contains(&served), "{lockfile}");
    let project =
        project_with_lockfile(&lockfile.replace(&served, &format!("{served}?{SIGNED_QUERY}")));
    let before = tarball_request_count(&mock, "ms", "2.1.3").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let tarball_path = MockRegistry::tarball_path("ms", "2.1.3");
    let queries: Vec<_> = mock
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|request| request.url.path() == tarball_path)
        .skip(before)
        .map(|request| request.url.query().map(str::to_owned))
        .collect();
    assert_eq!(queries, [None]);
}

#[tokio::test]
async fn fetch_platform_skips_unreachable_descendants_of_skipped_packages() {
    let mock = MockRegistry::start().await;
    let root_tb = make_tarball("app-root", "1.0.0");
    let compat_tb = make_tarball("compat-dep", "1.0.0");
    let foreign_tb = make_tarball("foreign-wasm", "1.0.0");
    let orphan_tb = make_tarball("orphan-runtime", "1.0.0");
    let shared_tb = make_tarball("shared-helper", "1.0.0");

    for (name, tb) in [
        ("app-root", &root_tb),
        ("compat-dep", &compat_tb),
        ("foreign-wasm", &foreign_tb),
        ("orphan-runtime", &orphan_tb),
        ("shared-helper", &shared_tb),
    ] {
        mock.with_package(name, "1.0.0", tb).await;
    }

    let source = format!("registry+{}", mock.url());
    let id = |name: &str| lpm_common::PackageInstanceId::derive(name, "1.0.0", &source, name);
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.root_resolutions.insert(
        "app-root".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(id("app-root")),
            package: "app-root".into(),
            version: "1.0.0".into(),
            source: Some(source.clone()),
        },
    );
    lockfile.packages = vec![
        lpm_lockfile::LockedPackage {
            name: "app-root".into(),
            version: "1.0.0".into(),
            instance_id: Some(id("app-root")),
            source: Some(source.clone()),
            tarball: Some(mock.tarball_url("app-root", "1.0.0")),
            integrity: Some(compute_integrity(&root_tb)),
            dependencies: vec!["compat-dep@1.0.0".into(), "foreign-wasm@1.0.0".into()],
            dependency_targets: std::collections::BTreeMap::from([
                ("compat-dep".into(), id("compat-dep")),
                ("foreign-wasm".into(), id("foreign-wasm")),
            ]),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "compat-dep".into(),
            version: "1.0.0".into(),
            instance_id: Some(id("compat-dep")),
            source: Some(source.clone()),
            tarball: Some(mock.tarball_url("compat-dep", "1.0.0")),
            integrity: Some(compute_integrity(&compat_tb)),
            dependencies: vec!["shared-helper@1.0.0".into()],
            dependency_targets: std::collections::BTreeMap::from([(
                "shared-helper".into(),
                id("shared-helper"),
            )]),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "foreign-wasm".into(),
            version: "1.0.0".into(),
            instance_id: Some(id("foreign-wasm")),
            source: Some(source.clone()),
            tarball: Some(mock.tarball_url("foreign-wasm", "1.0.0")),
            integrity: Some(compute_integrity(&foreign_tb)),
            optional: true,
            os: vec!["win32".into()],
            cpu: vec!["x64".into()],
            dependencies: vec!["orphan-runtime@1.0.0".into(), "shared-helper@1.0.0".into()],
            dependency_targets: std::collections::BTreeMap::from([
                ("orphan-runtime".into(), id("orphan-runtime")),
                ("shared-helper".into(), id("shared-helper")),
            ]),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "orphan-runtime".into(),
            version: "1.0.0".into(),
            instance_id: Some(id("orphan-runtime")),
            source: Some(source.clone()),
            tarball: Some(mock.tarball_url("orphan-runtime", "1.0.0")),
            integrity: Some(compute_integrity(&orphan_tb)),
            optional: true,
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            name: "shared-helper".into(),
            version: "1.0.0".into(),
            instance_id: Some(id("shared-helper")),
            source: Some(source.clone()),
            tarball: Some(mock.tarball_url("shared-helper", "1.0.0")),
            integrity: Some(compute_integrity(&shared_tb)),
            ..Default::default()
        },
    ];

    let project = project_with_lockfile(&lockfile.to_toml().expect("serialize lockfile"));
    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch", "--platform", "linux/x64", "--json"])
        .output()
        .expect("run lpm fetch --platform linux/x64");
    assert!(
        output.status.success(),
        "fetch failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(mock.tarball_request_count("app-root", "1.0.0").await, 1);
    assert_eq!(mock.tarball_request_count("compat-dep", "1.0.0").await, 1);
    assert_eq!(
        mock.tarball_request_count("shared-helper", "1.0.0").await,
        1
    );
    assert_eq!(
        mock.tarball_request_count("foreign-wasm", "1.0.0").await,
        0,
        "win32-only optional package must not be fetched for linux-x64"
    );
    assert_eq!(
        mock.tarball_request_count("orphan-runtime", "1.0.0").await,
        0,
        "descendant reachable only through a skipped optional package must not be fetched"
    );
}

#[tokio::test]
async fn fetch_refuses_mismatched_lockfile_tarball_hint_before_authenticated_request() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let served = mock.tarball_url("ms", "2.1.3");
    let tampered_path = "/api/admin/steal-token/-/ms-2.1.3.tgz";
    let tampered = format!("{}{tampered_path}", mock.url());
    assert!(lockfile.contains(&served), "{lockfile}");

    Mock::given(method("GET"))
        .and(path(tampered_path))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(mock.server())
        .await;

    let project = project_with_lockfile(&lockfile.replace(&served, &tampered));
    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "lpm fetch must refuse a lockfile tarball hint that disagrees with registry metadata:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("refusing lockfile hint") && stderr.contains("lpm.lock"),
        "mismatch error should name the refused hint and lpm.lock remedy, got:\n{stderr}"
    );
    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        !requests.iter().any(|req| req.url.path() == tampered_path),
        "tampered lockfile hint must receive zero HTTP requests; got: {:?}",
        requests.iter().map(|r| r.url.path()).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn fetch_resolves_from_the_routed_registry_when_the_locked_hint_names_an_unconfigured_origin()
{
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let lockfile = seed_lockfile(&mock).await;
    let served = mock.tarball_url("ms", "2.1.3");
    let old_origin_hint = "https://old-registry.example/ms/-/ms-2.1.3.tgz";
    assert!(lockfile.contains(&served), "{lockfile}");

    let project = project_with_lockfile(&lockfile.replace(&served, old_origin_hint));
    let output = lpm_with_registry(&project, &mock.url())
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch after registry migration");
    assert!(
        output.status.success(),
        "lpm fetch should drop unconfigured-origin hints and resolve cleanly from metadata like install:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn fetch_never_uses_tarball_url_to_select_an_unrelated_registry_credential() {
    let server = MockServer::start().await;
    let name = "@low/pkg";
    let version = "1.0.0";
    let tarball = make_tarball(name, version);
    let integrity = compute_integrity(&tarball);
    let capture_url = format!("{}/high/capture/-/pkg-{version}.tgz", server.uri());

    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"^/low/@low(%2[Ff]|/)pkg$"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer LOW_SECRET",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": name,
            "dist-tags": { "latest": version },
            "versions": {
                version: {
                    "name": name,
                    "version": version,
                    "dist": {
                        "tarball": capture_url,
                        "integrity": integrity,
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/high/capture/-/pkg-{version}.tgz")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let authority = server
        .uri()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string();
    let project = project_with_single_fetch_artifact(
        name,
        version,
        format!("registry+{}/low", server.uri()),
        integrity,
        None,
    );
    project.write_file(
        ".npmrc",
        &format!(
            "@low:registry={}/low/\n//{authority}/low/:_authToken=LOW_SECRET\n//{authority}/high/:_authToken=HIGH_SECRET\n",
            server.uri()
        ),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            project.path().join(".npmrc"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod 0600 .npmrc");
    }

    let output = lpm(&project)
        .args(["fetch"])
        .output()
        .expect("failed to run lpm fetch");
    assert!(
        output.status.success(),
        "lpm fetch should complete anonymously when metadata points outside the package route:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = server.received_requests().await.expect("received requests");
    let capture = requests
        .iter()
        .find(|req| req.url.path() == format!("/high/capture/-/pkg-{version}.tgz"))
        .expect("tarball request must hit /high/capture/");
    assert!(
        capture.headers.get("authorization").is_none(),
        "tarball request outside /low/ must never attach HIGH_SECRET or LOW_SECRET, got: {:?}",
        capture.headers.get("authorization")
    );
    server.verify().await;
}
