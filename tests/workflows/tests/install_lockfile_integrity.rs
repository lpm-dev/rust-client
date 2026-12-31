//! Workflow coverage for what an install writes back to the lockfile it
//! replays: a package's integrity and the URL that serves it.

#[allow(unused_imports)]
use crate::support;

use lpm_common::integrity::{HashAlgorithm, Integrity};
use support::mock_registry::{
    MockRegistry, RegistrySigningFixture, compute_integrity, make_tarball,
};
use support::{TempProject, lpm_with_registry};

const INSTALL: [&str; 3] = ["install", "--no-skills", "--no-security-summary"];

fn single_project() -> TempProject {
    TempProject::empty(r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"1.0.0"}}"#)
}

fn workspace() -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","private":true,"dependencies":{"pinned":"1.0.0"}}"#,
    );
    project
}

/// Installs `project`, then leaves it as a checkout whose lockfile pins
/// `pinned@1.0.0` by `pin_of` its archive alone, as one migrated from an
/// old `package-lock.json` pins by SHA-1: nothing installed, nothing in
/// the store. Returns the archive's sha512.
async fn pinned_by(
    project: &TempProject,
    registry: &MockRegistry,
    pin_of: impl FnOnce(&[u8]) -> String,
) -> String {
    let tarball = make_tarball("pinned", "1.0.0");
    registry.with_package("pinned", "1.0.0", &tarball).await;
    lpm_with_registry(project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let sha512 = compute_integrity(&tarball);
    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&sha512), "{lockfile}");
    let pin = pin_of(&tarball);
    if project.file_exists("packages/app/package.json") {
        pin_workspace_packages(project, &pin);
    } else {
        project.write_file("lpm.lock", &lockfile.replace(&sha512, &pin));
    }
    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains(&pin) && !lockfile.contains(&sha512),
        "{lockfile}"
    );
    forget_install(project);
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    sha512
}

/// A workspace lockfile names each package by a digest of its row, so the
/// row is replaced through the lockfile's own writer.
fn pin_workspace_packages(project: &TempProject, pin: &str) {
    let path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&path).unwrap();
    let mut app = lockfile.project_importer("packages/app").unwrap();
    for package in &mut app.packages {
        package.integrity = Some(pin.to_owned());
    }
    lockfile.replace_importer("packages/app", app).unwrap();
    lockfile.write_all(&path).unwrap();
}

fn sha1_of(bytes: &[u8]) -> String {
    Integrity::from_bytes(HashAlgorithm::Sha1, bytes).to_string()
}

fn forget_install(project: &TempProject) {
    for path in [
        "node_modules",
        ".lpm",
        "packages/app/node_modules",
        "packages/app/.lpm",
    ] {
        match std::fs::remove_dir_all(project.path().join(path)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => panic!("{error}"),
            _ => {}
        }
    }
}

/// An install that replays a SHA-1 pin and downloads the package writes the
/// sha512 of those bytes to the lockfile, so the install after it finds the
/// package in the store.
async fn replay_records_the_sha512(project: TempProject, installed: &str, env: &[(&str, &str)]) {
    let registry = MockRegistry::start().await;
    let sha512 = pinned_by(&project, &registry, sha1_of).await;
    let fetched_before = registry.tarball_request_count("pinned", "1.0.0").await;

    lpm_with_registry(&project, &registry.url())
        .envs(env.iter().copied())
        .args(INSTALL)
        .assert()
        .success();

    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched_before + 1
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&sha512), "{lockfile}");
    assert!(!lockfile.contains("sha1-"), "{lockfile}");

    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .envs(env.iter().copied())
        .args(INSTALL)
        .assert()
        .success();

    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched_before + 1,
        "the next install finds the package in the store"
    );
    assert!(project.file_exists(installed));
}

#[tokio::test]
async fn a_replayed_lockfile_keeps_the_sha512_of_the_bytes_it_fetched() {
    replay_records_the_sha512(single_project(), "node_modules/pinned/package.json", &[]).await;
}

#[tokio::test]
async fn a_replayed_lockfile_keeps_the_sha512_of_a_file_backed_fetch() {
    replay_records_the_sha512(
        single_project(),
        "node_modules/pinned/package.json",
        &[("LPM_STREAM_FETCH", "0")],
    )
    .await;
}

#[tokio::test]
async fn a_replayed_workspace_lockfile_keeps_the_sha512_of_the_bytes_it_fetched() {
    replay_records_the_sha512(
        workspace(),
        "packages/app/node_modules/pinned/package.json",
        &[],
    )
    .await;
}

#[tokio::test]
async fn a_frozen_lockfile_keeps_the_integrity_it_was_written_with() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    pinned_by(&project, &registry, sha1_of).await;
    let pinned = project.read_file("lpm.lock");

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .arg("--frozen-lockfile")
        .assert()
        .success();

    assert_eq!(project.read_file("lpm.lock"), pinned);
    assert!(project.file_exists("node_modules/pinned/package.json"));
}

/// A lockfile that can't be rewritten keeps its SHA-1 pin, and the store
/// keeps the package under the sha512 of its bytes. The store remembers
/// which bytes a fetch checked against the pin, so only the first install
/// downloads them.
async fn a_pin_that_stays_is_downloaded_once(project: TempProject, installed: &str) {
    let registry = MockRegistry::start().await;
    pinned_by(&project, &registry, sha1_of).await;
    let pinned = project.read_file("lpm.lock");
    let fetched_before = registry.tarball_request_count("pinned", "1.0.0").await;
    let frozen_install = || {
        let mut install = lpm_with_registry(&project, &registry.url());
        install.args(INSTALL).arg("--frozen-lockfile");
        install
    };

    frozen_install().assert().success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched_before + 1
    );

    forget_install(&project);
    frozen_install().assert().success();

    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched_before + 1,
        "the store names the package its pin was checked against"
    );
    assert_eq!(project.read_file("lpm.lock"), pinned);
    assert!(project.file_exists(installed));

    forget_install(&project);
    frozen_install().arg("--offline").assert().success();
    assert!(project.file_exists(installed));

    // A lockfile that could take the sha512 keeps its pin too: only a
    // download of the install itself changes it.
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched_before + 1
    );
    assert_eq!(project.read_file("lpm.lock"), pinned);
    assert!(project.file_exists(installed));
}

/// A registry that publishes only a SHA-1 signs over it. The lockfile row
/// keeps that integrity beside the signature, which a replay then
/// verifies, and the store finds the package by its record.
#[tokio::test]
async fn a_signed_package_published_by_a_weaker_hash_keeps_it_and_is_downloaded_once() {
    let registry = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new();
    registry.with_registry_signing_keys(&signer).await;
    let tarball = make_tarball("pinned", "1.0.0");
    let published = sha1_of(&tarball);
    let mut metadata = registry.package_metadata("pinned", "1.0.0", &tarball);
    metadata["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(published);
    metadata["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("pinned", "1.0.0", &published)]);
    registry
        .with_package_metadata("pinned", "1.0.0", &tarball, metadata.clone())
        .await;
    registry.with_batch_metadata(vec![metadata]).await;
    let project = single_project();
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains(&published), "{lockfile}");
    assert!(
        !lockfile.contains(&compute_integrity(&tarball)),
        "{lockfile}"
    );
    let fetched = registry.tarball_request_count("pinned", "1.0.0").await;

    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .arg("--frozen-lockfile")
        .assert()
        .success();

    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched
    );
    assert!(project.file_exists("node_modules/pinned/package.json"));
}

/// What the store remembers is the pin a fetch checked. A lockfile that
/// pins the same package by another integrity is checked against the
/// registry's bytes like any other.
#[tokio::test]
async fn the_store_answers_only_for_the_pin_a_fetch_checked() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    pinned_by(&project, &registry, sha1_of).await;
    let checked = sha1_of(&make_tarball("pinned", "1.0.0"));
    let frozen_install = || {
        let mut install = lpm_with_registry(&project, &registry.url());
        install.args(INSTALL).arg("--frozen-lockfile");
        install
    };
    frozen_install().assert().success();
    let fetched = registry.tarball_request_count("pinned", "1.0.0").await;

    forget_install(&project);
    let another = sha1_of(b"another archive");
    project.write_file(
        "lpm.lock",
        &project.read_file("lpm.lock").replace(&checked, &another),
    );
    frozen_install().assert().failure();

    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched + 1
    );
    assert!(!project.file_exists("node_modules/pinned/package.json"));
}

#[tokio::test]
async fn a_frozen_lockfile_pinned_by_a_weaker_hash_downloads_its_package_once() {
    a_pin_that_stays_is_downloaded_once(single_project(), "node_modules/pinned/package.json").await;
}

#[tokio::test]
async fn a_frozen_workspace_lockfile_pinned_by_a_weaker_hash_downloads_its_package_once() {
    a_pin_that_stays_is_downloaded_once(
        workspace(),
        "packages/app/node_modules/pinned/package.json",
    )
    .await;
}

#[tokio::test]
async fn a_pin_the_fetched_bytes_do_not_match_fails_the_install_and_stays() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    pinned_by(&project, &registry, |_| sha1_of(b"another archive")).await;
    let pinned = project.read_file("lpm.lock");

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .failure();

    assert_eq!(project.read_file("lpm.lock"), pinned);
    assert!(!project.file_exists("node_modules/pinned/package.json"));
}

const REFRESHED_URL_NOTICE: &str = "stale tarball URL";

/// Installs the single project, then leaves it as a fresh checkout: the
/// lockfile, nothing installed, nothing in the store.
async fn fresh_checkout(registry: &MockRegistry) -> TempProject {
    let project = single_project();
    registry
        .with_package("pinned", "1.0.0", &make_tarball("pinned", "1.0.0"))
        .await;
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    forget_install(&project);
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    project
}

fn output_of(install: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    )
}

#[tokio::test]
async fn a_download_from_the_locked_url_is_not_reported_as_a_refreshed_url() {
    let registry = MockRegistry::start().await;
    let project = fresh_checkout(&registry).await;
    let locked = project.read_file("lpm.lock");

    let install = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let output = output_of(install.get_output());
    assert!(!output.contains(REFRESHED_URL_NOTICE), "{output}");
    assert_eq!(project.read_file("lpm.lock"), locked);
    assert!(project.file_exists("node_modules/pinned/package.json"));
}

#[tokio::test]
async fn a_download_from_a_registry_an_npmrc_names_is_not_reported_as_a_refreshed_url() {
    let registry = MockRegistry::start().await;
    let scoped = MockRegistry::start().await;
    scoped
        .with_package(
            "@acme/pinned",
            "1.0.0",
            &make_tarball("@acme/pinned", "1.0.0"),
        )
        .await;
    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"@acme/pinned":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("@acme:registry={}/\n", scoped.url()));
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    forget_install(&project);
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    let locked = project.read_file("lpm.lock");
    assert!(locked.contains(&scoped.url()), "{locked}");

    let install = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let output = output_of(install.get_output());
    assert!(!output.contains(REFRESHED_URL_NOTICE), "{output}");
    assert_eq!(project.read_file("lpm.lock"), locked);
    assert!(project.file_exists("node_modules/@acme/pinned/package.json"));
}

#[tokio::test]
async fn a_download_from_another_url_than_the_locked_one_is_recorded_and_reported() {
    let registry = MockRegistry::start().await;
    let project = fresh_checkout(&registry).await;
    let locked = project.read_file("lpm.lock");
    let served = registry.tarball_url("pinned", "1.0.0");
    assert!(locked.contains(&served), "{locked}");
    project.write_file(
        "lpm.lock",
        &locked.replace(&served, &format!("{served}.moved")),
    );

    let install = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let output = output_of(install.get_output());
    assert!(output.contains(REFRESHED_URL_NOTICE), "{output}");
    assert_eq!(project.read_file("lpm.lock"), locked);
}

const SIGNED_QUERY: &str = "sig=dummy-signature&expires=600";

#[tokio::test]
async fn a_lockfile_keeps_no_tarball_url_that_carries_a_query() {
    let registry = MockRegistry::start().await;
    registry
        .with_package_at_a_url_with_query(
            "pinned",
            "1.0.0",
            &make_tarball("pinned", "1.0.0"),
            SIGNED_QUERY,
        )
        .await;
    let project = single_project();
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    let locked = project.read_file("lpm.lock");
    assert!(
        !locked.contains("dummy-signature") && !locked.contains("tarball ="),
        "{locked}"
    );
    forget_install(&project);
    std::fs::remove_dir_all(project.store_dir()).unwrap();

    let install = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let output = output_of(install.get_output());
    assert!(!output.contains(REFRESHED_URL_NOTICE), "{output}");
    assert_eq!(project.read_file("lpm.lock"), locked);
    assert!(project.file_exists("node_modules/pinned/package.json"));
}

#[tokio::test]
async fn a_locked_tarball_url_with_a_query_is_not_downloaded_from() {
    let registry = MockRegistry::start().await;
    let project = fresh_checkout(&registry).await;
    let locked = project.read_file("lpm.lock");
    let served = registry.tarball_url("pinned", "1.0.0");
    project.write_file(
        "lpm.lock",
        &locked.replace(&served, &format!("{served}?{SIGNED_QUERY}")),
    );

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let tarball_path = MockRegistry::tarball_path("pinned", "1.0.0");
    let requests = registry.server().received_requests().await.unwrap();
    let tarball_queries: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path() == tarball_path)
        .map(|request| request.url.query().map(str::to_owned))
        .collect();
    assert_eq!(tarball_queries, [None, None]);
    assert_eq!(project.read_file("lpm.lock"), locked);
}

/// Installs `project` and leaves its package in the store with a lockfile
/// that names its tarball by the URL `locked_url` makes of the served one.
async fn stored_with_a_locked_url_query(
    project: &TempProject,
    registry: &MockRegistry,
    locked_url: impl Fn(&str) -> String,
) {
    registry
        .with_package("pinned", "1.0.0", &make_tarball("pinned", "1.0.0"))
        .await;
    lpm_with_registry(project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    forget_install(project);
    let path = project.path().join("lpm.lock");
    let served = registry.tarball_url("pinned", "1.0.0");
    let with_query = locked_url(&served);
    if project.file_exists("packages/app/package.json") {
        let mut lockfile = lpm_lockfile::Lockfile::read_fast(&path).unwrap();
        let mut app = lockfile.project_importer("packages/app").unwrap();
        for package in &mut app.packages {
            assert_eq!(package.tarball.as_deref(), Some(served.as_str()));
            package.tarball = Some(with_query.clone());
        }
        lockfile.replace_importer("packages/app", app).unwrap();
        lockfile.write_all(&path).unwrap();
    } else {
        let locked = project.read_file("lpm.lock");
        assert!(locked.contains(&served), "{locked}");
        project.write_file("lpm.lock", &locked.replace(&served, &with_query));
    }
    assert!(project.read_file("lpm.lock").contains("dummy-signature"));
}

fn with_signed_query(served: &str) -> String {
    format!("{served}?{SIGNED_QUERY}")
}

async fn a_locked_url_query_is_removed(project: TempProject, installed: &str) {
    let registry = MockRegistry::start().await;
    stored_with_a_locked_url_query(&project, &registry, with_signed_query).await;
    let fetched = registry.tarball_request_count("pinned", "1.0.0").await;

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let locked = project.read_file("lpm.lock");
    assert!(!locked.contains("dummy-signature"), "{locked}");
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetched
    );
    assert!(project.file_exists(installed));
}

#[tokio::test]
async fn a_locked_tarball_url_with_a_query_is_removed_when_its_package_is_stored() {
    a_locked_url_query_is_removed(single_project(), "node_modules/pinned/package.json").await;
}

#[tokio::test]
async fn a_locked_workspace_tarball_url_with_a_query_is_removed_when_its_package_is_stored() {
    a_locked_url_query_is_removed(workspace(), "packages/app/node_modules/pinned/package.json")
        .await;
}

#[tokio::test]
async fn a_locked_tarball_url_with_a_query_but_no_registry_shape_is_removed() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    let blob = format!("{}/blobs/pinned-1.0.0?{SIGNED_QUERY}", registry.url());
    stored_with_a_locked_url_query(&project, &registry, |_| blob.clone()).await;

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let locked = project.read_file("lpm.lock");
    assert!(!locked.contains("dummy-signature"), "{locked}");
}

/// Installs `project` with a locked URL that carries a query, through
/// `--frozen-lockfile`, which records the install without rewriting the
/// lockfile.
async fn frozen_install_with_a_locked_url_query(project: &TempProject, registry: &MockRegistry) {
    stored_with_a_locked_url_query(project, registry, with_signed_query).await;
    lpm_with_registry(project, &registry.url())
        .args(INSTALL)
        .arg("--frozen-lockfile")
        .assert()
        .success();
    assert!(project.read_file("lpm.lock").contains("dummy-signature"));
}

fn install_json(
    project: &TempProject,
    registry: &MockRegistry,
    extra: &[&str],
) -> serde_json::Value {
    let output = lpm_with_registry(project, &registry.url())
        .args(INSTALL)
        .arg("--json")
        .args(extra)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", output_of(&output));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn an_install_after_a_frozen_one_removes_the_locked_url_query_it_kept() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    frozen_install_with_a_locked_url_query(&project, &registry).await;

    let report = install_json(&project, &registry, &[]);

    assert_ne!(report["up_to_date"], true, "{report:#}");
    let locked = project.read_file("lpm.lock");
    assert!(!locked.contains("dummy-signature"), "{locked}");
}

#[tokio::test]
async fn a_repeated_frozen_install_is_up_to_date_with_a_locked_url_query() {
    let registry = MockRegistry::start().await;
    let project = single_project();
    frozen_install_with_a_locked_url_query(&project, &registry).await;

    let report = install_json(&project, &registry, &["--frozen-lockfile"]);

    assert_eq!(report["up_to_date"], true, "{report:#}");
}

/// A two-member workspace, installed, whose lockfile then names every
/// member's tarball by a URL with a query.
async fn workspace_with_locked_url_queries(registry: &MockRegistry) -> TempProject {
    registry
        .with_package("pinned", "1.0.0", &make_tarball("pinned", "1.0.0"))
        .await;
    let project = workspace();
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0","private":true,"dependencies":{"pinned":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--recursive",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&path).unwrap();
    for importer in ["packages/app", "packages/lib"] {
        let mut projection = lockfile.project_importer(importer).unwrap();
        for package in &mut projection.packages {
            let served = package.tarball.clone().unwrap();
            package.tarball = Some(format!("{served}?{SIGNED_QUERY}"));
        }
        lockfile.replace_importer(importer, projection).unwrap();
    }
    lockfile.write_all(&path).unwrap();
    assert!(project.read_file("lpm.lock").contains("dummy-signature"));
    project
}

#[tokio::test]
async fn a_frozen_workspace_install_leaves_a_locked_url_with_a_query_as_it_is() {
    let registry = MockRegistry::start().await;
    let project = workspace_with_locked_url_queries(&registry).await;
    let locked = project.read_file("lpm.lock");

    for (folder, args) in [
        (
            project.path().to_path_buf(),
            &["install", "--recursive", "--frozen-lockfile"][..],
        ),
        (
            project.path().join("packages/app"),
            &["install", "--frozen-lockfile"],
        ),
    ] {
        lpm_with_registry(&project, &registry.url())
            .current_dir(folder)
            .args(args)
            .args(["--no-skills", "--no-security-summary"])
            .assert()
            .success();

        assert_eq!(project.read_file("lpm.lock"), locked, "{args:?}");
    }
}

#[tokio::test]
async fn an_install_of_one_workspace_member_removes_every_member_s_locked_url_with_a_query() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("pinned", "1.0.0", &make_tarball("pinned", "1.0.0"))
        .await;
    let project = workspace();
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0","private":true,"dependencies":{"pinned":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--recursive",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&path).unwrap();
    for importer in ["packages/app", "packages/lib"] {
        let mut projection = lockfile.project_importer(importer).unwrap();
        for package in &mut projection.packages {
            let served = package.tarball.clone().unwrap();
            package.tarball = Some(format!("{served}?{SIGNED_QUERY}"));
        }
        lockfile.replace_importer(importer, projection).unwrap();
    }
    lockfile.write_all(&path).unwrap();
    assert!(project.read_file("lpm.lock").contains("dummy-signature"));

    lpm_with_registry(&project, &registry.url())
        .current_dir(project.path().join("packages/app"))
        .args(INSTALL)
        .assert()
        .success();

    let locked = project.read_file("lpm.lock");
    assert!(!locked.contains("dummy-signature"), "{locked}");
}

#[tokio::test]
async fn frozen_replay_from_npmrc_registry_reuses_cached_tarball_urls_without_refetching_metadata()
{
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let registry = MockRegistry::start().await;
    let tarball = make_tarball("custom-mirror-pkg", "1.0.0");
    let integrity = compute_integrity(&tarball);
    let canonical_tarball_path = "/custom-mirror-pkg/-/custom-mirror-pkg-1.0.0.tgz";
    let canonical_tarball_url = format!("{}{canonical_tarball_path}", registry.url());

    Mock::given(method("GET"))
        .and(path("/custom-mirror-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "custom-mirror-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "custom-mirror-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": canonical_tarball_url,
                        "integrity": integrity
                    }
                }
            }
        })))
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path(canonical_tarball_path))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(registry.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"npmrc-replay","version":"1.0.0","dependencies":{"custom-mirror-pkg":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.url()));

    // Use default LPM client (NOT LPM_NPM_REGISTRY_URL pointing at mock) so the custom
    // `.npmrc` registry is the sole route to `registry`.
    support::lpm(&project).args(INSTALL).assert().success();

    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains(&canonical_tarball_url),
        "first install should record custom registry tarball URL: {lockfile}"
    );
    let requests_before_replay = registry.server().received_requests().await.unwrap().len();

    // Clear node_modules, .lpm, store, and metadata cache, then replay with --frozen-lockfile.
    forget_install(&project);
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    let cache_dir = project.home().join(".lpm/cache");
    if cache_dir.exists() {
        std::fs::remove_dir_all(&cache_dir).unwrap();
    }

    support::lpm(&project)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();

    let replay_requests = registry
        .server()
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .skip(requests_before_replay)
        .map(|req| req.url.path().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        replay_requests,
        vec![canonical_tarball_path.to_string()],
        "frozen replay via .npmrc registry must reuse canonical locked tarball URLs without refetching packuments"
    );
}

#[derive(Clone)]
struct SwappableBytes(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl wiremock::Respond for SwappableBytes {
    fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let bytes = self.0.lock().unwrap().clone();
        wiremock::ResponseTemplate::new(200)
            .set_body_bytes(bytes)
            .insert_header("content-type", "application/octet-stream")
    }
}

#[derive(Clone)]
struct SwappableJson(std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>);

impl wiremock::Respond for SwappableJson {
    fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
        match self.0.lock().unwrap().clone() {
            Some(body) => wiremock::ResponseTemplate::new(200).set_body_json(body),
            None => wiremock::ResponseTemplate::new(404),
        }
    }
}

fn sha384_of(bytes: &[u8]) -> String {
    Integrity::from_bytes(HashAlgorithm::Sha384, bytes).to_string()
}

fn evict_all_install_state(project: &TempProject) {
    forget_install(project);
    let store = project.store_dir();
    if store.exists() {
        std::fs::remove_dir_all(&store).unwrap();
    }
    let cache = project.home().join(".lpm/cache");
    if cache.exists() {
        std::fs::remove_dir_all(&cache).unwrap();
    }
}

#[tokio::test]
async fn locked_tarball_url_rejects_tampered_bytes_without_overwriting_lockfile() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let tarball_server = MockServer::start().await;
    let good_tarball = support::mock_registry::make_tarball_with_files(
        "remote-lib",
        "1.0.0",
        &[("payload.txt", b"trusted-bytes")],
    );
    let evil_tarball = support::mock_registry::make_tarball_with_files(
        "remote-lib",
        "1.0.0",
        &[("payload.txt", b"tampered-bytes")],
    );
    let good_sri = compute_integrity(&good_tarball);
    let served = std::sync::Arc::new(std::sync::Mutex::new(good_tarball));

    Mock::given(method("GET"))
        .and(path("/remote-lib-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&served)))
        .mount(&tarball_server)
        .await;

    let tarball_url = format!("{}/remote-lib-1.0.0.tgz", tarball_server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"remote-lib":"{tarball_url}"}}}}"#
    ));

    support::lpm(&project).args(INSTALL).assert().success();
    let original_lockfile = project.read_file("lpm.lock");
    assert!(original_lockfile.contains(&good_sri), "{original_lockfile}");
    assert_eq!(
        project.read_file("node_modules/remote-lib/payload.txt"),
        "trusted-bytes"
    );

    // Swap served bytes at the same URL and clear local state.
    *served.lock().unwrap() = evil_tarball;
    evict_all_install_state(&project);

    let mutable_out = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run mutable install after tarball tamper");
    assert!(
        !mutable_out.status.success(),
        "mutable install must reject tampered bytes for locked tarball URL:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&mutable_out.stdout),
        String::from_utf8_lossy(&mutable_out.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        original_lockfile,
        "failed install must not overwrite locked tarball hash"
    );
    assert!(!project.file_exists("node_modules/remote-lib/payload.txt"));

    let ci_out = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm ci after tarball tamper");
    assert!(
        !ci_out.status.success(),
        "lpm ci must reject tampered bytes for locked tarball URL"
    );
    assert_eq!(project.read_file("lpm.lock"), original_lockfile);
}

#[tokio::test]
async fn tarball_url_dependency_installs_transitive_deps_and_replays_in_ci() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry = MockRegistry::start().await;
    let helper_tarball = support::mock_registry::make_tarball_with_files(
        "helper-dep",
        "1.0.0",
        &[("marker.txt", b"helper-ok")],
    );
    registry
        .with_package("helper-dep", "1.0.0", &helper_tarball)
        .await;

    let tarball_server = MockServer::start().await;
    let tar_pkg = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "tar-with-deps",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "helper-dep": "^1.0.0"
            }
        }),
        &[("marker.txt", b"tar-ok")],
    );
    Mock::given(method("GET"))
        .and(path("/tar-with-deps-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tar_pkg)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&tarball_server)
        .await;

    let tarball_url = format!("{}/tar-with-deps-1.0.0.tgz", tarball_server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"tar-with-deps":"{tarball_url}"}}}}"#
    ));

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    assert!(project.file_exists("node_modules/tar-with-deps/package.json"));
    let helper_installed = |proj: &TempProject| {
        if proj.file_exists("node_modules/helper-dep/package.json")
            || proj.file_exists("node_modules/tar-with-deps/node_modules/helper-dep/package.json")
        {
            return true;
        }
        std::fs::canonicalize(proj.path().join("node_modules/tar-with-deps"))
            .ok()
            .and_then(|real| real.parent().map(|p| p.join("helper-dep/package.json")))
            .is_some_and(|p| p.is_file())
    };
    assert!(
        helper_installed(&project),
        "transitive registry dependency declared inside tarball must be installed"
    );
    let lockfile = project.read_file("lpm.lock");
    assert!(lockfile.contains("helper-dep"), "{lockfile}");

    // Warm `lpm ci`
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(project.file_exists("node_modules/tar-with-deps/package.json"));
    assert!(helper_installed(&project));

    // Cold `lpm ci` (empty store)
    evict_all_install_state(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(project.file_exists("node_modules/tar-with-deps/package.json"));
    assert!(helper_installed(&project));
}

#[tokio::test]
async fn zero_dep_tarball_url_replays_in_ci_warm_and_cold() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let tarball_server = MockServer::start().await;
    let solo_tarball = make_tarball("solo-tar", "1.0.0");
    Mock::given(method("GET"))
        .and(path("/solo-tar-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(solo_tarball)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&tarball_server)
        .await;

    let tarball_url = format!("{}/solo-tar-1.0.0.tgz", tarball_server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"solo-tar":"{tarball_url}"}}}}"#
    ));

    support::lpm(&project).args(INSTALL).assert().success();
    assert!(project.file_exists("node_modules/solo-tar/package.json"));

    forget_install(&project);
    support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(project.file_exists("node_modules/solo-tar/package.json"));

    evict_all_install_state(&project);
    support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(project.file_exists("node_modules/solo-tar/package.json"));
}

#[tokio::test]
async fn stale_tarball_lockfile_row_missing_unbundled_deps_fails_frozen_replay() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry = MockRegistry::start().await;
    registry
        .with_package("helper-dep", "1.0.0", &make_tarball("helper-dep", "1.0.0"))
        .await;

    let tarball_server = MockServer::start().await;
    let tar_pkg = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "tar-with-deps",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "helper-dep": "^1.0.0"
            }
        }),
        &[],
    );
    Mock::given(method("GET"))
        .and(path("/tar-with-deps-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tar_pkg)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&tarball_server)
        .await;

    let tarball_url = format!("{}/tar-with-deps-1.0.0.tgz", tarball_server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"tar-with-deps":"{tarball_url}"}}}}"#
    ));

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Simulate an older lockfile row where the tarball's unbundled dependencies were omitted.
    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    lockfile.packages.retain(|p| p.name == "tar-with-deps");
    for pkg in &mut lockfile.packages {
        pkg.dependencies.clear();
        pkg.dependency_targets.clear();
    }
    lockfile.write_all(&lockfile_path).unwrap();

    // Warm frozen replay refuses broken row.
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .failure();

    // Cold frozen replay also refuses broken row after fetching the archive.
    evict_all_install_state(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .failure();
}

#[tokio::test]
async fn unreadable_or_newer_version_lockfile_fails_closed_without_overwriting() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("pinned", "1.0.0", &make_tarball("pinned", "1.0.0"))
        .await;
    registry
        .with_package("extra", "1.0.0", &make_tarball("extra", "1.0.0"))
        .await;

    let cases = [
        (
            "newer-schema",
            "[metadata]\nlockfile-version = 99\n\n[[package]]\nname = \"pinned\"\nversion = \"1.0.0\"\n",
        ),
        ("empty-file", ""),
        ("corrupt-toml", "[[package\nname = \"broken\"\n"),
        (
            "truncated-toml",
            "[metadata]\nlockfile-version = 17\n\n[[package]]\nname = \"pinned\"\nintegrity = \"sha512-",
        ),
    ];

    for (label, contents) in cases {
        let original_pkg_json =
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"1.0.0"}}"#;
        let project = TempProject::empty(original_pkg_json);
        project.write_file("lpm.lock", contents);

        for args in [
            vec!["install", "--no-skills", "--no-security-summary"],
            vec!["install", "--force", "--no-skills", "--no-security-summary"],
            vec![
                "install",
                "--no-skills",
                "--no-security-summary",
                "extra@1.0.0",
            ],
        ] {
            let output = lpm_with_registry(&project, &registry.url())
                .args(&args)
                .output()
                .expect("run lpm install on broken lockfile");
            assert!(
                !output.status.success(),
                "case {label} with {args:?} must fail closed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                project.read_file("lpm.lock"),
                contents,
                "case {label} with {args:?} must leave lpm.lock untouched"
            );
            assert_eq!(
                project.read_file("package.json"),
                original_pkg_json,
                "case {label} with {args:?} must leave package.json untouched"
            );
        }
    }
}

#[tokio::test]
async fn adding_a_package_rejects_tampered_bytes_for_unrelated_locked_package() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let alpha_good = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"original-alpha")],
    );
    let alpha_evil = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"tampered-alpha")],
    );
    let beta_tgz = make_tarball("beta", "1.0.0");

    let alpha_good_sri = compute_integrity(&alpha_good);
    let alpha_evil_sri = compute_integrity(&alpha_evil);
    let beta_sri = compute_integrity(&beta_tgz);

    let alpha_tarball_url = format!("{}/alpha/-/alpha-1.0.0.tgz", registry.uri());
    let beta_tarball_url = format!("{}/beta/-/beta-1.0.0.tgz", registry.uri());

    let make_meta = |name: &str, url: &str, sri: &str| {
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "dist": {
                        "tarball": url,
                        "integrity": sri
                    }
                }
            }
        })
    };

    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "alpha",
        &alpha_tarball_url,
        &alpha_good_sri,
    ))));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_good));

    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(make_meta(
                "beta",
                &beta_tarball_url,
                &beta_sri,
            )),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));

    support::lpm(&project).args(INSTALL).assert().success();
    let original_lockfile = project.read_file("lpm.lock");
    assert!(original_lockfile.contains(&alpha_good_sri));

    // Tamper alpha on the registry (both metadata hash and tarball bytes) and clear local state.
    *alpha_meta.lock().unwrap() = Some(make_meta("alpha", &alpha_tarball_url, &alpha_evil_sri));
    *alpha_bytes.lock().unwrap() = alpha_evil;
    evict_all_install_state(&project);

    let add_out = support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "beta@1.0.0",
        ])
        .output()
        .expect("run lpm install beta@1.0.0");
    assert!(
        !add_out.status.success(),
        "adding beta must refuse tampered bytes for locked alpha:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        original_lockfile,
        "locked alpha hash must not be overwritten when adding an unrelated package"
    );
    assert!(!project.file_exists("node_modules/alpha/payload.txt"));
}

#[tokio::test]
async fn adding_a_package_verifies_both_locked_sha1_and_registry_sha512() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let alpha_good = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"original-alpha")],
    );
    let alpha_evil = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"tampered-alpha")],
    );
    let beta_tgz = make_tarball("beta", "1.0.0");
    let gamma_tgz = make_tarball("gamma", "1.0.0");

    let alpha_good_sha1 = sha1_of(&alpha_good);
    let alpha_good_sha512 = compute_integrity(&alpha_good);
    let alpha_evil_sha512 = compute_integrity(&alpha_evil);

    let make_meta = |name: &str, url: &str, sri: &str| {
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "dist": { "tarball": url, "integrity": sri }
                }
            }
        })
    };

    let alpha_url = format!("{}/alpha/-/alpha-1.0.0.tgz", registry.uri());
    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "alpha",
        &alpha_url,
        &alpha_good_sha512,
    ))));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_good));

    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    for (name, bytes) in [("beta", beta_tgz), ("gamma", gamma_tgz)] {
        let url = format!("{}/{name}/-/{name}-1.0.0.tgz", registry.uri());
        let sri = compute_integrity(&bytes);
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(make_meta(name, &url, &sri)),
            )
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}/-/{name}-1.0.0.tgz")))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(&registry)
            .await;
    }

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    // Rewrite alpha's lockfile entry to SHA-1 only and clear local store.
    let sha1_lock = project
        .read_file("lpm.lock")
        .replace(&alpha_good_sha512, &alpha_good_sha1);
    assert!(sha1_lock.contains(&alpha_good_sha1));
    project.write_file("lpm.lock", &sha1_lock);
    evict_all_install_state(&project);

    // Honest bytes: locked sha1 + registry sha512 both match, so adding beta succeeds.
    support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "beta@1.0.0",
        ])
        .assert()
        .success();

    // Now lock alpha back to the original sha1, serve tampered bytes with matching evil sha512,
    // and clear store: adding gamma MUST fail because the locked sha1 does not match evil bytes.
    let downgraded = project
        .read_file("lpm.lock")
        .replace(&alpha_good_sha512, &alpha_good_sha1);
    project.write_file("lpm.lock", &downgraded);
    *alpha_meta.lock().unwrap() = Some(make_meta("alpha", &alpha_url, &alpha_evil_sha512));
    *alpha_bytes.lock().unwrap() = alpha_evil;
    evict_all_install_state(&project);

    let out = support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "gamma@1.0.0",
        ])
        .output()
        .expect("run lpm install gamma@1.0.0");
    assert!(
        !out.status.success(),
        "locked sha1 must reject tampered bytes even when registry sha512 matches tampered archive:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn missing_lockfile_integrity_hydrates_before_download_and_repairs_mutable_lockfile() {
    let registry = MockRegistry::start().await;
    let tarball = make_tarball("pinned", "1.0.0");
    let expected_sri = compute_integrity(&tarball);
    registry.with_package("pinned", "1.0.0", &tarball).await;

    let project = single_project();
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Strip the integrity line from lpm.lock.
    let without_integrity: String = project
        .read_file("lpm.lock")
        .lines()
        .filter(|line| !line.trim_start().starts_with("integrity = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(!without_integrity.contains("integrity = "));
    project.write_file("lpm.lock", &without_integrity);
    evict_all_install_state(&project);

    // 1. --strict-integrity fails closed without modifying lpm.lock.
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .arg("--strict-integrity")
        .assert()
        .failure();
    assert_eq!(project.read_file("lpm.lock"), without_integrity);

    // 2. Frozen `lpm ci` hydrates & verifies in memory without mutating lpm.lock,
    //    and emits an accurate warning.
    let ci_out = lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run frozen ci with missing integrity");
    assert!(
        ci_out.status.success(),
        "frozen ci should verify against hydrated registry metadata:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        without_integrity,
        "frozen install must never modify lpm.lock"
    );
    let combined_ci = format!(
        "{}\n{}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );
    assert!(
        combined_ci.contains("without modifying lpm.lock"),
        "expected accurate frozen warning, got:\n{combined_ci}"
    );

    // 3. Mutable `lpm install` repairs lpm.lock and writes back the verified integrity.
    evict_all_install_state(&project);
    let repair_out = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .output()
        .expect("run mutable install to repair missing integrity");
    assert!(
        repair_out.status.success(),
        "mutable install should repair missing integrity:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&repair_out.stdout),
        String::from_utf8_lossy(&repair_out.stderr)
    );
    let repaired_lockfile = project.read_file("lpm.lock");
    assert!(
        repaired_lockfile.contains(&expected_sri),
        "mutable install must write repaired integrity back to lpm.lock:\n{repaired_lockfile}"
    );
    let combined_repair = format!(
        "{}\n{}",
        String::from_utf8_lossy(&repair_out.stdout),
        String::from_utf8_lossy(&repair_out.stderr)
    );
    assert!(
        combined_repair.contains("Repaired missing integrity hash"),
        "expected repair notice, got:\n{combined_repair}"
    );
}

#[tokio::test]
async fn missing_lockfile_integrity_rejects_tampered_tarball_even_with_valid_registry_signature() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let registry = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new();
    registry.with_registry_signing_keys(&signer).await;
    let good_tarball = support::mock_registry::make_tarball_with_files(
        "pinned",
        "1.0.0",
        &[("payload.txt", b"signed-good")],
    );
    let evil_tarball = support::mock_registry::make_tarball_with_files(
        "pinned",
        "1.0.0",
        &[("payload.txt", b"unsigned-evil")],
    );
    let good_sri = compute_integrity(&good_tarball);
    let tarball_url = format!("{}/pinned/-/pinned-1.0.0.tgz", registry.url());
    let served = std::sync::Arc::new(std::sync::Mutex::new(good_tarball));

    Mock::given(method("GET"))
        .and(path("/pinned"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "pinned",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "pinned",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": tarball_url,
                        "integrity": good_sri,
                        "signatures": [signer.signature_json("pinned", "1.0.0", &good_sri)]
                    }
                }
            }
        })))
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/pinned/-/pinned-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&served)))
        .mount(registry.server())
        .await;

    let project = single_project();
    project.write_file(".npmrc", &format!("registry={}/\n", registry.url()));
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

    // Initial install produces a valid lockfile with honest bytes.
    support::lpm(&project).args(INSTALL).assert().success();

    // Strip the integrity line from lpm.lock, swap the tarball endpoint to tampered bytes,
    // and clear local state. Metadata and signature still certify `good_sri`.
    let without_integrity: String = project
        .read_file("lpm.lock")
        .lines()
        .filter(|line| !line.trim_start().starts_with("integrity = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    project.write_file("lpm.lock", &without_integrity);
    *served.lock().unwrap() = evil_tarball;
    evict_all_install_state(&project);

    for args in [
        vec!["install", "--no-skills", "--no-security-summary"],
        vec!["ci", "--no-skills", "--no-security-summary"],
    ] {
        let out = support::lpm(&project)
            .args(&args)
            .output()
            .expect("run install with missing lockfile integrity and tampered tarball");
        assert!(
            !out.status.success(),
            "{args:?} must hydrate registry integrity before download and reject tampered tarball:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!project.file_exists("node_modules/pinned/payload.txt"));
    }
}

#[tokio::test]
async fn sha384_and_multi_hash_sri_lockfile_pins_install_and_enforce_strongest_algorithm() {
    let registry = MockRegistry::start().await;
    let tarball = make_tarball("pinned", "1.0.0");
    let sha512 = compute_integrity(&tarball);
    let sha384 = sha384_of(&tarball);
    let sha1 = sha1_of(&tarball);
    let wrong_sha1 = sha1_of(b"different-archive");
    registry.with_package("pinned", "1.0.0", &tarball).await;

    let project = single_project();
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    let base_lock = project.read_file("lpm.lock");

    // 1. sha384 pin works cold and hits store warm.
    project.write_file("lpm.lock", &base_lock.replace(&sha512, &sha384));
    evict_all_install_state(&project);
    let fetches_before = registry.tarball_request_count("pinned", "1.0.0").await;
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetches_before + 1
    );
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetches_before + 1,
        "warm sha384 replay must hit checked-pins store"
    );

    // 2. Multi-hash W3C SRI with ?options verifies strongest algorithm only and hits store warm.
    let multi_sri = format!("{wrong_sha1} {sha512}?ct=application/gzip");
    project.write_file("lpm.lock", &base_lock.replace(&sha512, &multi_sri));
    evict_all_install_state(&project);
    let fetches_before = registry.tarball_request_count("pinned", "1.0.0").await;
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetches_before + 1
    );
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert_eq!(
        registry.tarball_request_count("pinned", "1.0.0").await,
        fetches_before + 1,
        "warm multi-hash SRI replay must hit checked-pins store"
    );

    // 3. Malformed supported algorithm token fails closed (never downgrades to sha1).
    let malformed = format!("sha512-!!!not-base64!!! {sha1}");
    project.write_file("lpm.lock", &base_lock.replace(&sha512, &malformed));
    evict_all_install_state(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .failure();
}

#[tokio::test]
async fn adding_a_package_revalidates_missing_locked_version_and_refuses_silent_downgrade() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let v100 = make_tarball("pinned", "1.0.0");
    let v110 = make_tarball("pinned", "1.1.0");
    let extra = make_tarball("extra", "1.0.0");

    let v100_url = format!("{}/pinned/-/pinned-1.0.0.tgz", registry.uri());
    let v110_url = format!("{}/pinned/-/pinned-1.1.0.tgz", registry.uri());
    let extra_url = format!("{}/extra/-/extra-1.0.0.tgz", registry.uri());

    let v100_doc = serde_json::json!({
        "name": "pinned",
        "version": "1.0.0",
        "dist": { "tarball": v100_url, "integrity": compute_integrity(&v100) }
    });
    let v110_doc = serde_json::json!({
        "name": "pinned",
        "version": "1.1.0",
        "dist": { "tarball": v110_url, "integrity": compute_integrity(&v110) }
    });
    let full_packument = serde_json::json!({
        "name": "pinned",
        "dist-tags": { "latest": "1.1.0" },
        "versions": { "1.0.0": v100_doc, "1.1.0": v110_doc }
    });
    let lagging_packument = serde_json::json!({
        "name": "pinned",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": v100_doc }
    });

    let packument_state = std::sync::Arc::new(std::sync::Mutex::new(Some(full_packument.clone())));
    let exact_state = std::sync::Arc::new(std::sync::Mutex::new(Some(v110_doc.clone())));

    Mock::given(method("GET"))
        .and(path("/pinned"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&packument_state)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/pinned/1.1.0"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&exact_state)))
        .mount(&registry)
        .await;
    for (p, bytes) in [
        ("/pinned/-/pinned-1.0.0.tgz", v100),
        ("/pinned/-/pinned-1.1.0.tgz", v110),
        ("/extra/-/extra-1.0.0.tgz", extra.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(p))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(&registry)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/extra"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "extra",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "extra",
                        "version": "1.0.0",
                        "dependencies": { "pinned": "^1.0.0" },
                        "dist": { "tarball": extra_url, "integrity": compute_integrity(&extra) }
                    }
                }
            })),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));

    // Initial install locks pinned@1.1.0.
    support::lpm(&project).args(INSTALL).assert().success();
    assert!(
        project
            .read_file("lpm.lock")
            .contains("version = \"1.1.0\"")
    );

    // Scenario A: mirror packument lags (only lists 1.0.0), but exact endpoint `/pinned/1.1.0` works.
    *packument_state.lock().unwrap() = Some(lagging_packument);
    let cache = project.home().join(".lpm/cache");
    if cache.exists() {
        std::fs::remove_dir_all(&cache).unwrap();
    }
    support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "extra@1.0.0",
        ])
        .assert()
        .success();
    let lock_after_exact = project.read_file("lpm.lock");
    assert!(
        lock_after_exact.contains("version = \"1.1.0\""),
        "exact-version fallback must keep locked pinned@1.1.0 instead of downgrading:\n{lock_after_exact}"
    );
    assert!(
        !lock_after_exact.contains("name = \"pinned\"\nversion = \"1.0.0\""),
        "must not downgrade pinned to 1.0.0:\n{lock_after_exact}"
    );

    // Scenario B: exact endpoint also returns 404 (1.1.0 truly unavailable on mirror).
    // Adding another package must fail closed instead of silently downgrading to 1.0.0.
    *exact_state.lock().unwrap() = None;
    let extra2 = make_tarball("extra-two", "1.0.0");
    let extra2_url = format!("{}/extra-two/-/extra-two-1.0.0.tgz", registry.uri());
    Mock::given(method("GET"))
        .and(path("/extra-two"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "extra-two",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "extra-two",
                        "version": "1.0.0",
                        "dependencies": { "pinned": "^1.0.0" },
                        "dist": { "tarball": extra2_url, "integrity": compute_integrity(&extra2) }
                    }
                }
            })),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/extra-two/-/extra-two-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(extra2)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;
    if cache.exists() {
        std::fs::remove_dir_all(&cache).unwrap();
    }

    let fail_out = support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "extra-two@1.0.0",
        ])
        .output()
        .expect("run install when locked version is unavailable");
    assert!(
        !fail_out.status.success(),
        "must fail closed instead of silently downgrading locked pinned@1.1.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fail_out.stdout),
        String::from_utf8_lossy(&fail_out.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_after_exact,
        "failed install must preserve existing lpm.lock"
    );
}

#[tokio::test]
async fn updated_manifest_tarball_fragment_overrides_stale_lockfile_pin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let old_tgz = support::mock_registry::make_tarball_with_files(
        "mut-lib",
        "1.0.0",
        &[("payload.txt", b"version-old")],
    );
    let new_tgz = support::mock_registry::make_tarball_with_files(
        "mut-lib",
        "1.0.0",
        &[("payload.txt", b"version-new")],
    );
    let old_sri = compute_integrity(&old_tgz);
    let new_sri = compute_integrity(&new_tgz);
    let served = std::sync::Arc::new(std::sync::Mutex::new(old_tgz));

    Mock::given(method("GET"))
        .and(path("/mut.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&served)))
        .mount(&server)
        .await;

    let base_url = format!("{}/mut.tgz", server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"mut-lib":"{base_url}#{old_sri}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();
    assert_eq!(
        project.read_file("node_modules/mut-lib/payload.txt"),
        "version-old"
    );

    // Update the tarball bytes AND explicitly update the manifest `#sha512-...` fragment.
    *served.lock().unwrap() = new_tgz;
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"mut-lib":"{base_url}#{new_sri}"}}}}"#
        ),
    );
    support::lpm(&project).args(INSTALL).assert().success();
    assert_eq!(
        project.read_file("node_modules/mut-lib/payload.txt"),
        "version-new"
    );
    assert!(project.read_file("lpm.lock").contains(&new_sri));
}

#[tokio::test]
async fn non_sha512_tarball_url_fragments_replay_in_ci_warm_and_cold() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball("frag-lib", "1.0.0");
    let sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tgz).to_string();
    let sha384 = sha384_of(&tgz);

    Mock::given(method("GET"))
        .and(path("/frag-lib.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let base_url = format!("{}/frag-lib.tgz", server.uri());
    for frag in [sha256, sha384] {
        let project = TempProject::empty(&format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"frag-lib":"{base_url}#{frag}"}}}}"#
        ));
        support::lpm(&project).args(INSTALL).assert().success();
        let reqs_after_install = server.received_requests().await.unwrap().len();

        // Warm `lpm ci` should reuse the checked pin without re-downloading.
        forget_install(&project);
        support::lpm(&project)
            .args(["ci", "--no-skills", "--no-security-summary"])
            .assert()
            .success();
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            reqs_after_install,
            "warm ci with #{frag} must hit checked-pins store without re-downloading"
        );

        // Cold `lpm ci` downloads and verifies both declared fragment and locked sha512.
        evict_all_install_state(&project);
        support::lpm(&project)
            .args(["ci", "--no-skills", "--no-security-summary"])
            .assert()
            .success();
        assert!(project.file_exists("node_modules/frag-lib/package.json"));
    }
}

#[tokio::test]
async fn mutable_install_repairs_legacy_empty_deps_remote_tarball_without_frozen_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry = MockRegistry::start().await;
    registry
        .with_package("helper-dep", "1.0.0", &make_tarball("helper-dep", "1.0.0"))
        .await;

    let server = MockServer::start().await;
    let tar_pkg = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "tar-with-deps",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "helper-dep": "^1.0.0" }
        }),
        &[],
    );
    Mock::given(method("GET"))
        .and(path("/tar-with-deps-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tar_pkg)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let tarball_url = format!("{}/tar-with-deps-1.0.0.tgz", server.uri());
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"tar-with-deps":"{tarball_url}"}}}}"#
    ));
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Strip dependencies from the lockfile row and clear local store (cold mutable install).
    let lockfile_path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&lockfile_path).unwrap();
    lockfile.packages.retain(|p| p.name == "tar-with-deps");
    for pkg in &mut lockfile.packages {
        pkg.dependencies.clear();
        pkg.dependency_targets.clear();
    }
    lockfile.write_all(&lockfile_path).unwrap();
    evict_all_install_state(&project);

    // Cold mutable `lpm install` must transparently re-resolve and repair lpm.lock.
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    assert!(project.read_file("lpm.lock").contains("helper-dep"));
}

#[tokio::test]
async fn mutable_repair_preserves_signed_non_sha512_integrity_for_ci_signatures() {
    let registry = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new();
    registry.with_registry_signing_keys(&signer).await;

    let tarball = make_tarball("pinned", "1.0.0");
    let published_sha384 = sha384_of(&tarball);
    let mut metadata = registry.package_metadata("pinned", "1.0.0", &tarball);
    metadata["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(published_sha384);
    metadata["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("pinned", "1.0.0", &published_sha384)]);
    registry
        .with_package_metadata("pinned", "1.0.0", &tarball, metadata.clone())
        .await;
    registry.with_batch_metadata(vec![metadata]).await;

    let project = single_project();
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Strip integrity while keeping `node_modules` intact (tests up-to-date freshness bypass too!).
    let without_integrity: String = project
        .read_file("lpm.lock")
        .lines()
        .filter(|line| !line.trim_start().starts_with("integrity = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    project.write_file("lpm.lock", &without_integrity);

    // Mutable install must NOT short-circuit as "Up to date"; it must repair lpm.lock
    // and preserve the exact signed sha384 string rather than overwriting with sha512.
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();
    let repaired = project.read_file("lpm.lock");
    assert!(
        repaired.contains(&published_sha384),
        "mutable repair must preserve exact signed integrity string:\n{repaired}"
    );

    // Signature-enforced `lpm ci` must succeed against the repaired lockfile.
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
}

#[tokio::test]
async fn multi_hash_sri_smuggling_on_add_is_rejected_against_locked_pin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let alpha_good = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"legit-alpha")],
    );
    let alpha_evil = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"smuggled-evil")],
    );
    let beta_tgz = make_tarball("beta", "1.0.0");

    let alpha_good_sha1 = sha1_of(&alpha_good);
    let alpha_good_sha512 = compute_integrity(&alpha_good);
    let alpha_evil_sha512 = compute_integrity(&alpha_evil);
    let smuggled_sri = format!("{alpha_good_sha1} {alpha_evil_sha512}");

    let make_meta = |name: &str, url: &str, sri: &str| {
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "dist": { "tarball": url, "integrity": sri }
                }
            }
        })
    };

    let alpha_url = format!("{}/alpha/-/alpha-1.0.0.tgz", registry.uri());
    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "alpha",
        &alpha_url,
        &alpha_good_sha512,
    ))));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_good));

    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", registry.uri());
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(make_meta(
                "beta",
                &beta_url,
                &compute_integrity(&beta_tgz),
            )),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    // Lock alpha by sha1-LEGIT, then have registry serve evil bytes with
    // `integrity: "sha1-LEGIT sha512-EVIL"` (multi-hash SRI smuggling).
    let sha1_lock = project
        .read_file("lpm.lock")
        .replace(&alpha_good_sha512, &alpha_good_sha1);
    project.write_file("lpm.lock", &sha1_lock);
    *alpha_meta.lock().unwrap() = Some(make_meta("alpha", &alpha_url, &smuggled_sri));
    *alpha_bytes.lock().unwrap() = alpha_evil;
    evict_all_install_state(&project);

    let out = support::lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "beta@1.0.0",
        ])
        .output()
        .expect("run install with smuggled multi-hash SRI");
    assert!(
        !out.status.success(),
        "smuggled `sha1-LEGIT sha512-EVIL` must be rejected against locked sha1:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!project.file_exists("node_modules/alpha/payload.txt"));
}

fn make_tarball_with_manifest(pkg_json: serde_json::Value) -> Vec<u8> {
    let manifest = serde_json::to_vec(&pkg_json).unwrap();
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "package/package.json", manifest.as_slice())
        .unwrap();
    let raw_tar = builder.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &raw_tar).unwrap();
    gz.finish().unwrap()
}

#[tokio::test]
async fn warm_cache_prod_omit_and_junk_signatures_cannot_widen_or_downgrade_lockfile_pins() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let alpha_legit = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"legit-alpha")],
    );
    let alpha_evil = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"evil-alpha")],
    );
    let dev_legit = support::mock_registry::make_tarball_with_files(
        "dev-tool",
        "1.0.0",
        &[("payload.txt", b"legit-dev")],
    );
    let beta_tgz = make_tarball("beta", "1.0.0");

    let alpha_legit_512 = compute_integrity(&alpha_legit);
    let alpha_evil_512 = compute_integrity(&alpha_evil);
    let dev_legit_512 = compute_integrity(&dev_legit);
    let dev_legit_sha1 = sha1_of(&dev_legit);
    let alpha_legit_sha1 = sha1_of(&alpha_legit);

    let alpha_url = format!("{}/alpha/-/alpha-1.0.0.tgz", registry.uri());
    let dev_url = format!("{}/dev-tool/-/dev-tool-1.0.0.tgz", registry.uri());
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", registry.uri());

    let make_meta = |name: &str, url: &str, sri: &str, with_junk_sig: bool| {
        let mut dist = serde_json::json!({ "tarball": url, "integrity": sri });
        if with_junk_sig {
            dist["signatures"] = serde_json::json!([
                { "keyid": "SHA256:junk-unverified", "sig": "AAAA" }
            ]);
        }
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": { "name": name, "version": "1.0.0", "dist": dist }
            }
        })
    };

    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "alpha",
        &alpha_url,
        &alpha_legit_512,
        false,
    ))));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_legit));
    let dev_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "dev-tool",
        &dev_url,
        &dev_legit_512,
        false,
    ))));

    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/dev-tool"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&dev_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/dev-tool/-/dev-tool-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(dev_legit)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(make_meta(
                "beta",
                &beta_url,
                &compute_integrity(&beta_tgz),
                false,
            )),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0"},"devDependencies":{"dev-tool":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    // Mutate metadata:
    // - alpha serves widened `sha512-EVIL sha512-LEGIT` + junk signature (signature verification off)
    // - dev-tool (omitted under --prod) serves weaker `sha1-LEGIT` + junk signature
    *alpha_meta.lock().unwrap() = Some(make_meta(
        "alpha",
        &alpha_url,
        &format!("{alpha_evil_512} {alpha_legit_512}"),
        true,
    ));
    *dev_meta.lock().unwrap() = Some(make_meta("dev-tool", &dev_url, &dev_legit_sha1, true));
    // Trigger re-resolve on warm store under --prod by adding `beta`.
    project.write_file(
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0","beta":"1.0.0"},"devDependencies":{"dev-tool":"1.0.0"}}"#,
    );
    support::lpm(&project)
        .args(["install", "--prod", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains(&alpha_legit_512) && !lockfile.contains(&alpha_evil_512),
        "widened multi-hash with junk signature must NOT widen alpha in lpm.lock:\n{lockfile}"
    );
    assert!(
        lockfile.contains(&dev_legit_512) && !lockfile.contains(&dev_legit_sha1),
        "omitted devDep must keep recorded sha512 in lpm.lock:\n{lockfile}"
    );

    // Cold install serving EVIL bytes for alpha must fail because lpm.lock stayed strictly at LEGIT.
    *alpha_bytes.lock().unwrap() = alpha_evil;
    evict_all_install_state(&project);
    let cold = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !cold.status.success(),
        "cold install serving EVIL bytes must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );

    // Weaker sha1 + junk signature with verification disabled must NOT downgrade locked sha512.
    *alpha_meta.lock().unwrap() = Some(make_meta("alpha", &alpha_url, &alpha_legit_sha1, true));
    *alpha_bytes.lock().unwrap() = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"legit-alpha")],
    );
    project.write_file(
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"alpha":"1.0.0"},"devDependencies":{"dev-tool":"1.0.0"}}"#,
    );
    support::lpm(&project).args(INSTALL).assert().success();
    let lockfile_after = project.read_file("lpm.lock");
    assert!(
        lockfile_after.contains(&alpha_legit_512) && !lockfile_after.contains(&alpha_legit_sha1),
        "junk signature with verification off must not downgrade sha512 to sha1:\n{lockfile_after}"
    );
}

#[tokio::test]
async fn install_force_refreshes_changed_recorded_registry_and_tarball_pins() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let registry = MockServer::start().await;
    let alpha_v1 = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"alpha-v1")],
    );
    let alpha_v2 = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"alpha-v2")],
    );
    let tar_v1 = support::mock_registry::make_tarball_with_files(
        "tar-dep",
        "1.0.0",
        &[("payload.txt", b"tar-v1")],
    );
    let tar_v2 = support::mock_registry::make_tarball_with_files(
        "tar-dep",
        "1.0.0",
        &[("payload.txt", b"tar-v2")],
    );
    let beta_tgz = make_tarball("beta", "1.0.0");

    let alpha_url = format!("{}/alpha/-/alpha-1.0.0.tgz", registry.uri());
    let tar_url = format!("{}/tar-dep.tgz", registry.uri());
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", registry.uri());

    let alpha_v2_sri = compute_integrity(&alpha_v2);
    let tar_v2_sri = compute_integrity(&tar_v2);

    let make_meta = |name: &str, url: &str, sri: &str| {
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": { "name": name, "version": "1.0.0", "dist": { "tarball": url, "integrity": sri } }
            }
        })
    };
    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(make_meta(
        "alpha",
        &alpha_url,
        &compute_integrity(&alpha_v1),
    ))));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_v1));
    let tar_bytes = std::sync::Arc::new(std::sync::Mutex::new(tar_v1));

    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/tar-dep.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&tar_bytes)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(make_meta(
                "beta",
                &beta_url,
                &compute_integrity(&beta_tgz),
            )),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"1.0.0","tar-dep":"{tar_url}"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    // Mutate BOTH the registry package and the remote tarball bytes.
    *alpha_meta.lock().unwrap() = Some(make_meta("alpha", &alpha_url, &alpha_v2_sri));
    *alpha_bytes.lock().unwrap() = alpha_v2;
    *tar_bytes.lock().unwrap() = tar_v2;
    evict_all_install_state(&project);

    // Normal install triggered by adding beta must refuse the changed recorded pins.
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"1.0.0","tar-dep":"{tar_url}","beta":"1.0.0"}}}}"#
        ),
    );
    let refused = support::lpm(&project).args(INSTALL).output().unwrap();
    assert!(!refused.status.success());

    // `lpm install --force` must refresh both recorded pins and succeed.
    support::lpm(&project)
        .args(["install", "--force", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let refreshed_lock = project.read_file("lpm.lock");
    assert!(refreshed_lock.contains(&alpha_v2_sri), "{refreshed_lock}");
    assert!(refreshed_lock.contains(&tar_v2_sri), "{refreshed_lock}");
    assert_eq!(
        project.read_file("node_modules/alpha/payload.txt"),
        "alpha-v2"
    );
    assert_eq!(
        project.read_file("node_modules/tar-dep/payload.txt"),
        "tar-v2"
    );
}

#[tokio::test]
async fn multi_alias_tarball_url_with_one_mismatching_fragment_fails_ci() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball("shared-tar", "1.0.0");
    let good_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tgz).to_string();
    let bad_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, b"wrong-bytes").to_string();
    let url = format!("{}/shared-tar.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/shared-tar.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"a":"{url}#{good_sha256}","b":"{url}#{good_sha256}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();

    // Tamper alias `b` to declare a mismatching `#sha256-` fragment in both
    // package.json and the lockfile importer snapshot so replay is attempted.
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"a":"{url}#{good_sha256}","b":"{url}#{bad_sha256}"}}}}"#
        ),
    );
    let updated_lock = project.read_file("lpm.lock").replace(
        &format!("b = \"{url}#{good_sha256}\""),
        &format!("b = \"{url}#{bad_sha256}\""),
    );
    project.write_file("lpm.lock", &updated_lock);

    // Must deterministically fail both warm and cold.
    for cold in [false, true] {
        forget_install(&project);
        if cold {
            let _ = std::fs::remove_dir_all(project.store_dir());
        }
        let out = support::lpm(&project)
            .args(["ci", "--no-skills", "--no-security-summary"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "alias `b` with mismatching sha256 fragment must fail lpm ci (cold={cold}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn offline_replay_rejects_mismatching_disjoint_tarball_fragment() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball("offline-tar", "1.0.0");
    let good_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tgz).to_string();
    let bad_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, b"different-archive").to_string();
    let url = format!("{}/offline-tar.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/offline-tar.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"offline-tar":"{url}#{good_sha256}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();

    // Keep the valid SHA-512 store object, but tamper the manifest + importer
    // snapshot to a mismatching disjoint `#sha256-` fragment.
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"offline-tar":"{url}#{bad_sha256}"}}}}"#
        ),
    );
    let updated_lock = project
        .read_file("lpm.lock")
        .replace(&good_sha256, &bad_sha256);
    project.write_file("lpm.lock", &updated_lock);
    forget_install(&project);

    let out = support::lpm(&project)
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "offline replay must reject unverified/mismatching disjoint #sha256 fragment:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn unchanged_weak_tarball_fragment_enforces_locked_sha512_while_updated_fragment_succeeds() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let v1 =
        support::mock_registry::make_tarball_with_files("frag-pkg", "1.0.0", &[("v.txt", b"v1")]);
    let v2 =
        support::mock_registry::make_tarball_with_files("frag-pkg", "1.0.0", &[("v.txt", b"v2")]);
    let beta_tgz = make_tarball("beta", "1.0.0");

    let v1_sha1 = sha1_of(&v1);
    let v2_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &v2).to_string();
    let v2_sha512 = compute_integrity(&v2);
    let bogus_sha512 = compute_integrity(b"different-recorded-bytes");

    let tar_url = format!("{}/frag-pkg.tgz", server.uri());
    let tar_bytes = std::sync::Arc::new(std::sync::Mutex::new(v1));

    Mock::given(method("GET"))
        .and(path("/frag-pkg.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&tar_bytes)))
        .mount(&server)
        .await;
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", server.uri());
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "beta",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "beta",
                        "version": "1.0.0",
                        "dist": { "tarball": beta_url, "integrity": compute_integrity(&beta_tgz) }
                    }
                }
            })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"frag-pkg":"{tar_url}#{v1_sha1}"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    // Updating the manifest fragment (`#sha1-V1` -> `#sha256-V2`) must succeed
    // and replace the recorded lockfile hash with V2's SHA-512.
    *tar_bytes.lock().unwrap() = v2;
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"frag-pkg":"{tar_url}#{v2_sha256}"}}}}"#
        ),
    );
    support::lpm(&project).args(INSTALL).assert().success();
    assert_eq!(project.read_file("node_modules/frag-pkg/v.txt"), "v2");
    let lock_v2 = project.read_file("lpm.lock");
    assert!(lock_v2.contains(&v2_sha512), "{lock_v2}");

    // Now keep the manifest fragment UNCHANGED (`#sha256-V2`) while the
    // lockfile records a different SHA-512 (modeling a server returning bytes
    // that satisfy the unchanged weaker fragment but NOT the locked SHA-512).
    // Adding an unrelated package triggers re-resolution and MUST fail.
    project.write_file("lpm.lock", &lock_v2.replace(&v2_sha512, &bogus_sha512));
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"frag-pkg":"{tar_url}#{v2_sha256}","beta":"1.0.0"}}}}"#
        ),
    );
    evict_all_install_state(&project);
    let refused = support::lpm(&project).args(INSTALL).output().unwrap();
    assert!(
        !refused.status.success(),
        "unchanged manifest fragment must still enforce recorded sha512 in lpm.lock:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
}

#[tokio::test]
async fn cold_workspace_ci_catches_legacy_empty_deps_remote_tarball() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(
        r#"{"name":"ws-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"app","version":"1.0.0","private":true,"dependencies":{{"alpha":"{alpha_url}"}}}}"#
        ),
    );
    support::lpm(&project).args(INSTALL).assert().success();

    // Rewrite workspace lockfile so alpha's row has empty dependencies and
    // helper is removed (simulating a legacy empty-deps tarball lockfile row).
    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    let mut app = lf.project_importer("packages/app").unwrap();
    app.packages.retain(|p| p.name == "alpha");
    for p in &mut app.packages {
        p.dependencies.clear();
        p.dependency_targets.clear();
    }
    lf.replace_importer("packages/app", app).unwrap();
    lf.write_all(&lock_path).unwrap();

    // Cold workspace `lpm ci` must catch the missing unbundled dependency.
    evict_all_install_state(&project);
    let out = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "cold workspace lpm ci must reject legacy empty-deps remote tarball missing required dep:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("unbundled dependencies missing from lpm.lock"),
        "{combined}"
    );
}

#[tokio::test]
async fn cold_mutable_install_replays_zero_dep_tarball_without_packument_fetch_and_recovers_legacy_deps()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Part A: zero-dep remote tarball + registry dep replays cleanly without packument fetches.
    let server_a = MockServer::start().await;
    let zero_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "zero-tar",
        "version": "1.0.0"
    }));
    let beta_tgz = make_tarball("beta", "1.0.0");
    let zero_url = format!("{}/zero-tar.tgz", server_a.uri());
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", server_a.uri());

    Mock::given(method("GET"))
        .and(path("/zero-tar.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(zero_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_a)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "beta",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "beta",
                    "version": "1.0.0",
                    "dist": { "tarball": beta_url, "integrity": compute_integrity(&beta_tgz) }
                }
            }
        })))
        .expect(1) // ONLY the initial install may fetch `/beta` packument!
        .mount(&server_a)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_a)
        .await;

    let project_a = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"zero-tar":"{zero_url}","beta":"1.0.0"}}}}"#
    ));
    project_a.write_file(".npmrc", &format!("registry={}/\n", server_a.uri()));
    support::lpm(&project_a).args(INSTALL).assert().success();

    evict_all_install_state(&project_a);
    let cold_mutable = support::lpm(&project_a).args(INSTALL).output().unwrap();
    assert!(
        cold_mutable.status.success(),
        "cold mutable install with zero-dep remote tarball must succeed via lockfile replay:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold_mutable.stdout),
        String::from_utf8_lossy(&cold_mutable.stderr)
    );
    let stderr_a = String::from_utf8_lossy(&cold_mutable.stderr);
    assert!(
        !stderr_a.contains("cannot use lockfile fast path"),
        "zero-dep remote tarball must not warn or fall off lockfile fast path:\n{stderr_a}"
    );
    server_a.verify().await;

    // Part B: legacy empty-deps row with unbundled required dep recovers cleanly on cold mutable install.
    let server_b = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server_b.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server_b.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_b)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server_b)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_b)
        .await;

    let project_b = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"{alpha_url}"}}}}"#
    ));
    project_b.write_file(".npmrc", &format!("registry={}/\n", server_b.uri()));
    support::lpm(&project_b).args(INSTALL).assert().success();

    // Strip helper from lpm.lock to simulate a legacy empty-deps tarball row.
    let lock_path = project_b.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    lf.packages.retain(|p| p.name == "alpha");
    for p in &mut lf.packages {
        p.dependencies.clear();
        p.dependency_targets.clear();
    }
    lf.write_all(&lock_path).unwrap();

    evict_all_install_state(&project_b);
    support::lpm(&project_b).args(INSTALL).assert().success();
    let repaired_lock = project_b.read_file("lpm.lock");
    assert!(
        repaired_lock.contains("name = \"helper\""),
        "cold mutable install must recover missing transitive dep into lpm.lock:\n{repaired_lock}"
    );
}

#[tokio::test]
async fn scoped_removal_override_only_exempts_matching_parent_tarball_and_hits_up_to_date() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    // 1. `"other>helper": "-"` must NOT suppress missing `helper` for `alpha`.
    let project_unrelated = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"{alpha_url}"}},"overrides":{{"other>helper":"-"}}}}"#
    ));
    project_unrelated.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_unrelated)
        .args(INSTALL)
        .assert()
        .success();
    let lock_path = project_unrelated.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    lf.packages.retain(|p| p.name == "alpha");
    for p in &mut lf.packages {
        p.dependencies.clear();
        p.dependency_targets.clear();
    }
    lf.write_all(&lock_path).unwrap();
    evict_all_install_state(&project_unrelated);
    let ci_fail = support::lpm(&project_unrelated)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !ci_fail.status.success(),
        "unrelated `other>helper: -` must not suppress missing helper for alpha:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_fail.stdout),
        String::from_utf8_lossy(&ci_fail.stderr)
    );

    // 2. `"alpha>helper": "-"` removes helper for alpha and subsequent install hits up-to-date.
    let project_scoped = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"{alpha_url}"}},"overrides":{{"alpha>helper":"-"}}}}"#
    ));
    project_scoped.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_scoped)
        .args(INSTALL)
        .assert()
        .success();
    let repeat = support::lpm(&project_scoped)
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        repeat.status.success(),
        "{}",
        String::from_utf8_lossy(&repeat.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&repeat.stdout).unwrap();
    assert_eq!(
        parsed
            .get("up_to_date")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "project with matching removal override should hit up-to-date: {parsed}"
    );
}

#[tokio::test]
async fn optional_remote_tarball_with_unsupported_nested_workspace_dep_skips_cleanly_in_install() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let good_tgz = make_tarball("good", "1.0.0");
    let good_url = format!("{}/good/-/good-1.0.0.tgz", server.uri());
    let opt_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "opt-bad",
        "version": "1.0.0",
        "dependencies": {
            "beta": "^1.0.0",
            "zzz": "workspace:*"
        }
    }));
    let opt_url = format!("{}/opt-bad.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/good"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "good",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "good",
                    "version": "1.0.0",
                    "dist": { "tarball": good_url, "integrity": compute_integrity(&good_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/good/-/good-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(good_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/opt-bad.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(opt_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"good":"1.0.0"}},"optionalDependencies":{{"opt-bad":"{opt_url}"}}}}"#
    ));
    project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project).args(INSTALL).assert().success();

    assert!(project.file_exists("node_modules/good/package.json"));
    assert!(!project.file_exists("node_modules/opt-bad/package.json"));
    let lockfile = project.read_file("lpm.lock");
    assert!(
        !lockfile.contains("lpm-archive-") && !lockfile.contains("name = \"beta\""),
        "skipped optional tarball must not leak synthetic roots into lpm.lock:\n{lockfile}"
    );
}

#[tokio::test]
async fn pubgrub_lagging_listing_recovers_locked_version_end_to_end() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let pkg_100 = make_tarball("pkg", "1.0.0");
    let pkg_110 = make_tarball("pkg", "1.1.0");
    let beta_tgz = make_tarball("beta", "1.0.0");
    let pkg_100_url = format!("{}/pkg/-/pkg-1.0.0.tgz", server.uri());
    let pkg_110_url = format!("{}/pkg/-/pkg-1.1.0.tgz", server.uri());
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", server.uri());

    let pkg_110_doc = serde_json::json!({
        "name": "pkg",
        "version": "1.1.0",
        "dependencies": {},
        "dist": {
            "tarball": pkg_110_url,
            "integrity": compute_integrity(&pkg_110)
        }
    });
    let full_listing = serde_json::json!({
        "name": "pkg",
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": "pkg",
                "version": "1.0.0",
                "dependencies": {},
                "dist": { "tarball": pkg_100_url, "integrity": compute_integrity(&pkg_100) }
            },
            "1.1.0": pkg_110_doc
        }
    });
    let lagging_listing = serde_json::json!({
        "name": "pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "pkg",
                "version": "1.0.0",
                "dependencies": {},
                "dist": { "tarball": pkg_100_url, "integrity": compute_integrity(&pkg_100) }
            }
        }
    });
    let pkg_meta = std::sync::Arc::new(std::sync::Mutex::new(Some(full_listing)));

    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(SwappableJson(std::sync::Arc::clone(&pkg_meta)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/1.1.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pkg_110_doc))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/-/pkg-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(pkg_100)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/-/pkg-1.1.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(pkg_110)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "beta",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "beta",
                    "version": "1.0.0",
                    "dependencies": {},
                    "dist": { "tarball": beta_url, "integrity": compute_integrity(&beta_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"pkg":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project).args(INSTALL).assert().success();
    assert!(
        project
            .read_file("lpm.lock")
            .contains("version = \"1.1.0\"")
    );

    // Lagging listing omits 1.1.0; adding beta under LPM_RESOLVER=pubgrub must
    // recover 1.1.0 via `/pkg/1.1.0` and keep it instead of downgrading to 1.0.0.
    *pkg_meta.lock().unwrap() = Some(lagging_listing);
    project.write_file(
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"pkg":"^1.0.0","beta":"1.0.0"}}"#,
    );
    evict_all_install_state(&project);
    support::lpm(&project)
        .env("LPM_RESOLVER", "pubgrub")
        .args(INSTALL)
        .assert()
        .success();

    let lockfile = project.read_file("lpm.lock");
    assert!(
        lockfile.contains("version = \"1.1.0\"")
            && !lockfile.contains("name = \"pkg\"\nversion = \"1.0.0\""),
        "pubgrub must recover locked 1.1.0 instead of silently downgrading:\n{lockfile}"
    );
    let installed_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("node_modules/pkg/package.json")).unwrap();
    assert_eq!(installed_pkg["version"], "1.1.0");
}

#[tokio::test]
async fn signed_sha1_to_sha512_upgrade_updates_lockfile_and_passes_ci_signatures() {
    let registry = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new();
    registry.with_registry_signing_keys(&signer).await;

    let pinned_tgz = make_tarball("pinned", "1.0.0");
    let beta_tgz = make_tarball("beta", "1.0.0");
    let pinned_sha1 = sha1_of(&pinned_tgz);
    let pinned_sha512 = compute_integrity(&pinned_tgz);

    let mut pinned_meta = registry.package_metadata("pinned", "1.0.0", &pinned_tgz);
    pinned_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(pinned_sha512);
    pinned_meta["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("pinned", "1.0.0", &pinned_sha512)]);
    registry
        .with_package_metadata("pinned", "1.0.0", &pinned_tgz, pinned_meta.clone())
        .await;

    let beta_sha512 = compute_integrity(&beta_tgz);
    let mut beta_meta = registry.package_metadata("beta", "1.0.0", &beta_tgz);
    beta_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(beta_sha512);
    beta_meta["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("beta", "1.0.0", &beta_sha512)]);
    registry
        .with_package_metadata("beta", "1.0.0", &beta_tgz, beta_meta.clone())
        .await;
    registry
        .with_batch_metadata(vec![pinned_meta, beta_meta])
        .await;

    let project = single_project();
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Rewrite pinned's lockfile integrity back to sha1 (and strip signature) to
    // simulate an existing lockfile row pinned at sha1 while the registry
    // publishes + signs sha512.
    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    for p in &mut lf.packages {
        if p.name == "pinned" {
            p.integrity = Some(pinned_sha1.clone());
            p.registry_signatures.clear();
        }
    }
    lf.write_all(&lock_path).unwrap();
    evict_all_install_state(&project);

    // Installing `beta` triggers re-resolution; pinned must verify both sha1
    // and sha512, upgrade lpm.lock to sha512, and keep the valid sha512 signature.
    project.write_file(
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"1.0.0","beta":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    let upgraded_lock = project.read_file("lpm.lock");
    assert!(
        upgraded_lock.contains(&pinned_sha512) && !upgraded_lock.contains(&pinned_sha1),
        "signed sha1 -> sha512 upgrade must write sha512 into lpm.lock:\n{upgraded_lock}"
    );

    // Subsequent `lpm ci` with `signatures = true` must succeed.
    forget_install(&project);
    lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
}

#[tokio::test]
async fn ranged_and_competing_removal_overrides_exempt_tarball_replay() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    for (label, overrides_json) in [
        ("ranged name removal", r#"{"helper@^1.0.0":"-"}"#),
        ("ranged path removal", r#"{"alpha>helper@^1.0.0":"-"}"#),
        (
            "global removal with unrelated ranged keep",
            r#"{"helper":"-","helper@^2.0.0":"2.0.1"}"#,
        ),
    ] {
        let project = TempProject::empty(&format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"{alpha_url}"}},"overrides":{overrides_json}}}"#
        ));
        project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
        support::lpm(&project).args(INSTALL).assert().success();
        evict_all_install_state(&project);
        let ci = support::lpm(&project)
            .args(["ci", "--no-skills", "--no-security-summary"])
            .output()
            .unwrap();
        assert!(
            ci.status.success(),
            "{label} must pass cold lpm ci:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ci.stdout),
            String::from_utf8_lossy(&ci.stderr)
        );
    }
}

#[tokio::test]
async fn cold_replay_detects_missing_auto_installed_required_peer_and_unsupported_nested_dep() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Part A: Required peerDependency with autoInstallPeers=true.
    let server_a = MockServer::start().await;
    let peer_tgz = make_tarball("peer-dep", "1.0.0");
    let peer_url = format!("{}/peer-dep/-/peer-dep-1.0.0.tgz", server_a.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "peerDependencies": { "peer-dep": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server_a.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_a)
        .await;
    Mock::given(method("GET"))
        .and(path("/peer-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "peer-dep",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "peer-dep",
                    "version": "1.0.0",
                    "dist": { "tarball": peer_url, "integrity": compute_integrity(&peer_tgz) }
                }
            }
        })))
        .mount(&server_a)
        .await;
    Mock::given(method("GET"))
        .and(path("/peer-dep/-/peer-dep-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(peer_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server_a)
        .await;

    let project_a = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"alpha":"{alpha_url}"}}}}"#
    ));
    project_a.write_file(".npmrc", &format!("registry={}/\n", server_a.uri()));
    support::lpm(&project_a).args(INSTALL).assert().success();

    // Strip peer-dep from lpm.lock to simulate a legacy empty-deps tarball row.
    let lock_path_a = project_a.path().join("lpm.lock");
    let mut lf_a = lpm_lockfile::Lockfile::read_fast(&lock_path_a).unwrap();
    lf_a.packages.retain(|p| p.name == "alpha");
    lf_a.ambient_peer_installs.clear();
    lf_a.root_resolutions.remove("peer-dep");
    for p in &mut lf_a.packages {
        p.peers.clear();
        p.peer_edges.clear();
        p.peer_targets.clear();
    }
    lf_a.write_all(&lock_path_a).unwrap();

    // Cold `lpm ci` must reject the missing auto-installed required peer and
    // leave node_modules untouched (no partial link before validation).
    evict_all_install_state(&project_a);
    let ci_a = support::lpm(&project_a)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(!ci_a.status.success());
    assert!(
        !project_a.file_exists("node_modules/alpha/package.json"),
        "frozen replay failure must not partially mutate node_modules"
    );

    // Cold mutable `lpm install` must recover and install `peer-dep`.
    evict_all_install_state(&project_a);
    support::lpm(&project_a).args(INSTALL).assert().success();
    assert!(
        project_a
            .read_file("lpm.lock")
            .contains("name = \"peer-dep\"")
    );

    // Part B: Unsupported nested dep (`workspace:*`) inside a required tarball
    // with an empty legacy lockfile row must fail closed on cold mutable install.
    let server_b = MockServer::start().await;
    let good_zero = make_tarball_with_manifest(serde_json::json!({
        "name": "bad-tar",
        "version": "1.0.0"
    }));
    let bad_nested = make_tarball_with_manifest(serde_json::json!({
        "name": "bad-tar",
        "version": "1.0.0",
        "dependencies": { "zzz": "workspace:*" }
    }));
    let bad_sri = compute_integrity(&bad_nested);
    let tar_url_b = format!("{}/bad-tar.tgz", server_b.uri());
    let tar_bytes_b = std::sync::Arc::new(std::sync::Mutex::new(good_zero));
    Mock::given(method("GET"))
        .and(path("/bad-tar.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&tar_bytes_b)))
        .mount(&server_b)
        .await;

    let project_b = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"bad-tar":"{tar_url_b}"}}}}"#
    ));
    support::lpm(&project_b).args(INSTALL).assert().success();

    // Update lockfile integrity to match the archive that has `zzz: workspace:*`
    // (simulating a legacy lockfile that pinned the archive without extracting deps).
    let lock_path_b = project_b.path().join("lpm.lock");
    let mut lf_b = lpm_lockfile::Lockfile::read_fast(&lock_path_b).unwrap();
    for p in &mut lf_b.packages {
        if p.name == "bad-tar" {
            p.integrity = Some(bad_sri.clone());
        }
    }
    lf_b.write_all(&lock_path_b).unwrap();
    *tar_bytes_b.lock().unwrap() = bad_nested;
    evict_all_install_state(&project_b);

    let out_b = support::lpm(&project_b).args(INSTALL).output().unwrap();
    assert!(
        !out_b.status.success(),
        "cold mutable install must fail closed on unsupported nested workspace:* dep:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
}

#[tokio::test]
async fn multi_hash_zero_dep_remote_tarball_replays_cleanly() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "multi-tar",
        "version": "1.0.0"
    }));
    let sha1 = sha1_of(&tgz);
    let sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tgz).to_string();
    let sha512 = compute_integrity(&tgz);
    let url = format!("{}/multi-tar.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/multi-tar.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    for multi_pin in [format!("{sha1} {sha512}"), format!("{sha1} {sha256}")] {
        let project = TempProject::empty(&format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"multi-tar":"{url}"}}}}"#
        ));
        support::lpm(&project).args(INSTALL).assert().success();

        let lock_path = project.path().join("lpm.lock");
        let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
        for p in &mut lf.packages {
            if p.name == "multi-tar" {
                p.integrity = Some(multi_pin.clone());
            }
        }
        lf.write_all(&lock_path).unwrap();
        evict_all_install_state(&project);

        let out = support::lpm(&project).args(INSTALL).output().unwrap();
        assert!(
            out.status.success(),
            "multi-hash zero-dep remote tarball ({multi_pin}) must replay cleanly:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(project.file_exists("node_modules/multi-tar/package.json"));
    }
}

#[tokio::test]
async fn alias_rename_and_catalog_unchanged_tarball_fragment_still_enforce_locked_sha512() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "frag-pkg",
        "version": "1.0.0"
    }));
    let beta_tgz = make_tarball("beta", "1.0.0");
    let sha1 = sha1_of(&tgz);
    let real_sha512 = compute_integrity(&tgz);
    let other_sha512 = compute_integrity(b"different-recorded-archive");
    let url = format!("{}/frag-pkg.tgz", server.uri());
    let beta_url = format!("{}/beta/-/beta-1.0.0.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/frag-pkg.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "beta",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "beta",
                    "version": "1.0.0",
                    "dist": { "tarball": beta_url, "integrity": compute_integrity(&beta_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(beta_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    // 1. Renaming alias `"frag-pkg"` -> `"renamed"` with the exact same `#sha1-`
    // fragment must STILL enforce the recorded sha512 in lpm.lock.
    let project_alias = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"frag-pkg":"{url}#{sha1}"}}}}"#
    ));
    project_alias.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_alias)
        .args(INSTALL)
        .assert()
        .success();
    let tampered_lock = project_alias
        .read_file("lpm.lock")
        .replace(&real_sha512, &other_sha512);
    project_alias.write_file("lpm.lock", &tampered_lock);
    project_alias.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"renamed":"{url}#{sha1}"}}}}"#
        ),
    );
    evict_all_install_state(&project_alias);
    let alias_out = support::lpm(&project_alias).args(INSTALL).output().unwrap();
    assert!(
        !alias_out.status.success(),
        "alias rename with unchanged #sha1- fragment must still enforce locked sha512:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&alias_out.stdout),
        String::from_utf8_lossy(&alias_out.stderr)
    );

    // 2. Unchanged `catalog:` pointing to `url#sha1` must STILL enforce locked sha512.
    let project_cat = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","catalogs":{{"default":{{"frag-pkg":"{url}#{sha1}"}}}},"dependencies":{{"frag-pkg":"catalog:"}}}}"#
    ));
    project_cat.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_cat).args(INSTALL).assert().success();
    let tampered_cat_lock = project_cat
        .read_file("lpm.lock")
        .replace(&real_sha512, &other_sha512);
    project_cat.write_file("lpm.lock", &tampered_cat_lock);
    project_cat.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","catalogs":{{"default":{{"frag-pkg":"{url}#{sha1}"}}}},"dependencies":{{"frag-pkg":"catalog:","beta":"1.0.0"}}}}"#
        ),
    );
    evict_all_install_state(&project_cat);
    let cat_out = support::lpm(&project_cat).args(INSTALL).output().unwrap();
    assert!(
        !cat_out.status.success(),
        "unchanged catalog: tarball fragment must still enforce locked sha512:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cat_out.stdout),
        String::from_utf8_lossy(&cat_out.stderr)
    );
}

#[tokio::test]
async fn offline_replay_accepts_matching_sha512_fragment_over_cached_sha256_lock_pin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tgz = make_tarball("offline-sha512", "1.0.0");
    let good_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &tgz).to_string();
    let good_sha512 = compute_integrity(&tgz);
    let url = format!("{}/offline-sha512.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/offline-sha512.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    // Install once with `#sha256-GOOD` so the store holds the canonical sha512
    // object AND a checked_pin mapping `sha256-GOOD -> sha512-GOOD`.
    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"offline-sha512":"{url}#{good_sha256}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();

    // Rewrite lockfile row integrity to `sha256-GOOD` while manifest + importer
    // snapshot declare `#sha512-GOOD` (canonical sha512 matching stored object).
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"offline-sha512":"{url}#{good_sha512}"}}}}"#
        ),
    );
    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    if let Some(imp) = lf.importers.get_mut(".") {
        imp.dependencies
            .insert("offline-sha512".to_owned(), format!("{url}#{good_sha512}"));
    }
    for p in &mut lf.packages {
        if p.name == "offline-sha512" {
            p.integrity = Some(good_sha256.clone());
        }
    }
    lf.write_all(&lock_path).unwrap();
    forget_install(&project);

    let out = support::lpm(&project)
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "offline replay must accept canonical #sha512- fragment matching cached object over sha256 lockfile pin:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(project.file_exists("node_modules/offline-sha512/package.json"));
}

#[tokio::test]
async fn non_matching_ranged_and_overridden_keep_rules_do_not_exempt_tarball_replay() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server.uri());
    let alpha_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_url = format!("{}/alpha.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/alpha.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    for (label, overrides) in [
        (
            "disjoint removal range",
            serde_json::json!({ "helper@^9.0.0": "-" }),
        ),
        (
            "global removal preempted by matching ranged keep",
            serde_json::json!({ "helper": "-", "helper@^1.0.0": "1.0.0" }),
        ),
    ] {
        let project = TempProject::empty(
            &serde_json::json!({
                "name": "consumer",
                "version": "1.0.0",
                "dependencies": { "alpha": alpha_url },
                "overrides": overrides
            })
            .to_string(),
        );
        project.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
        support::lpm(&project).args(INSTALL).assert().success();
        assert!(
            project.read_file("lpm.lock").contains("name = \"helper\""),
            "{label}: fresh install should install helper"
        );

        // Strip `helper` from the lockfile to simulate a stale empty-deps row.
        let lock_path = project.path().join("lpm.lock");
        let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
        lf.packages.retain(|p| p.name != "helper");
        for p in &mut lf.packages {
            p.dependencies.clear();
            p.dependency_targets.clear();
        }
        lf.write_all(&lock_path).unwrap();
        forget_install(&project);

        let ci_out = support::lpm(&project)
            .args(["ci", "--no-skills", "--no-security-summary"])
            .output()
            .unwrap();
        assert!(
            !ci_out.status.success(),
            "{label}: lpm ci must NOT exempt missing helper@^1.0.0:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ci_out.stdout),
            String::from_utf8_lossy(&ci_out.stderr)
        );
    }
}

#[tokio::test]
async fn optional_foreign_platform_tarball_replays_cleanly_warm_and_cold() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let foreign_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "foreign-opt",
        "version": "1.0.0",
        "os": ["nonexistent-os-platform"],
        "dependencies": { "never-needed": "^1.0.0" },
        "peerDependencies": { "react": "^18.0.0" }
    }));
    let foreign_url = format!("{}/foreign-opt.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/foreign-opt.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(foreign_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","optionalDependencies":{{"foreign-opt":"{foreign_url}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();
    assert!(
        project
            .read_file("lpm.lock")
            .contains("name = \"foreign-opt\""),
        "optional foreign-platform tarball should be recorded in lpm.lock"
    );

    // Warm `lpm ci` must succeed.
    forget_install(&project);
    let warm_ci = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        warm_ci.status.success(),
        "warm lpm ci must accept optional foreign-platform tarball:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_ci.stdout),
        String::from_utf8_lossy(&warm_ci.stderr)
    );

    // Cold `lpm ci` (empty store) must also succeed.
    evict_all_install_state(&project);
    let cold_ci = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        cold_ci.status.success(),
        "cold lpm ci must accept optional foreign-platform tarball:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold_ci.stdout),
        String::from_utf8_lossy(&cold_ci.stderr)
    );
}

#[tokio::test]
async fn optional_unsupported_nested_dep_inside_tarball_fails_replay_validation() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct SwappableBytes(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl wiremock::Respond for SwappableBytes {
        fn respond(&self, _req: &wiremock::Request) -> ResponseTemplate {
            let bytes = self.0.lock().unwrap().clone();
            ResponseTemplate::new(200)
                .set_body_bytes(bytes)
                .insert_header("content-type", "application/octet-stream")
        }
    }

    let server = MockServer::start().await;
    let clean_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "bad-opt-nested",
        "version": "1.0.0"
    }));
    let bad_nested_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "bad-opt-nested",
        "version": "1.0.0",
        "optionalDependencies": { "helper": "workspace:*" }
    }));
    let bad_sri = compute_integrity(&bad_nested_tgz);
    let url = format!("{}/bad-opt-nested.tgz", server.uri());
    let shared = std::sync::Arc::new(std::sync::Mutex::new(clean_tgz));

    Mock::given(method("GET"))
        .and(path("/bad-opt-nested.tgz"))
        .respond_with(SwappableBytes(std::sync::Arc::clone(&shared)))
        .mount(&server)
        .await;

    let project = TempProject::empty(&format!(
        r#"{{"name":"consumer","version":"1.0.0","dependencies":{{"bad-opt-nested":"{url}"}}}}"#
    ));
    support::lpm(&project).args(INSTALL).assert().success();

    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    for p in &mut lf.packages {
        if p.name == "bad-opt-nested" {
            p.integrity = Some(bad_sri.clone());
        }
    }
    lf.write_all(&lock_path).unwrap();
    *shared.lock().unwrap() = bad_nested_tgz;
    evict_all_install_state(&project);

    let ci_out = support::lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !ci_out.status.success(),
        "lpm ci must fail replay validation for archive declaring optionalDependencies workspace:*:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );
}

#[tokio::test]
async fn offline_replay_respects_removal_overrides_and_rejects_unbundled_archives() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let helper_tgz = make_tarball("helper", "1.0.0");
    let helper_url = format!("{}/helper/-/helper-1.0.0.tgz", server.uri());
    let peer_tgz = make_tarball("peer-dep", "1.0.0");
    let peer_url = format!("{}/peer-dep/-/peer-dep-1.0.0.tgz", server.uri());

    let alpha_dep_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha-dep",
        "version": "1.0.0",
        "dependencies": { "helper": "^1.0.0" }
    }));
    let alpha_peer_tgz = make_tarball_with_manifest(serde_json::json!({
        "name": "alpha-peer",
        "version": "1.0.0",
        "peerDependencies": { "peer-dep": "^1.0.0" }
    }));
    let alpha_dep_url = format!("{}/alpha-dep.tgz", server.uri());
    let alpha_peer_url = format!("{}/alpha-peer.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/alpha-dep.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_dep_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha-peer.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(alpha_peer_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "helper",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "helper",
                    "version": "1.0.0",
                    "dist": { "tarball": helper_url, "integrity": compute_integrity(&helper_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/helper/-/helper-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(helper_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/peer-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "peer-dep",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "peer-dep",
                    "version": "1.0.0",
                    "dist": { "tarball": peer_url, "integrity": compute_integrity(&peer_tgz) }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/peer-dep/-/peer-dep-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(peer_tgz)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&server)
        .await;

    // 1. `--offline` accepts a cached remote tarball whose dependency was removed by `"-"` override.
    let project_ov = TempProject::empty(
        &serde_json::json!({
            "name": "consumer",
            "version": "1.0.0",
            "dependencies": { "alpha-dep": alpha_dep_url },
            "overrides": { "alpha-dep>helper@^1.0.0": "-" }
        })
        .to_string(),
    );
    project_ov.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_ov).args(INSTALL).assert().success();
    forget_install(&project_ov);
    let offline_ov = support::lpm(&project_ov)
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        offline_ov.status.success(),
        "--offline must accept remote tarball whose dep is removed by override:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&offline_ov.stdout),
        String::from_utf8_lossy(&offline_ov.stderr)
    );
    assert!(project_ov.file_exists("node_modules/alpha-dep/package.json"));

    // 2. `--offline` and `--offline --frozen-lockfile` reject cached archive missing required dep.
    let project_missing_dep = TempProject::empty(
        &serde_json::json!({
            "name": "consumer",
            "version": "1.0.0",
            "dependencies": { "alpha-dep": alpha_dep_url }
        })
        .to_string(),
    );
    project_missing_dep.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_missing_dep)
        .args(INSTALL)
        .assert()
        .success();
    let lock_dep = project_missing_dep.path().join("lpm.lock");
    let mut lf_dep = lpm_lockfile::Lockfile::read_fast(&lock_dep).unwrap();
    lf_dep.packages.retain(|p| p.name != "helper");
    for p in &mut lf_dep.packages {
        p.dependencies.clear();
        p.dependency_targets.clear();
    }
    lf_dep.write_all(&lock_dep).unwrap();
    forget_install(&project_missing_dep);

    for args in [
        vec![
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ],
        vec![
            "install",
            "--offline",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ],
    ] {
        let out = support::lpm(&project_missing_dep)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "offline replay ({args:?}) must reject cached archive missing required dep:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. `--offline` rejects cached archive missing required auto-installed peer.
    let project_missing_peer = TempProject::empty(
        &serde_json::json!({
            "name": "consumer",
            "version": "1.0.0",
            "dependencies": { "alpha-peer": alpha_peer_url }
        })
        .to_string(),
    );
    project_missing_peer.write_file(".npmrc", &format!("registry={}/\n", server.uri()));
    support::lpm(&project_missing_peer)
        .args(INSTALL)
        .assert()
        .success();
    let lock_peer = project_missing_peer.path().join("lpm.lock");
    let mut lf_peer = lpm_lockfile::Lockfile::read_fast(&lock_peer).unwrap();
    lf_peer.packages.retain(|p| p.name != "peer-dep");
    lf_peer.root_resolutions.remove("peer-dep");
    for p in &mut lf_peer.packages {
        p.peers.clear();
        p.peer_edges.clear();
        p.peer_targets.clear();
    }
    lf_peer.write_all(&lock_peer).unwrap();
    forget_install(&project_missing_peer);

    let out_peer = support::lpm(&project_missing_peer)
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        !out_peer.status.success(),
        "--offline must reject cached archive missing required auto-installed peer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_peer.stdout),
        String::from_utf8_lossy(&out_peer.stderr)
    );
}

#[tokio::test]
async fn signed_sha1_upgrades_to_signed_sha256_and_multi_hash_and_passes_ci_signatures() {
    let pinned_tgz = make_tarball("pinned", "1.0.0");
    let beta_tgz = make_tarball("beta", "1.0.0");
    let pinned_sha1 = sha1_of(&pinned_tgz);
    let pinned_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, &pinned_tgz).to_string();
    let pinned_sha512 = compute_integrity(&pinned_tgz);
    let pinned_multi = format!("{pinned_sha256} {pinned_sha512}");
    let beta_sha512 = compute_integrity(&beta_tgz);

    for (label, target_sri) in [
        ("signed sha256", pinned_sha256.as_str()),
        ("signed multi-hash sha256+sha512", pinned_multi.as_str()),
    ] {
        let registry = MockRegistry::start().await;
        let signer = RegistrySigningFixture::new();
        registry.with_registry_signing_keys(&signer).await;

        let mut pinned_meta = registry.package_metadata("pinned", "1.0.0", &pinned_tgz);
        pinned_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(target_sri);
        pinned_meta["versions"]["1.0.0"]["dist"]["signatures"] =
            serde_json::json!([signer.signature_json("pinned", "1.0.0", target_sri)]);
        registry
            .with_package_metadata("pinned", "1.0.0", &pinned_tgz, pinned_meta.clone())
            .await;

        let mut beta_meta = registry.package_metadata("beta", "1.0.0", &beta_tgz);
        beta_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(beta_sha512);
        beta_meta["versions"]["1.0.0"]["dist"]["signatures"] =
            serde_json::json!([signer.signature_json("beta", "1.0.0", &beta_sha512)]);
        registry
            .with_package_metadata("beta", "1.0.0", &beta_tgz, beta_meta.clone())
            .await;
        registry
            .with_batch_metadata(vec![pinned_meta, beta_meta])
            .await;

        let project = single_project();
        let lpm_dir = project.home().join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

        lpm_with_registry(&project, &registry.url())
            .args(INSTALL)
            .assert()
            .success();

        // Rewrite pinned's lockfile integrity back to sha1 (and strip signature).
        let lock_path = project.path().join("lpm.lock");
        let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
        for p in &mut lf.packages {
            if p.name == "pinned" {
                p.integrity = Some(pinned_sha1.clone());
                p.registry_signatures.clear();
            }
        }
        lf.write_all(&lock_path).unwrap();
        evict_all_install_state(&project);

        // Add beta so re-resolution runs `AlsoVerify` on `pinned`.
        project.write_file(
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"1.0.0","beta":"1.0.0"}}"#,
        );
        let install_out = lpm_with_registry(&project, &registry.url())
            .args(INSTALL)
            .output()
            .unwrap();
        assert!(
            install_out.status.success(),
            "{label}: upgrade install must succeed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&install_out.stdout),
            String::from_utf8_lossy(&install_out.stderr)
        );

        let upgraded_lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
        let pinned_row = upgraded_lf
            .packages
            .iter()
            .find(|p| p.name == "pinned")
            .unwrap();
        assert_eq!(
            pinned_row.integrity.as_deref(),
            Some(target_sri),
            "{label}: lockfile must preserve exact signed integrity string"
        );
        assert!(
            !pinned_row.registry_signatures.is_empty(),
            "{label}: lockfile must retain registry signatures"
        );

        // Warm `lpm ci` with `signatures = true` must succeed.
        forget_install(&project);
        let warm_ci = lpm_with_registry(&project, &registry.url())
            .args(["ci", "--no-skills", "--no-security-summary"])
            .output()
            .unwrap();
        assert!(
            warm_ci.status.success(),
            "{label}: warm lpm ci with signatures = true must succeed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&warm_ci.stdout),
            String::from_utf8_lossy(&warm_ci.stderr)
        );

        // Cold `lpm ci` (empty store) with `signatures = true` must also succeed.
        evict_all_install_state(&project);
        let cold_ci = lpm_with_registry(&project, &registry.url())
            .args(["ci", "--no-skills", "--no-security-summary"])
            .output()
            .unwrap();
        assert!(
            cold_ci.status.success(),
            "{label}: cold lpm ci with signatures = true must succeed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&cold_ci.stdout),
            String::from_utf8_lossy(&cold_ci.stderr)
        );
    }
}

#[tokio::test]
async fn warm_cache_signed_sha1_to_sha512_upgrade_passes_without_cache_eviction() {
    let registry = MockRegistry::start().await;
    let signer = RegistrySigningFixture::new();
    registry.with_registry_signing_keys(&signer).await;

    let pinned_tgz = make_tarball("pinned", "1.0.0");
    let beta_tgz = make_tarball("beta", "1.0.0");
    let pinned_sha1 = sha1_of(&pinned_tgz);
    let pinned_sha512 = compute_integrity(&pinned_tgz);
    let beta_sha512 = compute_integrity(&beta_tgz);

    let mut pinned_meta = registry.package_metadata("pinned", "1.0.0", &pinned_tgz);
    pinned_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(pinned_sha512);
    pinned_meta["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("pinned", "1.0.0", &pinned_sha512)]);
    registry
        .with_package_metadata("pinned", "1.0.0", &pinned_tgz, pinned_meta.clone())
        .await;

    let mut beta_meta = registry.package_metadata("beta", "1.0.0", &beta_tgz);
    beta_meta["versions"]["1.0.0"]["dist"]["integrity"] = serde_json::json!(beta_sha512);
    beta_meta["versions"]["1.0.0"]["dist"]["signatures"] =
        serde_json::json!([signer.signature_json("beta", "1.0.0", &beta_sha512)]);
    registry
        .with_package_metadata("beta", "1.0.0", &beta_tgz, beta_meta.clone())
        .await;
    registry
        .with_batch_metadata(vec![pinned_meta, beta_meta])
        .await;

    let project = single_project();
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(lpm_dir.join("config.toml"), "signatures = true\n").unwrap();

    // Populate warm metadata cache + store.
    lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .assert()
        .success();

    // Downgrade lockfile row to unsigned sha1 WITHOUT evicting the warm
    // metadata cache or store.
    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_fast(&lock_path).unwrap();
    for p in &mut lf.packages {
        if p.name == "pinned" {
            p.integrity = Some(pinned_sha1.clone());
            p.registry_signatures.clear();
        }
    }
    lf.write_all(&lock_path).unwrap();

    // Adding `beta` must NOT freeze the unsigned `sha1` row via incremental
    // resolution; it must upgrade `pinned` to signed `sha512` using the warm
    // cache and pass subsequent `lpm ci`.
    project.write_file(
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"pinned":"1.0.0","beta":"1.0.0"}}"#,
    );
    let out = lpm_with_registry(&project, &registry.url())
        .args(INSTALL)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "warm-cache signed sha1 -> sha512 upgrade must succeed without cache eviction:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let upgraded_lock = project.read_file("lpm.lock");
    assert!(
        upgraded_lock.contains(&pinned_sha512) && !upgraded_lock.contains(&pinned_sha1),
        "warm-cache upgrade must write sha512 into lpm.lock:\n{upgraded_lock}"
    );

    forget_install(&project);
    let ci_out = lpm_with_registry(&project, &registry.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci_out.status.success(),
        "subsequent lpm ci with signatures = true must pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );
}

#[tokio::test]
async fn mirror_switch_retains_locked_version_enforces_integrity_and_supports_replace_registry_host()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let registry_a = MockRegistry::start().await;
    let mirror_b = MockRegistry::start().await;

    let tarball_v1 = make_tarball("mirror-pkg", "1.0.0");
    let tarball_v1_sri = compute_integrity(&tarball_v1);
    let tarball_v2 = make_tarball("mirror-pkg", "1.1.0");
    let tarball_v2_sri = compute_integrity(&tarball_v2);

    // Registry A serves 1.0.0.
    registry_a
        .with_package("mirror-pkg", "1.0.0", &tarball_v1)
        .await;

    // Mirror B serves BOTH 1.0.0 (with dist.tarball pointing at registry_a!) and 1.1.0.
    let mirror_prefix = "/artifactory/api/npm/virtual";
    let mirror_b_url = format!("{}{mirror_prefix}", mirror_b.url());
    Mock::given(method("GET"))
        .and(path(format!("{mirror_prefix}/mirror-pkg")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "mirror-pkg",
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": {
                    "name": "mirror-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/mirror-pkg/-/mirror-pkg-1.0.0.tgz", registry_a.url()),
                        "integrity": tarball_v1_sri,
                    }
                },
                "1.1.0": {
                    "name": "mirror-pkg",
                    "version": "1.1.0",
                    "dist": {
                        "tarball": format!("{mirror_b_url}/mirror-pkg/-/mirror-pkg-1.1.0.tgz"),
                        "integrity": tarball_v2_sri,
                    }
                }
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00.000Z",
                "1.1.0": "2024-02-01T00:00:00.000Z"
            }
        })))
        .mount(mirror_b.server())
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "{mirror_prefix}/mirror-pkg/-/mirror-pkg-1.0.0.tgz"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball_v1.clone())
                .insert_header("content-type", "application/octet-stream"),
        )
        .expect(1)
        .mount(mirror_b.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"mirror-switch","version":"1.0.0","dependencies":{"mirror-pkg":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry_a.url()));

    support::lpm(&project).args(INSTALL).assert().success();
    assert!(
        project
            .read_file("lpm.lock")
            .contains("version = \"1.0.0\"")
    );

    // Switch to mirror B with replace-registry-host=always and evict local cache/store.
    evict_all_install_state(&project);
    project.write_file(
        ".npmrc",
        &format!("registry={mirror_b_url}/\nreplace-registry-host=always\n"),
    );

    let switched = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run install after mirror switch");
    assert!(
        switched.status.success(),
        "mirror switch install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&switched.stdout),
        String::from_utf8_lossy(&switched.stderr)
    );

    let updated_lock = project.read_file("lpm.lock");
    assert!(
        updated_lock.contains("version = \"1.0.0\"")
            && !updated_lock.contains("version = \"1.1.0\""),
        "mirror switch must retain locked 1.0.0 instead of silently upgrading to 1.1.0:\n{updated_lock}"
    );
    assert!(
        updated_lock.contains(&mirror_b_url),
        "updated lockfile should record mirror B source:\n{updated_lock}"
    );
}

#[tokio::test]
async fn mirror_switch_refuses_tampered_tarball_for_locked_version() {
    let registry_a = MockRegistry::start().await;
    let mirror_b = MockRegistry::start().await;

    let original_tarball = make_tarball("tamper-pkg", "1.0.0");
    let tampered_tarball = support::mock_registry::make_tarball_with_files(
        "tamper-pkg",
        "1.0.0",
        &[("evil.js", b"console.log('tampered');\n")],
    );
    assert_ne!(
        compute_integrity(&original_tarball),
        compute_integrity(&tampered_tarball)
    );

    registry_a
        .with_package("tamper-pkg", "1.0.0", &original_tarball)
        .await;
    mirror_b
        .with_package("tamper-pkg", "1.0.0", &tampered_tarball)
        .await;

    let project = TempProject::empty(
        r#"{"name":"mirror-tamper","version":"1.0.0","dependencies":{"tamper-pkg":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry_a.url()));
    support::lpm(&project).args(INSTALL).assert().success();

    evict_all_install_state(&project);
    project.write_file(".npmrc", &format!("registry={}/\n", mirror_b.url()));

    let out = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run install against tampered mirror");
    assert!(
        !out.status.success(),
        "mirror serving tampered bytes for locked version must be refused:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("integrity"),
        "expected integrity refusal error, got:\n{stderr}"
    );
}

#[tokio::test]
async fn mirror_switch_resolves_available_version_when_mirror_lacks_locked_version() {
    let registry_a = MockRegistry::start().await;
    let mirror_b = MockRegistry::start().await;

    let tarball_v1 = make_tarball("subset-pkg", "1.0.0");
    let tarball_v2 = make_tarball("subset-pkg", "1.1.0");

    registry_a
        .with_package("subset-pkg", "1.0.0", &tarball_v1)
        .await;
    mirror_b
        .with_package("subset-pkg", "1.1.0", &tarball_v2)
        .await;

    let project = TempProject::empty(
        r#"{"name":"mirror-subset","version":"1.0.0","dependencies":{"subset-pkg":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry_a.url()));
    support::lpm(&project).args(INSTALL).assert().success();
    assert!(
        project
            .read_file("lpm.lock")
            .contains("version = \"1.0.0\"")
    );

    evict_all_install_state(&project);
    project.write_file(".npmrc", &format!("registry={}/\n", mirror_b.url()));

    let out = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run install against mirror missing locked version");
    assert!(
        out.status.success(),
        "mirror lacking locked 1.0.0 should resolve available 1.1.0 cleanly:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let updated_lock = project.read_file("lpm.lock");
    assert!(
        updated_lock.contains("version = \"1.1.0\""),
        "updated lockfile should resolve to available 1.1.0:\n{updated_lock}"
    );
}

#[tokio::test]
async fn mirror_switch_for_scoped_registry_allows_scope_fallback_while_keeping_public_locked_enforcement()
 {
    let public_reg = MockRegistry::start().await;
    let corp_mirror_a = MockRegistry::start().await;
    let corp_mirror_b = MockRegistry::start().await;

    let pub_v1 = make_tarball("pub-pkg", "1.0.0");
    let pub_v2 = make_tarball("pub-pkg", "1.1.0");
    let corp_v1 = make_tarball("@corp/lib", "1.0.0");
    let corp_v2 = make_tarball("@corp/lib", "1.1.0");

    public_reg.with_package("pub-pkg", "1.0.0", &pub_v1).await;
    corp_mirror_a
        .with_package("@corp/lib", "1.0.0", &corp_v1)
        .await;
    // New @corp mirror lacks 1.0.0 and only serves 1.1.0.
    corp_mirror_b
        .with_package("@corp/lib", "1.1.0", &corp_v2)
        .await;

    let project = TempProject::empty(
        r#"{"name":"scoped-mirror-enforcement","version":"1.0.0","dependencies":{"pub-pkg":"^1.0.0","@corp/lib":"^1.0.0"}}"#,
    );
    project.write_file(
        ".npmrc",
        &format!(
            "registry={}/\n@corp:registry={}/\n",
            public_reg.url(),
            corp_mirror_a.url()
        ),
    );
    support::lpm(&project).args(INSTALL).assert().success();
    let initial_lock = project.read_file("lpm.lock");
    assert!(initial_lock.contains("pub-pkg") && initial_lock.contains("@corp/lib"));

    // Now switch ONLY @corp:registry to corp_mirror_b, while public_reg stops serving
    // locked pub-pkg@1.0.0 (only serves 1.1.0). Exact-registry enforcement on pub-pkg
    // must STILL refuse to silently move off locked 1.0.0!
    public_reg.server().reset().await;
    public_reg.with_package("pub-pkg", "1.1.0", &pub_v2).await;

    evict_all_install_state(&project);
    project.write_file(
        ".npmrc",
        &format!(
            "registry={}/\n@corp:registry={}/\n",
            public_reg.url(),
            corp_mirror_b.url()
        ),
    );

    let refused = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run install with unchanged default registry missing locked pub-pkg@1.0.0");
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "switching @corp:registry must NOT disable locked-version enforcement for unchanged pub-pkg:\nstdout: {}\nstderr: {refused_stderr}",
        String::from_utf8_lossy(&refused.stdout)
    );
    assert!(
        refused_stderr.contains("pub-pkg") && refused_stderr.contains("1.0.0"),
        "expected locked-version refusal to name pub-pkg@1.0.0, got:\n{refused_stderr}"
    );

    // Once public_reg serves locked pub-pkg@1.0.0 again, install succeeds: pub-pkg stays
    // on 1.0.0 while cross-mirror @corp/lib cleanly falls back to 1.1.0.
    public_reg.server().reset().await;
    public_reg.with_package("pub-pkg", "1.0.0", &pub_v1).await;
    evict_all_install_state(&project);

    let ok = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run install with pub-pkg@1.0.0 restored");
    assert!(
        ok.status.success(),
        "install should succeed keeping pub-pkg@1.0.0 and resolving @corp/lib@1.1.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let updated_lock = project.read_file("lpm.lock");
    assert!(
        updated_lock.contains("name = \"pub-pkg\"\nversion = \"1.0.0\"")
            && updated_lock.contains("name = \"@corp/lib\"\nversion = \"1.1.0\""),
        "expected pub-pkg@1.0.0 pinned and @corp/lib@1.1.0 resolved:\n{updated_lock}"
    );
}

#[tokio::test]
async fn partial_mirror_switch_enforces_migrated_version_while_allowing_unmigrated_version_fallback()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let mirror_a = MockRegistry::start().await;
    let mirror_b = MockRegistry::start().await;

    let v1 = make_tarball("dual-pkg", "1.0.0");
    let v1_sri = compute_integrity(&v1);
    let v1_1 = make_tarball("dual-pkg", "1.1.0");
    let v1_1_sri = compute_integrity(&v1_1);
    let v2_0 = make_tarball("dual-pkg", "2.0.0");
    let v2_0_sri = compute_integrity(&v2_0);
    let v2_1 = make_tarball("dual-pkg", "2.1.0");
    let v2_1_sri = compute_integrity(&v2_1);

    // Mirror A serves 1.0.0 and 2.0.0.
    Mock::given(method("GET"))
        .and(path("/dual-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "dual-pkg",
            "dist-tags": { "latest": "2.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "dual-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/dual-pkg/-/dual-pkg-1.0.0.tgz", mirror_a.url()),
                        "integrity": v1_sri,
                    }
                },
                "2.0.0": {
                    "name": "dual-pkg",
                    "version": "2.0.0",
                    "dist": {
                        "tarball": format!("{}/dual-pkg/-/dual-pkg-2.0.0.tgz", mirror_a.url()),
                        "integrity": v2_0_sri,
                    }
                }
            }
        })))
        .mount(mirror_a.server())
        .await;
    for (ver, bytes) in [("1.0.0", &v1), ("2.0.0", &v2_0)] {
        Mock::given(method("GET"))
            .and(path(format!("/dual-pkg/-/dual-pkg-{ver}.tgz")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(bytes.clone())
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mirror_a.server())
            .await;
    }

    let mount_mirror_b = |include_v1_0: bool| {
        let server = mirror_b.server();
        let base_url = mirror_b.url();
        let v1 = v1.clone();
        let v1_sri = v1_sri.clone();
        let v1_1 = v1_1.clone();
        let v1_1_sri = v1_1_sri.clone();
        let v2_1 = v2_1.clone();
        let v2_1_sri = v2_1_sri.clone();
        async move {
            server.reset().await;
            let mut versions = serde_json::Map::new();
            if include_v1_0 {
                versions.insert(
                    "1.0.0".to_string(),
                    serde_json::json!({
                        "name": "dual-pkg",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("{base_url}/dual-pkg/-/dual-pkg-1.0.0.tgz"),
                            "integrity": v1_sri,
                        }
                    }),
                );
            }
            versions.insert(
                "1.1.0".to_string(),
                serde_json::json!({
                    "name": "dual-pkg",
                    "version": "1.1.0",
                    "dist": {
                        "tarball": format!("{base_url}/dual-pkg/-/dual-pkg-1.1.0.tgz"),
                        "integrity": v1_1_sri,
                    }
                }),
            );
            versions.insert(
                "2.1.0".to_string(),
                serde_json::json!({
                    "name": "dual-pkg",
                    "version": "2.1.0",
                    "dist": {
                        "tarball": format!("{base_url}/dual-pkg/-/dual-pkg-2.1.0.tgz"),
                        "integrity": v2_1_sri,
                    }
                }),
            );
            Mock::given(method("GET"))
                .and(path("/dual-pkg"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": "dual-pkg",
                    "dist-tags": { "latest": "2.1.0" },
                    "versions": versions,
                })))
                .mount(server)
                .await;
            for (ver, bytes) in [("1.0.0", &v1), ("1.1.0", &v1_1), ("2.1.0", &v2_1)] {
                if ver == "1.0.0" && !include_v1_0 {
                    continue;
                }
                Mock::given(method("GET"))
                    .and(path(format!("/dual-pkg/-/dual-pkg-{ver}.tgz")))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_bytes(bytes.clone())
                            .insert_header("content-type", "application/octet-stream"),
                    )
                    .mount(server)
                    .await;
            }
        }
    };

    // Mirror B initially serves 1.0.0, 1.1.0, and 2.1.0 (lacks 2.0.0).
    mount_mirror_b(true).await;

    let project = TempProject::empty(
        r#"{"name":"partial-mirror-ws","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","dependencies":{"dual-pkg":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","dependencies":{"dual-pkg":"^2.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", mirror_a.url()));

    support::lpm(&project).args(INSTALL).assert().success();
    let initial_lock = project.read_file("lpm.lock");
    assert!(
        initial_lock.contains("version = \"1.0.0\"")
            && initial_lock.contains("version = \"2.0.0\""),
        "initial install should lock dual-pkg@1.0.0 and dual-pkg@2.0.0:\n{initial_lock}"
    );

    // Switch to mirror B and partially migrate ONLY member `a` (putting dual-pkg@1.0.0
    // on mirror B while dual-pkg@2.0.0 remains recorded from mirror A).
    evict_all_install_state(&project);
    project.write_file(".npmrc", &format!("registry={}/\n", mirror_b.url()));
    let partial = support::lpm(&project)
        .args([
            "install",
            "--filter",
            "a",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run filtered install for member a");
    assert!(
        partial.status.success(),
        "filtered install for member a failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&partial.stdout),
        String::from_utf8_lossy(&partial.stderr)
    );
    let mixed_lock = project.read_file("lpm.lock");
    assert!(
        mixed_lock.contains(&format!(
            "version = \"1.0.0\"\nsource = \"registry+{}\"",
            mirror_b.url()
        )) && mixed_lock.contains(&format!(
            "version = \"2.0.0\"\nsource = \"registry+{}\"",
            mirror_a.url()
        )),
        "filtered install must produce a mixed-origin lockfile (1.0.0 on mirror B, 2.0.0 on mirror A):\n{mixed_lock}"
    );

    // With that mixed-origin lockfile, if migrated 1.0.0 disappears from mirror B
    // (leaving 1.1.0 and 2.1.0), full install MUST refuse instead of silently drifting v1.
    mount_mirror_b(false).await;
    evict_all_install_state(&project);
    let refused_missing_v1 = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run full workspace install while migrated dual-pkg@1.0.0 is missing");
    let refused_stderr = String::from_utf8_lossy(&refused_missing_v1.stderr);
    assert!(
        !refused_missing_v1.status.success(),
        "full install must refuse missing migrated mirror-B dual-pkg@1.0.0 even while mirror-A 2.0.0 is cross-mirror:\nstdout: {}\nstderr: {refused_stderr}",
        String::from_utf8_lossy(&refused_missing_v1.stdout)
    );
    assert!(
        refused_stderr.contains("dual-pkg") && refused_stderr.contains("1.0.0"),
        "expected refusal to name dual-pkg@1.0.0, got:\n{refused_stderr}"
    );

    // Restore 1.0.0 alongside 1.1.0 and 2.1.0 on mirror B: full workspace install must
    // keep migrated dual-pkg@1.0.0 pinned (not 1.1.0) while unmigrated 2.0.0 falls back to 2.1.0!
    mount_mirror_b(true).await;
    evict_all_install_state(&project);
    let full = support::lpm(&project)
        .args(INSTALL)
        .output()
        .expect("run full workspace install after partial mirror switch");
    assert!(
        full.status.success(),
        "full install after partial mirror switch must resolve dual-pkg@2.1.0 instead of enforcing stale mirror-A 2.0.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&full.stdout),
        String::from_utf8_lossy(&full.stderr)
    );
    let final_lock = project.read_file("lpm.lock");
    assert!(
        final_lock.contains("version = \"1.0.0\"")
            && !final_lock.contains("version = \"1.1.0\"")
            && final_lock.contains("version = \"2.1.0\"")
            && !final_lock.contains("version = \"2.0.0\""),
        "expected dual-pkg@1.0.0 pinned (not 1.1.0) and dual-pkg@2.1.0 resolved:\n{final_lock}"
    );
}
