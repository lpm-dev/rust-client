//! A dependency tree with a Linux native build for a libc no test host has:
//! `LIBC_PARENT` optionally depends on `LIBC_NATIVE`, whose `libc` only the
//! version document and full packument carry, the way npm serves them. Tests
//! of lockfiles that lost that `libc` age a current lockfile to version 13
//! with [`age_lockfile_to_version_13_without_libc`].

use wiremock::matchers::{header, method, path};
use wiremock::{Mock, ResponseTemplate};

use super::mock_registry::{MockRegistry, compute_integrity, make_tarball};
use super::{TempProject, lpm_with_registry};

pub const LIBC_PARENT: &str = "libc-exact-pin-parent";
pub const LIBC_NATIVE: &str = "libc-exact-pin-native";
/// A libc no test host has, so the version document decides on every platform.
pub const LIBC_VALUE: &str = "uclibc";
pub const LIBC_VERSION: &str = "1.0.0";

/// Mount `LIBC_PARENT`, which optionally depends on `LIBC_NATIVE`, a native
/// build for the host CPU restricted to `LIBC_VALUE`. Like npm, the abbreviated
/// packument drops the native build's `libc` and the version document and full
/// packument keep it.
/// `version_document_status` lets a test make the version documents fail.
pub async fn mount_parent_with_native_build_for_another_libc(
    mock: &MockRegistry,
    version_document_status: u16,
) {
    const PARENT: &str = LIBC_PARENT;
    const NATIVE: &str = LIBC_NATIVE;
    const VERSION: &str = LIBC_VERSION;

    let parent_tarball = make_tarball(PARENT, VERSION);
    let native_tarball = make_tarball(NATIVE, VERSION);
    let parent_version = serde_json::json!({
        "name": PARENT,
        "version": VERSION,
        "dist": {
            "tarball": mock.tarball_url(PARENT, VERSION),
            "integrity": compute_integrity(&parent_tarball),
        },
        "optionalDependencies": { NATIVE: VERSION }
    });
    let native_abbreviated_version = serde_json::json!({
        "name": NATIVE,
        "version": VERSION,
        "cpu": [host_npm_cpu()],
        "dist": {
            "tarball": mock.tarball_url(NATIVE, VERSION),
            "integrity": compute_integrity(&native_tarball),
        }
    });
    let mut native_version = native_abbreviated_version.clone();
    native_version["libc"] = serde_json::json!([LIBC_VALUE]);
    let documents = [
        (PARENT, parent_version.clone(), parent_version),
        (NATIVE, native_abbreviated_version, native_version),
    ];
    for (name, abbreviated_version, version_document) in documents {
        let mut full_version = version_document.clone();
        full_version["_npmUser"] = serde_json::json!({ "name": "publisher" });
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/vnd.npm.install-v1+json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "modified": "2025-01-01T00:00:00.000Z",
                "dist-tags": { "latest": VERSION },
                "versions": { VERSION: abbreviated_version }
            })))
            .mount(mock.server())
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .and(header("Accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": name,
                "modified": "2025-01-01T00:00:00.000Z",
                "dist-tags": { "latest": VERSION },
                "time": { VERSION: "2025-01-01T00:00:00.000Z" },
                "versions": { VERSION: full_version }
            })))
            .mount(mock.server())
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{name}/{VERSION}")))
            .respond_with(
                ResponseTemplate::new(version_document_status).set_body_json(version_document),
            )
            .mount(mock.server())
            .await;
    }
    for (name, tarball) in [(PARENT, parent_tarball), (NATIVE, native_tarball)] {
        mock.register_tarball_bytes(name, VERSION, &tarball);
        Mock::given(method("GET"))
            .and(path(MockRegistry::tarball_path(name, VERSION)))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(tarball)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(mock.server())
            .await;
    }
}

/// npm's name for the host CPU, so a native fixture is skipped by `libc` alone.
pub fn host_npm_cpu() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    }
}

/// Rewrite `project`'s lockfile the way LPM 0.90.0 could have written it:
/// version 13, with the native row's `libc` dropped and every importer keyed by
/// its content as written.
pub fn age_lockfile_to_version_13_without_libc(project: &TempProject) {
    let lockfile_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let current = lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("lockfile parses");
    assert_eq!(
        current.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION
    );
    let mut aged = lpm_lockfile::Lockfile::new();
    for importer in current.importers.keys() {
        let mut projection = current
            .project_importer(importer)
            .expect("project importer");
        projection.metadata.lockfile_version = 13;
        for package in &mut projection.packages {
            if package.name == LIBC_NATIVE {
                assert_eq!(package.libc, [LIBC_VALUE]);
                package.libc.clear();
            }
        }
        aged.absorb_importer(importer, projection)
            .expect("absorb importer");
    }
    assert_eq!(aged.metadata.lockfile_version, 13);
    project.write_file(
        lpm_lockfile::LOCKFILE_NAME,
        &aged.to_toml().expect("serialize aged lockfile"),
    );
}

/// The locked native row of the workspace lockfile at `project`'s root.
pub fn locked_workspace_native(project: &TempProject) -> lpm_lockfile::LockedPackage {
    let lockfile =
        lpm_lockfile::Lockfile::read_from_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("workspace lockfile parses");
    lockfile
        .workspace_packages
        .values()
        .chain(lockfile.packages.iter())
        .find(|package| package.name == LIBC_NATIVE)
        .cloned()
        .expect("the native build stays locked")
}

/// How many times the registry served the native build's tarball. The store
/// names objects by content, so this, not the store, tells whether a command
/// fetched the build.
pub async fn native_tarball_requests(mock: &MockRegistry) -> usize {
    let wanted = MockRegistry::tarball_path(LIBC_NATIVE, LIBC_VERSION);
    mock.server()
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == wanted)
        .count()
}

/// How many times the registry was asked for the native build's version document.
pub async fn native_version_document_requests(mock: &MockRegistry) -> usize {
    let wanted = format!("/{LIBC_NATIVE}/{LIBC_VERSION}");
    mock.server()
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == wanted)
        .count()
}

pub fn native_linked_beside_parent_in(node_modules: &std::path::Path) -> bool {
    let parent =
        std::fs::canonicalize(node_modules.join(LIBC_PARENT)).expect("the parent is installed");
    parent
        .parent()
        .expect("the parent sits in a node_modules directory")
        .join(LIBC_NATIVE)
        .exists()
}

/// Install `LIBC_PARENT` with a current lockfile, then turn that lockfile into
/// one LPM 0.90.0 could write: version 13 and no `libc` on the native row.
pub async fn project_with_a_version_13_lockfile_missing_libc(
    version_document_status: u16,
) -> (TempProject, MockRegistry) {
    let project = TempProject::empty(&format!(
        r#"{{"name":"libc-lockfile-repair","version":"1.0.0","dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}"}}}}"#
    ));
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    let seed = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn seeding install");
    assert!(
        seed.status.success(),
        "seeding install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr),
    );
    let mut lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("lockfile parses");
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION
    );
    lockfile.set_lockfile_version(13).expect("age the lockfile");
    let native = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == LIBC_NATIVE)
        .expect("the native build is locked");
    assert_eq!(native.libc, [LIBC_VALUE]);
    native.libc.clear();
    project.write_file(
        "lpm.lock",
        &lockfile.to_toml().expect("serialize the aged lockfile"),
    );
    std::fs::remove_dir_all(project.path().join("node_modules")).expect("remove node_modules");
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");

    // Answer again with the requested version-document status.
    mock.server().reset().await;
    mount_parent_with_native_build_for_another_libc(&mock, version_document_status).await;
    (project, mock)
}

/// [`project_with_a_version_13_lockfile_missing_libc`] after a frozen install,
/// which applies the recovered `libc` in memory: the native build stays out of
/// `node_modules` and the lockfile stays at version 13.
pub async fn project_frozen_installed_from_a_version_13_lockfile_missing_libc()
-> (TempProject, MockRegistry) {
    let (project, mock) = project_with_a_version_13_lockfile_missing_libc(200).await;
    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--policy",
            "deny",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("spawn frozen install");
    assert!(
        install.status.success(),
        "frozen install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );
    assert!(
        project
            .read_file("lpm.lock")
            .contains("lockfile-version = 13")
    );
    assert!(!native_linked_beside_parent_in(
        &project.path().join("node_modules")
    ));
    (project, mock)
}
