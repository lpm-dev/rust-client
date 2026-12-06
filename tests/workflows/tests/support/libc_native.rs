//! A dependency tree with a Linux native build for a libc no test host has:
//! `LIBC_PARENT` optionally depends on `LIBC_NATIVE`, whose `libc` only the
//! version document and full packument carry, the way npm serves them. Tests
//! of lockfiles that lost that `libc` age a current lockfile to version 13
//! with [`age_lockfile_to_version_13_without_libc`].

use wiremock::matchers::{header, method, path};
use wiremock::{Mock, ResponseTemplate};

use super::TempProject;
use super::mock_registry::{MockRegistry, compute_integrity, make_tarball};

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
    assert_eq!(current.metadata.lockfile_version, 14);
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

/// Whether any entry under the store is named after `package`.
pub fn walk_store_for(dir: &std::path::Path, package: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        entry.file_name().to_string_lossy().contains(package)
            || (path.is_dir() && !path.is_symlink() && walk_store_for(&path, package))
    })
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
