//! Backend runtime gate: under the macOS Seatbelt sandbox, a lifecycle
//! script reads the dependency folders its spec grants, however many there
//! are, and no other package of the store while the profile can list them.
//! Runs the real `sandbox-exec`, which refuses one `subpath` filter past
//! 64 KB and a whole profile past its compiled limit, so a profile string
//! that looks right isn't enough. macOS-only: Landlock and AppContainer
//! grants have no such limit.

#![cfg(target_os = "macos")]

mod common;

use common::{SandboxFixture, sandbox_supported};
use lpm_sandbox::{SandboxMode, SandboxStdio, SandboxedCommand, new_for_platform};
use std::path::{Path, PathBuf};

/// `count` store packages, each in its own link entry the way the v2 store
/// lays them out, with an `index.js` to read.
fn store_packages(store_root: &Path, count: usize) -> Vec<PathBuf> {
    (0..count)
        .map(|index| {
            let package = store_root
                .join("v2/links")
                .join(format!("pkg-{index:05}@1.0.{index}+{index:016x}"))
                .join("node_modules")
                .join(format!("pkg-{index:05}"));
            std::fs::create_dir_all(&package).unwrap();
            std::fs::write(package.join("index.js"), b"module.exports = 1;\n").unwrap();
            package.canonicalize().unwrap()
        })
        .collect()
}

/// Whether a script in the fixture's sandbox reads `file`. The path goes to
/// `cat` as it is, and a refused profile fails the test rather than reading
/// as a denied file.
fn reads(fixture: &SandboxFixture, file: &Path) -> bool {
    let sandbox =
        new_for_platform(fixture.spec.clone(), SandboxMode::Enforce).expect("the profile renders");
    let mut cat = SandboxedCommand::new("/bin/cat")
        .arg(file)
        .current_dir(&fixture.pkg_dir)
        .envs_cleared([("PATH", "/usr/bin:/bin")]);
    cat.stdout = SandboxStdio::Null;
    cat.stderr = SandboxStdio::Piped;
    let ran = sandbox
        .spawn(cat)
        .expect("spawn under sandbox")
        .wait_with_output()
        .expect("wait for sandboxed cat");
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(
        !stderr.contains("sandbox-exec"),
        "the kernel refused the profile: {stderr}"
    );
    ran.status.success()
}

/// A fixture whose script scratch space is its own, so no `/tmp` grant can
/// stand in for the reads under test.
fn fixture(name: &str) -> SandboxFixture {
    SandboxFixture::new(name, "1.0.0").with_private_tmpdir()
}

#[test]
fn a_script_reads_exactly_its_dependencies_when_there_are_thousands() {
    if !sandbox_supported(SandboxMode::Enforce) {
        return;
    }
    let mut fixture = fixture("large-closure");
    let mut packages = store_packages(&fixture.spec.store_root, 3_001);
    let unlisted = packages.pop().unwrap();
    fixture.spec.dependency_package_roots = vec![
        fixture
            .spec
            .store_root
            .join("v2/links")
            .canonicalize()
            .unwrap(),
    ];
    fixture.spec.dependency_read_dirs = packages.clone();

    for package in [&packages[0], &packages[1_500], &packages[2_999]] {
        assert!(
            reads(&fixture, &package.join("index.js")),
            "a dependency of a 3,000-package closure is readable: {}",
            package.display()
        );
    }
    assert!(
        !reads(&fixture, &unlisted.join("index.js")),
        "a store package outside the closure stays unreadable"
    );
}

#[test]
fn a_script_reads_its_dependencies_when_there_are_more_than_a_profile_can_list() {
    if !sandbox_supported(SandboxMode::Enforce) {
        return;
    }
    let mut fixture = fixture("larger-closure");
    let packages = store_packages(&fixture.spec.store_root, 7_000);
    fixture.spec.dependency_package_roots = vec![
        fixture
            .spec
            .store_root
            .join("v2/links")
            .canonicalize()
            .unwrap(),
    ];
    fixture.spec.dependency_read_dirs = packages.clone();

    for package in [&packages[0], &packages[3_500], &packages[6_999]] {
        assert!(
            reads(&fixture, &package.join("index.js")),
            "a dependency of a 7,000-package closure is readable: {}",
            package.display()
        );
    }
    let outside_the_root = fixture.spec.store_root.join("v2/objects/sha512-x/index.js");
    std::fs::create_dir_all(outside_the_root.parent().unwrap()).unwrap();
    std::fs::write(&outside_the_root, b"module.exports = 2;\n").unwrap();
    assert!(
        !reads(&fixture, &outside_the_root),
        "the grant stays within the package root"
    );
}

#[test]
fn a_script_reads_only_the_dependencies_a_profile_lists() {
    if !sandbox_supported(SandboxMode::Enforce) {
        return;
    }
    let mut fixture = fixture("small-closure");
    let mut packages = store_packages(&fixture.spec.store_root, 201);
    let unlisted = packages.pop().unwrap();
    fixture.spec.dependency_read_dirs = packages.clone();

    assert!(reads(&fixture, &packages[0].join("index.js")));
    assert!(reads(&fixture, &packages[199].join("index.js")));
    assert!(
        !reads(&fixture, &unlisted.join("index.js")),
        "a store package outside the closure stays unreadable"
    );
}
