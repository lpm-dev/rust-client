//! Backend runtime gate: under the macOS Seatbelt sandbox, a lifecycle
//! script reads the dependency folders its spec grants, however many there
//! are, and no other package of the store while the profile can list them.
//! Runs the real `sandbox-exec`, whose profile compiler refuses a read
//! filter past 64 KB, so a profile string that looks right isn't enough.
//! macOS-only: Landlock and AppContainer grants have no such limit.

#![cfg(target_os = "macos")]

mod common;

use common::{SandboxFixture, run_script, sandbox_supported};
use lpm_sandbox::{SandboxMode, new_for_platform};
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

fn reads(fixture: &SandboxFixture, file: &Path) -> bool {
    let sandbox = new_for_platform(fixture.spec.clone(), SandboxMode::Enforce).unwrap();
    run_script(
        sandbox.as_ref(),
        &fixture.pkg_dir,
        &format!("cat '{}' > /dev/null", file.display()),
    )
    .success()
}

#[test]
fn a_script_reads_its_dependencies_when_there_are_more_than_a_profile_can_list() {
    if !sandbox_supported(SandboxMode::Enforce) {
        return;
    }
    let mut fixture = SandboxFixture::new("large-closure", "1.0.0");
    let packages = store_packages(&fixture.spec.store_root, 3_000);
    fixture.spec.dependency_read_dirs = packages.clone();

    for package in [&packages[0], &packages[1_500], &packages[2_999]] {
        assert!(
            reads(&fixture, &package.join("index.js")),
            "a dependency of a 3,000-package closure is readable: {}",
            package.display()
        );
    }
}

#[test]
fn a_script_reads_only_the_dependencies_a_profile_lists() {
    if !sandbox_supported(SandboxMode::Enforce) {
        return;
    }
    let mut fixture = SandboxFixture::new("small-closure", "1.0.0");
    let mut packages = store_packages(&fixture.spec.store_root, 201);
    let unlisted = packages.pop().unwrap();
    fixture.spec.dependency_read_dirs = packages.clone();

    assert!(reads(&fixture, &packages[0].join("index.js")));
    assert!(reads(&fixture, &packages[199].join("index.js")));
    assert!(
        !reads(&fixture, &unlisted.join("index.js")),
        "a store package outside the closure stays unreadable"
    );
    assert!(
        !reads(
            &fixture,
            &packages[0]
                .parent()
                .unwrap()
                .join("../../")
                .join(
                    unlisted
                        .parent()
                        .unwrap()
                        .parent()
                        .unwrap()
                        .file_name()
                        .unwrap()
                )
                .join("node_modules")
                .join(unlisted.file_name().unwrap())
                .join("index.js")
        ),
        "nor is it reached through a listed folder's parent"
    );
}
