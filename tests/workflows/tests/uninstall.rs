//! Workflow tests for `lpm uninstall`.
//!
//! Uninstall is a no-network command: it edits `package.json`, drops the
//! lockfile, and removes `node_modules` entries. These tests pin the
//! behavior contracts that matter to CI and to scripts coming from
//! npm/pnpm/yarn — particularly the contracts where LPM's behavior
//! diverges from those tools.
//!
//! Note: `lpm uninstall` and `lpm remove` are NOT aliases. `Remove` is
//! the source-package removal command (counterpart to `lpm add`); this
//! file covers `Uninstall` only. `lpm remove` coverage is queued
//! separately.

#[allow(unused_imports)]
use crate::support;

use support::libc_native::{
    LIBC_PARENT, LIBC_VALUE, LIBC_VERSION, age_lockfile_to_version_13_without_libc,
    locked_workspace_native, mount_parent_with_native_build_for_another_libc,
};
use support::mock_registry::{MockRegistry, make_tarball, make_tarball_from_pkg_json};
use support::{
    TempProject, lpm, lpm_v1, lpm_v1_with_registry, lpm_with_registry, project_bin_path,
};

/// Seed `project` with an installed-looking layout for `pkg@version`:
/// `package.json` deps entry, a minimal `lpm.lock`, and a
/// `node_modules/<pkg>/package.json` placeholder. Lets tests exercise
/// uninstall in isolation from the full install pipeline.
fn seed_installed_package(project: &TempProject, pkg: &str, version: &str) {
    project.write_file(
        "package.json",
        &format!(
            r#"{{"name":"uninstall-test","version":"1.0.0","dependencies":{{"{pkg}":"^{version}"}}}}"#
        ),
    );
    project.write_file(
        "lpm.lock",
        &format!(
            "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n\n\
             [[packages]]\nname = \"{pkg}\"\nversion = \"{version}\"\n\
             source = \"registry+https://lpm.dev\"\n",
        ),
    );
    project.write_file(
        &format!("node_modules/{pkg}/package.json"),
        &format!(r#"{{"name":"{pkg}","version":"{version}"}}"#),
    );
}

// ─── Argument validation ────────────────────────────────────────────────

/// Bare `lpm uninstall` with no package args is an error — there's no
/// sensible default. Pre-fix regressions that silently exit 0 would mask
/// scripting bugs.
#[test]
fn uninstall_without_package_args_fails_with_clear_message() {
    let project = TempProject::empty(r#"{"name":"args-test","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["uninstall"])
        .output()
        .expect("spawn lpm uninstall");
    assert_eq!(
        out.status.code(),
        Some(2),
        "uninstall with no args is a usage error"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("required arguments were not provided") && stderr.contains("<PACKAGES>"),
        "stderr should name the missing package argument; got:\n{stderr}"
    );
}

// ─── Manifest + lockfile + node_modules cleanup ─────────────────────────

/// Removing the last entry from `dependencies` leaves the section as
/// `{}` rather than dropping the key entirely. Pins the manifest
/// serialization contract — downstream tools that read `package.json`
/// shouldn't see a key disappear out from under them just because the
/// list went empty.
#[test]
fn uninstall_last_dependency_leaves_empty_dependencies_object() {
    let project = TempProject::empty(
        r#"{"name":"last-dep","version":"1.0.0","dependencies":{"only-one":"^1.0.0"}}"#,
    );

    lpm(&project)
        .args(["uninstall", "only-one"])
        .assert()
        .success();

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg_json["dependencies"].is_object(),
        "dependencies key must remain present as an empty object; got: {pkg_json:#}"
    );
    assert_eq!(
        pkg_json["dependencies"].as_object().map(|o| o.is_empty()),
        Some(true),
        "dependencies must be the empty object after the last entry was removed"
    );
}

/// Editors can save `package.json` with a UTF-8 byte order mark, which
/// npm and the rest of lpm read past.
#[test]
fn uninstall_reads_a_package_json_with_a_byte_order_mark() {
    let project = TempProject::empty(
        "\u{FEFF}{\"name\":\"marked\",\"version\":\"1.0.0\",\"dependencies\":{\"gone\":\"^1.0.0\",\"kept\":\"^2.0.0\"}}",
    );

    lpm(&project).args(["uninstall", "gone"]).assert().success();

    let pkg_json: serde_json::Value = serde_json::from_str(
        project
            .read_file("package.json")
            .trim_start_matches('\u{FEFF}'),
    )
    .unwrap();
    assert!(pkg_json["dependencies"].get("gone").is_none());
    assert_eq!(pkg_json["dependencies"]["kept"], "^2.0.0");
}

/// Same one-pass scan covers `devDependencies`. There's no separate
/// `--dev` / `-D` flag on uninstall (unlike install / npm); both sections
/// are checked unconditionally. This test pins that contract — adding
/// per-section gating later would silently break "uninstall removes my
/// dev dep" expectations.
#[test]
fn uninstall_removes_dev_dependency_in_same_pass() {
    let project = TempProject::empty(
        r#"{"name":"dev-test","version":"1.0.0","devDependencies":{"dev-only":"^1.0.0"}}"#,
    );

    lpm(&project)
        .args(["uninstall", "dev-only"])
        .assert()
        .success();

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg_json["devDependencies"]
            .as_object()
            .is_none_or(|o| o.get("dev-only").is_none()),
        "package.json must no longer list dev-only in devDependencies; got: {pkg_json:#}"
    );
}

/// LPM's uninstall keeps `lpm.lock` on disk, but rewrites it to the
/// post-uninstall graph. A subsequent `lpm install <pkg>` diff relies on
/// that preserved file; deleting it would lose the prior direct-dep
/// snapshot, while keeping stale entries would misreport unchanged deps
/// as newly added.
#[test]
fn uninstall_preserves_lpm_lock_after_removal() {
    let project = TempProject::empty("");
    seed_installed_package(&project, "drop-lock", "2.0.0");
    assert!(
        project.path().join("lpm.lock").exists(),
        "seed must produce lpm.lock"
    );

    lpm(&project)
        .args(["uninstall", "drop-lock"])
        .assert()
        .success();

    assert!(
        project.path().join("lpm.lock").exists(),
        "lpm.lock must remain after uninstall so follow-up adds can diff against the prior graph"
    );
}

#[test]
fn uninstall_removes_a_leftover_lpm_lockb_when_it_rewrites_lpm_lock() {
    let project = TempProject::empty("");
    seed_installed_package(&project, "drop-lockb", "2.0.0");
    std::fs::write(
        project.path().join("lpm.lockb"),
        b"placeholder-binary-lockfile",
    )
    .expect("seed lpm.lockb");
    assert!(
        project.path().join("lpm.lock").exists(),
        "seed must produce lpm.lock"
    );
    assert!(
        project.path().join("lpm.lockb").exists(),
        "seed must produce lpm.lockb"
    );

    lpm(&project)
        .args(["uninstall", "drop-lockb"])
        .assert()
        .success();

    assert!(
        project.path().join("lpm.lock").exists(),
        "lpm.lock must remain after uninstall"
    );
    assert!(
        !project.path().join("lpm.lockb").exists(),
        "uninstall must remove the leftover lpm.lockb"
    );
}

#[test]
fn uninstall_removes_package_when_install_hash_marker_is_directory() {
    let project = TempProject::empty("");
    seed_installed_package(&project, "corrupt-cache-marker", "1.0.0");
    let install_hash = project.path().join(".lpm").join("install-hash");
    std::fs::create_dir_all(&install_hash).expect("seed corrupt install-hash directory");

    let out = lpm(&project)
        .args(["uninstall", "corrupt-cache-marker"])
        .output()
        .expect("spawn lpm uninstall with corrupt install-hash marker");

    assert!(
        out.status.success(),
        "corrupt cache marker must not block uninstall\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !install_hash.exists(),
        "uninstall must invalidate the corrupt install-hash marker"
    );
    assert!(
        !project
            .path()
            .join("node_modules/corrupt-cache-marker")
            .exists(),
        "uninstall must still remove the package from node_modules"
    );
    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg_json["dependencies"]
            .as_object()
            .is_none_or(|deps| !deps.contains_key("corrupt-cache-marker")),
        "uninstall must remove the dependency from package.json; got: {pkg_json:#}"
    );
}

#[tokio::test]
async fn uninstall_scoped_package_removes_owned_bin_shim() {
    let project = TempProject::empty(r#"{"name":"uninstall-scoped-bin","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "@smoke/scoped-cli",
            "version": "1.0.0",
            "bin": {
                "scoped-smoke": "bin/scoped-smoke.js"
            }
        }),
        &[(
            "bin/scoped-smoke.js",
            b"#!/usr/bin/env node\nconsole.log('scoped-smoke-ok')\n",
        )],
    );
    mock.with_package("@smoke/scoped-cli", "1.0.0", &tarball)
        .await;

    let registry_url = mock.url();
    let install = lpm_with_registry(&project, &registry_url)
        .args(["install", "@smoke/scoped-cli@1.0.0"])
        .output()
        .expect("failed to run install for scoped CLI");
    assert!(
        install.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let shim = project_bin_path(&project, "scoped-smoke");
    assert!(
        shim.symlink_metadata().is_ok(),
        "install must create the scoped CLI shim",
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "@smoke/scoped-cli"])
        .output()
        .expect("failed to run uninstall for scoped CLI");
    assert!(
        uninstall.status.success(),
        "uninstall failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninstall.stdout),
        String::from_utf8_lossy(&uninstall.stderr),
    );

    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg_json["dependencies"]
            .as_object()
            .is_none_or(|deps| !deps.contains_key("@smoke/scoped-cli")),
        "uninstall must remove @smoke/scoped-cli from package.json; got: {pkg_json:#}",
    );
    assert!(
        !project
            .path()
            .join("node_modules/@smoke/scoped-cli")
            .exists(),
        "uninstall must remove the scoped package directory",
    );
    assert!(
        shim.symlink_metadata().is_err(),
        "uninstall must remove the .bin shim owned by the scoped package; leftover target: {:?}",
        std::fs::read_link(&shim),
    );
}

// ─── Diverging-from-npm contracts (worth pinning) ───────────────────────

/// `lpm uninstall <nonexistent>` exits 0 with a warning rather than
/// erroring. Diverges from `npm uninstall` (which exits 0 silently
/// today, but for different reasons) and from a stricter "fail on
/// missing target" model. Pin the LPM contract: idempotent + warn,
/// not error. Mirror the `--json` shape too — `removed: []`,
/// `not_found: ["nonexistent"]`.
#[test]
fn uninstall_unknown_package_warns_and_exits_zero() {
    let project = TempProject::empty(
        r#"{"name":"unknown-test","version":"1.0.0","dependencies":{"present":"^1.0.0"}}"#,
    );

    let out = lpm(&project)
        .args(["uninstall", "nonexistent-pkg"])
        .output()
        .expect("spawn lpm uninstall");
    assert!(
        out.status.success(),
        "uninstalling a not-present package exits 0 (idempotent contract); stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Manifest should be untouched.
    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        pkg_json["dependencies"]["present"],
        serde_json::json!("^1.0.0"),
        "manifest must be untouched when no target was actually removed"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("! No packages were removed (not found in any target manifest)"),
        "human stderr should use the slim warning line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack gutter glyphs must be gone from uninstall stderr, got:\n{stderr}"
    );
}

#[test]
fn uninstall_human_output_uses_slim_ui_diff_and_done_lines() {
    let project = TempProject::empty(
        r#"{"name":"ui-test","version":"1.0.0","dependencies":{"diff":"^1.0.0","husky":"^9.0.0"}}"#,
    );
    project.write_file("lpm.lock", "placeholder lockfile");
    project.write_file(
        "node_modules/diff/package.json",
        r#"{"name":"diff","version":"1.0.0"}"#,
    );
    project.write_file(
        "node_modules/husky/package.json",
        r#"{"name":"husky","version":"9.0.0"}"#,
    );

    let out = lpm(&project)
        .args(["uninstall", "diff", "husky"])
        .output()
        .expect("spawn lpm uninstall slim-ui test");

    assert!(
        out.status.success(),
        "uninstall must succeed; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human uninstall should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("› Resolving dependency graph (2 packages)"),
        "expected slim phase line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("- diff@1.0.0") && stderr.contains("- husky@9.0.0"),
        "expected versioned removal diff rows, got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Removed ") && stderr.contains(" from node_modules"),
        "expected freed-disk line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Done · removed 2 packages in "),
        "expected slim completion line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("Removed diff from dependencies")
            && !stderr.contains("Removed husky from dependencies")
            && !stderr.contains("●")
            && !stderr.contains("◆")
            && !stderr.contains("│"),
        "legacy uninstall chatter must be gone, got:\n{stderr}"
    );
}

#[test]
fn uninstall_human_output_reports_orphaned_transitives_and_empty_scope_cleanup() {
    let project = TempProject::empty(
        r#"{"name":"ui-orphan-test","version":"1.0.0","dependencies":{"@scope/root":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        r#"[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"

[[packages]]
name = "@scope/leaf"
version = "1.0.0"

[[packages]]
name = "@scope/root"
version = "1.0.0"
dependencies = ["@scope/leaf@1.0.0"]
"#,
    );
    project.write_file(
        "node_modules/@scope/root/package.json",
        r#"{"name":"@scope/root","version":"1.0.0"}"#,
    );
    project.write_file(
        "node_modules/@scope/leaf/package.json",
        r#"{"name":"@scope/leaf","version":"1.0.0"}"#,
    );

    let out = lpm(&project)
        .args(["uninstall", "@scope/root"])
        .output()
        .expect("spawn lpm uninstall orphan slim-ui test");

    assert!(
        out.status.success(),
        "uninstall must succeed; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("- @scope/root@1.0.0"),
        "direct removal row must include the removed scoped package, got:\n{stderr}"
    );
    assert!(
        stderr.contains("- @scope/leaf@1.0.0 (orphaned)"),
        "orphaned transitive row must be reported, got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Cleaned empty directories"),
        "empty scope cleanup must be reported, got:\n{stderr}"
    );
    assert!(
        !project.path().join("node_modules/@scope").exists(),
        "empty node_modules scope directory should be pruned"
    );
}

// ─── Real install round-trip ────────────────────────────────────────────

/// Round-trip sanity: install a real package, uninstall it, observe the
/// `node_modules/<pkg>` directory is gone and the manifest no longer
/// lists it. Catches regressions where the manual-fixture seed would
/// hide (e.g., real installs use the isolated linker that places the
/// package via a symlink rather than a directory — the cleanup branch
/// at [uninstall.rs:56-69](crates/lpm-cli-core/src/commands/uninstall.rs#L56)
/// has separate code paths for symlink vs directory removal).
#[tokio::test]
async fn uninstall_after_real_install_removes_isolated_symlink() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("real-installed", "1.0.0");
    mock.with_package("real-installed", "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "real-installed",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "real-installed",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/real-installed/-/real-installed-1.0.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"roundtrip","version":"1.0.0","dependencies":{"real-installed":"^1.0.0"}}"#,
    );

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let nm_entry = project.path().join("node_modules/real-installed");
    assert!(
        nm_entry.symlink_metadata().is_ok(),
        "install must create node_modules/real-installed (symlink in isolated mode)"
    );

    lpm(&project)
        .args(["uninstall", "real-installed"])
        .assert()
        .success();

    assert!(
        nm_entry.symlink_metadata().is_err(),
        "uninstall must remove node_modules/real-installed (was: {:?})",
        nm_entry.symlink_metadata()
    );
    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(pkg_json["dependencies"].get("real-installed").is_none());
}

/// Hoisted mode plants a real directory at `node_modules/<pkg>` instead
/// of the isolated-mode symlink. Uninstall must remove that non-empty
/// directory too — leaving it behind creates a phantom dependency shape
/// that the next install can see on disk even though the manifest and
/// lockfile are already clean.
#[tokio::test]
async fn store_v1_rollback_uninstall_removes_hoisted_directory() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("real-hoisted", "1.0.0");
    mock.with_package("real-hoisted", "1.0.0", &tarball).await;
    mock.with_batch_metadata(vec![serde_json::json!({
        "name": "real-hoisted",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "real-hoisted",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/tarballs/real-hoisted/-/real-hoisted-1.0.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&tarball),
                },
                "dependencies": {}
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    })])
    .await;

    let project = TempProject::empty(
        r#"{"name":"roundtrip-hoisted","version":"1.0.0","dependencies":{"real-hoisted":"^1.0.0"}}"#,
    );

    lpm_v1_with_registry(&project, &mock.url())
        .args([
            "install",
            "--linker",
            "hoisted",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();

    let nm_entry = project.path().join("node_modules/real-hoisted");
    let metadata = nm_entry
        .symlink_metadata()
        .expect("install must create node_modules/real-hoisted");
    assert!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "hoisted install must materialize a real directory, got metadata: {metadata:?}"
    );

    lpm_v1(&project)
        .args(["uninstall", "real-hoisted"])
        .assert()
        .success();

    assert!(
        nm_entry.symlink_metadata().is_err(),
        "uninstall must remove the hoisted node_modules directory (was: {:?})",
        nm_entry.symlink_metadata()
    );
    let pkg_json: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(pkg_json["dependencies"].get("real-hoisted").is_none());
}

// ─── JSON contract ──────────────────────────────────────────────────────

/// `uninstall --json` envelope shape pinned via insta. Dynamic temp-dir
/// paths in `target_set` get redacted to `[MANIFEST]` so the snapshot
/// stays deterministic across runs.
#[test]
fn uninstall_json_envelope_with_one_removal_matches_snapshot() {
    let project = TempProject::empty(
        r#"{"name":"snap-uninstall","version":"1.0.0","dependencies":{"snap-pkg":"^1.0.0"}}"#,
    );
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 2\nresolved-with = \"greedy-fusion\"\n",
    );

    let out = lpm(&project)
        .args(["uninstall", "snap-pkg", "--json"])
        .output()
        .expect("spawn lpm uninstall --json");
    assert!(out.status.success());

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("uninstall --json must be valid JSON: {e}\n---\n{stdout}"));

    insta::with_settings!({
        filters => vec![
            // Redact the temp-dir manifest path inside target_set.
            (r#""[^"]*[\\/]package\.json""#, r#""[MANIFEST]""#),
        ],
    }, {
        insta::assert_json_snapshot!("uninstall_json_envelope_one_removal", envelope);
    });
}

/// `uninstall` prunes the lockfile without installing, so it never asks the
/// registry for what a version 13 lockfile lost. It must not stamp version 14
/// on rows it didn't verify, which would stop every later install from
/// recovering them.
#[tokio::test]
async fn uninstall_keeps_a_version_13_lockfile_at_version_13_until_an_install_recovers_libc() {
    const EXTRA: &str = "libc-uninstall-extra";
    let mock = MockRegistry::start().await;
    mount_parent_with_native_build_for_another_libc(&mock, 200).await;
    mock.with_package(EXTRA, LIBC_VERSION, &make_tarball(EXTRA, LIBC_VERSION))
        .await;
    let project = TempProject::empty(
        r#"{"name":"libc-uninstall-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"libc-uninstall-app","version":"1.0.0","dependencies":{{"{LIBC_PARENT}":"{LIBC_VERSION}","{EXTRA}":"{LIBC_VERSION}"}}}}"#
        ),
    );
    let install = || {
        lpm_with_registry(&project, &mock.url())
            .args([
                "install",
                "--policy",
                "deny",
                "--no-security-summary",
                "--no-skills",
            ])
            .output()
            .expect("spawn lpm install")
    };
    let seed = install();
    assert!(
        seed.status.success(),
        "{}",
        String::from_utf8_lossy(&seed.stderr)
    );
    age_lockfile_to_version_13_without_libc(&project);
    std::fs::remove_dir_all(project.cache_dir()).expect("drop cached registry metadata");

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/app"))
        .args(["uninstall", EXTRA, "--yes"])
        .output()
        .expect("spawn member lpm uninstall");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pruned = project.read_file("lpm.lock");
    assert!(!pruned.contains(EXTRA), "{pruned}");
    assert!(pruned.contains("lockfile-version = 13"), "{pruned}");
    assert!(locked_workspace_native(&project).libc.is_empty());

    let repaired = install();
    let stderr = String::from_utf8_lossy(&repaired.stderr);
    assert!(repaired.status.success(), "{stderr}");
    assert!(
        stderr.contains("Recovered the libc restriction of 1 Linux native package in lpm.lock"),
        "{stderr}"
    );
    assert!(project.read_file("lpm.lock").contains(&format!(
        "lockfile-version = {}",
        lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    )));
    assert_eq!(locked_workspace_native(&project).libc, [LIBC_VALUE]);
}

// ─── Workspace dispatch: --filter / -w ─────────────────────────────────

fn seed_workspace_with_shared_dep(project: &TempProject) {
    // Add `lodash` to both app and utils so we can verify --filter
    // mutates only the targeted member's package.json.
    for member in ["app", "utils"] {
        let pkg_path = format!("packages/{member}/package.json");
        let pkg_content = project.read_file(&pkg_path);
        let mut pkg: serde_json::Value =
            serde_json::from_str(&pkg_content).expect("parse member package.json");
        let deps = pkg["dependencies"]
            .as_object_mut()
            .expect("dependencies must be an object");
        deps.insert("lodash".to_string(), serde_json::json!("4.17.21"));
        project.write_file(&pkg_path, &serde_json::to_string_pretty(&pkg).unwrap());
    }
}

fn read_member_deps(
    project: &TempProject,
    member: &str,
) -> serde_json::Map<String, serde_json::Value> {
    let content = project.read_file(&format!("packages/{member}/package.json"));
    let pkg: serde_json::Value = serde_json::from_str(&content).expect("parse member package.json");
    pkg["dependencies"].as_object().cloned().unwrap_or_default()
}

#[test]
fn uninstall_filter_removes_only_from_targeted_member() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_shared_dep(&project);

    let output = lpm(&project)
        .args(["uninstall", "lodash", "--filter", "@test/app", "--yes"])
        .output()
        .expect("failed to run lpm uninstall --filter");

    assert!(
        output.status.success(),
        "uninstall --filter must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let app_deps = read_member_deps(&project, "app");
    let utils_deps = read_member_deps(&project, "utils");

    assert!(
        !app_deps.contains_key("lodash"),
        "lodash must be removed from @test/app, got: {app_deps:?}"
    );
    assert!(
        utils_deps.contains_key("lodash"),
        "lodash must remain in @test/utils (not in filter), got: {utils_deps:?}"
    );
}

#[test]
fn uninstall_workspace_root_removes_from_root_only() {
    let project = TempProject::from_fixture("workspace-monorepo");
    // Add lodash to the workspace root manifest.
    let root_content = project.read_file("package.json");
    let mut root_pkg: serde_json::Value =
        serde_json::from_str(&root_content).expect("parse root package.json");
    root_pkg["dependencies"] = serde_json::json!({ "lodash": "4.17.21" });
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&root_pkg).unwrap(),
    );
    seed_workspace_with_shared_dep(&project);

    let output = lpm(&project)
        .args(["uninstall", "lodash", "-w"])
        .output()
        .expect("failed to run lpm uninstall -w");

    assert!(
        output.status.success(),
        "uninstall -w must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let root_content_after = project.read_file("package.json");
    let root_after: serde_json::Value = serde_json::from_str(&root_content_after).unwrap();
    let root_deps = root_after["dependencies"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    assert!(
        !root_deps.contains_key("lodash"),
        "lodash must be removed from workspace root, got: {root_deps:?}"
    );

    // Members untouched
    let app_deps = read_member_deps(&project, "app");
    let utils_deps = read_member_deps(&project, "utils");
    assert!(
        app_deps.contains_key("lodash"),
        "uninstall -w must not touch member manifests, got: {app_deps:?}"
    );
    assert!(
        utils_deps.contains_key("lodash"),
        "uninstall -w must not touch member manifests, got: {utils_deps:?}"
    );
}

#[test]
fn uninstall_filter_typo_without_fail_flag_exits_zero() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_shared_dep(&project);

    let output = lpm(&project)
        .args([
            "uninstall",
            "lodash",
            "--filter",
            "this-package-does-not-exist",
        ])
        .output()
        .expect("failed to run lpm uninstall --filter (typo)");

    assert!(
        output.status.success(),
        "empty-match without --fail-if-no-match must exit 0"
    );

    // Nothing should have been removed.
    let app_deps = read_member_deps(&project, "app");
    assert!(
        app_deps.contains_key("lodash"),
        "no member must be mutated when filter matches nothing"
    );
}

#[test]
fn uninstall_filter_typo_with_fail_flag_exits_nonzero() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_shared_dep(&project);

    let output = lpm(&project)
        .args([
            "uninstall",
            "lodash",
            "--filter",
            "this-package-does-not-exist",
            "--fail-if-no-match",
        ])
        .output()
        .expect("failed to run lpm uninstall --filter --fail-if-no-match");

    assert!(
        !output.status.success(),
        "empty-match with --fail-if-no-match must exit non-zero"
    );
}

#[test]
fn uninstall_w_and_filter_together_is_rejected() {
    let project = TempProject::from_fixture("workspace-monorepo");
    seed_workspace_with_shared_dep(&project);

    let output = lpm(&project)
        .args(["uninstall", "lodash", "-w", "--filter", "@test/app"])
        .output()
        .expect("failed to run lpm uninstall -w --filter");

    assert!(
        !output.status.success(),
        "-w + --filter together must be rejected (mutually exclusive)"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`-w`") || stderr.contains("`--filter`") || stderr.contains("filter"),
        "stderr must explain the mutual-exclusion, got:\n{stderr}",
    );
}

type CustomVersionSpec<'a> = (&'a str, serde_json::Value, &'a [(&'a str, &'a [u8])]);

async fn publish_versions(
    registry: &MockRegistry,
    name: &str,
    versions: &[CustomVersionSpec<'_>],
) -> Vec<String> {
    let mut versions_map = serde_json::Map::new();
    let mut tarballs = Vec::with_capacity(versions.len());
    let mut integrities = Vec::with_capacity(versions.len());
    let mut latest = "";
    for (version, pkg_json, files) in versions {
        latest = version;
        let tarball = make_tarball_from_pkg_json(pkg_json.clone(), files);
        let integrity = lpm_store::compute_sri_hash(&tarball);
        integrities.push(integrity.clone());
        let mut entry = pkg_json.clone();
        entry["dist"] = serde_json::json!({
            "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(name, version)),
            "integrity": integrity,
        });
        versions_map.insert((*version).to_string(), entry);
        tarballs.push((*version, tarball));
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": versions_map,
    });
    registry
        .with_package_metadata_and_tarballs(name, metadata, &tarballs)
        .await;
    integrities
}

#[tokio::test]
async fn uninstall_removes_the_package_folders_from_the_project_store() {
    let registry = MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "store-prune-pkg",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_versions(
        &registry,
        "store-prune-pkg",
        &[(
            "1.0.0",
            dep_json,
            &[("index.js", b"module.exports = 'prune-me';\n")],
        )],
    )
    .await;

    let kept_json = serde_json::json!({
        "name": "store-keep-pkg",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_versions(
        &registry,
        "store-keep-pkg",
        &[(
            "1.0.0",
            kept_json,
            &[("index.js", b"module.exports = 'keep-me';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"store-cleanup-test","version":"1.0.0","dependencies":{"store-prune-pkg":"1.0.0","store-keep-pkg":"1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let store_root = project.path().join("node_modules/.lpm");
    let has_store_entry = |prefix: &str| {
        std::fs::read_dir(&store_root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(prefix))
    };
    assert!(has_store_entry("store-prune-pkg@1.0.0"));
    assert!(has_store_entry("store-keep-pkg@1.0.0"));

    let uninstall = lpm(&project)
        .args(["uninstall", "store-prune-pkg"])
        .output()
        .expect("uninstall");
    assert!(
        uninstall.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
    let stderr = String::from_utf8_lossy(&uninstall.stderr);
    assert!(
        stderr.contains("Removed ") && stderr.contains("from node_modules"),
        "expected apparent size removed from node_modules, got:\n{stderr}"
    );
    assert!(
        !has_store_entry("store-prune-pkg@1.0.0"),
        "uninstalled package folder must be removed from node_modules/.lpm"
    );
    assert!(
        has_store_entry("store-keep-pkg@1.0.0"),
        "remaining package folder must stay in node_modules/.lpm"
    );
}

#[tokio::test]
async fn uninstall_deletes_the_patch_file_of_a_removed_package() {
    let registry = MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "patched-remove-pkg",
        "version": "1.0.0",
        "main": "index.js"
    });
    let integrities = publish_versions(
        &registry,
        "patched-remove-pkg",
        &[(
            "1.0.0",
            dep_json,
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await;
    let integrity = &integrities[0];

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "uninstall-patch-file",
            "version": "1.0.0",
            "dependencies": {{ "patched-remove-pkg": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "patched-remove-pkg@1.0.0": {{
                        "path": "patches/patched-remove-pkg@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/patched-remove-pkg@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );
    assert!(
        lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "patched-remove-pkg"])
        .output()
        .expect("uninstall patched pkg");
    assert!(
        uninstall.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
    assert!(
        !project
            .path()
            .join("patches/patched-remove-pkg@1.0.0.patch")
            .exists(),
        "unreferenced patch file must be deleted when package is uninstalled"
    );
}

#[test]
fn uninstall_of_an_optional_dependency_says_how_to_remove_it() {
    let project = TempProject::empty(
        r#"{"name":"opt-dep-test","version":"1.0.0","optionalDependencies":{"is-odd":"3.0.1"}}"#,
    );

    let out = lpm(&project)
        .args(["uninstall", "is-odd"])
        .output()
        .expect("uninstall optional dep");
    assert!(out.status.success(), "uninstall optional dep must exit 0");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("optionalDependencies") && stderr.contains("package.json"),
        "output must explain optionalDependencies and how to remove it:\n{stderr}"
    );

    let json_out = lpm(&project)
        .args(["--json", "uninstall", "is-odd"])
        .output()
        .expect("uninstall optional dep --json");
    assert!(json_out.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(
        payload["kept_in_other_sections"],
        serde_json::json!({ "is-odd": ["optionalDependencies"] })
    );
    insta::assert_json_snapshot!(
        "uninstall_kept_in_other_sections_json",
        serde_json::json!({
            "success": payload["success"],
            "removed": payload["removed"],
            "not_found": payload["not_found"],
            "kept_in_other_sections": payload["kept_in_other_sections"],
        })
    );
}

#[test]
fn uninstall_without_package_json_names_the_missing_file() {
    let project = TempProject::empty(r#"{"name":"temp","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).unwrap();
    let out = lpm(&project)
        .args(["--json", "uninstall", "nonexistent"])
        .output()
        .expect("uninstall without package.json");
    assert!(!out.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["error_code"], "not_found");
    let msg = payload["error"].as_str().unwrap_or("");
    assert!(
        msg.contains("package.json"),
        "error must name missing package.json, got: {msg}"
    );
}

#[test]
fn version_without_package_json_names_the_missing_file_and_creates_no_state() {
    let project = TempProject::empty(r#"{"name":"temp","version":"1.0.0"}"#);
    std::fs::remove_file(project.path().join("package.json")).unwrap();
    let out = lpm(&project)
        .args(["--json", "version", "patch"])
        .output()
        .expect("version without package.json");
    assert!(!out.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["error_code"], "not_found");
    let msg = payload["error"].as_str().unwrap_or("");
    assert!(
        msg.contains("package.json"),
        "error must name missing package.json, got: {msg}"
    );
    assert!(
        !project.path().join(".lpm").exists(),
        "version without package.json must not create .lpm state"
    );
}

#[test]
fn uninstall_at_workspace_root_asks_where_to_remove_from() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );

    let out = lpm(&project)
        .args(["uninstall", "lodash"])
        .output()
        .expect("uninstall at workspace root");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remove") && !stderr.contains("WHERE to add"),
        "uninstall at workspace root must ask where to remove from, got:\n{stderr}"
    );
}

#[tokio::test]
async fn uninstall_keeps_a_command_that_a_remaining_alias_provides() {
    let registry = MockRegistry::start().await;
    let bin_v1 = serde_json::json!({
        "name": "cli-tool",
        "version": "1.0.0",
        "bin": { "mycli": "bin/cli.js" }
    });
    let bin_v2 = serde_json::json!({
        "name": "cli-tool",
        "version": "2.0.0",
        "bin": { "mycli": "bin/cli.js" }
    });
    publish_versions(
        &registry,
        "cli-tool",
        &[
            (
                "1.0.0",
                bin_v1,
                &[(
                    "bin/cli.js",
                    b"#!/usr/bin/env node\nconsole.log('cli-v1');\n",
                )],
            ),
            (
                "2.0.0",
                bin_v2,
                &[(
                    "bin/cli.js",
                    b"#!/usr/bin/env node\nconsole.log('cli-v2');\n",
                )],
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "alias-bin-test",
            "version": "1.0.0",
            "dependencies": {
                "cli-tool": "2.0.0",
                "cli-tool-old": "npm:cli-tool@1.0.0"
            }
        }"#,
    );
    let install = lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "cli-tool"])
        .output()
        .expect("uninstall cli-tool");
    assert!(
        uninstall.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let shim = project_bin_path(&project, "mycli");
    assert!(
        shim.exists(),
        "bin shim for remaining alias provider must stay available at {}",
        shim.display()
    );
    let run_bin = std::process::Command::new(&shim)
        .current_dir(project.path())
        .output()
        .expect("execute restored mycli shim");
    assert!(
        run_bin.status.success(),
        "restored mycli shim failed: {}",
        String::from_utf8_lossy(&run_bin.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_bin.stdout).trim(), "cli-v1");
}

#[tokio::test]
async fn uninstall_keeps_virtual_store_entry_when_another_alias_or_transitive_still_uses_it() {
    let registry = MockRegistry::start().await;
    let leaf_json = serde_json::json!({
        "name": "shared-leaf",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_versions(
        &registry,
        "shared-leaf",
        &[(
            "1.0.0",
            leaf_json,
            &[("index.js", b"module.exports = 'leaf';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "alias-retain-test",
            "version": "1.0.0",
            "dependencies": {
                "shared-leaf": "1.0.0",
                "backup-leaf": "npm:shared-leaf@1.0.0"
            }
        }"#,
    );
    let install = lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "shared-leaf"])
        .output()
        .expect("uninstall shared-leaf");
    assert!(
        uninstall.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    assert!(
        !project.path().join("node_modules/shared-leaf").exists(),
        "direct root symlink for removed shared-leaf must be removed"
    );
    assert!(
        project
            .path()
            .join("node_modules/backup-leaf/index.js")
            .is_file(),
        "aliased package must remain intact and readable after removing the non-aliased entry"
    );
    let content =
        std::fs::read_to_string(project.path().join("node_modules/backup-leaf/index.js")).unwrap();
    assert_eq!(content, "module.exports = 'leaf';\n");
}

#[tokio::test]
async fn uninstall_at_workspace_root_preserves_member_dependencies_in_shared_store() {
    let registry = MockRegistry::start().await;
    let root_dep_json = serde_json::json!({
        "name": "root-tool",
        "version": "1.0.0",
        "main": "index.js"
    });
    let member_dep_json = serde_json::json!({
        "name": "member-lib",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_versions(
        &registry,
        "root-tool",
        &[(
            "1.0.0",
            root_dep_json,
            &[("index.js", b"module.exports = 'root';\n")],
        )],
    )
    .await;
    publish_versions(
        &registry,
        "member-lib",
        &[(
            "1.0.0",
            member_dep_json,
            &[("index.js", b"module.exports = 'member';\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-root-prune",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": {
                "root-tool": "1.0.0"
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "member-lib": "1.0.0"
            }
        }"#,
    );

    let install = lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "-w", "root-tool"])
        .output()
        .expect("workspace root uninstall");
    assert!(
        uninstall.status.success(),
        "workspace root uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let member_index = project
        .path()
        .join("packages/app/node_modules/member-lib/index.js");
    assert!(
        member_index.is_file(),
        "member dependency must remain readable after workspace-root uninstall"
    );
    assert_eq!(
        std::fs::read_to_string(member_index).unwrap(),
        "module.exports = 'member';\n"
    );
}

#[test]
fn uninstall_dual_declared_dependency_reports_it_as_kept_in_optional_section() {
    let project = TempProject::empty(
        r#"{
            "name": "dual-dep-app",
            "version": "1.0.0",
            "dependencies": { "dual-pkg": "1.0.0" },
            "optionalDependencies": { "dual-pkg": "1.0.0" }
        }"#,
    );

    let out = lpm(&project)
        .args(["--json", "uninstall", "dual-pkg"])
        .output()
        .expect("uninstall dual-declared dep");
    assert!(
        out.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["removed"], serde_json::json!(["dual-pkg"]));
    assert_eq!(
        payload["kept_in_other_sections"],
        serde_json::json!({ "dual-pkg": ["optionalDependencies"] })
    );
}

#[tokio::test]
async fn uninstall_at_workspace_root_preserves_root_patch_still_used_by_workspace_member() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let sri = publish_versions(
        &registry,
        "shared-patched",
        &[(
            "1.0.0",
            serde_json::json!({"name":"shared-patched","version":"1.0.0","main":"index.js"}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await
    .pop()
    .unwrap();

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "ws-root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": {{ "shared-patched": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "shared-patched@1.0.0": {{
                        "path": "patches/shared-patched@1.0.0.patch",
                        "originalIntegrity": "{sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/shared-patched@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"shared-patched":"1.0.0"}}"#,
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "-w", "shared-patched"])
        .output()
        .expect("uninstall shared-patched from workspace root");
    assert!(
        uninstall.status.success(),
        "workspace-root uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let root_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        root_pkg["lpm"]["patchedDependencies"]
            .get("shared-patched@1.0.0")
            .is_some(),
        "workspace-root uninstall must keep root patch registration while a workspace member still depends on the package: {root_pkg}"
    );
    assert!(
        project
            .path()
            .join("patches/shared-patched@1.0.0.patch")
            .is_file(),
        "workspace-root patch file must remain on disk while a workspace member still depends on the package"
    );
}

#[tokio::test]
async fn uninstall_without_lockfile_preserves_transitive_dependency_in_virtual_store() {
    let registry = support::mock_registry::MockRegistry::start().await;
    publish_versions(
        &registry,
        "nolock-leaf",
        &[(
            "1.0.0",
            serde_json::json!({"name":"nolock-leaf","version":"1.0.0","main":"index.js"}),
            &[("index.js", b"module.exports = 'leaf-ok';\n")],
        )],
    )
    .await;
    publish_versions(
        &registry,
        "nolock-parent",
        &[(
            "1.0.0",
            serde_json::json!({
                "name": "nolock-parent",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": { "nolock-leaf": "1.0.0" }
            }),
            &[("index.js", b"module.exports = require('nolock-leaf');\n")],
        )],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "nolock-app",
            "version": "1.0.0",
            "dependencies": {
                "nolock-parent": "1.0.0",
                "nolock-leaf": "1.0.0"
            }
        }"#,
    );
    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("install");
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // Delete lpm.lock before uninstalling direct dep `nolock-leaf`.
    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    let lockb = project.path().join("lpm.lockb");
    if lockb.exists() {
        std::fs::remove_file(lockb).unwrap();
    }

    let uninstall = lpm(&project)
        .args(["uninstall", "nolock-leaf"])
        .output()
        .expect("uninstall without lockfile");
    assert!(
        uninstall.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let check = std::process::Command::new("node")
        .current_dir(project.path())
        .args(["-e", "process.stdout.write(require('nolock-parent'))"])
        .output()
        .expect("require nolock-parent after lockfile-less uninstall");
    assert!(
        check.status.success(),
        "surviving parent dependency must still resolve its transitive dep in virtual store: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&check.stdout), "leaf-ok");
}

#[tokio::test]
async fn uninstall_at_workspace_root_prunes_root_patch_overridden_by_member() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let sri = publish_versions(
        &registry,
        "overridden-leaf",
        &[(
            "1.0.0",
            serde_json::json!({"name":"overridden-leaf","version":"1.0.0","main":"index.js"}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await
    .pop()
    .unwrap();

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "ws-root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": {{ "overridden-leaf": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "overridden-leaf@1.0.0": {{
                        "path": "patches/root-override.patch",
                        "originalIntegrity": "{sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/root-override.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'root';\n",
    );
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {{ "overridden-leaf": "1.0.0" }},
                "lpm": {{
                    "patchedDependencies": {{
                        "overridden-leaf@1.0.0": {{
                            "path": "patches/member-override.patch",
                            "originalIntegrity": "{sri}"
                        }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(
        "packages/app/patches/member-override.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'member';\n",
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "-w", "overridden-leaf"])
        .output()
        .expect("uninstall overridden-leaf from workspace root");
    assert!(
        uninstall.status.success(),
        "workspace-root uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let root_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        root_pkg["lpm"]["patchedDependencies"].is_null(),
        "root patch overridden by member must be pruned when root uninstalls the package: {root_pkg}"
    );
    assert!(
        !project.path().join("patches/root-override.patch").exists(),
        "overridden root patch file must be deleted when root uninstalls the package"
    );
    assert!(
        project
            .path()
            .join("packages/app/patches/member-override.patch")
            .is_file(),
        "member's own overriding patch file must remain intact"
    );
}

#[tokio::test]
async fn uninstall_at_workspace_root_keeps_root_patch_for_unprojected_member_with_different_selector()
 {
    let registry = support::mock_registry::MockRegistry::start().await;
    let sri_v1 = publish_versions(
        &registry,
        "multi-leaf",
        &[
            (
                "1.0.0",
                serde_json::json!({"name":"multi-leaf","version":"1.0.0","main":"index.js"}),
                &[("index.js", b"module.exports = 'v1';\n")],
            ),
            (
                "2.0.0",
                serde_json::json!({"name":"multi-leaf","version":"2.0.0","main":"index.js"}),
                &[("index.js", b"module.exports = 'v2';\n")],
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
            "dependencies": {{ "multi-leaf": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "multi-leaf@1.0.0": {{
                        "path": "patches/root-v1.patch",
                        "originalIntegrity": "{}"
                    }}
                }}
            }}
        }}"#,
        sri_v1[0]
    ));
    project.write_file(
        "patches/root-v1.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'v1';\n+module.exports = 'root-v1';\n",
    );

    // Install root before adding `packages/app` so `lpm.lock` exists for the
    // workspace root while `packages/app` has no importer projection yet.
    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace root install");
    assert!(
        install.status.success(),
        "workspace root install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {{
                    "leaf-v1": "npm:multi-leaf@1.0.0",
                    "leaf-v2": "npm:multi-leaf@2.0.0"
                }},
                "lpm": {{
                    "patchedDependencies": {{
                        "multi-leaf@2.0.0": {{
                            "path": "patches/member-v2.patch",
                            "originalIntegrity": "{}"
                        }}
                    }}
                }}
            }}"#,
            sri_v1[1]
        ),
    );
    project.write_file(
        "packages/app/patches/member-v2.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'v2';\n+module.exports = 'member-v2';\n",
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "-w", "multi-leaf"])
        .output()
        .expect("uninstall multi-leaf from workspace root with unprojected member");
    assert!(
        uninstall.status.success(),
        "workspace-root uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let root_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        root_pkg["lpm"]["patchedDependencies"]["multi-leaf@1.0.0"].is_object(),
        "root patch for 1.0.0 must be preserved when an unprojected member only overrides 2.0.0: {root_pkg}"
    );
    assert!(
        project.path().join("patches/root-v1.patch").is_file(),
        "root patch file for 1.0.0 must remain on disk"
    );
}

#[tokio::test]
async fn uninstall_at_workspace_root_syncs_sibling_importer_fingerprint_for_lpm_ci() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let sri = publish_versions(
        &registry,
        "shadowed-leaf",
        &[(
            "1.0.0",
            serde_json::json!({"name":"shadowed-leaf","version":"1.0.0","main":"index.js"}),
            &[("index.js", b"module.exports = 'orig';\n")],
        )],
    )
    .await
    .pop()
    .unwrap();

    let project = TempProject::empty(
        r#"{
            "name": "ws-root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "shadowed-leaf": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "shadowed-leaf@^1.0.0": {
                        "path": "patches/root-range.patch"
                    }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/root-range.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'root';\n",
    );
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{
                "name": "app",
                "version": "1.0.0",
                "dependencies": {{ "shadowed-leaf": "1.0.0" }},
                "lpm": {{
                    "patchedDependencies": {{
                        "shadowed-leaf@1.0.0": {{
                            "path": "patches/member-exact.patch",
                            "originalIntegrity": "{sri}"
                        }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(
        "packages/app/patches/member-exact.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'member';\n",
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let uninstall = lpm(&project)
        .args(["uninstall", "-w", "shadowed-leaf"])
        .output()
        .expect("uninstall shadowed-leaf from workspace root");
    assert!(
        uninstall.status.success(),
        "workspace-root uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );

    let ci = support::lpm_with_registry(&project, &registry.url())
        .args(["ci"])
        .output()
        .expect("lpm ci across workspace after pruning shadowed root range patch");
    assert!(
        ci.status.success(),
        "lpm ci must succeed across the workspace after pruning a shadowed root range selector:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
}
