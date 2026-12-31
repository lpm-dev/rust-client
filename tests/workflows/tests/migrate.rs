//! Workflow tests for `lpm migrate`.
//!
//! Tests the full migration path from npm/yarn/pnpm/bun lockfiles to LPM,
//! including backup creation, rollback, and dry-run.

#[path = "migrate_contract/mod.rs"]
mod migrate_contract;
#[path = "migrate_registry/mod.rs"]
mod migrate_registry;
#[allow(unused_imports)]
use crate::support;

use support::assertions;
use support::{TempProject, configure_fake_node, lpm};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for cc in chars.by_ref() {
                let cb = cc as u32;
                if (0x40..=0x7e).contains(&cb) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ─── npm Migration ───────────────────────────────────────────────

#[test]
fn migrate_npm_creates_lockfile() {
    let project = TempProject::from_fixture("migrate-npm");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assertions::assert_only_the_text_lockfile_exists(project.path());
}

#[test]
fn a_migration_waiting_for_another_one_decides_on_what_that_one_left() {
    use std::io::{BufRead as _, Read as _};
    let project = TempProject::from_fixture("migrate-npm");
    let state = project.path().join(".lpm");
    std::fs::create_dir_all(&state).unwrap();
    let held = lpm_common::acquire_single_file_exclusive_lock_from_file(
        lpm_common::open_lock_file_nofollow(&state.join("migrate.lock")).unwrap(),
    )
    .unwrap();
    let mut child = support::lpm_spawnable(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-ci",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut waiting = String::new();
    while !waiting.contains("Waiting for another lpm operation") {
        waiting.clear();
        assert_ne!(
            stderr.read_line(&mut waiting).unwrap(),
            0,
            "the migration finished without waiting for the lock"
        );
    }
    project.write_file("lpm.lock", "written while the migration waited\n");
    drop(held);

    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();

    assert!(!status.success(), "{stdout}");
    assert!(stdout.contains("lpm.lock already exists"), "{stdout}");
    assert_eq!(
        project.read_file("lpm.lock"),
        "written while the migration waited\n"
    );
}

#[test]
fn a_migration_refused_for_an_existing_lockfile_leaves_the_project_as_it_was() {
    for workspace in [false, true] {
        let project = TempProject::from_fixture("migrate-npm");
        if workspace {
            project.write_file(
                "package.json",
                r#"{"name":"npm-migrate-test","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}"#,
            );
            project.write_file(
                "packages/app/package.json",
                r#"{"name":"app","version":"1.0.0"}"#,
            );
        }
        project.write_file("lpm.lock", "kept\n");

        let output = lpm(&project)
            .args(["migrate", "--no-install"])
            .output()
            .expect("failed to run lpm migrate");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "workspace {workspace}: {stderr}");
        assert!(stderr.contains("lpm.lock already exists"), "{stderr}");
        assert_eq!(project.read_file("lpm.lock"), "kept\n");
        assert!(
            !project.path().join(".lpm").exists(),
            "workspace {workspace}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn migrate_writes_npmrc_without_access_its_directory_hands_down() {
    use std::os::unix::fs::PermissionsExt as _;
    for existing in [Some("//registry.npmjs.org/:_authToken=secret\n"), None] {
        let project = TempProject::from_fixture("migrate-npm");
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "group:everyone allow read,file_inherit"])
            .arg(project.path())
            .status()
            .unwrap();
        assert!(status.success());
        if let Some(contents) = existing {
            project.write_file(".npmrc", contents);
        }

        let output = lpm(&project)
            .args(["migrate", "--no-install", "--force"])
            .output()
            .expect("failed to run lpm migrate");

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let npmrc = project.path().join(".npmrc");
        assert!(project.read_file(".npmrc").contains("@lpm.dev:registry="));
        assert_eq!(
            std::fs::metadata(&npmrc).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            !lpm_common::macos_acl::has_extended_acl_at(&npmrc).unwrap(),
            "existing .npmrc: {existing:?}"
        );
    }
}

#[test]
fn migrate_npm_creates_backup() {
    let project = TempProject::from_fixture("migrate-npm");

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    assertions::assert_backup_exists(project.path(), "package-lock.json");
}

// ─── yarn Migration ──────────────────────────────────────────────

#[test]
fn migrate_yarn_creates_lockfile() {
    let project = TempProject::from_fixture("migrate-yarn");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate (yarn) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assertions::assert_only_the_text_lockfile_exists(project.path());
}

// ─── pnpm Migration ─────────────────────────────────────────────

#[test]
fn migrate_pnpm_creates_lockfile() {
    let project = TempProject::from_fixture("migrate-pnpm");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate (pnpm) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assertions::assert_only_the_text_lockfile_exists(project.path());
}

#[test]
fn migrate_human_output_uses_slim_contract() {
    let project = TempProject::from_fixture("migrate-pnpm");

    let output = lpm(&project)
        .args([
            "--color=always",
            "migrate",
            "--no-install",
            "--force",
            "--skip-verify",
            "--no-npmrc",
        ])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr_raw = String::from_utf8_lossy(&output.stderr);
    let stderr = strip_ansi(&stderr_raw);

    for expected in [
        "› Detecting current package manager",
        "source:",
        "pnpm-lock.yaml",
        "backups:",
        "✓ Converted lockfile",
        "wrote:",
        "lpm.lock",
        "✓ Done · migration completed successfully",
    ] {
        assert!(
            stderr.contains(expected),
            "migrate slim output missing {expected:?}, got:\n{stderr}"
        );
    }
    assert!(
        !stderr.contains("lpm.lockb"),
        "migrate no longer writes lpm.lockb, got:\n{stderr}"
    );

    assert!(
        stderr_raw.contains("\u{1b}[2msource:")
            && stderr_raw.contains("\u{1b}[2mbackups:")
            && stderr_raw.contains("\u{1b}[33mpnpm-lock.yaml"),
        "migrate slim output must dim labels and color the source lockfile, got:\n{stderr_raw:?}"
    );
    assert!(
        !stderr.contains("Migrating to LPM")
            && !stderr.contains("[1/")
            && !stderr.contains("Next steps:"),
        "migrate output must drop the old banner, step counters, and next-steps footer, got:\n{stderr}"
    );
}

// ─── pnpm.overrides translation ──────────────────

/// Clean translation: `pnpm.overrides` populated, no existing
/// `lpm.overrides`. Migration should write the converted block to
/// `lpm.overrides`, back up `package.json`, and report on stderr.
#[test]
fn migrate_pnpm_translates_overrides_to_lpm_section() {
    let project = TempProject::from_fixture("migrate-pnpm-overrides");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Verify lpm.overrides was populated with the pnpm entries.
    let pkg_json = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    let pkg: serde_json::Value = serde_json::from_str(&pkg_json).unwrap();
    let lpm_overrides = pkg["lpm"]["overrides"]
        .as_object()
        .expect("lpm.overrides must be an object after migrate");
    assert_eq!(
        lpm_overrides.get("lodash").and_then(|v| v.as_str()),
        Some("^4.17.21"),
        "lodash entry should be carried over verbatim"
    );
    assert_eq!(
        lpm_overrides.get("react").and_then(|v| v.as_str()),
        Some("18.2.0")
    );

    // pnpm.overrides should still be in place — migrate doesn't strip
    // it (transition safety, FLAG F). The diff-aware install warning
    // silences naturally because lpm.overrides now mirrors it.
    let pnpm_overrides = pkg["pnpm"]["overrides"]
        .as_object()
        .expect("pnpm.overrides should remain in place after migrate");
    assert_eq!(pnpm_overrides.len(), 2);

    // package.json was backed up because the plan had entries to apply.
    assertions::assert_backup_exists(project.path(), "package.json");

    // stderr should report the translation count.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Translated 2 `pnpm.overrides`"),
        "stderr should report translation count, got:\n{stderr}"
    );
}

/// Conflict path: `pnpm.overrides` and existing `lpm.overrides` both
/// have the same key with DIFFERENT targets. Migration must abort
/// before any disk mutation and report the offending key.
#[test]
fn migrate_pnpm_overrides_conflict_aborts_before_any_write() {
    let project = TempProject::from_fixture("migrate-pnpm-overrides-conflict");

    // Capture the pre-migration package.json bytes — they must be
    // unchanged after the failed migration.
    let pkg_before = std::fs::read_to_string(project.path().join("package.json")).unwrap();

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        !output.status.success(),
        "migration must fail on conflict, got success.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr_clean = strip_ansi(&stderr);
    assert!(
        stderr_clean.contains("✗ Cannot translate `pnpm.overrides` to `lpm.overrides`"),
        "stderr should render the conflict headline as a slim failure line, got:\n{stderr_clean}"
    );
    assert!(
        !stderr_clean.contains("  error ") && !stderr_clean.contains("error:"),
        "stderr must not use the legacy raw error label, got:\n{stderr_clean}"
    );
    assert!(
        stderr.contains("conflicts with existing `lpm.overrides`"),
        "stderr should describe the conflict, got:\n{stderr}"
    );
    assert!(
        stderr.contains("`lodash`"),
        "stderr should name the conflicting key, got:\n{stderr}"
    );
    assert!(
        stderr.contains("No files were modified"),
        "stderr should reassure the user no disk mutation happened, got:\n{stderr}"
    );

    // Concrete proof of the "no files modified" claim: package.json
    // bytes must be identical to the pre-migration content, lpm.lock
    // must not exist, and no .backup files should be lying around.
    let pkg_after = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    assert_eq!(
        pkg_before, pkg_after,
        "package.json must be byte-identical after a conflict-aborted migration"
    );
    assert!(
        !project.path().join("lpm.lock").exists(),
        "lpm.lock must not exist — abort happened before the lockfile write"
    );
    assert!(
        !project.path().join(".lpm/migrate-backup").exists(),
        "no migration backup — the backup chain hadn't started yet"
    );
}

/// Dry-run with translatable entries: report the count, no writes.
#[test]
fn migrate_pnpm_overrides_dry_run_reports_translation_count() {
    let project = TempProject::from_fixture("migrate-pnpm-overrides");

    let output = lpm(&project)
        .args(["migrate", "--dry-run"])
        .output()
        .expect("failed to run lpm migrate --dry-run");

    assert!(output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("2 `pnpm.overrides`"),
        "dry-run should report translation count, got:\n{stderr}"
    );
    assert!(stderr.contains("No files written"));

    // Concrete: lpm.overrides should NOT be present after a dry run.
    let pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("package.json")).unwrap(),
    )
    .unwrap();
    assert!(
        pkg["lpm"]["overrides"].is_null(),
        "dry-run must not modify package.json"
    );
}

// ─── pnpm.patchedDependencies translation ──────────

/// Clean translation: `pnpm.patchedDependencies` populated, source
/// patch file present at the user's path, no existing
/// `lpm.patchedDependencies`. Migrate must:
///   1. Bind integrity from the migrated lockfile
///   2. Copy the source patch file to LPM's canonical path (or no-op
///      for self-copy)
///   3. Write `lpm.patchedDependencies[k] = { path, originalIntegrity }`
///   4. Back up package.json (since the plan has entries to apply)
#[test]
fn migrate_pnpm_translates_patches_to_lpm_section() {
    let project = TempProject::from_fixture("migrate-pnpm-patches");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Verify lpm.patchedDependencies got the entry with both `path`
    // and `originalIntegrity` populated.
    let pkg_json = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    let pkg: serde_json::Value = serde_json::from_str(&pkg_json).unwrap();
    let entry = &pkg["lpm"]["patchedDependencies"]["ms@2.1.3"];
    assert!(
        entry.is_object(),
        "lpm.patchedDependencies[ms@2.1.3] must be an object"
    );
    assert_eq!(
        entry["path"].as_str(),
        Some("patches/ms@2.1.3.patch"),
        "path should point at LPM's canonical destination"
    );
    let integrity = entry["originalIntegrity"]
        .as_str()
        .expect("originalIntegrity must be present");
    assert!(
        integrity.starts_with("sha512-"),
        "originalIntegrity should be the SRI from the migrated lockfile, got: {integrity}"
    );

    // pnpm.patchedDependencies stays in place (transition safety).
    let pnpm_block = &pkg["pnpm"]["patchedDependencies"];
    assert!(pnpm_block.is_object());
    assert!(pnpm_block.get("ms@2.1.3").is_some());

    // Source path == canonical LPM dest in this fixture, so it's a
    // self-copy: dest patch file must exist with the original content.
    let dest_content = std::fs::read_to_string(project.path().join("patches/ms@2.1.3.patch"))
        .expect("patch file must still exist after self-copy translation");
    assert!(
        dest_content.contains("/* patched */"),
        "patch file content should be intact"
    );

    // package.json was backed up because the plan had entries.
    assertions::assert_backup_exists(project.path(), "package.json");

    let lockfile = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock"))
        .expect("migrated lockfile must remain readable");
    assert_eq!(
        lockfile.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS,
        "--no-install migration cannot claim exact package-instance identity"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Translated 1 `pnpm.patchedDependencies`"),
        "stderr should report translation count, got:\n{stderr}"
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "LPM CLI no longer writes lpm.lockb"
    );
    assert!(
        !stderr.contains("wrote:   lpm.lockb"),
        "migrate must not report writing lpm.lockb: {stderr}"
    );
}

/// Conflict path: `pnpm.patchedDependencies` and existing
/// `lpm.patchedDependencies` agree on key but disagree on `path`.
/// Migration must abort BEFORE any disk mutation.
#[test]
fn migrate_pnpm_patches_conflict_aborts_before_any_write() {
    let project = TempProject::from_fixture("migrate-pnpm-patches-conflict");

    let pkg_before = std::fs::read_to_string(project.path().join("package.json")).unwrap();

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        !output.status.success(),
        "migration must fail on conflict.\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr_clean = strip_ansi(&stderr);
    assert!(
        stderr_clean
            .contains("✗ Cannot translate `pnpm.patchedDependencies` to `lpm.patchedDependencies`"),
        "stderr should render the conflict headline as a slim failure line, got:\n{stderr_clean}"
    );
    assert!(
        !stderr_clean.contains("  error ") && !stderr_clean.contains("error:"),
        "stderr must not use the legacy raw error label, got:\n{stderr_clean}"
    );
    assert!(
        stderr.contains("conflicts with existing `lpm.patchedDependencies`"),
        "stderr should describe the conflict, got:\n{stderr}"
    );
    assert!(
        stderr.contains("`ms@2.1.3`"),
        "stderr should name the conflicting key, got:\n{stderr}"
    );
    assert!(
        stderr.contains("No files were modified"),
        "stderr should reassure no disk mutation, got:\n{stderr}"
    );

    let pkg_after = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    assert_eq!(
        pkg_before, pkg_after,
        "package.json must be byte-identical after a conflict-aborted migration"
    );
    assert!(
        !project.path().join("lpm.lock").exists(),
        "lpm.lock must not exist — abort happened before the lockfile write"
    );
    assert!(
        !project.path().join(".lpm/migrate-backup").exists(),
        "no migration backup — the backup chain hadn't started yet"
    );
}

/// Non-canonical source path: pnpm value points at `vendor-patches/`,
/// migrate copies to LPM's canonical `patches/<safe_key>.patch` AND
/// rewrites the `pnpm.patchedDependencies[k]` value to the canonical
/// path. The rewrite is what makes the diff-aware install warning
/// silence post-migrate when source paths weren't already canonical.
///
/// Asserts both halves: (1) the rewrite landed in package.json,
/// (2) `lpm install` against the migrated project is silent.
#[test]
fn migrate_pnpm_patches_rewrites_pnpm_path_for_non_canonical_source() {
    let project = TempProject::from_fixture("migrate-pnpm-patches-non-canonical");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let pkg_json = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    let pkg: serde_json::Value = serde_json::from_str(&pkg_json).unwrap();

    // LPM side gets the canonical destination
    assert_eq!(
        pkg["lpm"]["patchedDependencies"]["ms@2.1.3"]["path"].as_str(),
        Some("patches/ms@2.1.3.patch"),
    );

    // PNPM side ALSO gets rewritten to the canonical destination, so
    // the diff-aware install warning silences naturally. Without this
    // rewrite, pnpm.patchedDependencies["ms@2.1.3"] would still be
    // "vendor-patches/ms-custom.patch" and the install warning would
    // fire on every `lpm install`.
    assert_eq!(
        pkg["pnpm"]["patchedDependencies"]["ms@2.1.3"].as_str(),
        Some("patches/ms@2.1.3.patch"),
        "pnpm.patchedDependencies value must be rewritten to canonical path \
         so the diff-aware install warning is silent post-migrate"
    );

    // Patch file landed at the canonical path with original content.
    let dest_content =
        std::fs::read_to_string(project.path().join("patches/ms@2.1.3.patch")).unwrap();
    assert!(dest_content.contains("non-canonical"));

    // Original source file is left in place — transition safety. The
    // user can clean it up at their leisure.
    assert!(
        project
            .path()
            .join("vendor-patches/ms-custom.patch")
            .exists(),
        "original non-canonical source patch must remain in place"
    );

    // Concrete proof of the silent-post-migrate contract: a fresh
    // install against the migrated project should NOT fire the
    // patches warning, because pnpm and lpm now agree on the path.
    let install_output = lpm(&project)
        .args(["install"])
        .output()
        .expect("failed to run lpm install after migrate");
    let install_stderr = String::from_utf8_lossy(&install_output.stderr);
    assert!(
        !install_stderr.contains("`pnpm.patchedDependencies` entries that LPM doesn't honor"),
        "post-migrate install must be silent for non-canonical source path \
         that was successfully rewritten, but warning fired:\n{install_stderr}"
    );
}

/// Path-violation case: pnpm.patchedDependencies points at a directory.
/// Migrate must abort before any write.
#[test]
fn migrate_pnpm_patches_directory_path_aborts() {
    let project = TempProject::from_fixture("migrate-pnpm-patches");

    // Replace the package.json with one whose patch path resolves to
    // a directory (the patches dir itself).
    std::fs::write(
        project.path().join("package.json"),
        r#"{
            "name": "directory-path-test",
            "dependencies": { "ms": "^2.1.3", "depd": "^2.0.0" },
            "pnpm": {
                "patchedDependencies": {
                    "ms@2.1.3": "patches"
                }
            }
        }"#,
    )
    .unwrap();

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("path validation failures") || stderr.contains("directory"),
        "stderr should describe the path violation, got:\n{stderr}"
    );
    assert!(stderr.contains("No files were modified"));
    assert!(!project.path().join("lpm.lock").exists());
}

// ─── bun Migration ───────────────────────────────────────────────

#[test]
fn migrate_bun_creates_lockfile() {
    let project = TempProject::from_fixture("migrate-bun");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "lpm migrate (bun) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assertions::assert_only_the_text_lockfile_exists(project.path());
}

// ─── Dry Run ─────────────────────────────────────────────────────

#[test]
fn migrate_dry_run_does_not_write_lockfile() {
    let project = TempProject::from_fixture("migrate-npm");

    lpm(&project)
        .args(["migrate", "--dry-run"])
        .assert()
        .success();

    // Dry run should NOT create any lockfile
    assert!(
        !project.file_exists("lpm.lock"),
        "lpm.lock should not exist after --dry-run"
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "lpm.lockb should not exist after --dry-run"
    );
}

// ─── Rollback ────────────────────────────────────────────────────

#[test]
fn migrate_rollback_restores_original() {
    let project = TempProject::from_fixture("migrate-npm");

    // First, migrate (creates lockfile + backup)
    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    assertions::assert_only_the_text_lockfile_exists(project.path());
    assertions::assert_backup_exists(project.path(), "package-lock.json");
    assert!(
        !project.file_exists(".gitattributes"),
        "migrate leaves .gitattributes to the project"
    );

    // Now rollback — read the --json envelope so the contract is pinned
    // alongside the file-system effect assertions below.
    let rollback_out = lpm(&project)
        .args(["--json", "migrate", "--rollback"])
        .output()
        .expect("failed to run lpm migrate --rollback --json");
    assert!(
        rollback_out.status.success(),
        "migrate --rollback failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rollback_out.stdout),
        String::from_utf8_lossy(&rollback_out.stderr),
    );
    let rollback_envelope: serde_json::Value = serde_json::from_slice(&rollback_out.stdout)
        .unwrap_or_else(|e| {
            panic!(
                "migrate --rollback --json stdout must be valid JSON: {e}\n---\n{}",
                String::from_utf8_lossy(&rollback_out.stdout)
            )
        });
    assert_eq!(rollback_envelope["success"], serde_json::json!(true));
    assert_eq!(rollback_envelope["rollback"], serde_json::json!(true));
    assert!(
        rollback_envelope["restored_files"].is_array(),
        "envelope must carry a restored_files array"
    );

    // After rollback, every file the migration created must be gone:
    // `lpm.lock` and `lpm.lockb`, which did not exist before it.
    assert!(
        !project.file_exists("lpm.lock"),
        "lpm.lock should be removed after rollback"
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "lpm.lockb should be removed after rollback (it's derived from lpm.lock)"
    );
}

/// `-y` is reserved (non-interactive flag) and intentionally does NOT
/// imply `--force`. Without an explicit `--force`, migrate must refuse
/// to overwrite an existing lpm.lock even when `-y` is set.
#[test]
fn migrate_yes_alone_does_not_overwrite_existing_lockfile() {
    let project = TempProject::from_fixture("migrate-npm");

    // Plant an lpm.lock first (simulates a project mid-migration or
    // a re-run scenario).
    std::fs::write(
        project.path().join("lpm.lock"),
        "# user's hand-tuned lockfile that we MUST NOT clobber\n",
    )
    .unwrap();
    let pre_bytes = std::fs::read(project.path().join("lpm.lock")).unwrap();

    // -y should NOT clobber the existing lpm.lock — that's the job of
    // --force, and the public contract is now that the two are decoupled.
    let output = lpm(&project)
        .args(["migrate", "--no-install", "-y"])
        .output()
        .expect("failed to run lpm migrate -y");

    assert!(
        !output.status.success(),
        "lpm migrate -y must refuse to overwrite without --force; \
         stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let post_bytes = std::fs::read(project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        pre_bytes, post_bytes,
        "lpm.lock must be byte-identical to its pre-`-y` state"
    );
}

// ─── Error: No package.json ──────────────────────────────────────

#[test]
fn migrate_without_package_json_fails() {
    let project = TempProject::without_package_json();
    let mut cmd = lpm(&project);

    let output = cmd
        .args(["migrate"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("package.json"),
        "expected error about missing package.json, got:\n{stderr}"
    );
}

// ─── Error: Existing lockfile without --force ────────────────────

#[test]
fn migrate_refuses_overwrite_without_force() {
    let project = TempProject::from_fixture("migrate-npm");

    // Create an existing lpm.lock
    project.write_file("lpm.lock", "# existing lockfile");

    let output = lpm(&project)
        .args(["migrate", "--no-install"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        !output.status.success(),
        "should fail when lpm.lock exists without --force"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--force") || stderr.contains("already exists"),
        "expected error about existing lockfile, got:\n{stderr}"
    );
}

#[test]
fn migrate_refusing_an_existing_lockfile_reports_the_migrate_code() {
    let project = TempProject::from_fixture("migrate-npm");
    project.write_file("lpm.lock", "# existing lockfile");

    let output = lpm(&project)
        .args(["--json", "migrate", "--no-install"])
        .output()
        .expect("failed to run lpm migrate");

    assert_eq!(output.status.code(), Some(1));
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "migrate", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("lpm.lock already exists"),
        "{json}"
    );
    assert_eq!(project.read_file("lpm.lock"), "# existing lockfile");
}

#[test]
fn migrate_refuses_an_unsupported_pnpm_lockfile_version_with_the_migrate_code() {
    let project = TempProject::empty(r#"{"name":"pnpm-app","version":"1.0.0"}"#);
    project.write_file("pnpm-lock.yaml", "lockfileVersion: '4.0'\n");

    let output = lpm(&project)
        .args(["--json", "migrate", "--no-install"])
        .output()
        .expect("failed to run lpm migrate");

    assert_eq!(output.status.code(), Some(1));
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "migrate", "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("unsupported pnpm lockfile version"),
        "{json}"
    );
    assert!(!project.file_exists("lpm.lock"));
}

// ─── Lockfile Content Validation ─────────────────────────────────

#[test]
fn migrate_npm_lockfile_contains_packages() {
    let project = TempProject::from_fixture("migrate-npm");

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    let lockfile_content = project.read_file("lpm.lock");

    // The migrate-npm fixture has real packages — verify they're in the lockfile
    assert!(
        !lockfile_content.is_empty(),
        "lpm.lock should not be empty after migration"
    );

    // TOML lockfile should have [[packages]] entries
    assert!(
        lockfile_content.contains("[[packages]]"),
        "lpm.lock should contain package entries, got:\n{}",
        &lockfile_content[..lockfile_content.len().min(500)]
    );
}

// ─── --ci flag (CI workflow template generation) ──────────────────────

#[test]
fn migrate_with_ci_flag_generates_workflow_template_file() {
    let project = TempProject::from_fixture("migrate-npm");

    // Seed a `.github/workflows/` parent so the GitHub Actions template
    // is the deterministic detected target.
    std::fs::create_dir_all(project.path().join(".github/workflows"))
        .expect("seed .github/workflows");

    let output = lpm(&project)
        .args(["--json", "migrate", "--no-install", "--force", "--ci"])
        .output()
        .expect("failed to run lpm migrate --ci");

    assert!(
        output.status.success(),
        "migrate --ci failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // The --json envelope carries the migration summary even when the
    // --ci side effect (workflow file emission) is the user-visible
    // claim. Pin the envelope's `success` so the JSON contract is
    // testable alongside the file-system effect.
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "migrate --ci --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));

    // A new workflow file must exist under .github/workflows/ after --ci.
    let entries: Vec<_> = std::fs::read_dir(project.path().join(".github/workflows"))
        .expect("read .github/workflows")
        .filter_map(Result::ok)
        .collect();
    assert!(
        !entries.is_empty(),
        "migrate --ci must write at least one workflow file under .github/workflows/, got: {entries:?}",
    );
}

#[test]
fn migrate_without_ci_flag_does_not_generate_workflow_file() {
    let project = TempProject::from_fixture("migrate-npm");
    std::fs::create_dir_all(project.path().join(".github/workflows"))
        .expect("seed .github/workflows");

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    let entries: Vec<_> = std::fs::read_dir(project.path().join(".github/workflows"))
        .expect("read .github/workflows")
        .filter_map(Result::ok)
        .collect();
    assert!(
        entries.is_empty(),
        "migrate without --ci must NOT write any workflow file, got: {entries:?}",
    );
}

// ─── --no-npmrc flag ──────────────────────────────────────────────────

#[test]
fn migrate_no_npmrc_skips_npmrc_creation() {
    let project = TempProject::from_fixture("migrate-npm");

    assert!(
        !project.file_exists(".npmrc"),
        "preconditions: fixture must not start with .npmrc"
    );

    lpm(&project)
        .args(["migrate", "--no-install", "--force", "--no-npmrc"])
        .assert()
        .success();

    assert!(
        !project.file_exists(".npmrc"),
        "migrate --no-npmrc must not create .npmrc"
    );
}

#[test]
fn migrate_default_creates_npmrc_unless_no_npmrc_passed() {
    // Inverse of the --no-npmrc test: without the flag, migrate writes
    // .npmrc. Locks the default behavior so a future flip would fail
    // this test (and the --no-npmrc test) symmetrically.
    let project = TempProject::from_fixture("migrate-npm");

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    assert!(
        project.file_exists(".npmrc"),
        "migrate without --no-npmrc must write .npmrc by default"
    );
}

#[test]
fn migrate_does_not_treat_a_commented_scope_as_active_npm_config() {
    let project = TempProject::from_fixture("migrate-npm");
    project.write_file(
        ".npmrc",
        "# @lpm.dev:registry=https://disabled.example.test/\nfund=false\n",
    );

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    let npmrc = project.read_file(".npmrc");
    assert!(
        npmrc
            .lines()
            .any(|line| line == "@lpm.dev:registry=https://lpm.dev/api/registry/"),
        "migrate must add an active scoped registry when only a comment mentions it:\n{npmrc}"
    );
}

#[test]
fn migrate_repairs_an_empty_scoped_registry_setting() {
    let project = TempProject::from_fixture("migrate-npm");
    project.write_file(".npmrc", "@lpm.dev:registry=\nfund=false\n");

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();

    let npmrc = project.read_file(".npmrc");
    assert!(
        npmrc
            .lines()
            .any(|line| line == "@lpm.dev:registry=https://lpm.dev/api/registry/"),
        "migrate must repair an empty registry setting:\n{npmrc}"
    );
}

#[test]
fn migrate_rejects_an_array_scoped_registry_setting_without_rewriting_it() {
    let project = TempProject::from_fixture("migrate-npm");
    let original = "@lpm.dev:registry[]=https://one.example.test/\n";
    project.write_file(".npmrc", original);

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("run migration with an array registry setting");

    assert!(
        !output.status.success(),
        "an array registry must be rejected"
    );
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("array"),
        "the failure must explain how to repair the setting: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn migrate_skips_modifying_a_linked_npmrc_without_copying_or_modifying_its_target() {
    let project = TempProject::from_fixture("migrate-npm");
    let external = tempfile::NamedTempFile::new().expect("create external npmrc target");
    std::fs::write(
        external.path(),
        "//registry.npmjs.org/:_authToken=external-secret\n",
    )
    .expect("seed external npmrc target");
    std::os::unix::fs::symlink(external.path(), project.path().join(".npmrc"))
        .expect("link project npmrc");

    let output = lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("run migrate with linked npmrc");

    assert!(
        output.status.success(),
        "symlinked npmrc should warn and skip modifying rather than fail halfway:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("symlink"),
        "migrate must warn that symlinked .npmrc was not modified: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        std::fs::symlink_metadata(project.path().join(".npmrc"))
            .expect("linked npmrc must remain")
            .file_type()
            .is_symlink(),
        "migrate must not replace the linked path"
    );
    assert_eq!(
        std::fs::read_to_string(external.path()).expect("read external target"),
        "//registry.npmjs.org/:_authToken=external-secret\n"
    );
    let copies = project.path().join(".lpm/migrate-backup/files");
    for copy in std::fs::read_dir(&copies).into_iter().flatten().flatten() {
        assert!(
            !std::fs::read_to_string(copy.path())
                .unwrap_or_default()
                .contains("external-secret"),
            "migrate must not copy a linked target into the project"
        );
    }
}

#[test]
fn migrate_rollback_removes_npmrc_created_before_verification_failure() {
    let project = TempProject::from_fixture("migrate-npm");
    let mut package: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse package.json");
    package["scripts"] = serde_json::json!({ "test": "false" });
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&package).expect("encode package.json"),
    );
    assert!(!project.file_exists(".npmrc"));

    let mut migrate = lpm(&project);
    configure_fake_node(&mut migrate, &project, "22.0.0");
    let output = migrate
        .args(["migrate", "--no-install", "--force"])
        .output()
        .expect("run migration with failing verification");
    assert!(!output.status.success(), "verification must fail");
    assert!(
        project.file_exists(".npmrc"),
        "the pre-verification migration step must have created .npmrc"
    );

    lpm(&project)
        .args(["migrate", "--rollback"])
        .assert()
        .success();
    assert!(
        !project.file_exists(".npmrc"),
        "rollback must remove an npmrc that did not exist before migration"
    );
}

#[test]
fn migrate_translates_pnpm_audit_config_and_emits_structured_json_errors() {
    let project = TempProject::from_fixture("migrate-npm");
    let mut pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse package.json");
    pkg["pnpm"] = serde_json::json!({
        "auditConfig": {
            "ignoreGhsas": ["GHSA-1111-2222-3333"],
            "ignoreCves": ["CVE-2026-4444"]
        }
    });
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&pkg).expect("serialize package.json"),
    );

    let dry = lpm(&project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("run migrate --dry-run --json");
    assert!(
        dry.status.success(),
        "dry run must succeed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr),
    );
    let dry_json: serde_json::Value =
        serde_json::from_slice(&dry.stdout).expect("valid dry-run JSON");
    assert_eq!(
        dry_json["pnpm_audit_ignores_to_translate"], 2,
        "{dry_json:#}"
    );

    lpm(&project)
        .args(["migrate", "--no-install", "--force"])
        .assert()
        .success();
    let updated: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse updated pkg");
    assert_eq!(
        updated["lpm"]["audit"]["ignore"],
        serde_json::json!(["GHSA-1111-2222-3333", "CVE-2026-4444"])
    );

    // Invalid pnpm.auditConfig emits structured JSON error payload on stderr.
    let bad_project = TempProject::from_fixture("migrate-npm");
    let mut bad_pkg: serde_json::Value =
        serde_json::from_str(&bad_project.read_file("package.json")).expect("parse package.json");
    bad_pkg["pnpm"] = serde_json::json!({
        "auditConfig": {
            "ignoreGhsas": ["not valid"]
        }
    });
    bad_project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&bad_pkg).expect("serialize package.json"),
    );
    let err_out = lpm(&bad_project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("run failing migrate --json");
    assert!(!err_out.status.success());
    let stderr_text = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        stderr_text.contains("pnpm-audit-config-translation"),
        "JSON migrate failure must emit structured translation error payload:\n{stderr_text}"
    );
    assert!(
        stderr_text.contains("not valid"),
        "JSON migrate failure must include the invalid entry detail:\n{stderr_text}"
    );
}

#[test]
fn migrate_translates_turbo_json_tasks_and_restores_on_rollback() {
    let project = TempProject::from_fixture("migrate-npm");
    project.write_file(
        "turbo.json",
        r#"{
            "globalEnv": ["CI"],
            "tasks": {
                "build": {
                    "dependsOn": ["^build"],
                    "outputs": ["dist/**"],
                    "env": ["API_URL"]
                },
                "dev": {
                    "cache": false,
                    "persistent": true
                }
            }
        }"#,
    );

    let dry = lpm(&project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("run migrate --dry-run --json");
    assert!(
        dry.status.success(),
        "dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr),
    );
    let dry_json: serde_json::Value =
        serde_json::from_slice(&dry.stdout).expect("valid dry-run JSON");
    assert_eq!(dry_json["turbo_tasks_to_translate"], 2, "{dry_json:#}");
    assert!(
        dry_json["warning_count"].as_u64().unwrap_or(0)
            >= dry_json["turbo_warnings"].as_array().map_or(0, Vec::len) as u64,
        "dry-run warning_count must include turbo_warnings: {dry_json:#}"
    );
    insta::assert_json_snapshot!(
        "migrate_dry_run_turbo_json_envelope",
        dry_json,
        {
            ".package_count" => "[count]",
            ".integrity_count" => "[count]",
        }
    );
    assert!(
        !project.path().join("lpm.json").exists(),
        "dry-run must not write lpm.json"
    );

    let run = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--force",
            "--json",
        ])
        .output()
        .expect("run migrate --json");
    assert!(
        run.status.success(),
        "migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run.stdout).expect("valid JSON");
    assert_eq!(run_json["turbo_tasks_translated"], 2, "{run_json:#}");

    let lpm_json: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm.json")).expect("parse generated lpm.json");
    assert_eq!(lpm_json["tasks"]["build"]["cache"], serde_json::json!(true));
    assert_eq!(
        lpm_json["tasks"]["build"]["dependsOn"],
        serde_json::json!(["^build"])
    );
    assert_eq!(
        lpm_json["tasks"]["build"]["outputs"],
        serde_json::json!(["dist/**"])
    );
    assert_eq!(
        lpm_json["tasks"]["build"]["cacheEnv"],
        serde_json::json!(["API_URL", "CI"])
    );
    assert_eq!(lpm_json["tasks"]["dev"]["cache"], serde_json::json!(false));

    // Rollback removes the generated lpm.json cleanly.
    lpm(&project)
        .args(["migrate", "--rollback"])
        .assert()
        .success();
    assert!(
        !project.path().join("lpm.json").exists(),
        "rollback must remove lpm.json created during migration"
    );
}

#[tokio::test]
async fn migrate_preserves_locked_versions_that_satisfy_manifest_ranges() {
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};

    let project = TempProject::empty(
        r#"{"name":"migrate-keep","version":"1.0.0","dependencies":{"mig-pkg":"^1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;
    let t100 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "mig-pkg", "version": "1.0.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let t120 = make_tarball_from_pkg_json(
        serde_json::json!({"name": "mig-pkg", "version": "1.2.0", "main": "index.js"}),
        &[("index.js", b"module.exports = '1.2.0';\n")],
    );
    mock.with_full_package_metadata(
        "mig-pkg",
        "1.2.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(t100.clone())),
            ("1.2.0", serde_json::json!({}), Some(t120)),
        ],
    )
    .await;
    let sri_100 = lpm_store::compute_sri_hash(&t100);
    project.write_file(
        "package-lock.json",
        &serde_json::json!({
            "name": "migrate-keep",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "migrate-keep",
                    "version": "1.0.0",
                    "dependencies": { "mig-pkg": "^1.0.0" }
                },
                "node_modules/mig-pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/mig-pkg/-/mig-pkg-1.0.0.tgz",
                    "integrity": sri_100
                }
            }
        })
        .to_string(),
    );

    let out = lpm_with_registry(&project, &mock.url())
        .args(["migrate", "--no-npmrc", "--no-ci", "--force", "--json"])
        .output()
        .expect("run lpm migrate --json");
    assert!(
        out.status.success(),
        "migrate must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        json["locked_versions_kept"],
        serde_json::json!(1),
        "{json:#}"
    );
    assert_eq!(
        json["locked_versions_changed"],
        serde_json::json!(0),
        "{json:#}"
    );
    let lock = lpm_lockfile::Lockfile::read_from_file(&project.path().join("lpm.lock")).unwrap();
    assert_eq!(
        lock.find_package("mig-pkg").unwrap().version,
        "1.0.0",
        "migrate must preserve locked 1.0.0 instead of upgrading to 1.2.0"
    );
}

#[test]
fn migrate_pnpm_workspace_yaml_node_linker_persists_lpm_linker() {
    let project = TempProject::from_fixture("migrate-pnpm");
    project.write_file("pnpm-workspace.yaml", "nodeLinker: hoisted\n");

    let out = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--force",
            "--no-npmrc",
            "--no-ci",
        ])
        .output()
        .expect("run lpm migrate with pnpm-workspace.yaml nodeLinker");
    assert!(
        out.status.success(),
        "lpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).expect("parse package.json");
    assert_eq!(
        pkg["lpm"]["linker"],
        serde_json::json!("hoisted"),
        "migrate must persist pnpm-workspace.yaml nodeLinker: hoisted to package.json > lpm.linker"
    );
}

#[test]
fn migrate_dry_run_json_reports_pnpm_linker_translation_and_warnings() {
    let hoisted_project = TempProject::from_fixture("migrate-pnpm");
    hoisted_project.write_file("pnpm-workspace.yaml", "nodeLinker: hoisted\n");
    let hoisted_out = lpm(&hoisted_project)
        .args([
            "migrate",
            "--dry-run",
            "--no-install",
            "--force",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run migrate --dry-run --json for hoisted");
    assert!(
        hoisted_out.status.success(),
        "migrate --dry-run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hoisted_out.stdout),
        String::from_utf8_lossy(&hoisted_out.stderr),
    );
    let hoisted_json: serde_json::Value =
        serde_json::from_slice(&hoisted_out.stdout).expect("valid hoisted dry-run JSON");
    assert_eq!(
        hoisted_json["pnpm_linker_to_translate"],
        serde_json::json!("hoisted")
    );
    assert!(hoisted_json.get("linker_warnings").is_none());

    let pnp_project = TempProject::from_fixture("migrate-pnpm");
    pnp_project.write_file("pnpm-workspace.yaml", "nodeLinker: pnp\n");
    let pnp_out = lpm(&pnp_project)
        .args([
            "migrate",
            "--dry-run",
            "--no-install",
            "--force",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run migrate --dry-run --json for pnp");
    assert!(
        pnp_out.status.success(),
        "migrate --dry-run --json (pnp) failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pnp_out.stdout),
        String::from_utf8_lossy(&pnp_out.stderr),
    );
    let pnp_json: serde_json::Value =
        serde_json::from_slice(&pnp_out.stdout).expect("valid pnp dry-run JSON");
    assert!(pnp_json.get("pnpm_linker_to_translate").is_none());
    assert!(
        pnp_json["linker_warnings"]
            .as_array()
            .is_some_and(|w| w.len() == 1 && w[0].as_str().unwrap_or("").contains("pnp")),
        "expected pnp warning in linker_warnings: {pnp_json:#}"
    );

    insta::assert_json_snapshot!(
        "migrate_dry_run_pnpm_linker_json_contract",
        serde_json::json!({
            "hoisted": hoisted_json,
            "pnp": pnp_json,
        })
    );
}

#[tokio::test]
async fn migrate_update_flag_upgrades_locked_versions_within_declared_range() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let tar_100 = support::mock_registry::make_tarball("upgradeable-pkg", "1.0.0");
    let tar_120 = support::mock_registry::make_tarball("upgradeable-pkg", "1.2.0");
    let integrity_100 = support::mock_registry::compute_integrity(&tar_100);
    mock.with_full_package_metadata(
        "upgradeable-pkg",
        "1.2.0",
        &[
            ("1.0.0", serde_json::json!({}), Some(tar_100)),
            ("1.2.0", serde_json::json!({}), Some(tar_120)),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "migrate-update-test",
            "version": "1.0.0",
            "dependencies": {
                "upgradeable-pkg": "^1.0.0"
            }
        }"#,
    );
    project.write_file(
        "package-lock.json",
        &serde_json::json!({
            "name": "migrate-update-test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "migrate-update-test",
                    "version": "1.0.0",
                    "dependencies": { "upgradeable-pkg": "^1.0.0" }
                },
                "node_modules/upgradeable-pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/upgradeable-pkg/-/upgradeable-pkg-1.0.0.tgz",
                    "integrity": integrity_100
                }
            }
        })
        .to_string(),
    );

    // Default migration keeps the locked 1.0.0 version.
    let kept = support::lpm_with_registry(&project, &mock.url())
        .args(["migrate", "--skip-verify", "--no-npmrc", "--no-ci"])
        .output()
        .expect("run default migrate");
    assert!(
        kept.status.success(),
        "default migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&kept.stdout),
        String::from_utf8_lossy(&kept.stderr),
    );
    let lock_default = project.read_file("lpm.lock");
    assert!(
        lock_default.contains("version = \"1.0.0\""),
        "default migrate must keep locked 1.0.0:\n{lock_default}"
    );

    // `lpm migrate --force --update` upgrades to 1.2.0 satisfying `^1.0.0`.
    let updated = support::lpm_with_registry(&project, &mock.url())
        .args([
            "migrate",
            "--force",
            "--update",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
        ])
        .output()
        .expect("run migrate --force --update");
    assert!(
        updated.status.success(),
        "migrate --force --update failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&updated.stdout),
        String::from_utf8_lossy(&updated.stderr),
    );
    let lock_updated = project.read_file("lpm.lock");
    assert!(
        lock_updated.contains("version = \"1.2.0\""),
        "migrate --update must upgrade locked package to 1.2.0:\n{lock_updated}"
    );
}

#[cfg(unix)]
#[test]
fn migrate_handles_symlinked_npmrc_safely_and_rolls_back_on_broken_symlink() {
    let external = tempfile::tempdir().unwrap();
    let shared_npmrc = external.path().join("shared.npmrc");
    std::fs::write(&shared_npmrc, "registry=https://registry.npmjs.org/\n").unwrap();

    let project = TempProject::from_fixture("migrate-npm");
    std::os::unix::fs::symlink(&shared_npmrc, project.path().join(".npmrc")).unwrap();

    let ok_out = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run migrate with symlinked .npmrc");
    assert!(
        ok_out.status.success(),
        "migrate with symlinked .npmrc must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr),
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("valid JSON");
    assert!(
        ok_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("symlink")),
        "expected symlink warning in JSON: {ok_json:#}"
    );
    assert!(
        std::fs::symlink_metadata(project.path().join(".npmrc"))
            .unwrap()
            .file_type()
            .is_symlink(),
        ".npmrc must remain a symlink"
    );
    assert_eq!(
        std::fs::read_to_string(&shared_npmrc).unwrap(),
        "registry=https://registry.npmjs.org/\n",
        "external symlink target must remain unmodified"
    );

    // A broken symlinked .npmrc fails and rolls back `lpm.lock` cleanly.
    let broken_project = TempProject::from_fixture("migrate-npm");
    std::os::unix::fs::symlink(
        external.path().join("does-not-exist.npmrc"),
        broken_project.path().join(".npmrc"),
    )
    .unwrap();
    let fail_out = lpm(&broken_project)
        .args(["migrate", "--no-install", "--skip-verify", "--no-ci"])
        .output()
        .expect("run migrate with broken symlinked .npmrc");
    assert!(!fail_out.status.success());
    assert!(
        !broken_project.path().join("lpm.lock").exists(),
        "failed .npmrc step must roll back lpm.lock so retries are not blocked"
    );
}

#[test]
fn migrate_verification_failure_suggests_working_force_skip_verify_retry_command() {
    let project = TempProject::from_fixture("migrate-npm");
    project.write_file(
        "package.json",
        r#"{"name":"verify-retry-demo","version":"1.0.0","scripts":{"test":"exit 1"}}"#,
    );
    let mut cmd = lpm(&project);
    configure_fake_node(&mut cmd, &project, "22.0.0");
    let fail_out = cmd
        .args(["migrate", "--no-install", "--no-npmrc", "--no-ci"])
        .output()
        .expect("run failing migrate verification");
    assert!(!fail_out.status.success());
    let stderr = strip_ansi(&String::from_utf8_lossy(&fail_out.stderr));
    assert!(
        stderr.contains("lpm migrate --force --skip-verify"),
        "expected working retry hint `lpm migrate --force --skip-verify`, got:\n{stderr}"
    );

    let retry_out = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--skip-verify",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
        ])
        .output()
        .expect("run suggested retry command");
    assert!(
        retry_out.status.success(),
        "suggested retry command must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&retry_out.stdout),
        String::from_utf8_lossy(&retry_out.stderr),
    );
}

#[test]
fn migrate_nx_pnpm_moves_pnpm_lock_to_backup_supports_force_retry_and_restores_on_rollback() {
    let project = TempProject::from_fixture("migrate-pnpm");
    project.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    let original_pnpm_lock = project.read_file("pnpm-lock.yaml");

    let first = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run nx pnpm migrate");
    assert!(
        first.status.success(),
        "nx pnpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assert!(
        !project.path().join("pnpm-lock.yaml").exists(),
        "pnpm-lock.yaml must be moved into backup when nx.json is present"
    );
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).expect("valid JSON");
    assert_eq!(first_json["removed_source_lockfile"], "pnpm-lock.yaml");

    // `--force` retry must still find and re-parse the backed-up `pnpm-lock.yaml`,
    // and plain `--dry-run` (without `--force`) must also preview the backed-up lockfile
    // when no foreign lockfile remains on disk.
    let plain_dry_run = lpm(&project)
        .args([
            "migrate",
            "--dry-run",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run plain dry-run after nx pnpm migrate");
    assert!(
        plain_dry_run.status.success(),
        "plain dry-run after nx pnpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&plain_dry_run.stdout),
        String::from_utf8_lossy(&plain_dry_run.stderr),
    );
    assert!(plain_dry_run.stderr.is_empty());
    let plain_dry_json: serde_json::Value =
        serde_json::from_slice(&plain_dry_run.stdout).expect("valid plain dry-run JSON");
    assert_eq!(plain_dry_json["source"], "pnpm");
    assert!(
        plain_dry_json["warnings"].as_array().is_some_and(|ws| ws
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("lpm migrate --force"))),
        "plain dry-run reading from backup must note that the real run needs --force: {plain_dry_json:#}"
    );
    assert!(!project.path().join("pnpm-lock.yaml").exists());

    let retry = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
        ])
        .output()
        .expect("run nx pnpm migrate --force retry");
    assert!(
        retry.status.success(),
        "nx pnpm migrate --force retry failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&retry.stdout),
        String::from_utf8_lossy(&retry.stderr),
    );
    assert!(!project.path().join("pnpm-lock.yaml").exists());

    // `--rollback` restores `pnpm-lock.yaml` verbatim.
    let rollback = lpm(&project)
        .args(["migrate", "--rollback"])
        .output()
        .expect("run migrate --rollback");
    assert!(
        rollback.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    assert_eq!(project.read_file("pnpm-lock.yaml"), original_pnpm_lock);
}

#[test]
fn migrate_yarn_pnp_backs_up_and_removes_pnp_files_and_restores_them_on_rollback() {
    let project = TempProject::from_fixture("migrate-yarn");
    project.write_file(".pnp.cjs", "/* pnp cjs */\n");
    project.write_file(".pnp.data.json", "{}\n");
    project.write_file(".pnp.loader.mjs", "/* pnp loader */\n");

    let out = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run yarn pnp migrate");
    assert!(
        out.status.success(),
        "yarn pnp migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(!project.path().join(".pnp.cjs").exists());
    assert!(!project.path().join(".pnp.data.json").exists());
    assert!(!project.path().join(".pnp.loader.mjs").exists());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        json["pnp_files_removed"],
        serde_json::json!([".pnp.cjs", ".pnp.loader.mjs", ".pnp.data.json"])
    );

    let rollback = lpm(&project)
        .args(["migrate", "--rollback"])
        .output()
        .expect("run yarn pnp rollback");
    assert!(
        rollback.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    assert_eq!(project.read_file(".pnp.cjs"), "/* pnp cjs */\n");
    assert_eq!(project.read_file(".pnp.data.json"), "{}\n");
    assert_eq!(project.read_file(".pnp.loader.mjs"), "/* pnp loader */\n");
}

#[test]
fn migrate_nx_force_and_dry_run_prefer_backed_up_pnpm_lock_and_roll_back_absent_on_retry_failure() {
    let project = TempProject::from_fixture("migrate-pnpm");
    project.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    let original_pnpm_lock = project.read_file("pnpm-lock.yaml");

    // Place an older package-lock.json on disk alongside the newer pnpm-lock.yaml.
    project.write_file(
        "package-lock.json",
        r#"{"name":"old-npm","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"old-npm","version":"1.0.0"}}}"#,
    );
    // Ensure pnpm-lock.yaml has a strictly newer mtime so the first run selects pnpm.
    let newer_time = std::time::SystemTime::now() + std::time::Duration::from_secs(10);
    std::fs::File::options()
        .write(true)
        .open(project.path().join("pnpm-lock.yaml"))
        .unwrap()
        .set_modified(newer_time)
        .unwrap();

    // Run 1 moves pnpm-lock.yaml into backup while older package-lock.json remains on disk.
    let run1 = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run initial nx pnpm migrate");
    assert!(
        run1.status.success(),
        "initial nx pnpm migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr),
    );
    let run1_json: serde_json::Value = serde_json::from_slice(&run1.stdout).expect("run1 JSON");
    assert_eq!(run1_json["source"], "pnpm");
    assert_eq!(run1_json["removed_source_lockfile"], "pnpm-lock.yaml");
    assert!(!project.path().join("pnpm-lock.yaml").exists());
    assert!(project.path().join("package-lock.json").exists());

    // `--force --dry-run --json` must prefer the backup-recorded pnpm-lock.yaml over package-lock.json.
    let dry_retry = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--dry-run",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run nx pnpm migrate --force --dry-run --json");
    assert!(
        dry_retry.status.success(),
        "nx --force --dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_retry.stdout),
        String::from_utf8_lossy(&dry_retry.stderr),
    );
    assert!(
        dry_retry.stderr.is_empty(),
        "dry-run --json stderr must be empty, got: {}",
        String::from_utf8_lossy(&dry_retry.stderr),
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_retry.stdout).expect("dry JSON");
    assert_eq!(dry_json["source"], "pnpm");
    assert_eq!(
        dry_json["removed_source_lockfile_planned"],
        "pnpm-lock.yaml"
    );
    assert!(!project.path().join("pnpm-lock.yaml").exists());

    // Mid-retry failure under `--json` (invalid array .npmrc) must keep stderr empty
    // and roll pnpm-lock.yaml back to absent rather than leaving it behind to break Nx.
    project.write_file(".npmrc", "@lpm.dev:registry[]=https://one.example.test/\n");
    let failed_retry = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--no-install",
            "--skip-verify",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run failing nx --force retry under --json");
    assert!(
        !failed_retry.status.success(),
        "invalid array .npmrc must fail the retry"
    );
    assert!(
        failed_retry.stderr.is_empty(),
        "failed migrate --json must keep stderr empty, got: {}",
        String::from_utf8_lossy(&failed_retry.stderr),
    );
    assert!(
        !project.path().join("pnpm-lock.yaml").exists(),
        "mid-retry rollback must return pnpm-lock.yaml to absent"
    );

    // Removing the bad .npmrc lets a subsequent `--force` retry succeed against pnpm-lock.yaml,
    // and `--rollback` still restores the original pre-migration pnpm-lock.yaml.
    std::fs::remove_file(project.path().join(".npmrc")).unwrap();
    let recovered_retry = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run recovered nx --force retry");
    assert!(
        recovered_retry.status.success(),
        "recovered nx --force retry failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&recovered_retry.stdout),
        String::from_utf8_lossy(&recovered_retry.stderr),
    );
    let recovered_json: serde_json::Value =
        serde_json::from_slice(&recovered_retry.stdout).expect("recovered JSON");
    assert_eq!(recovered_json["source"], "pnpm");
    assert!(!project.path().join("pnpm-lock.yaml").exists());

    // If the user later updates `package-lock.json` so its mtime is strictly newer
    // than the backup manifest, `--force --dry-run` must prefer the newer on-disk
    // lockfile and note that it chose it over the previously backed-up `pnpm-lock.yaml`.
    let future_time = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(project.path().join("package-lock.json"))
        .unwrap()
        .set_modified(future_time)
        .unwrap();
    let newer_disk_dry = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--dry-run",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run dry-run when on-disk package-lock.json is newer than backup");
    assert!(
        newer_disk_dry.status.success(),
        "newer-on-disk dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&newer_disk_dry.stdout),
        String::from_utf8_lossy(&newer_disk_dry.stderr),
    );
    assert!(newer_disk_dry.stderr.is_empty());
    let newer_disk_json: serde_json::Value =
        serde_json::from_slice(&newer_disk_dry.stdout).expect("newer-on-disk dry-run JSON");
    assert_eq!(newer_disk_json["source"], "npm");
    assert!(
        newer_disk_json["warnings"].as_array().is_some_and(|ws| ws
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("using newer on-disk"))),
        "expected notice when newer on-disk lockfile supersedes backup: {newer_disk_json:#}"
    );

    // A rolled-back failure against the newer `package-lock.json` must NOT advance the
    // backed-up `pnpm-lock.yaml`'s removal timestamp, so the next `--force` still chooses `npm`.
    project.write_file(".npmrc", "@lpm.dev:registry[]=https://one.example.test/\n");
    let failed_npm = lpm(&project)
        .args([
            "migrate",
            "--force",
            "--no-install",
            "--skip-verify",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run failing migrate --force with newer package-lock.json");
    assert!(!failed_npm.status.success());
    assert!(failed_npm.stderr.is_empty());
    std::fs::remove_file(project.path().join(".npmrc")).unwrap();

    // Two consecutive real `--force` runs must consistently select `npm` (never flipping
    // back to stale `pnpm-lock.yaml` after `seal()` rewrites `manifest.json`), while
    // `--rollback` still restores the original `pnpm-lock.yaml` verbatim.
    for run_label in ["first", "second"] {
        let npm_run = lpm(&project)
            .args([
                "migrate",
                "--force",
                "--no-install",
                "--skip-verify",
                "--no-npmrc",
                "--no-ci",
                "--json",
            ])
            .output()
            .expect("run migrate --force against newer package-lock.json");
        assert!(
            npm_run.status.success(),
            "{run_label} --force run against newer package-lock.json failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&npm_run.stdout),
            String::from_utf8_lossy(&npm_run.stderr),
        );
        let npm_json: serde_json::Value =
            serde_json::from_slice(&npm_run.stdout).expect("valid npm retry JSON");
        assert_eq!(
            npm_json["source"], "npm",
            "{run_label} --force run must stay on npm instead of flipping back to stale pnpm-lock.yaml: {npm_json:#}"
        );
    }

    let rollback = lpm(&project)
        .args(["migrate", "--rollback"])
        .output()
        .expect("run final rollback");
    assert!(
        rollback.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&rollback.stderr)
    );
    assert_eq!(project.read_file("pnpm-lock.yaml"), original_pnpm_lock);
}

#[test]
fn migrate_nx_recreating_pnpm_lock_after_npm_supersession_or_with_older_npm_stays_on_pnpm() {
    // Scenario (a): pnpm -> npm (`--force`, supersedes pnpm) -> delete npm & recreate pnpm
    // -> `--force` succeeds from pnpm -> second `--force` succeeds from pnpm.
    let proj_a = TempProject::from_fixture("migrate-pnpm");
    proj_a.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    let pnpm_lock_text = proj_a.read_file("pnpm-lock.yaml");

    lpm(&proj_a)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
        ])
        .assert()
        .success();
    assert!(!proj_a.path().join("pnpm-lock.yaml").exists());

    proj_a.write_file(
        "package-lock.json",
        r#"{"name":"switched-npm","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"switched-npm","version":"1.0.0"}}}"#,
    );
    let future_npm = std::time::SystemTime::now() + std::time::Duration::from_secs(30);
    std::fs::File::options()
        .write(true)
        .open(proj_a.path().join("package-lock.json"))
        .unwrap()
        .set_modified(future_npm)
        .unwrap();
    let npm_switch = lpm(&proj_a)
        .args([
            "migrate",
            "--force",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(npm_switch.status.success());
    let npm_switch_json: serde_json::Value = serde_json::from_slice(&npm_switch.stdout).unwrap();
    assert_eq!(npm_switch_json["source"], "npm");

    // Delete package-lock.json and recreate pnpm-lock.yaml, then run --force twice.
    std::fs::remove_file(proj_a.path().join("package-lock.json")).unwrap();
    proj_a.write_file("pnpm-lock.yaml", &pnpm_lock_text);
    for label in ["first", "second"] {
        let out = lpm(&proj_a)
            .args([
                "migrate",
                "--force",
                "--no-install",
                "--skip-verify",
                "--no-npmrc",
                "--no-ci",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "scenario (a) {label} --force from recreated pnpm-lock.yaml failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["source"], "pnpm", "scenario (a) {label}: {json:#}");
        assert!(!proj_a.path().join("pnpm-lock.yaml").exists());
    }

    // Scenario (b): pnpm -> older npm appears -> newer pnpm regenerated -> `--force` uses pnpm
    // -> second `--force` stays on pnpm (does not flip to older npm).
    let proj_b = TempProject::from_fixture("migrate-pnpm");
    proj_b.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    lpm(&proj_b)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
        ])
        .assert()
        .success();
    proj_b.write_file(
        "package-lock.json",
        r#"{"name":"older-npm","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"older-npm","version":"1.0.0"}}}"#,
    );
    let older_npm_time = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
    std::fs::File::options()
        .write(true)
        .open(proj_b.path().join("package-lock.json"))
        .unwrap()
        .set_modified(older_npm_time)
        .unwrap();
    proj_b.write_file("pnpm-lock.yaml", &pnpm_lock_text);
    for label in ["first", "second"] {
        let out = lpm(&proj_b)
            .args([
                "migrate",
                "--force",
                "--no-install",
                "--skip-verify",
                "--no-npmrc",
                "--no-ci",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "scenario (b) {label} --force failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["source"], "pnpm", "scenario (b) {label}: {json:#}");
        assert!(!proj_b.path().join("pnpm-lock.yaml").exists());
    }
}

#[test]
fn migrate_aborted_by_invalid_turbo_json_does_not_claim_pnp_or_pnpm_lock_removal() {
    let project = TempProject::from_fixture("migrate-pnpm");
    project.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    project.write_file(".pnp.cjs", "/* pnp */\n");
    project.write_file("turbo.json", "{ not valid json");

    let out = lpm(&project)
        .args([
            "migrate",
            "--no-install",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
        ])
        .output()
        .expect("run migrate with invalid turbo.json");
    assert!(
        !out.status.success(),
        "invalid turbo.json must abort migrate"
    );
    assert!(project.path().join("pnpm-lock.yaml").exists());
    assert!(project.path().join(".pnp.cjs").exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("moved `pnpm-lock.yaml`") && !stderr.contains("removed Yarn PnP"),
        "aborted migration must not claim files were moved or removed:\n{stderr}"
    );
}

#[test]
fn migrate_update_flag_rejects_conflicting_no_install_and_dry_run_flags() {
    let project = TempProject::from_fixture("migrate-npm");

    let no_install = lpm(&project)
        .args(["migrate", "--update", "--no-install"])
        .output()
        .expect("run migrate --update --no-install");
    assert_eq!(
        no_install.status.code(),
        Some(2),
        "--update --no-install must be rejected by CLI parser: stderr={}",
        String::from_utf8_lossy(&no_install.stderr)
    );

    let dry_run = lpm(&project)
        .args(["migrate", "--update", "--dry-run"])
        .output()
        .expect("run migrate --update --dry-run");
    assert_eq!(
        dry_run.status.code(),
        Some(2),
        "--update --dry-run must be rejected by CLI parser: stderr={}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
}

#[tokio::test]
async fn migrate_human_mode_prints_unsupported_yarn_resolution_warning_once_without_duplicate() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let tarball = support::mock_registry::make_tarball("tiny-lib", "1.0.0");
    let integrity = support::mock_registry::compute_integrity(&tarball);
    mock.with_package("tiny-lib", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "yarn-warn-once",
            "version": "1.0.0",
            "dependencies": {
                "tiny-lib": "^1.0.0"
            },
            "resolutions": {
                "local-link": "link:./local-pkg",
                "portal-res": "portal:./local-pkg"
            }
        }"#,
    );
    project.write_file(
        "local-pkg/package.json",
        r#"{"name":"local-pkg","version":"1.0.0"}"#,
    );
    project.write_file(
        "yarn.lock",
        &format!(
            r#"__metadata:
  version: 8
  cacheKey: 10c0

"yarn-warn-once@workspace:.":
  version: 0.0.0-use.local
  resolution: "yarn-warn-once@workspace:."
  dependencies:
    tiny-lib: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"tiny-lib@npm:^1.0.0":
  version: 1.0.0
  resolution: "tiny-lib@npm:1.0.0"
  checksum: {integrity}
  languageName: node
  linkType: hard
"#
        ),
    );

    let out = support::lpm_with_registry(&project, &mock.url())
        .args(["migrate", "--skip-verify", "--no-npmrc", "--no-ci"])
        .output()
        .expect("run human migrate");
    assert!(
        out.status.success(),
        "human migrate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    let portal_mentions = stderr.matches("portal-res").count();
    assert_eq!(
        portal_mentions, 1,
        "unsupported Yarn resolution warning must appear once (not duplicated by embedded install), got {portal_mentions}:\n{stderr}"
    );
    assert!(
        !stderr.contains("local-link"),
        "supported link: resolution must not emit a warning:\n{stderr}"
    );
}

#[test]
fn run_script_sets_pnpm_verify_deps_before_run_false_by_default_and_honors_override() {
    let project = TempProject::empty(
        r#"{
            "name": "pnpm-env-guard",
            "version": "1.0.0",
            "scripts": {
                "print-env": "node -e \"process.stdout.write(String(process.env.pnpm_config_verify_deps_before_run))\""
            }
        }"#,
    );

    let default_out = lpm(&project)
        .env_remove("pnpm_config_verify_deps_before_run")
        .args(["run", "print-env"])
        .output()
        .expect("run print-env with default env");
    assert!(
        default_out.status.success(),
        "run print-env failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&default_out.stdout),
        String::from_utf8_lossy(&default_out.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&default_out.stdout), "false");

    let override_out = lpm(&project)
        .env("pnpm_config_verify_deps_before_run", "error")
        .args(["run", "print-env"])
        .output()
        .expect("run print-env with explicit override");
    assert!(
        override_out.status.success(),
        "run print-env override failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&override_out.stdout),
        String::from_utf8_lossy(&override_out.stderr),
    );
    assert_eq!(String::from_utf8_lossy(&override_out.stdout), "error");
}
