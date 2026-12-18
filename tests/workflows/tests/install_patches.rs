//! Workflow tests for `lpm install` + the patch-apply pipeline.
//!
//! Acceptance criteria for the patch feature:
//! - Patches apply after the linker pass (canonical isolated location).
//! - Idempotent reruns are no-ops (no double-apply, no zero-op summary
//!   in JSON or human output).
//! - Drift / missing patch / fuzzy hunk are HARD install errors.
//! - Installs check the declared patches against the ones `lpm.lock`
//!   records; a fresh clone (no `.lpm/`) replays them, `--offline` too.
//! - Local state-file lifecycle: created on apply, deleted when patches
//!   removed.
//! - `--json` envelope's `applied_patches[]` reflects per-run work,
//!   not the persisted state.
//!
//! Companion: patch authoring (`patch` + `patch-commit`) lives in
//! `patch.rs`; graph `--why` + patch decoration lives in `graph.rs`.

#[allow(unused_imports)]
use crate::support;

use std::path::PathBuf;
use support::{TempProject, lpm_v1_with_registry};

/// Every test in this file asserts on the
/// `<project>/.lpm/wrappers/<seg>/...` path shape, which is v1
/// isolated rollback layout. Keep the writer and linker selections paired so
/// this file remains a focused rollback gate while normal patch workflows run
/// against v2 elsewhere.
fn lpm_isolated(project: &TempProject, url: &str) -> assert_cmd::Command {
    let mut cmd = lpm_v1_with_registry(project, url);
    cmd.env("LPM_LINKER", "isolated");
    cmd
}

// ─── Helpers ────────────────────────────────────────────────────────────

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

/// Seed `<store>/v1/<safe>@<v>/` with package.json, the supplied source
/// files, and the `.integrity` sentinel. Returns the integrity string
/// the engine reads back from disk.
fn seed_store_package(
    project: &TempProject,
    name: &str,
    version: &str,
    files: &[(&str, &str)],
) -> String {
    let safe = name.replace(['/', '\\'], "+");
    let dir = project
        .store_dir()
        .join("v1")
        .join(format!("{safe}@{version}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"{version}"}}"#),
    )
    .unwrap();
    for (rel, content) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content).unwrap();
    }
    let integrity = fixture_integrity(name, version);
    std::fs::write(dir.join(".integrity"), &integrity).unwrap();
    integrity
}

/// The integrity the seeded store entry records and the lockfile pins. An
/// install uses a v1 entry only under the integrity its lockfile names.
fn fixture_integrity(name: &str, version: &str) -> String {
    lpm_store::compute_sri_hash(format!("{name}@{version}").as_bytes())
}

/// Write a synthetic `lpm.lock`.
fn write_lockfile(project: &TempProject, entries: &[(&str, &str, &[&str])]) {
    write_lockfile_at(project.path(), entries);
}

fn write_lockfile_at(base_dir: &std::path::Path, entries: &[(&str, &str, &[&str])]) {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    for (name, version, dependencies) in entries {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: (*name).to_string(),
            version: (*version).to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(fixture_integrity(name, version)),
            dependencies: dependencies
                .iter()
                .map(|dependency| (*dependency).to_string())
                .collect(),
            ..Default::default()
        });
    }
    let roots = entries
        .iter()
        .map(|(name, version, _)| (*name, *name, *version))
        .collect::<Vec<_>>();
    support::finalize_exact_lockfile_fixture(&mut lockfile, &roots);
    let dependencies = roots
        .iter()
        .map(|(local_name, _, version)| ((*local_name).to_string(), (*version).to_string()))
        .collect();
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies,
            ..Default::default()
        },
    );
    lockfile.write_all(&base_dir.join("lpm.lock")).unwrap();
}

fn patch_sha256_at(base_dir: &std::path::Path, rel_path: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(base_dir.join(rel_path)).unwrap();
    format!("sha256-{}", hex::encode(Sha256::digest(bytes)))
}

fn append_lockfile_patch_records(project: &TempProject, records: &[(&str, &str, &str)]) {
    append_lockfile_patch_records_at(project.path(), records);
}

fn append_lockfile_patch_records_at(base_dir: &std::path::Path, records: &[(&str, &str, &str)]) {
    let mut toml = std::fs::read_to_string(base_dir.join("lpm.lock")).unwrap();
    for (selector, path, integrity) in records {
        toml.push_str(&format!(
            "\n[patches.\"{selector}\"]\npath = \"{path}\"\nsha256 = \"{}\"\noriginal-integrity = \"{integrity}\"\n",
            patch_sha256_at(base_dir, path),
        ));
    }
    std::fs::write(base_dir.join("lpm.lock"), toml).unwrap();
}

type AppliedTuple<'a> = (
    &'a str,       // name
    &'a str,       // version
    &'a str,       // patch_path
    &'a [&'a str], // locations
    usize,         // modified
    usize,         // added
    usize,         // deleted
);

/// Write `.lpm/patch-state.json` with the given apply trace.
fn write_patch_state(project: &TempProject, applied: &[AppliedTuple<'_>]) {
    let applied_json: Vec<serde_json::Value> = applied
        .iter()
        .map(
            |(name, version, patch_path, locations, modified, added, deleted)| {
                serde_json::json!({
                    "raw_key": format!("{name}@{version}"),
                    "name": name,
                    "version": version,
                    "patch_path": patch_path,
                    "locations": locations.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    "files_modified": modified,
                    "files_added": added,
                    "files_deleted": deleted,
                })
            },
        )
        .collect();
    let state = serde_json::json!({
        "state_version": 2,
        "captured_at": "2026-04-12T00:00:00Z",
        "applied": applied_json,
    });
    project.write_file(
        ".lpm/patch-state.json",
        &serde_json::to_string_pretty(&state).unwrap(),
    );
}

/// Build a fresh-clone fixture: the seeded store entry, a patch file at
/// `patches/<key>.patch`, a manifest declaring `lpm.patchedDependencies`,
/// and a lockfile recording the patch. Returns the integrity the engine
/// will read back.
fn build_patch_install_fixture(
    project: &TempProject,
    project_name: &str,
    pkg_name: &str,
    pkg_version: &str,
    store_files: &[(&str, &str)],
    patch_text: &str,
) -> String {
    let integrity = seed_store_package(project, pkg_name, pkg_version, store_files);

    let patch_rel = format!("patches/{pkg_name}@{pkg_version}.patch");
    project.write_file(&patch_rel, patch_text);

    project.write_file(
        "package.json",
        &format!(
            r#"{{
  "name": "{project_name}",
  "version": "0.0.0",
  "dependencies": {{ "{pkg_name}": "^{pkg_version}" }},
  "lpm": {{
    "patchedDependencies": {{
      "{pkg_name}@{pkg_version}": {{
        "path": "{patch_rel}",
        "originalIntegrity": "{integrity}"
      }}
    }}
  }}
}}"#
        ),
    );
    write_lockfile(project, &[(pkg_name, pkg_version, &[])]);

    let key = format!("{pkg_name}@{pkg_version}");
    append_lockfile_patch_records(project, &[(&key, &patch_rel, &integrity)]);
    integrity
}

// ─── Online apply (run via `--offline` against a seeded store) ──────────

/// Patch is applied to the canonical isolated linker location after the
/// linker pass. `.lpm/wrappers/<name>@<version>/node_modules/<name>/<file>`
/// must contain the patched bytes.
#[test]
fn install_patches_applied_after_link_in_isolated_layout() {
    let project = TempProject::empty("");
    let original = "module.exports = 'orig'\n";
    let patched = "module.exports = 'PATCHED'\n";
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig'\n+module.exports = 'PATCHED'\n";
    build_patch_install_fixture(
        &project,
        "install-applies-patch",
        "lodash",
        "4.17.21",
        &[("index.js", original)],
        patch_text,
    );

    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    let nm_file = project
        .path()
        .join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js");
    assert!(nm_file.exists(), "linked file must exist");
    assert_eq!(
        std::fs::read_to_string(&nm_file).unwrap(),
        patched,
        "patch must be applied to the linked tree"
    );
}

#[test]
fn install_patches_in_workspace_member_resolve_path_from_member_manifest() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-workspace-root",
  "version": "0.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let member_dir = project.path().join("packages/app");
    std::fs::create_dir_all(member_dir.join("patches")).unwrap();

    let original = "module.exports = 'orig'\n";
    let patched = "module.exports = 'member-patched'\n";
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig'\n+module.exports = 'member-patched'\n";
    let integrity = seed_store_package(&project, "lodash", "4.17.21", &[("index.js", original)]);
    let patch_rel = "patches/lodash@4.17.21.patch";
    std::fs::write(member_dir.join(patch_rel), patch_text).unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        format!(
            r#"{{
  "name": "patch-workspace-member",
  "version": "0.0.0",
  "dependencies": {{ "lodash": "^4.17.21" }},
  "lpm": {{
    "patchedDependencies": {{
      "lodash@4.17.21": {{
        "path": "{patch_rel}",
        "originalIntegrity": "{integrity}"
      }}
    }}
  }}
}}"#
        ),
    )
    .unwrap();
    write_lockfile_at(&member_dir, &[("lodash", "4.17.21", &[])]);
    append_lockfile_patch_records_at(&member_dir, &[("lodash@4.17.21", patch_rel, &integrity)]);
    let mut cmd = lpm_isolated(&project, "http://127.0.0.1:1");
    cmd.current_dir(&member_dir)
        .args(["install", "--offline"])
        .assert()
        .success();

    let nm_file = member_dir.join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js");
    assert_eq!(std::fs::read_to_string(&nm_file).unwrap(), patched);
    assert!(
        !project.path().join("patches/lodash@4.17.21.patch").exists(),
        "test must not create a root-relative patch fallback"
    );
}

/// Two installs back-to-back leave the patched bytes intact (no
/// double-apply, no revert). Idempotency contract.
#[test]
fn install_patches_idempotent_across_repeated_installs() {
    let project = TempProject::empty("");
    let original = "a\nb\nc\n";
    let patched = "a\nB\nc\n";
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n";
    build_patch_install_fixture(
        &project,
        "install-idempotent",
        "lodash",
        "4.17.21",
        &[("index.js", original)],
        patch_text,
    );

    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();
    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    let nm_file = project
        .path()
        .join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js");
    assert_eq!(std::fs::read_to_string(&nm_file).unwrap(), patched);
}

/// **Slice B install-path coverage.** A git-produced rename+edit patch
/// (the kind users get from `git diff` after editing+moving a file)
/// must flow through the install pipeline end-to-end: the
/// `(name, version)` filter in `apply_patches_for_install`, the
/// `apply_patch` rename arms, and the resulting `node_modules` state.
///
/// This complements the unit tests (which prove `apply_patch` works on
/// synthetic `MaterializedPackage` fixtures) by exercising the actual
/// install seam.
#[test]
fn install_patches_applies_git_rename_with_edit() {
    let project = TempProject::empty("");
    let patch_text = concat!(
        "diff --git a/src/old.js b/src/new.js\n",
        "similarity index 60%\n",
        "rename from src/old.js\n",
        "rename to src/new.js\n",
        "--- a/src/old.js\n",
        "+++ b/src/new.js\n",
        "@@ -1,2 +1,2 @@\n",
        " keep this line\n",
        "-this changes\n",
        "+THIS CHANGED\n",
    );
    build_patch_install_fixture(
        &project,
        "install-rename-edit",
        "lodash",
        "4.17.21",
        &[("src/old.js", "keep this line\nthis changes\n")],
        patch_text,
    );

    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    let nm_root = project
        .path()
        .join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash");
    assert!(
        !nm_root.join("src/old.js").exists(),
        "rename source must be gone after apply"
    );
    let renamed = nm_root.join("src/new.js");
    assert!(renamed.exists(), "rename destination must exist");
    assert_eq!(
        std::fs::read_to_string(&renamed).unwrap(),
        "keep this line\nTHIS CHANGED\n",
        "rename destination must carry the post-edit bytes"
    );

    // Idempotency: a second install leaves the file state unchanged.
    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();
    assert!(!nm_root.join("src/old.js").exists());
    assert_eq!(
        std::fs::read_to_string(&renamed).unwrap(),
        "keep this line\nTHIS CHANGED\n"
    );
}

/// Builds the patch fixture, then records a different `originalIntegrity`
/// in `package.json` and `lpm.lock` than the installed baseline has, as a
/// patch authored against another baseline would.
fn build_drifted_patch_install_fixture(project: &TempProject, project_name: &str) {
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-orig\n+patched\n";
    let integrity = build_patch_install_fixture(
        project,
        project_name,
        "lodash",
        "4.17.21",
        &[("index.js", "orig\n")],
        patch_text,
    );
    let recorded = "sha512-authored-against-another-baseline";
    let manifest = project.read_file("package.json").replace(
        &format!(r#""originalIntegrity": "{integrity}""#),
        &format!(r#""originalIntegrity": "{recorded}""#),
    );
    project.write_file("package.json", &manifest);
    let lockfile = project.read_file("lpm.lock").replace(
        &format!(r#"original-integrity = "{integrity}""#),
        &format!(r#"original-integrity = "{recorded}""#),
    );
    project.write_file("lpm.lock", &lockfile);
}

/// An installed baseline whose integrity differs from the recorded
/// `originalIntegrity` is a HARD install error: the patch was authored
/// against a different baseline.
#[test]
fn install_patches_hard_errors_on_integrity_drift() {
    let project = TempProject::empty("");
    build_drifted_patch_install_fixture(&project, "install-baseline-mismatch");

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "drift must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("patch baseline drift"),
        "error must mention 'patch baseline drift'; got:\n{combined}"
    );
    assert!(
        combined.contains("lodash@4.17.21"),
        "error must name the package; got:\n{combined}"
    );
    assert!(
        !project
            .read_file(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js")
            .contains("patched"),
        "a drifted patch must not be applied"
    );
}

#[test]
fn install_json_reports_the_patch_error_code_on_integrity_drift() {
    let project = TempProject::empty("");
    build_drifted_patch_install_fixture(&project, "install-baseline-mismatch-json");

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--offline"])
        .output()
        .expect("spawn lpm install");

    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout must hold one JSON envelope ({error}); stdout:\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["error_code"], "patch", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("patch baseline drift"),
        "{envelope}"
    );
}

/// Manifest references `patches/missing.patch` but the file is absent.
/// Apply pass must fail with a diagnostic naming the missing path.
#[test]
fn install_patches_hard_errors_on_missing_patch_file() {
    let project = TempProject::empty("");
    let integrity = seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);
    let patch_rel = "patches/missing.patch";
    project.write_file(
        "package.json",
        &format!(
            r#"{{
  "name": "install-missing-patch",
  "version": "0.0.0",
  "dependencies": {{ "lodash": "^4.17.0" }},
  "lpm": {{
    "patchedDependencies": {{
      "lodash@4.17.21": {{
        "path": "{patch_rel}",
        "originalIntegrity": "{integrity}"
      }}
    }}
  }}
}}"#
        ),
    );
    write_lockfile(&project, &[("lodash", "4.17.21", &[])]);

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "missing patch file must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("does not exist") || combined.contains("missing.patch"),
        "error must name the missing path; got:\n{combined}"
    );
}

/// A frozen install with `--force` and a stale patch record reports the
/// patch record first, as the install orders its checks, with or without a
/// `pnpm:devPreinstall` that the check before hooks runs ahead of.
#[test]
fn a_frozen_install_with_force_reports_a_stale_patch_record_first_with_or_without_a_hook() {
    for hook in [false, true] {
        let project = TempProject::empty("");
        build_patch_install_fixture(
            &project,
            "frozen-force-patch",
            "lodash",
            "4.17.21",
            &[("index.js", "x\n")],
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n",
        );
        project.write_file(
            "patches/lodash@4.17.21.patch",
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+Y\n",
        );
        if hook {
            let mut manifest: serde_json::Value =
                serde_json::from_str(&project.read_file("package.json")).unwrap();
            manifest["scripts"] = serde_json::json!({
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('hook.marker', 'ran')\""
            });
            project.write_file("package.json", &manifest.to_string());
        }

        let out = lpm_isolated(&project, "http://127.0.0.1:1")
            .args(["install", "--frozen-lockfile", "--force", "--offline"])
            .output()
            .expect("spawn lpm install");
        let combined = strip_ansi(&format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
        assert!(!out.status.success(), "hook {hook}: {combined}");
        assert!(
            combined.contains("Patch lockfile mismatch"),
            "hook {hook}: the patch record comes before --force: {combined}"
        );
        assert!(!project.path().join("hook.marker").exists(), "hook {hook}");
    }
}

/// Patch path and manifest fingerprint are unchanged, but the patch
/// file bytes no longer match the checksum recorded in `lpm.lock`.
/// Install must stop before applying the edited patch.
#[test]
fn install_patches_hard_errors_when_patch_file_hash_differs_from_lockfile() {
    let project = TempProject::empty("");
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n";
    build_patch_install_fixture(
        &project,
        "install-patch-hash-mismatch",
        "lodash",
        "4.17.21",
        &[("index.js", "x\n")],
        patch_text,
    );
    project.write_file(
        "patches/lodash@4.17.21.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+Y\n",
    );

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "edited patch file must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("Patch lockfile mismatch") && combined.contains("sha256"),
        "error must report the lockfile patch checksum mismatch; got:\n{combined}"
    );
    assert!(
        combined.contains("restore the patch file") && combined.contains("patch-commit"),
        "error must point at restoring or re-authoring the patch; got:\n{combined}"
    );
}

/// Patch was authored against different content than the store
/// baseline; strict apply must reject ("hunk failed" / regenerate
/// guidance).
#[test]
fn install_patches_hard_errors_on_fuzzy_hunk() {
    let project = TempProject::empty("");
    let patch_text =
        "--- a/index.js\n+++ b/index.js\n@@ -1,3 +1,3 @@\n apple\n-banana\n+BANANA\n cherry\n";
    build_patch_install_fixture(
        &project,
        "install-fuzzy",
        "lodash",
        "4.17.21",
        &[("index.js", "alpha\nbravo\ncharlie\n")],
        patch_text,
    );

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "fuzzy hunk must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("hunk failed") || combined.contains("regenerate"),
        "error must mention failed hunk / regenerate; got:\n{combined}"
    );
}

// ─── Offline drift gate ─────────────────────────────────────────────────

/// Patches map fingerprint changes between two installs (different
/// patch path) — second offline install must hard-error with a recovery
/// hint pointing at online re-resolve.
#[test]
fn install_patches_offline_hard_errors_when_patches_change_between_runs() {
    let project = TempProject::empty("");
    let integrity = seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);
    project.write_file(
        "patches/v1.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n",
    );
    project.write_file(
        "patches/v2.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+Y\n",
    );

    let manifest_v1 = format!(
        r#"{{
  "name": "patches-changed",
  "version": "0.0.0",
  "dependencies": {{ "lodash": "^4.17.0" }},
  "lpm": {{
    "patchedDependencies": {{
      "lodash@4.17.21": {{
        "path": "patches/v1.patch",
        "originalIntegrity": "{integrity}"
      }}
    }}
  }}
}}"#
    );
    project.write_file("package.json", &manifest_v1);
    write_lockfile(&project, &[("lodash", "4.17.21", &[])]);
    append_lockfile_patch_records(
        &project,
        &[("lodash@4.17.21", "patches/v1.patch", &integrity)],
    );

    // First install — succeeds with v1 applied.
    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    // Edit the manifest to point at v2 — fingerprint drift.
    let manifest_v2 = manifest_v1.replace("patches/v1.patch", "patches/v2.patch");
    project.write_file("package.json", &manifest_v2);

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "drift must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("Patch lockfile mismatch"),
        "error must mention patch lockfile mismatch; got:\n{combined}"
    );
    assert!(
        combined.contains("patches/v2.patch") && combined.contains("patches/v1.patch"),
        "error must show current and lockfile patch paths; got:\n{combined}"
    );
}

/// A local patch-state left over from another patch set is a cache, not a
/// record: the lockfile matches the manifest, so offline replay succeeds
/// and the cache is rewritten from this install.
#[test]
fn install_patches_offline_ignores_a_stale_local_patch_state() {
    let project = TempProject::empty("");
    build_patch_install_fixture(
        &project,
        "offline-stale-patch-state",
        "lodash",
        "4.17.21",
        &[("index.js", "x\n")],
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n",
    );
    write_patch_state(
        &project,
        &[(
            "left-pad",
            "1.3.0",
            "patches/left-pad@1.3.0.patch",
            &[".lpm/wrappers/left-pad@1.3.0/node_modules/left-pad"],
            1,
            0,
            0,
        )],
    );

    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    let state: serde_json::Value =
        serde_json::from_str(&project.read_file(".lpm/patch-state.json")).unwrap();
    let applied = state["applied"].as_array().unwrap();
    assert_eq!(applied.len(), 1, "{state}");
    assert_eq!(applied[0]["name"], "lodash");
}

/// A fresh clone has the committed lockfile and patch files but no `.lpm/`.
/// The lockfile records the patches, so offline replay applies them.
#[test]
fn install_patches_offline_on_a_fresh_clone_applies_the_recorded_patches() {
    let project = TempProject::empty("");
    build_patch_install_fixture(
        &project,
        "offline-patch-fresh-clone",
        "lodash",
        "4.17.21",
        &[("index.js", "x\n")],
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n",
    );
    assert!(!project.path().join(".lpm").exists());

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");

    assert!(
        out.status.success(),
        "offline install of a fresh clone must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js")
        )
        .unwrap(),
        "X\n"
    );
}

/// The lockfile records a patch the manifest no longer declares → the
/// install refuses rather than linking a tree resolved for the old set.
#[test]
fn install_patches_offline_hard_errors_when_patches_were_removed_since_the_lockfile() {
    let project = TempProject::empty("");
    build_patch_install_fixture(
        &project,
        "offline-patches-removed",
        "lodash",
        "4.17.21",
        &[("index.js", "x\n")],
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n",
    );
    project.write_file(
        "package.json",
        r#"{
  "name": "offline-patches-removed",
  "version": "0.0.0",
  "dependencies": { "lodash": "^4.17.0" }
}"#,
    );

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install");
    assert!(
        !out.status.success(),
        "patches-removed must hard-error; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("Patch lockfile mismatch") && combined.contains("lodash@4.17.21"),
        "error must name the patch the lockfile still records; got:\n{combined}"
    );
}

/// State-file lifecycle: after a successful install with no current
/// patches AND a state file matching the empty fingerprint, the state
/// file is deleted (no stale provenance).
#[test]
fn install_patches_deletes_patch_state_file_when_patches_removed() {
    let project = TempProject::empty("");
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);
    project.write_file(
        "package.json",
        r#"{
  "name": "delete-patch-state",
  "version": "0.0.0",
  "dependencies": { "lodash": "^4.17.0" }
}"#,
    );
    write_lockfile(&project, &[("lodash", "4.17.21", &[])]);
    write_patch_state(&project, &[]);

    lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .assert()
        .success();

    assert!(
        !project.path().join(".lpm/patch-state.json").exists(),
        "state file should be deleted when current patches set is empty"
    );
}

// ─── --json envelope contract ───────────────────────────────────────────

/// `lpm install --json` envelope's `applied_patches[]` lists the
/// per-run apply work with `name`, `version`, `files_modified`.
#[test]
fn install_json_envelope_includes_applied_patches_field() {
    let project = TempProject::empty("");
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n";
    build_patch_install_fixture(
        &project,
        "install-json-applied",
        "lodash",
        "4.17.21",
        &[("index.js", "x\n")],
        patch_text,
    );

    let out = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--offline"])
        .output()
        .expect("spawn lpm install --json");
    assert!(
        out.status.success(),
        "install --json must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout)))
            .unwrap_or_else(|e| panic!("install --json invalid: {e}"));
    let arr = parsed["applied_patches"].as_array().unwrap();
    assert_eq!(arr.len(), 1, "applied_patches must contain one entry");
    assert_eq!(arr[0]["name"].as_str(), Some("lodash"));
    assert_eq!(arr[0]["version"].as_str(), Some("4.17.21"));
    assert_eq!(arr[0]["files_modified"].as_u64(), Some(1));
}

/// A no-op idempotent rerun must NOT claim work it didn't do. JSON
/// `applied_patches` empty on the rerun;
/// human mode must NOT print "Applied N patches"; state file MUST
/// persist (so `lpm graph --why` keeps its provenance).
#[test]
fn install_patches_idempotent_rerun_reports_no_applied_patches_per_run() {
    let project = TempProject::empty("");
    let original = "x\n";
    let patched = "X\n";
    let patch_text = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-x\n+X\n";
    build_patch_install_fixture(
        &project,
        "install-idempotent-zero-op-report",
        "lodash",
        "4.17.21",
        &[("index.js", original)],
        patch_text,
    );

    // First install: actually applies.
    let out1 = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--offline"])
        .output()
        .expect("spawn lpm install --json (first)");
    assert!(
        out1.status.success(),
        "first install must succeed; stderr:\n{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let p1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout)))
            .unwrap_or_else(|e| panic!("first install --json invalid: {e}"));
    let arr1 = p1["applied_patches"].as_array().unwrap();
    assert_eq!(
        arr1.len(),
        1,
        "first install should report one applied patch"
    );
    assert_eq!(arr1[0]["files_modified"].as_u64(), Some(1));

    let nm_file = project
        .path()
        .join(".lpm/wrappers/lodash@4.17.21/node_modules/lodash/index.js");
    assert_eq!(std::fs::read_to_string(&nm_file).unwrap(), patched);

    // Second install: nothing to do. JSON applied_patches MUST be empty.
    let out2 = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["--json", "install", "--offline"])
        .output()
        .expect("spawn lpm install --json (second)");
    assert!(
        out2.status.success(),
        "second install must succeed; stderr:\n{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let p2: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out2.stdout)))
            .unwrap_or_else(|e| panic!("second install --json invalid: {e}"));
    let arr2 = p2["applied_patches"].as_array().unwrap();
    assert!(
        arr2.is_empty(),
        "no-op rerun must report empty applied_patches; got {arr2:?}"
    );

    // Bytes still patched.
    assert_eq!(std::fs::read_to_string(&nm_file).unwrap(), patched);

    // Third install in human mode: must NOT print "Applied N patches".
    let out3 = lpm_isolated(&project, "http://127.0.0.1:1")
        .args(["install", "--offline"])
        .output()
        .expect("spawn lpm install (third)");
    assert!(out3.status.success());
    let stdout3 = strip_ansi(&String::from_utf8_lossy(&out3.stdout));
    assert!(
        !stdout3.contains("Applied 1 patch") && !stdout3.contains("Applied 1 patches"),
        "no-op rerun human mode must NOT print 'Applied N patches'; got:\n{stdout3}"
    );

    // State file persists across no-op reruns.
    let state_path = project.path().join(".lpm/patch-state.json");
    assert!(
        state_path.exists(),
        "state file must persist across no-op reruns"
    );
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    let state_applied = state["applied"].as_array().unwrap();
    assert_eq!(
        state_applied.len(),
        1,
        "state file must preserve apply trace across no-op reruns; got: {state_applied:?}"
    );
    assert_eq!(state_applied[0]["files_modified"].as_u64(), Some(1));
    let _: PathBuf = state_path; // keep `PathBuf` import used
}
