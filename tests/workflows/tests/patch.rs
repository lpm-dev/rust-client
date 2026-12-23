//! Workflow tests for `lpm patch` + `lpm patch-commit`.
//!
//! Acceptance criteria for the patch authoring loop:
//! - `lpm patch <selector>` extracts a clean staging copy (filtering
//!   internal sentinels), prints a breadcrumb, and surfaces the staging
//!   path. `<selector>` is a bare name, exact pin, or semver range —
//!   bare-name / range resolve against the project lockfile to an
//!   exact pin before staging.
//! - `lpm patch-commit <dir>` writes `patches/<safe_key>.patch`,
//!   updates `package.json > lpm > patchedDependencies`, and cleans up
//!   staging. The persisted key is always the resolved exact pin; for
//!   scoped names use a readable prefix plus a full digest in the
//!   filename (the manifest key keeps the real package selector).
//! - Range / bare-name selectors without a lockfile error with an
//!   actionable hint pointing at `lpm install` or an exact pin.
//! - Dist-tags (`latest`, `next`, `beta`) are rejected — the selector
//!   path never consults the registry.
//! - Binary-file changes are rejected (text-only patch contract).
//! - "No changes" attempts hard-error with a clear diagnostic.
//!
//! The companion install + apply + offline + JSON tests live in
//! `install_patches.rs`. Graph `--why` + patch traces live in `graph.rs`.
//!
//! Subprocess-only — patch authoring exercises the file-system staging
//! dir + breadcrumb format + JSON envelope; unit tests can't observe
//! stdout/stderr separation or the on-disk artifact layout.

#[allow(unused_imports)]
use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::{TempProject, lpm_with_registry};

// ─── Helpers ────────────────────────────────────────────────────────────

/// Strip ANSI escapes; UTF-8-safe (iterates `chars()`).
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

/// Seed `<store>/v1/<safe_name>@<version>/` with package.json, the
/// supplied source files, and the `.integrity` sentinel. Returns the
/// integrity string the engine reads back from disk.
fn seed_store_package(
    project: &TempProject,
    name: &str,
    version: &str,
    files: &[(&str, &str)],
) -> String {
    let safe_name = name.replace(['/', '\\'], "+");
    let dir = project
        .store_dir()
        .join("v1")
        .join(format!("{safe_name}@{version}"));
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
    let integrity = format!("sha512-fixture-{name}-{version}");
    std::fs::write(dir.join(".integrity"), &integrity).unwrap();
    integrity
}

fn extract_staging(project: &TempProject, selector: &str) -> PathBuf {
    let output = lpm_with_registry(project, "http://127.0.0.1:1")
        .args(["--json", "patch", selector])
        .output()
        .expect("spawn lpm patch");
    assert!(
        output.status.success(),
        "patch extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    PathBuf::from(value["staging_dir"].as_str().unwrap())
}

fn seed_v2_link_entry(
    project: &TempProject,
    link_name: &str,
    package_name: &str,
    version: &str,
    integrity: &str,
    content: &str,
    create_object: bool,
) {
    use lpm_common::Timestamp;
    use lpm_store::v2::{LINK_META_SCHEMA_VERSION, LinkMeta, LinkMetaPlatform, Store};

    let store = Store::at(project.store_dir().join("v2"));
    let link_dir = store.paths().links_root().join(link_name);
    let package_dir = link_dir.join("node_modules").join(package_name);
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(package_dir.join("index.js"), content).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        format!(r#"{{"name":"{package_name}","version":"{version}"}}"#),
    )
    .unwrap();

    let object_dir = store.paths().object_dir(integrity).unwrap();
    if create_object {
        std::fs::create_dir_all(&object_dir).unwrap();
        std::fs::write(object_dir.join("index.js"), content).unwrap();
        std::fs::write(
            object_dir.join("package.json"),
            format!(r#"{{"name":"{package_name}","version":"{version}"}}"#),
        )
        .unwrap();
    }

    LinkMeta {
        schema: LINK_META_SCHEMA_VERSION,
        graph_key: link_name.to_string(),
        graph_key_digest_hex: link_name
            .rsplit_once('+')
            .map(|(_, suffix)| suffix.repeat(4))
            .unwrap(),
        name: package_name.to_string(),
        version: version.to_string(),
        source_sri: integrity.to_string(),
        object_path: object_dir
            .strip_prefix(store.paths().root())
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        tree_digest: None,
        linked_directory: false,
        unshared: false,
        deps: Vec::new(),
        platform: Arc::new(LinkMetaPlatform {
            os: "test".into(),
            cpu: "test".into(),
            libc: None,
        }),
        created_at: Timestamp::now(),
        last_referenced_at: Timestamp::now(),
    }
    .write_to(&link_dir)
    .unwrap();
}

// ─── `lpm patch <key>` extracts staging dir ────────────────────────────

/// `lpm patch <name@version>` copies the store package into a temp
/// staging dir, drops a `.lpm-patch.json` breadcrumb, and prints the
/// staging path. Internal sentinels (`.integrity`) must NOT survive
/// into the staging copy.
#[test]
fn patch_extracts_to_temp_dir_with_breadcrumb() {
    let project = TempProject::empty(r#"{"name":"patch-extract-test","version":"0.0.0"}"#);
    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'")],
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out.status.success(),
        "patch must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // F-V12 contract: stdout in --json mode is valid JSON.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&strip_ansi(&stdout))
        .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout:\n{stdout}"));
    assert_eq!(parsed["success"], serde_json::json!(true));
    assert_eq!(parsed["name"].as_str(), Some("lodash"));
    assert_eq!(parsed["version"].as_str(), Some("4.17.21"));
    assert_eq!(
        parsed["next_steps"][0]["description"].as_str(),
        Some("Commit the patch after editing package_dir")
    );
    assert!(
        parsed["next_steps"][0]["command"]
            .as_str()
            .is_some_and(|command| command.starts_with("lpm patch-commit ")),
        "patch JSON must expose a runnable patch-commit next step: {parsed}",
    );
    insta::assert_json_snapshot!("patch_json_envelope", parsed, {
        ".staging_dir" => "[STAGING]",
        ".package_dir" => "[PACKAGE]",
        ".next_steps[0].command" => "[COMMAND]",
        ".next_steps[0].args[2]" => "[STAGING]",
    });

    let staging = PathBuf::from(
        parsed["staging_dir"]
            .as_str()
            .expect("staging_dir must be present"),
    );

    let pkg_dir = staging.join("node_modules").join("lodash");
    assert!(
        pkg_dir.join("package.json").exists(),
        "package.json must exist in staging"
    );
    assert!(
        pkg_dir.join("index.js").exists(),
        "index.js must exist in staging"
    );

    // Breadcrumb at the staging root.
    let breadcrumb = staging.join(".lpm-patch.json");
    assert!(breadcrumb.exists(), "breadcrumb file must exist");
    let bc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&breadcrumb).unwrap()).unwrap();
    assert_eq!(bc["name"].as_str(), Some("lodash"));
    assert_eq!(bc["version"].as_str(), Some("4.17.21"));
    assert_eq!(bc["key"].as_str(), Some("lodash@4.17.21"));

    // Internal sentinels filtered.
    assert!(
        !pkg_dir.join(".integrity").exists(),
        ".integrity must not survive into the staging copy"
    );

    let _ = std::fs::remove_dir_all(&staging);
}

#[test]
fn patch_human_output_uses_slim_status_lines() {
    let project = TempProject::empty(r#"{"name":"patch-human","version":"0.0.0"}"#);
    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'")],
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--color=always", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out.status.success(),
        "patch must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&raw);
    assert!(
        combined.contains("› Extracting pristine store entry for lodash@4.17.21"),
        "human output must start with a slim phase line; got:\n{combined}"
    );
    assert!(
        combined.contains("source:"),
        "must show source path:\n{combined}"
    );
    assert!(
        combined.contains("staging:"),
        "must show staging path:\n{combined}"
    );
    assert!(
        combined.contains("✓ Ready · edit files in the staging directory, then run:"),
        "must show slim ready line; got:\n{combined}"
    );
    assert!(
        combined.contains("lpm patch-commit"),
        "must show next command; got:\n{combined}"
    );
    assert!(
        raw.contains("\u{1b}[33mlodash@4.17.21\u{1b}[39m")
            && raw.contains("\u{1b}[2msource: \u{1b}[22m")
            && raw.contains("\u{1b}[2mstaging:\u{1b}[22m")
            && raw.contains("\u{1b}[33mlpm patch-commit"),
        "patch output must apply slim color roles, got:\n{raw:?}"
    );
    assert!(
        !combined.contains('│') && !combined.contains('◇'),
        "patch output should not use bordered/cliclack glyphs; got:\n{combined}"
    );

    if let Some(staging) = combined
        .lines()
        .find_map(|line| line.trim().strip_prefix("lpm patch-commit "))
    {
        let _ = std::fs::remove_dir_all(staging);
    }
}

/// `lpm patch <key>` against a package not in the store hard-errors
/// with a recovery hint pointing at `lpm install`.
#[test]
fn patch_fails_when_package_not_in_store() {
    let project = TempProject::empty(r#"{"name":"patch-no-store","version":"0.0.0"}"#);
    // Intentionally no seeded store entry.

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        !out.status.success(),
        "patch must fail when store has no copy; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("not in the global store") || combined.contains("Run `lpm install"),
        "error must explain how to recover; got:\n{combined}"
    );
}

#[test]
fn patch_uses_lockfile_selected_integrity_when_sources_share_coordinates() {
    let project = TempProject::empty(r#"{"name":"patch-source-identity","version":"0.0.0"}"#);
    let first_integrity = lpm_store::compute_sri_hash(b"first source");
    let selected_integrity = lpm_store::compute_sri_hash(b"selected source");
    seed_v2_link_entry(
        &project,
        "lodash@4.17.21+0000000000000000",
        "lodash",
        "4.17.21",
        &first_integrity,
        "first source\n",
        true,
    );
    seed_v2_link_entry(
        &project,
        "lodash@4.17.21+ffffffffffffffff",
        "lodash",
        "4.17.21",
        &selected_integrity,
        "selected source\n",
        true,
    );

    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("test");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "lodash".into(),
        version: "4.17.21".into(),
        source: Some("registry+https://selected.example".into()),
        integrity: Some(selected_integrity.clone()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("lodash", "lodash", "4.17.21")]);
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();

    let staging = extract_staging(&project, "lodash@4.17.21");
    assert_eq!(
        std::fs::read_to_string(staging.join("node_modules/lodash/index.js")).unwrap(),
        "selected source\n"
    );
    let breadcrumb: serde_json::Value =
        serde_json::from_slice(&std::fs::read(staging.join(".lpm-patch.json")).unwrap()).unwrap();
    assert_eq!(
        breadcrumb["integrity"].as_str(),
        Some(selected_integrity.as_str())
    );
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_exact_pin_without_lockfile_rejects_multiple_source_identities() {
    let project = TempProject::empty(r#"{"name":"patch-ambiguous-source","version":"0.0.0"}"#);
    let first_integrity = lpm_store::compute_sri_hash(b"first source");
    let second_integrity = lpm_store::compute_sri_hash(b"second source");
    seed_v2_link_entry(
        &project,
        "lodash@4.17.21+0000000000000000",
        "lodash",
        "4.17.21",
        &first_integrity,
        "first source\n",
        true,
    );
    seed_v2_link_entry(
        &project,
        "lodash@4.17.21+ffffffffffffffff",
        "lodash",
        "4.17.21",
        &second_integrity,
        "second source\n",
        true,
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    if output.status.success()
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
        && let Some(staging) = value["staging_dir"].as_str()
    {
        let _ = std::fs::remove_dir_all(staging);
    }

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("multiple source identities"));
}

#[test]
fn patch_rejects_virtual_store_entry_without_pristine_object_tree() {
    let project = TempProject::empty(r#"{"name":"patch-missing-object","version":"0.0.0"}"#);
    let integrity = lpm_store::compute_sri_hash(b"missing object");
    seed_v2_link_entry(
        &project,
        "lodash@4.17.21+1111111111111111",
        "lodash",
        "4.17.21",
        &integrity,
        "mutable link bytes\n",
        false,
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("pristine") || combined.contains("object"));
}

#[test]
fn patch_removes_temporary_directory_when_staging_source_exceeds_limit() {
    let project = TempProject::empty(r#"{"name":"patch-cleanup","version":"0.0.0"}"#);
    seed_store_package(&project, "oversized", "1.0.0", &[]);
    let source = project
        .store_dir()
        .join("v1")
        .join("oversized@1.0.0")
        .join("oversized.bin");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&source)
        .unwrap();
    file.set_len(2 * 1024 * 1024 * 1024 + 1).unwrap();
    let temp_root = project.path().join("tmp");
    std::fs::create_dir(&temp_root).unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("TMPDIR", &temp_root)
        .args(["--json", "patch", "oversized@1.0.0"])
        .output()
        .expect("spawn lpm patch");

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("exceeds the 2147483648-byte limit"));
    let leftovers: Vec<_> = std::fs::read_dir(&temp_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with("lpm-patch-"))
        .collect();
    assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
}

/// Range selectors require a project lockfile to resolve against.
/// Without one, the command errors before taking the global store
/// lock with an actionable "run `lpm install`" hint. The exact-pin
/// path is unaffected — it works on projects with no lockfile (see
/// `patch_extracts_to_temp_dir_with_breadcrumb`).
#[test]
fn patch_range_without_lockfile_errors_with_actionable_hint() {
    let project = TempProject::empty(r#"{"name":"patch-range-no-lock","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("a.js", "x")]);

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch", "lodash@^4.17.0"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        !out.status.success(),
        "range selector without lockfile must fail; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("require") && combined.contains("lockfile"),
        "error must explain lockfile requirement; got:\n{combined}"
    );
    assert!(
        combined.contains("lpm install") || combined.contains("exact pin"),
        "error must hint at the recovery paths; got:\n{combined}"
    );
}

/// Dist-tags (`latest`, `next`, `beta`) are explicitly out of scope.
/// The selector path never consults the registry.
#[test]
fn patch_rejects_dist_tag_selectors() {
    let project = TempProject::empty(r#"{"name":"patch-dist-tag","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("a.js", "x")]);

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch", "lodash@latest"])
        .output()
        .expect("spawn lpm patch");
    assert!(!out.status.success(), "dist-tag selector must fail");
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("dist-tag"),
        "error must mention dist-tag; got:\n{combined}"
    );
}

// ─── `lpm patch-commit <dir>` writes patch + updates manifest ──────────

/// End-to-end happy path: extract → edit → commit. Pin all four
/// post-conditions: (1) JSON envelope shape, (2) on-disk patch file
/// content, (3) `package.json > lpm > patchedDependencies` mutation,
/// (4) staging dir cleanup.
#[test]
fn patch_commit_writes_patch_file_and_updates_manifest() {
    let project = TempProject::empty(r#"{"name":"patch-commit-flow","version":"0.0.0"}"#);
    let integrity = seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );

    // Step 1: extract.
    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out1.status.success(),
        "extract failed: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    // Step 2: edit a file in the staging dir.
    let edit_target = staging.join("node_modules/lodash/index.js");
    std::fs::write(&edit_target, "module.exports = 'PATCHED'\n").unwrap();

    // Step 3: commit.
    let out2 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        out2.status.success(),
        "patch-commit failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    // F-V12: stdout valid JSON.
    let parsed2: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out2.stdout))).unwrap();
    assert_eq!(parsed2["success"], serde_json::json!(true));
    assert_eq!(parsed2["name"].as_str(), Some("lodash"));
    assert_eq!(parsed2["version"].as_str(), Some("4.17.21"));
    assert_eq!(parsed2["files_changed"].as_u64(), Some(1));
    assert!(parsed2["insertions"].as_u64().unwrap() >= 1);
    assert!(parsed2["deletions"].as_u64().unwrap() >= 1);
    assert_eq!(
        parsed2["original_integrity"].as_str(),
        Some(integrity.as_str())
    );
    insta::assert_json_snapshot!("patch_commit_json_envelope", parsed2, {
        ".original_integrity" => "[INTEGRITY]",
    });

    // Patch file on disk + content.
    let patch_file = project.path().join("patches/lodash@4.17.21.patch");
    assert!(patch_file.exists(), "patch file must exist");
    let patch_text = std::fs::read_to_string(&patch_file).unwrap();
    assert!(patch_text.contains("--- a/index.js"));
    assert!(patch_text.contains("+++ b/index.js"));
    assert!(patch_text.contains("-module.exports = 'orig'"));
    assert!(patch_text.contains("+module.exports = 'PATCHED'"));

    // Manifest has the new entry.
    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        pkg["lpm"]["patchedDependencies"]["lodash@4.17.21"]["path"].as_str(),
        Some("patches/lodash@4.17.21.patch")
    );
    assert_eq!(
        pkg["lpm"]["patchedDependencies"]["lodash@4.17.21"]["originalIntegrity"].as_str(),
        Some(integrity.as_str())
    );

    // Staging dir cleaned up.
    assert!(
        !staging.exists(),
        "patch-commit must clean up the staging dir"
    );
}

#[test]
fn patch_commit_updates_lockfile_patch_checksum_record() {
    let project = TempProject::empty(r#"{"name":"patch-commit-lockfile","version":"0.0.0"}"#);
    let integrity = seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );
    write_lockfile(&project, &[("lodash", "4.17.21")]);

    let extract = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        extract.status.success(),
        "extract failed: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&extract.stdout),
        String::from_utf8_lossy(&extract.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&extract.stdout))).unwrap();
    let staging = PathBuf::from(parsed["staging_dir"].as_str().unwrap());
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'PATCHED'\n",
    )
    .unwrap();

    let commit = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        commit.status.success(),
        "patch-commit failed: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&commit.stdout),
        String::from_utf8_lossy(&commit.stderr)
    );
    let commit_json: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&commit.stdout))).unwrap();
    assert_eq!(commit_json["lockfile_updated"], serde_json::json!(true));

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    let record = lockfile.patches.get("lodash@4.17.21").unwrap();
    assert_eq!(record.path, "patches/lodash@4.17.21.patch");
    assert_eq!(record.original_integrity, Some(integrity));
    assert_eq!(
        record.sha256,
        patch_sha256(&project, "patches/lodash@4.17.21.patch")
    );
}

#[test]
fn patch_commit_rolls_back_patch_and_manifest_when_lockfile_update_fails() {
    let project = TempProject::empty(r#"{"name":"patch-commit-rollback","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();
    project.write_file("lpm.lock", "not a lockfile");
    let manifest_before = project.read_file("package.json");
    let lockfile_before = project.read_file("lpm.lock");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn patch-commit");

    assert!(!output.status.success());
    assert_eq!(project.read_file("package.json"), manifest_before);
    assert_eq!(project.read_file("lpm.lock"), lockfile_before);
    assert!(!project.file_exists("patches/lodash@4.17.21.patch"));
    assert!(
        staging.exists(),
        "failed commit must preserve staging edits"
    );
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_commit_human_output_uses_slim_status_lines() {
    let project = TempProject::empty(r#"{"name":"patch-commit-human","version":"0.0.0"}"#);
    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );

    let extract = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(extract.status.success(), "extract must succeed");
    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&extract.stdout))).unwrap();
    let staging = PathBuf::from(parsed["staging_dir"].as_str().unwrap());
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'PATCHED'\n",
    )
    .unwrap();

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--color=always", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        out.status.success(),
        "patch-commit failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&raw);
    assert!(
        combined.contains("› Generating patch for lodash@4.17.21"),
        "must show slim phase line; got:\n{combined}"
    );
    assert!(
        combined.contains("✓ Wrote patches/lodash@4.17.21.patch"),
        "must show patch file write; got:\n{combined}"
    );
    assert!(
        combined.contains("✓ Updated package.json › lpm.patchedDependencies"),
        "must show manifest update; got:\n{combined}"
    );
    assert!(
        raw.contains("\u{1b}[33mlodash@4.17.21\u{1b}[39m")
            && raw.contains("\u{1b}[2mpatches/lodash@4.17.21.patch\u{1b}[22m")
            && raw.contains("\u{1b}[36mpackage.json › lpm.patchedDependencies\u{1b}[39m"),
        "patch-commit output must apply slim color roles, got:\n{raw:?}"
    );
    assert!(
        combined.contains("✓ Done · patch registered for future installs"),
        "must show final slim completion; got:\n{combined}"
    );
    assert!(
        !combined.contains('│') && !combined.contains('◇'),
        "patch-commit output should not use bordered/cliclack glyphs; got:\n{combined}"
    );
}

/// `lpm patch-remove <exact-pin> --json` removes the manifest entry
/// and deletes the now-unreferenced patch file.
#[test]
fn patch_remove_exact_pin_removes_manifest_entry_and_patch_file() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-remove-flow",
  "version": "0.0.0",
  "lpm": {
    "patchedDependencies": {
      "lodash@4.17.21": {
        "path": "patches/lodash@4.17.21.patch",
        "originalIntegrity": "sha512-fixture"
      }
    }
  }
}"#,
    );
    project.write_file("patches/lodash@4.17.21.patch", "diff --git a/a b/a\n");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch-remove");
    assert!(
        out.status.success(),
        "patch-remove failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout))).unwrap();
    assert_eq!(parsed["success"], serde_json::json!(true));
    assert_eq!(parsed["dry_run"], serde_json::json!(false));
    assert_eq!(parsed["removed"][0]["key"].as_str(), Some("lodash@4.17.21"));
    assert_eq!(
        parsed["removed"][0]["patch_file"].as_str(),
        Some("patches/lodash@4.17.21.patch")
    );
    assert_eq!(
        parsed["removed"][0]["deleted_patch_file"],
        serde_json::json!(true)
    );
    insta::assert_json_snapshot!("patch_remove_json_envelope", parsed);

    assert!(
        !project.file_exists("patches/lodash@4.17.21.patch"),
        "patch file should be deleted"
    );
    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert!(
        pkg.get("lpm").is_none(),
        "empty lpm section should be removed after the last patch entry"
    );
}

#[test]
fn patch_remove_removes_lockfile_patch_checksum_record() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-remove-lockfile",
  "version": "0.0.0",
  "lpm": {
    "patchedDependencies": {
      "lodash@4.17.21": {
        "path": "patches/lodash@4.17.21.patch",
        "originalIntegrity": "sha512-fixture"
      }
    }
  }
}"#,
    );
    project.write_file("patches/lodash@4.17.21.patch", "diff --git a/a b/a\n");
    write_lockfile(&project, &[("lodash", "4.17.21")]);
    append_lockfile_patch_record(
        &project,
        "lodash@4.17.21",
        "patches/lodash@4.17.21.patch",
        "sha512-fixture",
    );

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch-remove");
    assert!(
        out.status.success(),
        "patch-remove failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout))).unwrap();
    assert_eq!(parsed["lockfile_updated"], serde_json::json!(true));

    let lockfile = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        !lockfile.patches.contains_key("lodash@4.17.21"),
        "patch-remove must delete the matching lpm.lock patch record"
    );
}

#[test]
fn patch_remove_rolls_back_manifest_and_file_when_lockfile_update_fails() {
    let project = TempProject::empty(
        r#"{"name":"patch-remove-rollback","version":"0.0.0","lpm":{"patchedDependencies":{"lodash@4.17.21":{"path":"patches/lodash.patch","originalIntegrity":"sha512-fixture"}}}}"#,
    );
    project.write_file("patches/lodash.patch", "--- a/x\n+++ b/x\n");
    project.write_file("lpm.lock", "not a lockfile");
    let manifest_before = project.read_file("package.json");
    let patch_before = project.read_file("patches/lodash.patch");
    let lockfile_before = project.read_file("lpm.lock");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn patch-remove");

    assert!(!output.status.success());
    assert_eq!(project.read_file("package.json"), manifest_before);
    assert_eq!(project.read_file("patches/lodash.patch"), patch_before);
    assert_eq!(project.read_file("lpm.lock"), lockfile_before);
}

#[test]
fn workspace_member_patch_commit_and_remove_change_only_its_root_projection() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"patch-app","version":"1.0.0","private":true}"#,
    );
    project.write_file(
        "packages/sibling/package.json",
        r#"{"name":"patch-sibling","version":"1.0.0","private":true}"#,
    );

    let mut root_lockfile = lpm_lockfile::Lockfile::new();
    root_lockfile
        .absorb_importer(".", lpm_lockfile::Lockfile::new())
        .unwrap();
    root_lockfile
        .absorb_importer("packages/app", lpm_lockfile::Lockfile::new())
        .unwrap();
    let mut sibling_projection = lpm_lockfile::Lockfile::new();
    sibling_projection.patches.insert(
        "sibling@1.0.0".into(),
        lpm_lockfile::LockfilePatch {
            path: "patches/sibling.patch".into(),
            sha256: "sha256-sibling".into(),
            original_integrity: Some("sha512-sibling".into()),
            applied: Default::default(),
        },
    );
    root_lockfile
        .absorb_importer("packages/sibling", sibling_projection)
        .unwrap();
    root_lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();
    let sibling_before = root_lockfile.project_importer("packages/sibling").unwrap();

    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );
    let app_dir = project.path().join("packages/app");
    let extract = lpm_with_registry(&project, "http://127.0.0.1:1")
        .current_dir(&app_dir)
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("extract workspace member patch staging tree");
    assert!(
        extract.status.success(),
        "workspace patch extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&extract.stdout),
        String::from_utf8_lossy(&extract.stderr),
    );
    let extract_json: serde_json::Value =
        serde_json::from_slice(&extract.stdout).expect("parse patch extraction JSON");
    let staging = PathBuf::from(extract_json["staging_dir"].as_str().unwrap());
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'patched'\n",
    )
    .unwrap();

    let commit = lpm_with_registry(&project, "http://127.0.0.1:1")
        .current_dir(&app_dir)
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("commit workspace member patch");
    assert!(
        commit.status.success(),
        "workspace patch commit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&commit.stdout),
        String::from_utf8_lossy(&commit.stderr),
    );

    let after_commit = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        after_commit
            .project_importer("packages/app")
            .unwrap()
            .patches
            .contains_key("lodash@4.17.21")
    );
    assert_eq!(
        after_commit.project_importer("packages/sibling").unwrap(),
        sibling_before
    );
    assert!(!app_dir.join("lpm.lock").exists());

    let remove = lpm_with_registry(&project, "http://127.0.0.1:1")
        .current_dir(&app_dir)
        .args(["--json", "patch-remove", "lodash@4.17.21"])
        .output()
        .expect("remove workspace member patch");
    assert!(
        remove.status.success(),
        "workspace patch removal failed: stdout={} stderr={}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr),
    );

    let after_remove = lpm_lockfile::Lockfile::read_fast(&project.path().join("lpm.lock")).unwrap();
    assert!(
        !after_remove
            .project_importer("packages/app")
            .unwrap()
            .patches
            .contains_key("lodash@4.17.21")
    );
    assert_eq!(
        after_remove.project_importer("packages/sibling").unwrap(),
        sibling_before
    );
    assert!(!app_dir.join("lpm.lockb").exists());
}

#[test]
fn patch_remove_human_output_uses_slim_status_lines() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-remove-human",
  "version": "0.0.0",
  "lpm": {
    "patchedDependencies": {
      "lodash@4.17.21": {
        "path": "patches/lodash@4.17.21.patch",
        "originalIntegrity": "sha512-fixture"
      }
    }
  }
}"#,
    );
    project.write_file("patches/lodash@4.17.21.patch", "diff --git a/a b/a\n");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--color=always", "patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch-remove");
    assert!(
        out.status.success(),
        "patch-remove failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&raw);
    assert!(
        combined.contains("› Removing patch registration for lodash@4.17.21"),
        "must show slim phase line; got:\n{combined}"
    );
    assert!(combined.contains("manifest: package.json"));
    assert!(combined.contains("file:"));
    assert!(combined.contains("patches/lodash@4.17.21.patch"));
    assert!(
        raw.contains("\u{1b}[33mlodash@4.17.21\u{1b}[39m")
            && raw.contains("\u{1b}[2mmanifest:\u{1b}[22m")
            && raw.contains("\u{1b}[2mfile:    \u{1b}[22m")
            && raw.contains("\u{1b}[2mpatches/lodash@4.17.21.patch\u{1b}[22m"),
        "patch-remove output must align labels and apply slim color roles, got:\n{raw:?}"
    );
    assert!(combined.contains("✓ Deleted patch file"));
    assert!(combined.contains("✓ Done · re-run lpm install to refresh node_modules"));
    assert!(
        !combined.contains('│') && !combined.contains('◇'),
        "patch-remove output should not use bordered/cliclack glyphs; got:\n{combined}"
    );
}

/// Dry-run reports the same target but leaves both package.json and the
/// patch file untouched.
#[test]
fn patch_remove_dry_run_keeps_manifest_entry_and_patch_file() {
    let project = TempProject::empty(
        r#"{
  "name": "patch-remove-dry-run",
  "version": "0.0.0",
  "lpm": {
    "patchedDependencies": {
      "lodash@4.17.21": {
        "path": "patches/lodash@4.17.21.patch",
        "originalIntegrity": "sha512-fixture"
      }
    }
  }
}"#,
    );
    project.write_file("patches/lodash@4.17.21.patch", "diff --git a/a b/a\n");
    let before = project.read_file("package.json");

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-remove", "--dry-run", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch-remove --dry-run");
    assert!(
        out.status.success(),
        "patch-remove dry-run failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout))).unwrap();
    assert_eq!(parsed["dry_run"], serde_json::json!(true));
    assert_eq!(
        parsed["removed"][0]["retained_reason"].as_str(),
        Some("dry-run")
    );
    assert_eq!(project.read_file("package.json"), before);
    assert!(project.file_exists("patches/lodash@4.17.21.patch"));
}

/// Scoped packages (both npm-style `@scope/name` and lpm.dev-style
/// `@lpm.dev/owner.name`) flow through `patch-commit` correctly:
///
/// 1. The on-disk filename uses a readable prefix plus a digest so scoped keys cannot collide.
/// 2. The `lpm.patchedDependencies` MANIFEST KEY keeps the real
///    package selector shape with `/`:
///    `"@posthog/nextjs-config@4.17.21"`.
/// 3. The `path` field inside that entry points at the sanitized
///    filename so the install pipeline can find it on disk.
///
/// `parse_patch_key` resolves the version by splitting on the LAST
/// `@`, so the leading `@` of the scope is preserved as part of the
/// name.
#[test]
fn patch_commit_handles_npm_scoped_package() {
    let project = TempProject::empty(r#"{"name":"patch-scoped-npm","version":"0.0.0"}"#);
    let integrity = seed_store_package(
        &project,
        "@posthog/nextjs-config",
        "4.17.21",
        &[("index.js", "module.exports = { posthog: true }\n")],
    );

    // Extract.
    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "@posthog/nextjs-config@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out1.status.success(),
        "scoped-name extract failed: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    assert_eq!(parsed1["name"].as_str(), Some("@posthog/nextjs-config"));
    assert_eq!(parsed1["version"].as_str(), Some("4.17.21"));
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    // Edit.
    let edit_target = staging.join("node_modules/@posthog/nextjs-config/index.js");
    std::fs::write(&edit_target, "module.exports = { posthog: 'PATCHED' }\n").unwrap();

    // Commit.
    let out2 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        out2.status.success(),
        "scoped patch-commit failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    let parsed2: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out2.stdout))).unwrap();
    let patch_file_rel = parsed2["patch_file"].as_str().unwrap();
    let patch_file = project.path().join(patch_file_rel);
    assert!(
        patch_file.exists(),
        "patch file must be at the collision-safe path; expected: {patch_file:?}"
    );
    assert!(patch_file_rel.starts_with("patches/@posthog+nextjs-config@4.17.21-"));
    assert!(patch_file_rel.ends_with(".patch"));
    assert!(
        !project
            .path()
            .join("patches/@posthog/nextjs-config@4.17.21.patch")
            .exists(),
        "raw-slash filename must not be created"
    );

    // Manifest key keeps the real package selector shape.
    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    let entry = &pkg["lpm"]["patchedDependencies"]["@posthog/nextjs-config@4.17.21"];
    assert_eq!(
        entry["path"].as_str(),
        Some(patch_file_rel),
        "manifest path field must point at the collision-safe filename"
    );
    assert_eq!(
        entry["originalIntegrity"].as_str(),
        Some(integrity.as_str())
    );
}

#[test]
fn patch_commit_reauthoring_scoped_key_deletes_unreferenced_prior_artifact() {
    let project = TempProject::empty(r#"{"name":"patch-reauthor-scoped","version":"0.0.0"}"#);
    let name = "@posthog/nextjs-config";
    let version = "4.17.21";
    let key = format!("{name}@{version}");
    let integrity = seed_store_package(
        &project,
        name,
        version,
        &[("index.js", "module.exports = 'old'\n")],
    );
    let prior_path = "patches/@posthog__nextjs-config@4.17.21.patch";
    project.write_file(prior_path, "prior patch\n");
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&serde_json::json!({
            "name": "patch-reauthor-scoped",
            "version": "0.0.0",
            "lpm": {
                "patchedDependencies": {
                    key.clone(): {
                        "path": prior_path,
                        "originalIntegrity": integrity,
                    }
                }
            }
        }))
        .unwrap(),
    );

    let staging = extract_staging(&project, &key);
    std::fs::write(
        staging.join("node_modules").join(name).join("index.js"),
        "module.exports = 'new'\n",
    )
    .unwrap();
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");

    assert!(
        output.status.success(),
        "patch-commit failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let replacement = manifest["lpm"]["patchedDependencies"][&key]["path"]
        .as_str()
        .unwrap();
    assert_ne!(replacement, prior_path);
    assert!(project.file_exists(replacement));
    assert!(!project.file_exists(prior_path));
}

/// `@lpm.dev/owner.name` packages — the LPM canonical scoping convention
/// (one dot in the name segment is normal here, unlike npm scopes which
/// rarely have dots). Same contract as the npm-scoped test.
#[test]
fn patch_commit_handles_lpm_dev_scoped_package() {
    let project = TempProject::empty(r#"{"name":"patch-scoped-lpm","version":"0.0.0"}"#);
    let integrity = seed_store_package(
        &project,
        "@lpm.dev/user.package",
        "1.2.3",
        &[("lib.js", "module.exports = 'lpm-orig'\n")],
    );

    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "@lpm.dev/user.package@1.2.3"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out1.status.success(),
        "lpm.dev scoped extract failed: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    assert_eq!(parsed1["name"].as_str(), Some("@lpm.dev/user.package"));
    assert_eq!(parsed1["version"].as_str(), Some("1.2.3"));
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    let edit_target = staging.join("node_modules/@lpm.dev/user.package/lib.js");
    std::fs::write(&edit_target, "module.exports = 'lpm-PATCHED'\n").unwrap();

    let out2 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        out2.status.success(),
        "lpm.dev patch-commit failed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    let parsed2: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out2.stdout))).unwrap();
    let patch_file_rel = parsed2["patch_file"].as_str().unwrap();
    let patch_file = project.path().join(patch_file_rel);
    assert!(patch_file.exists(), "expected: {patch_file:?}");
    assert!(patch_file_rel.starts_with("patches/@lpm.dev+user.package@1.2.3-"));
    assert!(patch_file_rel.ends_with(".patch"));

    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    let entry = &pkg["lpm"]["patchedDependencies"]["@lpm.dev/user.package@1.2.3"];
    assert_eq!(entry["path"].as_str(), Some(patch_file_rel));
    assert_eq!(
        entry["originalIntegrity"].as_str(),
        Some(integrity.as_str())
    );
}

/// `lpm patch-commit` against a staging dir with no edits hard-errors
/// with a clear "no changes detected" diagnostic. Avoids generating an
/// empty patch file that would break later drift checks.
#[test]
fn patch_commit_fails_on_no_changes() {
    let project = TempProject::empty(r#"{"name":"patch-no-changes","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);

    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    // Don't edit anything; commit must fail.
    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        !out.status.success(),
        "patch-commit with no changes must fail; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("no changes detected"),
        "error must mention 'no changes detected'; got:\n{combined}"
    );
    let _: &Path = staging.as_path();
    let _ = std::fs::remove_dir_all(&staging);
}

/// Binary-file changes must be rejected at commit. The text-only patch
/// contract avoids unrepresentable diffs that the apply pass couldn't
/// reverse cleanly.
#[test]
fn patch_commit_fails_on_binary_change() {
    let project = TempProject::empty(r#"{"name":"patch-binary","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("logo.txt", "hello\n")]);

    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    // Replace text content with binary bytes.
    std::fs::write(
        staging.join("node_modules/lodash/logo.txt"),
        b"hello\x00binary",
    )
    .unwrap();

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        !out.status.success(),
        "patch-commit must reject binary edits; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(
        combined.contains("binary"),
        "error must mention 'binary'; got:\n{combined}"
    );
    let _ = std::fs::remove_dir_all(&staging);
}

#[test]
fn patch_commit_rejects_store_drift_since_staging_was_created() {
    let project = TempProject::empty(r#"{"name":"patch-drift","version":"0.0.0"}"#);
    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'original'\n")],
    );
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'edited'\n",
    )
    .unwrap();

    let store_dir = project.store_dir().join("v1/lodash@4.17.21");
    std::fs::write(
        store_dir.join("index.js"),
        "module.exports = 'replacement-source'\n",
    )
    .unwrap();
    std::fs::write(store_dir.join(".integrity"), "sha512-replacement").unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(!output.status.success());
    assert!(
        staging.exists(),
        "failed commit must preserve staging edits"
    );
    assert!(!project.file_exists("patches/lodash@4.17.21.patch"));
    assert!(
        !project
            .read_file("package.json")
            .contains("patchedDependencies")
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("changed") || combined.contains("drift"));
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_commit_uses_distinct_filenames_for_distinct_scoped_keys() {
    let project = TempProject::empty(r#"{"name":"patch-filenames","version":"0.0.0"}"#);
    for name in ["@a/b__c", "@a__b/c"] {
        seed_store_package(&project, name, "1.0.0", &[("index.js", "old\n")]);
        let staging = extract_staging(&project, &format!("{name}@1.0.0"));
        std::fs::write(
            staging.join("node_modules").join(name).join("index.js"),
            format!("patched {name}\n"),
        )
        .unwrap();
        let output = lpm_with_registry(&project, "http://127.0.0.1:1")
            .args(["patch-commit", staging.to_str().unwrap()])
            .output()
            .expect("spawn lpm patch-commit");
        assert!(
            output.status.success(),
            "commit for {name} failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("package.json")).unwrap();
    let first = manifest["lpm"]["patchedDependencies"]["@a/b__c@1.0.0"]["path"]
        .as_str()
        .unwrap();
    let second = manifest["lpm"]["patchedDependencies"]["@a__b/c@1.0.0"]["path"]
        .as_str()
        .unwrap();
    assert_ne!(first, second);
    assert!(project.file_exists(first));
    assert!(project.file_exists(second));
}

#[test]
fn patch_commit_and_remove_resolve_project_from_nested_directory() {
    let project = TempProject::empty(r#"{"name":"patch-nested","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let nested = project.path().join("src/deep");
    std::fs::create_dir_all(&nested).unwrap();
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();

    let commit = lpm_with_registry(&project, "http://127.0.0.1:1")
        .current_dir(&nested)
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn nested patch-commit");
    assert!(
        commit.status.success(),
        "nested commit failed: {}{}",
        String::from_utf8_lossy(&commit.stdout),
        String::from_utf8_lossy(&commit.stderr)
    );
    assert!(project.file_exists("patches/lodash@4.17.21.patch"));

    let remove = lpm_with_registry(&project, "http://127.0.0.1:1")
        .current_dir(&nested)
        .args(["patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn nested patch-remove");
    assert!(
        remove.status.success(),
        "nested remove failed: {}{}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr)
    );
    assert!(!project.file_exists("patches/lodash@4.17.21.patch"));
}

#[test]
fn patch_commit_accepts_bom_prefixed_manifest() {
    let project =
        TempProject::empty("\u{feff}{\"name\":\"patch-bom-commit\",\"version\":\"0.0.0\"}");
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn patch-commit");
    assert!(
        output.status.success(),
        "BOM manifest commit failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn patch_remove_accepts_bom_prefixed_manifest() {
    let project = TempProject::empty(concat!(
        "\u{feff}",
        r#"{"name":"patch-bom-remove","version":"0.0.0","lpm":{"patchedDependencies":{"lodash@4.17.21":{"path":"patches/lodash.patch","originalIntegrity":"sha512-fixture"}}}}"#
    ));
    project.write_file("patches/lodash.patch", "--- a/x\n+++ b/x\n");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn patch-remove");
    assert!(
        output.status.success(),
        "BOM manifest remove failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn patch_remove_keeps_file_referenced_through_equivalent_relative_path() {
    let project = TempProject::empty(
        r#"{"name":"patch-shared-alias","version":"0.0.0","lpm":{"patchedDependencies":{"one@1.0.0":{"path":"patches/shared.patch","originalIntegrity":"sha512-one"},"two@1.0.0":{"path":"patches/./shared.patch","originalIntegrity":"sha512-two"}}}}"#,
    );
    project.write_file("patches/shared.patch", "--- a/x\n+++ b/x\n");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-remove", "one@1.0.0"])
        .output()
        .expect("spawn patch-remove");
    assert!(output.status.success());
    assert!(project.file_exists("patches/shared.patch"));
}

#[test]
fn patch_json_exposes_structured_commit_arguments_for_spaced_temp_path() {
    let project = TempProject::empty(r#"{"name":"patch-spaced-temp","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let temp_root = project.path().join("temp root with spaces");
    std::fs::create_dir_all(&temp_root).unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("TMPDIR", &temp_root)
        .args(["--json", "patch", "lodash@4.17.21"])
        .output()
        .expect("spawn lpm patch");
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let staging = value["staging_dir"].as_str().unwrap();
    assert_eq!(
        value["next_steps"][0]["args"],
        serde_json::json!(["lpm", "patch-commit", staging])
    );
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_commit_rejects_tampered_breadcrumb_identity() {
    let project = TempProject::empty(r#"{"name":"patch-breadcrumb-key","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();
    let breadcrumb_path = staging.join(".lpm-patch.json");
    let mut breadcrumb: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&breadcrumb_path).unwrap()).unwrap();
    breadcrumb["key"] = serde_json::json!("other@1.0.0");
    std::fs::write(&breadcrumb_path, serde_json::to_vec(&breadcrumb).unwrap()).unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn patch-commit");
    assert!(!output.status.success());
    assert!(staging.exists());
    assert!(!project.file_exists("patches/other@1.0.0.patch"));
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_commit_rejects_non_owned_staging_directory_without_deleting_it() {
    let project = TempProject::empty(r#"{"name":"patch-cleanup-safety","version":"0.0.0"}"#);
    let integrity = seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let staging = project.path().join("valuable-data");
    std::fs::create_dir_all(staging.join("node_modules/lodash")).unwrap();
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();
    std::fs::write(staging.join("keep-me.txt"), "valuable").unwrap();
    std::fs::write(
        staging.join(".lpm-patch.json"),
        serde_json::to_vec(&serde_json::json!({
            "name": "lodash",
            "version": "4.17.21",
            "key": "lodash@4.17.21",
            "integrity": integrity,
        }))
        .unwrap(),
    )
    .unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn patch-commit");
    assert!(!output.status.success());
    assert_eq!(
        std::fs::read_to_string(staging.join("keep-me.txt")).unwrap(),
        "valuable"
    );
}

#[cfg(unix)]
#[test]
fn patch_commit_rejects_symlinked_patches_directory() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty(r#"{"name":"patch-output-link","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "old\n")]);
    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(staging.join("node_modules/lodash/index.js"), "new\n").unwrap();
    let outside = tempfile::tempdir().unwrap();
    symlink(outside.path(), project.path().join("patches")).unwrap();

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn patch-commit");
    assert!(!output.status.success());
    assert!(!outside.path().join("lodash@4.17.21.patch").exists());
    let _ = std::fs::remove_dir_all(staging);
}

#[test]
fn patch_remove_refuses_to_delete_non_patch_project_file() {
    let project = TempProject::empty(
        r#"{"name":"patch-remove-project-file","version":"0.0.0","lpm":{"patchedDependencies":{"lodash@4.17.21":{"path":"package.json","originalIntegrity":"sha512-fixture"}}}}"#,
    );
    let before = project.read_file("package.json");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch-remove", "lodash@4.17.21"])
        .output()
        .expect("spawn patch-remove");
    assert!(!output.status.success());
    assert_eq!(project.read_file("package.json"), before);
}

// ─── Selector resolution (Slice A) ─────────────────────────────────────

/// Write a synthetic `lpm.lock` listing `(name, version)` pairs. Used
/// to set up selector-resolution fixtures. `source` defaults to npm.
fn write_lockfile(project: &TempProject, entries: &[(&str, &str)]) {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("test");
    for (name, version) in entries {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: (*name).to_string(),
            version: (*version).to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        });
    }
    if entries.iter().all(|(name, _)| {
        entries
            .iter()
            .filter(|(candidate, _)| candidate == name)
            .count()
            == 1
    }) {
        let roots = entries
            .iter()
            .map(|(name, version)| (*name, *name, *version))
            .collect::<Vec<_>>();
        support::finalize_exact_lockfile_fixture(&mut lockfile, &roots);
    } else {
        for (index, package) in lockfile.packages.iter_mut().enumerate() {
            package.instance_id = Some(lpm_common::PackageInstanceId::derive(
                &package.name,
                &package.version,
                package.source.as_deref().expect("registry source"),
                &format!("fixture/patch-selector/{index}"),
            ));
        }
        lockfile.metadata.lockfile_version = 12;
        for package in &mut lockfile.packages {
            package.instance_id = None;
        }
    }
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .expect("write patch selector lockfile");
}

fn patch_sha256(project: &TempProject, rel_path: &str) -> String {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(project.path().join(rel_path)).unwrap();
    format!("sha256-{}", hex::encode(Sha256::digest(bytes)))
}

fn append_lockfile_patch_record(
    project: &TempProject,
    selector: &str,
    path: &str,
    integrity: &str,
) {
    let mut toml = project.read_file("lpm.lock");
    toml.push_str(&format!(
        "\n[patches.\"{selector}\"]\npath = \"{path}\"\nsha256 = \"{}\"\noriginal-integrity = \"{integrity}\"\n",
        patch_sha256(project, path),
    ));
    project.write_file("lpm.lock", &toml);
}

/// `lpm patch lodash@^4.0.0` against a project with `lodash@4.17.21`
/// in the lockfile resolves the range to the exact pin BEFORE writing
/// the staging breadcrumb. The breadcrumb's `key` field is the
/// resolved exact pin, never the raw user input.
#[test]
fn patch_range_selector_resolves_to_exact_pin() {
    let project = TempProject::empty(r#"{"name":"patch-range-resolve","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("a.js", "x")]);
    write_lockfile(&project, &[("lodash", "4.17.21")]);

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash@^4.0.0"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out.status.success(),
        "range selector must resolve; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout))).unwrap();
    assert_eq!(parsed["name"].as_str(), Some("lodash"));
    assert_eq!(parsed["version"].as_str(), Some("4.17.21"));
    assert_eq!(
        parsed["key"].as_str(),
        Some("lodash@4.17.21"),
        "JSON envelope key must be the resolved exact pin, not the raw range"
    );

    let staging = PathBuf::from(parsed["staging_dir"].as_str().unwrap());
    let breadcrumb: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(staging.join(".lpm-patch.json")).unwrap())
            .unwrap();
    assert_eq!(
        breadcrumb["key"].as_str(),
        Some("lodash@4.17.21"),
        "breadcrumb key must be the resolved exact pin"
    );
    let _ = std::fs::remove_dir_all(&staging);
}

/// `lpm patch lodash` (bare name) against a project with a unique
/// `lodash` entry resolves to that version. End-to-end including
/// `lpm patch-commit` → the persisted-key invariant holds (the
/// `patches/<key>.patch` filename and `lpm.patchedDependencies` entry
/// both carry the resolved exact pin).
#[test]
fn patch_bare_name_selector_resolves_and_commits_exact_pin() {
    let project = TempProject::empty(r#"{"name":"patch-bare-name","version":"0.0.0"}"#);
    let integrity = seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );
    write_lockfile(&project, &[("lodash", "4.17.21")]);

    // Step 1: extract via bare name.
    let out1 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch", "lodash"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        out1.status.success(),
        "bare-name selector must resolve; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr),
    );
    let parsed1: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out1.stdout))).unwrap();
    assert_eq!(parsed1["key"].as_str(), Some("lodash@4.17.21"));
    let staging = PathBuf::from(parsed1["staging_dir"].as_str().unwrap());

    // Step 2: edit a file.
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'PATCHED'\n",
    )
    .unwrap();

    // Step 3: commit. Should produce `patches/lodash@4.17.21.patch` and
    // a `lpm.patchedDependencies."lodash@4.17.21"` entry — NOT a raw-
    // range filename or key.
    let out2 = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["--json", "patch-commit", staging.to_str().unwrap()])
        .output()
        .expect("spawn lpm patch-commit");
    assert!(
        out2.status.success(),
        "patch-commit must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr),
    );

    let patch_file = project.path().join("patches/lodash@4.17.21.patch");
    assert!(
        patch_file.exists(),
        "patch file must use the resolved exact pin in its name"
    );
    let pkg: serde_json::Value = serde_json::from_str(&project.read_file("package.json")).unwrap();
    assert_eq!(
        pkg["lpm"]["patchedDependencies"]["lodash@4.17.21"]["path"].as_str(),
        Some("patches/lodash@4.17.21.patch"),
        "lpm.patchedDependencies key must be the resolved exact pin"
    );
    assert_eq!(
        pkg["lpm"]["patchedDependencies"]["lodash@4.17.21"]["originalIntegrity"].as_str(),
        Some(integrity.as_str())
    );
}

/// Bare name on a project with multiple distinct versions of the
/// package errors with a list-and-exit, no breadcrumb written.
#[test]
fn patch_bare_name_errors_with_list_on_multiple_versions() {
    let project = TempProject::empty(r#"{"name":"patch-multi","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "3.10.0", &[("a.js", "x")]);
    seed_store_package(&project, "lodash", "4.17.21", &[("a.js", "x")]);
    write_lockfile(&project, &[("lodash", "3.10.0"), ("lodash", "4.17.21")]);

    let out = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["patch", "lodash"])
        .output()
        .expect("spawn lpm patch");
    assert!(
        !out.status.success(),
        "ambiguous bare-name must fail; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let combined = strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ));
    assert!(combined.contains("lodash@3.10.0"), "got:\n{combined}");
    assert!(combined.contains("lodash@4.17.21"), "got:\n{combined}");
    assert!(
        combined.contains("specify a precise version"),
        "got:\n{combined}"
    );
}

// ─── Error codes ───────────────────────────────────────────────────────

/// Runs `lpm --json <args>` and returns its exit status with the error
/// envelope it printed on stdout.
fn json_failure(project: &TempProject, args: &[&str]) -> (Option<i32>, serde_json::Value) {
    let out = lpm_with_registry(project, "http://127.0.0.1:1")
        .arg("--json")
        .args(args)
        .output()
        .expect("spawn lpm");
    let envelope = serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout must hold one JSON envelope ({error}); stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), envelope)
}

const TWO_LODASH_PATCHES: &str = r#"{
  "name": "patch-error-codes",
  "version": "0.0.0",
  "lpm": {
    "patchedDependencies": {
      "lodash@3.10.1": { "path": "patches/lodash@3.10.1.patch", "originalIntegrity": "sha512-a" },
      "lodash@4.17.21": { "path": "patches/lodash@4.17.21.patch", "originalIntegrity": "sha512-b" }
    }
  }
}"#;

#[test]
fn patch_dist_tag_selector_is_a_usage_error_with_the_parser_exit_status() {
    let project = TempProject::empty(r#"{"name":"patch-dist-tag-usage","version":"0.0.0"}"#);

    let (status, envelope) = json_failure(&project, &["patch", "lodash@latest"]);

    assert_eq!(status, Some(2), "{envelope}");
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "value_validation", "{envelope}");
    assert!(
        envelope["error"].as_str().unwrap().contains("dist-tag"),
        "{envelope}"
    );
}

#[test]
fn patch_remove_unregistered_range_selector_reports_not_found_and_leaves_manifest_alone() {
    let project = TempProject::empty(TWO_LODASH_PATCHES);

    let (status, envelope) = json_failure(&project, &["patch-remove", "lodash@^4.0.0"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("no patch entry found for lodash@^4.0.0"),
        "{envelope}"
    );
    assert_eq!(project.read_file("package.json"), TWO_LODASH_PATCHES);
}

#[test]
fn patch_remove_dist_tag_selector_is_a_usage_error_that_leaves_the_manifest_alone() {
    let project = TempProject::empty(TWO_LODASH_PATCHES);

    let (status, envelope) = json_failure(&project, &["patch-remove", "lodash@latest"]);

    assert_eq!(status, Some(2), "{envelope}");
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "value_validation", "{envelope}");
    assert_eq!(project.read_file("package.json"), TWO_LODASH_PATCHES);
}

#[test]
fn patch_remove_ambiguous_bare_name_reports_the_ambiguous_error_code() {
    let project = TempProject::empty(TWO_LODASH_PATCHES);

    let (status, envelope) = json_failure(&project, &["patch-remove", "lodash"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "ambiguous", "{envelope}");
    let error = envelope["error"].as_str().unwrap();
    assert!(error.contains("lodash@3.10.1"), "{envelope}");
    assert!(error.contains("lodash@4.17.21"), "{envelope}");
    assert_eq!(project.read_file("package.json"), TWO_LODASH_PATCHES);
}

#[test]
fn patch_remove_dry_run_with_malformed_package_json_reports_the_package_json_error_code() {
    let project = TempProject::empty("{ this is not json");

    let (status, envelope) =
        json_failure(&project, &["patch-remove", "--dry-run", "lodash@4.17.21"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "package_json", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("package.json malformed"),
        "{envelope}"
    );
}

#[test]
fn patch_remove_dry_run_with_a_non_object_patch_registration_reports_the_package_json_error_code() {
    let manifest =
        r#"{"name":"patch-remove-wrong-type","version":"0.0.0","lpm":{"patchedDependencies":[]}}"#;
    let project = TempProject::empty(manifest);

    let (status, envelope) =
        json_failure(&project, &["patch-remove", "--dry-run", "lodash@4.17.21"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "package_json", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("`lpm.patchedDependencies` is not an object"),
        "{envelope}"
    );
    assert_eq!(project.read_file("package.json"), manifest);
}

#[test]
fn patch_remove_without_patch_registrations_reports_not_found() {
    let project = TempProject::empty(
        r#"{"name":"patch-remove-none","version":"0.0.0","lpm":{"patchedDependencies":{}}}"#,
    );

    let (status, envelope) = json_failure(&project, &["patch-remove", "lodash@4.17.21"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
}

#[test]
fn patch_with_an_unparseable_lockfile_reports_the_lockfile_error_code() {
    let project = TempProject::empty(r#"{"name":"patch-bad-lockfile","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);
    project.write_file("lpm.lock", "this is [[ not a lockfile");

    let (status, envelope) = json_failure(&project, &["patch", "lodash@4.17.21"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "lockfile", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("failed to read project lockfile"),
        "{envelope}"
    );
}

#[test]
fn patch_range_selector_without_a_lockfile_reports_not_found() {
    let project = TempProject::empty(r#"{"name":"patch-range-not-found","version":"0.0.0"}"#);

    let (status, envelope) = json_failure(&project, &["patch", "lodash@^4.17.0"]);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
}

#[test]
fn patch_commit_without_edits_reports_the_patch_error_code() {
    let project = TempProject::empty(r#"{"name":"patch-commit-code","version":"0.0.0"}"#);
    seed_store_package(&project, "lodash", "4.17.21", &[("index.js", "x\n")]);
    let staging = extract_staging(&project, "lodash@4.17.21");

    let (status, envelope) = json_failure(&project, &["patch-commit", staging.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&staging);

    assert_eq!(status, Some(1), "{envelope}");
    assert_eq!(envelope["error_code"], "patch", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("no changes detected"),
        "{envelope}"
    );
}

#[path = "patch_contract/mod.rs"]
mod patch_contract;

#[test]
fn patch_commit_and_remove_keep_an_older_lockfiles_version_while_its_peer_edges_are_unflagged() {
    let project = TempProject::empty(r#"{"name":"patch-older-lockfile","version":"0.0.0"}"#);
    seed_store_package(
        &project,
        "lodash",
        "4.17.21",
        &[("index.js", "module.exports = 'orig'\n")],
    );
    write_lockfile(&project, &[("lodash", "4.17.21"), ("react", "18.0.0")]);
    let path = project.path().join("lpm.lock");
    let mut lockfile = lpm_lockfile::Lockfile::read_fast(&path).unwrap();
    let react = lockfile
        .packages
        .iter()
        .find(|package| package.name == "react")
        .and_then(|package| package.instance_id)
        .expect("react is locked with an instance");
    let lodash = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "lodash")
        .expect("lodash is locked");
    lodash.peer_edges = vec![lpm_common::PeerEdge::registry("react", "react", "18.0.0")];
    lodash.peer_targets = std::collections::BTreeMap::from([("react".to_string(), react)]);
    lockfile
        .set_lockfile_version(lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
        .unwrap();
    lockfile.write_all(&path).unwrap();

    let staging = extract_staging(&project, "lodash@4.17.21");
    std::fs::write(
        staging.join("node_modules/lodash/index.js"),
        "module.exports = 'PATCHED'\n",
    )
    .unwrap();
    for args in [
        vec!["--json", "patch-commit", staging.to_str().unwrap()],
        vec!["--json", "patch-remove", "lodash@4.17.21"],
    ] {
        let output = lpm_with_registry(&project, "http://127.0.0.1:1")
            .args(&args)
            .output()
            .expect("spawn lpm");
        assert!(
            output.status.success(),
            "{args:?}: stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            lpm_lockfile::Lockfile::read_fast(&path)
                .unwrap()
                .metadata
                .lockfile_version,
            lpm_lockfile::LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
            "{args:?}: the peer edge from schema 14 was never resolved again"
        );
    }
}
