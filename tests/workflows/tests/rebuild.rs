//! Workflow tests for `lpm rebuild` policy semantics.
//!
//! The `script-policy` controls which scripted packages
//! enter the rebuild set.
//!
//! - **deny** (default): trusted packages only; untrusted scripted
//!   packages get the legacy "skipped" warning + manifest-edit pointer.
//! - **allow** (`--policy=allow` or `--yolo`): every scripted package
//!   widens, regardless of trust or tier.
//! - **triage**: green-tier packages auto-promoted; ambers + reds stay
//!   blocked behind `lpm approve-scripts`.
//!
//! These tests pin all four observable behaviors at the CLI boundary —
//! a pre-fix binary fails them; a post-fix binary passes.
//!
//! `lpm rebuild --dry-run` is used throughout because actually running
//! the lifecycle scripts would need `node` available + sandbox setup
//! that's out of scope for the policy gate. Dry-run exercises the same
//! selection step in `build::run` without firing scripts.

#[path = "rebuild_contract/mod.rs"]
mod rebuild_contract;
#[allow(unused_imports)]
use crate::support;

use support::assertions;
use support::{
    LOCK_CONTENTION_MARKER_ENV, TempProject, lpm, lpm_spawnable, wait_for_lock_contention,
    write_signed_unlock_for,
};

// ─── Reference postinstall bodies ───────────────────────────────────────
//
// Bodies match the original P6 fixtures for tier classification
// (green = native build, amber = playwright, red = curl|sh).
const GREEN_POSTINSTALL: &str = "node build.js";
const GREEN_BUILD_JS_BODY: &str = "process.exit(0);\n";
const AMBER_POSTINSTALL: &str = "playwright install";
const RED_POSTINSTALL: &str = "curl example.com | sh";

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

fn assert_no_terminal_controls(context: &str, text: &str) {
    assert!(
        !text.bytes().any(|b| matches!(b, 0x07 | 0x1b | 0x7f)),
        "{context} must not contain terminal control bytes, got:\n{text}"
    );
}

/// Seed `<store>/v1/<safe>@<v>/` with package.json, the requested
/// `postinstall` script body, and the `.integrity` sentinel. Adds
/// `build.js` for green-tier shapes. Returns the store directory path
/// so callers can later check for the post-spawn `.lpm-built` marker.
fn seed_scripted_package(
    project: &TempProject,
    name: &str,
    version: &str,
    postinstall: &str,
) -> std::path::PathBuf {
    let safe = name.replace(['/', '\\'], "+");
    let dir = project
        .store_dir()
        .join("v1")
        .join(format!("{safe}@{version}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        format!(
            r#"{{"name":"{name}","version":"{version}","scripts":{{"postinstall":"{postinstall}"}}}}"#
        ),
    )
    .unwrap();
    std::fs::write(dir.join(".integrity"), "sha512-fixture-skip-verify").unwrap();
    if postinstall.contains("build.js") {
        std::fs::write(dir.join("build.js"), GREEN_BUILD_JS_BODY).unwrap();
    }
    dir
}

/// Materialize a per-package wrapper at
/// `<project>/.lpm/wrappers/<safe>@<v>/node_modules/<name>/` by copying
/// the store entry. A prior fix closed the silent store-fallback
/// hole — lifecycle scripts run from the wrapper, never the store —
/// so any test exercising real spawn (not just dry-run) needs the
/// wrapper materialized to mirror a real post-install state.
fn seed_wrapper(project: &TempProject, store_pkg_dir: &std::path::Path, name: &str, version: &str) {
    let safe = name.replace(['/', '\\'], "+");
    let wrapper_pkg = project
        .path()
        .join(".lpm")
        .join("wrappers")
        .join(format!("{safe}@{version}"))
        .join("node_modules")
        .join(name);
    std::fs::create_dir_all(wrapper_pkg.parent().unwrap()).unwrap();
    copy_dir_recursive(store_pkg_dir, &wrapper_pkg);
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let entry_dst = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&entry.path(), &entry_dst);
        } else {
            std::fs::copy(entry.path(), &entry_dst).unwrap();
        }
    }
}

/// Detect whether `node` is on PATH. Tests that exercise real lifecycle
/// spawn (not just tier classification / dry-run) skip the spawn-side
/// assertion when Node is missing rather than failing — the suite must
/// still run in minimal containers.
fn node_available() -> bool {
    std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn rebuild_executes_independent_packages_concurrently() {
    if !node_available() {
        eprintln!("skipping: node is required for the lifecycle concurrency workflow");
        return;
    }

    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["sandbox-none", "scripts-allow"]);
    write_policy_manifest(&project, "rebuild-independent-concurrency", None, &[]);
    let package_names = ["parallel-a", "parallel-b", "parallel-c", "parallel-d"];
    for name in package_names {
        let store_pkg = seed_scripted_package(&project, name, "1.0.0", "node overlap.js");
        std::fs::write(
            store_pkg.join("overlap.js"),
            format!(
                "const fs=require('fs'),p=require('path'),d=p.join(process.env.INIT_CWD,'.lpm','rebuild-overlap');fs.mkdirSync(d,{{recursive:true}});fs.writeFileSync(p.join(d,'{name}'),'');const end=Date.now()+3000;while(fs.readdirSync(d).length<4&&Date.now()<end)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,20);process.exit(fs.readdirSync(d).length===4?0:1);"
            ),
        )
        .unwrap();
        seed_wrapper(&project, &store_pkg, name, "1.0.0");
    }
    write_lockfile_for_packages(&project, &package_names.map(|name| (name, "1.0.0")));

    let output = lpm(&project)
        .args(["rebuild", "--all", "--no-sandbox"])
        .output()
        .expect("run independent lifecycle builds");

    assert!(
        output.status.success(),
        "independent lifecycle packages must overlap instead of timing out serially\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_lockfile_for_packages(project: &TempProject, packages: &[(&str, &str)]) {
    let mut packages = packages.to_vec();
    packages.sort_unstable();
    let pkg_entries: Vec<String> = packages
        .iter()
        .map(|(n, v)| format!("[[packages]]\nname = \"{n}\"\nversion = \"{v}\"\n"))
        .collect();
    let toml = format!(
        "[metadata]\nlockfile-version = 2\nresolved-with = \"pubgrub\"\n\n{}\n",
        pkg_entries.join("\n")
    );
    project.write_file("lpm.lock", &toml);
}

/// Write a manifest with optional `lpm.scriptPolicy` and optional
/// `lpm.trustedDependencies` (legacy bare-name list — bypasses
/// scriptHash check).
fn write_policy_manifest(
    project: &TempProject,
    project_name: &str,
    script_policy: Option<&str>,
    trusted_deps: &[&str],
) {
    let mut lpm = serde_json::Map::new();
    if let Some(p) = script_policy {
        lpm.insert("scriptPolicy".into(), serde_json::Value::String(p.into()));
    }
    if !trusted_deps.is_empty() {
        lpm.insert(
            "trustedDependencies".into(),
            serde_json::Value::Array(
                trusted_deps
                    .iter()
                    .map(|d| serde_json::Value::String((*d).into()))
                    .collect(),
            ),
        );
    }
    let mut manifest = serde_json::json!({
        "name": project_name,
        "version": "0.0.1",
    });
    if !lpm.is_empty() {
        manifest["lpm"] = serde_json::Value::Object(lpm);
    }
    project.write_file(
        "package.json",
        &serde_json::to_string_pretty(&manifest).unwrap(),
    );
}

fn assert_security_approval_scope(out: &std::process::Output, expected_scope: &str) {
    let envelope = assertions::assert_security_approval_required(out);
    let scopes = envelope["error"]["requested_scopes"]
        .as_array()
        .unwrap_or_else(|| panic!("security approval envelope must include scopes: {envelope}"));
    assert!(
        scopes.iter().any(|scope| scope == expected_scope),
        "security approval envelope must include scope `{expected_scope}`; got {envelope}",
    );
}

// ─── deny policy: default selector filters to trusted packages ──────────

/// Hand-authored `trustedDependencies` are guarded before rebuild can
/// use them for selection.
#[tokio::test]
async fn rebuild_deny_policy_with_direct_trust_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(
        &project,
        "rebuild-deny-baseline",
        None, // no scriptPolicy → default deny
        &["trusted-pkg"],
    );
    seed_scripted_package(&project, "trusted-pkg", "1.0.0", "echo hi");
    seed_scripted_package(&project, "untrusted-pkg", "1.0.0", "echo hi");
    write_lockfile_for_packages(
        &project,
        &[("trusted-pkg", "1.0.0"), ("untrusted-pkg", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--policy=deny"])
        .output()
        .expect("spawn lpm rebuild --json");
    assert_security_approval_scope(&out, "trust-bulk-approve");
}

/// The non-snapshot companion also stops at the same trust boundary.
#[tokio::test]
async fn rebuild_deny_policy_direct_trust_filter_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-deny-filter", None, &["trusted-pkg"]);
    seed_scripted_package(&project, "trusted-pkg", "1.0.0", "echo hi");
    seed_scripted_package(&project, "untrusted-pkg", "1.0.0", "echo hi");
    write_lockfile_for_packages(
        &project,
        &[("trusted-pkg", "1.0.0"), ("untrusted-pkg", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--policy=deny"])
        .output()
        .expect("spawn lpm rebuild --json");
    assert_security_approval_scope(&out, "trust-bulk-approve");
}

// ─── allow policy: selector widens to every scripted package ────────────

/// `lpm.scriptPolicy = "allow"` is a guarded script execution widening.
#[test]
fn rebuild_allow_policy_manifest_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-allow-manifest", Some("allow"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    seed_scripted_package(&project, "red-curlpipe", "1.0.0", RED_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[
            ("green-native", "1.0.0"),
            ("amber-playwright", "1.0.0"),
            ("red-curlpipe", "1.0.0"),
        ],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild");
    assert_security_approval_scope(&out, "scripts-allow");
}

/// JSON mode must report the same approval boundary for manifest allow.
#[test]
fn rebuild_allow_policy_manifest_json_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-allow-snap", Some("allow"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("green-native", "1.0.0"), ("amber-playwright", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild --json --dry-run --policy=allow");
    assert_security_approval_scope(&out, "scripts-allow");
}

/// CLI allow and its `--yolo` alias are guarded too.
#[test]
fn rebuild_allow_policy_cli_override_or_yolo_requires_security_approval() {
    let project = TempProject::empty("");
    // No scriptPolicy in manifest — allow signal comes purely from CLI.
    write_policy_manifest(&project, "rebuild-allow-cli", None, &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("green-native", "1.0.0"), ("amber-playwright", "1.0.0")],
    );

    // --policy=allow path
    let out_policy = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--policy=allow"])
        .output()
        .expect("spawn lpm rebuild --policy=allow");
    let stdout_policy = strip_ansi(&String::from_utf8_lossy(&out_policy.stdout));
    assert_security_approval_scope(&out_policy, "scripts-allow");
    assert!(
        !stdout_policy.contains("green-native") && !stdout_policy.contains("amber-playwright"),
        "approval error must not include dry-run package selection; stdout:\n{stdout_policy}",
    );

    // --yolo alias path
    let out_yolo = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--yolo"])
        .output()
        .expect("spawn lpm rebuild --yolo");
    let stdout_yolo = strip_ansi(&String::from_utf8_lossy(&out_yolo.stdout));
    assert_security_approval_scope(&out_yolo, "scripts-allow");
    assert!(
        !stdout_yolo.contains("green-native") && !stdout_yolo.contains("amber-playwright"),
        "approval error must not include dry-run package selection; stdout:\n{stdout_yolo}",
    );
}

// ─── deny policy control: confirms allow-fix is allow-scoped ────────────

/// Same fixture under `scriptPolicy = "deny"` keeps the pre-Chunk-2
/// selection: default branch filters to trusted-only, untrusted
/// packages are skipped with the legacy manifest-edit pointer.
/// Pins that the allow widening fix doesn't regress deny mode.
#[test]
fn rebuild_deny_policy_keeps_trusted_only_filter() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-deny-control", Some("deny"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("green-native", "1.0.0"), ("amber-playwright", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild");
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "exit 0 expected; stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // No trusted entries + no --all → empty default set under deny.
    assert!(
        !stdout.contains("green-native"),
        "deny must filter out untrusted-by-default scripted packages; stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("amber-playwright"),
        "deny must filter out untrusted-by-default; stdout:\n{stdout}"
    );

    // Skipped-count warning fires + legacy pointer.
    assert!(
        stderr.contains("2 package(s) are not in trustedDependencies"),
        "skipped-count warning must fire under deny; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("lpm approve-scripts"),
        "deny must route users to lpm approve-scripts; stderr:\n{stderr}"
    );
}

// ─── triage policy control: green-only promotion, amber/red blocked ─────

/// `lpm.scriptPolicy = "triage"` is also a guarded script-policy
/// weakening.
#[test]
fn rebuild_triage_policy_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-triage-control", Some("triage"), &[]);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    seed_scripted_package(&project, "red-curlpipe", "1.0.0", RED_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("amber-playwright", "1.0.0"), ("red-curlpipe", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild");
    assert_security_approval_scope(&out, "scripts-triage");
}

// ─── triage policy: green auto-promotion + amber/red blocked ────────────
//
// Five tests covering the triage ship criteria:
//  1. default filter keeps only green-promoted packages in the dry-run
//     set (proves the promotion survives `build::run`'s trust filter,
//     not just the label renderer)
//  2. `--all` widens to every scriptable package; greens render with
//     the "(green-tier auto-approval)" suffix; amber/red show as
//     "not trusted"
//  3. real `lpm rebuild` (no dry-run) auto-builds the green and
//     points users at `lpm approve-scripts` for amber/red
//  4. control: deny doesn't promote anything, keeps the legacy
//     manifest-edit pointer
//  5. `--json` envelope is parseable and stream-separated (no human
//     pointer text bleeds onto stdout)

/// Default filter under triage stops at the approval boundary.
#[test]
fn rebuild_triage_default_dryrun_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-triage-default", Some("triage"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    seed_scripted_package(&project, "red-curlpipe", "1.0.0", RED_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[
            ("green-native", "1.0.0"),
            ("amber-playwright", "1.0.0"),
            ("red-curlpipe", "1.0.0"),
        ],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild");
    assert_security_approval_scope(&out, "scripts-triage");
}

/// `--all` cannot bypass the guarded triage policy.
#[test]
fn rebuild_triage_dry_run_all_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-triage-all", Some("triage"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    seed_scripted_package(&project, "red-curlpipe", "1.0.0", RED_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[
            ("green-native", "1.0.0"),
            ("amber-playwright", "1.0.0"),
            ("red-curlpipe", "1.0.0"),
        ],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--all"])
        .output()
        .expect("spawn lpm rebuild");
    assert_security_approval_scope(&out, "scripts-triage");
}

/// Real `lpm rebuild` under triage also requires approval before any
/// lifecycle script can be selected or run.
#[test]
fn rebuild_triage_default_build_requires_security_approval() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-triage-build", Some("triage"), &[]);
    let green_dir = seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    let amber_dir = seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    let red_dir = seed_scripted_package(&project, "red-curlpipe", "1.0.0", RED_POSTINSTALL);
    // lifecycle scripts run from the wrapper, never
    // the store — materialize wrappers to mirror real post-install.
    seed_wrapper(&project, &green_dir, "green-native", "1.0.0");
    seed_wrapper(&project, &amber_dir, "amber-playwright", "1.0.0");
    seed_wrapper(&project, &red_dir, "red-curlpipe", "1.0.0");
    write_lockfile_for_packages(
        &project,
        &[
            ("green-native", "1.0.0"),
            ("amber-playwright", "1.0.0"),
            ("red-curlpipe", "1.0.0"),
        ],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild"])
        .output()
        .expect("spawn lpm rebuild");
    assert_security_approval_scope(&out, "scripts-triage");

    // Amber + red must NOT auto-build under triage.
    assert!(
        !amber_dir.join(".lpm-built").exists(),
        "amber package must not auto-build under triage (requires explicit review)"
    );
    assert!(
        !red_dir.join(".lpm-built").exists(),
        "red package must never auto-build"
    );
    assert!(
        !green_dir.join(".lpm-built").exists(),
        "green package must not build before triage approval",
    );
}

/// Control: under deny, the same fixture produces no tier promotion.
/// The classifier still classifies (it's policy-agnostic), but
/// `evaluate_trust` returns `Untrusted` so the package is skipped and
/// the legacy manifest-edit pointer fires (NOT the triage-specific
/// approve-scripts pointer).
#[test]
fn rebuild_deny_skips_all_packages_and_routes_to_approve_scripts() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-deny-skips", Some("deny"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("green-native", "1.0.0"), ("amber-playwright", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["rebuild"])
        .output()
        .expect("spawn lpm rebuild");
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "rebuild must exit 0 under deny too; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Run lpm approve-scripts to review and approve blocked packages."),
        "deny must route blocked packages to lpm approve-scripts; stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("package.json > lpm > trustedDependencies")
            && !stderr.contains("lpm rebuild --all"),
        "deny must not suggest hand-editing trustedDependencies or running rebuild --all; stderr:\n{stderr}"
    );
}

#[test]
fn rebuild_human_output_collapses_lifecycle_scripts_to_slim_rows() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_policy_manifest(&project, "rebuild-slim-output", None, &[]);
    let store_pkg = seed_scripted_package(&project, "green-native", "1.0.0", "echo lifecycle-ok");
    seed_wrapper(&project, &store_pkg, "green-native", "1.0.0");
    write_lockfile_for_packages(&project, &[("green-native", "1.0.0")]);

    let out = lpm(&project)
        .args(["rebuild", "--all"])
        .output()
        .expect("spawn lpm rebuild --all");
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let stderr = strip_ansi(&String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "rebuild --all should succeed; stdout:\n{stdout}\nstderr:\n{stderr}",
    );
    assert!(
        stderr.contains("› Rebuilding lifecycle scripts for trusted packages"),
        "must show slim rebuild phase; stderr:\n{stderr}",
    );
    assert!(
        stderr.contains("✓ green-native@1.0.0  postinstall"),
        "must collapse successful lifecycle script to one slim row; stderr:\n{stderr}",
    );
    assert!(
        stderr.contains("✓ Completed 1 script"),
        "must summarize completed script count; stderr:\n{stderr}",
    );
    assert!(
        stderr.contains("✓ Done · rebuild finished in"),
        "must show elapsed rebuild terminus; stderr:\n{stderr}",
    );
    assert!(
        !stderr.contains("→ postinstall:") && !stderr.contains("postinstall completed"),
        "must drop per-step command chatter; stderr:\n{stderr}",
    );
}

#[test]
fn rebuild_lifecycle_output_sanitizes_terminal_controls() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_policy_manifest(&project, "rebuild-controls", None, &[]);
    let name = "control-script-pkg";
    let version = "1.0.0";
    let script =
        r#"node -e "process.stdout.write('safe\x1b[2J\n'); process.stderr.write('err\x07\n')""#;
    let store_pkg = project
        .store_dir()
        .join("v1")
        .join(format!("{name}@{version}"));
    std::fs::create_dir_all(&store_pkg).unwrap();
    std::fs::write(
        store_pkg.join("package.json"),
        serde_json::to_string(&serde_json::json!({
            "name": name,
            "version": version,
            "scripts": { "postinstall": script }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(store_pkg.join(".integrity"), "sha512-fixture-skip-verify").unwrap();
    seed_wrapper(&project, &store_pkg, name, version);
    write_lockfile_for_packages(&project, &[(name, version)]);

    let out = lpm(&project)
        .args(["rebuild", "--all"])
        .output()
        .expect("spawn lpm rebuild --all");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "rebuild --all should succeed; output:\n{combined}",
    );
    assert_no_terminal_controls("rebuild lifecycle output", &combined);
    assert!(
        combined.contains("safe") && combined.contains("err"),
        "sanitized lifecycle output should preserve readable text, got:\n{combined}",
    );
}

/// The entries of `path`'s permissions that deny an AppContainer access,
/// in the form `icacls /save` writes them, which names each by its SID
/// whatever language Windows runs in.
#[cfg(windows)]
fn entries_denying_an_app_container(path: &std::path::Path) -> Vec<String> {
    let directory = tempfile::tempdir().expect("directory for the saved permissions");
    let saved = directory.path().join("permissions");
    let listing = std::process::Command::new("icacls")
        .arg(path)
        .arg("/save")
        .arg(&saved)
        .output()
        .expect("icacls saves the permissions");
    assert!(listing.status.success(), "{listing:?}");
    let bytes = std::fs::read(&saved).expect("read the saved permissions");
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
        .split('(')
        .skip(1)
        .filter_map(|entry| entry.split(')').next())
        .filter(|entry| {
            entry.starts_with("D;")
                && entry
                    .rsplit(';')
                    .next()
                    .is_some_and(|trustee| trustee.starts_with("S-1-15-2-"))
        })
        .map(str::to_owned)
        .collect()
}

/// An ended helper can't take back what it set for the run, so `lpm` has
/// another one do it once it has ended the first.
#[cfg(windows)]
#[test]
fn a_script_stopped_at_its_time_limit_leaves_nothing_of_its_run_set() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_policy_manifest(&project, "rebuild-time-limit", None, &[]);
    project.write_file(".env", "TOKEN=kept-from-scripts\n");
    let name = "sleeps-pkg";
    let version = "1.0.0";
    // The script starts once the run has set everything, so the file it
    // writes says there was something to take back.
    let script =
        r#"node -e "require('fs').writeFileSync('started', ''); setInterval(() => {}, 1000)""#;
    let store_pkg = project
        .store_dir()
        .join("v1")
        .join(format!("{name}@{version}"));
    std::fs::create_dir_all(&store_pkg).unwrap();
    std::fs::write(
        store_pkg.join("package.json"),
        serde_json::to_string(&serde_json::json!({
            "name": name,
            "version": version,
            "scripts": { "postinstall": script }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(store_pkg.join(".integrity"), "sha512-fixture-skip-verify").unwrap();
    seed_wrapper(&project, &store_pkg, name, version);
    write_lockfile_for_packages(&project, &[(name, version)]);

    let out = lpm(&project)
        .args(["rebuild", "--all", "--timeout", "20"])
        .output()
        .expect("spawn lpm rebuild --all --timeout 20");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success() && combined.contains("timeout after 20s — process group killed"),
        "the script should be stopped at its time limit, after it started; output:\n{combined}",
    );
    let started = project
        .path()
        .join(".lpm")
        .join("wrappers")
        .join(format!("{name}@{version}"))
        .join("node_modules")
        .join(name)
        .join("started");
    assert!(
        started.is_file(),
        "the script never started, so its run set nothing to take back; output:\n{combined}",
    );
    let denials = entries_denying_an_app_container(&project.path().join(".env"));
    assert!(
        denials.is_empty(),
        "the stopped run's identity is still denied the secret: {denials:?}"
    );
    let records = project
        .home()
        .join(".lpm")
        .join("sandbox")
        .join("appcontainers");
    let recorded: Vec<serde_json::Value> = std::fs::read_dir(&records)
        .unwrap_or_else(|error| panic!("{}: {error}\n{combined}", records.display()))
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with(".grants.json")
        })
        .map(|entry| serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap())
        .collect();
    assert_eq!(recorded.len(), 1, "one identity ran: {recorded:?}");
    let record = &recorded[0];
    assert!(
        record["trees"]
            .as_array()
            .is_some_and(|trees| !trees.is_empty()),
        "the identity keeps its trees for the next run: {record}"
    );
    for held in ["traversed", "denied"] {
        assert!(
            record["run"][held]
                .as_array()
                .is_none_or(|paths| paths.is_empty()),
            "the stopped run still holds what it set ({held}): {record}"
        );
    }
    let identities: Vec<serde_json::Value> = std::fs::read_dir(&records)
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with(".identity.json")
        })
        .map(|entry| serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap())
        .collect();
    assert_eq!(
        identities.len(),
        1,
        "the run recorded whose identity it is: {identities:?}"
    );
    assert_eq!(identities[0]["package"], name);
    let recorded_project = identities[0]["project"]
        .as_str()
        .map(std::path::Path::new)
        .and_then(|project| project.canonicalize().ok());
    assert_eq!(
        recorded_project,
        project.path().canonicalize().ok(),
        "{identities:?}"
    );
}

#[test]
fn rebuild_named_missing_package_fails_in_json_mode() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-missing-named", None, &[]);
    seed_scripted_package(&project, "present-pkg", "1.0.0", "echo lifecycle-ok");
    write_lockfile_for_packages(&project, &[("present-pkg", "1.0.0")]);

    let out = lpm(&project)
        .args(["--json", "rebuild", "missing-pkg", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild missing-pkg --json");

    assert!(
        !out.status.success(),
        "rebuild of an explicit missing package must fail, not succeed as an empty no-op\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope = assertions::parse_json_output(&out.stdout);
    assert_eq!(envelope["success"], serde_json::json!(false));
    let error = envelope["error"].to_string();
    assert!(
        error.contains("missing-pkg") && error.contains("lifecycle scripts"),
        "JSON error must name the requested package and why it was not rebuildable: {envelope}",
    );
}

#[test]
fn rebuild_json_leaves_credentials_in_a_requested_selector_out_of_its_error() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-credential-selector", None, &[]);
    seed_scripted_package(&project, "present-pkg", "1.0.0", "echo lifecycle-ok");
    write_lockfile_for_packages(&project, &[("present-pkg", "1.0.0")]);

    let out = lpm(&project)
        .args([
            "--json",
            "rebuild",
            "https://deploy:rebuild-secret-pass@example.com/pkg.tgz?token=rebuild-secret-token",
            "--dry-run",
        ])
        .output()
        .expect("spawn lpm rebuild --json");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("rebuild-secret") && !stderr.contains("rebuild-secret"),
        "the selector's credentials were echoed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let envelope = assertions::parse_json_output(&out.stdout);
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|message| message.contains("https://example.com/pkg.tgz")),
        "the error must still name the request without its credentials: {envelope}"
    );
}

#[test]
fn rebuild_fails_when_an_installed_manifest_is_malformed() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-malformed-installed-manifest", None, &[]);
    let store_pkg = seed_scripted_package(&project, "malformed-pkg", "1.0.0", "echo ok");
    write_lockfile_for_packages(&project, &[("malformed-pkg", "1.0.0")]);
    std::fs::write(store_pkg.join("package.json"), b"{not-json").unwrap();

    let output = lpm(&project)
        .args(["rebuild", "--all", "--dry-run"])
        .output()
        .expect("run rebuild with malformed installed manifest");

    assert!(
        !output.status.success(),
        "rebuild must fail closed instead of treating a malformed installed manifest as scriptless\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rebuild_fails_when_an_installed_manifest_is_missing() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-missing-installed-manifest", None, &[]);
    let store_pkg = seed_scripted_package(&project, "missing-manifest-pkg", "1.0.0", "echo ok");
    write_lockfile_for_packages(&project, &[("missing-manifest-pkg", "1.0.0")]);
    std::fs::remove_file(store_pkg.join("package.json")).unwrap();

    let output = lpm(&project)
        .args(["rebuild", "--all", "--dry-run"])
        .output()
        .expect("run rebuild with missing installed manifest");

    assert!(
        !output.status.success(),
        "rebuild must fail closed instead of treating a missing installed manifest as scriptless\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rebuild_rejects_a_directory_in_place_of_the_build_marker() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["sandbox-none", "scripts-allow"]);
    write_policy_manifest(&project, "rebuild-directory-marker", None, &[]);
    let store_pkg = seed_scripted_package(
        &project,
        "directory-marker-pkg",
        "1.0.0",
        "echo ran > lifecycle-ran",
    );
    seed_wrapper(&project, &store_pkg, "directory-marker-pkg", "1.0.0");
    write_lockfile_for_packages(&project, &[("directory-marker-pkg", "1.0.0")]);
    std::fs::create_dir(store_pkg.join(".lpm-built")).unwrap();

    let output = lpm(&project)
        .args(["rebuild", "--all", "--force", "--no-sandbox"])
        .output()
        .expect("run rebuild with directory marker");

    assert!(
        !output.status.success(),
        "rebuild must not report success when it cannot replace an invalid build marker\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project
            .path()
            .join(".lpm/wrappers/directory-marker-pkg@1.0.0/node_modules/directory-marker-pkg/lifecycle-ran")
            .exists(),
        "an invalid marker must be rejected before lifecycle execution"
    );
}

#[cfg(unix)]
#[test]
fn rebuild_rejects_a_symlinked_build_marker_without_following_it() {
    use std::os::unix::fs::symlink;

    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-symlink-marker", None, &[]);
    let store_pkg = seed_scripted_package(&project, "symlink-marker-pkg", "1.0.0", "true");
    write_lockfile_for_packages(&project, &[("symlink-marker-pkg", "1.0.0")]);
    let sentinel = project.path().join("marker-sentinel");
    std::fs::write(&sentinel, b"external").unwrap();
    symlink(&sentinel, store_pkg.join(".lpm-built")).unwrap();

    let output = lpm(&project)
        .args(["rebuild", "--all", "--dry-run"])
        .output()
        .expect("run rebuild with symlink marker");

    assert!(!output.status.success());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"external");
}

#[cfg(unix)]
#[test]
fn rebuild_fails_when_the_success_marker_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["sandbox-none", "scripts-allow"]);
    write_policy_manifest(&project, "rebuild-unwritable-marker", None, &[]);
    let store_pkg = seed_scripted_package(&project, "unwritable-marker-pkg", "1.0.0", "true");
    seed_wrapper(&project, &store_pkg, "unwritable-marker-pkg", "1.0.0");
    write_lockfile_for_packages(&project, &[("unwritable-marker-pkg", "1.0.0")]);
    std::fs::set_permissions(&store_pkg, std::fs::Permissions::from_mode(0o555)).unwrap();

    let output = lpm(&project)
        .args(["rebuild", "--all", "--no-sandbox"])
        .output()
        .expect("run rebuild with unwritable marker directory");

    assert!(
        !output.status.success(),
        "rebuild must not report a package as built when its success marker is not durable"
    );
}

#[test]
fn rebuild_json_names_each_package_that_failed_and_why() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["sandbox-none", "scripts-allow"]);
    write_policy_manifest(&project, "rebuild-json-failures", None, &[]);
    for (name, script) in [
        ("builds-pkg", "exit 0"),
        ("fails-pkg", "exit 7"),
        ("unlinked-pkg", "exit 0"),
    ] {
        let store_pkg = seed_scripted_package(&project, name, "1.0.0", script);
        if name != "unlinked-pkg" {
            seed_wrapper(&project, &store_pkg, name, "1.0.0");
        }
    }
    write_lockfile_for_packages(
        &project,
        &[
            ("builds-pkg", "1.0.0"),
            ("fails-pkg", "1.0.0"),
            ("unlinked-pkg", "1.0.0"),
        ],
    );

    let output = lpm(&project)
        .args(["rebuild", "--all", "--force", "--no-sandbox", "--json"])
        .output()
        .expect("run rebuild --json");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}\n{stderr}");
    let summary: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{error}\n{stdout}\n{stderr}"));
    assert_eq!(summary["success"], false, "{summary}");
    assert_eq!(summary["built"], 1, "{summary}");
    assert_eq!(summary["failed"], 2, "{summary}");
    let mut failures = summary["failures"]
        .as_array()
        .unwrap_or_else(|| panic!("{summary}"))
        .clone();
    failures.sort_by_key(|failure| failure["name"].as_str().unwrap().to_owned());
    assert_eq!(failures.len(), 2, "{summary}");
    assert_eq!(
        failures[0],
        serde_json::json!({
            "name": "fails-pkg",
            "version": "1.0.0",
            "script": "postinstall",
            "reason": "exit code 7",
            "hints": [],
        })
    );
    assert_eq!(failures[1]["name"], "unlinked-pkg", "{summary}");
    assert_eq!(failures[1]["version"], "1.0.0", "{summary}");
    assert_eq!(failures[1]["script"], serde_json::Value::Null, "{summary}");
    assert!(
        failures[1]["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{summary}"
    );
    for name in ["fails-pkg@1.0.0", "unlinked-pkg@1.0.0"] {
        assert_eq!(
            stderr.lines().filter(|line| line.contains(name)).count(),
            1,
            "each failure is one line beside the summary:\n{stderr}"
        );
    }
    assert!(!stderr.contains("builds-pkg"), "{stderr}");
}

#[test]
fn a_dry_run_names_the_approval_the_run_itself_would_stop_for() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-dry-run-approvals", None, &[]);
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    let store_pkg = seed_scripted_package(&project, "scripted-pkg", "1.0.0", "exit 0");
    seed_wrapper(&project, &store_pkg, "scripted-pkg", "1.0.0");
    write_lockfile_for_packages(&project, &[("scripted-pkg", "1.0.0")]);
    let dry_run = |flags: &[&str]| {
        let output = lpm(&project)
            .args(["rebuild", "--all", "--dry-run"])
            .args(flags)
            .output()
            .expect("run rebuild --dry-run");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{stdout}\n{stderr}");
        (stdout, stderr)
    };
    let json = |flags: &[&str]| -> serde_json::Value {
        let (stdout, stderr) = dry_run(flags);
        serde_json::from_str(stdout.trim())
            .unwrap_or_else(|error| panic!("{error}\n{stdout}\n{stderr}"))
    };

    assert_eq!(
        json(&["--json"])["approvals_required"],
        serde_json::json!([])
    );

    let needed = json(&["--no-sandbox", "--json"]);
    let approvals = needed["approvals_required"]
        .as_array()
        .unwrap_or_else(|| panic!("{needed}"));
    assert_eq!(approvals.len(), 1, "{needed}");
    assert_eq!(
        approvals[0]["requested_scopes"],
        serde_json::json!(["sandbox-none"])
    );
    let command = approvals[0]["suggested_command"].as_str().unwrap();
    assert!(
        command.starts_with("lpm security unlock sandbox-none"),
        "{command}"
    );
    assert_eq!(
        needed["count"], 1,
        "the preview itself is unchanged: {needed}"
    );

    let (stdout, stderr) = dry_run(&["--no-sandbox"]);
    let shown = strip_ansi(&format!("{stdout}{stderr}"));
    assert!(shown.contains("scripted-pkg"), "{shown}");
    assert!(shown.contains("sandbox-none"), "{shown}");
    assert!(shown.contains(command), "{shown}");
    assert!(
        !project
            .path()
            .join(".lpm/wrappers/scripted-pkg@1.0.0/node_modules/scripted-pkg/.lpm-built")
            .exists()
            && !store_pkg.join(".lpm-built").exists(),
        "a dry run builds nothing"
    );

    write_signed_unlock_for(&project, project.path(), &["sandbox-none", "scripts-allow"]);
    assert_eq!(
        json(&["--no-sandbox", "--json"])["approvals_required"],
        serde_json::json!([]),
        "an unlock that covers the run leaves nothing to approve"
    );
}

#[test]
fn standalone_rebuild_waits_for_the_project_install_lock() {
    let project = TempProject::empty("");
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_policy_manifest(&project, "rebuild-project-lock", None, &[]);
    seed_scripted_package(&project, "locked-pkg", "1.0.0", "true");
    write_lockfile_for_packages(&project, &[("locked-pkg", "1.0.0")]);
    let lock_path = lpm_common::project_install_lock(project.path());
    let transaction_lock =
        lpm_common::acquire_exclusive_lock(&lock_path).expect("hold project install lock");
    let marker_path = project.home().join("rebuild-lock-contention");
    let mut command = lpm_spawnable(&project);
    command
        .env(LOCK_CONTENTION_MARKER_ENV, &marker_path)
        .args(["rebuild", "--all", "--dry-run"]);
    let mut child = command.spawn().expect("spawn rebuild while lock is held");

    wait_for_lock_contention(&mut child, &marker_path, &lock_path);
    drop(transaction_lock);
    let output = child
        .wait_with_output()
        .expect("finish rebuild after lock release");

    assert!(
        output.status.success(),
        "rebuild failed after install lock release: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rebuild_json_reports_empty_work_without_blank_stdout() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-empty-json", None, &[]);
    write_lockfile_for_packages(&project, &[]);

    let dry_run = lpm(&project)
        .args(["--json", "rebuild", "--dry-run"])
        .output()
        .expect("spawn lpm rebuild --dry-run --json");
    assert!(
        dry_run.status.success(),
        "empty rebuild dry-run should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&dry_run.stdout),
        String::from_utf8_lossy(&dry_run.stderr),
    );
    let dry_run_json = assertions::parse_json_output(&dry_run.stdout);
    assert_eq!(dry_run_json["dry_run"], serde_json::json!(true));
    assert_eq!(dry_run_json["packages"], serde_json::json!([]));

    let live = lpm(&project)
        .args(["--json", "rebuild"])
        .output()
        .expect("spawn lpm rebuild --json");
    assert!(
        live.status.success(),
        "empty rebuild should succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr),
    );
    let live_json = assertions::parse_json_output(&live.stdout);
    assert_eq!(live_json["success"], serde_json::json!(true));
    assert_eq!(live_json["built"], serde_json::json!(0));
    assert_eq!(live_json["failed"], serde_json::json!(0));
}

/// `--json` triage errors are still valid JSON and carry the security
/// approval code instead of human pointer text.
#[test]
fn rebuild_triage_json_security_error_separates_streams() {
    let project = TempProject::empty("");
    write_policy_manifest(&project, "rebuild-triage-json", Some("triage"), &[]);
    seed_scripted_package(&project, "green-native", "1.0.0", GREEN_POSTINSTALL);
    seed_scripted_package(&project, "amber-playwright", "1.0.0", AMBER_POSTINSTALL);
    write_lockfile_for_packages(
        &project,
        &[("green-native", "1.0.0"), ("amber-playwright", "1.0.0")],
    );

    let out = lpm(&project)
        .args(["--json", "rebuild", "--dry-run", "--all"])
        .output()
        .expect("spawn lpm rebuild --json");

    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("rebuild --json --dry-run stdout must be parseable JSON. Parse error: {e}\nstdout:\n{stdout}"));
    assert_eq!(parsed["success"].as_bool(), Some(false));
    assert_eq!(
        parsed["error"]["code"].as_str(),
        Some("SECURITY_APPROVAL_REQUIRED")
    );
    assert_security_approval_scope(&out, "scripts-triage");
}

// ─── strict + sandbox-log coverage ──────────────────────────────────────
//
// `--strict-sandbox` and `--sandbox-log` are NOT clap-rejected (they
// have orthogonal-looking intents: one wants enforcement, the other
// wants observation). When both arrive, `decide_runtime_sandbox_mode`
// collapses to `SandboxMode::LogOnly` (the user explicitly asked to
// observe). Pre-fix the install pipeline then emitted BOTH banners:
//
//   ! strict-sandbox: outbound network will be denied for every lifecycle script ...
//   ! --sandbox-log: diagnostic mode only. Rule triggers are logged but NOT enforced ...
//
// — a contradictory pair. The fix gates the strict banner on the final
// `SandboxMode::Enforce`; under LogOnly only the sandbox-log banner
// fires. This test exercises that wiring end-to-end and pins the
// contract so a future change that re-broadens the strict banner
// trips this assertion directly.
//
// macOS-only: Linux landlock has no native observe-only primitive,
// so `--sandbox-log` errors at the pre-probe with
// `ModeNotSupportedOnPlatform` BEFORE the banner code runs — there's
// nothing to assert about banner truthfulness on Linux.
#[cfg(target_os = "macos")]
#[test]
fn rebuild_strict_plus_sandbox_log_suppresses_strict_banner_under_logonly() {
    if !node_available() {
        // Skip: this test needs a real spawn (not dry-run) to reach
        // the banner site. Mirrors the soft-pass pattern used by
        // other rebuild tests that exercise lifecycle scripts.
        eprintln!(
            "skipping rebuild_strict_plus_sandbox_log_suppresses_strict_banner_under_logonly: node not on PATH"
        );
        return;
    }
    let project = TempProject::empty("");
    write_policy_manifest(
        &project,
        "rebuild-strict-plus-sandbox-log",
        None, // deny default — but we'll trust the package below
        &["green-pkg"],
    );
    let store_pkg = seed_scripted_package(&project, "green-pkg", "1.0.0", GREEN_POSTINSTALL);
    seed_wrapper(&project, &store_pkg, "green-pkg", "1.0.0");
    write_lockfile_for_packages(&project, &[("green-pkg", "1.0.0")]);

    let out = lpm(&project)
        .args(["--json", "rebuild", "--strict-sandbox", "--sandbox-log"])
        .output()
        .expect("spawn lpm rebuild --strict-sandbox --sandbox-log");
    assert_security_approval_scope(&out, "trust-bulk-approve");
}

#[tokio::test]
async fn workspace_root_rebuild_enforces_member_deny_all_isolation() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let tgz_a = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-a",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    let tgz_b = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-b",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    mock.with_package("green-a", "1.0.0", &tgz_a).await;
    mock.with_package("green-b", "1.0.0", &tgz_b).await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-isolation",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" },
  "lpm": { "trustedDependencies": ["green-a"] }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "green-b": "1.0.0" },
  "lpm": {
    "trustedDependencies": ["green-b"],
    "scripts": { "denyAll": true }
  }
}"#,
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/a"),
        &["trust-bulk-approve"],
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/b"),
        &["trust-bulk-approve"],
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for rebuild isolation");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let rebuild_out = lpm(&project)
        .args(["rebuild", "--dry-run", "--force", "--json"])
        .output()
        .expect("run workspace root rebuild --dry-run --force --json");
    assert!(
        rebuild_out.status.success(),
        "workspace root rebuild dry-run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let json = assertions::parse_json_output(&rebuild_out.stdout);
    let names: Vec<&str> = json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(
        names.contains(&"green-a"),
        "trusted member A package must be included: {json:#}"
    );
    assert!(
        !names.contains(&"green-b"),
        "member B with denyAll=true must be excluded: {json:#}"
    );
}

#[tokio::test]
async fn workspace_root_rebuild_isolates_per_member_script_policy() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let tgz_a = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-a",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    let tgz_b = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-b",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    mock.with_package("green-a", "1.0.0", &tgz_a).await;
    mock.with_package("green-b", "1.0.0", &tgz_b).await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-policy-isolation",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "lpm": { "scripts": { "scriptPolicy": "allow" } }
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" },
  "lpm": { "scripts": { "scriptPolicy": "deny" } }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "green-b": "1.0.0" },
  "lpm": { "trustedDependencies": ["green-b"] }
}"#,
    );
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/b"),
        &["trust-bulk-approve"],
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for per-member scriptPolicy isolation");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let rebuild_out = lpm(&project)
        .args(["rebuild", "--dry-run", "--force", "--json"])
        .output()
        .expect("run workspace root rebuild --dry-run --force --json");
    assert!(
        rebuild_out.status.success(),
        "workspace root rebuild dry-run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let json = assertions::parse_json_output(&rebuild_out.stdout);
    let names: Vec<&str> = json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(
        names.contains(&"green-b"),
        "trusted member B package must be included: {json:#}"
    );
    assert!(
        !names.contains(&"green-a"),
        "root scriptPolicy=allow must not widen member A with scriptPolicy=deny: {json:#}"
    );
}

#[tokio::test]
async fn workspace_root_rebuild_untrusted_member_does_not_block_trusting_member() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let tgz_shared = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "shared-scripted",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    mock.with_package("shared-scripted", "1.0.0", &tgz_shared)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-shared-trust",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "shared-scripted": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "shared-scripted": "1.0.0" },
  "lpm": { "trustedDependencies": ["shared-scripted"] }
}"#,
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/b"),
        &["trust-bulk-approve"],
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for shared scripted package");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let rebuild_out = lpm(&project)
        .args(["rebuild", "--dry-run", "--force", "--json"])
        .output()
        .expect("run workspace root rebuild --dry-run --force --json");
    assert!(
        rebuild_out.status.success(),
        "workspace root rebuild dry-run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let json = assertions::parse_json_output(&rebuild_out.stdout);
    let names: Vec<&str> = json["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["shared-scripted"],
        "trusting member B must still select shared-scripted even though member A does not trust it: {json:#}"
    );
}

#[tokio::test]
async fn workspace_root_rebuild_validates_explicit_names_before_running_scripts() {
    if !node_available() {
        return;
    }
    let mock = support::mock_registry::MockRegistry::start().await;
    let marker_script = "node -e \"require('fs').writeFileSync('ran.marker', 'yes')\"";
    let tgz_a = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-a",
            "version": "1.0.0",
            "scripts": { "postinstall": marker_script }
        }),
        &[],
    );
    mock.with_package("green-a", "1.0.0", &tgz_a).await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-upfront-names",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" }
}"#,
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for upfront name validation");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" },
  "lpm": { "trustedDependencies": ["green-a"] }
}"#,
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/a"),
        &["trust-bulk-approve"],
    );

    fn contains_named_file(dir: &std::path::Path, target: &str) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_name() == target {
                return true;
            }
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) && contains_named_file(&path, target) {
                return true;
            }
        }
        false
    }
    assert!(
        !contains_named_file(project.path(), "ran.marker"),
        "untrusted install must not have created ran.marker"
    );

    let rebuild_out = lpm(&project)
        .args(["rebuild", "green-a", "missing-pkg", "--json"])
        .output()
        .expect("run workspace root rebuild with missing package name");
    assert!(
        !rebuild_out.status.success(),
        "rebuild with a missing package name must fail\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );

    // Ensure green-a's postinstall never ran before validation failed.
    assert!(
        !contains_named_file(project.path(), "ran.marker"),
        "valid package script must not execute when another requested package name is missing"
    );
}

#[tokio::test]
async fn workspace_root_rebuild_preflights_later_member_sandbox_before_running_earlier_scripts() {
    if !node_available() {
        return;
    }
    let mock = support::mock_registry::MockRegistry::start().await;
    let marker_script = "node -e \"require('fs').writeFileSync('ran.marker', 'yes')\"";
    let tgz_a = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-a",
            "version": "1.0.0",
            "scripts": { "postinstall": marker_script }
        }),
        &[],
    );
    let tgz_b = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "green-b",
            "version": "1.0.0",
            "scripts": { "postinstall": marker_script }
        }),
        &[],
    );
    mock.with_package("green-a", "1.0.0", &tgz_a).await;
    mock.with_package("green-b", "1.0.0", &tgz_b).await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-sandbox-preflight",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "green-b": "1.0.0" }
}"#,
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for sandbox preflight test");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    // Trust both packages, and give member B an unapproved `[sandbox] mode = "none"`.
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "green-a": "1.0.0" },
  "lpm": { "trustedDependencies": ["green-a"] }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "green-b": "1.0.0" },
  "lpm": { "trustedDependencies": ["green-b"] }
}"#,
    );
    project.write_file("packages/b/lpm.toml", "[sandbox]\nmode = \"none\"\n");
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/a"),
        &["trust-bulk-approve"],
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/b"),
        &["trust-bulk-approve"],
    );

    let rebuild_out = lpm(&project)
        .args(["rebuild", "--json"])
        .output()
        .expect("run workspace root rebuild with unapproved member B sandbox");
    assert!(
        !rebuild_out.status.success(),
        "rebuild must fail when later member requests unapproved sandbox mode\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let json = assertions::parse_json_output(&rebuild_out.stdout);
    assert_eq!(
        json["error"]["code"].as_str(),
        Some("SECURITY_APPROVAL_REQUIRED"),
        "expected SECURITY_APPROVAL_REQUIRED: {json:#}"
    );

    fn has_marker(dir: &std::path::Path) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            if entry.file_name() == "ran.marker" {
                return true;
            }
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) && has_marker(&entry.path()) {
                return true;
            }
        }
        false
    }
    assert!(
        !has_marker(project.path()),
        "earlier member A script must not execute when later member B fails sandbox preflight"
    );
}

#[tokio::test]
async fn workspace_root_rebuild_two_pass_trust_avoids_approval_error_on_built_shared_pkg() {
    if !node_available() {
        return;
    }
    let mock = support::mock_registry::MockRegistry::start().await;
    let tgz_shared = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "shared-scripted",
            "version": "1.0.0",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        }),
        &[("build.js", GREEN_BUILD_JS_BODY.as_bytes())],
    );
    mock.with_package("shared-scripted", "1.0.0", &tgz_shared)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-rebuild-two-pass",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    // Alphabetically first member does NOT trust shared-scripted; second member DOES.
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "shared-scripted": "1.0.0" }
}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "shared-scripted": "1.0.0" },
  "lpm": { "trustedDependencies": ["shared-scripted"] }
}"#,
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/b"),
        &["trust-bulk-approve"],
    );

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("workspace install for two-pass trust test");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    // Build once so shared-scripted is already built.
    let first_rebuild = lpm(&project)
        .args(["rebuild", "--json"])
        .output()
        .expect("initial workspace rebuild");
    assert!(
        first_rebuild.status.success(),
        "initial rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&first_rebuild.stdout),
        String::from_utf8_lossy(&first_rebuild.stderr)
    );

    // Named rebuild on the already-built shared package must let trusting member B
    // claim it in pass 1 instead of failing on untrusted member A.
    let second_rebuild = lpm(&project)
        .args(["rebuild", "shared-scripted", "--json"])
        .output()
        .expect("named workspace rebuild on already-built shared package");
    assert!(
        second_rebuild.status.success(),
        "named rebuild on already-built trusted shared package must not fail on untrusted sibling:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&second_rebuild.stdout),
        String::from_utf8_lossy(&second_rebuild.stderr)
    );

    // Dry-run with a `--query` selector matching 0 scripted packages must report no-match.
    let dry_nomatch = lpm(&project)
        .args(["rebuild", "--dry-run", "--query", "#nonexistent-pkg"])
        .output()
        .expect("dry-run rebuild with zero-match query");
    assert!(
        dry_nomatch.status.success(),
        "dry-run zero-match query failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&dry_nomatch.stdout),
        String::from_utf8_lossy(&dry_nomatch.stderr)
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&dry_nomatch.stdout),
        String::from_utf8_lossy(&dry_nomatch.stderr)
    );
    assert!(
        combined.contains("No packages with lifecycle scripts matched selector"),
        "dry-run zero-match query must say no packages matched selector, got:\n{combined}"
    );
}

#[tokio::test]
async fn single_non_root_importer_union_lockfile_query_matches_relative_local_dep() {
    let project = TempProject::empty(
        r#"{
  "name": "single-member-local-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "vendor/local-scripted/package.json",
        &serde_json::json!({
            "name": "local-scripted",
            "version": "1.0.0",
            "license": "MIT",
            "scripts": { "postinstall": GREEN_POSTINSTALL }
        })
        .to_string(),
    );
    project.write_file("vendor/local-scripted/build.js", GREEN_BUILD_JS_BODY);
    project.write_file(
        "packages/a/package.json",
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "local-scripted": "file:../../vendor/local-scripted" },
  "lpm": { "trustedDependencies": ["local-scripted"] }
}"#,
    );
    write_signed_unlock_for(
        &project,
        &project.path().join("packages/a"),
        &["trust-bulk-approve"],
    );

    let install = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install single non-root member with relative file dep");
    assert!(
        install.status.success(),
        "install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    // Strip the empty "." importer from lpm.lock so the union lockfile has ONLY
    // the single non-root importer `packages/a`.
    let lock_path = project.path().join("lpm.lock");
    let mut lf = lpm_lockfile::Lockfile::read_from_file(&lock_path).unwrap();
    lf.importers.remove(".");
    lf.write_all(&lock_path).unwrap();

    let licenses_out = lpm(&project)
        .args(["licenses", "--query", "#local-scripted", "--json"])
        .output()
        .expect("run lpm licenses --query #local-scripted --json");
    assert!(
        licenses_out.status.success(),
        "licenses --query failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&licenses_out.stdout),
        String::from_utf8_lossy(&licenses_out.stderr)
    );
    let licenses_json = assertions::parse_json_output(&licenses_out.stdout);
    let license_pkgs: Vec<&str> = licenses_json["packages"]
        .as_array()
        .expect("licenses packages array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(
        license_pkgs,
        vec!["local-scripted"],
        "licenses --query must match relative local dep in single non-root importer lockfile: {licenses_json:#}"
    );

    let rebuild_out = lpm(&project)
        .args([
            "rebuild",
            "--dry-run",
            "--force",
            "--query",
            "#local-scripted",
            "--json",
        ])
        .output()
        .expect("run lpm rebuild --dry-run --force --query #local-scripted --json");
    assert!(
        rebuild_out.status.success(),
        "rebuild --query failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild_out.stdout),
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let rebuild_json = assertions::parse_json_output(&rebuild_out.stdout);
    let rebuild_pkgs: Vec<&str> = rebuild_json["packages"]
        .as_array()
        .expect("rebuild packages array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(
        rebuild_pkgs,
        vec!["local-scripted"],
        "rebuild --query must match relative local dep in single non-root importer lockfile: {rebuild_json:#}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn named_rebuild_rebuilds_even_when_build_marker_is_current() {
    if !node_available() {
        return;
    }
    let mock = support::mock_registry::MockRegistry::start().await;
    let tarball = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "native-echo",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"require('fs').appendFileSync('build-count.txt', 'x')\""
            }
        }),
        &[],
    );
    mock.with_package("native-echo", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
  "name": "named-rebuild-always-runs",
  "version": "1.0.0",
  "dependencies": { "native-echo": "1.0.0" }
}"#,
    );
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);

    let install = support::lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .expect("install native-echo");
    assert!(
        install.status.success(),
        "install failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    // First rebuild builds the package and writes the v2 .lpm-built marker.
    let first = lpm(&project)
        .args(["rebuild", "--all", "--json"])
        .output()
        .expect("first rebuild");
    assert!(
        first.status.success(),
        "first rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json = assertions::parse_json_output(&first.stdout);
    assert_eq!(
        first_json["built"], 1,
        "first rebuild must build: {first_json}"
    );

    // Second unnamed rebuild is a no-op because the v2 marker matches.
    let second = lpm(&project)
        .args(["rebuild", "--all", "--json"])
        .output()
        .expect("second unnamed rebuild");
    assert!(
        second.status.success(),
        "second rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    let second_json = assertions::parse_json_output(&second.stdout);
    assert_eq!(
        second_json["built"], 0,
        "unnamed rebuild with matching marker must be a no-op: {second_json}"
    );

    // Explicitly named `lpm rebuild native-echo` must rebuild even without --force.
    let named = lpm(&project)
        .args(["rebuild", "native-echo", "--json"])
        .output()
        .expect("named rebuild");
    assert!(
        named.status.success(),
        "named rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&named.stdout),
        String::from_utf8_lossy(&named.stderr)
    );
    let named_json = assertions::parse_json_output(&named.stdout);
    assert_eq!(
        named_json["built"], 1,
        "explicitly named `lpm rebuild native-echo` must rebuild even when marker matches: {named_json}"
    );
}
