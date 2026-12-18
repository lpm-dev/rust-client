//! Workflow tests for `lpm graph`.
//!
//! Pins the file-write contract for `--format html` (writes to
//! `<project>/.lpm/graph.html`, suppresses auto-open with `--no-open`,
//! warns when `--no-open` is passed without `--format html`) and the
//! graph-level depth contract that every output format must honor.
//!
//! These exercise the real binary so the assertions reflect what users
//! actually see — unit tests at the renderer layer can't pin the
//! file-write side effect or the `output::warn` stderr surface.

#[path = "graph_contract/mod.rs"]
mod graph_contract;
#[allow(unused_imports)]
use crate::support;

use support::TempProject;
use support::lpm;
use support::workspace_projection_project;

const HOSTILE_GRAPH_FIELD: &str =
    "safe\nFORGED\rrewritten\u{8}\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";

fn assert_hostile_graph_field_is_inline_safe(context: &str, rendered: &str) {
    assert!(
        rendered.contains("safe?FORGED?rewritten?end"),
        "{context} must preserve readable graph text without forged rows, got:\n{rendered}"
    );
    for attacker_fragment in [
        "\nFORGED", "\u{1b}", "\u{7}", "\u{8}", "\r", "\u{007f}", "\u{0090}", "\u{009c}", "hidden",
    ] {
        assert!(
            !rendered.contains(attacker_fragment),
            "{context} retained attacker fragment {attacker_fragment:?}:\n{rendered}"
        );
    }
}

/// Use the existing graph fixture (package.json + lpm.lock with a real
/// transitive shape including a duplicate `ms` package). Copying the
/// fixture into a TempProject keeps each test isolated.
fn graph_fixture() -> TempProject {
    TempProject::from_fixture("graph-project")
}

#[test]
fn graph_from_workspace_member_excludes_sibling_lockfile_projection() {
    let project = workspace_projection_project();
    let mut command = lpm(&project);
    command.current_dir(project.path().join("packages/app"));
    let output = command
        .args(["graph", "--format", "json"])
        .output()
        .expect("run graph from workspace member");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "member graph must succeed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("app-only"), "member graph: {stdout}");
    assert!(!stdout.contains("sibling-only"), "member graph: {stdout}");
}

#[test]
fn graph_includes_optional_root_by_default_and_in_prod_but_not_dev() {
    let project = TempProject::empty(
        r#"{
            "name": "optional-graph",
            "version": "1.0.0",
            "optionalDependencies": { "optional-root": "1.0.0" },
            "devDependencies": { "dev-root": "1.0.0" }
        }"#,
    );
    let source = "registry+https://registry.npmjs.org";
    let optional_id = lpm_common::PackageInstanceId::derive(
        "optional-root",
        "1.0.0",
        source,
        "root/optional-root",
    );
    let dev_id =
        lpm_common::PackageInstanceId::derive("dev-root", "1.0.0", source, "root/dev-root");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    for (name, instance_id) in [("optional-root", optional_id), ("dev-root", dev_id)] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
    }
    project.write_file(
        "lpm.lock",
        &lockfile.to_toml().expect("serialize graph lockfile"),
    );

    let render = |flag: Option<&str>| {
        let mut command = lpm(&project);
        command.args(["graph", "--format", "json"]);
        if let Some(flag) = flag {
            command.arg(flag);
        }
        let output = command.output().expect("run lpm graph");
        assert!(
            output.status.success(),
            "graph failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("graph output is UTF-8")
    };

    let default = render(None);
    let prod = render(Some("--prod"));
    let dev = render(Some("--dev"));
    assert!(default.contains("optional-root"));
    assert!(prod.contains("optional-root"));
    assert!(!dev.contains("optional-root"));
    assert!(!prod.contains("dev-root"));
    assert!(dev.contains("dev-root"));
}

#[test]
fn graph_of_a_package_with_two_instances_of_one_version_is_ambiguous() {
    let project = TempProject::empty(
        r#"{"name":"two-instances","version":"1.0.0","dependencies":{"source-a":"1.0.0","source-b":"1.0.0"}}"#,
    );
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = lpm_lockfile::Lockfile::new();
    for alias in ["source-a", "source-b"] {
        let instance_id =
            lpm_common::PackageInstanceId::derive("dup", "1.0.0", source, &format!("root/{alias}"));
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "dup".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            alias.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: "dup".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        );
    }
    project.write_file(
        "lpm.lock",
        &lockfile.to_toml().expect("serialize graph lockfile"),
    );

    let output = lpm(&project)
        .args(["--json", "graph", "dup@1.0.0"])
        .output()
        .expect("run lpm graph on an ambiguous coordinate");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "ambiguous", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.matches("dup@1.0.0#").count() == 2),
        "the message must list both instances: {envelope}"
    );
}

// ─── bare `lpm graph` (tree default): --json error envelope ──────────

#[test]
fn graph_bare_under_json_without_lockfile_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"graph-bare","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "graph"])
        .output()
        .expect("failed to run lpm --json graph");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("--json graph must emit JSON: {e}\n---\n{stdout}"));
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("lockfile"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|s| s.contains("lpm.lock") || s.contains("lockfile")),
        "error message must reference the missing lockfile, got: {envelope}",
    );
}

#[test]
fn graph_html_conflicts_with_json_before_lockfile_discovery() {
    let project = TempProject::empty(r#"{"name":"graph-html","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "graph", "--format", "html", "--no-open"])
        .output()
        .expect("failed to run lpm --json graph --format html");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json graph --format html must emit JSON on error: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|s| s.contains("--format")),
        "error must explain the format conflict, got: {envelope}",
    );
}

#[test]
fn graph_non_json_formats_conflict_with_json_before_lockfile_discovery() {
    let project = TempProject::empty(r#"{"name":"graph-fmt","version":"1.0.0"}"#);

    for format in ["dot", "mermaid", "stats"] {
        let output = lpm(&project)
            .args(["--json", "graph", "--format", format])
            .output()
            .expect("failed to run lpm --json graph --format <fmt>");

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
            panic!("--json graph --format {format} must emit JSON: {e}\n---\n{stdout}")
        });
        assert_eq!(
            envelope["success"],
            serde_json::json!(false),
            "graph --format {format} envelope must carry success: false"
        );
        assert!(
            envelope["error"]
                .as_str()
                .is_some_and(|s| s.contains("--format")),
            "graph --format {format} error must explain the format conflict, got: {envelope}",
        );
    }
}

#[test]
fn graph_tree_human_uses_slim_completion() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--depth", "2"])
        .output()
        .expect("failed to run lpm graph");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm graph should succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("graph-project") || stdout.contains("express"),
        "graph tree must render to stdout, got:\n{stdout}"
    );
    assert!(
        stderr.contains("✓ Rendered dependency tree (depth 2)"),
        "graph tree must report a slim completion line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│'),
        "graph status output must not use cliclack gutter output, got:\n{stderr}"
    );
}

#[test]
fn graph_why_argument_cannot_inject_terminal_rows() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--why", HOSTILE_GRAPH_FIELD])
        .output()
        .expect("failed to run lpm graph --why with terminal controls");

    assert!(
        output.status.success(),
        "graph --why should render the not-found result:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_hostile_graph_field_is_inline_safe("graph --why output", &rendered);
}

// ─── --format html writes to .lpm/graph.html ────────────────────────

#[test]
fn graph_html_writes_to_dot_lpm_dir_and_respects_no_open() {
    let project = graph_fixture();

    // `--no-open` is load-bearing here: without it, the test machine
    // could spawn a browser tab during CI / local runs.
    let output = lpm(&project)
        .args(["graph", "--format", "html", "--no-open"])
        .output()
        .expect("failed to run lpm graph");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "lpm graph --format html should succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // File written to the documented location.
    assert!(
        project.file_exists(".lpm/graph.html"),
        ".lpm/graph.html should exist after `lpm graph --format html`"
    );

    let html = project.read_file(".lpm/graph.html");
    assert!(
        html.contains("<!DOCTYPE html>"),
        "graph.html should be a self-contained HTML document"
    );
    assert!(
        html.contains("LPM Dependency Graph"),
        "graph.html should contain the LPM dependency-graph header"
    );
    assert!(
        html.contains("express"),
        "graph.html should include packages from the fixture lockfile"
    );

    // Success message names the path. Goes through cliclack which writes
    // to stderr, so check both streams.
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains(".lpm/graph.html") || combined.contains("graph.html"),
        "success message should name the output file: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn graph_html_rejects_a_symlinked_state_directory_without_writing_outside_the_project() {
    use std::os::unix::fs::symlink;

    let project = graph_fixture();
    let outside = tempfile::tempdir().expect("create external graph directory");
    let sentinel = outside.path().join("graph.html");
    std::fs::write(&sentinel, "sentinel").expect("write external graph sentinel");
    std::fs::remove_dir_all(project.path().join(".lpm"))
        .expect("remove fixture state directory before linking it");
    symlink(outside.path(), project.path().join(".lpm"))
        .expect("link project state directory outside the project");

    let output = lpm(&project)
        .args(["graph", "--format", "html", "--no-open"])
        .output()
        .expect("run graph with a linked state directory");

    assert!(
        !output.status.success(),
        "graph HTML must reject a linked project state directory"
    );
    assert_eq!(
        std::fs::read_to_string(sentinel).expect("read external graph sentinel"),
        "sentinel",
        "graph HTML must not replace a file outside the project"
    );
}

#[test]
fn graph_html_writes_human_readable_size() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "html", "--no-open"])
        .output()
        .expect("failed to run lpm graph");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // The size suffix must read as KiB or MiB — never "0 KiB" via integer
    // division. The fixture renders well over 1 KiB of HTML, so KiB is the
    // expected unit.
    assert!(
        combined.contains(" KiB)") || combined.contains(" MiB)"),
        "size in success message should use a human-readable unit: {combined}"
    );
    let written = project.read_file(".lpm/graph.html").len() as u64;
    let stated = format!("({})", lpm_common::format_bytes(written));
    assert!(
        combined.contains(&stated),
        "the success message must state the written file's size, {stated}: {combined}"
    );
}

// ─── --no-open warns when format is not html ────────────────────────

#[test]
fn graph_no_open_without_html_warns_and_prints_to_stdout() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--no-open", "--format", "json"])
        .output()
        .expect("failed to run lpm graph");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "json format should still succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // The warning fires on stderr (cliclack's log::warning writes there).
    assert!(
        stderr.contains("--no-open"),
        "stderr should warn that --no-open has no effect: {stderr}"
    );

    // The actual JSON still goes to stdout, undisturbed.
    let parsed: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout should be valid JSON");
    assert_eq!(parsed["success"], serde_json::json!(true));
}

#[test]
fn graph_no_open_warning_suppressed_under_global_json_flag() {
    let project = graph_fixture();

    // `--json` + `--no-open` + `--format json`: no warning should appear,
    // since the JSON flag pins a machine-readable contract on stderr too
    // for tooling that captures both streams.
    let output = lpm(&project)
        .args(["--json", "graph", "--no-open", "--format", "json"])
        .output()
        .expect("failed to run lpm graph");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "graph --json should succeed: stderr: {stderr}"
    );
    assert!(
        !stderr.contains("--no-open"),
        "the human-facing warning must be suppressed under --json: {stderr}"
    );
}

// ─── --depth applied at the graph level ─────────────────────────────

#[test]
fn graph_depth_truncates_json_format() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "json", "--depth", "2"])
        .output()
        .expect("failed to run lpm graph");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "lpm graph --format json --depth 2 should succeed: {stdout}"
    );

    let parsed: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("stdout should be valid JSON");
    let names: Vec<&str> = parsed["nodes"]
        .as_array()
        .expect("nodes field should be an array")
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();

    // --depth 2 keeps root + direct deps. The fixture's direct deps
    // include `express` (and optionally `vitest` from devDeps + the
    // lpm.dev neo.highlight package). Transitives like `ms` (depth 3)
    // and `mime-types` (depth 3) must NOT appear in any format.
    assert!(
        names.contains(&"express"),
        "json should keep the direct dep at depth 2: {names:?}"
    );
    assert!(
        !names.contains(&"ms"),
        "json should drop deep transitive at --depth 2: {names:?}"
    );
    assert!(
        !names.contains(&"mime-types"),
        "json should drop deep transitive at --depth 2: {names:?}"
    );
}

#[test]
fn graph_depth_truncates_html_stats_summary() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "html", "--depth", "2", "--no-open"])
        .output()
        .expect("failed to run lpm graph");
    assert!(output.status.success());

    let html = project.read_file(".lpm/graph.html");
    // The stats summary embedded in the HTML header reports duplicates
    // by name@version. Before the fix, depth-prune did not flow through
    // to the stats summary so `ms@2.0.0` and `ms@2.1.3` would still be
    // listed even after depth truncation removed the nodes themselves.
    assert!(
        !html.contains("ms@2.0.0"),
        "deep transitive must not appear in HTML at --depth 2"
    );
}

/// Pins the 1-based displayed `Max depth` contract end-to-end. The
/// `--depth N` flag and the displayed `Max depth: N` use the same
/// numbering scheme (root = level 1, direct = level 2). Before this
/// landed, `lpm graph --format stats --depth 2` reported "Max depth: 1"
/// because stats derived from the 0-based BFS `node.depth` directly.
#[test]
fn graph_stats_max_depth_matches_flag_input() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "stats", "--depth", "2"])
        .output()
        .expect("failed to run lpm graph");
    assert!(
        output.status.success(),
        "lpm graph --format stats --depth 2 should succeed: stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Max depth: 2"),
        "stats output should display the 1-based depth matching --depth: {stdout}"
    );

    // JSON mirror: same number, same scheme.
    let json_output = lpm(&project)
        .args(["graph", "--format", "json", "--depth", "2"])
        .output()
        .expect("failed to run lpm graph --format json");
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("stdout should be valid JSON");
    assert_eq!(
        parsed["max_depth"].as_u64(),
        Some(2),
        "json max_depth must match the --depth input: {parsed}"
    );
}

// ─── `lpm graph --why <pkg>` overrides trace ────
//
// When `.lpm/overrides-state.json` records an applied override for a
// package, `lpm graph --why <pkg>` decorates output (human + JSON) with
// the from→to summary. The state file is the source of truth — graph
// loads it directly, no install pipeline needed.

/// UTF-8-safe ANSI escape stripper. Iterates `chars()` and skips CSI
/// sequences without re-encoding bytes individually.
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

/// Synthetic `lpm.lock` containing the given `(name, version, deps)` entries.
fn write_simple_lockfile(project: &TempProject, entries: &[(&str, &str, &[&str])]) {
    let pkgs: Vec<String> = entries
        .iter()
        .map(|(name, version, deps)| {
            let deps_block = if deps.is_empty() {
                String::new()
            } else {
                let inner = deps
                    .iter()
                    .map(|d| format!("\"{d}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("\ndependencies = [{inner}]")
            };
            format!("[[packages]]\nname = \"{name}\"\nversion = \"{version}\"{deps_block}\n")
        })
        .collect();
    let toml = format!(
        "[metadata]\nlockfile-version = 2\nresolved-with = \"pubgrub\"\n\n{}\n",
        pkgs.join("\n")
    );
    project.write_file("lpm.lock", &toml);
}

fn dense_why_project(depth: usize) -> TempProject {
    dense_why_project_with(depth, DenseWhyExtras::default())
}

/// What a dense why fixture adds to its reconverging chain.
#[derive(Default)]
struct DenseWhyExtras {
    /// A direct dependency beside the chain, which no chain package reaches.
    lone_direct: bool,
    /// An edge from the chain's last level back to its first, which makes
    /// the graph cyclic without adding a path to `target`.
    back_edge: bool,
}

/// A chain of `depth` levels in which every level has two packages that
/// both depend on the next level's shared package, so `target` below the
/// chain is reached by 2^`depth` paths.
fn dense_why_project_with(depth: usize, extras: DenseWhyExtras) -> TempProject {
    let lone = if extras.lone_direct {
        r#","lone":"1.0.0""#
    } else {
        ""
    };
    let project = TempProject::empty(&format!(
        r#"{{"name":"dense-why","version":"1.0.0","dependencies":{{"branch-0-a":"1.0.0","branch-0-b":"1.0.0"{lone}}}}}"#
    ));
    let mut lockfile = String::with_capacity(depth.saturating_mul(512));
    lockfile.push_str("[metadata]\nlockfile-version = 2\nresolved-with = \"pubgrub\"\n\n");

    let mut packages = Vec::with_capacity(depth.saturating_mul(3).saturating_add(1));
    for level in 0..depth {
        for branch in ['a', 'b'] {
            packages.push(format!(
                "[[packages]]\nname = \"branch-{level}-{branch}\"\nversion = \"1.0.0\"\ndependencies = [\"shared-{level}@1.0.0\"]\n"
            ));
        }

        if level + 1 == depth {
            let back_edge = if extras.back_edge {
                "\"branch-0-a@1.0.0\", "
            } else {
                ""
            };
            packages.push(format!(
                "[[packages]]\nname = \"shared-{level}\"\nversion = \"1.0.0\"\ndependencies = [{back_edge}\"target@1.0.0\"]\n"
            ));
        } else {
            packages.push(format!(
                "[[packages]]\nname = \"shared-{level}\"\nversion = \"1.0.0\"\ndependencies = [\"branch-{}-a@1.0.0\", \"branch-{}-b@1.0.0\"]\n",
                level + 1,
                level + 1,
            ));
        }
    }

    packages.push("[[packages]]\nname = \"target\"\nversion = \"1.0.0\"\n".to_string());
    if extras.lone_direct {
        packages.push("[[packages]]\nname = \"lone\"\nversion = \"1.0.0\"\n".to_string());
    }
    packages.sort_unstable();
    for package in packages {
        lockfile.push_str(&package);
    }
    project.write_file("lpm.lock", &lockfile);
    project
}

#[test]
fn graph_tree_expands_each_shared_subgraph_once() {
    const DEPTH: usize = 12;
    let project = dense_why_project(DEPTH);

    let output = lpm(&project)
        .args(["graph"])
        .output()
        .expect("render a tree with shared dependency subgraphs");

    assert!(
        output.status.success(),
        "shared dependency tree must render successfully: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    assert!(
        stdout.lines().count() <= DEPTH * 8,
        "tree output must stay linear in the shared graph size"
    );
    assert!(
        stdout.contains("(shared)"),
        "repeated shared nodes must explain why their subtree is not expanded again"
    );
}

/// Write a synthetic `.lpm/overrides-state.json`. Mirrors what the
/// install pipeline persists; lets these graph tests run without
/// driving a real install.
fn write_overrides_state(
    project: &TempProject,
    fingerprint: &str,
    parsed: &[(&str, &str)],
    applied: &[(&str, &str, &str, Option<&str>)],
) {
    let parsed_json: Vec<serde_json::Value> = parsed
        .iter()
        .map(|(key, target)| {
            serde_json::json!({
                "raw_key": key,
                "source": "lpm.overrides",
                "selector": { "kind": "name", "name": key },
                "target": target,
            })
        })
        .collect();
    let applied_json: Vec<serde_json::Value> = applied
        .iter()
        .map(|(pkg, from, to, via)| {
            serde_json::json!({
                "raw_key": pkg,
                "source": "lpm.overrides",
                "package": pkg,
                "from_version": from,
                "to_version": to,
                "via_parent": via,
            })
        })
        .collect();
    let state = serde_json::json!({
        "state_version": 1,
        "fingerprint": fingerprint,
        "captured_at": "2026-04-11T00:00:00Z",
        "parsed": parsed_json,
        "applied": applied_json,
    });
    project.write_file(
        ".lpm/overrides-state.json",
        &serde_json::to_string_pretty(&state).unwrap(),
    );
}

/// Human output of `lpm graph --why <pkg>` shows the override section
/// with the from→to summary and a source reference.
#[test]
fn graph_why_human_output_shows_override_trace() {
    let project = TempProject::empty(
        r#"{"name":"why-human-trace","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.20", &[])]);
    write_overrides_state(
        &project,
        "sha256-test-fp",
        &[("lodash", "4.17.20")],
        &[("lodash", "4.17.21", "4.17.20", None)],
    );

    let out = lpm(&project)
        .args(["graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why");
    assert!(
        out.status.success(),
        "graph --why must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_clean = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    assert!(
        stdout_clean.contains("Overrides applied to this package"),
        "human output must show override section; got:\n{stdout_clean}"
    );
    assert!(
        stdout_clean.contains("4.17.21 → 4.17.20"),
        "human output must show from→to; got:\n{stdout_clean}"
    );
    assert!(
        stdout_clean.contains("lpm.overrides.lodash"),
        "human output must reference source; got:\n{stdout_clean}"
    );
}

/// `lpm graph --why <pkg> --json` emits an `applied_overrides` array
/// populated from `.lpm/overrides-state.json`. Per-entry fields:
/// `package`, `from_version`, `to_version`, `via_parent`.
#[test]
fn graph_why_json_output_includes_applied_overrides() {
    let project = TempProject::empty(
        r#"{"name":"why-json-trace","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.20", &[])]);
    write_overrides_state(
        &project,
        "sha256-test-fp",
        &[("lodash", "4.17.20")],
        &[("lodash", "4.17.21", "4.17.20", Some("debug"))],
    );

    let out = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    assert!(
        out.status.success(),
        "graph --why --json must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_clean = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_clean)
        .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout:\n{stdout_clean}"));
    let arr = parsed["applied_overrides"]
        .as_array()
        .expect("applied_overrides must be an array");
    assert_eq!(
        arr.len(),
        1,
        "applied_overrides should have one entry; got: {parsed}"
    );
    assert_eq!(arr[0]["package"].as_str(), Some("lodash"));
    assert_eq!(arr[0]["from_version"].as_str(), Some("4.17.21"));
    assert_eq!(arr[0]["to_version"].as_str(), Some("4.17.20"));
    assert_eq!(arr[0]["via_parent"].as_str(), Some("debug"));
}

#[test]
fn why_top_level_json_matches_graph_why_json() {
    let project = TempProject::empty(
        r#"{"name":"why-top-level","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.20", &[])]);

    let graph_out = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    let why_out = lpm(&project)
        .args(["--json", "why", "lodash"])
        .output()
        .expect("spawn lpm why --json");

    assert!(
        graph_out.status.success() && why_out.status.success(),
        "both graph --why and why must succeed\ngraph stdout:\n{}\ngraph stderr:\n{}\nwhy stdout:\n{}\nwhy stderr:\n{}",
        String::from_utf8_lossy(&graph_out.stdout),
        String::from_utf8_lossy(&graph_out.stderr),
        String::from_utf8_lossy(&why_out.stdout),
        String::from_utf8_lossy(&why_out.stderr),
    );

    let graph_json: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&graph_out.stdout)))
            .expect("graph --why stdout must be JSON");
    let why_json: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&why_out.stdout)))
            .expect("why stdout must be JSON");
    assert_eq!(why_json, graph_json);
    assert_eq!(
        graph_json["path_count"].as_u64(),
        graph_json["paths"]
            .as_array()
            .map(|paths| paths.len() as u64)
    );
    insta::assert_json_snapshot!("why_json_envelope", graph_json);
}

#[test]
fn why_commands_return_every_dense_graph_path_in_human_output() {
    const DEPTH: usize = 7;
    const EXPECTED_PATHS: usize = 1 << DEPTH;
    let project = dense_why_project(DEPTH);

    let graph_output = lpm(&project)
        .args(["graph", "--why", "target"])
        .output()
        .expect("run lpm graph --why");
    let why_output = lpm(&project)
        .args(["why", "target"])
        .output()
        .expect("run lpm why");

    assert!(
        graph_output.status.success() && why_output.status.success(),
        "both why commands must succeed\ngraph stderr:\n{}\nwhy stderr:\n{}",
        String::from_utf8_lossy(&graph_output.stderr),
        String::from_utf8_lossy(&why_output.stderr),
    );
    let graph_stdout = strip_ansi(&String::from_utf8_lossy(&graph_output.stdout));
    let why_stdout = strip_ansi(&String::from_utf8_lossy(&why_output.stdout));
    let rendered_paths = graph_stdout
        .lines()
        .filter(|line| line.starts_with("  ") && line.ends_with("target@1.0.0"))
        .count();
    assert_eq!(
        (
            graph_stdout == why_stdout,
            graph_stdout.contains(&format!("required by {EXPECTED_PATHS} path(s)")),
            rendered_paths,
        ),
        (true, true, EXPECTED_PATHS)
    );
}

#[test]
fn why_commands_return_every_dense_graph_path_in_json_output() {
    const DEPTH: usize = 7;
    const EXPECTED_PATHS: usize = 1 << DEPTH;
    let project = dense_why_project(DEPTH);

    let graph_output = lpm(&project)
        .args(["--json", "graph", "--why", "target"])
        .output()
        .expect("run lpm graph --why --json");
    let why_output = lpm(&project)
        .args(["--json", "why", "target"])
        .output()
        .expect("run lpm why --json");

    assert!(
        graph_output.status.success() && why_output.status.success(),
        "both JSON why commands must succeed\ngraph stderr:\n{}\nwhy stderr:\n{}",
        String::from_utf8_lossy(&graph_output.stderr),
        String::from_utf8_lossy(&why_output.stderr),
    );
    let graph_json: serde_json::Value =
        serde_json::from_slice(&graph_output.stdout).expect("graph --why stdout must be JSON");
    let why_json: serde_json::Value =
        serde_json::from_slice(&why_output.stdout).expect("why stdout must be JSON");
    assert_eq!(graph_json, why_json);
    assert_eq!(graph_json["path_keys"], graph_json["paths"]);
    assert_eq!(
        (
            graph_json["path_count"].as_u64(),
            graph_json["paths"].as_array().map(Vec::len),
        ),
        (Some(EXPECTED_PATHS as u64), Some(EXPECTED_PATHS))
    );
}

/// How long a why command may take on a graph whose paths it must not try
/// one by one. Trying them all would take far longer.
const WHY_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

fn run_why(project: &TempProject, args: &[&str]) -> std::process::Output {
    let output = lpm(project)
        .args(args)
        .timeout(WHY_TIME_LIMIT)
        .output()
        .expect("run a why command");
    assert!(
        output.status.success(),
        "{args:?} must succeed in time ({:?})\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn rendered_why_paths(stdout: &str, target: &str) -> usize {
    stdout
        .lines()
        .filter(|line| line.starts_with("  ") && line.ends_with(target))
        .count()
}

#[test]
fn why_on_a_direct_dependency_ignores_an_unrelated_dense_subgraph() {
    let project = dense_why_project_with(
        40,
        DenseWhyExtras {
            lone_direct: true,
            ..DenseWhyExtras::default()
        },
    );

    for args in [&["why", "lone"][..], &["graph", "--why", "lone"]] {
        let output = run_why(&project, args);

        let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
        assert!(stdout.contains("required by 1 path(s)"), "{stdout}");
        assert_eq!(rendered_why_paths(&stdout, "lone@1.0.0"), 1, "{stdout}");
    }
}

#[test]
fn why_shows_the_first_thousand_paths_and_the_exact_total_of_a_dense_graph() {
    const TOTAL: u64 = 1 << 40;
    let project = dense_why_project(40);

    let human = run_why(&project, &["why", "target"]);
    let json = run_why(&project, &["--json", "why", "target"]);

    let stdout = strip_ansi(&String::from_utf8_lossy(&human.stdout));
    // 1,000 paths of 82 packages each.
    assert!(human.stdout.len() < 4 << 20, "{} bytes", human.stdout.len());
    assert!(
        stdout.contains(&format!("required by {TOTAL} path(s)")),
        "{stdout}"
    );
    assert_eq!(rendered_why_paths(&stdout, "target@1.0.0"), 1_000);
    assert!(
        stdout.contains(&format!(
            "… and {} more path(s). Use --limit <N> or --all-paths to show more.",
            TOTAL - 1_000
        )),
        "{stdout}"
    );
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["path_count"], TOTAL);
    assert_eq!(report["path_count_exact"], true);
    assert_eq!(report["paths_truncated"], true);
    assert_eq!(report["paths"].as_array().map(Vec::len), Some(1_000));
    assert_eq!(report["path_keys"], report["paths"]);
}

#[test]
fn why_limit_and_all_paths_choose_how_many_paths_are_shown() {
    const TOTAL: usize = 1 << 7;
    let project = dense_why_project(7);

    for command in [&["why", "target"][..], &["graph", "--why", "target"]] {
        let limited = run_why(&project, &[command, &["--limit", "5"]].concat());
        let every = run_why(&project, &[command, &["--all-paths"]].concat());
        let limited_json = run_why(
            &project,
            &[&["--json"], command, &["--limit", "5"]].concat(),
        );

        let limited = strip_ansi(&String::from_utf8_lossy(&limited.stdout));
        assert_eq!(rendered_why_paths(&limited, "target@1.0.0"), 5, "{limited}");
        assert!(
            limited.contains(&format!("… and {} more path(s).", TOTAL - 5)),
            "{limited}"
        );
        let every = strip_ansi(&String::from_utf8_lossy(&every.stdout));
        assert_eq!(rendered_why_paths(&every, "target@1.0.0"), TOTAL, "{every}");
        assert!(!every.contains("more path(s)"), "{every}");
        let report: serde_json::Value = serde_json::from_slice(&limited_json.stdout).unwrap();
        assert_eq!(report["path_count"], TOTAL);
        assert_eq!(report["paths"].as_array().map(Vec::len), Some(5));
        assert_eq!(report["paths_truncated"], true);
    }
}

#[test]
fn why_reports_a_lower_bound_when_a_graph_with_a_cycle_has_more_paths_than_it_shows() {
    let project = dense_why_project_with(
        12,
        DenseWhyExtras {
            back_edge: true,
            ..DenseWhyExtras::default()
        },
    );

    let limited = run_why(&project, &["--json", "why", "target"]);
    let every = run_why(&project, &["--json", "why", "target", "--all-paths"]);
    let human = run_why(&project, &["why", "target"]);

    let limited: serde_json::Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(limited["path_count"], 1_001);
    assert_eq!(limited["path_count_exact"], false);
    assert_eq!(limited["paths_truncated"], true);
    assert_eq!(limited["paths"].as_array().map(Vec::len), Some(1_000));
    let every: serde_json::Value = serde_json::from_slice(&every.stdout).unwrap();
    assert_eq!(every["path_count"], 1 << 12);
    assert_eq!(every["path_count_exact"], true);
    assert_eq!(every["paths_truncated"], false);
    let human = strip_ansi(&String::from_utf8_lossy(&human.stdout));
    assert!(
        human.contains("required by at least 1001 path(s)"),
        "{human}"
    );
    assert!(human.contains("… and at least 1 more path(s)."), "{human}");
}

#[test]
fn why_depth_traces_only_the_levels_it_names() {
    let project = TempProject::empty(
        r#"{"name":"why-depth","version":"1.0.0","dependencies":{"near":"1.0.0","far":"1.0.0"}}"#,
    );
    write_simple_lockfile(
        &project,
        &[
            ("deep", "1.0.0", &["target@1.0.0"]),
            ("far", "1.0.0", &["middle@1.0.0"]),
            ("middle", "1.0.0", &["deep@1.0.0"]),
            ("near", "1.0.0", &["target@1.0.0"]),
            ("target", "1.0.0", &[]),
        ],
    );

    let shallow = run_why(&project, &["why", "target", "--depth", "3"]);
    let deep = run_why(&project, &["why", "target"]);
    let graph = run_why(&project, &["graph", "--why", "target", "--depth", "3"]);

    let shallow = strip_ansi(&String::from_utf8_lossy(&shallow.stdout));
    assert!(shallow.contains("required by 1 path(s)"), "{shallow}");
    assert!(shallow.contains("near@1.0.0 → target@1.0.0"), "{shallow}");
    let deep = strip_ansi(&String::from_utf8_lossy(&deep.stdout));
    assert!(deep.contains("required by 2 path(s)"), "{deep}");
    assert_eq!(shallow, strip_ansi(&String::from_utf8_lossy(&graph.stdout)));
}

#[test]
fn ls_alias_renders_graph_tree() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["ls", "--depth", "2"])
        .output()
        .expect("failed to run lpm ls");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "lpm ls should succeed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("graph-project") || stdout.contains("express"),
        "ls alias must render graph tree output, got:\n{stdout}"
    );
    assert!(
        stderr.contains("Rendered dependency tree"),
        "ls alias must reuse graph tree completion output, got:\n{stderr}"
    );
}

/// Graceful absence: with no `.lpm/overrides-state.json`, JSON output
/// still succeeds and emits an empty `applied_overrides` array — not
/// `null`, not absent. Pins the empty-state contract for downstream
/// consumers that diff the array.
#[test]
fn graph_why_json_output_returns_empty_overrides_when_no_state_file() {
    let project = TempProject::empty(
        r#"{"name":"why-no-state","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.20", &[])]);
    // No overrides-state.json on disk.

    let out = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    assert!(
        out.status.success(),
        "graph --why --json must succeed without state file; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_clean = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_clean)
        .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout:\n{stdout_clean}"));
    let arr = parsed["applied_overrides"]
        .as_array()
        .expect("applied_overrides must be present as an empty array, not null/absent");
    assert!(
        arr.is_empty(),
        "applied_overrides should be empty when no state file; got: {parsed}"
    );
}

// ─── `lpm graph --why <pkg>` patch trace ───────────
//
// `lpm graph --why <pkg>` reads `.lpm/patch-state.json` and surfaces the
// patch provenance: patch-path reference (human + JSON) and the
// `originalIntegrity` recorded at apply-time. State is the source of
// truth — these tests stage it directly without driving an install.

type AppliedPatchTuple<'a> = (
    &'a str,       // name
    &'a str,       // version
    &'a str,       // patch_path
    &'a [&'a str], // locations
    usize,         // modified
    usize,         // added
    usize,         // deleted
);

/// Write a synthetic `.lpm/patch-state.json` for `lpm graph --why`
/// decoration from per-package apply outcomes.
fn write_patch_state(project: &TempProject, applied: &[AppliedPatchTuple<'_>]) {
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

/// Human output of `lpm graph --why <pkg>` shows the "Patches applied
/// to this package" section with the patch-path reference.
#[test]
fn graph_why_human_output_shows_patch_trace() {
    let project = TempProject::empty(
        r#"{"name":"why-patch-human","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.21", &[])]);
    write_patch_state(
        &project,
        &[(
            "lodash",
            "4.17.21",
            "patches/lodash@4.17.21.patch",
            &[".lpm/wrappers/lodash@4.17.21/node_modules/lodash"],
            2,
            0,
            0,
        )],
    );

    let out = lpm(&project)
        .args(["graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why");
    assert!(
        out.status.success(),
        "graph --why must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_clean = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    assert!(
        stdout_clean.contains("Patches applied to this package"),
        "human output must include patches section; got:\n{stdout_clean}"
    );
    assert!(
        stdout_clean.contains("patches/lodash@4.17.21.patch"),
        "human output must reference the patch path; got:\n{stdout_clean}"
    );
}

/// `--json` output's `applied_patches[]` is populated from
/// `.lpm/patch-state.json` with `name`, `patch_path`, `files_modified`.
#[test]
fn graph_why_json_output_includes_applied_patches() {
    let project = TempProject::empty(
        r#"{"name":"why-patch-json","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.21", &[])]);
    write_patch_state(
        &project,
        &[(
            "lodash",
            "4.17.21",
            "patches/lodash@4.17.21.patch",
            &[".lpm/wrappers/lodash@4.17.21/node_modules/lodash"],
            2,
            0,
            0,
        )],
    );

    let out = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    assert!(
        out.status.success(),
        "graph --why --json must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout)))
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}"));
    let arr = parsed["applied_patches"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"].as_str(), Some("lodash"));
    assert_eq!(
        arr[0]["patch_path"].as_str(),
        Some("patches/lodash@4.17.21.patch")
    );
    assert_eq!(arr[0]["files_modified"].as_u64(), Some(2));
}

/// No `.lpm/patch-state.json` → `applied_patches` is an empty array
/// (not null/absent). Pin the empty-state contract for downstream
/// consumers that diff the array.
#[test]
fn graph_why_json_output_returns_empty_applied_patches_when_no_state_file() {
    let project = TempProject::empty(
        r#"{"name":"why-patch-no-state","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.21", &[])]);
    // No patch-state.json on disk.

    let out = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    assert!(
        out.status.success(),
        "graph --why --json must succeed without state; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out.stdout))).unwrap();
    let arr = parsed["applied_patches"]
        .as_array()
        .expect("applied_patches must be an array, not null/absent");
    assert!(arr.is_empty(), "applied_patches should be empty");
}

/// Patch provenance must include the recorded `originalIntegrity` in both
/// human and JSON output. Pre-fix,
/// human emitted the literal "originalIntegrity recorded" placeholder
/// and JSON omitted the field.
#[test]
fn graph_why_includes_original_integrity_in_human_and_json() {
    let project = TempProject::empty(
        r#"{"name":"why-patch-integrity","version":"0.0.0","dependencies":{"lodash":"^4.17.0"}}"#,
    );
    write_simple_lockfile(&project, &[("lodash", "4.17.21", &[])]);

    // Recognizable integrity hash to match against.
    let test_integrity = "sha512-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ";

    // Write the state file directly with `original_integrity` populated
    // on the applied entry (the helper writes "sha512-fixture" by
    // default, which doesn't exercise this path).
    let state = serde_json::json!({
        "state_version": 2,
        "captured_at": "2026-04-12T00:00:00Z",
        "applied": [{
            "raw_key": "lodash@4.17.21",
            "name": "lodash",
            "version": "4.17.21",
            "patch_path": "patches/lodash@4.17.21.patch",
            "original_integrity": test_integrity,
            "locations": [".lpm/wrappers/lodash@4.17.21/node_modules/lodash"],
            "files_modified": 1,
            "files_added": 0,
            "files_deleted": 0,
        }],
    });
    project.write_file(
        ".lpm/patch-state.json",
        &serde_json::to_string_pretty(&state).unwrap(),
    );

    // Human mode: surfaces the integrity prefix; must NOT emit the
    // literal "originalIntegrity recorded" placeholder.
    let out_human = lpm(&project)
        .args(["graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why");
    assert!(
        out_human.status.success(),
        "graph --why must succeed; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_human.stdout),
        String::from_utf8_lossy(&out_human.stderr)
    );
    let stdout_clean = strip_ansi(&String::from_utf8_lossy(&out_human.stdout));
    assert!(
        !stdout_clean.contains("originalIntegrity recorded"),
        "human output must NOT emit the literal placeholder; got:\n{stdout_clean}"
    );
    assert!(
        stdout_clean.contains("sha512-AbCdEfGh"),
        "human output must include the integrity prefix; got:\n{stdout_clean}"
    );

    // JSON mode: full integrity hash present in `applied_patches[0].original_integrity`.
    let out_json = lpm(&project)
        .args(["--json", "graph", "--why", "lodash"])
        .output()
        .expect("spawn lpm graph --why --json");
    assert!(out_json.status.success());
    let parsed: serde_json::Value =
        serde_json::from_str(&strip_ansi(&String::from_utf8_lossy(&out_json.stdout))).unwrap();
    let arr = parsed["applied_patches"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]["original_integrity"].as_str(),
        Some(test_integrity),
        "JSON output must include the full original_integrity hash"
    );
}

// ─── --format dot ──────────────────────────────────────────────────────

#[test]
fn graph_format_dot_emits_valid_dot_syntax_to_stdout() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "dot"])
        .output()
        .expect("failed to run lpm graph --format dot");

    assert!(
        output.status.success(),
        "graph --format dot must succeed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Minimal DOT grammar check: must start with `digraph` (or `graph`)
    // and contain at least one `->` edge (the fixture has a transitive
    // tree, so there will be edges).
    assert!(
        stdout.contains("digraph") || stdout.contains("graph "),
        "dot output must begin with a graph declaration, got:\n{stdout}",
    );
    assert!(
        stdout.contains("->"),
        "dot output must contain at least one edge (->), got:\n{stdout}",
    );
}

// ─── --format mermaid ─────────────────────────────────────────────────

#[test]
fn graph_format_mermaid_emits_valid_mermaid_syntax_to_stdout() {
    let project = graph_fixture();

    let output = lpm(&project)
        .args(["graph", "--format", "mermaid"])
        .output()
        .expect("failed to run lpm graph --format mermaid");

    assert!(
        output.status.success(),
        "graph --format mermaid must succeed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Mermaid grammar: must declare a graph (`graph TD` / `graph LR` /
    // `flowchart`) and use `-->` edges.
    assert!(
        stdout.contains("graph ") || stdout.contains("flowchart"),
        "mermaid output must begin with a graph declaration, got:\n{stdout}",
    );
    assert!(
        stdout.contains("-->"),
        "mermaid output must contain at least one edge (-->), got:\n{stdout}",
    );
}

// ─── --format json envelope snapshot ────────────────────────────────────

#[test]
fn graph_format_json_envelope_matches_snapshot() {
    let project = graph_fixture();

    // Use --depth 1 so the snapshot is small and the fixture's
    // transitive shape doesn't bloat the diff.
    let output = lpm(&project)
        .args(["graph", "--format", "json", "--depth", "1"])
        .output()
        .expect("failed to run lpm graph --format json");

    assert!(output.status.success(), "graph --format json must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("graph --format json must be valid JSON: {e}\n---\n{stdout}"));

    insta::with_settings!({ filters => vec![
        // Redact any numeric per-node metadata that may shift across
        // platforms (file sizes, line counts, etc.) — depth/name
        // structure is the stable contract.
        (r#""size":\s*\d+"#, r#""size":[N]"#),
    ]}, {
        insta::assert_json_snapshot!("graph_format_json_depth1_envelope", envelope);
    });
}

#[test]
fn graph_uses_local_exported_lockfile_without_a_manifest() {
    let project = graph_fixture();
    let exported = project
        .read_file("lpm.lock")
        .replace("express", "export-only");
    project.write_file("export/lpm.lock", &exported);
    let output = lpm(&project)
        .current_dir(project.path().join("export"))
        .args(["graph", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("export-only"), "{stdout}");
    assert!(!stdout.contains("express"), "{stdout}");
}

#[test]
fn graph_ignores_malformed_lockfile_above_a_standalone_project() {
    let project = graph_fixture();
    project.write_file("standalone/lpm.lock", &project.read_file("lpm.lock"));
    project.write_file(
        "standalone/package.json",
        &project.read_file("package.json"),
    );
    project.write_file("lpm.lock", "invalid = [");
    let output = lpm(&project)
        .current_dir(project.path().join("standalone"))
        .args(["graph", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("express"));
}

#[test]
fn graph_export_ignores_a_malformed_unrelated_workspace_lockfile() {
    let project = graph_fixture();
    project.write_file("packages/export/lpm.lock", &project.read_file("lpm.lock"));
    project.write_file("package.json", r#"{"workspaces":["packages/*"]}"#);
    project.write_file("lpm.lock", "invalid = [");
    let output = lpm(&project)
        .current_dir(project.path().join("packages/export"))
        .args(["graph", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("express"));
}

#[test]
fn graph_nested_workspace_rejects_a_malformed_owning_outer_lockfile() {
    let project = workspace_projection_project();
    let root = lpm_lockfile::Lockfile::from_toml(&project.read_file("lpm.lock")).unwrap();
    let local = root
        .project_importer("packages/app")
        .unwrap()
        .to_toml()
        .unwrap();
    project.write_file("packages/app/lpm.lock", &local);
    let mut manifest: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/app/package.json")).unwrap();
    manifest["workspaces"] = serde_json::json!(["nested/*"]);
    project.write_file("packages/app/package.json", &manifest.to_string());
    project.write_file("lpm.lock", "invalid = [");

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["graph", "--format", "json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(project.read_file("packages/app/lpm.lock"), local);
    assert_eq!(project.read_file("lpm.lock"), "invalid = [");
}
