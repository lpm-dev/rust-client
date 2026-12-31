//! Workflow tests for `lpm filter <expr>` — the workspace-dispatch
//! preview primitive. Drives the same `FilterEngine` as `lpm run --filter`,
//! so behavior pinned here also locks the dispatch contract for `run`,
//! `lint`, `fmt`, `check`, `test`, `bench`, `install`, `uninstall`, etc.

#[allow(unused_imports)]
use crate::support;

use support::{TempProject, lpm};

// ─── exact-name selector ───────────────────────────────────────────────

#[test]
fn filter_exact_name_selects_only_that_member() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["filter", "@test/app"])
        .output()
        .expect("failed to run lpm filter");

    assert!(
        output.status.success(),
        "lpm filter on existing member must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let names: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        names,
        vec!["@test/app"],
        "exact-name match must yield exactly one row, got: {names:?}\nfull stdout:\n{stdout}",
    );
}

#[test]
fn filter_bare_name_does_not_fuzzy_match_scoped_member() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["filter", "core"])
        .output()
        .expect("failed to run lpm filter with bare name");

    assert!(
        output.status.success(),
        "bare-name filter with no exact match must still exit 0\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        !stdout.lines().any(|line| line.trim() == "@test/core"),
        "strict exact-name matching must not fuzzy-match scoped members like @test/core\nfull stdout:\n{stdout}",
    );
    assert!(
        combined.contains("match package names exactly")
            && !combined.contains("design decision D2"),
        "empty strict-name matches should explain exact matching without internal notes\nfull output:\n{combined}",
    );
}

// ─── glob selector ─────────────────────────────────────────────────────

#[test]
fn filter_glob_matches_multiple_members() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["filter", "@test/*"])
        .output()
        .expect("failed to run lpm filter glob");

    assert!(output.status.success(), "glob filter must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut names: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["@test/app", "@test/core", "@test/utils"],
        "@test/* must select all three members, got: {names:?}",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ 3 workspace members matched"),
        "filter must report a slim match count, got:\n{stderr}"
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│'),
        "filter status output must not use cliclack gutter output, got:\n{stderr}"
    );
}

// ─── forward closure (deps) ────────────────────────────────────────────

#[test]
fn filter_forward_closure_includes_dependencies() {
    let project = TempProject::from_fixture("workspace-monorepo");

    // app depends on core, core depends on utils. `@test/app...`
    // selects app + its transitive workspace deps (core + utils).
    let output = lpm(&project)
        .args(["filter", "@test/app..."])
        .output()
        .expect("failed to run lpm filter forward closure");

    assert!(output.status.success(), "forward closure must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut names: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["@test/app", "@test/core", "@test/utils"],
        "forward closure of @test/app must include all transitive deps, got: {names:?}",
    );
}

// ─── reverse closure (dependents) ──────────────────────────────────────

#[test]
fn filter_reverse_closure_includes_dependents() {
    let project = TempProject::from_fixture("workspace-monorepo");

    // `...@test/utils` selects utils + everything that depends on it
    // (core via direct workspace:*, app via transitive core).
    let output = lpm(&project)
        .args(["filter", "...@test/utils"])
        .output()
        .expect("failed to run lpm filter reverse closure");

    assert!(output.status.success(), "reverse closure must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut names: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["@test/app", "@test/core", "@test/utils"],
        "reverse closure of @test/utils must include all dependents, got: {names:?}",
    );
}

// ─── exclusion ─────────────────────────────────────────────────────────

#[test]
fn filter_exclusion_removes_matched_packages() {
    let project = TempProject::from_fixture("workspace-monorepo");

    // Select all then exclude utils.
    let output = lpm(&project)
        .args(["filter", "@test/*", "!@test/utils"])
        .output()
        .expect("failed to run lpm filter with exclusion");

    assert!(output.status.success(), "exclusion filter must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut names: Vec<&str> = stdout.lines().filter(|l| !l.is_empty()).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["@test/app", "@test/core"],
        "exclusion must remove @test/utils, got: {names:?}",
    );
}

// ─── empty-match contract ──────────────────────────────────────────────

#[test]
fn filter_no_match_without_fail_flag_exits_zero() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["filter", "this-package-does-not-exist"])
        .output()
        .expect("failed to run lpm filter (no match)");

    assert!(
        output.status.success(),
        "empty-match without --fail-if-no-match must exit 0",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("! Filter set produced no matches"),
        "filter empty-match must use a slim warning, got:\n{stderr}"
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│'),
        "filter empty-match output must not use cliclack gutter output, got:\n{stderr}"
    );
}

#[test]
fn filter_no_match_with_fail_flag_exits_nonzero() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args([
            "filter",
            "this-package-does-not-exist",
            "--fail-if-no-match",
        ])
        .output()
        .expect("failed to run lpm filter (no match, fail flag)");

    assert!(
        !output.status.success(),
        "empty-match with --fail-if-no-match must exit non-zero",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no workspace packages matched") || stderr.contains("--fail-if-no-match"),
        "stderr must mention the empty-match condition, got:\n{stderr}",
    );
}

// ─── --json envelope ───────────────────────────────────────────────────

#[test]
fn filter_json_envelope_carries_selected_names_and_count() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["--json", "filter", "@test/utils"])
        .output()
        .expect("failed to run lpm filter --json");

    assert!(output.status.success(), "filter --json must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("filter --json must be valid JSON: {e}\n---\n{stdout}"));

    let selected = envelope["selected"]
        .as_array()
        .expect("selected must be an array");
    assert_eq!(selected.len(), 1, "expected one match: {envelope}");
    assert_eq!(selected[0], serde_json::json!("@test/utils"));
    assert_eq!(envelope["selected_count"], serde_json::json!(1));
    assert_eq!(envelope["total_members"], serde_json::json!(3));
    assert_eq!(envelope["input"], serde_json::json!(["@test/utils"]));
}

#[test]
fn filter_json_envelope_includes_trace_entries() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["--json", "filter", "@test/*"])
        .output()
        .expect("failed to run lpm filter --json glob");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("filter --json must be valid JSON: {e}\n---\n{stdout}"));

    let traces = envelope["traces"]
        .as_array()
        .expect("traces must be an array");
    assert_eq!(
        traces.len(),
        3,
        "every selected member must carry a trace, got {} traces: {envelope}",
        traces.len(),
    );
    for trace in traces {
        assert!(
            trace["package"].is_string(),
            "trace must include package name: {trace}"
        );
        assert!(
            trace["reason"].is_object(),
            "trace must include reason: {trace}"
        );
    }
}

// ─── outside a workspace ───────────────────────────────────────────────

#[test]
fn filter_outside_workspace_fails_with_helpful_message() {
    // A non-monorepo project — `lpm filter` must refuse rather than
    // returning an empty result.
    let project = TempProject::empty(r#"{"name":"single","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["filter", "anything"])
        .output()
        .expect("failed to run lpm filter outside workspace");

    assert!(
        !output.status.success(),
        "filter outside workspace must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no workspace") || stderr.contains("monorepo"),
        "stderr must indicate the workspace requirement, got:\n{stderr}",
    );
}

// ─── --explain mode renders trace ──────────────────────────────────────

#[test]
fn filter_explain_mode_renders_per_package_trace() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["filter", "@test/utils", "--explain"])
        .output()
        .expect("failed to run lpm filter --explain");

    assert!(output.status.success(), "explain mode must succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Explain mode shows the reason annotation alongside the name.
    assert!(
        stdout.contains("@test/utils") && stdout.contains("matched"),
        "explain mode must show the match reason, got:\n{stdout}",
    );
}

#[test]
fn filter_json_envelope_includes_success_true_and_matches_contract_snapshot() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["--json", "filter", "@test/utils"])
        .output()
        .expect("failed to run lpm filter --json");
    assert!(output.status.success(), "filter --json must succeed");

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["selected_count"], serde_json::json!(1));
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "input": [
        "@test/utils"
      ],
      "selected": [
        "@test/utils"
      ],
      "selected_count": 1,
      "total_members": 3,
      "traces": [
        {
          "package": "@test/utils",
          "package_id": 2,
          "reason": {
            "type": "direct_match",
            "filter": "@test/utils",
            "kind": "exact_name"
          }
        }
      ],
      "notes": []
    }
    "###);
}

#[test]
fn filter_json_fail_if_no_match_emits_single_error_envelope() {
    let project = TempProject::from_fixture("workspace-monorepo");

    let output = lpm(&project)
        .args(["--json", "filter", "nonexistent-pkg", "--fail-if-no-match"])
        .output()
        .expect("failed to run lpm filter --json --fail-if-no-match");
    assert!(!output.status.success());

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be a single valid JSON error envelope ({e}):\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("workspace"));
}

#[test]
fn filtered_uninstall_edits_the_member_the_path_dependency_points_at() {
    let project = TempProject::empty(
        r#"{"name":"suite","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"lib":"workspace:../core"}}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","dependencies":{"other":"workspace:*"}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0","dependencies":{"other":"workspace:*"}}"#,
    );
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"other","version":"1.0.0"}"#,
    );

    let install_out = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("run lpm install");
    assert!(
        install_out.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    let filter_out = lpm(&project)
        .args(["filter", "web^...", "--json"])
        .output()
        .expect("run lpm filter web^...");
    assert!(filter_out.status.success());
    let filter_env: serde_json::Value = serde_json::from_slice(&filter_out.stdout).unwrap();
    let selected: Vec<&str> = filter_env["selected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(selected.contains(&"core"), "{selected:?}");
    assert!(selected.contains(&"other"), "{selected:?}");
    assert!(!selected.contains(&"lib"), "{selected:?}");

    let uninstall_out = lpm(&project)
        .args([
            "uninstall",
            "other",
            "--filter",
            "web^...",
            "--yes",
            "--json",
        ])
        .output()
        .expect("run filtered uninstall");
    assert!(
        uninstall_out.status.success(),
        "filtered uninstall failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninstall_out.stdout),
        String::from_utf8_lossy(&uninstall_out.stderr),
    );

    let core_pkg =
        std::fs::read_to_string(project.path().join("packages/core/package.json")).unwrap();
    let lib_pkg =
        std::fs::read_to_string(project.path().join("packages/lib/package.json")).unwrap();
    assert!(
        !core_pkg.contains("\"other\""),
        "core/package.json should have had `other` removed: {core_pkg}"
    );
    assert!(
        lib_pkg.contains("\"other\""),
        "unrelated lib/package.json must stay untouched: {lib_pkg}"
    );
}

#[test]
fn filter_naming_the_workspace_root_says_the_root_is_not_selectable() {
    let project = TempProject::empty(
        r#"{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": { "build": "echo ROOTBUILD" }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0"}"#,
    );

    let run_out = lpm(&project)
        .args(["run", "build", "--filter", "root", "--no-verify-deps"])
        .output()
        .expect("run lpm run build --filter root");
    assert!(
        run_out.status.success(),
        "exit code without --fail-if-no-match stays 0"
    );
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        stderr.contains("workspace root") && stderr.contains("not selectable"),
        "expected root-not-selectable diagnostic, got:\n{stderr}"
    );
    assert!(
        stderr.contains("without `--filter`"),
        "expected guidance to run at root without --filter, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("For partial matches, use globs"),
        "exact root match must not emit partial-match glob advice:\n{stderr}"
    );
}

#[test]
fn bare_relative_directory_selects_the_member_in_focus_and_filter() {
    let project = TempProject::empty(r#"{"name":"mono","private":true,"workspaces":["apps/*"]}"#);
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0"}"#,
    );
    project.write_file(
        "apps/admin/package.json",
        r#"{"name":"@acme/admin","version":"1.0.0"}"#,
    );

    let focus_out = lpm(&project)
        .args(["workspace", "focus", "apps/web", "--prune", "--json"])
        .output()
        .expect("run workspace focus apps/web");
    assert!(
        focus_out.status.success(),
        "workspace focus apps/web failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&focus_out.stdout),
        String::from_utf8_lossy(&focus_out.stderr),
    );
    let focus_env: serde_json::Value = serde_json::from_slice(&focus_out.stdout).unwrap();
    assert_eq!(
        focus_env["focused_members"],
        serde_json::json!(["@acme/web"])
    );

    let filter_out = lpm(&project)
        .args(["filter", "apps/web", "--json"])
        .output()
        .expect("run filter apps/web");
    assert!(filter_out.status.success());
    let filter_env: serde_json::Value = serde_json::from_slice(&filter_out.stdout).unwrap();
    assert_eq!(filter_env["selected"], serde_json::json!(["@acme/web"]));
}

#[test]
fn focus_prune_keeps_the_member_just_focused_when_lpm_focus_names_another() {
    let project = TempProject::empty(
        r#"{"name":"mono","private":true,"workspaces":["packages/*","apps/*"]}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/unused/package.json",
        r#"{"name":"@acme/unused","version":"1.0.0"}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    project.write_file(
        "apps/admin/package.json",
        r#"{"name":"@acme/admin","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    project.write_file("apps/web/node_modules/marker.txt", "web");
    project.write_file("apps/admin/node_modules/marker.txt", "admin");
    project.write_file("packages/unused/node_modules/marker.txt", "unused");

    let out = lpm(&project)
        .env("LPM_FOCUS", "@acme/admin")
        .args(["workspace", "focus", "@acme/web", "--prune", "--json"])
        .output()
        .expect("run workspace focus with LPM_FOCUS override");
    assert!(
        out.status.success(),
        "workspace focus --prune failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let env: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(env["env_override_active"], serde_json::json!(true));
    assert!(
        project.path().join("apps/web/node_modules").is_dir(),
        "newly focused @acme/web node_modules must be preserved"
    );
    assert!(
        project.path().join("apps/admin/node_modules").is_dir(),
        "active LPM_FOCUS @acme/admin node_modules must be preserved"
    );
    assert!(
        !project.path().join("packages/unused/node_modules").exists(),
        "unrelated @acme/unused node_modules must still be pruned"
    );
}

#[test]
fn verify_without_targets_checks_only_the_focused_closure() {
    let project = TempProject::empty(
        r#"{"name":"suite","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","scripts":{"test":"node -e \"require('fs').writeFileSync('ran', 'ok')\""}}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","scripts":{"test":"node -e \"require('fs').writeFileSync('ran', 'bad')\""}}"#,
    );

    assert!(
        lpm(&project)
            .args(["install", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        lpm(&project)
            .args(["workspace", "focus", "web", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let verify_out = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run plain lpm verify with focus active");
    assert!(
        verify_out.status.success(),
        "plain verify with focus active must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );
    assert!(
        project.path().join("packages/web/ran").is_file(),
        "focused web test must run"
    );
    assert!(
        !project.path().join("packages/core/ran").exists(),
        "unfocused core test must not run"
    );
}

#[test]
fn verify_with_an_explicit_target_outside_focus_still_refuses() {
    let project = TempProject::empty(
        r#"{"name":"suite","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0"}"#,
    );

    assert!(
        lpm(&project)
            .args(["install", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        lpm(&project)
            .args(["workspace", "focus", "web", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let verify_out = lpm(&project)
        .args(["verify", "--filter", "core", "--json"])
        .output()
        .expect("run lpm verify --filter core outside focus");
    assert!(!verify_out.status.success());
    let env: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(
        env["error_code"],
        serde_json::json!("focus_excludes_target")
    );
}

#[test]
fn affected_ignores_base_branch_only_commits_and_sees_uncommitted_edits() {
    let project = TempProject::empty(
        r#"{"name":"root","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","scripts":{"x":"echo RAN-a"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","scripts":{"x":"echo RAN-b"}}"#,
    );

    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(project.path())
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);

    git(&["checkout", "-q", "-b", "feature"]);
    project.write_file("packages/a/feature.txt", "changed on feature");
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "change a on feature"]);

    git(&["checkout", "-q", "main"]);
    project.write_file("packages/b/main.txt", "changed only on main");
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "change b on main"]);

    git(&["checkout", "-q", "feature"]);

    let filter_out = lpm(&project)
        .args(["filter", "[main]", "--json"])
        .output()
        .expect("run lpm filter [main]");
    assert!(filter_out.status.success());
    let filter_env: serde_json::Value = serde_json::from_slice(&filter_out.stdout).unwrap();
    assert_eq!(filter_env["selected"], serde_json::json!(["a"]));

    let plan_out = lpm(&project)
        .args([
            "release",
            "plan",
            "--affected",
            "--base",
            "main",
            "--bump",
            "patch",
            "--json",
        ])
        .output()
        .expect("run lpm release plan --affected --base main");
    assert!(
        plan_out.status.success(),
        "release plan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr),
    );
    let plan_env: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    let planned_names: Vec<&str> = plan_env["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(planned_names, vec!["a"]);
}
