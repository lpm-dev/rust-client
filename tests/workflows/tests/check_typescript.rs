//! Workflow tests for the TypeScript readiness contract.
//!
//! Pins the source/docs parity bug fix:
//!
//! - `lpm doctor --json` now emits per-tsconfig checks with the codes
//!   `typescript_healthy`, `typescript_missing_for_tsconfig`, and
//!   `typescript_unavailable`. Doctor never runs a real type-check —
//!   only cheap reachability + dep-declaration checks.
//! - `lpm check`'s call-site preflight surfaces the missing-tsconfig
//!   and missing-typescript cases with LPM-formatted errors instead
//!   of letting tsc emit a less actionable message. The preflight is
//!   argument-aware: explicit `-p` / positional file targets bypass it.
//! - Unsupported `lpm.json > tools` keys (anything other than `oxlint`,
//!   `oxfmt`, and `rolldown`) emit a single warning per process invocation.

#[allow(unused_imports)]
use crate::support;

use support::assertions::parse_json_output;
use support::tool_fixtures::seed_fake_tsgo_engine;
use support::{TempProject, lpm, lpm_with_registry};

fn make_local_tool(project: &TempProject, rel_dir: &str, tool_name: &str, script: &str) {
    let bin_rel = if rel_dir.is_empty() {
        format!("node_modules/.bin/{tool_name}")
    } else {
        format!("{rel_dir}/node_modules/.bin/{tool_name}")
    };
    project.write_file(&bin_rel, script);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = project.path().join(&bin_rel);
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
}

fn make_local_tsc(project: &TempProject, rel_dir: &str) {
    // Create a fake tsc shim inside `<rel_dir>/node_modules/.bin/`.
    // We never spawn it — the predicate only checks file existence.
    make_local_tool(project, rel_dir, "tsc", "#!/bin/sh\nexit 0\n");
}

fn find_check_by_code<'a>(
    json: &'a serde_json::Value,
    code: &str,
) -> Option<&'a serde_json::Value> {
    json["checks"]
        .as_array()?
        .iter()
        .find(|c| c["code"].as_str() == Some(code))
}

// ─── lpm doctor: typescript_healthy ────────────────────────────────

#[test]
fn doctor_emits_typescript_healthy_when_local_tsc_resolves() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);
    make_local_tsc(&project, "");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let entry = find_check_by_code(&json, "typescript_healthy")
        .unwrap_or_else(|| panic!("expected typescript_healthy; got: {json}"));
    assert_eq!(entry["severity"].as_str(), Some("pass"));
    assert_eq!(entry["passed"].as_bool(), Some(true));
}

// ─── lpm doctor: typescript_unavailable, dep declared but not installed ──

#[test]
fn doctor_emits_typescript_unavailable_when_declared_but_not_installed() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        // Strip PATH so no system tsc is reachable — guarantees the
        // unavailable branch even on a developer machine.
        .env("PATH", "")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let entry = find_check_by_code(&json, "typescript_unavailable")
        .unwrap_or_else(|| panic!("expected typescript_unavailable; got: {json}"));
    assert_eq!(entry["severity"].as_str(), Some("fail"));
    assert!(
        entry["detail"]
            .as_str()
            .unwrap_or("")
            .contains("declared but not installed"),
        "detail should mention the declared-but-not-installed case; got: {}",
        entry["detail"]
    );
}

// ─── lpm doctor: typescript_unavailable, dep not declared ──────────

#[test]
fn doctor_emits_typescript_unavailable_when_dep_not_declared() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("PATH", "")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let entry = find_check_by_code(&json, "typescript_unavailable")
        .unwrap_or_else(|| panic!("expected typescript_unavailable; got: {json}"));
    assert_eq!(entry["severity"].as_str(), Some("fail"));
    assert!(
        entry["detail"]
            .as_str()
            .unwrap_or("")
            .contains("lpm install -D typescript"),
        "detail should suggest `lpm install -D typescript`; got: {}",
        entry["detail"]
    );
}

// ─── lpm doctor: silent when no tsconfig ───────────────────────────

#[test]
fn doctor_emits_no_typescript_check_when_no_tsconfig_anywhere() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("PATH", "")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    assert!(
        find_check_by_code(&json, "typescript_healthy").is_none()
            && find_check_by_code(&json, "typescript_missing_for_tsconfig").is_none()
            && find_check_by_code(&json, "typescript_unavailable").is_none(),
        "no tsconfig in tree must produce no TS check; got: {json}"
    );
}

// ─── lpm doctor: workspace-aware — per-member checks ───────────────

#[test]
fn doctor_emits_per_member_typescript_checks_in_workspace() {
    let project = TempProject::empty(
        r#"{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "devDependencies": {"typescript": "^5"}
        }"#,
    );

    // Two members: one with tsconfig (should fire), one without (silent).
    project.write_file("packages/app/package.json", r#"{"name":"@scope/app"}"#);
    project.write_file("packages/app/tsconfig.json", r#"{"compilerOptions": {}}"#);
    project.write_file("packages/lib/package.json", r#"{"name":"@scope/lib"}"#);

    // Local tsc at the root only — typescript is hoisted in the
    // common monorepo shape. Members walk up to find it.
    make_local_tsc(&project, "");

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let entries: Vec<_> = json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["code"].as_str() == Some("typescript_healthy"))
        .collect();
    // No root tsconfig, one member tsconfig — exactly one healthy entry.
    assert_eq!(
        entries.len(),
        1,
        "expected exactly one healthy entry for the member with tsconfig; got: {entries:?}"
    );
    assert!(
        entries[0]["detail"]
            .as_str()
            .unwrap_or("")
            .starts_with("packages/app:")
            || entries[0]["detail"]
                .as_str()
                .unwrap_or("")
                .contains("packages/app"),
        "detail should label the member path; got: {}",
        entries[0]["detail"]
    );
}

// ─── lpm check preflight: missing tsconfig ─────────────────────────

#[test]
fn check_preflight_errors_when_no_tsconfig_and_no_explicit_target() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    let output = lpm(&project)
        .args(["check"])
        .output()
        .expect("failed to run lpm check");

    assert!(
        !output.status.success(),
        "missing tsconfig must fail preflight; got success"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no tsconfig.json found"),
        "preflight error must mention missing tsconfig; got:\n{stderr}"
    );
}

// ─── lpm check preflight: explicit -p bypasses the tsconfig check ──

#[test]
fn check_preflight_skips_when_user_passes_explicit_project() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.test.json", r#"{"compilerOptions": {}}"#);

    let output = lpm(&project)
        // No tsc reachable — the spawn at run_tsc fails, but the
        // failure is the spawn-level "Is typescript installed?" hint,
        // NOT our preflight's "no tsconfig.json found in ..." error.
        .env("PATH", "")
        .args(["check", "--", "-p", "tsconfig.test.json"])
        .output()
        .expect("failed to run lpm check");

    assert!(!output.status.success(), "spawn fails without tsc on PATH");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("no tsconfig.json found"),
        "preflight must defer to tsc when -p is passed; got stderr:\n{stderr}"
    );
}

// ─── lpm check preflight: typescript missing entirely ──────────────

#[test]
fn check_preflight_errors_when_typescript_not_installed_or_declared() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);

    let output = lpm(&project)
        .env("PATH", "")
        .args(["check"])
        .output()
        .expect("failed to run lpm check");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("typescript not installed") && stderr.contains("lpm install -D typescript"),
        "preflight should suggest `lpm install -D typescript`; got:\n{stderr}"
    );
}

// ─── lpm check preflight: declared but not installed ───────────────

#[test]
fn check_preflight_errors_when_typescript_declared_but_not_installed() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);

    let output = lpm(&project)
        .env("PATH", "")
        .args(["check"])
        .output()
        .expect("failed to run lpm check");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("declared in package.json but not installed")
            && stderr.contains("lpm install"),
        "preflight should distinguish declared-vs-not-declared; got:\n{stderr}"
    );
}

// ─── lpm check --engine tsgo: local shim + noEmit contract ───────

#[test]
fn check_tsgo_engine_uses_seeded_managed_engine_with_no_emit() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);
    seed_fake_tsgo_engine(
        &project,
        "#!/bin/sh\nprintf '%s\n' \"$@\" > .tsgo-args.txt\nexit 0\n",
    );

    let output = lpm(&project)
        .env("PATH", "")
        .args(["check", "--engine", "tsgo"])
        .output()
        .expect("failed to run lpm check --engine tsgo");

    assert!(
        output.status.success(),
        "seeded managed tsgo should satisfy lpm check; stderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let args = std::fs::read_to_string(project.path().join(".tsgo-args.txt"))
        .expect("expected tsgo shim to capture args");
    assert!(
        args.lines().any(|line| line == "--noEmit"),
        "lpm check must preserve no-emit semantics for tsgo; got args:\n{args}"
    );
}

// ─── lpm.json > tools.<unsupported>: warns once on tool command ────

#[test]
fn unsupported_tool_pin_emits_warning_on_tool_command() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);
    project.write_file(
        "lpm.json",
        r#"{"tools": {"typescript": "5.4.0", "oxfmt": "0.83.0"}}"#,
    );
    make_local_tsc(&project, "");

    let output = lpm(&project)
        .args(["check"])
        .output()
        .expect("failed to run lpm check");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("tools.typescript ignored")
            || stderr.contains("tools.typescript")
                && stderr.contains("ignored")
                && stderr.contains("oxlint")
                && stderr.contains("oxfmt"),
        "expected unsupported-tools warning naming the offending key + supported set; got:\n{stderr}"
    );
}

#[test]
fn unsupported_tool_pin_silent_when_only_supported_keys() {
    let project = TempProject::empty(
        r#"{"name": "test", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);
    project.write_file(
        "lpm.json",
        r#"{"tools": {"oxlint": "1.58.0", "oxfmt": "0.83.0"}}"#,
    );
    make_local_tsc(&project, "");

    let output = lpm(&project)
        .args(["check"])
        .output()
        .expect("failed to run lpm check");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("ignored — only"),
        "no warning expected when tools.* keys are all plugin-backed; got:\n{stderr}"
    );
}

#[cfg(unix)]
fn seed_recording_tsc(project: &TempProject) {
    make_local_tool(
        project,
        "",
        "tsc",
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > .check-args.txt\nprintf 'compiler output\\n'\nexit 0\n",
    );
}

#[cfg(unix)]
#[test]
fn check_preserves_build_as_the_first_compiler_argument() {
    for engine in ["tsc", "tsgo"] {
        let project = TempProject::empty(r#"{"name":"build-check"}"#);
        project.write_file("tsconfig.json", "{}");
        let script =
            "#!/bin/sh\n[ \"$1\" = --build ] || exit 7\nprintf '%s\\n' \"$@\" > .check-args.txt\n";
        make_local_tool(&project, "", "tsc", script);
        seed_fake_tsgo_engine(&project, script);
        let output = lpm(&project)
            .args(["check", "--engine", engine, "--", "--build"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            project
                .read_file(".check-args.txt")
                .lines()
                .any(|arg| arg == "--noEmit")
        );
    }
}

#[cfg(unix)]
#[test]
fn check_help_version_and_invalid_options_reach_the_compiler_without_a_config() {
    let project = TempProject::empty(r#"{"name":"compiler-options"}"#);
    seed_recording_tsc(&project);
    for args in [
        vec!["--help"],
        vec!["--version"],
        vec!["--all"],
        vec!["-p"],
        vec!["--pretty", "false"],
    ] {
        let output = lpm(&project)
            .args(["check", "--"])
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("compiler output"));
    }
}

#[cfg(unix)]
#[test]
fn check_bare_nested_invocation_finds_an_ancestor_project_config() {
    let project = TempProject::empty(r#"{"name":"ancestor-config"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("src/nested/entry.ts", "export const x=1");
    seed_recording_tsc(&project);
    let output = lpm(&project)
        .current_dir(project.path().join("src/nested"))
        .arg("check")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn check_single_json_captures_diagnostics_and_preserves_compiler_exit_code() {
    let project = TempProject::empty(r#"{"name":"failed-check"}"#);
    project.write_file("tsconfig.json", "{}");
    make_local_tool(
        &project,
        "",
        "tsc",
        "#!/bin/sh\nprintf 'type error\\n'\nprintf 'details\\n' >&2\nexit 7\n",
    );
    let output = lpm(&project).args(["check", "--json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(7));
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON envelope");
    assert_eq!(value["members"][0]["exit_code"], 7);
    assert!(
        value["members"][0]["stdout"]
            .as_str()
            .unwrap()
            .contains("type error")
    );
    insta::assert_json_snapshot!("check_single_failure", value, {".duration_ms" => "[duration]", ".members[].duration_ms" => "[duration]"});
}

#[cfg(unix)]
#[test]
fn check_no_emit_wins_over_forwarded_flags_responses_and_dangling_values() {
    let project = TempProject::empty(r#"{"name":"no-emit"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("inner.args", "--noEmit false\n");
    project.write_file("outer.args", "@inner.args\n");
    project.write_file("compiler.cjs", r#"
const fs=require('fs');let noEmit=false;
function parse(args){for(let i=0;i<args.length;i++){
 const a=args[i]; if(a.startsWith('@')) {parse(fs.readFileSync(a.slice(1),'utf8').trim().split(/\s+/));continue;}
 const key=a.replace(/^--?/,'').toLowerCase();
 if(key==='outdir'){i++;continue;}
 if(key==='noemit') {const v=args[i+1];noEmit=v!=='false'&&v!=='null';if(['true','false','null'].includes(v))i++;}
}}
parse(process.argv.slice(2)); if(!noEmit) fs.writeFileSync('unexpected.js','emitted');
"#);
    make_local_tool(
        &project,
        "",
        "tsc",
        "#!/bin/sh\nexec node compiler.cjs \"$@\"\n",
    );
    let cases: &[&[&str]] = &[
        &["--noEmit", "false"],
        &["--NoEmit", "null"],
        &["-noemit", "false"],
        &["@outer.args"],
        &["--noEmit", "false", "--outDir"],
    ];
    for args in cases {
        let output = lpm(&project)
            .args(["check", "--"])
            .args(*args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !project.file_exists("unexpected.js"),
            "{args:?} enabled output"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_rejects_writing_and_server_modes_before_starting_a_compiler() {
    let project = TempProject::empty(r#"{"name":"finite-check"}"#);
    project.write_file("tsconfig.json", "{}");
    seed_recording_tsc(&project);
    for args in [
        vec!["check", "--", "--init"],
        vec!["check", "--", "--build", "--clean"],
        vec!["check", "--engine", "tsgo", "--", "--api"],
        vec!["check", "--engine", "tsgo", "--", "--lsp"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(!output.status.success(), "{args:?} was allowed");
        assert!(
            !project.file_exists(".check-args.txt"),
            "{args:?} started the compiler"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_json_watch_admission_respects_case_values_and_response_frames() {
    let project = TempProject::empty(r#"{"name":"watch-check"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("watch.args", "--WaTcH true\n");
    project.write_file("value.args", "--outDir\n");
    seed_recording_tsc(&project);
    let cases: &[(&[&str], bool)] = &[
        (&["--watch"], false),
        (&["-W"], false),
        (&["@watch.args"], false),
        (&["--watch", "false"], true),
        (&["--watch", "true", "--watch", "null"], true),
        (&["--outDir", "--watch"], true),
        (&["@value.args", "--watch"], false),
        (&["--watch", "--help"], true),
        (&["--watch", "--version"], true),
    ];
    for (args, allowed) in cases {
        let _ = std::fs::remove_file(project.path().join(".check-args.txt"));
        let output = lpm(&project)
            .args(["check", "--json", "--"])
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            *allowed,
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(project.file_exists(".check-args.txt"), *allowed, "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn check_does_not_execute_a_compiler_from_an_unrelated_ancestor() {
    let project = TempProject::empty(r#"{"name":"unrelated"}"#);
    seed_recording_tsc(&project);
    project.write_file("nested/package.json", r#"{"name":"actual-project"}"#);
    project.write_file("nested/tsconfig.json", "{}");
    let output = lpm(&project)
        .current_dir(project.path().join("nested"))
        .env("PATH", "")
        .arg("check")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!project.file_exists("nested/.check-args.txt"));
}

#[cfg(unix)]
#[test]
fn check_response_snapshots_do_not_strip_a_second_content_bom() {
    let project = TempProject::empty(r#"{"name":"response-bom"}"#);
    project.write_file("args.txt", "\u{feff}\u{feff}--watch\n");
    project.write_file("compiler.cjs", r#"
const fs=require('fs');const arg=process.argv.find(a=>a.startsWith('@'));const text=fs.readFileSync(arg.slice(1),'utf8').replace(/^\uFEFF/,'');if(text.replace(/^[\x00-\x20]*/, '').startsWith('--watch'))process.exit(9);
"#);
    make_local_tool(
        &project,
        "",
        "tsc",
        "#!/bin/sh\nexec node compiler.cjs \"$@\"\n",
    );
    let text = "\u{feff}--watch\n";
    let utf16_le = [
        vec![0xff, 0xfe],
        text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    ]
    .concat();
    let utf16_be = [
        vec![0xfe, 0xff],
        text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
    ]
    .concat();
    for bytes in [
        "\u{feff}\u{feff}--watch\n".as_bytes().to_vec(),
        utf16_le,
        utf16_be,
    ] {
        std::fs::write(project.path().join("args.txt"), bytes).unwrap();
        let output = lpm(&project)
            .args(["check", "--json", "--", "@args.txt"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "a content BOM must not become a watch flag: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[cfg(unix)]
#[test]
fn check_snapshots_response_files_before_starting_the_compiler() {
    let project = TempProject::empty(r#"{"name":"response-capture"}"#);
    project.write_file("outer.args", "@nested.args");
    project.write_file("nested.args", "--watch false");
    project.write_file("compiler.cjs", r#"
const fs=require('fs');fs.writeFileSync('outer.args','--watch true');const seen=[];
function read(args) {for (const a of args) {if(!a.startsWith('@'))continue;const path=a.slice(1);const text=fs.readFileSync(path,'utf8');seen.push({path,text});read([...text.matchAll(/"([^"]*)"|([^\s]+)/g)].map(m=>m[1]??m[2]));}}
read(process.argv.slice(2));fs.writeFileSync('.response-seen.json',JSON.stringify(seen));
"#);
    make_local_tool(
        &project,
        "",
        "tsc",
        "#!/bin/sh\nexec node compiler.cjs \"$@\"\n",
    );
    let output = lpm(&project)
        .args(["check", "--json", "--", "@outer.args"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let seen: serde_json::Value =
        serde_json::from_str(&project.read_file(".response-seen.json")).unwrap();
    let seen = seen.as_array().unwrap();
    assert_eq!(
        seen.len(),
        2,
        "the compiler must read the captured nested frame"
    );
    assert_eq!(seen[1]["text"].as_str().unwrap().trim(), "--watch false");
    for file in seen {
        assert!(
            !std::path::Path::new(file["path"].as_str().unwrap()).exists(),
            "temporary responses must be cleaned after execution"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_rejects_recursive_and_oversized_responses_without_starting_the_compiler() {
    let project = TempProject::empty(r#"{"name":"response-limits"}"#);
    seed_recording_tsc(&project);
    project.write_file("cycle.args", "@cycle.args\n");
    project.write_file("large.args", &" ".repeat(4 * 1024 * 1024 + 1));
    for name in ["cycle.args", "large.args"] {
        let output = lpm(&project)
            .args(["check", "--json", "--", &format!("@{name}")])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{name} was accepted");
        assert!(!project.file_exists(".check-args.txt"));
    }
}

#[cfg(unix)]
#[test]
fn doctor_does_not_mark_a_nonexecutable_local_compiler_healthy() {
    use std::os::unix::fs::PermissionsExt;
    let project = TempProject::empty(
        r#"{"name":"nonexecutable-compiler","devDependencies":{"typescript":"6"}}"#,
    );
    project.write_file("tsconfig.json", "{}");
    make_local_tsc(&project, "");
    std::fs::set_permissions(
        project.path().join("node_modules/.bin/tsc"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("PATH", "")
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let value = parse_json_output(&output.stdout);
    assert!(
        find_check_by_code(&value, "typescript_unavailable").is_some(),
        "{value}"
    );
    assert!(find_check_by_code(&value, "typescript_healthy").is_none());
}

#[cfg(unix)]
#[test]
fn check_rejects_unrepresentable_nested_response_snapshot_paths() {
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStringExt;
    let project = TempProject::empty(r#"{"name":"snapshot-paths"}"#);
    seed_recording_tsc(&project);
    project.write_file("outer.args", "@inner.args\n");
    project.write_file("inner.args", "--help\n");
    #[cfg(target_os = "linux")]
    let names = [
        std::ffi::OsString::from("quote\" and space"),
        std::ffi::OsString::from_vec(b"invalid-\xff".to_vec()),
    ];
    #[cfg(not(target_os = "linux"))]
    let names = [std::ffi::OsString::from("quote\" and space")];
    for name in names {
        let temp = project.path().join(name);
        std::fs::create_dir(&temp).unwrap();
        let _ = std::fs::remove_file(project.path().join(".check-args.txt"));
        let output = lpm(&project)
            .env("TMPDIR", &temp)
            .args(["check", "--json", "--", "@outer.args"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "unrepresentable path was accepted: {}",
            temp.display()
        );
        assert!(!project.file_exists(".check-args.txt"));
    }
}

#[cfg(windows)]
#[test]
fn check_prefers_windows_cmd_shims_and_captures_their_exit_code() {
    let project = TempProject::empty(r#"{"name":"windows-check"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("node_modules/.bin/tsc", "#!/bin/sh\nexit 9\n");
    project.write_file(
        "node_modules/.bin/tsc.cmd",
        "@echo off\r\necho cmd-shim>cmd-shim.txt\r\nexit /b 7\r\n",
    );
    let output = lpm(&project).args(["check", "--json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(7));
    let value = parse_json_output(&output.stdout);
    assert_eq!(value["members"][0]["exit_code"], 7);
    assert_eq!(project.read_file("cmd-shim.txt").trim(), "cmd-shim");
}

#[cfg(unix)]
#[test]
fn check_workspace_watch_requires_exactly_one_selected_member() {
    let project = TempProject::empty(r#"{"name":"root","workspaces":["packages/*"]}"#);
    project.write_file("packages/a/package.json", r#"{"name":"a"}"#);
    project.write_file("packages/b/package.json", r#"{"name":"b"}"#);
    seed_recording_tsc(&project);
    let cases: &[(&[&str], bool)] = &[
        (&["--all"], false),
        (&["--filter", "a"], true),
        (&["--filter", "missing"], false),
    ];
    for (selection, allowed) in cases {
        let output = lpm(&project)
            .arg("check")
            .args(*selection)
            .args(["--", "--watch"])
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            *allowed,
            "{selection:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(project.file_exists("packages/a/.check-args.txt"));
    assert!(!project.file_exists("packages/b/.check-args.txt"));
}

#[cfg(unix)]
#[test]
fn check_and_doctor_resolve_relative_path_from_each_workspace_member() {
    use std::os::unix::fs::PermissionsExt;
    let project = TempProject::empty(r#"{"name":"root","workspaces":["packages/*"]}"#);
    for name in ["a", "b"] {
        project.write_file(
            &format!("packages/{name}/package.json"),
            &format!(r#"{{"name":"{name}"}}"#),
        );
        project.write_file(&format!("packages/{name}/tsconfig.json"), "{}");
    }
    {
        let path = "packages/a/bin/tsc";
        project.write_file(
            path,
            "#!/bin/sh\nprintf 'member compiler' > compiler-seen.txt\nexit 0\n",
        );
        std::fs::set_permissions(
            project.path().join(path),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let output = lpm(&project)
        .env("PATH", "bin:/usr/bin:/bin")
        .args(["check", "--all", "--json"])
        .output()
        .unwrap();
    let value = parse_json_output(&output.stdout);
    let members = value["members"].as_array().unwrap();
    assert_eq!(
        members.iter().find(|m| m["name"] == "a").unwrap()["exit_code"],
        0,
        "{value}"
    );
    assert!(
        members.iter().find(|m| m["name"] == "b").unwrap()["exit_code"].is_null(),
        "{value}"
    );
    assert!(project.file_exists("packages/a/compiler-seen.txt"));
    assert!(!project.file_exists("packages/b/compiler-seen.txt"));
    project.write_file("bin/tsc", "#!/bin/sh\nexit 0\n");
    std::fs::set_permissions(
        project.path().join("bin/tsc"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .env("PATH", "bin:/usr/bin:/bin")
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let value = parse_json_output(&output.stdout);
    assert!(
        find_check_by_code(&value, "typescript_unavailable").is_some(),
        "{value}"
    );
    assert!(
        find_check_by_code(&value, "typescript_missing_for_tsconfig").is_some(),
        "{value}"
    );
}

#[test]
fn check_reports_a_response_file_that_is_a_directory_as_a_file_problem() {
    let project = TempProject::empty(r#"{"name":"check-response-dir"}"#);
    std::fs::create_dir_all(project.path().join("args.d")).unwrap();

    let output = lpm(&project)
        .args(["check", "--json", "--", "@args.d"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let value = parse_json_output(&output.stdout);
    assert_eq!(value["error_code"], "io", "{value}");
    // Windows refuses to open a directory as a file, so there lpm reports
    // the response file as unreadable instead.
    if cfg!(unix) {
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|error| error.contains("response file is not a regular file")),
            "{value}"
        );
    }
}

#[test]
fn check_does_not_prepare_tsgo_when_every_response_file_is_invalid() {
    let project = TempProject::empty(r#"{"name":"root","workspaces":["packages/*"]}"#);
    project.write_file("packages/a/package.json", r#"{"name":"a"}"#);
    let output = lpm(&project)
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .args([
            "check",
            "--all",
            "--engine",
            "tsgo",
            "--json",
            "--",
            "@missing.args",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let value = parse_json_output(&output.stdout);
    assert!(
        value["members"][0]["error"]
            .as_str()
            .unwrap()
            .contains("missing.args"),
        "{value}"
    );
    assert_eq!(value["members"][0]["error_code"], "io", "{value}");
    assert!(
        !project.home().join(".lpm/engines/tsgo").exists(),
        "invalid arguments must not prepare or download tsgo"
    );
}

#[cfg(unix)]
#[test]
fn check_uses_lpm_json_default_engine_and_allows_cli_override() {
    let project = TempProject::empty(r#"{"name":"check-engine-cfg","version":"1.0.0"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("lpm.json", r#"{"check":{"engine":"tsgo"}}"#);
    make_local_tool(&project, "", "tsc", "#!/bin/sh\necho tsc > engine-used\n");
    seed_fake_tsgo_engine(&project, "#!/bin/sh\necho tsgo > engine-used\n");

    lpm(&project).args(["check"]).assert().success();
    assert_eq!(project.read_file("engine-used").trim(), "tsgo");

    lpm(&project)
        .args(["check", "--engine", "tsc"])
        .assert()
        .success();
    assert_eq!(project.read_file("engine-used").trim(), "tsc");
}

#[cfg(unix)]
#[test]
fn check_auto_detects_tsgo_for_typescript_v7_and_keeps_tsc_for_v5() {
    let project_v7 = TempProject::empty(
        r#"{"name":"ts7-auto","version":"1.0.0","devDependencies":{"typescript":"^7.1.0"}}"#,
    );
    project_v7.write_file("tsconfig.json", "{}");
    make_local_tool(
        &project_v7,
        "",
        "tsc",
        "#!/bin/sh\necho tsc > engine-used\n",
    );
    seed_fake_tsgo_engine(&project_v7, "#!/bin/sh\necho tsgo > engine-used\n");

    lpm(&project_v7).args(["check"]).assert().success();
    assert_eq!(project_v7.read_file("engine-used").trim(), "tsgo");

    project_v7.write_file(
        "node_modules/typescript/package.json",
        r#"{"name":"typescript","version":"7.99.0"}"#,
    );
    lpm(&project_v7).args(["check"]).assert().success();
    assert_eq!(project_v7.read_file("engine-used").trim(), "tsc");

    lpm(&project_v7)
        .args(["check", "--engine", "tsc"])
        .assert()
        .success();
    assert_eq!(project_v7.read_file("engine-used").trim(), "tsc");

    let project_v5 = TempProject::empty(
        r#"{"name":"ts5-auto","version":"1.0.0","devDependencies":{"typescript":"^5.9.0"}}"#,
    );
    project_v5.write_file("tsconfig.json", "{}");
    make_local_tool(
        &project_v5,
        "",
        "tsc",
        "#!/bin/sh\necho tsc > engine-used\n",
    );
    seed_fake_tsgo_engine(&project_v5, "#!/bin/sh\necho tsgo > engine-used\n");

    lpm(&project_v5).args(["check"]).assert().success();
    assert_eq!(project_v5.read_file("engine-used").trim(), "tsc");
}

#[cfg(unix)]
#[test]
fn check_incremental_manages_tsbuildinfo_cache_and_respects_explicit_flags() {
    let project = TempProject::empty(r#"{"name":"check-incr","version":"1.0.0"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("tsconfig.test.json", "{}");
    let recorder = "#!/bin/sh\nprintf '%s\\n' \"$@\" > .recorded-args\n";
    make_local_tool(&project, "", "tsc", recorder);
    seed_fake_tsgo_engine(&project, recorder);

    lpm(&project).args(["check", "-i"]).assert().success();
    let args_tsc: Vec<String> = project
        .read_file(".recorded-args")
        .lines()
        .map(str::to_owned)
        .collect();
    let idx = args_tsc
        .iter()
        .position(|a| a == "--tsBuildInfoFile")
        .expect("-i must inject --tsBuildInfoFile");
    let tsc_cache_file = args_tsc[idx + 1].clone();
    assert!(
        tsc_cache_file.contains(".lpm/cache/check/") && tsc_cache_file.ends_with(".tsbuildinfo"),
        "unexpected cache path: {tsc_cache_file}"
    );
    assert!(project.path().join(".lpm/cache/check").is_dir());
    assert!(project.path().join(".lpm/.gitignore").is_file());

    lpm(&project)
        .args(["check", "-i", "-p", "tsconfig.test.json"])
        .assert()
        .success();
    let args_test: Vec<String> = project
        .read_file(".recorded-args")
        .lines()
        .map(str::to_owned)
        .collect();
    let idx_test = args_test
        .iter()
        .position(|a| a == "--tsBuildInfoFile")
        .unwrap();
    assert_ne!(args_test[idx_test + 1], tsc_cache_file);

    lpm(&project)
        .args(["check", "--engine", "tsgo", "-i"])
        .assert()
        .success();
    let args_tsgo: Vec<String> = project
        .read_file(".recorded-args")
        .lines()
        .map(str::to_owned)
        .collect();
    let idx_tsgo = args_tsgo
        .iter()
        .position(|a| a == "--tsBuildInfoFile")
        .unwrap();
    assert_ne!(args_tsgo[idx_tsgo + 1], tsc_cache_file);

    lpm(&project)
        .args(["check", "-i", "--tsBuildInfoFile", "custom.tsbuildinfo"])
        .assert()
        .success();
    let args_custom: Vec<String> = project
        .read_file(".recorded-args")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        args_custom
            .iter()
            .filter(|a| a.as_str() == "--tsBuildInfoFile")
            .count(),
        1
    );
    assert!(args_custom.iter().any(|a| a == "custom.tsbuildinfo"));

    for extra in [vec!["--incremental", "false"], vec!["-i", "--help"]] {
        lpm(&project).arg("check").args(&extra).assert().success();
        let recorded = project.read_file(".recorded-args");
        assert!(
            !recorded.contains("--tsBuildInfoFile"),
            "{extra:?} should not inject --tsBuildInfoFile:\n{recorded}"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_rejects_unapproved_tsgo_pin_from_lpm_json() {
    let project = TempProject::empty(r#"{"name":"tsgo-pin","version":"1.0.0"}"#);
    project.write_file("tsconfig.json", "{}");
    project.write_file("lpm.json", r#"{"tools":{"tsgo":"99.0.0"}}"#);

    let output = lpm(&project)
        .args(["check", "--engine", "tsgo", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "engine", "{envelope}");
}

#[cfg(unix)]
#[test]
fn workspace_tsgo_groups_compatible_members_into_one_invocation_and_attributes_errors() {
    let project =
        TempProject::empty(r#"{"name":"grouped-ws","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "tsconfig.base.json",
        r#"{"compilerOptions":{"strict":true,"target":"ES2022"}}"#,
    );
    for pkg in ["a", "b", "c"] {
        project.write_file(
            &format!("packages/{pkg}/package.json"),
            &format!(r#"{{"name":"@ws/{pkg}","version":"1.0.0"}}"#),
        );
        project.write_file(
            &format!("packages/{pkg}/tsconfig.json"),
            r#"{"extends":"../../tsconfig.base.json","include":["src/**/*"]}"#,
        );
        project.write_file(
            &format!("packages/{pkg}/src/index.ts"),
            &format!("export const {pkg} = 1;\n"),
        );
    }

    // Fake tsgo script records each invocation count and emits an error only for packages/a.
    let log_path = project.path().join(".tsgo-calls.log");
    let fail_flag = project.path().join(".fail-a");
    let script = format!(
        "#!/bin/sh\necho \"call\" >> \"{}\"\nif [ -f \"{}\" ]; then\n  printf 'packages/a/src/index.ts(1,14): error TS2322: Type string is not assignable to number.\\n'\n  exit 2\nfi\nexit 0\n",
        log_path.display(),
        fail_flag.display(),
    );
    seed_fake_tsgo_engine(&project, &script);

    // Default run (without --grouped) runs each member individually to preserve isolation.
    let default_out = lpm(&project)
        .args(["check", "--all", "--engine", "tsgo", "--json"])
        .output()
        .unwrap();
    assert!(
        default_out.status.success(),
        "default check should pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&default_out.stdout),
        String::from_utf8_lossy(&default_out.stderr),
    );
    assert_eq!(
        project.read_file(".tsgo-calls.log").lines().count(),
        3,
        "default check without --grouped should run 3 isolated tsgo calls"
    );
    let _ = std::fs::remove_file(project.path().join(".tsgo-calls.log"));

    // Opt-in --grouped passing run: all 3 compatible members checked in 1 tsgo invocation.
    let pass_out = lpm(&project)
        .args(["check", "--all", "--engine", "tsgo", "--grouped", "--json"])
        .output()
        .unwrap();
    assert!(
        pass_out.status.success(),
        "grouped check should pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr),
    );
    let calls = project.read_file(".tsgo-calls.log");
    assert_eq!(
        calls.lines().count(),
        1,
        "3 compatible members should run in 1 grouped tsgo call, got:\n{calls}"
    );
    let pass_json = parse_json_output(&pass_out.stdout);
    assert_eq!(pass_json["succeeded"], 3, "{pass_json:#}");
    assert_eq!(pass_json["failed"], 0, "{pass_json:#}");

    // Failing run: error in packages/a attributes failure only to @ws/a.
    project.write_file(".fail-a", "1");
    let fail_out = lpm(&project)
        .args(["check", "--all", "--engine", "tsgo", "--grouped", "--json"])
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    let fail_json = parse_json_output(&fail_out.stdout);
    assert_eq!(fail_json["succeeded"], 2, "{fail_json:#}");
    assert_eq!(fail_json["failed"], 1, "{fail_json:#}");
    let results = fail_json["members"].as_array().unwrap();
    let a = results.iter().find(|r| r["name"] == "@ws/a").unwrap();
    let b = results.iter().find(|r| r["name"] == "@ws/b").unwrap();
    let c = results.iter().find(|r| r["name"] == "@ws/c").unwrap();
    assert_eq!(a["success"], false, "{a:#}");
    assert!(
        a["stdout"].as_str().unwrap_or("").contains("TS2322"),
        "{a:#}"
    );
    assert_eq!(b["success"], true, "{b:#}");
    assert_eq!(c["success"], true, "{c:#}");

    // Generated temporary tsconfig must be cleaned up.
    let check_cache = project.path().join(".lpm/cache/check");
    if check_cache.exists() {
        let leftover: Vec<_> = std::fs::read_dir(&check_cache)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tsconfig.json"))
            .collect();
        assert!(
            leftover.is_empty(),
            "temporary grouped tsconfig should be removed after check: {leftover:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_solution_tsconfig_prepends_build_and_handles_incremental_help_and_old_tsc() {
    let project = TempProject::empty(
        r#"{"name":"solution-check","version":"1.0.0","devDependencies":{"typescript":"^5.6.0"}}"#,
    );
    project.write_file(
        "tsconfig.json",
        r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}]}"#,
    );
    project.write_file(
        "tsconfig.app.json",
        r#"{"compilerOptions":{"noEmit":true}}"#,
    );
    make_local_tool(
        &project,
        "",
        "tsc",
        r#"#!/bin/sh
echo "$@" > .tsc-args.log
if [ -f .simulate-old-tsc ]; then
  echo "error TS5072: Option 'noEmit' cannot be specified with option 'build'." >&2
  exit 1
fi
for arg in "$@"; do
  if [ "$arg" = "--version" ]; then
    echo "Version 5.6.0"
    exit 0
  fi
done
exit 0
"#,
    );

    // 1. Solution tsconfig automatically prepends --build.
    let out = lpm(&project).args(["check"]).output().unwrap();
    assert!(
        out.status.success(),
        "solution check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let logged = project.read_file(".tsc-args.log");
    assert!(
        logged.starts_with("--build ") && logged.contains("--noEmit"),
        "expected --build ... --noEmit, got: {logged}"
    );

    // 2. `--version` does not claim typecheck passed.
    let ver = lpm(&project).args(["check", "--version"]).output().unwrap();
    assert!(ver.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    let ver_stderr = String::from_utf8_lossy(&ver.stderr);
    assert!(
        !ver_stdout.contains("Typecheck passed") && !ver_stderr.contains("Typecheck passed"),
        "must not print typecheck passed on --version:\nstdout: {ver_stdout}\nstderr: {ver_stderr}"
    );

    // 3. `-i -- -p tsconfig.app.json` forwards both --incremental and -p.
    let inc = lpm(&project)
        .args(["check", "-i", "--", "-p", "tsconfig.app.json"])
        .output()
        .unwrap();
    assert!(
        inc.status.success(),
        "check -i -- -p failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inc.stdout),
        String::from_utf8_lossy(&inc.stderr)
    );
    let inc_logged = project.read_file(".tsc-args.log");
    assert!(
        inc_logged.contains("--incremental") && inc_logged.contains("-p tsconfig.app.json"),
        "expected --incremental and -p tsconfig.app.json, got: {inc_logged}"
    );

    // 4. TS < 5.6 rejecting `-b --noEmit` produces clear actionable error.
    project.write_file(".simulate-old-tsc", "1");
    let old = lpm(&project).args(["check"]).output().unwrap();
    assert!(!old.status.success());
    let old_stderr = String::from_utf8_lossy(&old.stderr);
    assert!(
        old_stderr.contains("TypeScript < 5.6") && old_stderr.contains("--build --noEmit"),
        "expected clear TS < 5.6 error, got:\n{old_stderr}"
    );
}

#[cfg(unix)]
#[test]
fn check_and_exec_without_node_on_path_report_actionable_runtime_error() {
    let project = TempProject::empty(
        r#"{"name": "no-node-check", "version": "1.0.0", "devDependencies": {"typescript": "^5"}}"#,
    );
    project.write_file("tsconfig.json", r#"{"compilerOptions": {}}"#);
    make_local_tool(
        &project,
        "",
        "tsc",
        "#!/usr/bin/env node\nconsole.log('ok')\n",
    );

    let empty_path = tempfile::tempdir().unwrap();
    let check_json = lpm(&project)
        .env("PATH", empty_path.path())
        .args(["check", "--json"])
        .output()
        .expect("run lpm check --json without node");
    assert!(!check_json.status.success());
    let envelope = parse_json_output(&check_json.stdout);
    assert_eq!(envelope["success"], false, "{envelope}");
    assert_eq!(envelope["error_code"], "runtime", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap_or("")
            .contains("lpm use node@22"),
        "expected lpm use node@22 hint in JSON error: {envelope}"
    );
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error": "runtime error: `node` is required to run lpm check (tsc), but no Node.js binary was found on PATH. Install Node via `lpm use node@22` or ensure `node` is on PATH.",
      "error_code": "runtime"
    }
    "#);

    let exec_out = lpm(&project)
        .env("PATH", empty_path.path())
        .args(["exec", "tsc"])
        .output()
        .expect("run lpm exec tsc without node");
    assert!(!exec_out.status.success());
    let exec_stderr = String::from_utf8_lossy(&exec_out.stderr);
    assert!(
        exec_stderr.contains("lpm use node@22"),
        "lpm exec without node must report actionable hint, got:\n{exec_stderr}"
    );
}
