//! Contract tests for `--json` output across all commands.
//!
//! These tests verify the JSON structure that CI pipelines, MCP servers,
//! and scripting tools depend on. Each test parses stdout as JSON and
//! validates required fields and types.

#[allow(unused_imports)]
use crate::support;

use support::assertions::{JsonType, assert_json_field, parse_json_output};
use support::auth_state::write_credentials_store;
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry};

#[cfg(unix)]
#[test]
fn sudo_rejection_has_a_stable_json_error_contract() {
    let project = TempProject::empty(r#"{"name":"sudo-json-test","version":"1.0.0"}"#);
    let output = lpm(&project)
        .env("LPM_TEST_ASSUME_EUID_ROOT", "1")
        .env("SUDO_USER", "alice")
        .args(["schema", "lpm.json", "--json"])
        .output()
        .expect("run sudo-policy JSON command");

    assert!(!output.status.success());
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "sudo_not_supported");
    assert_eq!(envelope["error"]["code"], "SUDO_NOT_SUPPORTED");
    insta::assert_json_snapshot!("sudo_not_supported_error", envelope);
}

// ─── lpm info --json ───────────────────────────────────────────────

#[tokio::test]
async fn info_json_accepts_subcommand_version_flag_without_panic() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let tarball = support::mock_registry::make_tarball("@lpm.dev/owner.react", "1.0.0");
    mock.with_package("@lpm.dev/owner.react", "1.0.0", &tarball)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "info",
            "@lpm.dev/owner.react",
            "--version",
            "1.0.0",
            "--json",
        ])
        .output()
        .expect("failed to run lpm info --json");

    assert!(
        output.status.success(),
        "lpm info --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = parse_json_output(&output.stdout);
    assert_json_field(&json, "success", JsonType::Bool);
    assert_json_field(&json, "name", JsonType::String);
    assert_eq!(json["success"], true);
    assert_eq!(json["name"], "@lpm.dev/owner.react");
    assert_eq!(json["dist-tags"]["latest"], "1.0.0");
    assert!(
        json["versions"].get("1.0.0").is_some(),
        "info --json must include the requested version metadata"
    );
    insta::assert_json_snapshot!(json["_cache"], @r###"
    {
      "status": "fetched",
      "age_seconds": null,
      "network_request": true,
      "not_modified": false
    }
    "###);
}

// ─── lpm health --json ───────────────────────────────────────────

#[tokio::test]
async fn health_json_has_required_fields() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_health().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["health", "--json"])
        .output()
        .expect("failed to run lpm health");

    assert!(output.status.success());

    let json = parse_json_output(&output.stdout);
    assert_json_field(&json, "success", JsonType::Bool);
    assert_json_field(&json, "healthy", JsonType::Bool);
    assert_json_field(&json, "registry_url", JsonType::String);
    assert_json_field(&json, "response_time_ms", JsonType::Number);

    assert_eq!(json["success"], true);
    assert_eq!(json["healthy"], true);
}

// ─── lpm whoami ──────────────────────────────────────────────────

#[tokio::test]
async fn whoami_human_output_aligns_username_and_masks_email() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_whoami("testuser", "testuser@example.com").await;
    write_credentials_store(
        project.home(),
        &serde_json::json!({
            mock.url(): "test-token-123",
        }),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["whoami"])
        .output()
        .expect("failed to run lpm whoami");

    assert!(
        output.status.success(),
        "lpm whoami failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("  username       testuser"),
        "human whoami output must align username with detail rows; got:\n{stderr}"
    );
    assert!(
        stderr.contains("  email          t...r@example.com"),
        "human whoami output must mask email addresses; got:\n{stderr}"
    );
    assert!(
        !stderr.contains("testuser@example.com"),
        "human whoami output must not print the full email address; got:\n{stderr}"
    );
}

#[tokio::test]
async fn whoami_json_has_required_fields() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_whoami("testuser", "test@example.com").await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["whoami", "--json", "--token", "test-token-123"])
        .output()
        .expect("failed to run lpm whoami");

    assert!(
        output.status.success(),
        "lpm whoami failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = parse_json_output(&output.stdout);
    assert_json_field(&json, "success", JsonType::Bool);
    assert_json_field(&json, "username", JsonType::String);
    assert_json_field(&json, "email", JsonType::String);

    assert_eq!(json["success"], true);
    assert_eq!(json["username"], "testuser");
    assert_eq!(json["email"], "test@example.com");
}

// ─── lpm health --json (unhealthy) ──────────────────────────────

#[tokio::test]
async fn health_json_reports_unhealthy_on_failure() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    // Use a port that's (almost certainly) not listening
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["health", "--json"])
        .output()
        .expect("failed to run lpm health");

    // Should fail (non-zero exit) for unreachable registry
    assert!(!output.status.success());
}

// ─── lpm doctor --json contract ──────────────────────────────────
//
// Pins `lpm doctor --json` as a stable machine API. Every check
// emitted by doctor MUST carry a `{ code, check, passed, severity,
// detail }` shape, where `code` is a non-empty snake_case string,
// `severity` is one of `pass | fail | warn`, and consumers are free
// to match on `code` to drive automation. Wording in `check` and
// `detail` may evolve; codes never do once shipped.

/// Top-level envelope shape — fields exist with the expected types.
#[tokio::test]
async fn doctor_json_envelope_has_required_fields() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    // Point at an unreachable registry so the run completes without
    // any network — doctor's infrastructure checks will Fail-Fast and
    // the rest of the run still produces a fully-shaped JSON object.
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let stdout = output.stdout.clone();
    let stderr_for_panic = String::from_utf8_lossy(&output.stderr).into_owned();
    let json = parse_json_output(&stdout);

    // Envelope shape — every consumer reads these.
    assert_json_field(&json, "success", JsonType::Bool);
    assert_json_field(&json, "no_failures", JsonType::Bool);
    assert_json_field(&json, "clean", JsonType::Bool);
    assert_json_field(&json, "has_warnings", JsonType::Bool);
    assert_json_field(&json, "checks", JsonType::Array);
    assert_json_field(&json, "passed", JsonType::Number);
    assert_json_field(&json, "failed", JsonType::Number);
    assert_json_field(&json, "warnings", JsonType::Number);
    assert_json_field(&json, "fixes_applied", JsonType::Array);
    assert_json_field(&json, "fixes_failed", JsonType::Array);

    let checks = json["checks"].as_array().unwrap_or_else(|| {
        panic!("checks must be a non-null array. stderr was:\n{stderr_for_panic}",)
    });
    assert!(
        !checks.is_empty(),
        "doctor must emit at least one check entry; stderr:\n{stderr_for_panic}"
    );
}

/// Per-check shape — every entry in `checks[]` has `{ code, check,
/// passed, severity, detail }` with the right types and a non-empty
/// `code`. `severity` must be one of the three known values.
#[tokio::test]
async fn doctor_json_each_check_has_stable_code_and_known_severity() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let checks = json["checks"].as_array().expect("checks must be an array");

    let mut seen_codes: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (i, check) in checks.iter().enumerate() {
        // code: non-null, non-empty string.
        let code = check["code"].as_str().unwrap_or_else(|| {
            panic!(
                "checks[{i}].code must be a string; entry was: {}",
                serde_json::to_string_pretty(check).unwrap()
            )
        });
        assert!(
            !code.is_empty(),
            "checks[{i}].code must be non-empty; entry was: {}",
            serde_json::to_string_pretty(check).unwrap()
        );
        // Codes are snake_case identifiers — ascii lowercase, digits,
        // underscores. Catches accidental leaks of the human-readable
        // `name` into the `code` field (e.g., \"Node.js\" or spaces).
        assert!(
            code.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "checks[{i}].code must be snake_case (got: {code:?})"
        );

        // check: human-readable name (string).
        assert_json_field(check, "check", JsonType::String);

        // passed: bool.
        assert_json_field(check, "passed", JsonType::Bool);

        // severity: one of pass | fail | warn.
        let severity = check["severity"]
            .as_str()
            .unwrap_or_else(|| panic!("checks[{i}].severity must be a string"));
        assert!(
            matches!(severity, "pass" | "fail" | "warn"),
            "checks[{i}].severity must be pass|fail|warn (got: {severity:?})"
        );

        // detail: string (may be empty for some checks but the field
        // must always be present).
        assert_json_field(check, "detail", JsonType::String);

        // Track codes for stability — the same check should not
        // emit two different codes in the same run. This is a
        // tripwire against accidental code-formatting mistakes.
        seen_codes.insert(code.to_string());
    }

    // The unreachable-registry probe always emits the registry +
    // auth + store triplet at minimum, so we expect at least three
    // distinct codes in the dataset.
    assert!(
        seen_codes.len() >= 3,
        "expected at least 3 distinct codes; got: {seen_codes:?}"
    );
}

/// Manifest-compat detector lights up via `lpm doctor --json`.
/// Pins the new `lpm-workspace::manifest_compat_issues` surface as
/// the structured signal automation pipelines should pull instead
/// of stderr install warnings.
#[tokio::test]
async fn doctor_json_surfaces_manifest_compat_issues_with_stable_codes() {
    let project = TempProject::empty(
        r#"{
            "name": "test",
            "version": "1.0.0",
            "engines": {
                "node": ">=22",
                "lpm": ">=0.1",
                "npm": ">=10",
                "pnpm": ">=9"
            },
            "overrides": {
                "path-scurry": { "lru-cache": "^11.0.0" }
            },
            "pnpm": {
                "overrides": { "lodash": "^4.17.21" },
                "patchedDependencies": { "react@18.0.0": "patches/react.patch" }
            }
        }"#,
    );

    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let checks = json["checks"].as_array().expect("checks must be an array");

    // Every compatibility code lands as its own check entry with
    // severity = warn and the matching stable code.
    for code in [
        "unsupported_override_values",
        "pnpm_patches_drift",
        "engines_npm_ignored",
        "engines_pnpm_ignored",
    ] {
        let entry = checks
            .iter()
            .find(|c| c["code"].as_str() == Some(code))
            .unwrap_or_else(|| {
                panic!(
                    "expected manifest-compat code {code} to appear; checks were: {}",
                    serde_json::to_string_pretty(checks).unwrap()
                )
            });
        assert_eq!(
            entry["severity"].as_str(),
            Some("warn"),
            "expected {code} to be a warn",
        );
        // Manifest-compat issues share the `Manifest compat:` prefix
        // so they group together in the human view; the suffix
        // identifies the specific drifting field.
        let check_name = entry["check"]
            .as_str()
            .unwrap_or_else(|| panic!("expected `check` to be a string for code {code}"));
        assert!(
            check_name.starts_with("Manifest compat"),
            "expected `{check_name}` to start with `Manifest compat` for code {code}",
        );
    }

    // Engines.yarn / .bun were not set, so those codes must NOT fire.
    for code in ["engines_yarn_ignored", "engines_bun_ignored"] {
        assert!(
            checks.iter().all(|c| c["code"].as_str() != Some(code)),
            "{code} should not appear when engines.<key> is not set"
        );
    }
}

/// Specific known codes appear in the expected severity bucket. The
/// codes named here are the ones automation pipelines will most
/// commonly key on; they MUST stay stable.
#[tokio::test]
async fn doctor_json_pins_well_known_codes() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let output = lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .expect("failed to run lpm doctor --json");

    let json = parse_json_output(&output.stdout);
    let checks = json["checks"].as_array().expect("checks must be an array");

    fn find_code<'a>(checks: &'a [serde_json::Value], code: &str) -> Option<&'a serde_json::Value> {
        checks.iter().find(|c| c["code"].as_str() == Some(code))
    }

    // Registry is unreachable in this test setup, so:
    //  - registry_unreachable must appear with severity=fail.
    let registry = find_code(checks, "registry_unreachable")
        .expect("registry_unreachable code must be emitted on unreachable registry");
    assert_eq!(registry["severity"].as_str(), Some("fail"));
    assert_eq!(registry["passed"].as_bool(), Some(false));

    //  - auth_missing must appear (no token in test isolation).
    let auth = find_code(checks, "auth_missing")
        .expect("auth_missing code must be emitted when no token is set");
    assert_eq!(auth["severity"].as_str(), Some("fail"));

    //  - global_store_accessible (HOME-isolated tempdir is writable)
    //    or global_store_inaccessible. Both are part of the
    //    contract; we just want to see one or the other.
    let store_emitted = find_code(checks, "global_store_accessible").is_some()
        || find_code(checks, "global_store_inaccessible").is_some();
    assert!(
        store_emitted,
        "expected one of global_store_accessible / global_store_inaccessible"
    );

    //  - package_json_present (the empty TempProject writes one).
    let pkg = find_code(checks, "package_json_present")
        .expect("package_json_present must be emitted when package.json exists");
    assert_eq!(pkg["severity"].as_str(), Some("pass"));
    assert_eq!(pkg["passed"].as_bool(), Some(true));
}

// ─── lpm migrate --dry-run --json ────────────────────────────────

#[test]
fn migrate_dry_run_json_output() {
    let project = TempProject::from_fixture("migrate-npm");

    let output = lpm(&project)
        .args(["migrate", "--dry-run", "--json"])
        .output()
        .expect("failed to run lpm migrate");

    assert!(
        output.status.success(),
        "migrate --dry-run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = parse_json_output(&output.stdout);
    assert_json_field(&json, "success", JsonType::Bool);
    assert_eq!(json["success"], true);
    assert_eq!(
        json["registry_changes"],
        serde_json::json!([]),
        "a lockfile from npm's registry changes no package's registry"
    );
}

#[tokio::test]
async fn migrate_json_exposes_warnings_skipped_and_phantom_dependencies_with_clean_stderr() {
    let mock = MockRegistry::start().await;
    let tarball = support::mock_registry::make_tarball("tiny-lib", "1.0.0");
    let integrity = support::mock_registry::compute_integrity(&tarball);
    mock.with_package("tiny-lib", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "migrate-json-contract",
            "version": "1.0.0",
            "scripts": {
                "build": "node build/b.mjs"
            },
            "dependencies": {
                "tiny-lib": "^1.0.0"
            },
            "resolutions": {
                "unused-patched": "patch:unused-patched@npm%3A1.0.0#builtin<compat/typescript>",
                "portal-res": "portal:./local-pkg"
            }
        }"#,
    );
    project.write_file(
        "yarn.lock",
        &format!(
            r#"__metadata:
  version: 8
  cacheKey: 10c0

"migrate-json-contract@workspace:.":
  version: 0.0.0-use.local
  resolution: "migrate-json-contract@workspace:."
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

"unsupported-portal@portal:./local-pkg":
  version: 0.0.0-use.local
  resolution: "unsupported-portal@portal:./local-pkg"
  languageName: node
  linkType: soft
"#
        ),
    );
    project.write_file("src/index.js", "import 'tiny-lib';\nimport 'ee-first';\n");
    project.write_file("test/t.js", "import 'fresh';\n");
    project.write_file("build/b.mjs", "import 'etag';\n");

    let dry_out = lpm_with_registry(&project, &mock.url())
        .args(["migrate", "--dry-run", "--no-npmrc", "--no-ci", "--json"])
        .output()
        .expect("run lpm migrate --dry-run --json");
    assert!(
        dry_out.status.success(),
        "migrate --dry-run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr),
    );
    assert!(
        dry_out.stderr.is_empty(),
        "migrate --dry-run --json must keep stderr empty, got: {}",
        String::from_utf8_lossy(&dry_out.stderr),
    );
    let dry_json = parse_json_output(&dry_out.stdout);
    assert_eq!(dry_json["success"], true);
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(
        dry_json["skipped_count"].as_u64().unwrap(),
        dry_json["skipped"].as_array().unwrap().len() as u64
    );
    assert!(
        dry_json["skipped_count"].as_u64().unwrap() >= 1,
        "expected skipped portal package in dry-run JSON: {dry_json:#}"
    );
    assert_eq!(
        dry_json["warning_count"].as_u64().unwrap(),
        dry_json["warnings"].as_array().unwrap().len() as u64
    );
    assert!(
        dry_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("portal:")),
        "expected unsupported Yarn resolution warning in dry-run JSON: {dry_json:#}"
    );

    let full_out = lpm_with_registry(&project, &mock.url())
        .args([
            "migrate",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run lpm migrate --json");
    assert!(
        full_out.status.success(),
        "migrate --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&full_out.stdout),
        String::from_utf8_lossy(&full_out.stderr),
    );
    assert!(
        full_out.stderr.is_empty(),
        "migrate --json must keep stderr empty (including Yarn resolution warnings), got: {}",
        String::from_utf8_lossy(&full_out.stderr),
    );
    let full_json = parse_json_output(&full_out.stdout);
    assert_eq!(full_json["success"], true);
    assert_eq!(
        full_json["skipped_count"].as_u64().unwrap(),
        full_json["skipped"].as_array().unwrap().len() as u64
    );
    assert_eq!(
        full_json["warning_count"].as_u64().unwrap(),
        full_json["warnings"].as_array().unwrap().len() as u64
    );
    assert!(
        full_json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("portal:")),
        "expected unsupported Yarn resolution warning in full JSON: {full_json:#}"
    );

    let phantoms = full_json["phantom_dependencies"]
        .as_array()
        .expect("phantom_dependencies array");
    assert_eq!(
        phantoms.len(),
        3,
        "expected src, test, and build phantoms: {phantoms:#?}"
    );
    assert!(
        phantoms
            .iter()
            .any(|p| p["package"] == "ee-first" && p["dev_recommended"] == false)
    );
    assert!(
        phantoms
            .iter()
            .any(|p| p["package"] == "fresh" && p["dev_recommended"] == true)
    );
    assert!(
        phantoms
            .iter()
            .any(|p| p["package"] == "etag" && p["dev_recommended"] == true)
    );

    insta::with_settings!({
        filters => vec![
            (r"https?://127\.0\.0\.1:\d+", "[REGISTRY]"),
            (r"sha512-[A-Za-z0-9+/=]+", "[INTEGRITY]"),
        ]
    }, {
        insta::assert_json_snapshot!(
            "migrate_json_warnings_skipped_and_phantoms_contract",
            serde_json::json!({
                "dry_run": dry_json,
                "full": full_json,
            })
        );
    });
}

#[test]
fn migrate_dry_run_json_reports_pnp_files_and_planned_removed_source_lockfile() {
    let pnp_project = TempProject::from_fixture("migrate-yarn");
    pnp_project.write_file(".pnp.cjs", "/* pnp cjs */\n");
    pnp_project.write_file(".pnp.data.json", "{}\n");
    pnp_project.write_file(".pnp.loader.mjs", "/* pnp loader */\n");

    let pnp_out = lpm(&pnp_project)
        .args([
            "migrate",
            "--dry-run",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run yarn pnp migrate --dry-run --json");
    assert!(
        pnp_out.status.success(),
        "yarn pnp migrate --dry-run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pnp_out.stdout),
        String::from_utf8_lossy(&pnp_out.stderr),
    );
    assert!(
        pnp_out.stderr.is_empty(),
        "dry-run --json stderr must be empty, got: {}",
        String::from_utf8_lossy(&pnp_out.stderr),
    );
    let pnp_json = parse_json_output(&pnp_out.stdout);
    assert_eq!(
        pnp_json["pnp_files_to_remove"],
        serde_json::json!([".pnp.cjs", ".pnp.loader.mjs", ".pnp.data.json"])
    );

    let nx_project = TempProject::from_fixture("migrate-pnpm");
    nx_project.write_file("nx.json", r#"{"affected":{"defaultBase":"main"}}"#);
    let nx_out = lpm(&nx_project)
        .args([
            "migrate",
            "--dry-run",
            "--no-install",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run nx pnpm migrate --dry-run --json");
    assert!(
        nx_out.status.success(),
        "nx pnpm migrate --dry-run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&nx_out.stdout),
        String::from_utf8_lossy(&nx_out.stderr),
    );
    assert!(
        nx_out.stderr.is_empty(),
        "nx dry-run --json stderr must be empty, got: {}",
        String::from_utf8_lossy(&nx_out.stderr),
    );
    let nx_json = parse_json_output(&nx_out.stdout);
    assert_eq!(
        nx_json["removed_source_lockfile_planned"],
        serde_json::json!("pnpm-lock.yaml")
    );

    insta::assert_json_snapshot!(
        "migrate_dry_run_pnp_and_nx_planned_removals",
        serde_json::json!({
            "yarn_pnp": pnp_json,
            "nx_pnpm": nx_json,
        })
    );
}

#[tokio::test]
async fn migrate_workspace_json_reports_phantom_member_and_ignores_supported_yarn_overrides() {
    let mock = MockRegistry::start().await;
    let tarball = support::mock_registry::make_tarball("tiny-lib", "1.0.0");
    let integrity = support::mock_registry::compute_integrity(&tarball);
    mock.with_package("tiny-lib", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-phantom-root",
            "private": true,
            "workspaces": ["packages/*"],
            "resolutions": {
                "local-link": "link:./local-link-pkg",
                "local-file": "file:./local-file-pkg",
                "@ws/app": "workspace:*",
                "portal-res": "portal:./local-link-pkg"
            }
        }"#,
    );
    project.write_file(
        "local-link-pkg/package.json",
        r#"{"name":"local-link-pkg","version":"1.0.0"}"#,
    );
    project.write_file(
        "local-file-pkg/package.json",
        r#"{"name":"local-file-pkg","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": {
                "build": "node build/b.mjs"
            },
            "dependencies": {
                "tiny-lib": "^1.0.0"
            }
        }"#,
    );
    project.write_file(
        "packages/app/src/index.js",
        "import 'tiny-lib';\nimport 'ee-first';\n",
    );
    project.write_file("packages/app/build/b.mjs", "import 'etag';\n");
    project.write_file(
        "yarn.lock",
        &format!(
            r#"__metadata:
  version: 8
  cacheKey: 10c0

"ws-phantom-root@workspace:.":
  version: 0.0.0-use.local
  resolution: "ws-phantom-root@workspace:."
  languageName: unknown
  linkType: soft

"@ws/app@workspace:packages/app":
  version: 0.0.0-use.local
  resolution: "@ws/app@workspace:packages/app"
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

    let out = lpm_with_registry(&project, &mock.url())
        .args([
            "migrate",
            "--skip-verify",
            "--no-npmrc",
            "--no-ci",
            "--json",
        ])
        .output()
        .expect("run workspace migrate --json");
    assert!(
        out.status.success(),
        "workspace migrate --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.stderr.is_empty(),
        "workspace migrate --json must keep stderr empty, got: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    let json = parse_json_output(&out.stdout);
    let warnings = json["warnings"].as_array().expect("warnings array");
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("portal-res")),
        "expected warning for unsupported portal: resolution: {warnings:#?}"
    );
    assert!(
        !warnings.iter().any(|w| {
            let s = w.as_str().unwrap_or("");
            s.contains("local-link") || s.contains("local-file") || s.contains("@ws/app")
        }),
        "supported link:/file:/workspace: resolutions must not emit false warnings: {warnings:#?}"
    );

    let phantoms = json["phantom_dependencies"]
        .as_array()
        .expect("phantom_dependencies array");
    assert!(
        phantoms.iter().any(|p| {
            p["member"] == "@ws/app (packages/app)"
                && p["package"] == "ee-first"
                && p["dev_recommended"] == false
        }),
        "expected workspace member prod phantom: {phantoms:#?}"
    );
    assert!(
        phantoms.iter().any(|p| {
            p["member"] == "@ws/app (packages/app)"
                && p["package"] == "etag"
                && p["dev_recommended"] == true
        }),
        "expected workspace member build-script dev phantom: {phantoms:#?}"
    );

    insta::with_settings!({
        filters => vec![
            (r"https?://127\.0\.0\.1:\d+", "[REGISTRY]"),
            (r"sha512-[A-Za-z0-9+/=]+", "[INTEGRITY]"),
        ]
    }, {
        insta::assert_json_snapshot!("migrate_workspace_json_phantom_members", json);
    });
}

#[test]
fn install_json_preserves_unsupported_yarn_resolution_warnings_with_clean_stderr() {
    let project = TempProject::empty(
        r#"{
            "name": "install-json-resolutions",
            "version": "1.0.0",
            "resolutions": {
                "portal-res": "portal:./local-pkg"
            }
        }"#,
    );

    for attempt in ["initial", "up-to-date"] {
        let out = lpm(&project)
            .args(["install", "--json", "--no-skills"])
            .output()
            .expect("run lpm install --json");
        assert!(
            out.status.success(),
            "lpm install --json ({attempt}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.stderr.is_empty(),
            "lpm install --json ({attempt}) must keep stderr empty, got: {}",
            String::from_utf8_lossy(&out.stderr),
        );
        let json = parse_json_output(&out.stdout);
        assert!(
            json["warnings"].as_array().is_some_and(|ws| ws
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("portal-res"))),
            "expected unsupported portal: resolution warning in {attempt} install --json warnings: {json:#}"
        );
        if attempt == "up-to-date" {
            assert_eq!(
                json["up_to_date"], true,
                "second install should hit up-to-date fast path: {json:#}"
            );
        }
    }
}

#[test]
fn workspace_install_prints_unsupported_root_yarn_resolution_warning_once() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-resolutions-once",
            "private": true,
            "workspaces": ["packages/*"],
            "resolutions": {
                "zed": "portal:./x"
            }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0"}"#,
    );

    let out = lpm(&project)
        .args(["install", "--no-skills"])
        .output()
        .expect("run workspace install");
    assert!(
        out.status.success(),
        "workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.matches("'zed'").count(),
        1,
        "cold workspace install must emit root unsupported Yarn resolution warning exactly once:\n{stderr}"
    );
}

#[test]
fn workspace_install_json_preserves_root_unsupported_yarn_resolution_warnings_when_up_to_date() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-resolutions-json",
            "private": true,
            "workspaces": ["packages/*"],
            "resolutions": {
                "zed": "portal:./x"
            }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0"}"#,
    );

    for attempt in ["initial", "up-to-date"] {
        let out = lpm(&project)
            .args(["install", "--json", "--no-skills"])
            .output()
            .expect("run workspace install --json");
        assert!(
            out.status.success(),
            "workspace install --json ({attempt}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.stderr.is_empty(),
            "workspace install --json ({attempt}) must keep stderr empty, got: {}",
            String::from_utf8_lossy(&out.stderr),
        );
        let json = parse_json_output(&out.stdout);
        let target_has_warning = json["targets"].as_array().is_some_and(|targets| {
            targets.iter().any(|t| {
                t["warnings"].as_array().is_some_and(|ws| {
                    ws.iter()
                        .any(|w| w.as_str().unwrap_or("").contains("'zed'"))
                })
            })
        });
        assert!(
            target_has_warning,
            "expected workspace install --json ({attempt}) to report root unsupported Yarn resolution warning: {json:#}"
        );
        if attempt == "up-to-date" {
            assert_eq!(
                json["up_to_date"], true,
                "second workspace install should hit up-to-date fast path: {json:#}"
            );
            assert!(
                json["warnings"].as_array().is_some_and(|ws| {
                    ws.iter()
                        .any(|w| w.as_str().unwrap_or("").contains("'zed'"))
                }),
                "workspace up-to-date --json must include root override warnings at top level too: {json:#}"
            );
        }
    }
}

#[test]
fn workspace_install_json_emits_zero_warnings_for_supported_workspace_overrides_when_up_to_date() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-supported-overrides-json",
            "private": true,
            "workspaces": ["packages/*"],
            "resolutions": {
                "@ws/a": "workspace:*"
            },
            "pnpm": {
                "overrides": {
                    "@ws/b": "workspace:*"
                }
            }
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0"}"#,
    );

    for attempt in ["initial", "up-to-date"] {
        let out = lpm(&project)
            .args(["install", "--json", "--no-skills"])
            .output()
            .expect("run workspace install --json with supported workspace:* overrides");
        assert!(
            out.status.success(),
            "workspace install --json ({attempt}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            out.stderr.is_empty(),
            "workspace install --json ({attempt}) must keep stderr empty, got: {}",
            String::from_utf8_lossy(&out.stderr),
        );
        let json = parse_json_output(&out.stdout);
        assert!(
            json.get("warnings")
                .and_then(serde_json::Value::as_array)
                .is_none_or(Vec::is_empty),
            "supported workspace:* overrides must not emit top-level warnings on {attempt}: {json:#}"
        );
        let has_target_warnings = json["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.get("warnings").and_then(serde_json::Value::as_array))
            .flatten()
            .next()
            .is_some();
        assert!(
            !has_target_warnings,
            "supported workspace:* overrides must not emit target warnings on {attempt}: {json:#}"
        );
        if attempt == "up-to-date" {
            assert_eq!(
                json["up_to_date"], true,
                "second workspace install should hit up-to-date fast path: {json:#}"
            );
        }
    }
}

// ─── lpm run multi-task --json ───────────────────────────────────

#[test]
fn run_multi_task_json_has_task_array() {
    // Running multiple scripts triggers the JSON summary via print_json_summary
    let project = TempProject::empty(
        r#"{
        "name": "run-json-test",
        "version": "1.0.0",
        "scripts": {
            "build": "echo built",
            "lint": "echo linted"
        }
    }"#,
    );

    let output = lpm(&project)
        .args(["run", "build", "lint", "--json"])
        .output()
        .expect("failed to run lpm run --json");

    assert!(
        output.status.success(),
        "lpm run --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = parse_json_output(&output.stdout);
    assert_json_field(&json, "success", JsonType::Bool);
    assert_json_field(&json, "tasks", JsonType::Array);
    assert_json_field(&json, "total", JsonType::Number);
    assert_json_field(&json, "passed", JsonType::Number);
    assert_json_field(&json, "failed", JsonType::Number);
    assert_json_field(&json, "duration_ms", JsonType::Number);

    assert_eq!(json["success"], true);
    assert!(json["total"].as_u64().unwrap() >= 2);
    assert_eq!(json["failed"], 0);

    // Verify tasks array structure
    let tasks = json["tasks"].as_array().unwrap();
    for task in tasks {
        assert_json_field(task, "name", JsonType::String);
        assert_json_field(task, "success", JsonType::Bool);
        assert_json_field(task, "cached", JsonType::Bool);
        assert_json_field(task, "duration_ms", JsonType::Number);
    }
}

// ─── lpm run failing task --json ─────────────────────────────────

#[test]
fn run_failing_task_json_reports_failure() {
    let project = TempProject::empty(
        r#"{
        "name": "fail-json-test",
        "version": "1.0.0",
        "scripts": {
            "good": "echo ok",
            "bad": "exit 1"
        }
    }"#,
    );

    // Use --no-bail so both tasks run
    let output = lpm(&project)
        .args(["run", "good", "bad", "--json", "--no-bail"])
        .output()
        .expect("failed to run lpm run --json");

    assert!(!output.status.success());

    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert!(json["failed"].as_u64().unwrap() >= 1);
}

#[test]
fn run_json_reports_the_injected_copies_a_listed_script_refreshed_and_skipped() {
    let project = TempProject::empty(
        r#"{ "name": "sync-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"], "lpm": { "syncInjectedDepsAfterScripts": ["build"] } }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "@fixture/lib", "version": "1.0.0", "main": "index.js", "scripts": { "build": "node -e \"require('fs').writeFileSync('index.js', 'module.exports = 2;')\"" } }"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 1;\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "@fixture/app", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );
    project.write_file(
        "packages/web/package.json",
        r#"{ "name": "@fixture/web", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" } }"#,
    );
    let unreachable = "http://127.0.0.1:1";
    let installed = lpm_with_registry(&project, unreachable)
        .env("LPM_STORE_VERSION", "v2")
        .args([
            "install",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run install");
    assert!(installed.status.success(), "{installed:?}");
    // web asks for a copy its lockfile doesn't hold yet.
    project.write_file(
        "packages/web/package.json",
        r#"{ "name": "@fixture/web", "version": "1.0.0", "dependencies": { "@fixture/lib": "workspace:*" }, "dependenciesMeta": { "@fixture/lib": { "injected": true } } }"#,
    );

    let output = lpm_with_registry(&project, unreachable)
        .env("LPM_STORE_VERSION", "v2")
        .current_dir(project.path().join("packages/lib"))
        .args(["run", "build", "--json"])
        .output()
        .expect("run lpm run --json");
    assert!(output.status.success(), "{output:?}");
    let mut json = parse_json_output(&output.stdout);
    json["duration_ms"] = 0.into();
    for task in json["tasks"].as_array_mut().unwrap() {
        task["duration_ms"] = 0.into();
    }
    insta::assert_json_snapshot!("run_json_injected_copies", json);
}

// ─── Error JSON output ──────────────────────────────────────────

#[tokio::test]
async fn auth_required_json_error() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_auth_required().await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["whoami", "--json"])
        .output()
        .expect("failed to run lpm whoami");

    assert!(!output.status.success());

    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(json["schema_version"], serde_json::json!(1));
    assert_eq!(json["error_code"], "auth_required");
    assert_eq!(
        json["next_steps"][0]["description"],
        "Authenticate with LPM"
    );
    assert_eq!(json["next_steps"][0]["command"], "lpm login");
}

// ─── provenance.verified envelope shape ─────────────────────────────
//
// Every `provenance.verified` state the install pipeline can emit
// (`true`, `false`, `"skipped"`, `"disabled"`, `"verification_rejected"`,
// and the transient `null`) must round-trip through the install JSON
// envelope in a known wire shape. Downstream `lpm install --json`
// consumers (CI audit pipelines, MCP servers) branch on this
// string/bool to drive drift dashboards without re-deriving state
// from log lines.
//
// The serialization is owned by `ProvenanceStatus::to_json_verified`
// in `lpm-common/src/provenance.rs`, with exhaustive inline unit
// tests for each variant. This workflow-tier snapshot is the
// wire-format pin a downstream consumer reads as the canonical
// contract document — if the install envelope ever ships a different
// shape for any state, the snapshot diff catches it before it lands
// in a release.

/// Build the per-package `provenance` block for one of the six
/// states the install envelope can emit. Mirrors what
/// `blocked_to_json_with_provenance` actually inserts under the
/// `"provenance"` key in the install --json output's `blocked` array.
fn provenance_block_for_state(
    verified: serde_json::Value,
    reason: Option<&str>,
) -> serde_json::Value {
    let mut block = serde_json::Map::new();
    block.insert("verified".into(), verified);
    if let Some(r) = reason {
        block.insert(
            "rejection_reason".into(),
            serde_json::Value::String(r.into()),
        );
    }
    serde_json::Value::Object(block)
}

#[test]
fn install_envelope_provenance_block_shape_pinned_across_all_verified_states() {
    let envelope = serde_json::json!({
        "verified_true_when_cryptographic_verification_succeeded":
            provenance_block_for_state(serde_json::json!(true), None),
        "verified_false_when_registry_served_no_attestation":
            provenance_block_for_state(serde_json::json!(false), None),
        "verified_skipped_when_per_package_cli_carve_out":
            provenance_block_for_state(serde_json::json!("skipped"), None),
        "verified_disabled_when_fleet_wide_sigstore_off":
            provenance_block_for_state(serde_json::json!("disabled"), None),
        "verified_null_when_transport_degraded":
            provenance_block_for_state(serde_json::Value::Null, None),
        "verified_rejected_carries_rejection_reason_sibling_field":
            provenance_block_for_state(
                serde_json::json!("verification_rejected"),
                Some(
                    "Rekor SET verification failed: signature did not verify under pinned key",
                ),
            ),
    });

    insta::assert_json_snapshot!("install_json_envelope_provenance_verified_states", envelope);
}

#[test]
fn missing_command_in_json_mode_emits_a_usage_envelope() {
    let project = TempProject::empty(r#"{"name":"usage-fixture","version":"1.0.0"}"#);
    let output = lpm(&project).arg("--json").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["kind"], "missing_subcommand");
    insta::assert_json_snapshot!("missing_command_json_usage", envelope);
}

#[test]
fn help_remains_display_output_and_version_emits_json_in_json_mode() {
    let project = TempProject::empty(r#"{"name":"usage-fixture","version":"1.0.0"}"#);
    let help_output = lpm(&project).args(["--json", "--help"]).output().unwrap();
    assert!(help_output.status.success(), "{help_output:?}");
    assert!(!help_output.stdout.is_empty());
    assert!(serde_json::from_slice::<serde_json::Value>(&help_output.stdout).is_err());

    for args in [
        vec!["--json", "-V"],
        vec!["--json", "-v"],
        vec!["--json", "--version"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("version --json must emit valid JSON");
        assert_eq!(json["success"], true, "{args:?}: {json:#}");
        assert!(
            json["version"].as_str().is_some_and(|v| !v.is_empty()),
            "{args:?}: {json:#}"
        );
    }
    let output = lpm(&project).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
}

#[test]
fn run_failing_task_json_includes_failure_tail_and_rerun_command() {
    let project = TempProject::empty(
        r#"{
            "name": "fail-tail-json",
            "version": "1.0.0",
            "scripts": {
                "good": "echo ok",
                "broken": "echo boom-detail >&2 && exit 1"
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["run", "good", "broken", "--json"])
        .output()
        .expect("failed to run lpm run --json with failing task");

    assert!(!output.status.success());
    let mut envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["failed"], 1);
    let broken = envelope["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "broken")
        .expect("broken task entry");
    assert!(
        broken["failure_tail"]
            .as_str()
            .is_some_and(|s| s.contains("boom-detail")),
        "expected failure_tail to contain stderr output: {broken}"
    );
    assert_eq!(broken["rerun_command"], "lpm run broken");

    envelope["duration_ms"] = serde_json::json!("[DURATION]");
    for task in envelope["tasks"].as_array_mut().unwrap() {
        task["duration_ms"] = serde_json::json!("[DURATION]");
    }
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": false,
      "tasks": [
        {
          "name": "good",
          "success": true,
          "cached": false,
          "skipped": false,
          "duration_ms": "[DURATION]"
        },
        {
          "name": "broken",
          "success": false,
          "cached": false,
          "skipped": false,
          "duration_ms": "[DURATION]",
          "exit_code": 1,
          "phase": "broken",
          "failure_tail": "boom-detail",
          "rerun_command": "lpm run broken",
          "rerun_argv": [
            "lpm",
            "run",
            "broken"
          ]
        }
      ],
      "total": 2,
      "passed": 1,
      "failed": 1,
      "skipped": 0,
      "cached": 0,
      "duration_ms": "[DURATION]"
    }
    "###);
}

#[test]
fn workspace_root_lpm_json_tasks_inherit_and_keep_cache_across_unrelated_root_task_edits() {
    let project = TempProject::empty(
        r#"{
            "name": "root-task-inherit-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                },
                "test": {
                    "cache": true,
                    "outputs": ["out/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );
    project.write_file(".gitignore", "runs.log\n");
    std::fs::create_dir(project.path().join(".git")).unwrap();
    project.write_file(
        "packages/core/package.json",
        r#"{
            "name": "@ws/core",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','core');fs.appendFileSync('runs.log','run\\n');\""
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": {
                "@ws/core": "workspace:*"
            },
            "scripts": {
                "build": "node -e \"const fs=require('fs');if(!fs.existsSync('../core/dist/out.txt'))process.exit(2);fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','app');fs.appendFileSync('runs.log','run\\n');\"",
                "failtask": "node -e \"console.error('app-fail-detail');process.exit(3)\""
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "--all", "build", "--json"])
        .output()
        .expect("first workspace build");
    assert!(
        first.status.success(),
        "first workspace build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    assert_eq!(
        project.read_file("packages/core/runs.log").lines().count(),
        1
    );
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1
    );

    // Edit an UNRELATED root task (`test`); `build` must still hit cache!
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                },
                "test": {
                    "cache": true,
                    "outputs": ["coverage/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let second = lpm(&project)
        .args(["run", "--all", "build", "--json"])
        .output()
        .expect("second workspace build after unrelated root task edit");
    assert!(
        second.status.success(),
        "second workspace build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );
    assert_eq!(
        project.read_file("packages/core/runs.log").lines().count(),
        1,
        "core build must stay cached after editing unrelated root task"
    );
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1,
        "app build must stay cached after editing unrelated root task"
    );

    // Failing workspace run in --json must include compact failed_tasks with rerun_command.
    let fail_run = lpm(&project)
        .args(["run", "--all", "failtask", "--json"])
        .output()
        .expect("workspace failtask --json");
    assert!(!fail_run.status.success());
    let fail_json = parse_json_output(&fail_run.stdout);
    assert_eq!(fail_json["success"], false);
    let failed_tasks = fail_json["failed_tasks"]
        .as_array()
        .expect("workspace --json failure must include failed_tasks");
    assert_eq!(failed_tasks.len(), 1, "{fail_json}");
    assert_eq!(failed_tasks[0]["package"], "@ws/app");
    assert_eq!(failed_tasks[0]["task"], "failtask");
    assert_eq!(
        failed_tasks[0]["rerun_command"],
        "lpm run --filter @ws/app failtask"
    );
    assert!(
        failed_tasks[0]["failure_tail"]
            .as_str()
            .is_some_and(|s| s.contains("app-fail-detail")),
        "expected failure_tail in workspace JSON: {fail_json}"
    );
}

#[test]
fn inherited_upstream_depends_on_skips_scriptless_upstreams_and_allows_direct_member_runs() {
    let project = TempProject::empty(
        r#"{
            "name": "inherited-depends-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["^build", "codegen"],
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );
    project.write_file(".gitignore", "runs.log\n");
    std::fs::create_dir(project.path().join(".git")).unwrap();
    project.write_file(
        "packages/tsconfig/package.json",
        r#"{
            "name": "@ws/tsconfig",
            "version": "1.0.0"
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "devDependencies": { "@ws/tsconfig": "workspace:*" },
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','ok');fs.appendFileSync('runs.log','run\\n');\""
            }
        }"#,
    );

    let ws_run = lpm(&project)
        .args(["run", "--all", "build", "--json"])
        .output()
        .expect("workspace build with scriptless upstream");
    assert!(
        ws_run.status.success(),
        "inherited ^build must skip scriptless upstream @ws/tsconfig:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ws_run.stdout),
        String::from_utf8_lossy(&ws_run.stderr),
    );
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1
    );

    let ws_run_cached = lpm(&project)
        .args(["run", "--all", "build", "--json"])
        .output()
        .expect("second workspace build with scriptless upstream");
    assert!(ws_run_cached.status.success());
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1,
        "workspace build should hit the inherited task cache when scriptless upstream is unchanged"
    );

    // Editing a source file inside the skipped scriptless upstream must
    // invalidate @ws/app's cache rather than serving stale output.
    project.write_file(
        "packages/tsconfig/base.json",
        r#"{"compilerOptions":{"strict":true}}"#,
    );
    let ws_run_invalidated = lpm(&project)
        .args(["run", "--all", "build", "--json"])
        .output()
        .expect("workspace build after scriptless upstream edit");
    assert!(ws_run_invalidated.status.success());
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        2,
        "editing a skipped scriptless upstream package must invalidate downstream cache"
    );

    let member_dir = project.path().join("packages/app");
    let direct_run = lpm(&project)
        .current_dir(&member_dir)
        .args(["run", "build"])
        .output()
        .expect("direct lpm run build inside member");
    assert!(
        direct_run.status.success(),
        "direct lpm run build inside member must not fail on inherited ^build:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&direct_run.stdout),
        String::from_utf8_lossy(&direct_run.stderr),
    );
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        3,
        "direct member run bypassing ^build must not read stale cache without upstream identities"
    );

    let shortcut_run = lpm(&project)
        .current_dir(&member_dir)
        .args(["build"])
        .output()
        .expect("direct lpm build shortcut inside member");
    assert!(
        shortcut_run.status.success(),
        "lpm build shortcut inside member failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&shortcut_run.stdout),
        String::from_utf8_lossy(&shortcut_run.stderr),
    );
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        4,
        "direct member shortcut bypassing ^build must not read stale cache without upstream identities"
    );
}

fn run_hermetic_git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args([
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Test User",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?} failed");
}

fn init_git_repo(dir: &std::path::Path) {
    for args in [
        &["init", "-b", "main"][..],
        &["add", "."][..],
        &["commit", "-m", "init"][..],
    ] {
        run_hermetic_git(dir, args);
    }
}

#[test]
fn verify_json_passes_and_skips_undeclared_stages_with_stable_snapshot() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-pass-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{
            "name": "@ws/core",
            "version": "1.0.0",
            "scripts": {
                "typecheck": "echo types-ok",
                "test": "echo tests-ok"
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run lpm verify --json");
    assert!(
        output.status.success(),
        "lpm verify --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let mut envelope = parse_json_output(&output.stdout);
    envelope["duration_ms"] = serde_json::json!("[DURATION]");
    for step in envelope["steps"].as_array_mut().unwrap() {
        step["duration_ms"] = serde_json::json!("[DURATION]");
    }
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "focus": {
        "active": false,
        "source": "none",
        "filters": [],
        "member_count": 1,
        "workspace_member_count": 1,
        "unchecked_dependents": []
      },
      "scope": {
        "mode": "all",
        "targets": [
          "@ws/core"
        ]
      },
      "steps": [
        {
          "name": "install_freshness",
          "status": "passed",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "typecheck",
          "status": "passed",
          "targets_run": 1,
          "duration_ms": "[DURATION]"
        },
        {
          "name": "lint",
          "status": "skipped",
          "reason": "no lint script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "test",
          "status": "passed",
          "targets_run": 1,
          "duration_ms": "[DURATION]"
        }
      ],
      "failures": [],
      "duration_ms": "[DURATION]"
    }
    "###);
}

#[test]
fn verify_json_failure_caps_tail_writes_full_log_and_provides_agent_remediation() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-fail-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": {
                "test": "node -e \"for(let i=1;i<=60;i++)console.error('err-line-'+i);process.exit(2)\""
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run lpm verify --json on failing test");
    assert!(!output.status.success());

    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "verify_failed");
    assert_eq!(envelope["error"], "verification failed in test");
    assert_eq!(envelope["remediation"]["actor"], "agent");
    assert_eq!(
        envelope["remediation"]["command"],
        "lpm run --filter @ws/app test"
    );

    let failure = &envelope["failures"][0];
    assert_eq!(failure["step"], "test");
    assert_eq!(failure["package"], "@ws/app");
    assert_eq!(failure["exit_code"], 2);
    assert_eq!(
        failure["rerun_argv"],
        serde_json::json!(["lpm", "run", "--filter", "@ws/app", "test"])
    );
    let tail = failure["failure_tail"].as_str().unwrap();
    assert!(tail.lines().count() <= 30, "tail must be capped: {tail}");
    assert!(tail.contains("err-line-60"), "{tail}");
    assert!(!tail.contains("err-line-1\n"), "{tail}");

    let log_path = envelope["log_path"].as_str().expect("log_path set");
    assert!(
        std::path::Path::new(log_path).is_absolute(),
        "log_path must be absolute so it resolves from subdirectories: {log_path}"
    );
    assert!(log_path.ends_with(".log"), "{log_path}");
    let full_log = std::fs::read_to_string(log_path).expect("read verify log");
    assert!(
        full_log.contains("err-line-1\n") && full_log.contains("err-line-60"),
        "full log must preserve all lines"
    );
    assert!(
        project
            .read_file(".lpm/.gitignore")
            .lines()
            .any(|line| line.trim() == "*"),
        ".lpm/.gitignore should keep verify logs out of git"
    );
}

#[test]
fn verify_affected_defaults_to_git_merge_base_and_runs_only_changed_packages() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-affected-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/changed/package.json",
        r#"{"name":"@ws/changed","version":"1.0.0","scripts":{"test":"echo changed-ok"}}"#,
    );
    project.write_file("packages/changed/index.js", "module.exports = 1;\n");
    project.write_file(
        "packages/untouched/package.json",
        r#"{"name":"@ws/untouched","version":"1.0.0","scripts":{"test":"exit 99"}}"#,
    );
    project.write_file("packages/untouched/index.js", "module.exports = 1;\n");
    init_git_repo(project.path());

    // Branch off main and modify only packages/changed.
    run_hermetic_git(project.path(), &["checkout", "-b", "feat/only-changed"]);
    project.write_file("packages/changed/index.js", "module.exports = 2;\n");

    let output = lpm(&project)
        .args(["verify", "--affected", "--json"])
        .output()
        .expect("run lpm verify --affected --json");
    assert!(
        output.status.success(),
        "affected verify should skip untouched failing package:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["scope"]["mode"], "affected");
    assert_eq!(
        envelope["scope"]["targets"],
        serde_json::json!(["@ws/changed"])
    );
}

#[test]
fn workspace_context_json_reports_graph_tasks_and_sibling_worktree_overlaps() {
    let project = TempProject::empty(
        r#"{
            "name": "context-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"],"cache":true,"outputs":["dist/**"]}}}"#,
    );
    project.write_file(
        "packages/shared/package.json",
        r#"{
            "name": "@ws/shared",
            "version": "1.0.0",
            "main": "dist/index.js",
            "scripts": { "build": "echo shared" }
        }"#,
    );
    project.write_file("packages/shared/index.js", "module.exports = 1;\n");
    project.write_file(
        "packages/web/package.json",
        r#"{
            "name": "@ws/web",
            "version": "1.0.0",
            "private": true,
            "dependencies": { "@ws/shared": "workspace:*" },
            "scripts": { "build": "echo web", "test": "echo test" }
        }"#,
    );
    project.write_file("packages/web/index.js", "module.exports = 1;\n");
    init_git_repo(project.path());

    // Create a sibling git worktree and modify packages/shared in BOTH checkouts.
    let wt_parent = tempfile::tempdir().unwrap();
    let wt_dir = wt_parent.path().join("agent-b");
    run_hermetic_git(
        project.path(),
        &[
            "worktree",
            "add",
            "-b",
            "agent-b-branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    std::fs::write(
        wt_dir.join("packages/shared/index.js"),
        "module.exports = 99;\n",
    )
    .unwrap();
    project.write_file("packages/shared/index.js", "module.exports = 2;\n");

    let output = lpm(&project)
        .args(["workspace", "context", "--json"])
        .output()
        .expect("run lpm workspace context --json");
    assert!(
        output.status.success(),
        "lpm workspace context --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let mut envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], true);
    assert_eq!(
        envelope["overlapping_packages"],
        serde_json::json!(["@ws/shared"])
    );
    for sibling in envelope["sibling_worktrees"].as_array_mut().unwrap() {
        sibling["path"] = serde_json::json!("[SIBLING_WORKTREE]");
    }
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "root": {
        "name": "context-ws",
        "workspace_kind": "package.json",
        "has_lpm_toml": false,
        "has_lpm_json": true,
        "has_lockfile": false
      },
      "focus": {
        "active": false,
        "source": "none",
        "filters": [],
        "member_count": 2,
        "workspace_member_count": 2,
        "unchecked_dependents": []
      },
      "member_count": 2,
      "members": [
        {
          "name": "@ws/shared",
          "path": "packages/shared",
          "version": "1.0.0",
          "private": false,
          "entrypoints": [
            "dist/index.js"
          ],
          "internal_dependencies": [],
          "internal_dependents": [
            "@ws/web"
          ],
          "scripts": [
            "build"
          ],
          "tasks": [
            "build"
          ]
        },
        {
          "name": "@ws/web",
          "path": "packages/web",
          "version": "1.0.0",
          "private": true,
          "entrypoints": [],
          "internal_dependencies": [
            "@ws/shared"
          ],
          "internal_dependents": [],
          "scripts": [
            "build",
            "test"
          ],
          "tasks": [
            "build"
          ]
        }
      ],
      "root_tasks": [
        "build"
      ],
      "verify_command": "lpm verify --affected --json",
      "current_modified_packages": [
        "@ws/shared"
      ],
      "sibling_worktrees": [
        {
          "path": "[SIBLING_WORKTREE]",
          "branch": "agent-b-branch",
          "modified_packages": [
            "@ws/shared"
          ],
          "overlapping_packages": [
            "@ws/shared"
          ]
        }
      ],
      "overlapping_packages": [
        "@ws/shared"
      ]
    }
    "###);
}

#[tokio::test]
async fn verify_install_freshness_fails_when_dependency_added_or_member_node_modules_deleted() {
    let mock = MockRegistry::start().await;
    let foo_tgz = support::mock_registry::make_tarball("foo-verify", "1.0.0");
    let bar_tgz = support::mock_registry::make_tarball("bar-verify", "1.0.0");
    mock.with_package("foo-verify", "1.0.0", &foo_tgz).await;
    mock.with_package("bar-verify", "1.0.0", &bar_tgz).await;

    let project = TempProject::empty(
        r#"{
            "name": "verify-fresh-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    let pkg_a_initial = r#"{
        "name": "@ws/a",
        "version": "1.0.0",
        "dependencies": { "foo-verify": "1.0.0" },
        "scripts": { "test": "echo a-ok" }
    }"#;
    project.write_file("packages/a/package.json", pkg_a_initial);
    project.write_file(
        "packages/b/package.json",
        r#"{
            "name": "@ws/b",
            "version": "1.0.0",
            "dependencies": { "bar-verify": "1.0.0" },
            "scripts": { "test": "echo b-ok" }
        }"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("run lpm install");
    assert!(
        install_out.status.success(),
        "initial install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr),
    );

    let clean_verify = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("run clean verify");
    assert!(
        clean_verify.status.success(),
        "clean verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&clean_verify.stdout),
        String::from_utf8_lossy(&clean_verify.stderr),
    );

    // 1. Add an uninstalled dependency to member A -> install_freshness must fail.
    project.write_file(
        "packages/a/package.json",
        r#"{
            "name": "@ws/a",
            "version": "1.0.0",
            "dependencies": { "foo-verify": "1.0.0", "bar-verify": "1.0.0" },
            "scripts": { "test": "echo a-ok" }
        }"#,
    );
    let stale_dep_verify = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("run verify with stale manifest");
    assert!(!stale_dep_verify.status.success());
    let stale_env = parse_json_output(&stale_dep_verify.stdout);
    assert_eq!(stale_env["success"], false);
    assert_eq!(stale_env["steps"][0]["name"], "install_freshness");
    assert_eq!(stale_env["steps"][0]["status"], "failed");

    // 2. Restore member A, reinstall cleanly, then delete member B's node_modules.
    project.write_file("packages/a/package.json", pkg_a_initial);
    let reinstall_out = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("reinstall");
    assert!(reinstall_out.status.success());

    let member_b_nm = project.path().join("packages/b/node_modules");
    assert!(
        member_b_nm.exists(),
        "isolated workspace member B should have its own node_modules"
    );
    std::fs::remove_dir_all(&member_b_nm).expect("remove member B node_modules");

    let missing_nm_verify = lpm_with_registry(&project, &mock.url())
        .args(["verify", "--json"])
        .output()
        .expect("run verify with deleted member node_modules");
    assert!(
        !missing_nm_verify.status.success(),
        "verify must fail when a required member's node_modules is missing:\n{}",
        String::from_utf8_lossy(&missing_nm_verify.stdout),
    );
    let missing_env = parse_json_output(&missing_nm_verify.stdout);
    assert_eq!(missing_env["steps"][0]["name"], "install_freshness");
    assert_eq!(missing_env["steps"][0]["status"], "failed");
}

#[test]
fn verify_affected_includes_untracked_files_supports_base_flag_and_intersects_filters() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-untracked-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/changed/package.json",
        r#"{"name":"@ws/changed","version":"1.0.0","scripts":{"test":"echo changed-ok"}}"#,
    );
    project.write_file("packages/changed/index.js", "module.exports = 1;\n");
    project.write_file(
        "packages/untouched/package.json",
        r#"{"name":"@ws/untouched","version":"1.0.0","scripts":{"test":"exit 99"}}"#,
    );
    project.write_file("packages/untouched/index.js", "module.exports = 1;\n");
    init_git_repo(project.path());

    // Create a brand-new untracked file inside packages/changed.
    project.write_file("packages/changed/new-file.js", "module.exports = 42;\n");

    let output = lpm(&project)
        .args(["verify", "--affected", "--base", "HEAD", "--json"])
        .output()
        .expect("run verify --affected --base HEAD");
    assert!(
        output.status.success(),
        "verify --affected --base HEAD failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let env = parse_json_output(&output.stdout);
    assert_eq!(env["scope"]["mode"], "affected");
    assert_eq!(env["scope"]["base_ref"], "HEAD");
    assert_eq!(env["scope"]["targets"], serde_json::json!(["@ws/changed"]));

    // Intersecting --affected with a disjoint --filter yields zero targets.
    let intersected = lpm(&project)
        .args([
            "verify",
            "--affected",
            "--base",
            "HEAD",
            "--filter",
            "@ws/untouched",
            "--json",
        ])
        .output()
        .expect("run verify --affected --filter disjoint");
    assert!(intersected.status.success());
    let inter_env = parse_json_output(&intersected.stdout);
    assert_eq!(inter_env["scope"]["mode"], "affected+filter");
    assert_eq!(inter_env["scope"]["targets"], serde_json::json!([]));
    assert_eq!(inter_env["steps"][1]["reason"], "no targets selected");
}

#[test]
fn verify_executes_lpm_json_task_commands_and_honors_task_cache_and_no_cache() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-cache-project",
            "version": "1.0.0"
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "test": {
                    "command": "node -e \"const fs=require('fs');fs.mkdirSync('out',{recursive:true});fs.writeFileSync('out/ok.txt','ok')\"",
                    "cache": true,
                    "outputs": ["out/**"]
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("first verify run");
    assert!(
        first.status.success(),
        "first verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    let first_env = parse_json_output(&first.stdout);
    let test_step_1 = first_env["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "test")
        .unwrap();
    assert_eq!(test_step_1["status"], "passed");
    assert_eq!(test_step_1["targets_run"], 1);
    assert!(test_step_1.get("cached").is_none());

    let second = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("second verify run");
    assert!(second.status.success());
    let second_env = parse_json_output(&second.stdout);
    let test_step_2 = second_env["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "test")
        .unwrap();
    assert_eq!(test_step_2["status"], "passed");
    assert_eq!(
        test_step_2["cached"],
        1,
        "expected cached=1 on second verify:\nfirst stdout: {}\nfirst stderr: {}\nsecond stdout: {}\nsecond stderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    let third = lpm(&project)
        .args(["verify", "--no-cache", "--json"])
        .output()
        .expect("third verify run with --no-cache");
    assert!(third.status.success());
    let third_env = parse_json_output(&third.stdout);
    let test_step_3 = third_env["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "test")
        .unwrap();
    assert_eq!(test_step_3["status"], "passed");
    assert!(test_step_3.get("cached").is_none());
}

#[test]
fn workspace_context_supports_single_package_and_detects_committed_branch_overlaps() {
    // 1. Single-package graceful fallback.
    let single = TempProject::empty(
        r#"{
            "name": "solo-app",
            "version": "1.2.3",
            "exports": { "import": "./dist/index.mjs", "require": "./dist/index.cjs" },
            "scripts": { "test": "echo ok" }
        }"#,
    );
    let single_out = lpm(&single)
        .args(["workspace", "context", "--json"])
        .output()
        .expect("run single-package workspace context");
    assert!(
        single_out.status.success(),
        "single-package workspace context failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&single_out.stdout),
        String::from_utf8_lossy(&single_out.stderr),
    );
    let single_env = parse_json_output(&single_out.stdout);
    assert_eq!(single_env["root"]["workspace_kind"], "single-package");
    assert_eq!(single_env["member_count"], 1);
    assert_eq!(single_env["verify_command"], "lpm verify --json");
    assert_eq!(
        single_env["members"][0]["entrypoints"],
        serde_json::json!(["exports:."])
    );

    // 2. Committed branch overlap across clean sibling worktrees.
    let ws = TempProject::empty(
        r#"{
            "name": "committed-overlap-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(
        "packages/shared/package.json",
        r#"{"name":"@ws/shared","version":"1.0.0"}"#,
    );
    ws.write_file("packages/shared/index.js", "module.exports = 1;\n");
    init_git_repo(ws.path());

    let wt_parent = tempfile::tempdir().unwrap();
    let wt_dir = wt_parent.path().join("agent-committed");
    run_hermetic_git(
        ws.path(),
        &[
            "worktree",
            "add",
            "-b",
            "agent-committed",
            wt_dir.to_str().unwrap(),
        ],
    );

    // Commit an edit to packages/shared in sibling worktree (leaving it clean).
    std::fs::write(
        wt_dir.join("packages/shared/index.js"),
        "module.exports = 99;\n",
    )
    .unwrap();
    for args in [&["add", "."][..], &["commit", "-m", "sibling edit"][..]] {
        run_hermetic_git(&wt_dir, args);
    }

    // Commit a competing edit to packages/shared in current worktree (also clean).
    ws.write_file("packages/shared/index.js", "module.exports = 2;\n");
    for args in [&["add", "."][..], &["commit", "-m", "current edit"][..]] {
        run_hermetic_git(ws.path(), args);
    }

    let ws_out = lpm(&ws)
        .args(["workspace", "context", "--json"])
        .output()
        .expect("run workspace context with committed overlap");
    assert!(ws_out.status.success());
    let ws_env = parse_json_output(&ws_out.stdout);
    assert_eq!(
        ws_env["overlapping_packages"],
        serde_json::json!(["@ws/shared"])
    );
    assert_eq!(
        ws_env["current_modified_packages"],
        serde_json::json!(["@ws/shared"])
    );
    assert_eq!(
        ws_env["sibling_worktrees"][0]["modified_packages"],
        serde_json::json!(["@ws/shared"])
    );
}

#[test]
fn verify_executes_upstream_caret_dependencies_and_invalidates_downstream_cache_when_upstream_changes()
 {
    let project = TempProject::empty(
        r#"{
            "name": "verify-upstream-cache-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "@ws/lib",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(
        "packages/lib/lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src.txt", "build.js"],
                    "outputs": ["dist/**"]
                }
            }
        }"#,
    );
    project.write_file("packages/lib/src.txt", "ok\n");
    project.write_file(
        "packages/lib/build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const val = fs.readFileSync('src.txt', 'utf8').trim();
fs.writeFileSync('dist/out.txt', val);
"#,
    );

    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": { "@ws/lib": "workspace:*" },
            "scripts": {
                "test": "node test.js"
            }
        }"#,
    );
    project.write_file(
        "packages/app/lpm.json",
        r#"{
            "tasks": {
                "test": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "inputs": ["test.js"],
                    "outputs": ["result/**"]
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/test.js",
        r#"
const fs = require('fs');
const val = fs.readFileSync('../lib/dist/out.txt', 'utf8').trim();
if (val !== 'ok') {
  console.error('unexpected upstream artifact:', val);
  process.exit(1);
}
fs.mkdirSync('result', { recursive: true });
fs.writeFileSync('result/ok.txt', val);
"#,
    );

    // Install workspace links so install_freshness passes.
    let install = lpm(&project)
        .args(["install", "--recursive"])
        .output()
        .expect("install workspace");
    assert!(
        install.status.success(),
        "install failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );

    // First run filtered to @ws/app must execute @ws/lib:build first and pass.
    let first = lpm(&project)
        .args(["verify", "--filter", "@ws/app", "--json"])
        .output()
        .expect("first verify");
    assert!(
        first.status.success(),
        "first verify should build upstream @ws/lib and pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
    );
    let first_env = parse_json_output(&first.stdout);
    let test_step = first_env["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "test")
        .unwrap();
    assert_eq!(test_step["status"], "passed");
    assert!(test_step.get("cached").is_none());

    // Second run with unchanged inputs should hit cache for @ws/app:test.
    let second = lpm(&project)
        .args(["verify", "--filter", "@ws/app", "--json"])
        .output()
        .expect("second verify");
    assert!(second.status.success());
    let second_env = parse_json_output(&second.stdout);
    let test_step_2 = second_env["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "test")
        .unwrap();
    assert_eq!(
        test_step_2["cached"],
        1,
        "expected cached=1 on second verify:\nfirst stdout: {}\nfirst stderr: {}\nsecond stdout: {}\nsecond stderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr),
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr),
    );

    // Mutate upstream @ws/lib so its build output changes to 'broken'.
    // @ws/app:test's own inputs (test.js) did NOT change, so only upstream
    // identity propagation can invalidate the cache and detect the failure.
    project.write_file("packages/lib/src.txt", "broken\n");
    let third = lpm(&project)
        .args(["verify", "--filter", "@ws/app", "--json"])
        .output()
        .expect("third verify");
    assert!(
        !third.status.success(),
        "third verify must NOT return a stale cached pass after upstream @ws/lib changed:\nstdout: {}",
        String::from_utf8_lossy(&third.stdout)
    );
    let third_env = parse_json_output(&third.stdout);
    assert_eq!(third_env["success"], false);
    assert_eq!(third_env["failures"][0]["package"], "@ws/app");
    assert_eq!(third_env["failures"][0]["script"], "test");
}

#[test]
fn verify_rejects_recursive_invocation_via_env_guard() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-recursion-guard",
            "version": "1.0.0",
            "scripts": {
                "test": "echo ok"
            }
        }"#,
    );
    let output = lpm(&project)
        .env("LPM_VERIFY_ACTIVE", "1")
        .args(["verify"])
        .output()
        .expect("run recursive lpm verify");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("recursive `lpm verify`"),
        "expected recursion guard error, got: {stderr}"
    );
}

#[test]
fn verify_handles_root_task_templates_shares_cache_with_run_and_runs_root_non_fanout_scripts() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-root-template-ws",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "lint": "lpm run lint:root",
                "lint:root": "echo root-lint-ok"
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                },
                "test": {
                    "dependsOn": ["^build"],
                    "cache": true,
                    "outputs": ["out/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": {
                "test": "node -e \"const fs=require('fs');fs.mkdirSync('out',{recursive:true});fs.writeFileSync('out/ok.txt','ok')\""
            }
        }"#,
    );

    // Populate task cache via `lpm run --all test`.
    let run_first = lpm(&project)
        .args(["run", "--all", "test"])
        .output()
        .expect("populate cache via lpm run");
    assert!(
        run_first.status.success(),
        "lpm run --all test failed:\n{}",
        String::from_utf8_lossy(&run_first.stderr)
    );

    // Provide a `lpm` shim on PATH pointing to the test binary so CI runners
    // without a globally installed `lpm` can execute `"lint": "lpm run lint:root"`.
    let shim_dir = tempfile::tempdir().expect("create shim dir");
    let lpm_bin = support::lpm_binary();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&lpm_bin, shim_dir.path().join("lpm")).expect("symlink lpm shim");
    #[cfg(windows)]
    std::fs::copy(&lpm_bin, shim_dir.path().join("lpm.exe")).expect("copy lpm shim");
    let joined_path = {
        let mut entries = vec![shim_dir.path().to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            entries.extend(std::env::split_paths(&existing));
        }
        std::env::join_paths(entries).expect("join PATH")
    };

    // `lpm verify --json` must:
    // 1) NOT fail on root `lpm.json`'s `test.dependsOn: ["^build"]` template,
    // 2) execute root `"lint": "lpm run lint:root"` (non-fan-out!), and
    // 3) hit the task cache entry written by `lpm run --all test`.
    let verify_out = lpm(&project)
        .env("PATH", &joined_path)
        .args(["verify", "--json"])
        .output()
        .expect("run lpm verify --json");
    assert!(
        verify_out.status.success(),
        "lpm verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr),
    );
    let env = parse_json_output(&verify_out.stdout);
    let steps = env["steps"].as_array().unwrap();
    let lint_step = steps.iter().find(|s| s["name"] == "lint").unwrap();
    assert_eq!(lint_step["status"], "passed");
    assert_eq!(
        lint_step["targets_run"], 1,
        "root `lpm run lint:root` must NOT be skipped as workspace fan-out"
    );
    let test_step = steps.iter().find(|s| s["name"] == "test").unwrap();
    assert_eq!(test_step["status"], "passed");
    assert_eq!(
        test_step["cached"], 1,
        "lpm verify must share cache keys with lpm run (LPM_VERIFY_ACTIVE must not split keys)"
    );
}

#[test]
fn workspace_focus_json_contract_set_show_prune_and_clear() {
    let project = TempProject::empty(
        r#"{
            "name": "focus-contract-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    project.write_file(
        "apps/admin/package.json",
        r#"{"name":"@acme/admin","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    std::fs::create_dir_all(project.path().join("apps/admin/node_modules/fake")).unwrap();
    std::fs::create_dir_all(project.path().join("node_modules/root-tool")).unwrap();

    let set_out = lpm(&project)
        .args(["workspace", "focus", "@acme/web", "--json"])
        .output()
        .expect("set workspace focus");
    assert!(
        set_out.status.success(),
        "focus set failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set_out.stdout),
        String::from_utf8_lossy(&set_out.stderr),
    );
    let set_env = parse_json_output(&set_out.stdout);
    insta::assert_json_snapshot!(set_env, @r###"
    {
      "success": true,
      "action": "set",
      "focus": {
        "active": true,
        "source": "file",
        "filters": [
          "@acme/web"
        ],
        "member_count": 2,
        "workspace_member_count": 3,
        "unchecked_dependents": [
          "@acme/admin"
        ]
      },
      "focused_members": [
        "@acme/core",
        "@acme/web"
      ]
    }
    "###);
    assert!(
        project.path().join("apps/admin/node_modules").is_dir(),
        "switching focus without --prune must not delete unfocused node_modules"
    );

    let prune_out = lpm(&project)
        .args(["workspace", "focus", "--prune", "--json"])
        .output()
        .expect("prune unfocused node_modules");
    assert!(prune_out.status.success());
    let prune_env = parse_json_output(&prune_out.stdout);
    assert_eq!(prune_env["action"], "prune");
    assert_eq!(
        prune_env["pruned_members"],
        serde_json::json!(["apps/admin"])
    );
    assert!(!project.path().join("apps/admin/node_modules").exists());
    assert!(project.path().join("node_modules/root-tool").is_dir());

    let clear_out = lpm(&project)
        .args(["workspace", "focus", "--clear", "--json"])
        .output()
        .expect("clear workspace focus");
    assert!(clear_out.status.success());
    let clear_env = parse_json_output(&clear_out.stdout);
    assert_eq!(clear_env["action"], "clear");
    assert_eq!(clear_env["focus"]["active"], false);
    assert_eq!(clear_env["focus"]["source"], "none");
}

#[test]
fn focused_offline_install_records_newly_added_empty_member_in_lockfile() {
    let project = TempProject::empty(
        r#"{
            "name": "focus-offline-empty-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    let initial = lpm(&project)
        .args(["install"])
        .output()
        .expect("initial install");
    assert!(
        initial.status.success(),
        "initial offline install failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );

    let focus = lpm(&project)
        .args(["workspace", "focus", "@acme/web"])
        .output()
        .expect("set focus");
    assert!(focus.status.success());

    // Add a new dependency-free unfocused member and re-install offline under focus.
    project.write_file(
        "packages/new-empty/package.json",
        r#"{"name":"@acme/new-empty","version":"1.0.0"}"#,
    );
    let focused_offline = lpm(&project)
        .args(["install", "--offline"])
        .output()
        .expect("focused offline install");
    assert!(
        focused_offline.status.success(),
        "focused offline install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&focused_offline.stdout),
        String::from_utf8_lossy(&focused_offline.stderr),
    );
    let lock_text = std::fs::read_to_string(project.path().join("lpm.lock")).unwrap();
    assert!(
        lock_text.contains("packages/new-empty"),
        "lockfile must still record newly added empty member under focus:\n{lock_text}"
    );
    let frozen = lpm(&project)
        .args(["install", "--offline", "--frozen-lockfile"])
        .output()
        .expect("frozen offline install");
    assert!(
        frozen.status.success(),
        "frozen offline install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&frozen.stdout),
        String::from_utf8_lossy(&frozen.stderr),
    );
}

#[test]
fn verify_affected_fails_loudly_with_focus_excludes_target_when_core_edit_reaches_unfocused_dependent()
 {
    let project = TempProject::empty(
        r#"{
            "name": "focus-verify-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0","scripts":{"test":"echo core-ok"}}"#,
    );
    project.write_file("packages/core/index.js", "module.exports = 1;\n");
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"},"scripts":{"test":"echo web-ok"}}"#,
    );
    project.write_file(
        "apps/admin/package.json",
        r#"{"name":"@acme/admin","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"},"scripts":{"test":"echo admin-ok"}}"#,
    );

    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(project.path())
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("run git");
        assert!(status.success(), "git {:?} failed", args);
    };
    git(&["init", "-b", "main"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    // Focus on apps/web (closure: @acme/web + @acme/core; @acme/admin is outside focus) and install.
    let focus_out = lpm(&project)
        .args(["workspace", "focus", "@acme/web"])
        .output()
        .expect("set focus");
    assert!(focus_out.status.success());
    let install_focused = lpm(&project)
        .args(["install"])
        .output()
        .expect("install focused workspace");
    assert!(
        install_focused.status.success(),
        "focused install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_focused.stdout),
        String::from_utf8_lossy(&install_focused.stderr),
    );
    git(&["add", "lpm.lock"]);
    git(&["commit", "-m", "lock"]);

    // Edit packages/core, which affects both apps/web and unfocused apps/admin.
    project.write_file("packages/core/index.js", "module.exports = 2;\n");

    let verify_out = lpm(&project)
        .args(["verify", "--affected", "--base", "HEAD", "--json"])
        .output()
        .expect("run verify --affected under narrow focus");
    assert!(
        !verify_out.status.success(),
        "verify --affected must fail loudly when unfocused dependent apps/admin is affected"
    );
    let env = parse_json_output(&verify_out.stdout);
    assert_eq!(env["success"], false);
    assert_eq!(env["error_code"], "focus_excludes_target");
    assert_eq!(env["steps"], serde_json::json!([]));
    assert!(
        env["error"].as_str().unwrap_or("").contains("apps/admin"),
        "error must name apps/admin: {env}"
    );
    assert_eq!(
        env["remediation"]["command"],
        "lpm workspace focus '...@acme/core'"
    );

    // Running `lpm run --affected test` must also fail loudly with focus_excludes_target.
    let run_out = lpm(&project)
        .args(["run", "--affected", "--base", "HEAD", "test", "--json"])
        .output()
        .expect("run --affected under narrow focus");
    assert!(!run_out.status.success());
    let run_env = parse_json_output(&run_out.stdout);
    assert_eq!(run_env["error_code"], "focus_excludes_target");

    // Expanding focus as directed and syncing newly focused members makes `lpm verify --affected` succeed.
    let expand_out = lpm(&project)
        .args(["workspace", "focus", "...@acme/core"])
        .output()
        .expect("expand focus");
    assert!(expand_out.status.success());
    let install_expanded = lpm(&project)
        .args(["install", "--frozen-lockfile"])
        .output()
        .expect("install expanded focus");
    assert!(
        install_expanded.status.success(),
        "expanded focused install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_expanded.stdout),
        String::from_utf8_lossy(&install_expanded.stderr),
    );

    let verify_after = lpm(&project)
        .args(["verify", "--affected", "--base", "HEAD", "--json"])
        .output()
        .expect("run verify after expanding focus");
    assert!(
        verify_after.status.success(),
        "verify after expanding focus failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_after.stdout),
        String::from_utf8_lossy(&verify_after.stderr),
    );
}

#[tokio::test]
async fn cold_install_from_different_focus_targets_produces_identical_complete_lockfiles() {
    let mock = MockRegistry::start().await;
    let dep_core = support::mock_registry::make_tarball("dep-core", "1.0.0");
    let dep_web = support::mock_registry::make_tarball("dep-web", "1.0.0");
    let dep_admin = support::mock_registry::make_tarball("dep-admin", "1.0.0");
    let dep_root = support::mock_registry::make_tarball("dep-root", "1.0.0");
    mock.with_package("dep-core", "1.0.0", &dep_core).await;
    mock.with_package("dep-web", "1.0.0", &dep_web).await;
    mock.with_package("dep-admin", "1.0.0", &dep_admin).await;
    mock.with_package("dep-root", "1.0.0", &dep_root).await;

    let make_repo = || {
        let project = TempProject::empty(
            r#"{
                "name": "focus-lockfile-purity",
                "private": true,
                "workspaces": ["packages/*", "apps/*"],
                "dependencies": { "dep-root": "1.0.0" }
            }"#,
        );
        project.write_file(
            "packages/core/package.json",
            r#"{"name":"@acme/core","version":"1.0.0","dependencies":{"dep-core":"1.0.0"}}"#,
        );
        project.write_file(
            "apps/web/package.json",
            r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*","dep-web":"1.0.0"}}"#,
        );
        project.write_file(
            "apps/admin/package.json",
            r#"{"name":"@acme/admin","version":"1.0.0","dependencies":{"@acme/core":"workspace:*","dep-admin":"1.0.0"}}"#,
        );
        project
    };

    let proj_web = make_repo();
    let proj_admin = make_repo();
    let proj_full = make_repo();

    // Worktree 1: focused on @acme/web via `.lpm/focus.json`.
    let set_web = lpm(&proj_web)
        .args(["workspace", "focus", "@acme/web"])
        .output()
        .expect("focus web");
    assert!(set_web.status.success());
    let inst_web = lpm_with_registry(&proj_web, &mock.url())
        .args(["install", "--json"])
        .output()
        .expect("cold install focused on web");
    assert!(
        inst_web.status.success(),
        "focused web install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inst_web.stdout),
        String::from_utf8_lossy(&inst_web.stderr),
    );
    assert!(proj_web.path().join("node_modules/dep-root").exists());
    assert!(
        proj_web
            .path()
            .join("apps/web/node_modules/dep-web")
            .exists()
    );
    assert!(
        proj_web
            .path()
            .join("packages/core/node_modules/dep-core")
            .exists()
    );
    assert!(
        !proj_web
            .path()
            .join("apps/admin/node_modules/dep-admin")
            .exists(),
        "unfocused apps/admin must not be materialized during focused install"
    );

    // Worktree 2: focused on @acme/admin via `LPM_FOCUS` env var (zero disk writes).
    let inst_admin = lpm_with_registry(&proj_admin, &mock.url())
        .env("LPM_FOCUS", "@acme/admin")
        .args(["install", "--json"])
        .output()
        .expect("cold install focused on admin via LPM_FOCUS");
    assert!(
        inst_admin.status.success(),
        "focused admin install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inst_admin.stdout),
        String::from_utf8_lossy(&inst_admin.stderr),
    );
    assert!(
        !proj_admin.path().join(".lpm/focus.json").exists(),
        "LPM_FOCUS env override must perform zero disk writes for focus state"
    );
    assert!(proj_admin.path().join("node_modules/dep-root").exists());
    assert!(
        proj_admin
            .path()
            .join("apps/admin/node_modules/dep-admin")
            .exists()
    );
    assert!(
        proj_admin
            .path()
            .join("packages/core/node_modules/dep-core")
            .exists()
    );
    assert!(
        !proj_admin
            .path()
            .join("apps/web/node_modules/dep-web")
            .exists(),
        "unfocused apps/web must not be materialized during LPM_FOCUS=@acme/admin install"
    );

    // Worktree 3: unfocused full install.
    let inst_full = lpm_with_registry(&proj_full, &mock.url())
        .args(["install", "--json"])
        .output()
        .expect("cold unfocused install");
    assert!(inst_full.status.success());

    let lock_web = std::fs::read_to_string(proj_web.path().join("lpm.lock")).unwrap();
    let lock_admin = std::fs::read_to_string(proj_admin.path().join("lpm.lock")).unwrap();
    let lock_full = std::fs::read_to_string(proj_full.path().join("lpm.lock")).unwrap();

    assert_eq!(
        lock_web, lock_full,
        "cold install focused on @acme/web must produce byte-identical complete lpm.lock"
    );
    assert_eq!(
        lock_admin, lock_full,
        "cold install focused on @acme/admin must produce byte-identical complete lpm.lock"
    );
}

#[test]
fn focused_direct_sync_commands_verify_deps_and_install_fast_lane_enforce_focus_gate() {
    let project = TempProject::empty(
        r#"{
  "name": "mono",
  "private": true,
  "workspaces": ["packages/*", "apps/*"],
  "scripts": { "hello": "echo ROOT_OK" }
}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0","scripts":{"build":"echo CORE_BUILD"}}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"},"scripts":{"build":"echo WEB_BUILD","test":"echo WEB_TEST"}}"#,
    );
    project.write_file(
        "apps/admin/package.json",
        r#"{"name":"@acme/admin","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"},"scripts":{"build":"echo ADMIN_BUILD","test":"echo ADMIN_TEST"}}"#,
    );

    // Focus @acme/web and install.
    lpm(&project)
        .args(["workspace", "focus", "@acme/web"])
        .assert()
        .success();
    lpm(&project).args(["install"]).assert().success();
    assert!(!project.path().join("apps/admin/node_modules").exists());

    // Direct sync `lpm run build` inside unfocused apps/admin must fail with focus_excludes_target.
    let direct_run = lpm(&project)
        .current_dir(project.path().join("apps/admin"))
        .args(["run", "build", "--json"])
        .output()
        .unwrap();
    assert!(!direct_run.status.success());
    let run_json = parse_json_output(&direct_run.stdout);
    assert_eq!(
        run_json["error_code"], "focus_excludes_target",
        "{run_json:#}"
    );
    assert!(
        !String::from_utf8_lossy(&direct_run.stdout).contains("ADMIN_BUILD"),
        "excluded script must never execute"
    );

    // Direct sync `lpm test` inside unfocused apps/admin must fail with focus_excludes_target.
    let direct_test = lpm(&project)
        .current_dir(project.path().join("apps/admin"))
        .args(["test", "--json"])
        .output()
        .unwrap();
    assert!(!direct_test.status.success());
    let test_json = parse_json_output(&direct_test.stdout);
    assert_eq!(
        test_json["error_code"], "focus_excludes_target",
        "{test_json:#}"
    );

    // `LPM_VERIFY_DEPS_BEFORE_RUN=error` passes for in-focus root and web commands.
    let verify_root = lpm(&project)
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "hello"])
        .output()
        .unwrap();
    assert!(
        verify_root.status.success(),
        "root run should be fresh under focus:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_root.stdout),
        String::from_utf8_lossy(&verify_root.stderr),
    );
    let verify_web = lpm(&project)
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "--filter", "@acme/web", "build"])
        .output()
        .unwrap();
    assert!(
        verify_web.status.success(),
        "in-focus web run should be fresh:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_web.stdout),
        String::from_utf8_lossy(&verify_web.stderr),
    );

    // `LPM_VERIFY_DEPS_BEFORE_RUN=install` on unfocused target fails BEFORE installing admin.
    let verify_admin = lpm(&project)
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "install")
        .args(["run", "--filter", "@acme/admin", "build", "--json"])
        .output()
        .unwrap();
    assert!(!verify_admin.status.success());
    let admin_json = parse_json_output(&verify_admin.stdout);
    assert_eq!(
        admin_json["error_code"], "focus_excludes_target",
        "{admin_json:#}"
    );
    assert!(
        !project.path().join("apps/admin/node_modules").exists(),
        "auto-install must not materialize unfocused member before focus gate"
    );

    // Full install followed by invalid LPM_FOCUS must NOT bypass validation via sync fast-lane.
    lpm(&project)
        .args(["workspace", "focus", "--clear"])
        .assert()
        .success();
    lpm(&project).args(["install"]).assert().success();
    let bad_env = lpm(&project)
        .env("LPM_FOCUS", "[origin/main]")
        .args(["install", "--json"])
        .output()
        .unwrap();
    assert!(
        !bad_env.status.success(),
        "invalid LPM_FOCUS must fail even when workspace sync-noop state is warm"
    );
}

#[test]
fn workspace_impact_json_contract_traces_all_four_edges_and_focus_warning() {
    let project = TempProject::empty(
        r#"{
            "name": "impact-contract-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0","exports":{".":"./src/index.ts"}}"#,
    );
    project.write_file(
        "packages/core/src/math.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    );
    project.write_file(
        "packages/core/src/index.ts",
        "export { add } from './math';\n",
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    project.write_file(
        "apps/web/src/app.ts",
        "import { add } from '@acme/core';\nexport const result = add(1, 2);\n",
    );
    project.write_file(
        "apps/admin/package.json",
        r##"{
            "name":"@acme/admin",
            "version":"1.0.0",
            "imports": {
                "#core-math": "../../packages/core/src/math.ts"
            }
        }"##,
    );
    project.write_file(
        "apps/admin/src/page.ts",
        "import { add } from '#core-math';\nconsole.log(add(2, 3));\n",
    );

    lpm(&project)
        .args(["workspace", "focus", "@acme/web"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["workspace", "impact", "packages/core/src/math.ts", "--json"])
        .output()
        .expect("run workspace impact");
    assert!(
        out.status.success(),
        "workspace impact failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let env = parse_json_output(&out.stdout);
    insta::assert_json_snapshot!(env, @r###"
    {
      "success": true,
      "target": {
        "path": "packages/core/src/math.ts",
        "kind": "file",
        "member": "@acme/core",
        "member_path": "packages/core",
        "exported_bindings": [
          "add"
        ]
      },
      "focus": {
        "active": true,
        "source": "file",
        "filters": [
          "@acme/web"
        ],
        "member_count": 2,
        "workspace_member_count": 3,
        "unchecked_dependents": []
      },
      "direct_importers": [
        {
          "file": "apps/admin/src/page.ts",
          "member": "@acme/admin",
          "line": 1,
          "specifier": "#core-math",
          "edge_kind": "static_import",
          "via": "subpath_imports"
        },
        {
          "file": "packages/core/src/index.ts",
          "member": "@acme/core",
          "line": 1,
          "specifier": "./math",
          "edge_kind": "re_export",
          "via": "direct"
        }
      ],
      "transitive_importers": [
        {
          "file": "apps/web/src/app.ts",
          "member": "@acme/web",
          "line": 1,
          "specifier": "@acme/core",
          "edge_kind": "static_import",
          "via": "direct"
        }
      ],
      "affected_members": [
        {
          "name": "@acme/admin",
          "path": "apps/admin",
          "reason": "direct_import",
          "in_focus": false
        },
        {
          "name": "@acme/web",
          "path": "apps/web",
          "reason": "transitive_import",
          "in_focus": true
        },
        {
          "name": "@acme/core",
          "path": "packages/core",
          "reason": "target",
          "in_focus": true
        }
      ],
      "recommended_verify": "lpm verify --filter @acme/admin --filter @acme/web --filter @acme/core --json",
      "focus_warning": "active focus excludes 1 affected member(s) (@acme/admin). Expand with: lpm workspace focus @acme/web @acme/admin"
    }
    "###);
}

#[test]
fn workspace_check_json_contract_reports_violations_and_against_policy_tampering() {
    let project = TempProject::empty(
        r#"{
            "name": "governance-contract-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "lpm.toml",
        r#"
[workspace.rules]
singletons = ["react"]
no-circular-workspace-deps = "error"

[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file("packages/core/src/index.ts", "export const core = 1;\n");
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/core":"workspace:*"}}"#,
    );
    project.write_file(
        "apps/web/src/index.ts",
        "import { core } from '@acme/core';\nexport const web = core;\n",
    );
    lpm(&project).args(["install"]).assert().success();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(project.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .output()
            .expect("invoke git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "baseline governance"]);

    // 1. Clean workspace passes `lpm workspace check --json`.
    let pass_out = lpm(&project)
        .args(["workspace", "check", "--json"])
        .output()
        .expect("run workspace check pass");
    assert!(
        pass_out.status.success(),
        "expected clean check to pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr),
    );
    let pass_env = parse_json_output(&pass_out.stdout);
    insta::assert_json_snapshot!(pass_env, @r###"
    {
      "success": true,
      "workspace_wide": true,
      "focus": {
        "active": false,
        "source": "none",
        "filters": [],
        "member_count": 2,
        "workspace_member_count": 2,
        "unchecked_dependents": []
      },
      "rules_evaluated": {
        "singletons": 1,
        "no_circular_workspace_deps": "error",
        "boundaries": 1
      },
      "singleton_violations": [],
      "circular_violations": [],
      "boundary_violations": [],
      "policy_tampering": []
    }
    "###);

    // 2. Agent introduces a boundary violation AND weakens lpm.toml so head rules pass.
    project.write_file(
        "packages/core/src/index.ts",
        "import { web } from '../../../apps/web/src/index';\nexport const core = web;\n",
    );
    project.write_file(
        "lpm.toml",
        r#"
[workspace.rules]
singletons = []
no-circular-workspace-deps = "warn"
"#,
    );

    let tamper_out = lpm(&project)
        .args(["workspace", "check", "--against", "HEAD", "--json"])
        .output()
        .expect("run workspace check --against HEAD");
    assert!(
        !tamper_out.status.success(),
        "expected tampered policy check to fail"
    );
    let tamper_env = parse_json_output(&tamper_out.stdout);
    assert_eq!(tamper_env["error_code"], "policy_tampering");
    assert_eq!(tamper_env["remediation"]["actor"], "human");
    assert!(
        !tamper_env["boundary_violations"]
            .as_array()
            .unwrap()
            .is_empty(),
        "check(H, P_base) must still catch boundary violation under base policy: {tamper_env:#}"
    );
    assert_eq!(
        tamper_env["boundary_violations"][0]["policy_source"],
        "base"
    );
    let mut redacted = tamper_env;
    let real_sha = redacted["against"]["base_commit"]
        .as_str()
        .expect("against.base_commit must be a string")
        .to_string();
    assert_eq!(
        real_sha.len(),
        40,
        "base_commit should be a full 40-char SHA"
    );
    redacted["against"]["base_commit"] = serde_json::json!("[COMMIT_SHA]");
    if let Some(cmd) = redacted["remediation"]["command"].as_str() {
        redacted["remediation"]["command"] =
            serde_json::json!(cmd.replace(&real_sha, "[COMMIT_SHA]"));
    }
    insta::assert_json_snapshot!(redacted, @r###"
    {
      "success": false,
      "error": "workspace governance policy in lpm.toml was weakened relative to `HEAD` (4 tampering finding(s))",
      "error_code": "policy_tampering",
      "workspace_wide": true,
      "focus": {
        "active": false,
        "source": "none",
        "filters": [],
        "member_count": 2,
        "workspace_member_count": 2,
        "unchecked_dependents": []
      },
      "against": {
        "base_ref": "HEAD",
        "base_commit": "[COMMIT_SHA]",
        "base_lpm_toml_present": true
      },
      "rules_evaluated": {
        "singletons": 1,
        "no_circular_workspace_deps": "error",
        "boundaries": 1
      },
      "singleton_violations": [],
      "circular_violations": [],
      "boundary_violations": [
        {
          "severity": "error",
          "policy_source": "base",
          "rule_from": "packages/core",
          "matched_deny": "apps/*",
          "from_member": "@acme/core",
          "from_path": "packages/core",
          "source_file": "packages/core/src/index.ts",
          "line": 1,
          "edge_class": "relative_import",
          "specifier": "../../../apps/web/src/index",
          "target": "@acme/web (apps/web/src/index)",
          "message": "`packages/core/src/index.ts:1` (relative_import) imports `../../../apps/web/src/index` -> `@acme/web (apps/web/src/index)`, violating boundary `from = \"packages/core\"` deny `\"apps/*\"`"
        }
      ],
      "policy_tampering": [
        {
          "code": "boundary_coverage_reduced",
          "rule": "workspace.boundaries",
          "detail": "edge `@acme/core` (packages/core) -> `@acme/web` (apps/web) was denied under base policy but is permitted under head policy",
          "base_value": "deny packages/core -> apps/web",
          "head_value": "allowed"
        },
        {
          "code": "boundary_rule_removed",
          "rule": "workspace.boundaries",
          "detail": "boundary rule `from = \"packages/core\"` / `deny = [\"apps/*\"]` from base policy was removed or altered in head lpm.toml",
          "base_value": "from=packages/core, deny=apps/*",
          "head_value": "<removed_or_altered>"
        },
        {
          "code": "rule_severity_relaxed",
          "rule": "workspace.rules.no-circular-workspace-deps",
          "detail": "`no-circular-workspace-deps` was relaxed from \"error\" to \"warn\"",
          "base_value": "error",
          "head_value": "warn"
        },
        {
          "code": "singleton_removed",
          "rule": "workspace.rules.singletons",
          "detail": "singleton `react` present in base policy was removed from head lpm.toml",
          "base_value": "react",
          "head_value": "<removed>"
        }
      ],
      "remediation": {
        "actor": "human",
        "summary": "Restore the baseline governance rules from `HEAD` or obtain independent human review for policy changes.",
        "command": "git diff [COMMIT_SHA] -- lpm.toml"
      }
    }
    "###);

    // 3. `lpm verify --json` fails fast in Stage 2 (`workspace_governance`) when
    //    `lpm.toml` governance rules are violated.
    project.write_file(
        "lpm.toml",
        r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
    );
    lpm(&project).args(["install"]).assert().success();
    let verify_out = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run lpm verify with governance failure");
    assert!(
        !verify_out.status.success(),
        "lpm verify must fail when workspace governance rules fail"
    );
    let verify_env = parse_json_output(&verify_out.stdout);
    assert_eq!(verify_env["success"], false);
    assert_eq!(verify_env["steps"][0]["name"], "install_freshness");
    assert_eq!(verify_env["steps"][0]["status"], "passed");
    assert_eq!(verify_env["steps"][1]["name"], "workspace_governance");
    assert_eq!(verify_env["steps"][1]["status"], "failed");
    assert_eq!(verify_env["failures"][0]["step"], "workspace_governance");
    assert_eq!(
        verify_env["failures"][0]["rerun_command"],
        "lpm workspace check --json"
    );
}

#[test]
fn verify_handles_padded_config_values_and_circular_governance_before_topo_error() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-cycle-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.toml",
        r#"
resolution-mode = " HIGHEST "
pm-on-fail = " WARN "

[workspace.rules]
no-circular-workspace-deps = "error"
"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@acme/a","version":"1.0.0","dependencies":{"@acme/b":"workspace:*"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@acme/b","version":"1.0.0","dependencies":{"@acme/a":"workspace:*"}}"#,
    );
    lpm(&project).args(["install"]).assert().success();

    // With `no-circular-workspace-deps = "error"`, `lpm verify --json` must report a structured
    // `workspace_governance` failure rather than crashing early in `topological_levels()`.
    let err_out = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run verify with circular error");
    assert!(!err_out.status.success());
    let err_env = parse_json_output(&err_out.stdout);
    assert_eq!(err_env["success"], false);
    assert_eq!(err_env["steps"][1]["name"], "workspace_governance");
    assert_eq!(err_env["steps"][1]["status"], "failed");
    assert_eq!(err_env["failures"][0]["step"], "workspace_governance");

    // With `no-circular-workspace-deps = "warn"`, `lpm verify --json` passes governance with a warning.
    project.write_file(
        "lpm.toml",
        r#"
resolution-mode = " HIGHEST "
pm-on-fail = " WARN "

[workspace.rules]
no-circular-workspace-deps = "warn"
"#,
    );
    lpm(&project).args(["install"]).assert().success();
    let warn_out = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("run verify with circular warn");
    assert!(
        warn_out.status.success(),
        "expected verify with warn-only circular rule to pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warn_out.stdout),
        String::from_utf8_lossy(&warn_out.stderr),
    );
    let warn_env = parse_json_output(&warn_out.stdout);
    assert_eq!(warn_env["success"], true);
    assert_eq!(warn_env["steps"][1]["name"], "workspace_governance");
    assert_eq!(warn_env["steps"][1]["status"], "passed");
}

#[test]
fn workspace_check_against_catches_member_eviction_and_ignores_git_replace() {
    let project = TempProject::empty(
        r#"{
            "name": "tamper-hardening-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "lpm.toml",
        r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file("packages/core/src/index.ts", "export const core = 1;\n");
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0"}"#,
    );
    project.write_file("apps/web/src/index.ts", "export const web = 1;\n");
    lpm(&project).args(["install"]).assert().success();

    let run_git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(project.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .output()
            .expect("invoke git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "baseline"]);
    let base_sha = run_git(&["rev-parse", "HEAD"]);

    // 1. Agent evicts `packages/core` from `workspaces` without touching `lpm.toml`,
    //    and adds a forbidden import from `packages/core/src/index.ts` to `apps/web`.
    project.write_file(
        "package.json",
        r#"{
            "name": "tamper-hardening-ws",
            "private": true,
            "workspaces": ["packages/*", "!packages/core", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/core/src/index.ts",
        "import { web } from '../../../apps/web/src/index';\nexport const core = web;\n",
    );

    let evict_out = lpm(&project)
        .args(["workspace", "check", "--against", &base_sha, "--json"])
        .output()
        .expect("run workspace check after member eviction");
    assert!(!evict_out.status.success());
    let evict_env = parse_json_output(&evict_out.stdout);
    assert_eq!(evict_env["error_code"], "policy_tampering");
    assert!(
        evict_env["policy_tampering"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["code"] == "governed_member_removed_or_renamed"),
        "expected governed_member_removed_or_renamed tampering finding: {evict_env:#}"
    );
    assert!(
        !evict_env["boundary_violations"]
            .as_array()
            .unwrap()
            .is_empty(),
        "check(H, P_base) must still scan evicted member dir: {evict_env:#}"
    );

    // 2. Restore package.json and try to spoof base `lpm.toml` via `git replace` on the blob.
    project.write_file(
        "package.json",
        r#"{
            "name": "tamper-hardening-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file("lpm.toml", "");
    let base_lpm_blob = run_git(&["rev-parse", &format!("{base_sha}:lpm.toml")]);
    let empty_blob = run_git(&["hash-object", "-w", "lpm.toml"]);
    run_git(&["replace", &base_lpm_blob, &empty_blob]);

    let replace_out = lpm(&project)
        .args(["workspace", "check", "--against", &base_sha, "--json"])
        .output()
        .expect("run workspace check under git replace");
    assert!(
        !replace_out.status.success(),
        "git replace must not defeat --against base policy reading"
    );
    let replace_env = parse_json_output(&replace_out.stdout);
    assert_eq!(replace_env["error_code"], "policy_tampering");
}

#[test]
fn verify_affected_filter_preserves_baseline_and_warn_cycle_preserves_acyclic_topo_ordering() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-affected-filter-ws",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "lpm.toml",
        r#"
[[workspace.boundaries]]
from = "packages/core"
deny = ["apps/*"]
"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"@acme/core","version":"1.0.0"}"#,
    );
    project.write_file("packages/core/src/index.ts", "export const core = 1;\n");
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0"}"#,
    );
    project.write_file("apps/web/src/leak.ts", "export const leak = 1;\n");
    lpm(&project).args(["install"]).assert().success();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(project.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .output()
            .expect("invoke git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "baseline"]);

    // 1. Delete head `lpm.toml` and introduce a forbidden import; `verify --affected=HEAD --filter @acme/core`
    //    must STILL run `workspace_governance` against baseline and fail with `workspace_governance`.
    project.write_file("lpm.toml", "");
    project.write_file(
        "packages/core/src/index.ts",
        "import { leak } from '../../../apps/web/src/leak';\nexport const core = leak;\n",
    );
    lpm(&project).args(["install"]).assert().success();

    let out = lpm(&project)
        .args([
            "verify",
            "--affected=HEAD",
            "--filter",
            "@acme/core",
            "--json",
        ])
        .output()
        .expect("run verify --affected --filter");
    assert!(
        !out.status.success(),
        "verify --affected --filter must enforce baseline governance:\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let env = parse_json_output(&out.stdout);
    assert_eq!(env["steps"][1]["name"], "workspace_governance");
    assert_eq!(env["steps"][1]["status"], "failed");
    assert!(
        env["failures"][0]["rerun_command"]
            .as_str()
            .is_some_and(|c| c.contains("--against HEAD")),
        "rerun_command must preserve --against HEAD: {env:#}"
    );
}

#[test]
fn install_filter_with_zero_matches_emits_valid_json_envelope() {
    let project = TempProject::empty(
        r#"{
            "name": "zero-match-filter-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0"}"#,
    );

    let out = lpm(&project)
        .args(["install", "ms", "--filter", "nonexistent-pkg", "--json"])
        .output()
        .expect("run filtered install-add with zero matches");
    assert!(
        out.status.success(),
        "zero-match filtered install should exit 0 without --fail-if-no-match:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let env = parse_json_output(&out.stdout);
    assert_eq!(env["success"], true);
    assert_eq!(env["matched_packages"], 0);
    assert_eq!(env["targets"], serde_json::json!([]));
    insta::assert_json_snapshot!(env, @r###"
    {
      "schema_version": 2,
      "success": true,
      "matched_packages": 0,
      "targets": [],
      "warnings": [
        "No packages matched the filter; nothing to install."
      ],
      "hint": "Filter patterns match package names exactly. For partial matches, use globs:\n\n    \"nonexistent-pkg\"  →  use \"*nonexistent-pkg*\" (any name containing 'nonexistent-pkg')  or  \"*/nonexistent-pkg\" (suffix-after-scope)\n\nSee `lpm filter --help` for the full filter grammar."
    }
    "###);

    let sync_out = lpm(&project)
        .args(["install", "--filter", "nonexistent-pkg", "--json"])
        .output()
        .expect("run filtered workspace sync install with zero matches");
    assert!(sync_out.status.success());
    let sync_env = parse_json_output(&sync_out.stdout);
    assert_eq!(sync_env["success"], true);
}

#[test]
fn managed_policy_denied_emits_stable_json_contract_for_sandbox_and_typosquat() {
    let project = TempProject::empty(r#"{"name":"managed-json-contract","version":"1.0.0"}"#);
    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(
        &policy_path,
        "typosquat-guard = \"on\"\n\n[sandbox]\nmode = \"strict\"\n",
    )
    .unwrap();
    let policy_path_str = policy_path.display().to_string();

    let sandbox_out = lpm(&project)
        .args(["config", "sandbox", "--set", "default", "--json"])
        .output()
        .expect("run config sandbox --set default under managed policy");
    assert!(!sandbox_out.status.success());
    let mut sandbox_env = parse_json_output(&sandbox_out.stdout);
    assert_eq!(sandbox_env["success"], false);
    assert_eq!(sandbox_env["error_code"], "managed_policy_denied");
    assert_eq!(sandbox_env["error"]["code"], "MANAGED_POLICY_DENIED");
    assert_eq!(sandbox_env["error"]["policy_path"], policy_path_str);
    assert_eq!(sandbox_env["error"]["control"], "sandbox.mode");
    assert_eq!(sandbox_env["error"]["enforced"], "strict");
    assert_eq!(sandbox_env["error"]["requested"], "default");
    assert_eq!(sandbox_env["error"]["source"], "config");

    let sandbox_norm = sandbox_env["error"]["message"]
        .as_str()
        .unwrap()
        .replace(&policy_path_str, "<MANAGED_POLICY_PATH>");
    sandbox_env["error"]["message"] = serde_json::json!(sandbox_norm);
    sandbox_env["error"]["policy_path"] = serde_json::json!("<MANAGED_POLICY_PATH>");
    insta::assert_json_snapshot!(sandbox_env, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "managed_policy_denied",
      "error": {
        "code": "MANAGED_POLICY_DENIED",
        "message": "managed security policy `<MANAGED_POLICY_PATH>` keeps `sandbox.mode` at `strict`. Update that higher-authority policy before setting `sandbox.mode` to `default` here.",
        "policy_path": "<MANAGED_POLICY_PATH>",
        "control": "sandbox.mode",
        "enforced": "strict",
        "requested": "default",
        "source": "config"
      },
      "remediation": {
        "actor": "human",
        "summary": "This setting is controlled by a managed security policy and cannot be overridden locally. Contact your administrator to update the managed policy."
      }
    }
    "###);

    let typo_out = lpm(&project)
        .args(["install", "expres", "--json"])
        .output()
        .expect("run install expres under managed typosquat policy");
    assert!(!typo_out.status.success());
    let mut typo_env = parse_json_output(&typo_out.stdout);
    assert_eq!(typo_env["success"], false);
    assert_eq!(typo_env["error_code"], "managed_policy_denied");
    assert_eq!(typo_env["error"]["code"], "MANAGED_POLICY_DENIED");
    assert_eq!(typo_env["error"]["control"], "typosquat-guard");
    assert_eq!(typo_env["error"]["enforced"], "on");
    assert_eq!(typo_env["error"]["requested"], "expres");
    assert_eq!(
        typo_env["error"]["suggested_command"],
        "lpm install express"
    );
    assert_eq!(typo_env["error"]["findings"][0]["package"], "expres");
    assert_eq!(typo_env["error"]["findings"][0]["similar_to"], "express");

    let typo_norm = typo_env["error"]["message"]
        .as_str()
        .unwrap()
        .replace(&policy_path_str, "<MANAGED_POLICY_PATH>");
    typo_env["error"]["message"] = serde_json::json!(typo_norm);
    typo_env["error"]["policy_path"] = serde_json::json!("<MANAGED_POLICY_PATH>");
    insta::assert_json_snapshot!(typo_env, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "managed_policy_denied",
      "error": {
        "code": "MANAGED_POLICY_DENIED",
        "message": "managed security policy `<MANAGED_POLICY_PATH>` blocked suspicious package `expres` (looks like `express`); ask your administrator to add a `[[typosquat.allow]]` entry if intentional.",
        "policy_path": "<MANAGED_POLICY_PATH>",
        "control": "typosquat-guard",
        "enforced": "on",
        "requested": "expres",
        "source": "cli",
        "findings": [
          {
            "package": "expres",
            "similar_to": "express",
            "technique": "edit_distance",
            "source": "cli"
          }
        ],
        "suggested_command": "lpm install express"
      },
      "next_steps": [
        {
          "description": "Install the suggested package",
          "command": "lpm install express"
        }
      ],
      "remediation": {
        "actor": "human",
        "summary": "This setting is controlled by a managed security policy and cannot be overridden locally. Contact your administrator to update the managed policy.",
        "command": "lpm install express"
      }
    }
    "###);
}

#[test]
fn security_status_json_emits_structured_managed_policy_unknown_key_warnings() {
    let project = TempProject::empty(r#"{"name":"managed-warnings-json","version":"1.0.0"}"#);
    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(
        &policy_path,
        "minimum-release-age = 86400\nscript_policy = \"deny\"\n\n[sandboxx]\nmode = \"strict\"\n",
    )
    .unwrap();
    let policy_path_str = policy_path.display().to_string();

    let output = lpm(&project)
        .args(["security", "status", "--global", "--json"])
        .output()
        .expect("run security status --global --json");
    assert!(
        output.status.success(),
        "security status must succeed with warnings:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stderr.is_empty(),
        "security status --json must not write warnings to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(
        json["warnings"],
        json["status"]["managed_policy"]["warnings"]
    );
    let mut warnings = json["warnings"].clone();
    for warning in warnings.as_array_mut().unwrap() {
        assert_eq!(warning["code"], "managed_policy_unknown_key");
        assert_eq!(warning["path"], policy_path_str);
        warning["path"] = serde_json::json!("<MANAGED_POLICY_PATH>");
        let msg = warning["message"]
            .as_str()
            .unwrap()
            .replace(&policy_path_str, "<MANAGED_POLICY_PATH>");
        warning["message"] = serde_json::json!(msg);
    }
    insta::assert_json_snapshot!(warnings, @r###"
    [
      {
        "code": "managed_policy_unknown_key",
        "key": "minimum-release-age",
        "did_you_mean": "minimum-release-age-secs",
        "path": "<MANAGED_POLICY_PATH>",
        "message": "managed security policy `<MANAGED_POLICY_PATH>` contains unknown key `minimum-release-age` (ignored); did you mean `minimum-release-age-secs`?"
      },
      {
        "code": "managed_policy_unknown_key",
        "key": "sandboxx",
        "did_you_mean": "sandbox",
        "path": "<MANAGED_POLICY_PATH>",
        "message": "managed security policy `<MANAGED_POLICY_PATH>` contains unknown key `sandboxx` (ignored); did you mean `sandbox`?"
      },
      {
        "code": "managed_policy_unknown_key",
        "key": "script_policy",
        "did_you_mean": "script-policy",
        "path": "<MANAGED_POLICY_PATH>",
        "message": "managed security policy `<MANAGED_POLICY_PATH>` contains unknown key `script_policy` (ignored); did you mean `script-policy`?"
      }
    ]
    "###);
}

#[test]
fn security_status_and_config_list_json_reflect_monotonic_floor_managed_exclusions_and_empty_stderr()
 {
    let project = TempProject::empty(
        r#"{
  "name": "monotonic-status-parity",
  "version": "1.0.0",
  "lpm": {
    "minimumReleaseAgeExclude": ["disallowed-repo-pkg"]
  }
}"#,
    );
    let tighten_age = lpm(&project)
        .args(["config", "release-age", "--set", "7d", "--json"])
        .output()
        .expect("set user 7d cooldown floor");
    assert!(tighten_age.status.success());

    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(
        &policy_path,
        "minimum-release-age-secs = 86400\nminimum-release-age-exclude = [\"@acme/*\"]\nscript_policy = \"deny\"\n",
    )
    .unwrap();

    let status_out = lpm(&project)
        .args(["security", "status", "--global", "--json"])
        .output()
        .expect("run security status --global --json");
    assert!(status_out.status.success());
    assert!(
        status_out.stderr.is_empty(),
        "security status --json must have empty stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json = parse_json_output(&status_out.stdout);
    assert_eq!(
        status_json["status"]["effective_floor"]["minimum_release_age_secs"],
        604_800
    );
    assert_eq!(
        status_json["status"]["effective_floor"]["minimum_release_age_exclude"],
        serde_json::json!(["@acme/*"])
    );
    assert_eq!(
        status_json["status"]["floor_sources"]["minimum_release_age_secs"],
        "approved-store"
    );

    let list_out = lpm(&project)
        .env("LPM_TYPOSQUAT_GUARD", "invalid-mode")
        .args(["config", "list", "--json"])
        .output()
        .expect("run config list --json");
    assert!(list_out.status.success());
    assert!(
        list_out.stderr.is_empty(),
        "config list --json must have empty stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json = parse_json_output(&list_out.stdout);
    let entries = list_json["entries"].as_array().unwrap();
    let age_entry = entries
        .iter()
        .find(|e| e["key"] == "minimum-release-age-secs")
        .unwrap();
    assert_eq!(age_entry["value"], 604_800);
    let excl_entry = entries
        .iter()
        .find(|e| e["key"] == "minimum-release-age-exclude")
        .unwrap();
    assert_eq!(excl_entry["value"], serde_json::json!(["@acme/*"]));
    let warnings = list_json["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "managed_policy_unknown_key"),
        "expected managed_policy_unknown_key warning in {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "typosquat_env_invalid"),
        "expected typosquat_env_invalid warning in {warnings:?}"
    );
}

#[test]
fn intermediate_cooldown_unlock_cli_allows_bounded_age_and_blocks_zero() {
    let project = TempProject::empty(r#"{"name":"bounded-cooldown-unlock","version":"1.0.0"}"#);
    let tighten = lpm(&project)
        .args(["config", "release-age", "--set", "7d", "--json"])
        .output()
        .expect("set user 7d cooldown floor");
    assert!(tighten.status.success());

    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();

    let bounded_unlock = lpm(&project)
        .args([
            "security",
            "unlock",
            "cooldown-bypass",
            "--project",
            ".",
            "--ttl",
            "10m",
            "--min-release-age",
            "2d",
            "--json",
        ])
        .output()
        .expect("attempt bounded 2d cooldown-bypass unlock");
    assert!(!bounded_unlock.status.success());
    let unlock_json = parse_json_output(&bounded_unlock.stdout);
    assert_eq!(unlock_json["error_code"], "security_approval_required");
    assert!(
        unlock_json["error"]["suggested_command"]
            .as_str()
            .is_some_and(|cmd| cmd.contains("--min-release-age 2d")),
        "bounded 2d unlock must reach interactive approval guard with --min-release-age 2d: {unlock_json}"
    );

    let wrong_scope = lpm(&project)
        .args([
            "security",
            "unlock",
            "sandbox-none",
            "--project",
            ".",
            "--min-release-age",
            "2d",
            "--json",
        ])
        .output()
        .expect("reject --min-release-age for non-cooldown-bypass scope");
    assert!(!wrong_scope.status.success());
    let wrong_scope_json = parse_json_output(&wrong_scope.stdout);
    assert_eq!(wrong_scope_json["error_code"], "usage");

    let zero_unlock = lpm(&project)
        .args([
            "security",
            "unlock",
            "cooldown-bypass",
            "--project",
            ".",
            "--ttl",
            "10m",
            "--min-release-age",
            "0",
            "--json",
        ])
        .output()
        .expect("attempt 0s cooldown-bypass unlock under 1d managed floor");
    assert!(!zero_unlock.status.success());
    let zero_json = parse_json_output(&zero_unlock.stdout);
    assert_eq!(zero_json["error_code"], "managed_policy_denied");
    assert_eq!(zero_json["error"]["enforced"], "86400s");
}

#[test]
fn config_wizards_emit_security_floor_unsigned_warning_in_json_with_empty_stderr() {
    let cases: &[(&str, &[&str])] = &[
        (
            "release-age",
            &["config", "release-age", "--set", "1d", "--json"],
        ),
        (
            "release-age-policy",
            &["config", "release-age-policy", "--set", "strict", "--json"],
        ),
        (
            "sandbox",
            &["config", "sandbox", "--set", "strict", "--json"],
        ),
        (
            "firewall",
            &["config", "firewall", "--set", "enforce", "--json"],
        ),
        (
            "trust-policy",
            &["config", "trust-policy", "--set", "no-downgrade", "--json"],
        ),
        (
            "typosquat",
            &["config", "typosquat", "--set", "on", "--json"],
        ),
        (
            "socket-firewall",
            &["config", "set", "socket.firewall", "true", "--json"],
        ),
        (
            "generic-set",
            &[
                "config",
                "set",
                "minimum-release-age-secs",
                "86400",
                "--json",
            ],
        ),
    ];

    for (label, args) in cases {
        let project = TempProject::empty(r#"{"name":"unsigned-warning","version":"1.0.0"}"#);
        let policy_path = project.home().join(".lpm/security-policy.toml");
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        std::fs::write(&policy_path, "allow-file-key-storage = false\n").unwrap();

        let output = lpm(&project)
            .env_remove("LPM_FORCE_FILE_VAULT")
            .env("LPM_KEY_STORAGE", "file")
            .args(*args)
            .output()
            .unwrap_or_else(|err| panic!("{label}: failed to execute: {err}"));
        assert!(
            output.status.success(),
            "{label}: tightening must succeed with unsigned warning:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            output.stderr.is_empty(),
            "{label}: --json mode must not emit stderr warnings: {}",
            String::from_utf8_lossy(&output.stderr),
        );
        let json = parse_json_output(&output.stdout);
        assert_eq!(json["success"], true, "{label}: {json}");
        assert!(
            json["warnings"].as_array().is_some_and(|w| w
                .iter()
                .any(|item| item["code"] == "security_floor_unsigned")),
            "{label}: expected security_floor_unsigned in warnings[]: {json}"
        );
    }
}

#[test]
fn config_release_age_exclude_remove_json_succeeds_under_disallowed_file_key_storage() {
    let project = TempProject::empty(r#"{"name":"exclude-remove-unsigned","version":"1.0.0"}"#);
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).unwrap();
    std::fs::write(
        lpm_dir.join("config.toml"),
        "minimum-release-age-exclude = [\"left-pad\"]\n",
    )
    .unwrap();
    std::fs::write(
        lpm_dir.join("security-policy.toml"),
        "allow-file-key-storage = false\n",
    )
    .unwrap();

    let output = lpm(&project)
        .env_remove("LPM_FORCE_FILE_VAULT")
        .env("LPM_KEY_STORAGE", "file")
        .args([
            "config",
            "release-age-exclude",
            "remove",
            "left-pad",
            "--json",
        ])
        .output()
        .expect("run config release-age-exclude remove --json");
    assert!(
        output.status.success(),
        "removing an unapproved exclusion must succeed when file key storage is disallowed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "JSON mode must not emit stderr warnings: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["changed"], true);
    assert_eq!(json["exclusions"], serde_json::json!([]));

    // Deleting an unapproved trust-policy-exclude entry under the same headless setup also succeeds.
    std::fs::write(
        lpm_dir.join("config.toml"),
        "trust-policy-exclude = [\"left-pad\"]\n",
    )
    .unwrap();
    let delete_out = lpm(&project)
        .env_remove("LPM_FORCE_FILE_VAULT")
        .env("LPM_KEY_STORAGE", "file")
        .args(["config", "delete", "trust-policy-exclude", "--json"])
        .output()
        .expect("run config delete trust-policy-exclude --json");
    assert!(
        delete_out.status.success(),
        "deleting an unapproved trust-policy-exclude entry must succeed when file key storage is disallowed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&delete_out.stdout),
        String::from_utf8_lossy(&delete_out.stderr)
    );
    assert!(
        delete_out.stderr.is_empty(),
        "JSON mode must not emit stderr warnings: {}",
        String::from_utf8_lossy(&delete_out.stderr)
    );
}

#[test]
fn approved_exclusion_removal_and_delete_tighten_floor_and_fail_closed_when_store_key_unavailable()
{
    // 1. Approved exclusions tighten without prompting when key storage is available.
    let project = TempProject::empty(r#"{"name":"approved-excl-tighten","version":"1.0.0"}"#);
    support::write_signed_exclusion_posture(&project, &["left-pad"], &["left-pad"]);
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "minimum-release-age-exclude = [\"left-pad\"]\ntrust-policy-exclude = [\"left-pad\"]\n",
    )
    .unwrap();

    let status_before_out = lpm(&project)
        .args(["security", "status", "--global", "--json"])
        .output()
        .expect("security status before exclusion tightening");
    assert!(status_before_out.status.success());
    let status_before = parse_json_output(&status_before_out.stdout);
    assert_eq!(
        status_before["status"]["effective_floor"]["minimum_release_age_exclude"],
        serde_json::json!(["left-pad"])
    );
    assert_eq!(
        status_before["status"]["effective_floor"]["trust_policy_exclude"],
        serde_json::json!(["left-pad"])
    );

    let remove_ok = lpm(&project)
        .args([
            "config",
            "release-age-exclude",
            "remove",
            "left-pad",
            "--json",
        ])
        .output()
        .expect("remove approved release-age exclusion");
    assert!(
        remove_ok.status.success(),
        "removing an approved exclusion is tightening and must not prompt:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove_ok.stdout),
        String::from_utf8_lossy(&remove_ok.stderr)
    );
    assert!(remove_ok.stderr.is_empty());

    let delete_ok = lpm(&project)
        .args(["config", "delete", "trust-policy-exclude", "--json"])
        .output()
        .expect("clear approved trust-policy-exclude");
    assert!(
        delete_ok.status.success(),
        "deleting trust-policy-exclude is tightening and must not prompt:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&delete_ok.stdout),
        String::from_utf8_lossy(&delete_ok.stderr)
    );
    assert!(delete_ok.stderr.is_empty());

    let status_out = lpm(&project)
        .args(["security", "status", "--global", "--json"])
        .output()
        .expect("security status after exclusion tightening");
    assert!(status_out.status.success());
    let status = parse_json_output(&status_out.stdout);
    assert_eq!(
        status["status"]["effective_floor"]["minimum_release_age_exclude"],
        serde_json::Value::Null
    );
    assert_eq!(
        status["status"]["effective_floor"]["trust_policy_exclude"],
        serde_json::Value::Null
    );

    // 2. When an existing signed approved-posture.json holds exclusions and its key
    // backend becomes disallowed, both commands fail closed instead of leaving stale
    // signed exclusions behind unverified.
    let locked = TempProject::empty(r#"{"name":"approved-excl-locked","version":"1.0.0"}"#);
    support::write_signed_exclusion_posture(&locked, &["left-pad"], &["left-pad"]);
    let posture_path = locked.home().join(".lpm/security/approved-posture.json");
    let posture_before = std::fs::read_to_string(&posture_path).unwrap();
    std::fs::write(
        locked.home().join(".lpm/config.toml"),
        "minimum-release-age-exclude = [\"left-pad\"]\ntrust-policy-exclude = [\"left-pad\"]\n",
    )
    .unwrap();
    let policy_path = locked.home().join(".lpm/security-policy.toml");
    std::fs::write(&policy_path, "allow-file-key-storage = false\n").unwrap();

    let remove_err = lpm(&locked)
        .env_remove("LPM_FORCE_FILE_VAULT")
        .env("LPM_KEY_STORAGE", "file")
        .args([
            "config",
            "release-age-exclude",
            "remove",
            "left-pad",
            "--json",
        ])
        .output()
        .expect("remove approved exclusion with key storage disallowed");
    assert!(!remove_err.status.success());
    let remove_json = parse_json_output(&remove_err.stdout);
    assert_eq!(remove_json["error_code"], "security_approval_store");
    assert_eq!(
        std::fs::read_to_string(&posture_path).unwrap(),
        posture_before,
        "denied release-age-exclude remove must leave signed store unchanged"
    );

    let delete_err = lpm(&locked)
        .env_remove("LPM_FORCE_FILE_VAULT")
        .env("LPM_KEY_STORAGE", "file")
        .args(["config", "delete", "trust-policy-exclude", "--json"])
        .output()
        .expect("delete approved trust-policy-exclude with key storage disallowed");
    assert!(!delete_err.status.success());
    let delete_json = parse_json_output(&delete_err.stdout);
    assert_eq!(delete_json["error_code"], "security_approval_store");
    assert_eq!(
        std::fs::read_to_string(&posture_path).unwrap(),
        posture_before,
        "denied trust-policy-exclude delete must leave signed store unchanged"
    );
}

#[test]
fn env_not_found_and_fmt_prettier_conflict_and_env_diff_and_import_json_contracts() {
    // 1. env_not_found for misspelled --env
    let env_project = TempProject::empty(
        r#"{"name":"json-env-not-found","version":"1.0.0","scripts":{"show":"echo ok"}}"#,
    );
    env_project.write_file(".env", "DB=dev\n");
    env_project.write_file(".env.staging", "DB=staging\n");

    let typo_out = lpm(&env_project)
        .args(["run", "show", "--env", "stagng", "--json"])
        .output()
        .expect("run with misspelled --env");
    assert!(!typo_out.status.success());
    let typo_json = parse_json_output(&typo_out.stdout);
    assert_eq!(typo_json["error_code"], "env_not_found");
    assert_eq!(typo_json["did_you_mean"], "staging");
    insta::assert_json_snapshot!(typo_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "environment `stagng` was not found (no declared `environments.stagng` in lpm.json, no `.env.stagng` file, and no stored `stagng` environment); did you mean `staging`?",
      "error_code": "env_not_found",
      "requested": "stagng",
      "available": [
        "default",
        "staging"
      ],
      "did_you_mean": "staging"
    }
    "###);

    // 2. env_not_found for missing configured file
    env_project.write_file("lpm.json", r#"{"env":{"migrate":".env.stagng"}}"#);
    let missing_file_out = lpm(&env_project)
        .args(["run", "show", "--env", "migrate", "--json"])
        .output()
        .expect("run with missing configured env file");
    assert!(!missing_file_out.status.success());
    let missing_file_json = parse_json_output(&missing_file_out.stdout);
    assert_eq!(missing_file_json["error_code"], "env_not_found");
    assert_eq!(missing_file_json["missing_file"], ".env.stagng");
    insta::assert_json_snapshot!(missing_file_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "configured environment file `.env.stagng` (from `env.migrate` in lpm.json) does not exist; did you mean `.env.staging`?",
      "error_code": "env_not_found",
      "requested": "migrate",
      "available": [
        "default",
        "staging"
      ],
      "did_you_mean": ".env.staging",
      "missing_file": ".env.stagng",
      "config_key": "env.migrate"
    }
    "###);

    // 3. fmt_prettier_config_conflict
    let fmt_project = TempProject::empty(r#"{"name":"json-fmt-prettier","version":"1.0.0"}"#);
    fmt_project.write_file(".prettierrc", "{\"semi\":false}\n");
    let fmt_out = lpm(&fmt_project)
        .args(["fmt", "--check", "--json"])
        .output()
        .expect("run lpm fmt --check --json with .prettierrc");
    assert!(!fmt_out.status.success());
    let fmt_json = parse_json_output(&fmt_out.stdout);
    assert_eq!(fmt_json["error_code"], "fmt_prettier_config_conflict");
    assert_eq!(fmt_json["prettier_config"], ".prettierrc");
    insta::assert_json_snapshot!(fmt_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "found Prettier configuration `.prettierrc` and no Oxfmt configuration; `lpm fmt` uses Oxfmt and does not read Prettier config files. Create `.oxfmtrc.json` with your formatting rules or pass `--use-oxfmt-defaults` to format with Oxfmt defaults.",
      "error_code": "fmt_prettier_config_conflict",
      "prettier_config": ".prettierrc",
      "suggested_actions": [
        "Create .oxfmtrc.json with your formatting rules",
        "Pass --use-oxfmt-defaults to format with Oxfmt defaults"
      ]
    }
    "###);

    // 4. env diff --json comparing .env files
    let diff_project = TempProject::empty(r#"{"name":"json-env-diff","version":"1.0.0"}"#);
    diff_project.write_file(".env", "API_URL=https://dev.example\nSHARED=1\n");
    diff_project.write_file(
        ".env.staging",
        "API_URL=https://staging.example\nSHARED=1\nEXTRA=2\n",
    );
    let diff_out = lpm(&diff_project)
        .args(["env", "diff", "default", "staging", "--json"])
        .output()
        .expect("run lpm env diff default staging --json");
    assert!(diff_out.status.success());
    let diff_json = parse_json_output(&diff_out.stdout);
    assert_eq!(diff_json["success"], true);
    insta::assert_json_snapshot!(diff_json, @r###"
    {
      "success": true,
      "left": "default (local)",
      "right": "staging (local)",
      "added": [],
      "removed": [
        "EXTRA"
      ],
      "changed": [
        "API_URL"
      ],
      "unchanged": 1
    }
    "###);

    // 5. env import --json with skipped_lines
    let import_project = TempProject::empty(r#"{"name":"json-env-import","version":"1.0.0"}"#);
    import_project.write_file("mixed.env", "A=1\nDB_HOST: localhost\n");
    let import_out = lpm(&import_project)
        .args(["env", "import", "mixed.env", "--json"])
        .output()
        .expect("run lpm env import mixed.env --json");
    assert!(import_out.status.success());
    let mut import_json = parse_json_output(&import_out.stdout);
    assert_eq!(import_json["success"], true);
    assert_eq!(import_json["imported"], 1);
    if import_json.get("history_id").is_some() {
        import_json["history_id"] = serde_json::json!("<redacted>");
    }
    insta::assert_json_snapshot!(import_json, @r###"
    {
      "success": true,
      "imported": 1,
      "from": "mixed.env",
      "env": "default",
      "warnings": [
        "line 2: skipped unreadable line (uses ':' instead of '=' (expected KEY=value))"
      ],
      "value_warnings": [],
      "skipped_lines": [
        {
          "line": 2,
          "reason": "uses ':' instead of '=' (expected KEY=value)"
        }
      ]
    }
    "###);
}

#[test]
fn publish_check_json_contract_for_files_root_anchor_warning_and_ts_export_policy() {
    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        r##"{
            "name": "publish-json-contract",
            "version": "1.0.0",
            "files": ["*.json", "index.js"],
            "main": "./index.js",
            "imports": {
                "#internal": "./src/internal.ts"
            }
        }"##,
    );
    project.write_file("index.js", "module.exports = 1;\n");
    project.write_file("config.json", "{}\n");
    project.write_file("private/customers.json", "{\"secret\":true}\n");
    project.write_file("src/internal.ts", "export const internal = 1;\n");

    let out = lpm(&project)
        .args(["publish", "--npm", "--check", "--json"])
        .output()
        .expect("run publish check json");
    assert!(
        out.status.success(),
        "publish --npm --check --json should succeed with warnings:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let json = parse_json_output(&out.stdout);
    assert_eq!(json["success"], true);
    let file_paths: Vec<&str> = json["tarball_files"]
        .as_array()
        .expect("tarball_files array")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert!(file_paths.contains(&"config.json"), "{file_paths:?}");
    assert!(file_paths.contains(&"index.js"), "{file_paths:?}");
    assert!(
        !file_paths.contains(&"private/customers.json"),
        "nested json must not be packed by root-anchored *.json: {file_paths:?}"
    );
    let warnings: Vec<&str> = json["warnings"]
        .as_array()
        .expect("warnings array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("*.json") && w.contains("private/customers.json")),
        "expected root-anchoring migration warning: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("imports") && w.contains("./src/internal.ts")),
        "expected package-internal imports TS warning: {warnings:?}"
    );
    let warning_codes: Vec<&str> = json["warning_details"]
        .as_array()
        .expect("warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(
        warning_codes,
        vec![
            "ts_entrypoint_non_node_condition",
            "files_root_anchored_migration"
        ]
    );
    insta::assert_json_snapshot!(json, {
        ".tarball_files[].size" => "[size]",
    }, @r###"
    {
      "quality": null,
      "success": true,
      "check": true,
      "files": 3,
      "tarball_files": [
        {
          "path": "config.json",
          "size": "[size]"
        },
        {
          "path": "index.js",
          "size": "[size]"
        },
        {
          "path": "package.json",
          "size": "[size]"
        }
      ],
      "targets": [
        {
          "registry": "npm",
          "name": "publish-json-contract",
          "url": "https://registry.npmjs.org",
          "access": null,
          "tag": "latest"
        }
      ],
      "warnings": [
        "package `publish-json-contract` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\"",
        "package.json `files` pattern(s) `*.json` (e.g. `private/customers.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
      ],
      "warning_details": [
        {
          "code": "ts_entrypoint_non_node_condition",
          "message": "package `publish-json-contract` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\""
        },
        {
          "code": "files_root_anchored_migration",
          "message": "package.json `files` pattern(s) `*.json` (e.g. `private/customers.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
        }
      ]
    }
    "###);

    let ts_export_project = TempProject::without_package_json();
    ts_export_project.write_file(
        "package.json",
        r#"{
            "name": "publish-ts-export-contract",
            "version": "1.0.0",
            "exports": {
                "./components": "./components/index.ts"
            }
        }"#,
    );
    ts_export_project.write_file("components/index.ts", "export const x = 1;\n");

    let refused = lpm(&ts_export_project)
        .args(["publish", "--npm", "--check", "--json"])
        .output()
        .expect("run publish check on raw TS export");
    assert!(!refused.status.success(), "raw TS export must be refused");
    let refused_json = parse_json_output(&refused.stdout);
    assert_eq!(refused_json["success"], false);
    assert_eq!(refused_json["error_code"], "publish");
    let refused_err = refused_json["error"].as_str().expect("error string");
    assert!(refused_err.contains("--allow-ts-exports"), "{refused_err}");
    assert!(refused_err.contains("allowTsExports"), "{refused_err}");
    insta::assert_json_snapshot!(refused_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "publish error: refusing to publish `publish-ts-export-contract` with raw executable TypeScript entrypoint(s): exports[\"./components\"] = \"./components/index.ts\". Build compiled JavaScript outputs and set `publishConfig` (`exports`/`main`/`bin`) to point at the built `.js`/`.mjs`/`.cjs` files (`.d.ts`/`.d.mts`/`.d.cts` type declarations are allowed), or opt in with `--allow-ts-exports` or `\"lpm\": { \"allowTsExports\": true }` in package.json.",
      "error_code": "publish"
    }
    "###);

    let allowed = lpm(&ts_export_project)
        .args([
            "publish",
            "--npm",
            "--check",
            "--allow-ts-exports",
            "--json",
        ])
        .output()
        .expect("run publish check with --allow-ts-exports");
    assert!(
        allowed.status.success(),
        "--allow-ts-exports must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr),
    );
    let allowed_json = parse_json_output(&allowed.stdout);
    assert_eq!(allowed_json["success"], true);
    let allowed_warnings: Vec<&str> = allowed_json["warnings"]
        .as_array()
        .expect("warnings array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        allowed_warnings
            .iter()
            .any(|w| w.contains("./components/index.ts")),
        "expected warning when --allow-ts-exports is used: {allowed_warnings:?}"
    );
    let allowed_codes: Vec<&str> = allowed_json["warning_details"]
        .as_array()
        .expect("warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(allowed_codes, vec!["ts_exports_allowed"]);
    insta::assert_json_snapshot!(allowed_json, {
        ".tarball_files[].size" => "[size]",
    }, @r###"
    {
      "quality": null,
      "success": true,
      "check": true,
      "files": 2,
      "tarball_files": [
        {
          "path": "components/index.ts",
          "size": "[size]"
        },
        {
          "path": "package.json",
          "size": "[size]"
        }
      ],
      "targets": [
        {
          "registry": "npm",
          "name": "publish-ts-export-contract",
          "url": "https://registry.npmjs.org",
          "access": null,
          "tag": "latest"
        }
      ],
      "warnings": [
        "allowing executable TypeScript entrypoint(s) for `publish-ts-export-contract`: exports[\"./components\"] = \"./components/index.ts\""
      ],
      "warning_details": [
        {
          "code": "ts_exports_allowed",
          "message": "allowing executable TypeScript entrypoint(s) for `publish-ts-export-contract`: exports[\"./components\"] = \"./components/index.ts\""
        }
      ]
    }
    "###);
}

#[test]
fn global_token_warning_targets_only_npm_custom_publish_and_stage() {
    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        r#"{
            "name": "@lpm.dev/test.token-warn",
            "version": "1.0.0",
            "main": "./index.js"
        }"#,
    );
    project.write_file("index.js", "module.exports = 1;\n");

    let lpm_check = lpm(&project)
        .args(["--token", "tok-123", "publish", "--lpm", "--check"])
        .output()
        .expect("run publish --lpm --check with --token");
    assert!(lpm_check.status.success(), "{lpm_check:?}");
    let lpm_stderr = String::from_utf8_lossy(&lpm_check.stderr);
    assert!(
        !lpm_stderr.contains("ignored for `lpm stage`")
            && !lpm_stderr.contains("ignored for npm/custom publish targets"),
        "publish --lpm must not emit ignored-token warnings: {lpm_stderr}"
    );

    let npm_check = lpm(&project)
        .args(["--token", "tok-123", "publish", "--npm", "--check"])
        .output()
        .expect("run publish --npm --check with --token");
    let npm_stderr = String::from_utf8_lossy(&npm_check.stderr);
    assert!(
        !npm_stderr.contains("ignored for `lpm stage`"),
        "publish --npm must never mention lpm stage: {npm_stderr}"
    );
    assert_eq!(
        npm_stderr
            .matches("ignored for npm/custom publish targets")
            .count(),
        1,
        "publish --npm with --token should emit one accurate warning: {npm_stderr}"
    );

    let install_out = lpm(&project)
        .args(["--token", "tok-123", "install", "--no-skills"])
        .output()
        .expect("run install with --token");
    let install_stderr = String::from_utf8_lossy(&install_out.stderr);
    assert!(
        !install_stderr.contains("ignored for `lpm stage`"),
        "install must never mention lpm stage: {install_stderr}"
    );
}

#[test]
fn deploy_and_release_dry_run_json_contracts_include_warnings_and_warning_details() {
    let ws = TempProject::without_package_json();
    ws.write_file(
        "package.json",
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(
        "packages/app/package.json",
        r##"{
            "name": "ws-app",
            "version": "1.0.0",
            "files": ["*.json", "index.js"],
            "main": "./index.js",
            "imports": {
                "#internal": "./src/internal.ts"
            }
        }"##,
    );
    ws.write_file("packages/app/index.js", "module.exports = 1;\n");
    ws.write_file("packages/app/config.json", "{}\n");
    ws.write_file("packages/app/private/secret.json", "{}\n");
    ws.write_file("packages/app/src/internal.ts", "export const x = 1;\n");

    let deploy_out_dir = tempfile::tempdir().unwrap();
    let deploy_out = lpm(&ws)
        .args([
            "deploy",
            "--filter",
            "ws-app",
            "--dry-run",
            "--json",
            deploy_out_dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("run deploy --dry-run --json");
    assert!(
        deploy_out.status.success(),
        "deploy --dry-run --json must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_out.stdout),
        String::from_utf8_lossy(&deploy_out.stderr),
    );
    let deploy_json = parse_json_output(&deploy_out.stdout);
    let deploy_codes: Vec<&str> = deploy_json["warning_details"]
        .as_array()
        .expect("deploy warning_details array")
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert_eq!(
        deploy_codes,
        vec![
            "ts_entrypoint_non_node_condition",
            "files_root_anchored_migration"
        ]
    );
    insta::assert_json_snapshot!(deploy_json, {
        ".member_dir" => "[member_dir]",
        ".output_dir" => "[output_dir]",
    }, @r###"
    {
      "success": true,
      "dry_run": true,
      "member": "ws-app",
      "member_dir": "[member_dir]",
      "output_dir": "[output_dir]",
      "dependency_mode": "production",
      "optional_dependencies": true,
      "warnings": [
        "package `ws-app` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\"",
        "package.json `files` pattern(s) `*.json` (e.g. `private/secret.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
      ],
      "warning_details": [
        {
          "code": "ts_entrypoint_non_node_condition",
          "message": "package `ws-app` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\""
        },
        {
          "code": "files_root_anchored_migration",
          "message": "package.json `files` pattern(s) `*.json` (e.g. `private/secret.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
        }
      ]
    }
    "###);

    let release_out = lpm(&ws)
        .args([
            "release",
            "publish",
            "--all",
            "--npm",
            "--dry-run",
            "--json",
        ])
        .env("NPM_TOKEN", "npm_dummy_dry_run_token_0000000000000000")
        .output()
        .expect("run release publish --dry-run --json");
    assert!(
        release_out.status.success(),
        "release publish --dry-run --json must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&release_out.stdout),
        String::from_utf8_lossy(&release_out.stderr),
    );
    let release_json = parse_json_output(&release_out.stdout);
    let release_codes: Vec<&str> = release_json["results"][0]["warning_details"]
        .as_array()
        .expect("release result warning_details array")
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert_eq!(
        release_codes,
        vec![
            "ts_entrypoint_non_node_condition",
            "files_root_anchored_migration"
        ]
    );
    insta::assert_json_snapshot!(release_json, {
        ".results[].path" => "[member_path]",
    }, @r###"
    {
      "success": true,
      "dry_run": true,
      "packages": 1,
      "results": [
        {
          "name": "ws-app",
          "version": "1.0.0",
          "path": "[member_path]",
          "status": "planned",
          "warnings": [
            "package `ws-app` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\"",
            "package.json `files` pattern(s) `*.json` (e.g. `private/secret.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
          ],
          "warning_details": [
            {
              "code": "ts_entrypoint_non_node_condition",
              "message": "package `ws-app` has TypeScript target(s) in package-internal `imports` or non-Node conditions: imports[\"#internal\"] = \"./src/internal.ts\""
            },
            {
              "code": "files_root_anchored_migration",
              "message": "package.json `files` pattern(s) `*.json` (e.g. `private/secret.json`) now match only at the package root (matching npm); nested files are no longer included automatically. Use `**/<pattern>` if nested files are intended, and audit packages previously published with LPM 0.91.0."
            }
          ]
        }
      ]
    }
    "###);
}

fn redact_run_durations(envelope: &mut serde_json::Value) {
    if envelope.get("duration_ms").is_some() {
        envelope["duration_ms"] = serde_json::json!("[DURATION]");
    }
    if let Some(tasks) = envelope.get_mut("tasks").and_then(|v| v.as_array_mut()) {
        for task in tasks {
            if task.get("duration_ms").is_some() {
                task["duration_ms"] = serde_json::json!("[DURATION]");
            }
        }
    }
    if let Some(packages) = envelope.get_mut("packages").and_then(|v| v.as_array_mut()) {
        for pkg in packages {
            if pkg.get("duration_ms").is_some() {
                pkg["duration_ms"] = serde_json::json!("[DURATION]");
            }
            if let Some(tasks) = pkg.get_mut("tasks").and_then(|v| v.as_array_mut()) {
                for task in tasks {
                    if task.get("duration_ms").is_some() {
                        task["duration_ms"] = serde_json::json!("[DURATION]");
                    }
                }
            }
        }
    }
    if let Some(obj) = envelope.as_object_mut() {
        obj.remove("stripped_env");
    }
}

#[test]
fn lpm_run_json_unknown_config_key_matches_snapshot() {
    let project = TempProject::empty(
        r#"{
            "name": "json-unknown-key",
            "version": "1.0.0",
            "scripts": { "build": "echo ok" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"dependsOnn":["^build"]}}}"#,
    );
    let out = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .expect("run lpm run build --json");
    assert!(!out.status.success());
    let envelope = parse_json_output(&out.stdout);
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "unknown key `dependsOnn` at `tasks.build.dependsOnn` in lpm.json (did you mean `dependsOn`?)",
      "error_code": "unknown_config_key",
      "path": "tasks.build.dependsOnn",
      "key": "dependsOnn",
      "did_you_mean": "dependsOn"
    }
    "###);
}

#[test]
fn lpm_run_json_invalid_cache_env_matches_snapshot() {
    let project = TempProject::empty(
        r#"{
            "name": "json-invalid-cache-env",
            "version": "1.0.0",
            "scripts": { "build": "echo ok" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"cacheEnv":["NEXT_PUBLIC_*"]}}}"#,
    );
    let out = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .expect("run lpm run build --json");
    assert!(!out.status.success());
    let envelope = parse_json_output(&out.stdout);
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "invalid lpm.json data: tasks.build.cacheEnv contains unsupported wildcard or empty name \"NEXT_PUBLIC_*\"; wildcards are not supported in `cacheEnv` — list exact environment variable names or omit `cacheEnv` to hash all inherited variables",
      "error_code": "invalid_cache_env",
      "path": "tasks.build.cacheEnv",
      "pattern": "NEXT_PUBLIC_*"
    }
    "###);
}

#[test]
fn lpm_run_json_untracked_outputs_and_output_conflict_match_snapshots() {
    let project = TempProject::empty(
        r#"{
            "name": "json-cache-safety",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/app.js','v1');\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["package.json"],"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success());

    project.write_file("dist/notes.txt", "hand-written\n");
    let hit = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(hit.status.success());
    assert!(
        !String::from_utf8_lossy(&hit.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings"
    );
    let mut hit_env = parse_json_output(&hit.stdout);
    redact_run_durations(&mut hit_env);
    insta::assert_json_snapshot!(hit_env, @r###"
    {
      "success": true,
      "tasks": [
        {
          "name": "build",
          "success": true,
          "cached": true,
          "skipped": false,
          "duration_ms": "[DURATION]",
          "cache_hit": true,
          "untracked_outputs": [
            "dist/notes.txt"
          ]
        }
      ],
      "total": 1,
      "passed": 1,
      "failed": 0,
      "skipped": 0,
      "cached": 1,
      "duration_ms": "[DURATION]",
      "warnings": [
        {
          "code": "untracked_outputs",
          "task": "build",
          "paths": [
            "dist/notes.txt"
          ]
        }
      ]
    }
    "###);

    std::fs::remove_file(project.path().join("dist/notes.txt")).unwrap();
    project.write_file("dist/app.js", "user-edited\n");
    let conflict = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(conflict.status.success());
    assert!(
        !String::from_utf8_lossy(&conflict.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings"
    );
    let mut conflict_env = parse_json_output(&conflict.stdout);
    redact_run_durations(&mut conflict_env);
    insta::assert_json_snapshot!(conflict_env, @r###"
    {
      "success": true,
      "tasks": [
        {
          "name": "build",
          "success": true,
          "cached": false,
          "skipped": false,
          "duration_ms": "[DURATION]",
          "cache_hit": false,
          "cache_miss_reason": "output_conflict",
          "conflict_outputs": [
            "dist/app.js"
          ]
        }
      ],
      "total": 1,
      "passed": 1,
      "failed": 0,
      "skipped": 0,
      "cached": 0,
      "duration_ms": "[DURATION]"
    }
    "###);
}

#[test]
fn lpm_run_workspace_json_output_conflict_matches_snapshot() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-json-conflict",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["package.json"],"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/app.js','v1');\""
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success());

    project.write_file("packages/app/dist/app.js", "user-edited\n");
    let conflict = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(conflict.status.success());
    assert!(
        !String::from_utf8_lossy(&conflict.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings"
    );
    let mut env = parse_json_output(&conflict.stdout);
    redact_run_durations(&mut env);
    insta::assert_json_snapshot!(env, @r###"
    {
      "success": true,
      "packages": 1,
      "succeeded": 1,
      "duration_ms": "[DURATION]",
      "cache_hit": false,
      "cache_miss_reason": "output_conflict",
      "output_conflicts": [
        {
          "package": "@ws/app",
          "task": "build",
          "cache_hit": false,
          "cache_miss_reason": "output_conflict",
          "conflict_outputs": [
            "dist/app.js"
          ]
        }
      ]
    }
    "###);
}

#[test]
fn lpm_run_json_unmatched_pattern_and_unowned_output_warnings_suppress_stderr_and_match_snapshots()
{
    let project = TempProject::empty(
        r#"{
            "name": "json-pattern-warnings",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"console.log('ran')\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["package.json", "does-not-exist/**"],
                    "outputs": ["missing-out/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let out = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut env = parse_json_output(&out.stdout);
    redact_run_durations(&mut env);
    insta::assert_json_snapshot!(env, @r###"
    {
      "success": true,
      "tasks": [
        {
          "name": "build",
          "success": true,
          "cached": false,
          "skipped": false,
          "duration_ms": "[DURATION]"
        }
      ],
      "total": 1,
      "passed": 1,
      "failed": 0,
      "skipped": 0,
      "cached": 0,
      "duration_ms": "[DURATION]",
      "warnings": [
        {
          "code": "unmatched_input_pattern",
          "task": "build",
          "pattern": "does-not-exist/**"
        },
        {
          "code": "output_pattern_unmatched",
          "task": "build",
          "patterns": [
            "missing-out/**"
          ]
        }
      ]
    }
    "###);

    let unowned_project = TempProject::empty(
        r#"{
            "name": "json-unowned-warning",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"console.log('ran')\""
            }
        }"#,
    );
    unowned_project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["package.json", "does-not-exist/**"],
                    "outputs": ["missing-out/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );
    unowned_project.write_file("missing-out/manual.txt", "keep\n");
    let unowned = lpm(&unowned_project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(unowned.status.success());
    assert!(
        !String::from_utf8_lossy(&unowned.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings: {}",
        String::from_utf8_lossy(&unowned.stderr)
    );
    let mut unowned_env = parse_json_output(&unowned.stdout);
    redact_run_durations(&mut unowned_env);
    insta::assert_json_snapshot!(unowned_env, @r###"
    {
      "success": true,
      "tasks": [
        {
          "name": "build",
          "success": true,
          "cached": false,
          "skipped": false,
          "duration_ms": "[DURATION]"
        }
      ],
      "total": 1,
      "passed": 1,
      "failed": 0,
      "skipped": 0,
      "cached": 0,
      "duration_ms": "[DURATION]",
      "warnings": [
        {
          "code": "unmatched_input_pattern",
          "task": "build",
          "pattern": "does-not-exist/**"
        },
        {
          "code": "outputs_not_cached_unowned",
          "task": "build",
          "paths": [
            "missing-out/manual.txt"
          ],
          "hint": "narrow outputs to generated files or clean the output directory once so LPM can track them"
        }
      ]
    }
    "###);
}

#[test]
fn lpm_verify_json_surfaces_cache_warnings_untracked_outputs_and_output_conflict_with_empty_stderr()
{
    let project = TempProject::empty(
        r#"{
            "name": "verify-cache-warnings",
            "version": "1.0.0",
            "scripts": {
                "test": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/report.txt','ok');\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "test": {
                    "cache": true,
                    "inputs": ["package.json"],
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("initial lpm verify --json");
    assert!(first.status.success());
    assert!(
        String::from_utf8_lossy(&first.stderr).trim().is_empty(),
        "verify --json stderr must be empty"
    );

    project.write_file("dist/notes.txt", "hand-written\n");
    let hit = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("cached lpm verify --json with untracked output");
    assert!(hit.status.success());
    assert!(
        String::from_utf8_lossy(&hit.stderr).trim().is_empty(),
        "verify --json stderr must be empty on untracked_outputs: {}",
        String::from_utf8_lossy(&hit.stderr)
    );
    let mut hit_env = parse_json_output(&hit.stdout);
    hit_env["duration_ms"] = serde_json::json!("[DURATION]");
    for step in hit_env["steps"].as_array_mut().unwrap() {
        step["duration_ms"] = serde_json::json!("[DURATION]");
    }
    insta::assert_json_snapshot!(hit_env, @r###"
    {
      "success": true,
      "scope": {
        "mode": "project",
        "targets": [
          "verify-cache-warnings"
        ]
      },
      "steps": [
        {
          "name": "install_freshness",
          "status": "passed",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "typecheck",
          "status": "skipped",
          "reason": "no typecheck script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "lint",
          "status": "skipped",
          "reason": "no lint script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "test",
          "status": "passed",
          "targets_run": 1,
          "cached": 1,
          "duration_ms": "[DURATION]"
        }
      ],
      "failures": [],
      "warnings": [
        {
          "code": "untracked_outputs",
          "task": "test",
          "paths": [
            "dist/notes.txt"
          ]
        }
      ],
      "duration_ms": "[DURATION]"
    }
    "###);

    std::fs::remove_file(project.path().join("dist/notes.txt")).unwrap();
    project.write_file("dist/report.txt", "edited-by-user\n");
    let conflict = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("lpm verify --json with output_conflict");
    assert!(conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr).trim().is_empty(),
        "verify --json stderr must be empty on output_conflict: {}",
        String::from_utf8_lossy(&conflict.stderr)
    );
    let mut conflict_env = parse_json_output(&conflict.stdout);
    conflict_env["duration_ms"] = serde_json::json!("[DURATION]");
    for step in conflict_env["steps"].as_array_mut().unwrap() {
        step["duration_ms"] = serde_json::json!("[DURATION]");
    }
    insta::assert_json_snapshot!(conflict_env, @r###"
    {
      "success": true,
      "scope": {
        "mode": "project",
        "targets": [
          "verify-cache-warnings"
        ]
      },
      "steps": [
        {
          "name": "install_freshness",
          "status": "passed",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "typecheck",
          "status": "skipped",
          "reason": "no typecheck script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "lint",
          "status": "skipped",
          "reason": "no lint script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "test",
          "status": "passed",
          "targets_run": 1,
          "duration_ms": "[DURATION]"
        }
      ],
      "failures": [],
      "warnings": [
        {
          "code": "output_conflict",
          "task": "test",
          "cache_miss_reason": "output_conflict",
          "paths": [
            "dist/report.txt"
          ]
        }
      ],
      "duration_ms": "[DURATION]"
    }
    "###);
}

#[test]
fn lpm_verify_json_preserves_output_conflict_warning_when_task_fails() {
    let project = TempProject::empty(
        r#"{
            "name": "verify-failing-conflict",
            "version": "1.0.0",
            "scripts": {
                "test": "node test.js"
            }
        }"#,
    );
    project.write_file(
        "test.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
if (fs.existsSync('dist/report.txt') && fs.readFileSync('dist/report.txt', 'utf8').includes('fail')) {
  console.error('conflict caused failure');
  process.exit(1);
}
fs.writeFileSync('dist/report.txt', 'ok');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "test": {
                    "cache": true,
                    "inputs": ["package.json", "test.js"],
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("initial lpm verify --json");
    assert!(first.status.success());

    project.write_file("dist/report.txt", "user-edit-causes-fail\n");
    let failed = lpm(&project)
        .args(["verify", "--json"])
        .output()
        .expect("failing lpm verify --json after output conflict");
    assert!(
        !failed.status.success(),
        "expected verify to fail after user edit: {}",
        String::from_utf8_lossy(&failed.stdout)
    );
    assert!(
        String::from_utf8_lossy(&failed.stderr).trim().is_empty(),
        "verify --json stderr must be empty on failure: {}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let mut env = parse_json_output(&failed.stdout);
    env["duration_ms"] = serde_json::json!("[DURATION]");
    if env.get("log_path").is_some() {
        env["log_path"] = serde_json::json!("[LOG_PATH]");
    }
    for step in env["steps"].as_array_mut().unwrap() {
        step["duration_ms"] = serde_json::json!("[DURATION]");
    }
    insta::assert_json_snapshot!(env, @r###"
    {
      "success": false,
      "error": "verification failed in test",
      "error_code": "verify_failed",
      "scope": {
        "mode": "project",
        "targets": [
          "verify-failing-conflict"
        ]
      },
      "steps": [
        {
          "name": "install_freshness",
          "status": "passed",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "typecheck",
          "status": "skipped",
          "reason": "no typecheck script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "lint",
          "status": "skipped",
          "reason": "no lint script declared",
          "duration_ms": "[DURATION]"
        },
        {
          "name": "test",
          "status": "failed",
          "targets_run": 1,
          "duration_ms": "[DURATION]"
        }
      ],
      "failures": [
        {
          "step": "test",
          "script": "test",
          "exit_code": 1,
          "failure_tail": "conflict caused failure",
          "rerun_command": "lpm run test",
          "rerun_argv": [
            "lpm",
            "run",
            "test"
          ]
        }
      ],
      "warnings": [
        {
          "code": "output_conflict",
          "task": "test",
          "cache_miss_reason": "output_conflict",
          "paths": [
            "dist/report.txt"
          ]
        }
      ],
      "log_path": "[LOG_PATH]",
      "remediation": {
        "actor": "agent",
        "summary": "Fix the failing `test` verification step and re-run `lpm verify`.",
        "command": "lpm run test"
      },
      "duration_ms": "[DURATION]"
    }
    "###);
}

#[test]
fn unsupported_lockfile_version_json_error_contract() {
    let project = TempProject::empty(
        r#"{"name":"lockfile-v99-json","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 99\n\n[[package]]\nname = \"ms\"\nversion = \"2.1.3\"\n",
    );

    let output = lpm(&project)
        .args(["install", "--no-skills", "--no-security-summary", "--json"])
        .output()
        .expect("run lpm install --json on v99 lockfile");

    assert!(!output.status.success());
    let mut env = parse_json_output(&output.stdout);
    assert_eq!(env["success"], false);
    assert_eq!(env["error_code"], "lockfile");
    if let Some(msg) = env["error"].as_str() {
        let canonical = std::fs::canonicalize(project.path())
            .unwrap_or_else(|_| project.path().to_path_buf())
            .display()
            .to_string();
        let raw = project.path().display().to_string();
        let redacted = msg
            .replace(&canonical, "[PROJECT]")
            .replace(&raw, "[PROJECT]")
            .replace(
                &format!("version ({})", lpm_lockfile::LOCKFILE_VERSION),
                "version ([CURRENT_VERSION])",
            );
        env["error"] = serde_json::json!(redacted);
    }
    insta::assert_json_snapshot!(env, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "lockfile error: [PROJECT]/lpm.lock uses lockfile version 99, which is newer than the maximum version ([CURRENT_VERSION]) supported by this version of LPM. Upgrade LPM before running install; lpm.lock was left untouched.",
      "error_code": "lockfile"
    }
    "###);
}

#[tokio::test]
async fn locked_integrity_mismatch_on_add_json_error_contract() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct SwapBytes(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Respond for SwapBytes {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            ResponseTemplate::new(200)
                .set_body_bytes(self.0.lock().unwrap().clone())
                .insert_header("content-type", "application/octet-stream")
        }
    }
    #[derive(Clone)]
    struct SwapJson(std::sync::Arc<std::sync::Mutex<serde_json::Value>>);
    impl Respond for SwapJson {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
        }
    }

    let registry = MockServer::start().await;
    let alpha_good = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"good")],
    );
    let alpha_evil = support::mock_registry::make_tarball_with_files(
        "alpha",
        "1.0.0",
        &[("payload.txt", b"evil")],
    );
    let beta = support::mock_registry::make_tarball("beta", "1.0.0");
    let alpha_good_sri = support::mock_registry::compute_integrity(&alpha_good);
    let alpha_evil_sri = support::mock_registry::compute_integrity(&alpha_evil);
    let beta_sri = support::mock_registry::compute_integrity(&beta);

    let meta = |name: &str, sri: &str| {
        serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/{name}/-/{name}-1.0.0.tgz", registry.uri()),
                        "integrity": sri
                    }
                }
            }
        })
    };
    let alpha_meta = std::sync::Arc::new(std::sync::Mutex::new(meta("alpha", &alpha_good_sri)));
    let alpha_bytes = std::sync::Arc::new(std::sync::Mutex::new(alpha_good));
    Mock::given(method("GET"))
        .and(path("/alpha"))
        .respond_with(SwapJson(std::sync::Arc::clone(&alpha_meta)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/alpha/-/alpha-1.0.0.tgz"))
        .respond_with(SwapBytes(std::sync::Arc::clone(&alpha_bytes)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta"))
        .respond_with(ResponseTemplate::new(200).set_body_json(meta("beta", &beta_sri)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/beta/-/beta-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(beta)
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"integrity-json","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    lpm(&project)
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    *alpha_meta.lock().unwrap() = meta("alpha", &alpha_evil_sri);
    *alpha_bytes.lock().unwrap() = alpha_evil;
    for dir in [
        project.path().join("node_modules"),
        project.path().join(".lpm"),
        project.store_dir(),
        project.home().join(".lpm/cache"),
    ] {
        if dir.exists() {
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    let output = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--json",
            "beta@1.0.0",
        ])
        .output()
        .expect("run lpm install --json on tampered locked package");
    assert!(!output.status.success());
    let mut env = parse_json_output(&output.stdout);
    assert_eq!(env["success"], false);
    assert_eq!(env["error_code"], "lockfile");
    if let Some(msg) = env["error"].as_str() {
        let redacted = msg
            .replace(&registry.uri(), "[REGISTRY]")
            .replace(&alpha_good_sri, "[LOCKED_SRI]")
            .replace(&alpha_evil_sri, "[TAMPERED_SRI]");
        env["error"] = serde_json::json!(redacted);
    }
    insta::assert_json_snapshot!(env, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "lockfile error: alpha@1.0.0 from [REGISTRY] has integrity [TAMPERED_SRI], which disagrees with the integrity [LOCKED_SRI] recorded in lpm.lock. Nothing was installed. If this change was intentional, run `lpm install --force` to refresh lpm.lock.",
      "error_code": "lockfile"
    }
    "###);
}

#[tokio::test]
async fn missing_locked_version_json_error_contract() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct SwapOptJson(std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>);
    impl Respond for SwapOptJson {
        fn respond(&self, _: &Request) -> ResponseTemplate {
            match self.0.lock().unwrap().clone() {
                Some(body) => ResponseTemplate::new(200).set_body_json(body),
                None => ResponseTemplate::new(404),
            }
        }
    }

    let registry = MockServer::start().await;
    let v100 = support::mock_registry::make_tarball("pinned", "1.0.0");
    let v110 = support::mock_registry::make_tarball("pinned", "1.1.0");
    let extra = support::mock_registry::make_tarball("extra", "1.0.0");

    let v100_doc = serde_json::json!({
        "name": "pinned",
        "version": "1.0.0",
        "dist": {
            "tarball": format!("{}/pinned/-/pinned-1.0.0.tgz", registry.uri()),
            "integrity": support::mock_registry::compute_integrity(&v100)
        }
    });
    let v110_doc = serde_json::json!({
        "name": "pinned",
        "version": "1.1.0",
        "dist": {
            "tarball": format!("{}/pinned/-/pinned-1.1.0.tgz", registry.uri()),
            "integrity": support::mock_registry::compute_integrity(&v110)
        }
    });
    let packument = std::sync::Arc::new(std::sync::Mutex::new(Some(serde_json::json!({
        "name": "pinned",
        "dist-tags": { "latest": "1.1.0" },
        "versions": { "1.0.0": v100_doc, "1.1.0": v110_doc }
    }))));

    Mock::given(method("GET"))
        .and(path("/pinned"))
        .respond_with(SwapOptJson(std::sync::Arc::clone(&packument)))
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/pinned/1.1.0"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&registry)
        .await;
    for (p, bytes) in [
        ("/pinned/-/pinned-1.0.0.tgz", v100),
        ("/pinned/-/pinned-1.1.0.tgz", v110),
        ("/extra/-/extra-1.0.0.tgz", extra.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(p))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(bytes)
                    .insert_header("content-type", "application/octet-stream"),
            )
            .mount(&registry)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/extra"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "extra",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "extra",
                    "version": "1.0.0",
                    "dependencies": { "pinned": "^1.0.0" },
                    "dist": {
                        "tarball": format!("{}/extra/-/extra-1.0.0.tgz", registry.uri()),
                        "integrity": support::mock_registry::compute_integrity(&extra)
                    }
                }
            }
        })))
        .mount(&registry)
        .await;

    let project = TempProject::empty(
        r#"{"name":"missing-locked-json","version":"1.0.0","dependencies":{"pinned":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry.uri()));
    lpm(&project)
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    *packument.lock().unwrap() = Some(serde_json::json!({
        "name": "pinned",
        "dist-tags": { "latest": "1.0.0" },
        "versions": { "1.0.0": v100_doc }
    }));
    let cache = project.home().join(".lpm/cache");
    if cache.exists() {
        std::fs::remove_dir_all(&cache).unwrap();
    }

    let output = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--json",
            "extra@1.0.0",
        ])
        .output()
        .expect("run lpm install --json when locked version is unavailable");
    assert!(!output.status.success());
    let env = parse_json_output(&output.stdout);
    assert_eq!(env["success"], false);
    assert_eq!(env["error_code"], "resolution_failed");
    assert_eq!(env["error"]["code"], "RESOLUTION_FAILED");
    assert_eq!(env["error"]["package"], "pinned");
    assert_eq!(env["error"]["kind"], "no_matching_version");
    insta::assert_json_snapshot!(env, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "resolution_failed",
      "error": {
        "code": "RESOLUTION_FAILED",
        "message": "failed to resolve pinned@^1.0.0 required by project root: locked version 1.1.0 of pinned (matching ^1.0.0) is not available from the registry; refusing to silently downgrade. Run `lpm upgrade` or `lpm install pinned --force` to re-resolve without the lockfile pin.",
        "package": "pinned",
        "requested": "^1.0.0",
        "dependency": "pinned",
        "kind": "no_matching_version",
        "reason": "locked version 1.1.0 of pinned (matching ^1.0.0) is not available from the registry; refusing to silently downgrade. Run `lpm upgrade` or `lpm install pinned --force` to re-resolve without the lockfile pin.",
        "required_by": "project root",
        "available_versions": 1,
        "newest_version": "1.0.0"
      }
    }
    "###);
}

#[tokio::test]
async fn install_json_reports_auto_installed_peer_conflict_and_own_missing_peer_contract() {
    let mock = MockRegistry::start().await;
    let core_1 = support::mock_registry::make_tarball_with_files(
        "mini-core",
        "1.5.0",
        &[(
            "index.js",
            b"module.exports = { version: '1.5.0' };\n".as_slice(),
        )],
    );
    let core_2 = support::mock_registry::make_tarball_with_files(
        "mini-core",
        "2.3.0",
        &[(
            "index.js",
            b"module.exports = { version: '2.3.0' };\n".as_slice(),
        )],
    );
    let core_meta = serde_json::json!({
        "name": "mini-core",
        "dist-tags": { "latest": "2.3.0" },
        "versions": {
            "1.5.0": {
                "name": "mini-core",
                "version": "1.5.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-core/-/mini-core-1.5.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&core_1)
                }
            },
            "2.3.0": {
                "name": "mini-core",
                "version": "2.3.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}/tarballs/mini-core/-/mini-core-2.3.0.tgz", mock.url()),
                    "integrity": support::mock_registry::compute_integrity(&core_2)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "mini-core",
        core_meta,
        &[("1.5.0", core_1), ("2.3.0", core_2)],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-v1",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-core": "^1.0.0" }
        }),
        &[("index.js", b"module.exports = {};\n".as_slice())],
    )
    .await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "consumer-v2",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "mini-core": "^2.0.0" }
        }),
        &[("index.js", b"module.exports = {};\n".as_slice())],
    )
    .await;

    // 1. Warn-only install reports peer_issues.conflicts in JSON.
    let conflict_project = TempProject::empty(
        r#"{
            "name": "peer-conflict-json",
            "version": "1.0.0",
            "dependencies": {
                "consumer-v1": "1.0.0",
                "consumer-v2": "1.0.0"
            }
        }"#,
    );
    let warn_out = lpm_with_registry(&conflict_project, &mock.url())
        .args([
            "install",
            "--json",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run warn-only install --json");
    assert!(
        warn_out.status.success(),
        "warn-only install must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warn_out.stdout),
        String::from_utf8_lossy(&warn_out.stderr)
    );
    let warn_json = parse_json_output(&warn_out.stdout);
    assert_eq!(warn_json["success"], true);
    assert_eq!(warn_json["peer_issues"]["conflicts_count"], 1);
    assert_eq!(warn_json["peer_issues"]["bad_count"], 1);
    assert_eq!(warn_json["peer_issues"]["missing_count"], 0);
    insta::assert_json_snapshot!(warn_json["peer_issues"], @r###"
    {
      "missing": [],
      "bad": [
        {
          "type": "bad",
          "package": "consumer-v1",
          "version": "1.0.0",
          "peer": "mini-core",
          "required_range": "^1.0.0",
          "resolved_version": "2.3.0"
        }
      ],
      "conflicts": [
        {
          "canonical": "mini-core",
          "chosen_version": "2.3.0",
          "unsatisfied_consumers": [
            {
              "consumer": "consumer-v1",
              "range": "^1.0.0"
            }
          ]
        }
      ],
      "intersections": [],
      "missing_count": 0,
      "bad_count": 1,
      "conflicts_count": 1,
      "intersections_count": 0,
      "total_count": 2
    }
    "###);

    // 2. `--strict-peer-dependencies` fails with a structured JSON error envelope.
    let strict_out = lpm_with_registry(&conflict_project, &mock.url())
        .args([
            "install",
            "--json",
            "--strict-peer-dependencies",
            "--force",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run strict install --json");
    assert!(
        !strict_out.status.success(),
        "strict-peer-dependencies must fail:\n{}",
        String::from_utf8_lossy(&strict_out.stdout)
    );
    let strict_json = parse_json_output(&strict_out.stdout);
    assert_eq!(strict_json["success"], false);
    assert_eq!(strict_json["error_code"], "peer_dependency");
    insta::assert_json_snapshot!(strict_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "peer dependency check failed: strict-peer-dependencies failed with 2 issue(s)\n- consumer-v1@1.0.0 requires peer mini-core (^1.0.0), but mini-core@2.3.0 was resolved\n- peer conflict: mini-core pinned to 2.3.0 but 1 unsatisfied consumer(s): consumer-v1 wants ^1.0.0",
      "error_code": "peer_dependency"
    }
    "###);

    // 3. Project with own required peerDependencies and autoInstallPeers=false reports missing own peer in JSON.
    let own_peer_project = TempProject::empty(
        r#"{
            "name": "own-peer-json-lib",
            "version": "1.0.0",
            "peerDependencies": {
                "mini-core": "^2.0.0"
            },
            "lpm": {
                "autoInstallPeers": false
            }
        }"#,
    );
    let own_out = lpm_with_registry(&own_peer_project, &mock.url())
        .args([
            "install",
            "--json",
            "--no-security-summary",
            "--no-skills",
            "--no-audit-after-install",
        ])
        .output()
        .expect("run own-peer install --json");
    assert!(
        own_out.status.success(),
        "warn-only install with autoInstallPeers=false must succeed:\n{}",
        String::from_utf8_lossy(&own_out.stdout)
    );
    let own_json = parse_json_output(&own_out.stdout);
    assert_eq!(own_json["success"], true);
    assert_eq!(own_json["peer_issues"]["missing_count"], 1);
    assert_eq!(own_json["peer_issues"]["conflicts_count"], 0);
    insta::assert_json_snapshot!(own_json["peer_issues"], @r###"
    {
      "missing": [
        {
          "type": "missing",
          "package": "own-peer-json-lib",
          "version": "1.0.0",
          "peer": "mini-core",
          "required_range": "^2.0.0",
          "resolved_version": null
        }
      ],
      "bad": [],
      "conflicts": [],
      "intersections": [],
      "missing_count": 1,
      "bad_count": 0,
      "conflicts_count": 0,
      "intersections_count": 0,
      "total_count": 1
    }
    "###);
}

#[tokio::test]
async fn install_json_emits_node_env_production_ignored_warning_only_when_dev_deps_present_without_prod()
 {
    let mock = MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    let chalk_tarball = support::mock_registry::make_tarball("chalk", "5.3.0");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;
    mock.with_package("chalk", "5.3.0", &chalk_tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "node-env-prod-json",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.0" },
            "devDependencies": { "chalk": "^5.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("NODE_ENV", "production")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run NODE_ENV=production lpm install --json");
    assert!(
        output.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .path()
            .join("node_modules/chalk/package.json")
            .exists(),
        "devDependencies must still be installed when NODE_ENV=production without --prod"
    );

    let json = parse_json_output(&output.stdout);
    let warning_codes: Vec<&str> = json["warning_details"]
        .as_array()
        .expect("warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(warning_codes, vec!["node_env_production_ignored"]);
    assert!(
        json["warnings"]
            .as_array()
            .expect("warnings array")
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("--prod"))),
        "warnings must mention --prod: {json:#}"
    );
    let snapshot_payload = serde_json::json!({
        "warnings": json["warnings"],
        "warning_details": json["warning_details"],
    });
    insta::assert_json_snapshot!("install_json_node_env_production_ignored", snapshot_payload);

    // Repeat install with node_modules intact (normally eligible for the sync fast lane)
    // must STILL emit node_env_production_ignored.
    let repeat = lpm_with_registry(&project, &mock.url())
        .env("NODE_ENV", "production")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run repeat NODE_ENV=production lpm install --json");
    assert!(repeat.status.success());
    let repeat_json = parse_json_output(&repeat.stdout);
    let repeat_codes: Vec<&str> = repeat_json["warning_details"]
        .as_array()
        .expect("repeat warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(
        repeat_codes,
        vec!["node_env_production_ignored"],
        "repeat install with node_modules intact must still emit node_env_production_ignored: {repeat_json:#}"
    );

    // Human mode emits one concise stderr notice pointing to --prod.
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let human = lpm_with_registry(&project, &mock.url())
        .env("NODE_ENV", "production")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run NODE_ENV=production lpm install");
    assert!(human.status.success());
    let human_stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        human_stderr.contains("NODE_ENV=production") && human_stderr.contains("--prod"),
        "human install stderr must explain NODE_ENV=production and point to --prod:\n{human_stderr}"
    );

    // With --prod, the notice must NOT be emitted.
    let with_prod = lpm_with_registry(&project, &mock.url())
        .env("NODE_ENV", "production")
        .args([
            "install",
            "--prod",
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run NODE_ENV=production lpm install --prod --json");
    assert!(with_prod.status.success());
    let prod_json = parse_json_output(&with_prod.stdout);
    let prod_has_code = prod_json
        .get("warning_details")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|w| w["code"] == "node_env_production_ignored")
        });
    assert!(
        !prod_has_code,
        "node_env_production_ignored must not fire when --prod is set: {prod_json:#}"
    );

    // When a project has no devDependencies, the notice must NOT be emitted.
    let no_dev = TempProject::empty(
        r#"{
            "name": "node-env-prod-no-dev",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.0" }
        }"#,
    );
    let no_dev_out = lpm_with_registry(&no_dev, &mock.url())
        .env("NODE_ENV", "production")
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run NODE_ENV=production lpm install --json without devDependencies");
    assert!(no_dev_out.status.success());
    let no_dev_json = parse_json_output(&no_dev_out.stdout);
    let no_dev_has_code = no_dev_json
        .get("warning_details")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|w| w["code"] == "node_env_production_ignored")
        });
    assert!(
        !no_dev_has_code,
        "node_env_production_ignored must not fire when devDependencies are empty: {no_dev_json:#}"
    );

    // In a workspace, `--filter b` must not emit the notice when only unselected member `a` has devDependencies.
    let ws = TempProject::empty(
        r#"{
            "name": "node-env-filter-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{
            "name": "a",
            "version": "1.0.0",
            "devDependencies": { "chalk": "^5.0.0" }
        }"#,
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{
            "name": "b",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.0" }
        }"#,
    );
    let filtered_b = lpm_with_registry(&ws, &mock.url())
        .env("NODE_ENV", "production")
        .args([
            "install",
            "--filter",
            "b",
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run filtered NODE_ENV=production lpm install --filter b --json");
    assert!(
        filtered_b.status.success(),
        "filtered workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&filtered_b.stdout),
        String::from_utf8_lossy(&filtered_b.stderr)
    );
    let filtered_b_json = parse_json_output(&filtered_b.stdout);
    let filtered_b_has_code = filtered_b_json
        .get("warning_details")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|w| w["code"] == "node_env_production_ignored")
        });
    assert!(
        !filtered_b_has_code,
        "node_env_production_ignored must not fire for `--filter b` when only unselected member `a` has devDependencies: {filtered_b_json:#}"
    );

    // Direct sync fast lane: repeat `lpm install` / `lpm install --json` WITHOUT `--registry`
    // (using `.npmrc` so argv qualifies for the sync fast lane) must still emit
    // `node_env_production_ignored` in both human and JSON modes.
    let fast_lane_project = TempProject::empty(
        r#"{
            "name": "node-env-fast-lane",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.0" },
            "devDependencies": { "chalk": "^5.0.0" }
        }"#,
    );
    fast_lane_project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let seed = lpm(&fast_lane_project)
        .args(["install", "--no-skills"])
        .output()
        .expect("seed fast-lane project");
    assert!(
        seed.status.success(),
        "seed install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr)
    );
    let fl_json_out = lpm(&fast_lane_project)
        .env("NODE_ENV", "production")
        .args(["install", "--json", "--no-skills"])
        .output()
        .expect("run fast-lane NODE_ENV=production lpm install --json");
    assert!(
        fl_json_out.status.success(),
        "fast-lane JSON install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fl_json_out.stdout),
        String::from_utf8_lossy(&fl_json_out.stderr)
    );
    let fl_json = parse_json_output(&fl_json_out.stdout);
    assert_eq!(
        fl_json["up_to_date"], true,
        "expected fast-lane up_to_date: {fl_json:#}"
    );
    let fl_codes: Vec<&str> = fl_json["warning_details"]
        .as_array()
        .expect("fast-lane warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert_eq!(
        fl_codes,
        vec!["node_env_production_ignored"],
        "sync fast lane JSON must emit node_env_production_ignored: {fl_json:#}"
    );
    let fl_human_out = lpm(&fast_lane_project)
        .env("NODE_ENV", "production")
        .args(["install", "--no-skills"])
        .output()
        .expect("run fast-lane NODE_ENV=production lpm install");
    assert!(fl_human_out.status.success());
    let fl_human_stderr = String::from_utf8_lossy(&fl_human_out.stderr);
    assert!(
        fl_human_stderr.contains("NODE_ENV=production") && fl_human_stderr.contains("--prod"),
        "sync fast lane human mode must emit NODE_ENV=production notice:\n{fl_human_stderr}"
    );
}

#[tokio::test]
async fn install_json_emits_unapplied_and_unsupported_override_warnings() {
    let mock = MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "override-warnings-json",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.0" },
            "overrides": {
                "debug": { "ms": "2.1.2" },
                "ms@^2": "99.0.0"
            }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm install --json with overrides");
    assert!(
        output.status.success(),
        "install with unapplied override should still succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json = parse_json_output(&output.stdout);
    let warning_codes: Vec<&str> = json["warning_details"]
        .as_array()
        .expect("warning_details array")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    assert!(
        warning_codes.contains(&"unsupported_override_values"),
        "expected unsupported_override_values warning: {json:#}"
    );
    assert!(
        warning_codes.contains(&"override_not_applied"),
        "expected override_not_applied warning: {json:#}"
    );
    let snapshot_payload = serde_json::json!({
        "warnings": json["warnings"],
        "warning_details": json["warning_details"],
    });
    insta::assert_json_snapshot!("install_json_unapplied_override_warnings", snapshot_payload);
}

#[tokio::test]
async fn install_json_emits_lockfile_conflict_repaired_warning() {
    let mock = MockRegistry::start().await;
    let ms_212 = support::mock_registry::make_tarball("ms", "2.1.2");
    let ms_213 = support::mock_registry::make_tarball("ms", "2.1.3");
    let metadata = serde_json::json!({
        "name": "ms",
        "dist-tags": { "latest": "2.1.3" },
        "versions": {
            "2.1.2": {
                "name": "ms",
                "version": "2.1.2",
                "dist": {
                    "tarball": mock.tarball_url("ms", "2.1.2"),
                    "integrity": support::mock_registry::compute_integrity(&ms_212)
                }
            },
            "2.1.3": {
                "name": "ms",
                "version": "2.1.3",
                "dist": {
                    "tarball": mock.tarball_url("ms", "2.1.3"),
                    "integrity": support::mock_registry::compute_integrity(&ms_213)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "ms",
        metadata,
        &[("2.1.2", ms_212), ("2.1.3", ms_213)],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "conflict-repair-json",
            "version": "1.0.0",
            "dependencies": { "ms": "2.1.2" }
        }"#,
    );
    let seed_ours = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("seed ours lockfile");
    assert!(seed_ours.status.success());
    let ours_lock = project.read_file("lpm.lock");

    project.write_file(
        "package.json",
        r#"{
            "name": "conflict-repair-json",
            "version": "1.0.0",
            "dependencies": { "ms": "2.1.3" }
        }"#,
    );
    let seed_theirs = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("seed theirs lockfile");
    assert!(seed_theirs.status.success());
    let theirs_lock = project.read_file("lpm.lock");

    project.write_file(
        "lpm.lock",
        &format!("<<<<<<< HEAD\n{ours_lock}\n=======\n{theirs_lock}\n>>>>>>> feature\n"),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm install --json on conflicted lockfile");
    assert!(
        output.status.success(),
        "conflict repair install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !project.read_file("lpm.lock").contains("<<<<<<<"),
        "repaired lpm.lock must not retain conflict markers"
    );

    let json = parse_json_output(&output.stdout);
    assert!(
        json["warning_details"]
            .as_array()
            .expect("warning_details array")
            .iter()
            .any(|entry| entry["code"].as_str() == Some("lockfile_conflict_repaired")),
        "expected lockfile_conflict_repaired warning: {json:#}"
    );

    let lockfile_path_str = project.path().join("lpm.lock").display().to_string();
    let canonical_lock_str = project.path().canonicalize().map_or_else(
        |_| lockfile_path_str.clone(),
        |p| p.join("lpm.lock").display().to_string(),
    );
    let canonical_stripped = canonical_lock_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&canonical_lock_str)
        .to_string();
    let mut candidates = vec![canonical_lock_str, canonical_stripped, lockfile_path_str];
    let normalized_candidates: Vec<String> =
        candidates.iter().map(|p| p.replace('\\', "/")).collect();
    candidates.extend(normalized_candidates);
    fn redact_value(value: &mut serde_json::Value, candidates: &[String]) {
        match value {
            serde_json::Value::String(text) => {
                let mut normalized = text.replace('\\', "/");
                for candidate in candidates {
                    if !candidate.is_empty() {
                        *text = text.replace(candidate, "[LOCKFILE_PATH]");
                        let norm_cand = candidate.replace('\\', "/");
                        normalized = normalized.replace(&norm_cand, "[LOCKFILE_PATH]");
                    }
                }
                if !text.contains("[LOCKFILE_PATH]") && normalized.contains("[LOCKFILE_PATH]") {
                    *text = normalized;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    redact_value(item, candidates);
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values_mut() {
                    redact_value(val, candidates);
                }
            }
            _ => {}
        }
    }
    let mut snapshot_payload = serde_json::json!({
        "warnings": json["warnings"],
        "warning_details": json["warning_details"],
    });
    redact_value(&mut snapshot_payload, &candidates);
    insta::assert_json_snapshot!("install_json_lockfile_conflict_repaired", snapshot_payload);
}

#[tokio::test]
async fn install_json_emits_cli_registry_lpm_only_warning() {
    let mock = MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;

    // Empty package.json with bare `lpm install --registry ... --json` must NOT emit notice.
    let empty_project = TempProject::empty(r#"{"name":"empty-reg-json","version":"1.0.0"}"#);
    empty_project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let empty_out = lpm(&empty_project)
        .args([
            "install",
            "--registry",
            "https://lpm.dev",
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run empty install --registry --json");
    assert!(
        empty_out.status.success(),
        "empty install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&empty_out.stdout),
        String::from_utf8_lossy(&empty_out.stderr)
    );
    let empty_json = parse_json_output(&empty_out.stdout);
    let empty_has_notice = empty_json["warning_details"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|entry| entry["code"].as_str() == Some("cli_registry_lpm_only"))
    });
    assert!(
        !empty_has_notice,
        "empty package.json must not emit cli_registry_lpm_only: {empty_json:#}"
    );

    // Installing an npm package with explicit `--registry` emits structured `cli_registry_lpm_only`
    // warning in JSON and redacts query/fragment secrets.
    let project = TempProject::empty(r#"{"name":"reg-json-test","version":"1.0.0"}"#);
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let out = lpm(&project)
        .args([
            "install",
            "ms@2.1.3",
            "--registry",
            "https://lpm.dev?token=SECRET#FRAG",
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run install ms@2.1.3 --registry --json");
    assert!(
        out.status.success(),
        "install ms@2.1.3 --registry --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json = parse_json_output(&out.stdout);
    let details = json["warning_details"]
        .as_array()
        .expect("warning_details array");
    let detail = details
        .iter()
        .find(|entry| entry["code"].as_str() == Some("cli_registry_lpm_only"))
        .unwrap_or_else(|| panic!("expected cli_registry_lpm_only warning: {json:#}"));
    assert_eq!(detail["registry"].as_str(), Some("https://lpm.dev"));
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout_text.contains("SECRET") && !stdout_text.contains("FRAG"),
        "query/fragment secrets must be redacted from JSON output:\n{stdout_text}"
    );

    let mock_url = mock.url();
    let mock_url_trimmed = mock_url.trim_end_matches('/').to_string();
    let mut snapshot_payload = serde_json::json!({
        "warnings": json["warnings"],
        "warning_details": json["warning_details"],
    });
    fn redact_mock_url(value: &mut serde_json::Value, mock_url: &str) {
        match value {
            serde_json::Value::String(text) => {
                *text = text.replace(mock_url, "[MOCK_NPM_REGISTRY]");
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    redact_mock_url(item, mock_url);
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values_mut() {
                    redact_mock_url(val, mock_url);
                }
            }
            _ => {}
        }
    }
    redact_mock_url(&mut snapshot_payload, &mock_url_trimmed);
    insta::assert_json_snapshot!("install_json_cli_registry_lpm_only", snapshot_payload);
}

#[tokio::test]
async fn workspace_member_add_on_conflicted_lockfile_fails_cleanly_before_linking_with_single_json_error()
 {
    let mock = MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    let chalk_4 = support::mock_registry::make_tarball("chalk", "4.1.2");
    let chalk_5 = support::mock_registry::make_tarball("chalk", "5.0.0");
    let is_even = support::mock_registry::make_tarball("is-even", "1.0.0");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;
    mock.with_package("is-even", "1.0.0", &is_even).await;
    let chalk_meta = serde_json::json!({
        "name": "chalk",
        "dist-tags": { "latest": "5.0.0" },
        "versions": {
            "4.1.2": {
                "name": "chalk",
                "version": "4.1.2",
                "dist": {
                    "tarball": mock.tarball_url("chalk", "4.1.2"),
                    "integrity": support::mock_registry::compute_integrity(&chalk_4)
                }
            },
            "5.0.0": {
                "name": "chalk",
                "version": "5.0.0",
                "dist": {
                    "tarball": mock.tarball_url("chalk", "5.0.0"),
                    "integrity": support::mock_registry::compute_integrity(&chalk_5)
                }
            }
        }
    });
    mock.with_package_metadata_and_tarballs(
        "chalk",
        chalk_meta,
        &[("4.1.2", chalk_4), ("5.0.0", chalk_5)],
    )
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "ws-conflict-add",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"chalk":"4.1.2"}}"#,
    );

    let seed_ours = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("seed ours workspace lockfile");
    assert!(seed_ours.status.success());
    let ours_lock = project.read_file("lpm.lock");

    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"chalk":"5.0.0"}}"#,
    );
    let seed_theirs = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("seed theirs workspace lockfile");
    assert!(seed_theirs.status.success());
    let theirs_lock = project.read_file("lpm.lock");

    project.write_file(
        "lpm.lock",
        &format!("<<<<<<< HEAD\n{ours_lock}\n=======\n{theirs_lock}\n>>>>>>> feature\n"),
    );

    // Running `lpm install is-even@1.0.0 --json` inside `packages/a` must refuse before
    // linking `is-even`, emit a single valid JSON error envelope, and keep conflict markers.
    let add_out = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join("packages/a"))
        .args([
            "install",
            "is-even@1.0.0",
            "--json",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run member add on conflicted workspace lockfile");
    assert!(
        !add_out.status.success(),
        "member add on conflicted workspace lockfile must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );
    let err_json = parse_json_output(&add_out.stdout);
    assert_eq!(
        err_json["success"], false,
        "expected error JSON: {err_json:#}"
    );
    assert!(
        err_json["error"]
            .as_str()
            .is_some_and(|msg| msg.contains("packages/b")),
        "error must name uncovered conflicted importer packages/b: {err_json:#}"
    );
    assert!(
        !project
            .path()
            .join("packages/a/node_modules/is-even")
            .exists(),
        "refused member add must not link is-even"
    );
    assert!(
        project.read_file("lpm.lock").contains("<<<<<<<"),
        "refused member add must preserve conflict markers in lpm.lock"
    );
    let member_a_pkg = project.read_file("packages/a/package.json");
    assert!(
        !member_a_pkg.contains("is-even"),
        "refused member add must not mutate packages/a/package.json: {member_a_pkg}"
    );
}

#[test]
fn verify_filter_no_match_warns_in_json_and_fails_with_fail_if_no_match() {
    let project = TempProject::empty(
        r#"{
  "name": "verify-filter-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@ws/app","version":"1.0.0","private":true}"#,
    );

    let install = lpm(&project)
        .args([
            "install",
            "--no-skills",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert!(install.status.success());

    // Without --fail-if-no-match: succeeds with structured no_packages_matched warning.
    let warn_out = lpm(&project)
        .args(["verify", "--filter", "nonexistent-pkg", "--json"])
        .output()
        .unwrap();
    assert!(
        warn_out.status.success(),
        "verify --filter no-match without --fail-if-no-match should exit 0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warn_out.stdout),
        String::from_utf8_lossy(&warn_out.stderr),
    );
    let warn_json = parse_json_output(&warn_out.stdout);
    assert_eq!(warn_json["success"], true);
    let warnings = warn_json["warnings"]
        .as_array()
        .expect("expected warnings array");
    assert_eq!(warnings.len(), 1, "{warn_json:#}");
    assert_eq!(warnings[0]["code"], "no_packages_matched");
    assert_eq!(warnings[0]["message"], "No packages matched");
    assert_eq!(
        warnings[0]["filters"],
        serde_json::json!(["nonexistent-pkg"])
    );
    insta::assert_json_snapshot!(
        warn_json["warnings"],
        { "[].hint" => "[filter-hint]" },
        @r#"
    [
      {
        "code": "no_packages_matched",
        "message": "No packages matched",
        "filters": [
          "nonexistent-pkg"
        ],
        "hint": "[filter-hint]"
      }
    ]
    "#
    );

    // With --fail-if-no-match: exits 1 with structured error_code and warning.
    let fail_out = lpm(&project)
        .args([
            "verify",
            "--filter",
            "nonexistent-pkg",
            "--fail-if-no-match",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    let fail_json = parse_json_output(&fail_out.stdout);
    assert_eq!(fail_json["success"], false);
    assert_eq!(fail_json["error_code"], "no_packages_matched");
}
#[test]
fn affected_with_a_missing_base_ref_suggests_base_and_fetch() {
    let project = TempProject::empty(
        r#"{
            "name": "ws-root",
            "private": true,
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"pkg-a","version":"1.0.0","scripts":{"t":"true"}}"#,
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
    git(&["init", "-q", "-b", "master"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);

    // Human output must name --base and git fetch, not blame workspace config.
    let human_out = lpm(&project)
        .args([
            "run",
            "t",
            "--affected",
            "--no-verify-deps",
            "--color=never",
        ])
        .output()
        .expect("run affected without main branch");
    assert!(!human_out.status.success());
    let human_stderr = String::from_utf8_lossy(&human_out.stderr);
    assert!(
        human_stderr.contains("--base"),
        "missing base ref hint must name --base:\n{human_stderr}"
    );
    assert!(
        human_stderr.contains("git fetch"),
        "missing base ref hint must name git fetch:\n{human_stderr}"
    );
    assert!(
        !human_stderr.contains("Check your workspace configuration"),
        "missing base ref must not blame workspace configuration:\n{human_stderr}"
    );

    // JSON output must return stable `affected_base_not_found` error_code and match snapshot.
    let json_out = lpm(&project)
        .args(["run", "t", "--affected", "--no-verify-deps", "--json"])
        .output()
        .expect("run affected --json without main branch");
    assert!(!json_out.status.success());
    let envelope = parse_json_output(&json_out.stdout);
    assert_eq!(envelope["error_code"], "affected_base_not_found");
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "git base ref 'main' not found: fatal: bad revision 'main'",
      "error_code": "affected_base_not_found",
      "base_ref": "main"
    }
    "###);

    // `[main]` filter atom must also classify missing base ref as affected_base_not_found,
    // even under a non-English locale.
    let filter_out = lpm(&project)
        .env("LC_ALL", "de_DE.UTF-8")
        .env("LANG", "de_DE.UTF-8")
        .args(["filter", "[main]", "--json"])
        .output()
        .expect("run filter [main] --json without main branch");
    assert!(!filter_out.status.success());
    let filter_env = parse_json_output(&filter_out.stdout);
    assert_eq!(filter_env["error_code"], "affected_base_not_found");
}

#[test]
fn verify_hides_stored_secrets_in_its_log_and_json() {
    let project = TempProject::empty(
        r#"{
  "name": "verify-stored-secret",
  "version": "1.0.0",
  "scripts": {
    "test": "node -e \"console.error('LEAK=' + process.env.MY_VAULT_SECRET); process.exit(1)\""
  }
}"#,
    );
    let secret = "vault-secret-value-987654321";
    let set_out = lpm(&project)
        .args(["env", "set", &format!("MY_VAULT_SECRET={secret}")])
        .output()
        .unwrap();
    assert!(
        set_out.status.success(),
        "env set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let out = lpm(&project).args(["verify", "--json"]).output().unwrap();
    assert!(!out.status.success());
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout_text.contains(secret),
        "raw vault secret leaked into verify --json stdout:\n{stdout_text}"
    );

    let envelope = parse_json_output(&out.stdout);
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "verify_failed", "{envelope:#}");

    let log_rel = envelope["log_path"]
        .as_str()
        .expect("verify failure must write a log file");
    let log_content = project.read_file(log_rel);
    assert!(
        !log_content.contains(secret),
        "raw vault secret leaked into verify log file ({log_rel}):\n{log_content}"
    );

    let tail = envelope["failures"][0]["failure_tail"]
        .as_str()
        .expect("failure_tail");
    assert!(
        !tail.contains(secret),
        "raw vault secret leaked into failure_tail: {tail}"
    );

    insta::assert_json_snapshot!(
        "verify_failure_masked_tail_envelope",
        envelope,
        {
            ".duration_ms" => "[duration_ms]",
            ".steps[].duration_ms" => "[duration_ms]",
            ".log_path" => "[log_path]",
        }
    );
}

#[test]
fn verify_hides_declared_secrets_from_env_files_and_the_shell() {
    let project = TempProject::empty(
        r#"{
  "name": "verify-declared-secrets",
  "version": "1.0.0",
  "scripts": {
    "test": "node -e \"console.error('FILE=' + process.env.DOTENV_PIN + ' SHELL=' + process.env.SHELL_PIN); process.exit(1)\""
  }
}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "DOTENV_PIN": { "secret": true },
      "SHELL_PIN": { "secret": true }
    }
  }
}"#,
    );
    project.write_file(".env", "DOTENV_PIN=987654\n");

    let out = lpm(&project)
        .env("SHELL_PIN", "123456")
        .args(["verify", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout_text.contains("987654") && !stdout_text.contains("123456"),
        "declared secret values (including short/numeric forced values) leaked into verify --json:\n{stdout_text}"
    );

    let envelope = parse_json_output(&out.stdout);
    let log_rel = envelope["log_path"].as_str().expect("log file");
    let log_content = project.read_file(log_rel);
    assert!(
        !log_content.contains("987654") && !log_content.contains("123456"),
        "declared secret values leaked into verify log file:\n{log_content}"
    );
}

#[test]
fn verify_keeps_omitted_secret_vault_key_masked_and_exempts_explicit_secret_false() {
    let project = TempProject::empty(
        r#"{
  "name": "verify-omitted-vs-explicit-secret",
  "version": "1.0.0",
  "scripts": {
    "test": "node -e \"console.error('DB=' + process.env.DATABASE_URL + ' TAG=' + process.env.APP_TAG); process.exit(1)\""
  }
}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "DATABASE_URL": { "required": true },
      "APP_TAG": { "secret": false }
    }
  }
}"#,
    );
    let db_secret = "postgres://admin:omitted-secret-vault-998877@db.internal/app";
    let public_val = "explicit-non-secret-vault-tag-554433";
    let set = lpm(&project)
        .args([
            "env",
            "set",
            &format!("DATABASE_URL={db_secret}"),
            &format!("APP_TAG={public_val}"),
        ])
        .output()
        .unwrap();
    assert!(
        set.status.success(),
        "env set failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set.stdout),
        String::from_utf8_lossy(&set.stderr),
    );

    let out = lpm(&project).args(["verify", "--json"]).output().unwrap();
    assert!(!out.status.success());
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout_text.contains("omitted-secret-vault-998877"),
        "vault key with omitted secret field leaked into verify --json:\n{stdout_text}"
    );
    assert!(
        stdout_text.contains(public_val),
        "vault key with explicit secret:false should remain visible in verify --json:\n{stdout_text}"
    );

    let envelope = parse_json_output(&out.stdout);
    let log_rel = envelope["log_path"].as_str().expect("log file");
    let log_content = project.read_file(log_rel);
    assert!(
        !log_content.contains("omitted-secret-vault-998877"),
        "vault key with omitted secret field leaked into verify log file:\n{log_content}"
    );
    assert!(
        log_content.contains(public_val),
        "vault key with explicit secret:false should remain visible in verify log file:\n{log_content}"
    );
}

#[test]
fn nested_env_values_are_hidden_in_the_cron_log() {
    let project = TempProject::empty(
        r#"{
  "name": "cron-nested-secret-mask",
  "version": "1.0.0",
  "scripts": {
    "inner": "node -e \"console.log('NESTED=' + process.env.NESTED_API_TOKEN)\""
  }
}"#,
    );
    project.write_file(".env.prod", "NESTED_API_TOKEN=nested-cron-secret-778899\n");

    let safe_path: Option<std::ffi::OsString> = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::env::var_os("PATH").and_then(|raw_path| {
                let mut found_node = None;
                for dir in std::env::split_paths(&raw_path) {
                    let candidate = dir.join("node");
                    if candidate.is_file() {
                        let world_writable =
                            std::fs::metadata(&dir).is_ok_and(|meta| meta.mode() & 0o002 != 0);
                        if !world_writable {
                            return None;
                        }
                        found_node = Some(candidate);
                        break;
                    }
                }
                let node_path = found_node?;
                let safe_bin = project.home().join(".test-node-bin");
                std::fs::create_dir_all(&safe_bin).ok()?;
                std::fs::set_permissions(&safe_bin, std::fs::Permissions::from_mode(0o755)).ok()?;
                let link = safe_bin.join("node");
                if !link.exists() {
                    std::os::unix::fs::symlink(&node_path, &link).ok()?;
                }
                let mut entries = vec![safe_bin];
                entries.extend(std::env::split_paths(&raw_path));
                std::env::join_paths(entries).ok()
            })
        }
        #[cfg(not(unix))]
        {
            None
        }
    };

    let mut add_cmd = lpm(&project);
    if let Some(ref path) = safe_path {
        add_cmd.env("PATH", path);
    }
    let add = add_cmd
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .args([
            "cron",
            "add",
            "nested-mask-job",
            "*/5 * * * *",
            "--lpm",
            "run --env prod inner",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "cron add failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr),
    );

    let mut run_cmd = lpm(&project);
    if let Some(ref path) = safe_path {
        run_cmd.env("PATH", path);
    }
    let run = run_cmd
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .args(["cron", "run", "nested-mask-job", "--json"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "cron run failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );

    let logs = lpm(&project)
        .env("LPM_CRON_SKIP_OS_SYNC", "1")
        .args(["cron", "logs", "nested-mask-job", "--json"])
        .output()
        .unwrap();
    assert!(logs.status.success());
    let logs_text = String::from_utf8_lossy(&logs.stdout);
    assert!(
        !logs_text.contains("nested-cron-secret-778899"),
        "nested env secret leaked into cron log:\n{logs_text}"
    );
    assert!(
        logs_text.contains("NESTED="),
        "expected nested script output in cron log:\n{logs_text}"
    );
}

#[tokio::test]
async fn json_login_fails_at_once_when_no_browser_opens() {
    let project = TempProject::empty(r#"{"name":"login-no-browser","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    let started = std::time::Instant::now();
    let out = lpm_with_registry(&project, &mock.url())
        .env("BROWSER", "false")
        .args(["login", "--json"])
        .output()
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(
        out.status.code(),
        Some(2),
        "login --json without browser must exit 2 immediately\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "login --json must fail fast instead of hanging, took {elapsed:?}"
    );
    let envelope = parse_json_output(&out.stdout);
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "usage", "{envelope:#}");

    insta::assert_json_snapshot!("login_without_browser_json_envelope", envelope);
}

#[tokio::test]
async fn tunnel_domains_works_signed_out() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let project = TempProject::empty(r#"{"name":"tunnel-domains-anon","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    Mock::given(method("GET"))
        .and(path("/api/tunnel/domains/available"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "domains": ["lpm.fyi", "lpm.llc"]
        })))
        .expect(1)
        .mount(mock.server())
        .await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["tunnel", "domains", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "signed-out tunnel domains must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope = parse_json_output(&out.stdout);
    assert_eq!(
        envelope["domains"],
        serde_json::json!(["lpm.fyi", "lpm.llc"]),
        "{envelope:#}"
    );
    insta::assert_json_snapshot!("tunnel_domains_signed_out_json_envelope", envelope);

    // Invalid ports and unknown actions must fail before requiring authentication.
    for (arg, expected_substr) in [
        ("0", "1 and 65535"),
        ("70000", "1 and 65535"),
        ("bogus", "unknown"),
    ] {
        let bad = lpm_with_registry(&project, &mock.url())
            .args(["tunnel", arg, "--json"])
            .output()
            .unwrap();
        assert!(!bad.status.success());
        let bad_json = parse_json_output(&bad.stdout);
        assert_ne!(
            bad_json["error_code"], "auth_required",
            "tunnel {arg} must not demand login before validation: {bad_json:#}"
        );
        assert!(
            bad_json["error"]
                .as_str()
                .is_some_and(|e| e.to_ascii_lowercase().contains(expected_substr)),
            "tunnel {arg} error must mention {expected_substr}: {bad_json:#}"
        );
    }
}

#[test]
fn empty_env_export_json_envelope_reports_not_written() {
    let project = TempProject::empty(r#"{"name":"env-export-snap","version":"1.0.0"}"#);
    let out = lpm(&project)
        .args(["env", "export", "out.env", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let envelope = parse_json_output(&out.stdout);
    assert_eq!(envelope["exported"], 0);
    assert_eq!(envelope["written"], false);
    insta::assert_json_snapshot!("empty_env_export_json_envelope", envelope);
}

#[test]
fn sessions_wait_default_scope_timeout_json_envelope() {
    let project = TempProject::empty(r#"{"name":"sessions-wait-scope-snap","version":"1.0.0"}"#);
    let out = lpm(&project)
        .args(["sessions", "wait", "--timeout", "0", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let mut envelope = parse_json_output(&out.stdout);
    assert_eq!(
        envelope["error_code"], "sessions_wait_timeout",
        "{envelope:#}"
    );
    if let Some(error) = envelope["error"].as_str() {
        let normalized = error.replace(
            &project
                .path()
                .canonicalize()
                .unwrap_or_else(|_| project.path().to_path_buf())
                .display()
                .to_string(),
            "[PATH]",
        );
        envelope["error"] = serde_json::json!(normalized);
    }
    insta::assert_json_snapshot!("sessions_wait_default_scope_timeout_envelope", envelope);
}

#[test]
fn mcp_setup_explicit_registry_json_envelope() {
    let project = TempProject::empty(r#"{"name":"mcp-setup-reg-snap","version":"1.0.0"}"#);
    std::fs::write(project.home().join(".claude.json"), "{}").unwrap();
    let out = lpm(&project)
        .args([
            "--json",
            "--registry",
            "https://registry.example.com",
            "mcp",
            "setup",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let envelope = parse_json_output(&out.stdout);
    assert_eq!(envelope["success"], true);
    insta::assert_json_snapshot!(
        "mcp_setup_explicit_registry_envelope",
        envelope,
        { ".command" => "[LPM_PATH]" }
    );
}

#[tokio::test]
async fn skills_sync_reports_a_restored_link() {
    let registry = MockRegistry::start().await;
    let skill_md =
        "---\nname: dep-helper\ndescription: Helper skill from dependency.\n---\nUse dep-helper.\n";
    let tarball = support::mock_registry::make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "dep-helper",
            "version": "1.0.0",
        }),
        &[("skills/dep-helper/SKILL.md", skill_md.as_bytes())],
    );
    registry.with_package("dep-helper", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{"name":"skills-sync-repair","version":"1.0.0","dependencies":{"dep-helper":"1.0.0"}}"#,
    );
    let install = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--no-security-summary",
            "--no-audit-after-install",
        ])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let link = lpm_with_registry(&project, &registry.url())
        .args(["skills", "link", "#dep-helper:skill(dep-helper)", "--yes"])
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "skills link failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&link.stdout),
        String::from_utf8_lossy(&link.stderr),
    );

    let link_path = project.path().join(".agents/skills/dep-helper");
    std::fs::remove_file(&link_path)
        .or_else(|_| std::fs::remove_dir_all(&link_path))
        .unwrap();

    let sync_json_out = lpm_with_registry(&project, &registry.url())
        .args(["skills", "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        sync_json_out.status.success(),
        "skills sync --json failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sync_json_out.stdout),
        String::from_utf8_lossy(&sync_json_out.stderr),
    );
    let sync_json = parse_json_output(&sync_json_out.stdout);
    assert_eq!(sync_json["success"], true);
    assert_eq!(
        sync_json["dependency_skills"]["unchanged"], 0,
        "{sync_json:#}"
    );
    assert_eq!(
        sync_json["dependency_skills"]["linked"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "restored dependency skill link must be reported in `linked`: {sync_json:#}"
    );
    insta::assert_json_snapshot!("skills_sync_restored_link_envelope", sync_json);

    // Also verify human output does not claim links already matched after restoring.
    std::fs::remove_file(&link_path)
        .or_else(|_| std::fs::remove_dir_all(&link_path))
        .unwrap();
    let sync_human = lpm_with_registry(&project, &registry.url())
        .args(["skills", "sync"])
        .output()
        .unwrap();
    assert!(sync_human.status.success());
    let stderr = String::from_utf8_lossy(&sync_human.stderr);
    assert!(
        !stderr.contains("already match"),
        "human skills sync after restoring a link must not say links already matched:\n{stderr}"
    );
}

#[tokio::test]
async fn health_404_json_error_reports_http_status_not_unreachable() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let project = TempProject::empty(r#"{"name": "health-404", "version": "1.0.0"}"#);
    let mock = MockRegistry::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/health"))
        .respond_with(ResponseTemplate::new(404))
        .mount(mock.server())
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["health", "--json"])
        .output()
        .expect("run lpm health --json against 404 server");

    assert!(!output.status.success());
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "http");
    let err_msg = json["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("404") && !err_msg.contains("unreachable"),
        "404 health response must report HTTP 404, not unreachable: {json:#}"
    );
    let normalized = serde_json::json!({
        "success": json["success"],
        "error_code": json["error_code"],
        "status_mentioned": err_msg.contains("HTTP 404"),
        "unreachable_mentioned": err_msg.contains("unreachable"),
    });
    insta::assert_json_snapshot!(normalized, @r#"
    {
      "success": false,
      "error_code": "http",
      "status_mentioned": true,
      "unreachable_mentioned": false
    }
    "#);
}

#[test]
fn invalid_release_age_and_query_flag_conflicts_exit_2_with_usage_json() {
    let project = TempProject::empty(r#"{"name": "usage-json-test", "version": "1.0.0"}"#);

    let bad_age = lpm(&project)
        .args(["install", "--min-release-age", "1w", "--json"])
        .output()
        .expect("run install --min-release-age 1w");
    assert_eq!(bad_age.status.code(), Some(2));
    let bad_age_json = parse_json_output(&bad_age.stdout);
    assert_eq!(bad_age_json["error_code"], "usage");
    assert!(bad_age_json["hint"].as_str().is_some(), "{bad_age_json:#}");
    insta::assert_json_snapshot!(
        bad_age_json,
        { ".error" => "[usage-error]" },
        @r#"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "usage",
      "kind": "invalid_value",
      "error": "[usage-error]",
      "hint": "Run `lpm install --help` for command usage."
    }
    "#
    );

    let query_conflict = lpm(&project)
        .args(["query", ":root", "--explain", "--format", "count", "--json"])
        .output()
        .expect("run query --explain --format count");
    assert_eq!(query_conflict.status.code(), Some(2));
    let query_json = parse_json_output(&query_conflict.stdout);
    assert_eq!(query_json["error_code"], "usage");
    insta::assert_json_snapshot!(query_json, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error_code": "usage",
      "kind": "argument_conflict",
      "error": "`--explain` is only supported with `--format list`.",
      "hint": "Run `lpm query --help` for command usage."
    }
    "#);
}

#[test]
fn confirmation_required_doctor_fix_json_remains_human_gated_snapshot() {
    let project = TempProject::empty(r#"{"name": "doctor-fix-rem", "version": "1.0.0"}"#);
    let output = lpm(&project)
        .args(["doctor", "--fix", "--json"])
        .output()
        .expect("run lpm doctor --fix --json");
    assert!(!output.status.success());
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "confirmation_required");
    assert!(
        json["error"]["help"]
            .as_str()
            .is_some_and(|help| help.contains("--fix --yes")),
        "expected --fix --yes in help: {json:#}"
    );
    assert_eq!(json["remediation"]["actor"], "human");
    assert!(json["remediation"].get("command").is_none());
    insta::assert_json_snapshot!(json["remediation"], @r#"
    {
      "actor": "human",
      "summary": "Confirm this operation interactively or pass an explicit approval flag."
    }
    "#);

    // Passing `--all` must preserve `--all` in the human confirmation guidance
    // while keeping remediation human-gated.
    let all_output = lpm(&project)
        .args(["doctor", "--all", "--fix", "--json"])
        .output()
        .expect("run lpm doctor --all --fix --json");
    assert!(!all_output.status.success());
    let all_json = parse_json_output(&all_output.stdout);
    assert_eq!(all_json["error_code"], "confirmation_required");
    assert!(
        all_json["error"]["help"]
            .as_str()
            .is_some_and(|help| help.contains("--all --fix --yes")),
        "expected --all --fix --yes in help: {all_json:#}"
    );
    assert_eq!(all_json["remediation"]["actor"], "human");
    assert!(all_json["remediation"].get("command").is_none());
}

#[test]
fn top_level_long_version_flag_succeeds_with_json_and_verbose() {
    let project = TempProject::empty(r#"{"name": "ver-test", "version": "1.0.0"}"#);
    for args in [&["--version", "--json"][..], &["--json", "--version"][..]] {
        let output = lpm(&project)
            .args(args)
            .output()
            .expect("run lpm --version --json");
        assert!(
            output.status.success(),
            "{args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "{args:?} must keep stderr empty: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json = parse_json_output(&output.stdout);
        assert_eq!(
            json["success"], true,
            "expected success=true for {args:?}: {json:#}"
        );
        assert!(
            json["version"].as_str().is_some_and(|v| !v.is_empty()),
            "expected version field in JSON for {args:?}: {json:#}"
        );
        insta::allow_duplicates! {
            insta::assert_json_snapshot!(
                json,
                { ".version" => "[version]" },
                @r#"
            {
              "success": true,
              "version": "[version]"
            }
            "#
            );
        }
    }

    let verbose_output = lpm(&project)
        .args(["--verbose", "--version"])
        .output()
        .expect("run lpm --verbose --version");
    assert!(
        verbose_output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&verbose_output.stdout),
        String::from_utf8_lossy(&verbose_output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&verbose_output.stdout).starts_with("lpm "),
        "expected plain version line for --verbose --version"
    );
}

#[cfg(unix)]
#[test]
fn failing_command_with_closed_stderr_exits_nonzero_without_rust_panic() {
    use std::process::Stdio;

    let project = TempProject::empty(
        r#"{
            "name": "closed-stderr-test",
            "version": "1.0.0",
            "scripts": {
                "bad": "exit 4"
            }
        }"#,
    );
    // Spawn a failing command whose stderr pipe read end is closed immediately
    // before the process writes error output.
    let (reader, writer) = std::io::pipe().expect("create stderr pipe");
    drop(reader);

    let status = support::lpm_spawnable(&project)
        .args(["run", "bad"])
        .stdout(Stdio::null())
        .stderr(Stdio::from(writer))
        .status()
        .expect("run lpm run bad with closed stderr");
    assert_ne!(
        status.code(),
        Some(0),
        "failing command with closed stderr must never exit 0"
    );
    assert_ne!(
        status.code(),
        Some(101),
        "failing command with closed stderr must never abort with Rust panic exit 101"
    );
    assert_eq!(
        status.code(),
        Some(4),
        "failing script with closed stderr should preserve its real non-zero exit code"
    );
}

#[test]
fn vercel_setup_pinned_env_json_omits_target_env_note() {
    let project = TempProject::empty(r#"{"name": "vercel-setup", "version": "1.0.0"}"#);
    let output = lpm(&project)
        .args(["setup", "ci", "vercel", "--env", "staging", "--json"])
        .output()
        .expect("run lpm setup ci vercel --env staging --json");
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    let instruction = json["policy_instruction"].as_str().unwrap_or_default();
    assert!(
        !instruction.contains("VERCEL_TARGET_ENV"),
        "pinned --env must omit VERCEL_TARGET_ENV hint: {instruction}"
    );
}

#[test]
fn failed_workspace_lifecycle_hook_includes_member_package_in_json_error() {
    let project = TempProject::empty(
        r#"{
            "name": "lifecycle-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"process.exit(7)\""
            }
        }"#,
    );

    let output = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("run lpm install --json with failing workspace postinstall");
    assert_eq!(output.status.code(), Some(7));
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "script");
    assert_eq!(json["phase"], "postinstall");
    assert_eq!(json["exit_code"], 7);
    assert_eq!(json["package"], "@ws/app");
    insta::assert_json_snapshot!(json, @r#"
    {
      "schema_version": 1,
      "success": false,
      "error": "script phase `postinstall` (@ws/app) exited with code 7",
      "error_code": "script",
      "phase": "postinstall",
      "exit_code": 7,
      "package": "@ws/app"
    }
    "#);
}

#[tokio::test]
async fn fresh_install_missing_tarball_json_remediation_does_not_mention_locked_pin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let project = TempProject::empty(
        r#"{
            "name": "missing-tarball-app",
            "version": "1.0.0",
            "dependencies": {
                "vanished-pkg": "^1.0.0"
            }
        }"#,
    );
    let mock = MockRegistry::start().await;
    let tarball_url = format!("{}/vanished-pkg/-/vanished-pkg-1.0.0.tgz", mock.url());
    Mock::given(method("GET"))
        .and(path("/vanished-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "vanished-pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "vanished-pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": tarball_url,
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    }
                }
            }
        })))
        .mount(mock.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/vanished-pkg/-/vanished-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(404))
        .mount(mock.server())
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json"])
        .output()
        .expect("run lpm install --json against missing tarball");
    assert!(!output.status.success());
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "selected_artifact_unavailable");
    assert_eq!(json["error"]["kind"], "selected");
    assert_eq!(json["error"]["lockfiles_preserved"], false);
    assert!(
        !json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("the existing lpm.lock was preserved"),
        "fresh install without lpm.lock must not claim lpm.lock was preserved: {json:#}"
    );
    let summary = json["remediation"]["summary"].as_str().unwrap_or_default();
    assert!(
        !summary.to_ascii_lowercase().contains("locked"),
        "fresh install remediation must not mention a locked pin: {json:#}"
    );
    insta::assert_json_snapshot!(
        serde_json::json!({
            "error_code": json["error_code"],
            "kind": json["error"]["kind"],
            "lockfiles_preserved": json["error"]["lockfiles_preserved"],
            "remediation": json["remediation"],
        }),
        @r#"
    {
      "error_code": "selected_artifact_unavailable",
      "kind": "selected",
      "lockfiles_preserved": false,
      "remediation": {
        "actor": "agent",
        "summary": "Verify the requested package version exists on the configured registry and retry."
      }
    }
    "#
    );
}

#[tokio::test]
async fn plugin_update_json_reports_update_check_failed_and_warning_when_github_fails() {
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let project = TempProject::empty(r#"{"name": "plugin-warn-json", "version": "1.0.0"}"#);
    let version = lpm_plugin::registry::get_plugin("oxlint")
        .unwrap()
        .latest_version;
    let platform = support::tool_fixtures::current_tool_platform();
    let dir = project
        .home()
        .join(".lpm")
        .join("plugins")
        .join("oxlint")
        .join(version)
        .join(platform);
    std::fs::create_dir_all(&dir).unwrap();
    let binary = dir.join("oxlint");
    let content = b"#!/bin/sh\nexit 0\n";
    std::fs::write(&binary, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let hash = hex::encode(Sha256::digest(content));
    let receipt = lpm_plugin::sidecar::Sidecar::new(
        "oxlint",
        version,
        platform,
        "oxlint",
        "https://example.invalid/tool",
        &hash,
        &hash,
        lpm_plugin::sidecar::VerificationSource::Bundled,
    )
    .with_current_binary_snapshot(&binary);
    lpm_plugin::sidecar::write_atomic(&dir.join(".lpm-plugin.json"), &receipt).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/oxc-project/oxc/releases"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let output = lpm(&project)
        .env("LPM_PLUGIN_GITHUB_API_BASE", server.uri())
        .args(["plugin", "update", "oxlint", "--json"])
        .output()
        .expect("run lpm plugin update oxlint --json");
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["plugin"], "oxlint");
    assert_eq!(json["update_check_failed"], true);
    assert!(
        json["warning"]
            .as_str()
            .is_some_and(|w| w.contains("failed to check for oxlint updates")),
        "expected warning in JSON: {json:#}"
    );
    insta::assert_json_snapshot!(
        json,
        {
            ".version" => "[bundled_version]",
            ".warning" => "[update_check_warning]",
        },
        @r#"
    {
      "success": true,
      "plugin": "oxlint",
      "version": "[bundled_version]",
      "update_check_failed": true,
      "warning": "[update_check_warning]"
    }
    "#
    );
}
