//! Workflow tests for install-time policy extensions.

#[allow(unused_imports)]
use crate::support;

use support::assertions;
use support::mock_registry::{MockRegistry, compute_integrity, make_tarball};
use support::{TempProject, lpm, lpm_with_registry};

const POLICY_PACKAGE: &str = "policy-pkg";
const POLICY_VERSION: &str = "1.0.0";

#[tokio::test]
async fn install_policy_extension_enforce_blocks_package_candidate_before_download_or_linking() {
    let mock = MockRegistry::start().await;
    mount_policy_package(&mock).await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-enforce",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
    ));
    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "block",
            "--name",
            POLICY_PACKAGE,
            "--version",
            POLICY_VERSION,
            "--code",
            "deny-list",
            "--reason",
            "matched local fixture feed",
        ]),
        "enforce",
        None,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run install with policy extension");

    assert!(
        !output.status.success(),
        "policy extension enforce mode must block install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("policy extension `fixture` blocked 1 package decision"),
        "human output must name the blocking extension; got:\n{combined}"
    );
    assert!(
        combined.contains("blocked by LPM policy extensions"),
        "error must explain the policy extension block; got:\n{combined}"
    );
    assert!(
        !project.file_exists("node_modules/policy-pkg/package.json"),
        "blocked package must not be linked"
    );
    assert!(
        mock.server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| !request.url.path().ends_with(".tgz")),
        "blocked package must not be downloaded"
    );
}

#[tokio::test]
async fn install_policy_extension_rejects_remote_tarball_url_dependency_before_download() {
    let mock = MockRegistry::start().await;
    mount_policy_package(&mock).await;
    let tarball_url = mock.tarball_url(POLICY_PACKAGE, POLICY_VERSION);
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-tarball-url",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{tarball_url}" }}
}}"#
    ));
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run install with policy extension");

    assert!(
        !output.status.success(),
        "policy extension install must reject tarball URL deps before download\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("do not support remote tarball URL dependency `policy-pkg`"),
        "error must explain the policy extension tarball URL limitation; got:\n{combined}"
    );
    assert_eq!(
        mock.tarball_request_count(POLICY_PACKAGE, POLICY_VERSION)
            .await,
        0,
        "remote tarball bytes must not be requested before policy extension evaluation"
    );
}

#[test]
fn json_install_policy_extension_tarball_url_refusal_leaves_out_the_url_credentials() {
    let project = TempProject::empty(
        r#"{
  "name": "policy-extension-tarball-secret",
  "version": "1.0.0",
  "dependencies": {
    "policy-pkg": "https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token"
  }
}"#,
    );
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["--json", "install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run install with policy extension");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "install_policy", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("https://example.invalid"),
        "{envelope}"
    );
    for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

const CREDENTIAL_LOG_LINE: &str = "feed https://lpm-test-user:lpm-test-secret@example.invalid/feed?token=lpm-test-token unavailable";

/// The bytes of an extension's stderr that an install reads before it
/// stops, the CLI's `MAX_POLICY_EXTENSION_STDERR_BYTES`. The straddling
/// fixture's report ends in `...` only while the capture cuts it there, so
/// a different limit fails the fixture instead of silently not straddling.
const POLICY_EXTENSION_STDERR_CAPTURE_BYTES: usize = 16 * 1024;

/// Arguments that make the fixture extension fail with stderr carrying URL
/// secrets, each with the text the reported failure keeps from it.
fn credential_stderr_fixtures() -> Vec<(Vec<String>, &'static str)> {
    let failing = |stderr: String| {
        vec![
            "--stderr".to_owned(),
            stderr,
            "--exit".to_owned(),
            "3".to_owned(),
        ]
    };
    // Escape sequences take no room once removed, so the URL the capture
    // limit cuts before its `@` would be the first thing the preview shows.
    let mut straddling = String::from("feed unavailable\n");
    let cut_url = "https://lpm-test-user:lpm-test";
    let padding = POLICY_EXTENSION_STDERR_CAPTURE_BYTES - cut_url.len() - straddling.len();
    straddling.push_str(&"\u{1b}[0m".repeat(padding / 4));
    straddling.push_str(&" ".repeat(padding % 4));
    straddling.push_str(
        "https://lpm-test-user:lpm-test-secret@example.invalid/feed?token=lpm-test-token",
    );
    let mut unterminated = failing("feed unavailable".to_owned());
    unterminated.extend([
        "--stderr-tail".to_owned(),
        "feed https://lpm-test-user:lpm-test-secret".to_owned(),
    ]);
    vec![
        (
            failing(CREDENTIAL_LOG_LINE.to_owned()),
            "feed https://example.invalid/feed unavailable",
        ),
        (
            failing(
                "feed https://example.invalid/feed?note=it's&sig=lpm-test-token unavailable"
                    .to_owned(),
            ),
            "feed https://example.invalid/feed unavailable",
        ),
        (
            failing(
                "feed https://lpm-test-user:lpm-test-secret@example.invalid/feed\nretrying later"
                    .to_owned(),
            ),
            "feed https://example.invalid/feed retrying later",
        ),
        (
            failing(
                "feed https://example.invalid/feed\u{7}?token=lpm-test-token unavailable"
                    .to_owned(),
            ),
            "feed https://example.invalid/feed unavailable",
        ),
        (
            failing(
                "feed https://lpm-test-user:lpm-test-secret@example.invalid/feed\u{8}?token=lpm-test-token unavailable"
                    .to_owned(),
            ),
            "feed https://example.invalid/feed unavailable",
        ),
        (unterminated, "feed unavailable fixture forced exit 3..."),
        (failing(straddling), "feed unavailable..."),
    ]
}

fn assert_no_child_stderr_credentials(output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
        assert!(!stdout.contains(secret), "{secret} in stdout:\n{stdout}");
        assert!(!stderr.contains(secret), "{secret} in stderr:\n{stderr}");
    }
}

#[tokio::test]
async fn json_install_policy_extension_failing_closed_leaves_child_stderr_credentials_out() {
    for (fixture_args, kept) in credential_stderr_fixtures() {
        let fixture_args: Vec<&str> = fixture_args.iter().map(String::as_str).collect();
        let mock = MockRegistry::start().await;
        mount_policy_package(&mock).await;
        let project = TempProject::empty(&format!(
            r#"{{
  "name": "policy-extension-stderr-block",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
        ));
        write_policy_extension_config(
            &project,
            &policy_extension_command(&fixture_args),
            "enforce",
            Some("block"),
        );

        let output = lpm_with_registry(&project, &mock.url())
            .args(["--json", "install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("failed to run install with a failing policy extension");

        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope = assertions::parse_json_output(&output.stdout);
        assert_eq!(envelope["error_code"], "install_policy", "{envelope}");
        let error = envelope["error"].as_str().unwrap();
        assert!(error.contains("failed closed"), "{envelope}");
        assert!(error.contains(kept), "{kept}: {envelope}");
        assert_no_child_stderr_credentials(&output);
    }
}

#[tokio::test]
async fn install_policy_extension_warning_and_json_stats_leave_child_stderr_credentials_out() {
    for (fixture_args, kept) in credential_stderr_fixtures() {
        let fixture_args: Vec<&str> = fixture_args.iter().map(String::as_str).collect();
        for json in [false, true] {
            let mock = MockRegistry::start().await;
            mount_policy_package(&mock).await;
            let project = TempProject::empty(&format!(
                r#"{{
  "name": "policy-extension-stderr-warn",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
            ));
            write_policy_extension_config(
                &project,
                &policy_extension_command(&fixture_args),
                "enforce",
                Some("warn"),
            );

            let mut command = lpm_with_registry(&project, &mock.url());
            command.args(["install", "--no-security-summary", "--no-skills"]);
            if json {
                command.args(["--json", "--timing"]);
            }
            let output = command
                .output()
                .expect("failed to run install with a failing policy extension");

            assert!(
                output.status.success(),
                "on-error = warn must let the install continue (json={json}):\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let reported = if json {
                let envelope = assertions::parse_json_output(&output.stdout);
                envelope["timing"]["policy_extensions"]["extensions"][0]["error"]
                    .as_str()
                    .unwrap_or_else(|| panic!("the extension's failure is reported: {envelope}"))
                    .to_owned()
            } else {
                String::from_utf8_lossy(&output.stderr).into_owned()
            };
            assert!(reported.contains(kept), "json={json}, {kept}: {reported}");
            assert_no_child_stderr_credentials(&output);
        }
    }
}

#[tokio::test]
async fn install_policy_extension_blocks_up_to_date_install_from_lockfile_candidates() {
    let mock = MockRegistry::start().await;
    mount_policy_package(&mock).await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-up-to-date",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
    ));

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "block",
            "--name",
            POLICY_PACKAGE,
            "--version",
            POLICY_VERSION,
            "--code",
            "deny-list",
            "--reason",
            "matched after warm install",
        ]),
        "enforce",
        None,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run warm install with policy extension");

    assert!(
        !output.status.success(),
        "up-to-date install must still run enforcing policy extensions\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by LPM policy extensions"),
        "warm policy block error must explain the policy extension block; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_policy_extension_blocks_bare_up_to_date_fast_lane() {
    let mock = MockRegistry::start().await;
    mount_policy_package(&mock).await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-bare-fast-lane",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
    ));

    lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "block",
            "--name",
            POLICY_PACKAGE,
            "--version",
            POLICY_VERSION,
            "--code",
            "deny-list",
            "--reason",
            "matched before pre-clap fast lane exit",
        ]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .arg("install")
        .output()
        .expect("failed to run bare warm install with policy extension");

    assert!(
        !output.status.success(),
        "bare up-to-date install must not bypass enforcing policy extensions\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("blocked by LPM policy extensions"),
        "bare warm policy block error must explain the policy extension block; got:\n{combined}"
    );
}

#[tokio::test]
async fn install_policy_extension_runs_once_when_stale_v2_analysis_cache_falls_back() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball(POLICY_PACKAGE, POLICY_VERSION);
    mock.with_package(POLICY_PACKAGE, POLICY_VERSION, &tarball)
        .await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-stale-analysis",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
    ));
    let invocation_count = project.path().join("policy-extension-count");
    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "allow",
            "--count",
            invocation_count.to_str().expect("utf-8 temp path"),
        ]),
        "enforce",
        None,
    );

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .assert()
        .success();

    let store = lpm_store::v2::Store::at(project.home().join(".lpm/store/v2"));
    let object_dir = store
        .paths()
        .object_dir(&compute_integrity(&tarball))
        .unwrap();
    let cache_path = object_dir.join(".lpm-security.json");
    let mut cache: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
    cache["version"] = serde_json::json!(lpm_security::behavioral::SCHEMA_VERSION - 1);
    std::fs::write(&cache_path, serde_json::to_vec_pretty(&cache).unwrap()).unwrap();
    std::fs::write(&invocation_count, b"0").unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_STORE_VERSION", "v2")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run warm install with stale analysis cache");

    assert!(
        output.status.success(),
        "stale-cache fallback install must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&invocation_count).unwrap(),
        "1",
        "one install must invoke each policy extension exactly once"
    );
}

#[tokio::test]
async fn install_policy_extension_report_mode_continues_and_reports_json_stats() {
    let mock = MockRegistry::start().await;
    mount_policy_package(&mock).await;
    let project = TempProject::empty(&format!(
        r#"{{
  "name": "policy-extension-report",
  "version": "1.0.0",
  "dependencies": {{ "{POLICY_PACKAGE}": "{POLICY_VERSION}" }}
}}"#
    ));
    let request_log = project.path().join("policy-extension-request.json");
    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "block",
            "--name",
            POLICY_PACKAGE,
            "--version",
            POLICY_VERSION,
            "--code",
            "report-only",
            "--reason",
            "reported by local fixture feed",
            "--log",
            request_log.to_str().expect("utf-8 temp path"),
        ]),
        "report",
        None,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run install with policy extension");

    assert!(
        output.status.success(),
        "report-mode policy extension must not block install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assertions::assert_in_node_modules(project.path(), POLICY_PACKAGE);

    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["timing"]["policy_extensions"]["enabled"], true);
    assert_eq!(
        envelope["timing"]["policy_extensions"]["configured_count"],
        1
    );
    assert_eq!(envelope["timing"]["policy_extensions"]["ran_count"], 1);
    assert_eq!(
        envelope["timing"]["policy_extensions"]["candidate_count"],
        1
    );
    assert_eq!(envelope["timing"]["policy_extensions"]["block_count"], 1);
    assert_eq!(
        envelope["timing"]["policy_extensions"]["extensions"][0]["mode"],
        "report"
    );
    assert_eq!(envelope["security"]["policy_extensions"]["enabled"], true);
    assert_eq!(
        envelope["security"]["policy_extensions"]["configured_count"],
        1
    );
    assert_eq!(envelope["security"]["policy_extensions"]["ran_count"], 1);

    let request: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&request_log).expect("read policy extension request log"),
    )
    .expect("request must be valid JSON");
    assert_eq!(request["schema_version"], 1);
    assert_eq!(request["event"], "package.candidate");
    assert_eq!(request["packages"][0]["name"], POLICY_PACKAGE);
    assert_eq!(request["packages"][0]["version"], POLICY_VERSION);
}

#[test]
fn install_no_dependencies_json_reports_policy_extension_stats() {
    let project =
        TempProject::empty(r#"{"name":"policy-extension-empty-install","version":"1.0.0"}"#);
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["install", "--json", "--timing"])
        .output()
        .expect("failed to run empty install with policy extension");

    assert!(
        output.status.success(),
        "empty install must succeed while reporting policy extension counters\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["no_dependencies"], true);
    assert_eq!(envelope["timing"]["policy_extensions"]["enabled"], true);
    assert_eq!(
        envelope["timing"]["policy_extensions"]["configured_count"],
        1
    );
    assert_eq!(envelope["timing"]["policy_extensions"]["ran_count"], 0);
    assert_eq!(
        envelope["timing"]["policy_extensions"]["candidate_count"],
        0
    );
    assert_eq!(envelope["security"]["policy_extensions"]["enabled"], true);
    assert_eq!(
        envelope["security"]["policy_extensions"]["configured_count"],
        1
    );
    assert_eq!(envelope["security"]["policy_extensions"]["ran_count"], 0);
}

#[test]
fn policy_list_json_reports_configured_extension() {
    let project = TempProject::empty(r#"{"name":"policy-list","version":"1.0.0"}"#);
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        Some("block"),
    );

    let output = lpm(&project)
        .args(["policy", "list", "--json"])
        .output()
        .expect("failed to run lpm policy list");

    assert!(
        output.status.success(),
        "policy list must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["enabled_count"], 1);
    assert_eq!(json["extensions"][0]["name"], "fixture");
    assert_eq!(json["extensions"][0]["mode"], "enforce");
    assert_eq!(json["extensions"][0]["on_error"], "block");
    assert_eq!(json["extensions"][0]["events"][0], "package.candidate");
    insta::assert_json_snapshot!(
        "policy_list_json_reports_configured_extension",
        normalize_policy_list_json(json)
    );
}

#[test]
fn policy_status_json_reports_configured_extension() {
    let project = TempProject::empty(r#"{"name":"policy-status","version":"1.0.0"}"#);
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["policy", "status", "--json"])
        .output()
        .expect("failed to run lpm policy status");

    assert!(
        output.status.success(),
        "policy status must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["enabled"], true);
    assert_eq!(json["enabled_count"], 1);
    assert_eq!(json["enforce_count"], 1);
    assert_eq!(json["report_count"], 0);
    assert_eq!(json["no_failures"], true);
    insta::assert_json_snapshot!("policy_status_json_reports_configured_extension", json);
}

#[test]
fn policy_doctor_json_fails_when_extension_command_is_unavailable() {
    let project = TempProject::empty(r#"{"name":"policy-doctor","version":"1.0.0"}"#);
    write_policy_extension_config(
        &project,
        &[project
            .home()
            .join(".lpm")
            .join("missing-policy-extension")
            .display()
            .to_string()],
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["policy", "doctor", "--json"])
        .output()
        .expect("failed to run lpm policy doctor");

    assert!(
        !output.status.success(),
        "policy doctor must fail when configured command is unavailable\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["no_failures"], false);
    let diagnostics = json["diagnostics"]
        .as_array()
        .expect("diagnostics must be an array");
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic["code"] == "policy_extension_command_unavailable"
                && diagnostic["severity"] == "fail"
                && diagnostic["extension"] == "fixture"
        }),
        "policy doctor must emit command-unavailable diagnostic, got: {json}"
    );
    insta::assert_json_snapshot!(
        "policy_doctor_json_reports_unavailable_extension",
        normalize_policy_doctor_json(json)
    );
}

#[test]
fn policy_test_sends_package_candidate_to_named_extension() {
    let project = TempProject::empty(r#"{"name":"policy-test","version":"1.0.0"}"#);
    let request_log = project.path().join("policy-test-request.json");
    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "warn",
            "--name",
            "react",
            "--version",
            "19.0.0",
            "--code",
            "fixture-warning",
            "--reason",
            "synthetic policy test",
            "--log",
            request_log.to_str().expect("utf-8 temp path"),
        ]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args([
            "policy",
            "test",
            "fixture",
            "--package",
            "react@v19.0",
            "--json",
        ])
        .output()
        .expect("failed to run lpm policy test");

    assert!(
        output.status.success(),
        "policy test must succeed for a valid extension response\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["extension"], "fixture");
    assert_eq!(json["package"]["name"], "react");
    assert_eq!(json["package"]["version"], "19.0.0");
    assert_eq!(json["warn_count"], 1);
    assert_eq!(json["decisions"][0]["action"], "warn");
    insta::assert_json_snapshot!("policy_test_json_reports_warn_decision", json, {
        ".duration_ms" => "[DURATION]"
    });

    let request: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&request_log).expect("read policy test request log"),
    )
    .expect("request must be valid JSON");
    assert_eq!(request["event"], "package.candidate");
    assert_eq!(request["packages"][0]["name"], "react");
    assert_eq!(request["packages"][0]["version"], "19.0.0");
}

#[test]
fn policy_test_rejects_dist_tag_before_starting_extension() {
    let project = TempProject::empty(r#"{"name":"policy-test-invalid","version":"1.0.0"}"#);
    let request_log = project.path().join("policy-test-invalid-request.json");
    write_policy_extension_config(
        &project,
        &policy_extension_command(&[
            "--action",
            "allow",
            "--log",
            request_log.to_str().expect("utf-8 temp path"),
        ]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args([
            "policy",
            "test",
            "fixture",
            "--package",
            "react@latest",
            "--json",
        ])
        .output()
        .expect("failed to run lpm policy test");

    assert!(
        !output.status.success(),
        "policy test must reject a dist-tag\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "invalid_version");
    assert!(
        !request_log.exists(),
        "invalid versions must be rejected before the extension starts"
    );
    insta::assert_json_snapshot!("policy_test_json_rejects_dist_tag", json);
}

#[test]
fn policy_list_lines_up_extensions_whose_names_differ_in_length() {
    let project = TempProject::empty(r#"{"name":"policy-list-columns","version":"1.0.0"}"#);
    let command = toml::Value::Array(
        policy_extension_command(&[])
            .into_iter()
            .map(toml::Value::String)
            .collect(),
    );
    let mut extensions = toml::map::Map::new();
    for (name, mode) in [
        ("feed", "report"),
        ("a-much-longer-extension-name", "enforce"),
    ] {
        let mut extension = toml::map::Map::new();
        extension.insert("command".to_string(), command.clone());
        extension.insert("mode".to_string(), toml::Value::String(mode.to_string()));
        extensions.insert(name.to_string(), toml::Value::Table(extension));
    }
    let mut policy = toml::map::Map::new();
    policy.insert("extensions".to_string(), toml::Value::Table(extensions));
    let mut root = toml::map::Map::new();
    root.insert("policy".to_string(), toml::Value::Table(policy));
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated lpm home");
    std::fs::write(
        lpm_dir.join("config.toml"),
        toml::to_string_pretty(&toml::Value::Table(root)).expect("serialize policy config"),
    )
    .expect("write policy extension config");

    let output = lpm(&project)
        .args(["--color=always", "policy", "list"])
        .output()
        .expect("run lpm policy list");
    assert!(output.status.success(), "{output:?}");

    let visible = support::terminal::visible_text(&String::from_utf8_lossy(&output.stdout));
    let mode_column = |name: &str| {
        support::terminal::column_after(support::terminal::line_with(&visible, name), name)
    };
    assert_eq!(
        mode_column("feed"),
        mode_column("a-much-longer-extension-name"),
        "modes must share a column, got:\n{visible}"
    );
}

#[test]
fn policy_list_redacts_credentials_without_changing_saved_arguments() {
    let project = TempProject::empty(r#"{"name":"policy-list-secrets","version":"1.0.0"}"#);
    let command = policy_extension_command(&[
        "--token",
        "fixture-token",
        "--api-key=fixture-api-key",
        "--endpoint",
        "https://fixture-user:fixture-password@example.com/feed?token=fixture-query-token",
    ]);
    write_policy_extension_config(&project, &command, "enforce", None);
    let config_path = project.home().join(".lpm/config.toml");
    let original = std::fs::read_to_string(&config_path).unwrap();
    for json in [false, true] {
        let mut cmd = lpm(&project);
        cmd.args(["policy", "list"]);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success());
        let rendered = String::from_utf8_lossy(&output.stdout);
        for secret in [
            "fixture-token",
            "fixture-api-key",
            "fixture-user",
            "fixture-password",
            "fixture-query-token",
        ] {
            assert!(!rendered.contains(secret), "policy list exposed {secret}");
        }
        assert!(rendered.contains("REDACTED"));
        if json {
            let result = assertions::parse_json_output(&output.stdout);
            assert_eq!(result["extensions"][0]["command"][1], "--token");
            assert_eq!(result["extensions"][0]["command"][2], "[REDACTED]");
        }
    }
    assert_eq!(std::fs::read_to_string(config_path).unwrap(), original);
}

#[test]
fn policy_list_redaction_does_not_change_executed_arguments() {
    let project = TempProject::empty(r#"{"name":"policy-execution","version":"1.0.0"}"#);
    let reason = "https://fixture-user:fixture-password@example.com/?token=fixture-token";
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--name", "react", "--version", "19.0.0", "--reason", reason]),
        "enforce",
        None,
    );
    let listed = lpm(&project)
        .args(["policy", "list", "--json"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("fixture-password"));
    let output = lpm(&project)
        .args([
            "policy",
            "test",
            "fixture",
            "--package",
            "react@19.0.0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let result = assertions::parse_json_output(&output.stdout);
    assert_eq!(result["decisions"][0]["reason"], reason);
}

#[test]
fn policy_test_rejects_malformed_names_before_starting_extension() {
    for name in [
        "../react",
        "@scope",
        "@scope/../react",
        "react\\child",
        "react\nchild",
        "CON",
    ] {
        let project = TempProject::empty(r#"{"name":"policy-invalid-name","version":"1.0.0"}"#);
        let request_log = project.path().join("request.json");
        write_policy_extension_config(
            &project,
            &policy_extension_command(&["--name", name, "--log", request_log.to_str().unwrap()]),
            "enforce",
            None,
        );
        let output = lpm(&project)
            .args([
                "policy",
                "test",
                "fixture",
                "--package",
                &format!("{name}@1.0.0"),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted malformed name {name:?}");
        let result = assertions::parse_json_output(&output.stdout);
        assert_eq!(result["error_code"], "invalid_package_name", "{result}");
        assert!(
            !request_log.exists(),
            "extension ran for invalid name {name:?}"
        );
    }
}

#[test]
fn policy_test_rejects_invalid_version_before_loading_configuration() {
    let project = TempProject::empty(r#"{"name":"policy-test-order","version":"1.0.0"}"#);
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated lpm home");
    std::fs::write(lpm_dir.join("config.toml"), "[invalid").expect("write invalid config");

    let output = lpm(&project)
        .args([
            "policy",
            "test",
            "fixture",
            "--package",
            "react@latest",
            "--json",
        ])
        .output()
        .expect("failed to run lpm policy test");

    assert!(
        !output.status.success(),
        "policy test must reject a dist-tag\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = assertions::parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "invalid_version");
}

#[test]
fn doctor_json_includes_policy_extension_summary_code() {
    let project = TempProject::empty(r#"{"name":"policy-doctor-main","version":"1.0.0"}"#);
    write_policy_extension_config(
        &project,
        &policy_extension_command(&["--action", "allow"]),
        "enforce",
        None,
    );

    let output = lpm(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("failed to run lpm doctor");

    let json = assertions::parse_json_output(&output.stdout);
    let checks = json["checks"].as_array().expect("checks must be an array");
    assert!(
        checks.iter().any(|check| {
            check["code"] == "policy_extensions_configured" && check["severity"] == "pass"
        }),
        "doctor must include policy extension summary check, got: {json}"
    );
}

async fn mount_policy_package(mock: &MockRegistry) {
    let tarball = make_tarball(POLICY_PACKAGE, POLICY_VERSION);
    mock.with_package(POLICY_PACKAGE, POLICY_VERSION, &tarball)
        .await;
}

fn policy_extension_command(args: &[&str]) -> Vec<String> {
    let mut command = Vec::with_capacity(args.len() + 1);
    command.push(
        assert_cmd::cargo::cargo_bin("workflows-policy-extension")
            .display()
            .to_string(),
    );
    command.extend(args.iter().map(|arg| (*arg).to_string()));
    command
}

fn write_policy_extension_config(
    project: &TempProject,
    command: &[String],
    mode: &str,
    on_error: Option<&str>,
) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated lpm home");

    let mut extension = toml::map::Map::new();
    extension.insert(
        "command".to_string(),
        toml::Value::Array(command.iter().cloned().map(toml::Value::String).collect()),
    );
    extension.insert("mode".to_string(), toml::Value::String(mode.to_string()));
    if let Some(on_error) = on_error {
        extension.insert(
            "on-error".to_string(),
            toml::Value::String(on_error.to_string()),
        );
    }

    let mut extensions = toml::map::Map::new();
    extensions.insert("fixture".to_string(), toml::Value::Table(extension));

    let mut policy = toml::map::Map::new();
    policy.insert("extensions".to_string(), toml::Value::Table(extensions));

    let mut root = toml::map::Map::new();
    root.insert("policy".to_string(), toml::Value::Table(policy));

    std::fs::write(
        lpm_dir.join("config.toml"),
        toml::to_string_pretty(&toml::Value::Table(root)).expect("serialize policy config"),
    )
    .expect("write isolated policy extension config");
}

fn normalize_policy_list_json(mut json: serde_json::Value) -> serde_json::Value {
    if let Some(extensions) = json["extensions"].as_array_mut() {
        for extension in extensions {
            extension["command"] = serde_json::json!(["[POLICY_EXTENSION_FIXTURE]"]);
        }
    }
    json
}

fn normalize_policy_doctor_json(mut json: serde_json::Value) -> serde_json::Value {
    if let Some(diagnostics) = json["diagnostics"].as_array_mut() {
        for diagnostic in diagnostics {
            if diagnostic["code"] == "policy_extension_command_unavailable" {
                diagnostic["detail"] = serde_json::Value::String(
                    "`fixture` command unavailable: [MISSING_POLICY_EXTENSION]".to_string(),
                );
            }
        }
    }
    json
}
