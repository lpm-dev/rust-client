//! Workflow tests for `lpm cache clean [subcat]` and `lpm cache path [subcat]`.
//!
//! These cover the subcategory dispatch (`metadata` / `tasks` / `dlx`) and
//! the all-subcategory blanket form, which also removes the npm MCP runtime an
//! older `lpm mcp serve` left behind. No registry, no network.

#[allow(unused_imports)]
use crate::support;

use support::auth_state::{SessionSeed, seed_sessions};
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn cache_root(project: &TempProject) -> std::path::PathBuf {
    project.home().join(".lpm").join("cache")
}

/// Seed a cache subcategory with one file so the size accounting and the
/// clean removal have something to act on.
fn seed_subcat(project: &TempProject, subcat: &str, filename: &str, bytes: &[u8]) {
    let dir = cache_root(project).join(subcat);
    std::fs::create_dir_all(&dir).expect("failed to create cache subcat");
    std::fs::write(dir.join(filename), bytes).expect("failed to seed cache file");
}

#[test]
fn cache_actions_reject_unrelated_operands_and_flags() {
    let project = TempProject::empty(r#"{"name":"cache-args","version":"1.0.0"}"#);

    for args in [
        &["cache", "clean", "--apply"][..],
        &["cache", "path", "--max-age", "1d"][..],
        &["cache", "status", "metadata"][..],
        &["cache", "prune", "metadata"][..],
    ] {
        let output = lpm(&project)
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("failed to run {args:?}: {error}"));

        assert!(
            !output.status.success(),
            "unrelated cache arguments must be rejected for {args:?}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[test]
fn cache_prune_apply_json_exits_nonzero_when_tombstone_sweep_fails() {
    let project = TempProject::empty(r#"{"name":"cache-prune","version":"1.0.0"}"#);
    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    std::fs::create_dir_all(root.global_root()).expect("create global root");
    std::fs::write(root.global_manifest(), b"@@@ not valid toml @@@")
        .expect("write corrupt global manifest");

    let output = lpm(&project)
        .args(["--json", "cache", "prune", "--apply"])
        .output()
        .expect("failed to run lpm cache prune --apply --json");

    assert!(
        !output.status.success(),
        "cache prune --apply must fail when tombstone sweep fails\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache prune --json must emit JSON: {e}\n---\n{stdout}"));
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert!(
        envelope["tombstone_sweep_error"].as_str().is_some(),
        "failed sweep must surface a machine-readable reason: {envelope}",
    );
}

#[tokio::test]
async fn cache_status_json_reports_local_usage_and_remote_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 2049,
            "limitBytes": 2048
        })))
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    seed_subcat(&project, "tasks", "entry.bin", b"cached-task");
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(
        output.status.success(),
        "cache status --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache status --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert!(envelope["local"]["bytes"].as_u64().unwrap_or(0) >= 11);
    assert_eq!(envelope["remote"]["enabled"], serde_json::json!(true));
    assert_eq!(envelope["remote"]["status"], serde_json::json!("enabled"));
    assert_eq!(envelope["remote"]["usage_bytes"], serde_json::json!(2049));
    assert_eq!(envelope["remote"]["limit_bytes"], serde_json::json!(2048));
    // A byte past the limit reads as past it, as the human line shows it.
    assert_eq!(envelope["remote"]["usage"], serde_json::json!("2.01 KiB"));
    assert_eq!(envelope["remote"]["limit"], serde_json::json!("2 KiB"));
}

#[tokio::test]
async fn cache_status_with_a_rejected_token_ends_on_the_warning_not_on_success() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{ "remoteCache": {{ "enabled": true, "url": "{}/v8" }} }}"#,
            server.uri()
        ),
    );
    let run = |json: bool| {
        let mut command = lpm(&project);
        command
            .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
            .env("LPM_REMOTE_CACHE_TOKEN", "revoked-token")
            .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key");
        if json {
            command.arg("--json");
        }
        command
            .args(["cache", "status"])
            .output()
            .expect("failed to run lpm cache status")
    };

    let human = run(false);
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(
        human.status.success(),
        "a remote problem is reported, not fatal:\n{printed}"
    );
    assert!(
        printed.contains("rejected LPM_REMOTE_CACHE_TOKEN"),
        "the warning must name the credential to fix:\n{printed}"
    );
    assert!(
        !printed.contains("Cache status loaded"),
        "a rejected token must not end on a success line:\n{printed}"
    );

    let json = run(true);
    assert!(json.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(envelope["success"], serde_json::json!(true));
    let error = envelope["remote"]["error"].as_str().unwrap();
    assert!(
        error.contains("HTTP 401") && error.contains("LPM_REMOTE_CACHE_TOKEN"),
        "{error}"
    );
}

#[tokio::test]
async fn cache_status_reads_an_unlimited_cache_s_usage_in_gib_against_no_limit() {
    let server = MockServer::start().await;
    let usage: u64 = 1253 * 1024 * 1024 * 1024 + 512 * 1024 * 1024;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": usage,
            "limitBytes": null
        })))
        .mount(&server)
        .await;
    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );
    let run = |json: bool| {
        let mut command = lpm(&project);
        command
            .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
            .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
            .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key");
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["cache", "status"])
            .output()
            .expect("failed to run lpm cache status");
        assert!(
            output.status.success(),
            "cache status failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    let envelope: serde_json::Value = serde_json::from_str(&run(true)).unwrap();
    let human = run(false);

    assert_eq!(
        envelope["remote"]["usage"],
        serde_json::json!("1,253.50 GiB")
    );
    assert_eq!(envelope["remote"]["limit"], serde_json::Value::Null);
    assert!(
        human.contains("1,253.50 GiB / Unlimited"),
        "an unlimited cache should read as its dashboard does, got:\n{human}"
    );
}

#[tokio::test]
async fn cache_status_rejects_an_oversized_remote_response() {
    let server = MockServer::start().await;
    let oversized = format!(r#"{{"status":"{}"}}"#, "x".repeat(2 * 1024 * 1024));
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(oversized.into_bytes()))
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(
        output.status.success(),
        "cache status must remain best-effort: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    let error = envelope["remote"]["error"]
        .as_str()
        .expect("oversized remote status must report an error");
    assert!(
        error.contains("exceeds") && error.contains("limit"),
        "oversized response must be rejected by the byte limit, got: {error}",
    );
}

#[tokio::test]
async fn cache_status_reports_a_request_limit_and_when_to_try_again() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "90")
                .set_body_json(serde_json::json!({
                    "error": "Remote cache limit reached: 3,000 requests a minute",
                    "retryAfter": 90,
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{ "remoteCache": {{ "enabled": true, "url": "{}/v8" }} }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(
        output.status.success(),
        "cache status must remain best-effort: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    assert_eq!(
        envelope["remote"]["error"],
        "Remote cache limit reached: 3,000 requests a minute; try again in 2 minutes"
    );
    server.verify().await;
}

#[test]
fn cache_status_fails_when_lpm_json_is_malformed() {
    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file("lpm.json", "{ not valid json");

    let output = lpm(&project)
        .args(["--json", "cache", "status"])
        .output()
        .expect("run cache status with malformed lpm.json");

    assert!(
        !output.status.success(),
        "malformed lpm.json must not be reported as a successful disabled cache\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let failure = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        failure.contains("lpm.json"),
        "the failure must identify lpm.json: {failure}",
    );
}

#[test]
fn cache_status_fails_when_the_task_cache_is_not_a_directory() {
    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    let tasks = cache_root(&project).join("tasks");
    std::fs::create_dir_all(tasks.parent().unwrap()).expect("create cache root");
    std::fs::write(&tasks, b"not a directory").expect("write malformed tasks leaf");

    let output = lpm(&project)
        .args(["--json", "cache", "status"])
        .output()
        .expect("run cache status with malformed task cache");

    assert!(
        !output.status.success(),
        "a malformed task cache must not be reported as zero bytes\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let failure = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        failure.contains("task cache"),
        "the failure must identify the task cache: {failure}",
    );
}

#[tokio::test]
async fn cache_status_refreshes_an_expired_same_origin_session_before_request() {
    let registry = MockRegistry::start().await;
    registry
        .with_refresh_expected(
            "expired-cache-refresh",
            "rotated-cache-access",
            "rotated-cache-refresh",
            "2099-01-01T00:00:00Z",
            1,
        )
        .await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer expired-cache-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(0)
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer rotated-cache-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 1024,
            "limitBytes": 2048
        })))
        .expect(1)
        .mount(registry.server())
        .await;

    let project = TempProject::empty(r#"{"name":"cache-refresh","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            registry.url(),
        ),
    );
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("expired-cache-access"),
            refresh_token: Some("expired-cache-refresh"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["--json", "cache", "status"])
        .output()
        .expect("run cache status with an expired stored session");
    assert!(
        output.status.success(),
        "cache status should stay best-effort:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    assert_eq!(envelope["remote"]["status"], "enabled");
    assert!(envelope["remote"]["error"].is_null());
}

#[tokio::test]
async fn cache_status_uses_cli_registry_for_the_default_remote_cache_origin() {
    let registry = MockRegistry::start().await;
    let registry_url = format!("{}/", registry.url());
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer cli-registry-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 1024,
            "limitBytes": 2048
        })))
        .expect(1)
        .mount(registry.server())
        .await;

    let project = TempProject::empty(r#"{"name":"cache-cli-registry","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": {
                "enabled": true
            }
        }"#,
    );
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry_url,
            access_token: Some("cli-registry-access"),
            refresh_token: Some("cli-registry-refresh"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .args(["--registry", &registry_url, "--json", "cache", "status"])
        .output()
        .expect("run cache status with a CLI-selected registry");
    assert!(
        output.status.success(),
        "cache status should stay best-effort:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    assert_eq!(envelope["remote"]["status"], "enabled");
    assert!(envelope["remote"]["error"].is_null());
}

#[tokio::test]
async fn cache_status_refreshes_and_retries_a_rejected_same_origin_session() {
    let registry = MockRegistry::start().await;
    registry
        .with_refresh_expected(
            "rejected-cache-refresh",
            "accepted-cache-access",
            "accepted-cache-refresh",
            "2099-01-01T00:00:00Z",
            1,
        )
        .await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer rejected-cache-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer accepted-cache-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 1024,
            "limitBytes": 2048
        })))
        .expect(1)
        .mount(registry.server())
        .await;

    let project = TempProject::empty(r#"{"name":"cache-retry","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            registry.url(),
        ),
    );
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("rejected-cache-access"),
            refresh_token: Some("rejected-cache-refresh"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .args(["--json", "cache", "status"])
        .output()
        .expect("run cache status with a rejected stored session");
    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    assert_eq!(envelope["remote"]["status"], "enabled");
    assert!(envelope["remote"]["error"].is_null());
}

#[tokio::test]
async fn cache_status_never_refreshes_a_rejected_cache_specific_token() {
    let registry = MockRegistry::start().await;
    registry
        .with_refresh_expected(
            "stored-refresh-must-not-run",
            "unused-access",
            "unused-refresh",
            "2099-01-01T00:00:00Z",
            0,
        )
        .await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .and(header("authorization", "Bearer cache-specific-token"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(registry.server())
        .await;

    let project = TempProject::empty(r#"{"name":"cache-static","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            registry.url(),
        ),
    );
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("stored-access-must-not-run"),
            refresh_token: Some("stored-refresh-must-not-run"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .env("LPM_REGISTRY_URL", registry.url())
        .env("LPM_REMOTE_CACHE_TOKEN", "cache-specific-token")
        .args(["--json", "cache", "status"])
        .output()
        .expect("run cache status with a cache-specific token");
    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache status must emit valid JSON");
    assert!(
        envelope["remote"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("HTTP 401"))
    );
}

#[tokio::test]
async fn cache_status_human_renders_tables_and_slim_completion() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 1024,
            "limitBytes": 2048
        })))
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    seed_subcat(&project, "tasks", "entry.bin", b"cached-task");
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["cache", "status"])
        .output()
        .expect("failed to run lpm cache status");

    assert!(
        output.status.success(),
        "cache status failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Local cache") && stdout.contains("Remote cache"),
        "cache status must render local and remote sections, got:\n{stdout}"
    );
    assert!(
        stdout.contains("1 KiB / 2 KiB  █████░░░░░"),
        "cache status must render remote usage with a quota bar, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Cache status loaded"),
        "cache status must report a slim completion line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│'),
        "cache status output must not use cliclack gutter output, got:\n{stderr}"
    );
}

#[tokio::test]
async fn cache_status_human_applies_slim_color_roles_when_forced() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v8/artifacts/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "enabled",
            "usageBytes": 1024,
            "limitBytes": 2048
        })))
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"cache-status","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["--color=always", "cache", "status"])
        .output()
        .expect("failed to run colored lpm cache status");

    assert!(
        output.status.success(),
        "colored cache status failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\x1b[33mLocal cache")
            && stdout.contains("\x1b[2menabled")
            && stdout.contains("\x1b[32mtrue")
            && stdout.contains("\x1b[32m")
            && stdout.contains('█'),
        "cache status should color section headers, labels, status values, and the usage bar, got:\n{stdout:?}",
    );
}

#[tokio::test]
async fn cache_status_does_not_send_registry_token_to_third_party_host() {
    // A checked-in lpm.json must not be able to redirect the ambient registry
    // token (LPM_TOKEN) to an arbitrary cache host. With no cache-specific
    // token and a non-lpm.dev URL, the client must refuse rather than leak.
    let server = MockServer::start().await;
    // Deliberately mount NO routes: any request that arrives is the leak.

    let project = TempProject::empty(r#"{"name":"cache-token-leak","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_TOKEN", "super-secret-registry-token")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(
        output.status.success(),
        "cache status is best-effort and must not hard-fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = server
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "registry token must never be sent to a non-lpm.dev cache host, got {} request(s)",
        requests.len(),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache status --json must be valid JSON: {e}\n---\n{stdout}"));
    let error = envelope["remote"]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("LPM_REMOTE_CACHE_TOKEN"),
        "third-party cache host without a cache token must report a token-required error, got: {error}",
    );
}

#[tokio::test]
async fn remote_cache_env_token_is_not_sent_to_a_project_config_host_without_env_url() {
    let server = MockServer::start().await;
    let project = TempProject::empty(r#"{"name":"cache-env-token-binding","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_TOKEN", "operator-secret-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(output.status.success());
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.is_empty(),
        "LPM_REMOTE_CACHE_TOKEN must not be sent to a project-configured host without LPM_REMOTE_CACHE_URL, got {} request(s)",
        requests.len(),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let error = envelope["remote"]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("LPM_REMOTE_CACHE_URL"),
        "expected error explaining LPM_REMOTE_CACHE_URL binding, got: {error}",
    );
}

#[tokio::test]
async fn cache_status_requires_signing_key_for_third_party_cache_host() {
    let server = MockServer::start().await;

    let project = TempProject::empty(r#"{"name":"cache-signing-required","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{
                "enabled": true,
                "url": "{}/v8"
            }}
        }}"#,
            server.uri(),
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-token")
        .args(["--json", "cache", "status"])
        .output()
        .expect("failed to run lpm cache status --json");

    assert!(
        output.status.success(),
        "cache status is best-effort and must not hard-fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let requests = server
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "third-party remote cache without a signing key must not be contacted, got {} request(s)",
        requests.len(),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache status --json must be valid JSON: {e}\n---\n{stdout}"));
    let error = envelope["remote"]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("LPM_REMOTE_CACHE_SIGNATURE_KEY"),
        "third-party cache host without a signing key must report a signing-key-required error, got: {error}",
    );
}

// ─── path subcommand ──────────────────────────────────────────────────

#[test]
fn cache_path_without_subcategory_prints_cache_root() {
    let project = TempProject::empty(r#"{"name":"cache-path","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["cache", "path"])
        .output()
        .expect("failed to run lpm cache path");

    assert!(
        output.status.success(),
        "lpm cache path failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = cache_root(&project).display().to_string();
    assert!(
        stdout.trim().ends_with(&expected) || stdout.trim() == expected,
        "lpm cache path must print the isolated cache root, got: {stdout}\nexpected suffix: {expected}",
    );
}

#[test]
fn cache_path_metadata_subcategory_prints_metadata_dir() {
    let project = TempProject::empty(r#"{"name":"cache-path","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["cache", "path", "metadata"])
        .output()
        .expect("failed to run lpm cache path metadata");

    assert!(output.status.success(), "lpm cache path metadata failed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = cache_root(&project).join("metadata").display().to_string();
    assert!(
        stdout.trim() == expected,
        "lpm cache path metadata must print the metadata subdir, got: {stdout}\nexpected: {expected}",
    );
}

#[test]
fn cache_path_and_clean_no_longer_take_the_retired_mcp_category() {
    let project = TempProject::empty(r#"{"name":"cache-path","version":"1.0.0"}"#);
    seed_subcat(&project, "mcp", "runtime.json", &[0xdd; 64]);

    for action in ["path", "clean"] {
        let output = lpm(&project)
            .args(["cache", action, "mcp"])
            .output()
            .expect("failed to run lpm cache with the mcp category");

        assert_eq!(output.status.code(), Some(2), "lpm cache {action} mcp");
    }
    assert!(
        cache_root(&project).join("mcp/runtime.json").exists(),
        "a refused category must not remove anything"
    );
}

#[test]
fn cache_path_unknown_subcategory_fails_with_helpful_message() {
    let project = TempProject::empty(r#"{"name":"cache-path","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["cache", "path", "not-a-real-subcat"])
        .output()
        .expect("failed to run lpm cache path bogus");

    assert!(
        !output.status.success(),
        "lpm cache path with unknown subcat must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid value")
            && stderr.contains("values metadata, tasks, dlx")
            && !stderr.contains(", mcp"),
        "stderr must list valid subcategories, got:\n{stderr}"
    );
}

#[test]
fn cache_path_json_envelope_shape_is_stable() {
    let project = TempProject::empty(r#"{"name":"cache-path","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "cache", "path", "tasks"])
        .output()
        .expect("failed to run lpm cache path tasks --json");

    assert!(output.status.success(), "lpm cache path --json failed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache path --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    let path = envelope["path"].as_str().expect("path must be a string");
    assert!(
        path.ends_with("tasks"),
        "path field must point at the tasks subdir, got: {path}"
    );

    insta::with_settings!({ filters => vec![
        (r#""path":\s*"[^"]+""#, r#""path": "[CACHE_TASKS_PATH]""#),
    ]}, {
        insta::assert_json_snapshot!("cache_path_tasks_json_envelope", envelope);
    });
}

// ─── clean subcommand ─────────────────────────────────────────────────

#[test]
fn cache_clean_blanket_removes_every_category_and_the_retired_mcp_runtime() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);

    seed_subcat(&project, "metadata", "pkg-meta.json", b"{\"a\":1}");
    seed_subcat(&project, "tasks", "task-cache.bin", &[0xff; 256]);
    seed_subcat(&project, "dlx", "tool.tgz", &[0xee; 1024]);
    seed_subcat(&project, "mcp", "runtime.json", &[0xdd; 512]);

    let output = lpm(&project)
        .args(["cache", "clean"])
        .output()
        .expect("failed to run lpm cache clean");

    assert!(
        output.status.success(),
        "lpm cache clean failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Cleared 4 cache directories"),
        "cache clean must report a slim summary, got:\n{stderr}"
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│'),
        "cache clean output must not use cliclack gutter output, got:\n{stderr}"
    );

    // Assert on the seed *file*, not the parent dir. Under heavy
    // parallel pressure on macOS, `Path::exists()` for a directory
    // can be racy — the seed file is the contract (it must be gone).
    for (subcat, file) in [
        ("metadata", "pkg-meta.json"),
        ("tasks", "task-cache.bin"),
        ("dlx", "tool.tgz"),
        ("mcp", "runtime.json"),
    ] {
        let file_path = cache_root(&project).join(subcat).join(file);
        assert!(
            !file_path.exists(),
            "cache clean must remove the {subcat} seed file at {}",
            file_path.display(),
        );
    }
}

#[test]
fn cache_clean_with_subcategory_only_removes_that_subcat() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);

    seed_subcat(&project, "metadata", "pkg-meta.json", b"{\"a\":1}");
    seed_subcat(&project, "tasks", "task-cache.bin", &[0xff; 256]);

    let output = lpm(&project)
        .args(["cache", "clean", "metadata"])
        .output()
        .expect("failed to run lpm cache clean metadata");

    assert!(output.status.success(), "lpm cache clean metadata failed");

    // File-level assertions for parallel-pressure resilience.
    assert!(
        !cache_root(&project)
            .join("metadata")
            .join("pkg-meta.json")
            .exists(),
        "metadata seed file must be removed"
    );
    assert!(
        cache_root(&project)
            .join("tasks")
            .join("task-cache.bin")
            .exists(),
        "tasks seed file must be preserved when only metadata was targeted"
    );
}

#[test]
#[cfg(unix)]
fn cache_clean_removes_a_dangling_category_link() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);
    let cache = cache_root(&project);
    std::fs::create_dir_all(&cache).expect("create cache root");
    let category = cache.join("metadata");
    std::os::unix::fs::symlink(project.home().join("missing-target"), &category)
        .expect("create dangling category link");

    let output = lpm(&project)
        .args(["cache", "clean", "metadata"])
        .output()
        .expect("run cache clean metadata");

    assert!(
        output.status.success(),
        "cleaning a dangling category link should succeed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        std::fs::symlink_metadata(&category).is_err(),
        "the dangling category link must be removed",
    );
}

#[test]
#[cfg(unix)]
fn cache_clean_rejects_a_linked_cache_root_without_touching_its_target() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);
    let victim = project.home().join("victim");
    let sentinel = victim.join("metadata").join("keep.txt");
    std::fs::create_dir_all(sentinel.parent().unwrap()).expect("create victim tree");
    std::fs::write(&sentinel, b"keep").expect("write victim sentinel");
    let cache = cache_root(&project);
    std::fs::create_dir_all(cache.parent().unwrap()).expect("create LPM home");
    std::os::unix::fs::symlink(&victim, &cache).expect("link cache root to victim");

    let output = lpm(&project)
        .args(["cache", "clean", "metadata"])
        .output()
        .expect("run cache clean metadata");

    assert!(
        !output.status.success(),
        "a linked cache root must fail closed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        std::fs::read(&sentinel).expect("victim sentinel must survive"),
        b"keep",
    );
}

#[test]
#[cfg(unix)]
fn cache_clean_unlinks_a_category_link_without_counting_or_deleting_its_target() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);
    let victim = project.home().join("victim-metadata");
    let sentinel = victim.join("keep.txt");
    std::fs::create_dir_all(&victim).expect("create victim directory");
    std::fs::write(&sentinel, vec![b'x'; 4096]).expect("write victim sentinel");
    let cache = cache_root(&project);
    std::fs::create_dir_all(&cache).expect("create cache root");
    let category = cache.join("metadata");
    std::os::unix::fs::symlink(&victim, &category).expect("link category to victim");

    let output = lpm(&project)
        .args(["--json", "cache", "clean", "metadata"])
        .output()
        .expect("run cache clean metadata");

    assert!(
        output.status.success(),
        "a final category link should be unlinked safely: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache clean must emit JSON");
    assert_eq!(
        envelope["total_bytes_freed"],
        serde_json::json!(0),
        "external target bytes must not be counted as cache bytes",
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), vec![b'x'; 4096]);
    assert!(std::fs::symlink_metadata(&category).is_err());
}

#[test]
fn cache_clean_removes_a_regular_file_in_place_of_a_category_directory() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);
    let category = cache_root(&project).join("tasks");
    std::fs::create_dir_all(category.parent().unwrap()).expect("create cache root");
    std::fs::write(&category, b"stale cache payload").expect("write category file");

    let output = lpm(&project)
        .args(["--json", "cache", "clean", "tasks"])
        .output()
        .expect("run cache clean tasks");

    assert!(
        output.status.success(),
        "cache clean should remove a malformed category leaf: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        std::fs::symlink_metadata(&category).is_err(),
        "the malformed category leaf must be removed",
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache clean must emit JSON");
    assert_eq!(envelope["total_bytes_freed"], serde_json::json!(19),);
}

#[test]
fn cache_clean_unknown_subcategory_fails_with_helpful_message() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["cache", "clean", "not-a-real-subcat"])
        .output()
        .expect("failed to run lpm cache clean bogus");

    assert!(
        !output.status.success(),
        "lpm cache clean with unknown subcat must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid value")
            && stderr.contains("values metadata, tasks, dlx")
            && !stderr.contains(", mcp"),
        "stderr must list valid subcategories, got:\n{stderr}"
    );
}

#[test]
fn cache_clean_json_envelope_reports_per_subcategory_freed_bytes() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);

    seed_subcat(&project, "metadata", "a.json", &[0xaa; 100]);
    seed_subcat(&project, "tasks", "b.bin", &[0xbb; 200]);
    seed_subcat(&project, "dlx", "c.tgz", &[0xcc; 300]);
    seed_subcat(&project, "mcp", "runtime.json", &[0xdd; 400]);

    let output = lpm(&project)
        .args(["--json", "cache", "clean"])
        .output()
        .expect("failed to run lpm cache clean --json");

    assert!(output.status.success(), "lpm cache clean --json failed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cache clean --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["skipped"], serde_json::json!([]));
    let cleaned = envelope["cleaned"]
        .as_array()
        .expect("cleaned must be an array");
    assert_eq!(
        cleaned.len(),
        4,
        "blanket cache clean must report metadata + tasks + dlx + the retired mcp runtime, got {} entries: {envelope}",
        cleaned.len(),
    );

    let categories: Vec<&str> = cleaned
        .iter()
        .filter_map(|c| c["category"].as_str())
        .collect();
    assert!(categories.contains(&"metadata"));
    assert!(categories.contains(&"tasks"));
    assert!(categories.contains(&"dlx"));
    assert!(categories.contains(&"mcp"));

    let total_bytes = envelope["total_bytes_freed"]
        .as_u64()
        .expect("total_bytes_freed must be a u64");
    assert!(
        total_bytes >= 1_000,
        "total_bytes_freed must include seeded payloads (>=1000), got {total_bytes}\nenvelope: {envelope}"
    );
}

#[test]
fn cache_clean_json_reports_a_retired_mcp_runtime_an_older_lpm_runs_as_skipped() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);
    seed_subcat(&project, "metadata", "a.json", &[0xaa; 100]);
    seed_subcat(&project, "mcp/runtime", "package.json", &[0xdd; 400]);
    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    let lock_path = root.retired_mcp_runtime_lock();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        lpm_common::with_shared_lock(lock_path, || {
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok::<_, lpm_common::LpmError>(())
        })
    });
    held_rx.recv().unwrap();

    let output = lpm(&project)
        .args(["--json", "cache", "clean"])
        .output()
        .expect("failed to run lpm cache clean --json with a busy MCP runtime");

    release_tx.send(()).unwrap();
    holder.join().unwrap().unwrap();

    assert!(
        output.status.success(),
        "blanket cache clean must continue around a busy MCP runtime: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cache clean output must be JSON");
    assert_eq!(
        envelope["skipped"],
        serde_json::json!([{
            "category": "mcp",
            "path": cache_root(&project).join("mcp").display().to_string(),
            "reason": "in use"
        }])
    );
    assert!(
        cache_root(&project)
            .join("mcp/runtime/package.json")
            .is_file(),
        "the in-use MCP runtime must remain intact"
    );
    assert!(
        !cache_root(&project).join("metadata").exists(),
        "other cache categories must still be cleaned"
    );
}

#[test]
fn cache_clean_on_empty_cache_succeeds_idempotently() {
    let project = TempProject::empty(r#"{"name":"cache-clean","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["cache", "clean"])
        .output()
        .expect("failed to run lpm cache clean on empty cache");

    assert!(
        output.status.success(),
        "lpm cache clean on empty cache must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Cache is already empty"),
        "empty cache clean must use a slim completion line, got:\n{stderr}"
    );
}

#[tokio::test]
async fn remote_cache_download_does_not_follow_redirects_to_internal_hosts() {
    let cache_server = MockServer::start().await;
    let hop_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(wiremock::matchers::path_regex(r"^/v8/artifacts/[0-9a-f]+$"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/hop1", hop_server.uri()))
                .insert_header(
                    "x-artifact-sha",
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                )
                .insert_header("x-artifact-tag", "sha256=dummy"),
        )
        .expect(1)
        .mount(&cache_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hop1"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
        )
        .expect(1)
        .mount(&hop_server)
        .await;

    let project = TempProject::empty(
        r#"{
  "name": "remote-cache-ssrf-guard",
  "version": "1.0.0",
  "scripts": {
    "build": "node -e \"require('fs').writeFileSync('out.txt', 'local-run')\""
  }
}"#,
    );
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
  "tasks": {{
    "build": {{
      "cache": true,
      "outputs": ["out.txt"]
    }}
  }},
  "remoteCache": {{
    "enabled": true,
    "readOnly": true,
    "signature": true,
    "url": "{}/v8"
  }}
}}"#,
            cache_server.uri()
        ),
    );

    let output = lpm(&project)
        .env("LPM_REMOTE_CACHE_URL", format!("{}/v8", cache_server.uri()))
        .env("LPM_REMOTE_CACHE_TOKEN", "remote-cache-token")
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signing-key")
        .args(["run", "build"])
        .output()
        .expect("failed to run lpm run build with remote cache");

    assert!(
        output.status.success(),
        "disallowed internal redirect must be treated as a miss and fall back to local task execution\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("out.txt"), "local-run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("disallowed internal address"),
        "expected internal redirect warning in stderr, got:\n{stderr}"
    );
    cache_server.verify().await;
    hop_server.verify().await;
}
