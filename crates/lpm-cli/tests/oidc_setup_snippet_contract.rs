//! **Tier placement: cli-binary.** Justification class: **intentionally
//! minimal binary-surface repros**. Cross-command contract pin: ensures the
//! `lpm setup ci gitlab` snippet's `LPM_OIDC_TOKEN` and `LPM_OIDC_READ_TOKEN`
//! env var names + `aud=https://lpm.dev` audience match what
//! `lpm setup ci npmrc --oidc` actually exchanges. Single focused assertion against a raw
//! wiremock request body. A workflow tier port would inflate this
//! tight contract pin into harness boilerplate that doesn't add
//! coverage.
//!
//! Locks the contract emitted by `lpm setup ci gitlab` against the resolver
//! that backs `lpm setup ci npmrc --oidc`.
//!
//! The CLI's GitLab snippet generator (`crates/lpm-cli/src/commands/setup.rs`)
//! tells users to mint a `LPM_OIDC_TOKEN` env var via the `id_tokens` block
//! with `aud: https://lpm.dev`. This test spawns the actual binary, sets
//! `LPM_OIDC_TOKEN`, and confirms `lpm setup ci npmrc --oidc` POSTs that JWT to the
//! origin's OIDC-exchange endpoint and writes the exchanged session token
//! into `.npmrc`. If anyone ever renames the env var, repurposes the
//! variable's audience, or short-circuits the resolver, this test fails
//! and the snippet docs cannot drift silently.

use std::fs;
use std::path::Path;
use std::process::Command;
use wiremock::matchers::{body_partial_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SNIPPET_JWT: &str = "snippet-jwt-with-aud-lpm-dev";
const SNIPPET_READ_JWT: &str = "snippet-read-jwt-with-aud-lpm-dev";
const EXCHANGED_TOKEN: &str = "EXCHANGED-LPM-SESSION-TOKEN";

/// `lpm-rs` in `cwd` with `home` as HOME, no credential and no CI signal.
fn lpm(cwd: &Path, home: &Path) -> Command {
    let lpm_home = home.join(".lpm");
    let mut command = Command::new(env!("CARGO_BIN_EXE_lpm-rs"));
    command
        .current_dir(cwd)
        .env("HOME", home)
        .env("LPM_HOME", &lpm_home)
        .env("NO_COLOR", "1")
        .env("LPM_NO_UPDATE_CHECK", "1")
        .env("LPM_DISABLE_TELEMETRY", "1")
        .env("LPM_FORCE_FILE_AUTH", "1")
        .env("LPM_TEST_FAST_SCRYPT", "1")
        .env("LPM_FORCE_FILE_VAULT", "1")
        .env("LPM_DISABLE_HOST_CLI_AUTH", "1")
        .env(
            "LPM_SECURITY_POLICY_PATH",
            lpm_home.join("security-policy.toml"),
        )
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env_remove("LPM_OIDC_TOKEN")
        .env_remove("LPM_OIDC_READ_TOKEN")
        .env_remove("LPM_INTERNAL_TEST_READ_TOKEN_LOOPBACK")
        .env_remove("LPM_GITLAB_OIDC_TOKEN")
        .env_remove("SIGSTORE_ID_TOKEN")
        .env_remove("LPM_TOKEN")
        .env_remove("RUST_LOG");
    command
}

/// A registry whose read exchange takes only `jwt`.
async fn registry_exchanging(jwt: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(query_param("scope", "read"))
        .and(body_partial_json(serde_json::json!({ "token": jwt })))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "token": EXCHANGED_TOKEN })),
        )
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn gitlab_snippet_lpm_oidc_token_drives_setup_oidc() {
    let server = registry_exchanging(SNIPPET_JWT).await;
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let home = cwd.join(".home");
    fs::create_dir_all(&home).unwrap();

    let output = lpm(cwd, &home)
        .args([
            "setup",
            "ci",
            "npmrc",
            "--oidc",
            "--registry",
            &server.uri(),
        ])
        .env("LPM_OIDC_TOKEN", SNIPPET_JWT)
        .output()
        .expect("failed to spawn lpm-rs");

    assert!(
        output.status.success(),
        "lpm setup ci npmrc --oidc must succeed when LPM_OIDC_TOKEN is set\n  exit: {:?}\n  stdout:\n{}\n  stderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let npmrc = fs::read_to_string(cwd.join(".npmrc")).expect(".npmrc must be written");
    assert!(
        npmrc.contains(EXCHANGED_TOKEN),
        ".npmrc must carry the exchanged session token (locks the wire format \
         emitted by `lpm setup ci gitlab`):\n{npmrc}"
    );
    assert!(
        !npmrc.contains(SNIPPET_JWT),
        ".npmrc must contain the *exchanged* token, never the raw JWT:\n{npmrc}"
    );

    // Belt-and-braces: the mock matched, which means the exchange endpoint
    // saw exactly the JWT we set — the bypass routed end-to-end without
    // touching the GitHub runtime fetch path.
    let received = server.received_requests().await.unwrap();
    assert_eq!(
        received.len(),
        1,
        "exactly one OIDC exchange request expected, got {}",
        received.len()
    );
}

#[tokio::test]
async fn gitlab_snippet_read_token_drives_setup_oidc_ahead_of_the_job_s_own_token() {
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    let home = cwd.join(".home");
    fs::create_dir_all(&home).unwrap();
    let snippet = lpm(cwd, &home)
        .args(["setup", "ci", "gitlab", "--json"])
        .output()
        .expect("failed to spawn lpm-rs");
    let snippet: serde_json::Value = serde_json::from_slice(&snippet.stdout).unwrap();
    let workflow = snippet["workflow"].as_str().unwrap();
    for variable in ["LPM_OIDC_TOKEN", "LPM_OIDC_READ_TOKEN"] {
        assert!(
            workflow.contains(&format!("    {variable}:\n      aud: https://lpm.dev")),
            "the snippet must declare {variable} with LPM's audience:\n{workflow}"
        );
    }
    let server = registry_exchanging(SNIPPET_READ_JWT).await;

    let output = lpm(cwd, &home)
        .args([
            "setup",
            "ci",
            "npmrc",
            "--oidc",
            "--registry",
            &server.uri(),
        ])
        .env("LPM_OIDC_TOKEN", SNIPPET_JWT)
        .env("LPM_OIDC_READ_TOKEN", SNIPPET_READ_JWT)
        .env("LPM_INTERNAL_TEST_READ_TOKEN_LOOPBACK", "1")
        .output()
        .expect("failed to spawn lpm-rs");

    assert!(
        output.status.success(),
        "lpm setup ci npmrc --oidc must exchange LPM_OIDC_READ_TOKEN\n  stdout:\n{}\n  stderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let npmrc = fs::read_to_string(cwd.join(".npmrc")).expect(".npmrc must be written");
    assert!(npmrc.contains(EXCHANGED_TOKEN), "{npmrc}");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}
