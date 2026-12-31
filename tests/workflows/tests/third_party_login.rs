#[allow(unused_imports)]
use crate::support;

use support::assertions::parse_json_output;
use support::{TempProject, lpm};

#[test]
fn login_npm_with_explicit_token_uses_slim_success() {
    let project = TempProject::empty(r#"{"name":"login-npm-token","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["login", "--npm", "--token", "npm-fallback-token"])
        .output()
        .expect("failed to run lpm login --npm --token");

    assert!(
        output.status.success(),
        "explicit npm token login should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Token stored for npmjs.org"),
        "token login must use a slim success line, got:\n{stderr}",
    );
    assert!(
        stderr.contains("secure storage backend: encrypted file fallback"),
        "token login must report the secure storage backend, got:\n{stderr}",
    );
    assert!(
        stderr.contains("Encrypted file fallback is active"),
        "token login must warn when auth storage uses the encrypted file fallback, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "token login must not use cliclack gutter output, got:\n{stderr}",
    );
}

#[test]
fn login_registry_url_with_credentials_is_a_usage_error_that_does_not_repeat_them() {
    let project = TempProject::empty(r#"{"name":"login-custom","version":"1.0.0"}"#);

    for (registry, secret) in [
        (
            "https://deploy:url-secret-7d1c@registry.example.test/npm",
            "url-secret-7d1c",
        ),
        ("deploy:s3cret@registry.example.test/npm", "s3cret"),
        (
            "https:registry.example.test/?token=lpm-test-token",
            "lpm-test-token",
        ),
        (
            "//registry.example.test/:_authToken=npm_lpmtestsecret",
            "npm_lpmtestsecret",
        ),
    ] {
        for json in [false, true] {
            let mut command = lpm(&project);
            if json {
                command.arg("--json");
            }
            let output = command
                .args([
                    "login",
                    "--login-registry",
                    registry,
                    "--token",
                    "custom-token",
                ])
                .output()
                .expect("failed to run lpm login --login-registry");

            assert_eq!(output.status.code(), Some(2), "{registry}, json: {json}");
            for stream in [&output.stdout, &output.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains(secret), "{registry}, json: {json}: {text}");
            }
            if json {
                let envelope = parse_json_output(&output.stdout);
                assert_eq!(envelope["error_code"], "usage", "{envelope}");
                assert_eq!(envelope["argument"], "--login-registry <URL>", "{envelope}");
            }
        }
    }
}

#[test]
fn a_login_registry_value_that_starts_with_a_dash_is_refused_without_repeating_it() {
    let project = TempProject::empty(r#"{"name":"login-custom","version":"1.0.0"}"#);

    for value in ["--npm_lpmdashsecret0123", "-deploy-s3cret-token"] {
        let secret = value.trim_start_matches('-');
        for json in [false, true] {
            let mut command = lpm(&project);
            if json {
                command.arg("--json");
            }
            let output = command
                .args([
                    "login",
                    "--login-registry",
                    value,
                    "--token",
                    "custom-token",
                ])
                .output()
                .expect("failed to run lpm login --login-registry");

            assert_eq!(output.status.code(), Some(2), "{value}, json: {json}");
            for stream in [&output.stdout, &output.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains(secret), "{value}, json: {json}: {text}");
            }
            if json {
                let envelope = parse_json_output(&output.stdout);
                assert_eq!(envelope["argument"], "--login-registry <URL>", "{envelope}");
            }
        }
    }
}

#[test]
fn login_with_an_empty_token_is_a_usage_error() {
    let project = TempProject::empty(r#"{"name":"login-empty","version":"1.0.0"}"#);

    for target in ["--npm", "--socket", "--vercel"] {
        let output = lpm(&project)
            .args(["--json", "login", target, "--token", ""])
            .output()
            .expect("failed to run lpm login --token ''");

        assert_eq!(output.status.code(), Some(2), "{target}");
        let envelope = parse_json_output(&output.stdout);
        assert_eq!(envelope["error_code"], "usage", "{target}: {envelope}");
        assert_eq!(envelope["kind"], "invalid_value", "{target}: {envelope}");
    }
}

#[test]
fn login_socket_without_a_token_under_json_is_a_usage_error() {
    let project = TempProject::empty(r#"{"name":"login-socket","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "login", "--socket"])
        .output()
        .expect("failed to run lpm --json login --socket");

    assert_eq!(output.status.code(), Some(2));
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "missing_required_argument", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("--token")),
        "{envelope}"
    );
}

#[tokio::test]
async fn login_socket_with_a_token_socket_rejects_is_a_skills_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let project = TempProject::empty(r#"{"name":"login-socket","version":"1.0.0"}"#);
    let socket = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v0/organizations"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&socket)
        .await;

    let output = lpm(&project)
        .args(["--json", "login", "--socket", "--token", "socket-rejected"])
        .env("LPM_SOCKET_API_URL", format!("{}/v0", socket.uri()))
        .output()
        .expect("failed to run lpm --json login --socket --token");

    assert_eq!(output.status.code(), Some(1));
    let envelope = parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "skills", "{envelope}");
    assert_eq!(
        envelope["error"],
        "skills error: Socket.dev refused the token: Socket.dev rejected the API token",
        "{envelope}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("socket-rejected"),
        "{envelope}"
    );
}

#[test]
fn login_npm_with_explicit_token_json_reports_file_backed_storage_backend() {
    let project = TempProject::empty(r#"{"name":"login-npm-token","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["login", "--npm", "--token", "npm-fallback-token", "--json"])
        .output()
        .expect("failed to run lpm login --npm --token --json");

    assert!(
        output.status.success(),
        "explicit npm token login json should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], serde_json::json!(true));
    assert_eq!(
        json["storage_backend"],
        serde_json::json!("encrypted_file_fallback")
    );
    assert_eq!(json["storage_degraded"], serde_json::json!(true));
}

#[test]
fn login_rejects_blank_and_control_character_tokens() {
    let project = TempProject::empty(r#"{"name":"login-bad-tokens","version":"1.0.0"}"#);

    let targets: &[&[&str]] = &[
        &["--npm"],
        &["--github"],
        &["--gitlab"],
        &["--login-registry", "https://registry.example.test/npm"],
    ];

    for bad_token in ["   ", "\t\n ", "tok_a\r\nX-Injected: yes", "tok with space"] {
        for target in targets {
            let output = lpm(&project)
                .args(["--json", "login"])
                .args(*target)
                .args(["--token", bad_token])
                .output()
                .expect("failed to run lpm login with invalid token");

            assert_eq!(
                output.status.code(),
                Some(2),
                "target={target:?} token={bad_token:?}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            let envelope = parse_json_output(&output.stdout);
            assert_eq!(envelope["error_code"], "usage", "{envelope:#}");
        }
    }
}
