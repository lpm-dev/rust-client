//! Cli-binary coverage for where `lpm env push` and `lpm env pair` ask
//! before they change anything: wherever their prompt can show and be
//! answered, whatever happens to the command's other output.
//!
//! **Tier-placement justification:** TTY/stdin interactive behavior.
//! These prompts run only in a terminal; the workflow tier covers `--yes`,
//! `--json` and runs without one.

mod common;

#[cfg(unix)]
mod tty {
    use crate::common;
    use crate::common::pty::{PtyOptions, run_in_pty_with};

    use std::path::Path;

    use base64::Engine as _;
    use tempfile::TempDir;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const ACCESS_TOKEN: &str = "pair-access-token";
    const PAIRING_CODE: &str = "PAIR01";

    /// A project with one local env value, ready for `lpm env push`.
    fn project_with_a_local_value(lpm_home: &Path) -> TempDir {
        let project = TempDir::new().expect("create project");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"env-sync-tty","version":"1.0.0"}"#,
        )
        .unwrap();
        let (status, _, stderr) = common::run_lpm(
            project.path(),
            lpm_home,
            None,
            &["env", "set", "API_URL=team"],
        );
        assert!(status.success(), "{stderr}");
        project
    }

    #[test]
    fn env_push_with_its_output_redirected_still_asks_in_the_terminal() {
        let lpm_home = TempDir::new().expect("create LPM home");
        let project = project_with_a_local_value(lpm_home.path());
        let options = PtyOptions {
            capture_stdout: true,
            registry_url: Some("http://127.0.0.1:1".into()),
            ..PtyOptions::default()
        };

        let (session, _) = run_in_pty_with(
            project.path(),
            lpm_home.path(),
            &["env", "push"],
            &[(b"Continue?", vec![b"n"])],
            &options,
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("Push cancelled; nothing changed."),
            "{}",
            session.transcript
        );
    }

    #[test]
    fn env_push_with_its_errors_redirected_refuses_without_asking() {
        let lpm_home = TempDir::new().expect("create LPM home");
        let project = project_with_a_local_value(lpm_home.path());
        let options = PtyOptions {
            capture_stderr: true,
            registry_url: Some("http://127.0.0.1:1".into()),
            ..PtyOptions::default()
        };

        let (session, stderr) = run_in_pty_with(
            project.path(),
            lpm_home.path(),
            &["env", "push"],
            &[],
            &options,
        );
        let stderr = common::strip_ansi(&stderr.unwrap_or_default());

        assert_eq!(session.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Confirmation required") && stderr.contains("`--yes`"),
            "{stderr}"
        );
        assert!(!session.transcript.contains("Continue?"), "{stderr}");
    }

    /// `GET /api/users/me/public-key` as lpm.dev signs it, for an account
    /// without a sharing key.
    struct SignedPrincipal;

    impl Respond for SignedPrincipal {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let nonce = request
                .headers
                .get("x-lpm-vault-request-nonce")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let body = serde_json::json!({
                "envelopeVersion": 3,
                "operation": "sharingKey.read",
                "outcome": "absent",
                "requestNonce": nonce,
                "binding": {"scope": "account", "principalId": "account-1"},
                "data": {},
            })
            .to_string();
            let (key_id, signature) =
                lpm_vault::signature::sign_response_for_test(200, body.as_bytes());
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .insert_header(lpm_vault::signature::KEY_ID_HEADER, key_id.as_str())
                .insert_header(lpm_vault::signature::SIGNATURE_HEADER, signature.as_str())
                .set_body_string(body)
        }
    }

    /// A registry with a pending pairing session for [`PAIRING_CODE`] that
    /// accepts the CLI's staged key, and a session for it in `lpm_home`.
    async fn pairing_registry(lpm_home: &Path) -> MockServer {
        use p256::elliptic_curve::Generate as _;
        use p256::elliptic_curve::sec1::ToSec1Point as _;

        let server = MockServer::start().await;
        common::seed_lpm_session(lpm_home, &server.uri(), ACCESS_TOKEN);
        let browser = p256::SecretKey::generate();
        let browser_public_key = base64::engine::general_purpose::STANDARD
            .encode(browser.public_key().to_sec1_point(false).as_bytes());
        Mock::given(method("GET"))
            .and(path("/api/users/me/public-key"))
            .respond_with(SignedPrincipal)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/vault/pair/{PAIRING_CODE}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "pending",
                "protocolVersion": 5,
                "browserPublicKey": browser_public_key,
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/vault/pair/{PAIRING_CODE}")))
            .and(body_string_contains("\"action\":\"stage\""))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"status": "confirming"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/vault/pair/{PAIRING_CODE}")))
            .and(body_string_contains("\"action\":\"approve\""))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"success": true})),
            )
            .expect(0)
            .mount(&server)
            .await;
        server
    }

    /// Whether lpm asked the registry about [`PAIRING_CODE`].
    async fn asked_about_the_code(server: &MockServer) -> bool {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|request| request.url.path().starts_with("/api/vault/pair/"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn json_env_pair_in_a_terminal_refuses_without_asking_or_sending_the_code() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = pairing_registry(lpm_home.path()).await;
        let options = PtyOptions {
            registry_url: Some(server.uri()),
            ..PtyOptions::default()
        };

        let (session, _) = run_in_pty_with(
            project.path(),
            lpm_home.path(),
            &["--json", "env", "pair", PAIRING_CODE],
            &[],
            &options,
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        let envelope: serde_json::Value = serde_json::from_str(session.transcript.trim())
            .unwrap_or_else(|error| {
                panic!(
                    "the terminal must show the JSON error alone ({error}):\n{}",
                    session.transcript
                )
            });
        assert_eq!(
            envelope["error_code"], "confirmation_required",
            "{envelope}"
        );
        let help = envelope["error"]["help"].as_str().unwrap_or_default();
        assert!(
            help.contains("without `--json`") && help.contains("`--yes`"),
            "{envelope}"
        );
        assert!(!asked_about_the_code(&server).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn env_pair_with_its_output_redirected_still_asks_in_the_terminal() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = pairing_registry(lpm_home.path()).await;
        let options = PtyOptions {
            capture_stdout: true,
            registry_url: Some(server.uri()),
            line_prompts: true,
            ..PtyOptions::default()
        };

        let (session, stdout) = run_in_pty_with(
            project.path(),
            lpm_home.path(),
            &["env", "pair", PAIRING_CODE],
            &[(b"Type 'y' to approve", vec![b"n\n"])],
            &options,
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        let stdout = stdout.unwrap_or_default();
        assert!(
            stdout.is_empty(),
            "a declined pair prints nothing to stdout: {stdout}"
        );
        for shown in [
            "Browser key fingerprint",
            "Verify the dashboard shows the same number",
            "No wrapping key was sent.",
        ] {
            assert!(
                session.transcript.contains(shown),
                "the terminal must show {shown:?}: {}",
                session.transcript
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn env_pair_with_its_errors_redirected_refuses_without_asking_or_sending_the_code() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = pairing_registry(lpm_home.path()).await;
        let options = PtyOptions {
            capture_stderr: true,
            registry_url: Some(server.uri()),
            ..PtyOptions::default()
        };

        let (session, stderr) = run_in_pty_with(
            project.path(),
            lpm_home.path(),
            &["env", "pair", PAIRING_CODE],
            &[],
            &options,
        );
        let stderr = common::strip_ansi(&stderr.unwrap_or_default());

        assert_eq!(session.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("Confirmation required") && stderr.contains("`--yes`"),
            "{stderr}"
        );
        for output in [&stderr, &session.transcript] {
            for asked in ["Type 'y' to approve", "Browser key fingerprint"] {
                assert!(!output.contains(asked), "{output}");
            }
        }
        assert!(!asked_about_the_code(&server).await);
    }
}
