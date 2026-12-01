//! Cli-binary coverage for a "no" at a command's confirmation: the command
//! stops without its change, prints a cancelled line and exits 1. A prompt
//! interrupted with Ctrl+C stops the command with the interrupt status.
//!
//! **Tier-placement justification:** TTY/stdin interactive behavior.
//! These prompts run only in an interactive terminal; the workflow tier
//! covers `--yes`, `--json` and runs without a terminal.

mod common;

#[cfg(unix)]
mod tty {
    use crate::common;
    use crate::common::pty::{PtyOptions, run_in_pty_with};

    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::TempDir;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    const UPLOAD_PREFIX: &str = "/__storage/publish-uploads/";

    fn run(
        project: &Path,
        lpm_home: &Path,
        registry_url: Option<String>,
        args: &[&str],
        steps: &[(&[u8], &[u8])],
    ) -> common::pty::PtySession {
        let steps = steps
            .iter()
            .map(|(prompt, answer)| (*prompt, vec![*answer]))
            .collect::<Vec<_>>();
        let options = PtyOptions {
            registry_url,
            ..PtyOptions::default()
        };
        run_in_pty_with(project, lpm_home, args, &steps, &options).0
    }

    /// Answers a publish preflight as lpm.dev does for a version it doesn't
    /// have yet.
    struct NewVersionPreflight;

    impl Respond for NewVersionPreflight {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let query = |key: &str| {
                request
                    .url
                    .query_pairs()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            };
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "name": query("name"),
                "version": query("version"),
                "packageExists": false,
            }))
        }
    }

    /// Opens a tarball upload on the mock server itself, as lpm.dev does.
    struct UploadResponder {
        base_url: String,
        next: AtomicUsize,
    }

    impl Respond for UploadResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let id = format!(
                "00000000-0000-4000-8000-{:012x}",
                self.next.fetch_add(1, Ordering::Relaxed)
            );
            ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": id,
                "uploadUrl": format!("{}{UPLOAD_PREFIX}{id}.tgz?X-Amz-Signature=mock", self.base_url),
                "uploadHeaders": {"content-type": "application/gzip", "if-none-match": "*"},
                "expiresAt": "2099-01-01T00:00:00.000Z",
            }))
        }
    }

    /// A registry that accepts LPM publishes, with a token for it in
    /// `lpm_home`.
    async fn publishing_registry(lpm_home: &Path) -> MockServer {
        let server = MockServer::start().await;
        common::seed_lpm_token(lpm_home, &server.uri(), "publish-token");
        Mock::given(method("GET"))
            .and(path("/api/registry/-/package/publish-preflight"))
            .respond_with(NewVersionPreflight)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/registry/-/whoami"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "username": "test@example.com",
                "profile_username": "acme",
                "email": "test@example.com",
                "plan_tier": "pro",
                "mfa_enabled": false,
                "has_pool_access": true,
                "usage": {"storage_bytes": 0, "private_packages": 0},
                "limits": {"storageBytes": 1_000_000, "privatePackages": 100},
                "organizations": [],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/package/uploads"))
            .respond_with(UploadResponder {
                base_url: server.uri(),
                next: AtomicUsize::new(1),
            })
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex(format!("^{UPLOAD_PREFIX}")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex("^/api/registry/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "message": "Package published",
            })))
            .mount(&server)
            .await;
        server
    }

    async fn published_packages(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .expect("record requests")
            .into_iter()
            .filter(|request| {
                request.method.as_str() == "PUT" && request.url.path().starts_with("/api/registry/")
            })
            .map(|request| request.url.path().to_string())
            .collect()
    }

    fn release_workspace() -> TempDir {
        let project = TempDir::new().expect("create project");
        let write = |relative: &str, contents: &str| {
            let file = project.path().join(relative);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, contents).unwrap();
        };
        write(
            "package.json",
            r#"{"name":"root","private":true,"version":"0.0.0","workspaces":["packages/*"]}"#,
        );
        write(
            "packages/core/package.json",
            r#"{"name":"@lpm.dev/acme.core","version":"1.0.0","description":"core","license":"MIT"}"#,
        );
        write("packages/core/index.js", "module.exports = 1;\n");
        write(
            "packages/app/package.json",
            r#"{"name":"@lpm.dev/acme.app","version":"1.0.0","description":"app","license":"MIT","dependencies":{"@lpm.dev/acme.core":"workspace:^"}}"#,
        );
        write("packages/app/index.js", "module.exports = 2;\n");
        project
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn publish_declined_at_its_prompt_publishes_nothing_and_exits_one() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"@lpm.dev/acme.kit","version":"1.0.0","description":"kit","license":"MIT"}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("index.js"), "module.exports = 1;\n").unwrap();
        let server = publishing_registry(lpm_home.path()).await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["publish", "--lpm"],
            &[(b"Publish @lpm.dev/acme.kit@1.0.0?", b"n")],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session.transcript.contains("Publish cancelled"),
            "{}",
            session.transcript
        );
        assert!(published_packages(&server).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_publish_declining_one_package_still_publishes_the_others_and_exits_one() {
        let project = release_workspace();
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = publishing_registry(lpm_home.path()).await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["release", "publish", "--all", "--lpm"],
            &[
                (b"Publish @lpm.dev/acme.core@1.0.0?", b"n"),
                (b"Publish @lpm.dev/acme.app@1.0.0?", b"y"),
            ],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("Publish cancelled for @lpm.dev/acme.core@1.0.0")
                && session.transcript.contains("retry only declined packages"),
            "{}",
            session.transcript
        );
        let published = published_packages(&server).await;
        assert!(
            matches!(published.as_slice(), [path] if path.contains("acme.app")),
            "{published:?}\n{}",
            session.transcript
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_publish_declining_every_package_publishes_nothing_without_a_retry_warning() {
        let project = release_workspace();
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = publishing_registry(lpm_home.path()).await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["release", "publish", "--all", "--lpm"],
            &[
                (b"Publish @lpm.dev/acme.core@1.0.0?", b"n"),
                (b"Publish @lpm.dev/acme.app@1.0.0?", b"n"),
            ],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session.transcript.contains(
                "Publish cancelled for @lpm.dev/acme.core@1.0.0, @lpm.dev/acme.app@1.0.0"
            ),
            "{}",
            session.transcript
        );
        assert!(
            !session.transcript.contains("Publishing stopped before")
                && !session.transcript.contains("not transactional"),
            "{}",
            session.transcript
        );
        assert!(published_packages(&server).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_publish_declined_after_an_upload_warns_that_it_was_not_rolled_back() {
        let project = release_workspace();
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = publishing_registry(lpm_home.path()).await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["release", "publish", "--all", "--lpm"],
            &[
                (b"Publish @lpm.dev/acme.core@1.0.0?", b"y"),
                (b"Publish @lpm.dev/acme.app@1.0.0?", b"n"),
            ],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("Publish cancelled for @lpm.dev/acme.app@1.0.0")
                && session.transcript.contains(
                    "Publishing is not transactional. Successful uploads were not rolled back; retry only declined packages."
                ),
            "{}",
            session.transcript
        );
        assert!(
            !session
                .transcript
                .contains("acme.app@1.0.0: Publish cancelled"),
            "a declined package is not a failed one:\n{}",
            session.transcript
        );
        assert_eq!(
            published_packages(&server).await.len(),
            1,
            "{}",
            session.transcript
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_publish_interrupted_at_a_prompt_stops_with_the_interrupt_status() {
        let project = release_workspace();
        let lpm_home = TempDir::new().expect("create LPM home");
        let server = publishing_registry(lpm_home.path()).await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["release", "publish", "--all", "--lpm"],
            &[(b"Publish @lpm.dev/acme.core@1.0.0?", b"\x03")],
        );

        assert_eq!(session.status.code(), Some(130), "{}", session.transcript);
        assert!(
            !session
                .transcript
                .contains("Publish @lpm.dev/acme.app@1.0.0?"),
            "{}",
            session.transcript
        );
        assert!(published_packages(&server).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn publish_interrupted_at_its_authenticator_code_prompt_stops_with_the_interrupt_status()
    {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"@lpm.dev/acme.kit","version":"1.0.0","description":"kit","license":"MIT"}"#,
        )
        .unwrap();
        std::fs::write(project.path().join("index.js"), "module.exports = 1;\n").unwrap();
        let server = publishing_registry(lpm_home.path()).await;
        Mock::given(method("GET"))
            .and(path("/api/registry/-/whoami"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "username": "test@example.com",
                "profile_username": "acme",
                "mfa_enabled": true,
            })))
            .with_priority(1)
            .mount(&server)
            .await;

        let session = run(
            project.path(),
            lpm_home.path(),
            Some(server.uri()),
            &["publish", "--lpm", "--yes"],
            &[(b"Enter 2FA code", b"\x03")],
        );

        assert_eq!(session.status.code(), Some(130), "{}", session.transcript);
        assert!(
            !session.transcript.contains("LPM publish failed"),
            "{}",
            session.transcript
        );
        assert!(published_packages(&server).await.is_empty());
    }

    #[test]
    fn skills_clean_declined_removes_nothing_and_exits_one() {
        use sha2::Digest as _;

        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"skills","version":"1.0.0"}"#,
        )
        .unwrap();
        let skills = project.path().join(".lpm/skills/alice.tools");
        std::fs::create_dir_all(&skills).unwrap();
        std::fs::write(skills.join("a.md"), "# a\n").unwrap();
        std::fs::write(
            skills.join(".lpm-package-skills.json"),
            serde_json::json!({
                "schema_version": 1,
                "package": "alice.tools",
                "version": "1.0.0",
                "skills": {"a": hex::encode(sha2::Sha256::digest(b"# a\n"))},
            })
            .to_string(),
        )
        .unwrap();

        let session = run(
            project.path(),
            lpm_home.path(),
            None,
            &["skills", "clean"],
            &[(b"Remove 1 installed LPM.dev package skill set?", b"n")],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("skill operation cancelled; no files changed"),
            "{}",
            session.transcript
        );
        assert!(skills.join("a.md").exists());
    }

    #[test]
    fn env_push_declined_changes_nothing_and_exits_one() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"env-push-tty","version":"1.0.0"}"#,
        )
        .unwrap();
        let (status, _, stderr) = common::run_lpm(
            project.path(),
            lpm_home.path(),
            None,
            &["env", "set", "API_URL=team"],
        );
        assert!(status.success(), "{stderr}");

        let session = run(
            project.path(),
            lpm_home.path(),
            Some("http://127.0.0.1:1".into()),
            &["env", "push"],
            &[(b"Continue?", b"n")],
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
}
