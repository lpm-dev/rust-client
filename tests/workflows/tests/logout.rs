#[allow(unused_imports)]
use crate::support;

use support::auth_state::{
    SessionSeed, credentials_path, custom_registries_path, read_credentials,
    seed_custom_registries, seed_sessions,
};
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm_with_registry};

#[tokio::test]
async fn logout_human_output_uses_slim_logged_out_notice() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .arg("logout")
        .output()
        .expect("failed to run lpm logout");

    assert!(
        output.status.success(),
        "logged-out logout must exit 0, stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human logout should not write to stdout when already logged out, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› No stored lpm.dev session"),
        "logged-out logout should use the slim session notice, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from logout stderr, got:\n{stderr}"
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "logged-out logout should not hit the network, got {} request(s)",
        requests.len()
    );
}

#[tokio::test]
async fn logout_human_output_uses_slim_done_line_and_clears_state() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("access-primary"),
            refresh_token: None,
            session_access_expires_at: None,
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .arg("logout")
        .output()
        .expect("failed to run authenticated lpm logout");

    assert!(
        output.status.success(),
        "logout must exit 0, stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human logout should not write to stdout on success, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Clearing stored lpm.dev session")
            && stderr.contains("✓ Done · signed out of lpm.dev"),
        "logout should use the slim done line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("Token revoked on server"),
        "plain logout should not print revoke-only detail lines, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from logout stderr, got:\n{stderr}"
    );

    let requests = mock
        .server()
        .received_requests()
        .await
        .expect("wiremock request log must be available");
    assert!(
        requests.is_empty(),
        "logout without --revoke should not hit the network, got {} request(s)",
        requests.len()
    );
}

#[tokio::test]
async fn logout_json_fails_when_lpm_token_remains_in_the_process_environment() {
    let project = TempProject::empty(r#"{"name":"logout-env-token","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "environment-only-token")
        .args(["--json", "logout"])
        .output()
        .expect("run logout with only LPM_TOKEN configured");

    assert!(
        !output.status.success(),
        "logout cannot report success while LPM_TOKEN remains active"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["local_cleared"], false);
    assert!(
        json["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| {
                error
                    .as_str()
                    .is_some_and(|message| message.contains("unset LPM_TOKEN"))
            })),
        "logout must explain that only the parent environment can remove LPM_TOKEN: {json}"
    );
}

#[tokio::test]
async fn logout_json_reports_local_cleared_false_when_swift_registry_lock_is_held() {
    let project = TempProject::empty(r#"{"name":"logout-swift-lock","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;

    let xdg_config_home = project.home().join(".config");
    let swift_config_dir = if cfg!(target_os = "macos") {
        project
            .home()
            .join("Library")
            .join("org.swift.swiftpm")
            .join("configuration")
    } else {
        xdg_config_home.join("swiftpm").join("configuration")
    };
    std::fs::create_dir_all(&swift_config_dir).expect("create swiftpm config dir");
    let lock_path = swift_config_dir.join(".lpm-registries.lock");
    let _lock_guard = lpm_common::paths::acquire_single_file_exclusive_lock(&lock_path)
        .expect("hold swift registry lock before logout");

    // Seed a cached Swift auth entry so logout attempts lock-guarded invalidation.
    let cache_path = project.home().join(".lpm").join("swift-registry-auth.json");
    std::fs::create_dir_all(cache_path.parent().unwrap()).expect("create lpm home");
    std::fs::write(&cache_path, r#"{"entries":{}}"#).expect("seed swift auth cache");

    let output = lpm_with_registry(&project, &mock.url())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .args(["--json", "logout"])
        .output()
        .expect("run logout while SwiftPM registry lock is held");

    assert!(
        !output.status.success(),
        "logout must fail when SwiftPM cache invalidation cannot acquire lock"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(
        json["local_cleared"], false,
        "local_cleared must be false when SwiftPM cache invalidation fails: {json}"
    );
    assert!(
        json["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| {
                error
                    .as_str()
                    .is_some_and(|message| message.contains("SwiftPM authentication cache"))
            })),
        "logout must surface bounded SwiftPM cache invalidation error: {json}"
    );
}

#[tokio::test]
async fn logout_revoke_uses_the_stored_session_when_lpm_token_is_active() {
    let project = TempProject::empty(r#"{"name":"logout-mixed-auth","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_current_principal("stored-access", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("stored-access", "account-1", 200, 1)
        .await;
    mock.with_revoke_token("stored-access").await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("stored-access"),
            refresh_token: Some("stored-refresh"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "environment-token")
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("run logout --revoke with stored and environment credentials");

    assert!(
        !output.status.success(),
        "the active parent-process LPM_TOKEN must keep the overall result unsuccessful"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["pairings_revoked"], true);
    assert_eq!(json["server_revoked"], true);
    assert_eq!(json["local_cleared"], false);
    assert!(
        json["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| {
                error
                    .as_str()
                    .is_some_and(|message| message.contains("unset LPM_TOKEN"))
            })),
        "logout must report only the environment credential as remaining: {json}"
    );
    assert!(
        !credentials_path(project.home()).exists(),
        "the stored session must be cleared after remote revocation"
    );
}

#[tokio::test]
async fn logout_revoke_refreshes_stale_stored_access_without_expiry_metadata() {
    let project = TempProject::empty(r#"{"name":"logout-stale-access","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_refresh_expected(
        "stored-refresh",
        "rotated-access",
        "rotated-refresh",
        "2030-01-01T00:00:00Z",
        1,
    )
    .await;
    mock.with_current_principal("rotated-access", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("rotated-access", "account-1", 200, 1)
        .await;
    mock.with_revoke_token("rotated-access").await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("stale-access"),
            refresh_token: Some("stored-refresh"),
            session_access_expires_at: None,
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("run logout --revoke with stale stored access");

    assert!(
        output.status.success(),
        "logout should refresh and retry before local cleanup:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], true);
    assert_eq!(json["pairings_revoked"], true);
    assert_eq!(json["server_revoked"], true);
    assert_eq!(json["local_cleared"], true);
    assert_eq!(json["errors"], serde_json::json!([]));
    assert!(
        !credentials_path(project.home()).exists(),
        "the refreshed stored session must be removed after remote revocation"
    );

    let requests = mock.server().received_requests().await.unwrap();
    let paths: Vec<_> = requests
        .iter()
        .map(|request| request.url.path().to_string())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/cli/refresh",
            "/api/users/me/public-key",
            "/api/vault/pair/revoke-all",
            "/api/cli/revoke",
        ],
        "missing expiry metadata must trigger one refresh before ordered revocation"
    );
}

#[tokio::test]
async fn logout_revoke_revokes_a_session_left_in_a_home_git_could_commit() {
    let project = TempProject::empty(r#"{"name":"logout-exposed-home","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let device = "d".repeat(64);
    mock.with_device_refresh_expected(
        "stored-refresh",
        &device,
        "rotated-access",
        "rotated-refresh",
        "2030-01-01T00:00:00Z",
        1,
    )
    .await;
    mock.with_current_principal("rotated-access", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("rotated-access", "account-1", 200, 1)
        .await;
    mock.with_revoke_token("rotated-access").await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("stale-access"),
            refresh_token: Some("stored-refresh"),
            session_access_expires_at: None,
        }],
    );
    // The device the session was bound to, before the home became a
    // repository's root.
    let home = project.home().join(".lpm");
    std::fs::write(home.join("device-id"), &device).unwrap();
    let _ = std::fs::remove_file(home.join(".gitignore"));
    std::fs::create_dir(home.join(".git")).unwrap();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("run logout --revoke in an exposed home");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["server_revoked"], true, "{json}");
    assert_eq!(json["pairings_revoked"], true, "{json}");
    assert_eq!(json["local_cleared"], true, "{json}");
    assert!(!credentials_path(project.home()).exists());
}

#[tokio::test]
async fn logout_revoke_reports_when_stored_session_presence_cannot_be_determined() {
    let project = TempProject::empty(r#"{"name":"logout-presence-failure","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("access-primary"),
            refresh_token: Some("refresh-primary"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );
    let credentials = credentials_path(project.home());
    std::fs::remove_file(&credentials).expect("replace authoritative credential store");
    std::fs::create_dir(&credentials).expect("create unreadable credential store shape");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("run logout --revoke with unreadable session presence");

    assert!(
        !output.status.success(),
        "logout must fail when stored session presence is unknown"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert!(
        json["errors"]
            .as_array()
            .is_some_and(|errors| errors.iter().any(|error| {
                error
                    .as_str()
                    .is_some_and(|message| message.contains("stored session presence"))
            })),
        "logout must report why remote revocation could not be selected: {json}"
    );
    assert_eq!(json["pairings_revoked"], false);
    assert_eq!(json["server_revoked"], false);

    let requests = mock.server().received_requests().await.unwrap();
    assert!(
        requests.is_empty(),
        "logout must not guess which credential to revoke when presence is unknown"
    );
}

#[tokio::test]
async fn logout_revoke_human_output_uses_slim_phase_then_done() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_current_principal("access-primary", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("access-primary", "account-1", 200, 1)
        .await;
    mock.with_revoke_token("access-primary").await;

    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("access-primary"),
            refresh_token: Some("refresh-primary"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["logout", "--revoke"])
        .output()
        .expect("failed to run lpm logout --revoke");

    assert!(
        output.status.success(),
        "logout --revoke must exit 0, stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human logout --revoke should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Clearing stored lpm.dev session")
            && stderr.contains("✓ Revoked browser pairings")
            && stderr.contains("✓ Revoked server-side CLI session")
            && stderr.contains("✓ Done · signed out of lpm.dev"),
        "logout --revoke should show the slim clear/revoke/done lines, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("Token revoked on server"),
        "logout --revoke should drop the redundant post-success revoke detail, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from logout stderr, got:\n{stderr}"
    );

    let requests = mock.server().received_requests().await.unwrap();
    let paths: Vec<_> = requests
        .iter()
        .map(|request| request.url.path().to_string())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/users/me/public-key",
            "/api/vault/pair/revoke-all",
            "/api/cli/revoke",
        ],
        "pairings must be revoked before the session bearer"
    );
}

#[tokio::test]
async fn logout_revoke_json_remote_failure_is_nonzero_but_clears_local_once() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    mock.with_current_principal("access-primary", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("access-primary", "account-1", 503, 1)
        .await;
    mock.with_revoke_token("access-primary").await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("access-primary"),
            refresh_token: Some("refresh-primary"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("run logout --revoke JSON failure");

    assert!(!output.status.success());
    let documents: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .expect("logout JSON must parse");
    assert_eq!(documents.len(), 1);
    let json = &documents[0];
    assert_eq!(json["success"], false);
    assert_eq!(json["revoke_requested"], true);
    assert_eq!(json["pairings_revoked"], false);
    assert_eq!(json["server_revoked"], true);
    assert_eq!(json["local_cleared"], true);
    assert!(!credentials_path(project.home()).exists());
}

#[tokio::test]
async fn logout_all_revoke_remote_failure_still_clears_every_local_registry_credential() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let custom_registry = "https://packages.example.internal/npm";
    mock.with_current_principal("access-primary", "account-1", 1)
        .await;
    mock.with_revoke_all_pairings_for_principal_status("access-primary", "account-1", 503, 1)
        .await;
    mock.with_revoke_token("access-primary").await;

    seed_sessions(
        project.home(),
        &[
            SessionSeed {
                registry_url: &mock.url(),
                access_token: Some("access-primary"),
                refresh_token: Some("refresh-primary"),
                session_access_expires_at: Some("2030-01-01T00:00:00Z"),
            },
            SessionSeed {
                registry_url: "https://registry.npmjs.org",
                access_token: Some("npm-token"),
                refresh_token: None,
                session_access_expires_at: None,
            },
            SessionSeed {
                registry_url: "https://npm.pkg.github.com",
                access_token: Some("github-token"),
                refresh_token: None,
                session_access_expires_at: None,
            },
            SessionSeed {
                registry_url: "https://gitlab.com/api/v4/packages/npm",
                access_token: Some("gitlab-token"),
                refresh_token: None,
                session_access_expires_at: None,
            },
            SessionSeed {
                registry_url: custom_registry,
                access_token: Some("custom-token"),
                refresh_token: None,
                session_access_expires_at: None,
            },
        ],
    );
    seed_custom_registries(project.home(), &[custom_registry]);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--all", "--revoke"])
        .output()
        .expect("run logout --all --revoke with remote failure");

    assert!(!output.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["local_cleared"], true);
    assert!(!credentials_path(project.home()).exists());
    assert!(!custom_registries_path(project.home()).exists());
}

#[tokio::test]
async fn logout_revoke_with_specific_target_is_rejected_before_credentials_change() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    seed_sessions(
        project.home(),
        &[
            SessionSeed {
                registry_url: &mock.url(),
                access_token: Some("access-primary"),
                refresh_token: Some("refresh-primary"),
                session_access_expires_at: None,
            },
            SessionSeed {
                registry_url: "https://registry.npmjs.org",
                access_token: Some("npm-token"),
                refresh_token: None,
                session_access_expires_at: None,
            },
        ],
    );
    let before = read_credentials(project.home());

    let output = lpm_with_registry(&project, &mock.url())
        .args(["logout", "--revoke", "--npm"])
        .output()
        .expect("run logout --revoke --npm");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("--revoke can only be used for the LPM.dev session")
    );
    assert_eq!(read_credentials(project.home()), before);
}

#[tokio::test]
async fn logout_all_json_reports_failure_when_the_local_credential_store_cannot_be_cleared() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    std::fs::create_dir_all(credentials_path(project.home()))
        .expect("create broken credentials-path directory");

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "environment-session-token")
        .args(["--json", "logout", "--all"])
        .output()
        .expect("run logout --all with a broken credential store");

    assert!(
        !output.status.success(),
        "logout --all must fail when any requested local store cannot be cleared"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["local_cleared"], false);
}

#[tokio::test]
async fn targeted_logout_json_reports_failure_when_its_credential_store_cannot_be_cleared() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    std::fs::create_dir_all(credentials_path(project.home()))
        .expect("create broken credentials-path directory");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--npm"])
        .output()
        .expect("run targeted npm logout with a broken credential store");

    assert!(
        !output.status.success(),
        "targeted logout must fail when its credential cannot be cleared"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["local_cleared"], false);
}

#[tokio::test]
async fn targeted_logout_reports_corrupt_expiry_metadata_as_a_local_clear_failure() {
    let project = TempProject::empty(r#"{"name":"logout","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: "https://registry.npmjs.org",
            access_token: Some("npm-token"),
            refresh_token: None,
            session_access_expires_at: None,
        }],
    );
    let metadata_path = project.home().join(".lpm").join(".token-expiry.json");
    std::fs::write(&metadata_path, b"not-json").expect("write corrupt expiry metadata");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "logout", "--npm"])
        .output()
        .expect("run targeted npm logout with corrupt expiry metadata");

    assert!(
        !output.status.success(),
        "logout must not claim complete local clearing when expiry metadata remains"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit one JSON document");
    assert_eq!(json["success"], false);
    assert_eq!(json["local_cleared"], false);
    assert_eq!(std::fs::read(metadata_path).unwrap(), b"not-json");
}

#[tokio::test]
async fn revoke_never_contacts_a_cross_origin_redirect_target() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let project = TempProject::empty(r#"{"name":"logout-redirect","version":"1.0.0"}"#);
    let origin = MockRegistry::start().await;
    let foreign = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/cli/revoke"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/foreign-revoke", foreign.uri())),
        )
        .expect(1)
        .mount(origin.server())
        .await;

    Mock::given(method("POST"))
        .and(path("/foreign-revoke"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .expect(0)
        .mount(&foreign)
        .await;

    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &origin.url(),
            access_token: Some("access-primary"),
            refresh_token: Some("refresh-primary"),
            session_access_expires_at: Some("2032-01-03T04:05:06Z"),
        }],
    );

    let output = lpm_with_registry(&project, &origin.url())
        .args(["--json", "logout", "--revoke"])
        .output()
        .expect("failed to run lpm logout --revoke");

    assert!(
        !output.status.success(),
        "logout --revoke must fail when revoke redirects cross-origin\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("logout must emit JSON");
    assert_eq!(json["server_revoked"], false, "{json:#}");
    let foreign_requests = foreign
        .received_requests()
        .await
        .expect("wiremock requests");
    assert!(
        foreign_requests.is_empty(),
        "cross-origin redirect target must never be contacted, got {} request(s)",
        foreign_requests.len()
    );
}
