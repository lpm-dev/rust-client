use crate::{auth, install_ui, output};
use lpm_auth::AuthRequirement;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::sync::Arc;

pub(crate) struct LogoutTargets<'a> {
    pub clear_lpm: bool,
    pub npm: bool,
    pub github: bool,
    pub gitlab: bool,
    pub socket: bool,
    pub vercel: bool,
    pub custom_registry: Option<&'a str>,
    pub all_custom_registries: bool,
}

/// Removes the stored Vercel login. A browser login's refresh token is
/// revoked first, which ends its access tokens too; revoking is best effort,
/// and the local login goes either way.
pub(crate) async fn revoke_and_clear_vercel_login(json_output: bool) -> Result<(), String> {
    revoke_and_clear_vercel_login_at(crate::vercel::API, json_output).await
}

/// Revokes at `api`, under the login lock, so a refresh in flight finishes
/// first and its rotated token is the one revoked and cleared.
pub(crate) async fn revoke_and_clear_vercel_login_at(
    api: &str,
    json_output: bool,
) -> Result<(), String> {
    let cleared = revoke_and_clear_vercel_login_locked(api, json_output).await;
    crate::commands::remote_cache::forget_session_checks();
    cleared
}

async fn revoke_and_clear_vercel_login_locked(api: &str, json_output: bool) -> Result<(), String> {
    crate::vercel::with_login_lock(async {
        if let Ok(Some((
            crate::vercel::StoredLogin::Oauth {
                refresh_token,
                client_id,
                ..
            },
            _,
        ))) = crate::vercel::stored_login()
            && let Err(error) = crate::vercel::oauth::revoke(api, &client_id, &refresh_token).await
            && !json_output
        {
            install_ui::warn_untrusted(&format!(
                "{error}; revoke LPM's access in your Vercel account settings"
            ));
        }
        lpm_auth::clear_vercel_login()
    })
    .await
}

/// Logs out of each of `targets`. Clearing an LPM.dev or registry login,
/// even partway, makes the recorded remote cache checks stand for no one;
/// a Vercel logout does that itself.
pub async fn run(
    client: &RegistryClient,
    session: &Arc<lpm_auth::SessionManager>,
    registry_url: &str,
    revoke: bool,
    json_output: bool,
    targets: LogoutTargets<'_>,
) -> Result<(), LpmError> {
    let changes_cache_credentials =
        targets.clear_lpm || targets.custom_registry.is_some() || targets.all_custom_registries;
    let result = log_out(client, session, registry_url, revoke, json_output, targets).await;
    if changes_cache_credentials {
        crate::commands::remote_cache::forget_session_checks();
    }
    result
}

async fn log_out(
    client: &RegistryClient,
    session: &Arc<lpm_auth::SessionManager>,
    registry_url: &str,
    revoke: bool,
    json_output: bool,
    targets: LogoutTargets<'_>,
) -> Result<(), LpmError> {
    let environment_credential_active =
        targets.clear_lpm && std::env::var("LPM_TOKEN").is_ok_and(|token| !token.is_empty());
    let mut errors = Vec::with_capacity(5);
    let mut lpm_session_presence_known = true;
    let had_access = if targets.clear_lpm {
        match auth::has_stored_access_token_checked(registry_url) {
            Ok(present) => present,
            Err(error) => {
                lpm_session_presence_known = false;
                errors.push(bounded_error("stored session presence", &error));
                false
            }
        }
    } else {
        false
    };
    let had_refresh = if targets.clear_lpm {
        match auth::has_refresh_token_checked(registry_url) {
            Ok(present) => present,
            Err(error) => {
                lpm_session_presence_known = false;
                errors.push(bounded_error("stored session presence", &error));
                false
            }
        }
    } else {
        false
    };
    let had_lpm_session = had_access || had_refresh;

    if had_lpm_session && !json_output {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Clearing stored {} session",
            install_ui::yellow("lpm.dev")
        ));
    }

    let mut pairings_revoked = false;
    let mut server_revoked = false;

    if targets.clear_lpm && revoke && had_lpm_session && lpm_session_presence_known {
        // Only revoking sends a request, so only revoking reads the
        // `.npmrc` TLS settings; a broken one can't stop the local clear.
        // Configuring the client also gives the session's silent refresh
        // those settings, which the revocation session derived below keeps.
        match crate::commands::registry_reads::registry_client_for_current_directory(
            client,
            json_output,
        ) {
            Err(error) => errors.push(bounded_error("session revocation", &error.to_string())),
            Ok(tls_client) => {
                let stored_session = Arc::new(session.stored_session_for_revocation());
                match stored_session
                    .bearer_string_for(AuthRequirement::SessionRequired)
                    .await
                {
                    Ok(_) => {
                        let revocation_client = tls_client.clone_with_session_only(stored_session);
                        match revoke_pairings(&revocation_client).await {
                            Ok(()) => {
                                pairings_revoked = true;
                                if !json_output {
                                    install_ui::done("Revoked browser pairings");
                                }
                            }
                            Err(error) => {
                                errors.push(bounded_error("pairing revocation", &error.to_string()));
                            }
                        }

                        match revocation_client.revoke_session().await {
                            Ok(()) => {
                                server_revoked = true;
                                if !json_output {
                                    install_ui::done("Revoked server-side CLI session");
                                }
                            }
                            Err(error) => {
                                errors.push(bounded_error("session revocation", &error.to_string()));
                            }
                        }
                    }
                    Err(LpmError::AuthRequired | LpmError::SessionExpired) => errors.push(
                        "session revocation: the stored credential is not a refresh-backed CLI session"
                            .to_string(),
                    ),
                    Err(error) => errors.push(bounded_error("session revocation", &error.to_string())),
                }
            }
        }
    }

    let mut local_cleared = true;
    if targets.clear_lpm {
        record_local_clear(
            auth::clear_login_state_async(registry_url).await,
            "LPM.dev local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        let swift_registry_url = registry_url.to_owned();
        let swift_cache_result = tokio::task::spawn_blocking(move || {
            crate::commands::swift_registry::invalidate_cached_auth(&swift_registry_url)
        })
        .await
        .map_err(|error| format!("SwiftPM authentication cache task failed: {error}"))
        .and_then(|inner| inner);
        record_local_clear(
            swift_cache_result,
            "SwiftPM authentication cache invalidation",
            &mut local_cleared,
            &mut errors,
        );
        if environment_credential_active {
            local_cleared = false;
            errors.push(
                "LPM.dev local credential clearing: LPM_TOKEN remains active in the parent process; unset LPM_TOKEN in that shell or CI environment"
                    .to_string(),
            );
        }
    }
    if targets.npm {
        let credential_cleared = record_local_clear(
            auth::clear_npm_token(),
            "npm local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        let metadata_cleared = record_local_clear(
            auth::clear_token_expiry_checked("npmjs.org"),
            "npm local expiry metadata clearing",
            &mut local_cleared,
            &mut errors,
        );
        if credential_cleared && metadata_cleared && !json_output {
            output::success("Logged out from npmjs.org");
        }
    }
    if targets.github {
        let credential_cleared = record_local_clear(
            auth::clear_github_token(),
            "GitHub Packages local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        let metadata_cleared = record_local_clear(
            auth::clear_token_expiry_checked("github.com"),
            "GitHub Packages local expiry metadata clearing",
            &mut local_cleared,
            &mut errors,
        );
        if credential_cleared && metadata_cleared && !json_output {
            output::success(
                "Logged out from GitHub Packages fallback token (GitHub CLI auth is managed by gh)",
            );
        }
    }
    if targets.gitlab {
        let credential_cleared = record_local_clear(
            auth::clear_gitlab_token(),
            "GitLab Packages local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        let metadata_cleared = record_local_clear(
            auth::clear_token_expiry_checked("gitlab.com"),
            "GitLab Packages local expiry metadata clearing",
            &mut local_cleared,
            &mut errors,
        );
        if credential_cleared && metadata_cleared && !json_output {
            output::success(
                "Logged out from GitLab Packages fallback token (GitLab CLI auth is managed by glab)",
            );
        }
    }
    if targets.socket {
        let credential_cleared = record_local_clear(
            auth::clear_socket_token(),
            "Socket local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        crate::dependency_skills::socket_credentials_changed();
        crate::socket_dev::credentials_changed();
        if credential_cleared && !json_output {
            output::success("Logged out from Socket.dev");
        }
    }
    if targets.vercel {
        let credential_cleared = record_local_clear(
            revoke_and_clear_vercel_login(json_output).await,
            "Vercel local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        if credential_cleared && !json_output {
            output::success("Logged out from Vercel");
        }
    }
    if let Some(url) = targets.custom_registry {
        let cleared = record_local_clear(
            auth::clear_custom_registry_token(url),
            "custom registry local credential clearing",
            &mut local_cleared,
            &mut errors,
        );
        if cleared && !json_output {
            output::success_line(crate::install_ui::terminal_line!(
                "Logged out from {}",
                crate::install_ui::url(url),
            ));
        }
    }
    if targets.all_custom_registries {
        let result = auth::clear_all_custom_registries();
        for (url, result) in result.registries {
            let operation = format!("custom registry {url} local credential clearing");
            let cleared = record_local_clear(result, &operation, &mut local_cleared, &mut errors);
            if cleared && !json_output {
                output::success_line(crate::install_ui::terminal_line!(
                    "Logged out from {}",
                    crate::install_ui::url(&url),
                ));
            }
        }
        record_local_clear(
            result.tracking_cleanup,
            "custom registry tracking cleanup",
            &mut local_cleared,
            &mut errors,
        );
    }

    let success = errors.is_empty() && local_cleared;
    let result = LogoutResult {
        success,
        revoke_requested: revoke,
        pairings_revoked,
        server_revoked,
        local_cleared,
        registry: registry_url,
        errors,
        lpm_requested: targets.clear_lpm,
    };
    emit_result(
        result,
        json_output,
        lpm_session_presence_known && !had_lpm_session,
    );

    if success {
        Ok(())
    } else {
        Err(LpmError::ExitCode(1))
    }
}

async fn revoke_pairings(client: &RegistryClient) -> Result<(), LpmError> {
    let http = &client
        .tls_client_builder_for(client.base_url())
        .await?
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build http client: {error}")))?;
    let expected_principal_id = crate::commands::env::auth::execute_sync_with_bearer(
        client,
        |registry_url, auth_token| async move {
            lpm_vault::sync::get_my_public_key_state_with_client(http, &registry_url, &auth_token)
                .await
        },
    )
    .await?
    .principal_id;

    crate::commands::env::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let expected_principal_id = expected_principal_id.clone();
        async move {
            lpm_vault::sync::unpair_all_with_client(
                http,
                &registry_url,
                &auth_token,
                &expected_principal_id,
            )
            .await
        }
    })
    .await
}

fn record_local_clear(
    result: Result<(), String>,
    operation: &str,
    local_cleared: &mut bool,
    errors: &mut Vec<String>,
) -> bool {
    match result {
        Ok(()) => true,
        Err(error) => {
            *local_cleared = false;
            errors.push(bounded_error(operation, &error));
            false
        }
    }
}

struct LogoutResult<'a> {
    success: bool,
    revoke_requested: bool,
    pairings_revoked: bool,
    server_revoked: bool,
    local_cleared: bool,
    registry: &'a str,
    errors: Vec<String>,
    lpm_requested: bool,
}

fn emit_result(result: LogoutResult<'_>, json_output: bool, already_logged_out: bool) {
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "success": result.success,
                "revoke_requested": result.revoke_requested,
                "pairings_revoked": result.pairings_revoked,
                "server_revoked": result.server_revoked,
                "local_cleared": result.local_cleared,
                "registry": result.registry,
                "errors": result.errors,
            })
        );
        return;
    }

    if already_logged_out && result.lpm_requested {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "No stored {} session",
            install_ui::yellow("lpm.dev")
        ));
    } else if result.lpm_requested {
        if result.local_cleared {
            if result.success {
                install_ui::done_line(crate::install_ui::terminal_line!(
                    "Done · signed out of {}",
                    install_ui::yellow("lpm.dev")
                ));
            } else {
                install_ui::done("Local credentials were cleared");
            }
        } else {
            install_ui::warn("Local credentials could not be fully cleared");
        }
    }

    for error in &result.errors {
        install_ui::warn_untrusted(error);
    }
}

fn bounded_error(operation: &str, error: &str) -> String {
    let sanitized = lpm_common::sanitize_terminal_inline(error);
    let detail: String = sanitized.chars().take(300).collect();
    format!("{operation}: {detail}")
}

#[cfg(test)]
mod vercel_logout_tests {
    use super::revoke_and_clear_vercel_login_at;
    use crate::vercel::oauth::OauthSession;
    use crate::vercel::{Account, StoredLogin, store_login, stored_login};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn isolated_logins() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
        ]);
        (home, env)
    }

    #[test]
    fn a_vercel_logout_forgets_the_remote_cache_checks_sessions_shows() {
        use lpm_sessions::cache_check::{
            CheckOutcome, RemoteCacheCheck, generation, read, record_if_current,
        };

        let (home, _env) = isolated_logins();
        let root = lpm_common::LpmRoot::from_dir(home.path());
        let account = "a".repeat(32);
        let check = RemoteCacheCheck {
            provider: "vercel".to_string(),
            valid_until_ms: None,
            account: account.clone(),
            checked_at_ms: 42,
            outcome: CheckOutcome::Failed,
        };
        assert!(record_if_current(&root, &check, &generation(&root).unwrap()).unwrap());

        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(revoke_and_clear_vercel_login_at("http://127.0.0.1:9", true))
            .unwrap();

        assert_eq!(
            read(&root, &account),
            None,
            "the previous login's check still stands"
        );
    }

    #[test]
    fn a_logout_waits_for_a_refresh_in_flight_and_revokes_what_it_stored() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let server = runtime.block_on(wiremock::MockServer::start());
        runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "access_token": "vca_new",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "refresh_token": "vcr_new",
                        }))
                        .set_delay(Duration::from_millis(500)),
                )
                .mount(&server),
        );
        runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token/revoke"))
                .respond_with(wiremock::ResponseTemplate::new(200))
                .mount(&server),
        );
        store_login(&StoredLogin::Oauth {
            access_token: "vca_old".into(),
            expires_at: now() + 30,
            refresh_token: "vcr_old".into(),
            client_id: "cl_test".into(),
            account: Account {
                username: "ada".into(),
                team: None,
            },
        })
        .unwrap();
        let session = Arc::new(OauthSession::new(
            server.uri(),
            "vca_old".into(),
            now() + 30,
        ));

        let refreshing = {
            let session = Arc::clone(&session);
            runtime.spawn(async move { session.bearer().await })
        };
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            revoke_and_clear_vercel_login_at(&server.uri(), true)
                .await
                .unwrap();
        });

        assert_eq!(runtime.block_on(refreshing).unwrap().unwrap(), "vca_new");
        assert!(
            stored_login().unwrap().is_none(),
            "the refresh can't undo the logout"
        );
        let revoked = runtime
            .block_on(server.received_requests())
            .unwrap()
            .into_iter()
            .find(|request| request.url.path() == "/login/oauth/token/revoke")
            .expect("the logout revoked the login");
        assert!(
            String::from_utf8_lossy(&revoked.body).contains("token=vcr_new"),
            "the rotated refresh token is the one revoked"
        );
    }
}
