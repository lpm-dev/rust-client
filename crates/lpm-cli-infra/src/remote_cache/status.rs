//! `lpm cache status`: what the local and remote task caches hold, and the remote cache's own status.

use super::*;

pub struct CacheStatus {
    pub local_path: PathBuf,
    pub local_bytes: u64,
    pub remote: RemoteStatus,
}

pub struct RemoteStatus {
    pub enabled: bool,
    pub provider: Option<RemoteCacheProvider>,
    pub url: Option<String>,
    pub team: Option<String>,
    pub status: Option<String>,
    /// The token can read the cache but not write to it.
    pub read_only: bool,
    pub usage_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub error: Option<String>,
}

pub fn status_for_project(
    project_dir: &Path,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<CacheStatus, LpmError> {
    let root = LpmRoot::from_env().ok();
    let local_path = root
        .as_ref()
        .map_or_else(|| PathBuf::from("~/.lpm/cache/tasks"), LpmRoot::cache_tasks);
    let lpm_config = lpm_runner::lpm_json::read_lpm_json(project_dir)
        .map_err(|error| LpmError::Task(format!("cache status: {error}")))?;
    if !remote_cache_requested(lpm_config.as_ref()) {
        let local_bytes = local_task_cache_size(&local_path)?;
        return Ok(CacheStatus {
            local_path,
            local_bytes,
            remote: remote_status(lpm_config.as_ref(), session),
        });
    }

    let local_worker_path = local_path.clone();
    std::thread::scope(|scope| {
        let local = scope.spawn(move || local_task_cache_size(&local_worker_path));
        let remote = remote_status(lpm_config.as_ref(), session);
        let local_bytes = local
            .join()
            .map_err(|_| LpmError::Task("cache status local sizing worker panicked".into()))??;

        Ok(CacheStatus {
            local_path,
            local_bytes,
            remote,
        })
    })
}

pub(super) fn local_task_cache_size(path: &Path) -> Result<u64, LpmError> {
    match lpm_cli_cache::cache::dir_size(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(LpmError::Task(format!(
            "failed to inspect local task cache at {}: {error}",
            path.display()
        ))),
    }
}

pub fn cache_status_json(status: &CacheStatus) -> serde_json::Value {
    // As the human line shows them: usage on its side of the limit.
    let (usage, limit) = match (status.remote.usage_bytes, status.remote.limit_bytes) {
        (Some(usage), Some(limit)) => {
            let (usage, limit) = lpm_common::format_quota(usage, limit);
            (Some(usage), Some(limit))
        }
        (usage, limit) => (usage.map(lpm_common::format_usage), limit.map(format_bytes)),
    };
    serde_json::json!({
        "success": true,
        "local": {
            "path": status.local_path.display().to_string(),
            "bytes": status.local_bytes,
            "size": format_bytes(status.local_bytes),
        },
        "remote": {
            "enabled": status.remote.enabled,
            "provider": status.remote.provider.map(RemoteCacheProvider::as_str),
            "url": status.remote.url,
            "team": status.remote.team,
            "status": status.remote.status,
            "read_only": status.remote.read_only,
            "usage_bytes": status.remote.usage_bytes,
            "usage": usage,
            "limit_bytes": status.remote.limit_bytes,
            "limit": limit,
            "error": status.remote.error,
        },
    })
}

pub fn print_cache_status_human(status: &CacheStatus) {
    println!("{}", install_ui::section("Local cache"));
    println!(
        "{}",
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("path"),
            status.local_path.display().to_string()
        )
    );
    println!(
        "{}",
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("size"),
            format_bytes(status.local_bytes)
        )
    );
    println!();

    println!("{}", install_ui::section("Remote cache"));
    let enabled_value = if status.remote.enabled {
        install_ui::status_ok("true")
    } else {
        install_ui::dim("false")
    };
    println!(
        "{}",
        lpm_cli_ui::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("enabled"),
            enabled_value
        )
    );
    if status.remote.enabled {
        if let Some(provider) = status.remote.provider {
            println!(
                "{}",
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {}",
                    cache_status_label("provider"),
                    provider.as_str()
                )
            );
        }
        let status_value = match status.remote.status.as_deref() {
            Some(value) if status.remote.read_only => {
                install_ui::status_ok(&format!("{value} (read-only)"))
            }
            Some(value) => install_ui::status_ok(value),
            None => install_ui::dim("unknown"),
        };
        println!(
            "{}",
            lpm_cli_ui::install_ui::terminal_line!(
                "  {} {}",
                cache_status_label("status"),
                status_value
            )
        );
        if let Some(url) = &status.remote.url {
            println!(
                "{}",
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {}",
                    cache_status_label("url"),
                    install_ui::url(url)
                )
            );
        }
        if let (Some(usage), Some(limit)) = (status.remote.usage_bytes, status.remote.limit_bytes) {
            let (usage_display, limit_display) = lpm_common::format_quota(usage, limit);
            let usage_bar = install_ui::usage_bar(usage, limit, 10);
            let usage_line = if usage_bar.is_empty() {
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {} / {}",
                    cache_status_label("usage"),
                    usage_display,
                    limit_display
                )
            } else {
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {} / {}  {}",
                    cache_status_label("usage"),
                    usage_display,
                    limit_display,
                    usage_bar
                )
            };
            println!("{usage_line}");
        } else if let (Some(usage), None) = (status.remote.usage_bytes, status.remote.limit_bytes) {
            // A plan whose cache is unlimited reports no limit.
            println!(
                "{}",
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {} / Unlimited",
                    cache_status_label("usage"),
                    lpm_common::format_usage(usage)
                )
            );
        }
    }
    println!();

    // The local part loaded either way; a remote that couldn't be checked
    // is the result to leave the reader with.
    match &status.remote.error {
        Some(error) => install_ui::warn_untrusted(&format!("Remote status unavailable: {error}")),
        None => install_ui::done("Cache status loaded"),
    }
}

pub(super) fn cache_status_label(label: &'static str) -> install_ui::TerminalFragment {
    install_ui::dim(&format!("{label:<8}"))
}

pub(super) fn remote_status(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> RemoteStatus {
    let disabled = RemoteStatus {
        enabled: false,
        provider: None,
        url: None,
        team: None,
        status: Some("disabled".into()),
        read_only: false,
        usage_bytes: None,
        limit_bytes: None,
        error: None,
    };
    if !remote_cache_requested(lpm_config) {
        return disabled;
    }

    let records_for_sessions = checks_the_default_account(session.as_deref());
    // Read before any credential: a login or logout while this check runs
    // means its answer belongs to the previous login.
    let generation = LpmRoot::from_env()
        .ok()
        .and_then(|root| lpm_sessions::cache_check::generation(&root))
        .unwrap_or_default();
    let client = match resolve_client(lpm_config, session) {
        Ok(Some(client)) => client,
        Ok(None) => return disabled,
        Err(error) => {
            // A check that couldn't start is a failed check: the badge must
            // stop saying none has run, or keep showing an older success.
            // A configuration only this checkout has wrong says nothing
            // about the account other checkouts share.
            let config = lpm_config.and_then(|cfg| cfg.remote_cache.as_ref());
            if let Ok(provider) = resolve_provider(config)
                && (records_for_sessions || provider != RemoteCacheProvider::Lpm)
                && check_offline(
                    config_for_provider(config, provider).as_deref(),
                    provider,
                    None,
                )
                .is_ok()
            {
                record_check_for_sessions(lpm_config, provider, None, &generation);
            }
            return RemoteStatus {
                enabled: true,
                provider: resolve_provider(lpm_config.and_then(|cfg| cfg.remote_cache.as_ref()))
                    .ok(),
                status: None,
                error: Some(error),
                ..disabled
            };
        }
    };

    let configured = RemoteStatus {
        enabled: true,
        provider: Some(client.provider),
        url: Some(client.base_url.clone()),
        team: client.team.clone(),
        status: None,
        ..disabled
    };
    let fetched = client.fetch_status();
    if records_for_sessions || client.provider != RemoteCacheProvider::Lpm {
        record_check_for_sessions(
            lpm_config,
            client.provider,
            fetched.as_ref().ok(),
            &generation,
        );
    }
    match fetched {
        Ok(remote) => RemoteStatus {
            status: remote.status,
            read_only: remote.read_only,
            usage_bytes: remote.usage_bytes,
            limit_bytes: remote.limit_bytes,
            ..configured
        },
        Err(error) => RemoteStatus {
            error: Some(error),
            ..configured
        },
    }
}

pub type LpmAccountStatusResult = Result<(Option<u64>, Option<u64>, Option<String>), String>;

pub fn fetch_lpm_account_status(
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> lpm_common::BoxFuture<'static, LpmAccountStatusResult> {
    Box::pin(async move {
        let client = super::config::resolve_lpm_client(None, session)?;
        let fetched = client.fetch_status_async().await?;
        Ok((fetched.usage_bytes, fetched.limit_bytes, fetched.status))
    })
}

/// Drops the checks `lpm sessions` badges rely on, once a login or logout
/// may have changed whose account a stored login names. Best effort: a
/// check left behind only expires a day later.
pub fn forget_session_checks() {
    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    if let Err(error) = lpm_sessions::cache_check::forget_all(&root) {
        tracing::debug!(%error, "could not forget the remote cache checks for lpm sessions");
    }
    lpm_sessions::profile::clear_cached_profile(&root);
}

/// Whether this run checks the LPM account `lpm run` uses by default: a
/// `--registry` or `--token` given to this command checks another one, whose
/// result must not stand for the checkout's badge.
fn checks_the_default_account(session: Option<&lpm_auth::SessionManager>) -> bool {
    let Some(session) = session else {
        return true;
    };
    session.current_source_peek() != Some(lpm_auth::TokenSource::ExplicitFlag)
        && same_registry(
            session.registry_url(),
            &lpm_common::resolve_lpm_registry_url(),
        )
}

/// Whether two registry URLs name one registry: the same origin and path,
/// as the cache URL derived from each would be.
fn same_registry(first: &str, second: &str) -> bool {
    match (reqwest::Url::parse(first), reqwest::Url::parse(second)) {
        (Ok(first), Ok(second)) => {
            first.origin() == second.origin()
                && first.path().trim_end_matches('/') == second.path().trim_end_matches('/')
        }
        _ => first == second,
    }
}

/// Files the check's outcome, without credentials or usage, for the cache
/// badge `lpm sessions` shows, under the account `lpm dev` publishes for the
/// same configuration. Best effort: a failure only leaves the badge
/// unverified.
fn record_check_for_sessions(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    provider: RemoteCacheProvider,
    fetched: Option<&FetchedRemoteStatus>,
    generation: &str,
) {
    use lpm_sessions::cache_check::{CheckOutcome, RemoteCacheCheck, ServiceStatus};

    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    let Ok(account) = session_cache_account(&root, lpm_config) else {
        return;
    };
    let outcome = fetched.map_or(CheckOutcome::Failed, |remote| CheckOutcome::Status {
        status: ServiceStatus::from_api(remote.status.as_deref()),
        read_only: remote.credential_read_only,
    });
    let check = RemoteCacheCheck {
        provider: provider.as_str().to_owned(),
        valid_until_ms: fetched
            .and_then(|remote| remote.valid_until)
            .and_then(|until| until.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|until| u64::try_from(until.as_millis()).unwrap_or(u64::MAX)),
        account,
        checked_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            }),
        outcome,
    };
    if let Err(error) = lpm_sessions::cache_check::record_if_current(&root, &check, generation) {
        tracing::debug!(%error, "could not record the remote cache check for lpm sessions");
    }
}

#[derive(Clone)]
pub(super) struct FetchedRemoteStatus {
    pub(super) status: Option<String>,
    /// Whether this run keeps from uploading.
    pub(super) read_only: bool,
    /// Whether the credential itself can't upload, for every checkout that
    /// uses it: what `lpm sessions` badges may rely on.
    pub(super) credential_read_only: bool,
    pub(super) usage_bytes: Option<u64>,
    pub(super) limit_bytes: Option<u64>,
    /// When the credential stops working, where the provider knows.
    pub(super) valid_until: Option<std::time::SystemTime>,
}

impl RemoteCacheClient {
    pub(super) fn fetch_status(&self) -> Result<FetchedRemoteStatus, String> {
        block_on_remote(self.clone().fetch_status_async())
    }

    pub(super) async fn fetch_status_async(self) -> Result<FetchedRemoteStatus, String> {
        if let Some(github) = self.github.as_deref() {
            return Ok(self.github_status(github));
        }
        let client = http_client()?;
        let url = self.status_url()?;
        let idle = self.idle_timeout;
        let browser_login = self.refreshes_on_vercel_rejection();
        let rejected = self.token_refused(match self.auth {
            RemoteCacheAuth::Session(_) => {
                "the remote cache rejected your LPM credentials (HTTP 401); run `lpm login` or check LPM_TOKEN"
            }
            RemoteCacheAuth::Static(_) | RemoteCacheAuth::VercelBrowserLogin(_) => {
                "the remote cache rejected LPM_REMOTE_CACHE_TOKEN (HTTP 401); check that the token is valid and has a cache scope"
            }
        });
        let response = self
            .send_authenticated(None, &rejected, |bearer: String| {
                let request = client.get(url.clone()).bearer_auth(bearer);
                async move {
                    let response = tokio::time::timeout(idle, request.send())
                        .await
                        .map_err(|_| no_answer("remote cache status failed", idle))?
                        .map_err(|error| {
                            RemoteCacheRequestError::Message(format!(
                                "remote cache status failed: {}",
                                lpm_http::display_error(&error)
                            ))
                        })?;
                    answer_or_rejection(response, browser_login, idle).await
                }
            })
            .await?;

        if !response.status().is_success() {
            return Err(self.http_error(response, "status").await);
        }

        let body = read_remote_status_body(response, idle).await?;
        let credential_read_only =
            body.get("readOnly").and_then(serde_json::Value::as_bool) == Some(true);
        Ok(FetchedRemoteStatus {
            status: body
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            read_only: self.read_only || credential_read_only,
            credential_read_only,
            usage_bytes: body
                .get("usageBytes")
                .or_else(|| body.get("usage_bytes"))
                .and_then(serde_json::Value::as_u64),
            valid_until: None,
            limit_bytes: body
                .get("limitBytes")
                .or_else(|| body.get("limit_bytes"))
                .and_then(serde_json::Value::as_u64),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_cache::config::tests::{account_of, cached_tasks_config, clean_env};

    #[test]
    fn a_status_run_whose_credential_is_missing_files_a_failed_check() {
        let temp = tempfile::tempdir().unwrap();
        let _env = clean_env(temp.path(), &[("GITHUB_REPOSITORY", "acme/shop")]);
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "github"}));

        let status = remote_status(Some(&config), None);

        assert!(status.error.is_some(), "the client unexpectedly resolved");
        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let check = lpm_sessions::cache_check::read(&root, &account_of(&config))
            .expect("no failed check was filed");
        assert_eq!(
            check.outcome,
            lpm_sessions::cache_check::CheckOutcome::Failed
        );
    }

    fn filed_checks(home: &Path) -> usize {
        std::fs::read_dir(home.join("sessions").join("remote-cache")).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                .count()
        })
    }

    #[test]
    fn a_configuration_only_this_checkout_has_wrong_files_no_check() {
        let temp = tempfile::tempdir().unwrap();
        let _env = clean_env(
            temp.path(),
            &[("LPM_REMOTE_CACHE_URL", "https://cache.example.com")],
        );
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));

        let status = remote_status(Some(&config), None);

        assert!(status.error.is_some(), "the client unexpectedly resolved");
        assert_eq!(
            filed_checks(temp.path()),
            0,
            "one checkout's configuration error was filed for the whole account"
        );
    }

    #[test]
    fn registries_on_one_host_under_different_paths_are_different_accounts() {
        assert!(same_registry(
            "https://registry.example/a",
            "https://registry.example/a/"
        ));
        assert!(same_registry(
            "https://Registry.Example/a",
            "https://registry.example/a"
        ));
        assert!(!same_registry(
            "https://registry.example/a",
            "https://registry.example/b"
        ));
        assert!(!same_registry(
            "https://registry.example",
            "https://other.example"
        ));
    }

    #[test]
    fn a_status_run_for_another_registry_or_token_files_no_check() {
        let temp = tempfile::tempdir().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cache_url = format!("http://127.0.0.1:{closed}");
        let _env = clean_env(
            temp.path(),
            &[
                ("LPM_REMOTE_CACHE_URL", cache_url.as_str()),
                ("LPM_REMOTE_CACHE_TOKEN", "token"),
                ("LPM_REMOTE_CACHE_SIGNATURE_KEY", "signature-key"),
            ],
        );
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));

        for session in [
            lpm_auth::SessionManager::new("https://registry.example.com", None),
            lpm_auth::SessionManager::new(
                lpm_common::resolve_lpm_registry_url(),
                Some("flag-token".to_string()),
            ),
        ] {
            let status = remote_status(Some(&config), Some(Arc::new(session)));
            assert!(status.error.is_some(), "the closed port answered");
            assert_eq!(filed_checks(temp.path()), 0);
        }

        remote_status(Some(&config), None);
        assert_eq!(
            filed_checks(temp.path()),
            1,
            "the default account's failed check was not filed"
        );
    }

    #[test]
    fn a_status_check_is_filed_under_the_account_dev_publishes() {
        let temp = tempfile::tempdir().unwrap();
        let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_TOKEN", "token-one")]);
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));
        let fetched = FetchedRemoteStatus {
            status: Some("paused".to_string()),
            read_only: false,
            credential_read_only: false,
            usage_bytes: Some(1),
            limit_bytes: Some(2),
            valid_until: Some(
                std::time::UNIX_EPOCH + std::time::Duration::from_millis(4_102_444_800_123),
            ),
        };

        record_check_for_sessions(
            Some(&config),
            RemoteCacheProvider::Lpm,
            Some(&fetched),
            &lpm_sessions::cache_check::generation(&LpmRoot::from_dir(temp.path().to_path_buf()))
                .unwrap(),
        );

        let root = LpmRoot::from_dir(temp.path().to_path_buf());
        let check = lpm_sessions::cache_check::read(&root, &account_of(&config))
            .expect("no check was filed under the published account");
        assert_eq!(
            check.outcome,
            lpm_sessions::cache_check::CheckOutcome::Status {
                status: lpm_sessions::cache_check::ServiceStatus::Paused,
                read_only: false,
            }
        );
        assert_eq!(
            check.valid_until_ms,
            Some(4_102_444_800_123),
            "the check outlived the credential it used"
        );
        let stored: Vec<String> = std::fs::read_dir(root.sessions_dir().join("remote-cache"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&check.account)
            })
            .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
            .collect();
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].contains("token-one"));
        assert!(!stored[0].contains("usage"));
    }
}
