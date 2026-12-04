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
    match crate::commands::cache::dir_size(path) {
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
        crate::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("path"),
            status.local_path.display().to_string()
        )
    );
    println!(
        "{}",
        crate::install_ui::terminal_line!(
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
        crate::install_ui::terminal_line!("  {} {}", cache_status_label("enabled"), enabled_value)
    );
    if status.remote.enabled {
        if let Some(provider) = status.remote.provider {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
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
            crate::install_ui::terminal_line!(
                "  {} {}",
                cache_status_label("status"),
                status_value
            )
        );
        if let Some(url) = &status.remote.url {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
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
                crate::install_ui::terminal_line!(
                    "  {} {} / {}",
                    cache_status_label("usage"),
                    usage_display,
                    limit_display
                )
            } else {
                crate::install_ui::terminal_line!(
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
                crate::install_ui::terminal_line!(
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

    let client = match resolve_client(lpm_config, session) {
        Ok(Some(client)) => client,
        Ok(None) => return disabled,
        Err(error) => {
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
    match client.fetch_status() {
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

#[derive(Clone)]
pub(super) struct FetchedRemoteStatus {
    pub(super) status: Option<String>,
    pub(super) read_only: bool,
    pub(super) usage_bytes: Option<u64>,
    pub(super) limit_bytes: Option<u64>,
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
        Ok(FetchedRemoteStatus {
            status: body
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            read_only: body.get("readOnly").and_then(serde_json::Value::as_bool) == Some(true),
            usage_bytes: body
                .get("usageBytes")
                .or_else(|| body.get("usage_bytes"))
                .and_then(serde_json::Value::as_u64),
            limit_bytes: body
                .get("limitBytes")
                .or_else(|| body.get("limit_bytes"))
                .and_then(serde_json::Value::as_u64),
        })
    }
}
