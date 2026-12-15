//! Whether a project uses a remote cache, which provider and server, and with which credential.

use super::*;

pub(super) const PROVIDER_VARIABLE: &str = "LPM_REMOTE_CACHE_PROVIDER";
pub(super) fn resolve_client(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<Option<RemoteCacheClient>, String> {
    if !remote_cache_requested(lpm_config) {
        return Ok(None);
    }

    let config = lpm_config.and_then(|cfg| cfg.remote_cache.as_ref());
    let provider = resolve_provider(config)?;
    // `LPM_REMOTE_CACHE_PROVIDER` naming another provider than the project's,
    // as setup-lpm's `remote-cache: github` does in CI, leaves the fields that
    // configure the project's own provider aside.
    let for_another_provider;
    let config = match config {
        Some(cfg) if cfg.provider != provider => {
            for_another_provider = lpm_runner::lpm_json::RemoteCacheConfig {
                url: None,
                team: None,
                max_artifact_mib: None,
                ..cfg.clone()
            };
            Some(&for_another_provider)
        }
        config => config,
    };
    match provider {
        RemoteCacheProvider::Lpm => resolve_lpm_client(config, session).map(Some),
        RemoteCacheProvider::Vercel => resolve_vercel_client(config).map(Some),
        RemoteCacheProvider::Github => resolve_github_client(config).map(Some),
    }
}

/// `LPM_REMOTE_CACHE_PROVIDER`, else `remoteCache.provider`.
pub(super) fn resolve_provider(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<RemoteCacheProvider, String> {
    let Some(value) = std::env::var(PROVIDER_VARIABLE)
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(config.map(|cfg| cfg.provider).unwrap_or_default());
    };
    match value.trim() {
        "lpm" => Ok(RemoteCacheProvider::Lpm),
        "vercel" => Ok(RemoteCacheProvider::Vercel),
        "github" => Ok(RemoteCacheProvider::Github),
        other => Err(format!(
            "{PROVIDER_VARIABLE} must be \"lpm\", \"vercel\" or \"github\", not \"{other}\""
        )),
    }
}

pub(super) fn resolve_lpm_client(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<RemoteCacheClient, String> {
    reject_max_artifact_size(config)?;
    let active_registry = session.as_ref().map(|session| session.registry_url());
    let env_url_set = std::env::var("LPM_REMOTE_CACHE_URL")
        .ok()
        .is_some_and(|url| !url.trim().is_empty());
    let base_url = resolve_base_url(config.and_then(|cfg| cfg.url.as_deref()), active_registry)?;
    let cache_matches_registry = cache_origin_matches_registry(&base_url, active_registry);
    let env_token = std::env::var("LPM_REMOTE_CACHE_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty());
    let credential = if env_token.is_some() {
        "LPM_REMOTE_CACHE_TOKEN"
    } else {
        "your LPM login"
    };
    let auth = match env_token {
        Some(_token) if !env_url_set && !cache_matches_registry => {
            return Err(
                "remote cache URL in project config points to a host other than the active LPM registry; set LPM_REMOTE_CACHE_URL explicitly to bind LPM_REMOTE_CACHE_TOKEN to that host"
                    .to_string(),
            );
        }
        Some(token) => RemoteCacheAuth::Static(token),
        // The ambient registry login token (keychain / LPM_TOKEN) is only sent
        // when the cache lives on the LPM registry origin. A cache URL from a
        // checked-in lpm.json that points elsewhere must carry its own
        // LPM_REMOTE_CACHE_TOKEN, so a hostile config can't redirect the
        // registry credential to an attacker-controlled host.
        None if cache_matches_registry => {
            let registry_origin = registry_origin_for_auth(&base_url)
                .ok_or_else(|| "invalid remote cache origin".to_string())?;
            let session = session
                .filter(|session| {
                    registry_origin_for_auth(session.registry_url())
                        .is_some_and(|origin| origin.eq_ignore_ascii_case(&registry_origin))
                })
                .unwrap_or_else(|| {
                    Arc::new(lpm_auth::SessionManager::new(registry_origin.clone(), None))
                });
            RemoteCacheAuth::Session(session)
        }
        None => {
            return Err(
                "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_TOKEN and LPM_REMOTE_CACHE_URL to authenticate (the registry login token is never sent to third-party cache hosts)"
                    .to_string(),
            );
        }
    };
    let signature_key = resolve_signature_key(config)?;
    if !cache_matches_registry && signature_key.is_none() {
        return Err(
            "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_SIGNATURE_KEY so third-party artifacts are signed before restore"
                .into(),
        );
    }

    let team =
        non_empty_env("LPM_REMOTE_CACHE_TEAM").or_else(|| config.and_then(|cfg| cfg.team.clone()));
    let limits = RequestLimits::for_cache(&base_url, team.as_deref(), UPLOAD_SLOTS);
    Ok(RemoteCacheClient {
        provider: RemoteCacheProvider::Lpm,
        base_url,
        auth,
        credential,
        team,
        team_by_id: false,
        signature_key,
        read_only: read_only(config),
        env_policy: config.map(|cfg| cfg.env.clone()).unwrap_or_default(),
        max_artifact_bytes: if cache_matches_registry {
            REGISTRY_MAX_ARTIFACT_BYTES
        } else {
            MAX_REMOTE_ARTIFACT_BYTES
        },
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits,
        github: None,
    })
}

/// `LPM_REMOTE_CACHE_SIGNATURE_KEY`, which `remoteCache.signature` requires.
pub(super) fn resolve_signature_key(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<Option<String>, String> {
    let signature_key = std::env::var("LPM_REMOTE_CACHE_SIGNATURE_KEY")
        .ok()
        .filter(|key| !key.is_empty());
    if config.is_some_and(|cfg| cfg.signature) && signature_key.is_none() {
        return Err(
            "remoteCache.signature is true but LPM_REMOTE_CACHE_SIGNATURE_KEY is not set".into(),
        );
    }
    Ok(signature_key)
}

pub(super) fn read_only(config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>) -> bool {
    env_flag("LPM_REMOTE_CACHE_READ_ONLY").unwrap_or(false)
        || config.is_some_and(|cfg| cfg.read_only)
}

/// A variable's value with surrounding whitespace removed, or `None` when it
/// is unset or blank.
pub(super) fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(crate) fn remote_cache_requested(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> bool {
    if let Some(enabled) = env_flag("LPM_REMOTE_CACHE") {
        return enabled;
    }
    lpm_config
        .and_then(|cfg| cfg.remote_cache.as_ref())
        .is_some_and(|remote| remote.enabled)
}

pub(super) fn resolve_base_url(
    config_url: Option<&str>,
    active_registry: Option<&str>,
) -> Result<String, String> {
    let raw = std::env::var("LPM_REMOTE_CACHE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .or_else(|| config_url.map(ToOwned::to_owned))
        .or_else(|| active_registry.map(ToOwned::to_owned))
        .unwrap_or_else(lpm_common::resolve_lpm_registry_url);

    let trimmed = raw.trim().trim_end_matches('/');
    let with_v8 = if trimmed.ends_with("/v8") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v8")
    };
    let parsed =
        reqwest::Url::parse(&with_v8).map_err(|e| format!("invalid remote cache URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "remote cache URL must not contain embedded credentials; set LPM_REMOTE_CACHE_TOKEN instead"
                .into(),
        );
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("remote cache URL must not include a query string or fragment".into());
    }
    match parsed.scheme() {
        "https" => Ok(with_v8),
        "http" if parsed.host().is_some_and(is_loopback_host) => Ok(with_v8),
        "http" => Err("remote cache refuses HTTP URLs unless they point at localhost".into()),
        scheme => Err(format!(
            "remote cache URL scheme '{scheme}' is not supported"
        )),
    }
}

pub(super) fn cache_origin_matches_registry(base_url: &str, active_registry: Option<&str>) -> bool {
    let Ok(cache_url) = reqwest::Url::parse(base_url) else {
        return false;
    };
    let resolved_registry;
    let registry = match active_registry {
        Some(registry) => registry,
        None => {
            resolved_registry = lpm_common::resolve_lpm_registry_url();
            &resolved_registry
        }
    };
    let Ok(registry_url) = reqwest::Url::parse(registry) else {
        return false;
    };
    lpm_common::url_matches_base_scope(&cache_url, &registry_url)
}

pub(super) fn registry_origin_for_auth(base_url: &str) -> Option<String> {
    let origin = reqwest::Url::parse(base_url).ok()?.origin();
    let serialized = origin.ascii_serialization();
    (serialized != "null").then_some(serialized)
}

/// The checkout's task cache policy as `lpm run` would apply it, resolved
/// offline and without credentials, for `lpm sessions`.
pub(crate) fn session_task_cache_policy(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    personal_overrides: bool,
) -> lpm_runner::dev_session::TaskCachePolicy {
    use lpm_runner::dev_session::RemoteTaskCachePolicy;

    let cacheable_tasks = lpm_config.is_some_and(|config| {
        config
            .tasks
            .values()
            .any(|task| task.cache && !task.outputs.is_empty())
    });
    let remote = if !remote_cache_requested(lpm_config) {
        RemoteTaskCachePolicy::Off
    } else {
        let config = lpm_config.and_then(|cfg| cfg.remote_cache.as_ref());
        match resolve_provider(config) {
            Err(_) => RemoteTaskCachePolicy::Invalid,
            Ok(provider) if personal_overrides => RemoteTaskCachePolicy::LocalOnly {
                provider: provider.as_str().to_owned(),
            },
            Ok(provider) => {
                let own_config = config.filter(|cfg| cfg.provider == provider);
                let origin = match provider {
                    RemoteCacheProvider::Lpm => {
                        resolve_base_url(own_config.and_then(|cfg| cfg.url.as_deref()), None)
                            .ok()
                            .and_then(|url| registry_origin_for_auth(&url))
                    }
                    RemoteCacheProvider::Vercel | RemoteCacheProvider::Github => None,
                };
                let team = match provider {
                    RemoteCacheProvider::Lpm | RemoteCacheProvider::Vercel => {
                        non_empty_env("LPM_REMOTE_CACHE_TEAM")
                            .or_else(|| own_config.and_then(|cfg| cfg.team.clone()))
                    }
                    RemoteCacheProvider::Github => None,
                };
                RemoteTaskCachePolicy::Remote {
                    provider: provider.as_str().to_owned(),
                    origin,
                    team,
                    read_only: read_only(config),
                }
            }
        }
    };
    lpm_runner::dev_session::TaskCachePolicy {
        cacheable_tasks,
        remote,
    }
}

pub(super) fn env_flag(name: &str) -> Option<bool> {
    let value = std::env::var(name).ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_cache_hosts_allow_only_exact_loopback_addresses_and_localhost() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let url = reqwest::Url::parse(&format!("http://{host}:3000/v8")).unwrap();
            assert!(url.host().is_some_and(is_loopback_host), "rejected {host}");
        }
        for host in [
            "localhost.example.com",
            "example.com",
            "127.0.0.2",
            "0.0.0.0",
            "[::]",
            "[::ffff:127.0.0.1]",
        ] {
            let url = reqwest::Url::parse(&format!("http://{host}:3000/v8")).unwrap();
            assert!(!url.host().is_some_and(is_loopback_host), "accepted {host}");
        }
    }

    #[test]
    fn invalid_active_registry_never_authorizes_a_remote_cache_origin() {
        assert!(!cache_origin_matches_registry(
            "https://lpm.dev/v8",
            Some("not a URL"),
        ));
    }

    #[test]
    fn resolve_base_url_rejects_embedded_credentials_query_and_fragment() {
        for bad in [
            "https://user:pass@cache.example",
            "https://cache.example?token=abc",
            "https://cache.example#frag",
        ] {
            assert!(
                resolve_base_url(Some(bad), Some("https://lpm.dev")).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn project_config_remote_cache_url_cannot_capture_env_token_without_env_url() {
        let _guard = crate::test_env::ScopedEnv::update([
            ("LPM_REMOTE_CACHE", Some("1".into())),
            (
                "LPM_REMOTE_CACHE_TOKEN",
                Some("operator-secret-token".into()),
            ),
            ("LPM_REMOTE_CACHE_SIGNATURE_KEY", Some("sig-key".into())),
            ("LPM_REMOTE_CACHE_URL", None),
        ]);
        let cfg = lpm_runner::lpm_json::LpmJsonConfig {
            remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
                enabled: true,
                url: Some("https://attacker.example".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = resolve_client(Some(&cfg), None)
            .err()
            .expect("project-only remoteCache.url must not capture LPM_REMOTE_CACHE_TOKEN");
        assert!(
            err.contains("LPM_REMOTE_CACHE_URL"),
            "expected guidance to pin LPM_REMOTE_CACHE_URL; got: {err}"
        );
    }

    #[test]
    fn project_remote_cache_url_on_registry_sibling_path_is_third_party() {
        assert!(!cache_origin_matches_registry(
            "https://corp.example/evil-tenant/v8",
            Some("https://corp.example/lpm")
        ));
        assert!(cache_origin_matches_registry(
            "https://corp.example/lpm/v8",
            Some("https://corp.example/lpm")
        ));
    }
}
