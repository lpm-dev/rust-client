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
    let config = config_for_provider(config, provider);
    let config = config.as_deref();
    match provider {
        RemoteCacheProvider::Lpm => resolve_lpm_client(config, session).map(Some),
        RemoteCacheProvider::Vercel => resolve_vercel_client(config).map(Some),
        RemoteCacheProvider::Github => resolve_github_client(config).map(Some),
    }
}

/// The configuration `provider` applies. `LPM_REMOTE_CACHE_PROVIDER` naming
/// another provider than the project's, as setup-lpm's `remote-cache:
/// github` does in CI, leaves the fields that configure the project's own
/// provider aside.
pub(super) fn config_for_provider(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    provider: RemoteCacheProvider,
) -> Option<std::borrow::Cow<'_, lpm_runner::lpm_json::RemoteCacheConfig>> {
    match config {
        Some(cfg) if cfg.provider != provider => Some(std::borrow::Cow::Owned(
            lpm_runner::lpm_json::RemoteCacheConfig {
                url: None,
                team: None,
                max_artifact_mib: None,
                ..cfg.clone()
            },
        )),
        config => config.map(std::borrow::Cow::Borrowed),
    }
}

/// The checks client construction makes that read no credential and need
/// no network: what `lpm run` would refuse in this checkout before asking
/// the service anything.
pub(super) fn check_offline(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    provider: RemoteCacheProvider,
    active_registry: Option<&str>,
) -> Result<(), String> {
    match provider {
        RemoteCacheProvider::Lpm => lpm_cache_target(config, active_registry).map(drop),
        RemoteCacheProvider::Vercel => {
            vercel_api_for(config)?;
            resolve_signature_key(config).map(drop)
        }
        RemoteCacheProvider::Github => {
            check_github_configuration(config)?;
            let signature_key = resolve_signature_key(config)?;
            entry_version(signature_key.as_deref()).map(drop)
        }
    }
}

/// Where an LPM-provider cache lives and the static token bound to it,
/// decided without reading a login.
pub(super) struct LpmCacheTarget {
    pub(super) base_url: String,
    pub(super) matches_registry: bool,
    pub(super) env_token: Option<String>,
    pub(super) signature_key: Option<String>,
}

pub(super) fn lpm_cache_target(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    active_registry: Option<&str>,
) -> Result<LpmCacheTarget, String> {
    reject_max_artifact_size(config)?;
    let env_url_set = std::env::var("LPM_REMOTE_CACHE_URL")
        .ok()
        .is_some_and(|url| !url.trim().is_empty());
    let base_url = resolve_base_url(config.and_then(|cfg| cfg.url.as_deref()), active_registry)?;
    let matches_registry = cache_origin_matches_registry(&base_url, active_registry);
    let env_token = std::env::var("LPM_REMOTE_CACHE_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty());
    match env_token {
        Some(_) if !env_url_set && !matches_registry => {
            return Err(
                "remote cache URL in project config points to a host other than the active LPM registry; set LPM_REMOTE_CACHE_URL explicitly to bind LPM_REMOTE_CACHE_TOKEN to that host"
                    .to_string(),
            );
        }
        // The ambient registry login token (keychain / LPM_TOKEN) is only
        // sent when the cache lives on the LPM registry origin. A cache URL
        // from a checked-in lpm.json that points elsewhere must carry its own
        // LPM_REMOTE_CACHE_TOKEN, so a hostile config can't redirect the
        // registry credential to an attacker-controlled host.
        None if !matches_registry => {
            return Err(
                "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_TOKEN and LPM_REMOTE_CACHE_URL to authenticate (the registry login token is never sent to third-party cache hosts)"
                    .to_string(),
            );
        }
        _ => {}
    }
    let signature_key = resolve_signature_key(config)?;
    if !matches_registry && signature_key.is_none() {
        return Err(
            "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_SIGNATURE_KEY so third-party artifacts are signed before restore"
                .into(),
        );
    }
    Ok(LpmCacheTarget {
        base_url,
        matches_registry,
        env_token,
        signature_key,
    })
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
    let active_registry = session.as_ref().map(|session| session.registry_url());
    let LpmCacheTarget {
        base_url,
        matches_registry: cache_matches_registry,
        env_token,
        signature_key,
    } = lpm_cache_target(config, active_registry)?;
    let credential = if env_token.is_some() {
        "LPM_REMOTE_CACHE_TOKEN"
    } else {
        "your LPM login"
    };
    let auth = match env_token {
        Some(token) => RemoteCacheAuth::Static(token),
        None => {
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
    };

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
    remote_cache_requested_from_config(lpm_config.and_then(|cfg| cfg.remote_cache.as_ref()))
}

fn remote_cache_requested_from_config(
    remote_config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> bool {
    if let Some(enabled) = env_flag("LPM_REMOTE_CACHE") {
        return enabled;
    }
    remote_config.is_some_and(|remote| remote.enabled)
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
/// offline and without credentials, for `lpm sessions`, with its account
/// keyed in `home`.
pub(crate) fn session_task_cache_policy(
    home: &LpmRoot,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    personal_overrides: bool,
) -> lpm_runner::dev_session::TaskCachePolicy {
    let cacheable_tasks = lpm_config.is_some_and(|config| {
        config
            .tasks
            .values()
            .any(|task| task.cache && !task.outputs.is_empty())
    });
    session_task_cache_policy_from_parts(
        home,
        cacheable_tasks,
        lpm_config.and_then(|cfg| cfg.remote_cache.as_ref()),
        personal_overrides,
    )
}

pub(crate) fn session_task_cache_policy_from_snapshot(
    home: &LpmRoot,
    snapshot: Option<&lpm_runner::passive_session::PassiveTaskCacheConfig>,
    personal_overrides: bool,
) -> lpm_runner::dev_session::TaskCachePolicy {
    session_task_cache_policy_from_parts(
        home,
        snapshot.is_some_and(|snapshot| snapshot.cacheable_tasks),
        snapshot.and_then(|snapshot| snapshot.remote_cache.as_ref()),
        personal_overrides,
    )
}

fn session_task_cache_policy_from_parts(
    home: &LpmRoot,
    cacheable_tasks: bool,
    remote_config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    personal_overrides: bool,
) -> lpm_runner::dev_session::TaskCachePolicy {
    use lpm_runner::dev_session::RemoteTaskCachePolicy;

    let remote = if !remote_cache_requested_from_config(remote_config) {
        RemoteTaskCachePolicy::Off
    } else {
        match resolve_provider(remote_config) {
            Err(_) => RemoteTaskCachePolicy::Invalid,
            Ok(provider) if personal_overrides => RemoteTaskCachePolicy::LocalOnly {
                provider: provider.as_str().to_owned(),
            },
            Ok(provider) => {
                let config = config_for_provider(remote_config, provider);
                let config = config.as_deref();
                // A checkout `lpm run` would refuse never borrows another
                // checkout's healthy check of the same account.
                match check_offline(config, provider, None)
                    .and_then(|()| session_cache_account_from_remote_config(home, remote_config))
                {
                    Ok(account) => RemoteTaskCachePolicy::Remote {
                        provider: provider.as_str().to_owned(),
                        account,
                        // A merge queue's runs write under a ref no later run
                        // can read, so the client keeps them from uploading.
                        read_only: read_only(config)
                            || (provider == RemoteCacheProvider::Github
                                && non_empty_env("GITHUB_EVENT_NAME").as_deref()
                                    == Some("merge_group")),
                    },
                    Err(_) => RemoteTaskCachePolicy::Invalid,
                }
            }
        }
    };
    lpm_runner::dev_session::TaskCachePolicy {
        cacheable_tasks,
        remote,
    }
}

/// The remote cache account `lpm run` would use in this checkout, as a key
/// that names no secret: the provider, the cache server, the team, and
/// where the credential comes from. `lpm dev` publishes it and
/// `lpm cache status` files its check under it, so both resolve it here,
/// from the same configuration and variables, without reading a login. A
/// credential is tagged with `home`'s key.
pub(crate) fn session_cache_account(
    root: &LpmRoot,
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> Result<String, String> {
    session_cache_account_from_remote_config(
        root,
        lpm_config.and_then(|cfg| cfg.remote_cache.as_ref()),
    )
}

fn session_cache_account_from_remote_config(
    root: &LpmRoot,
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<String, String> {
    use lpm_sessions::cache_check::{AccountScope, account_key};

    let provider = resolve_provider(config)?;
    let own_config = config_for_provider(config, provider);
    let own_config = own_config.as_deref();
    let config_team = own_config.and_then(|cfg| cfg.team.clone());
    let tagged = |name: &str, value: &str| {
        lpm_sessions::cache_check::credential_tag(root, value)
            .map(|tag| format!("{name}:{tag}"))
            .map_err(|error| error.to_string())
    };
    let (server, team, credential) = match provider {
        RemoteCacheProvider::Lpm => {
            let server = resolve_base_url(own_config.and_then(|cfg| cfg.url.as_deref()), None)?;
            let team = non_empty_env("LPM_REMOTE_CACHE_TEAM").or(config_team);
            // Each token as the client sends it: the cache token whole once
            // it isn't blank, `LPM_TOKEN` whole once it isn't empty.
            let credential = if let Some(token) = std::env::var("LPM_REMOTE_CACHE_TOKEN")
                .ok()
                .filter(|token| !token.trim().is_empty())
            {
                tagged("LPM_REMOTE_CACHE_TOKEN", &token)?
            } else if let Some(token) = std::env::var("LPM_TOKEN")
                .ok()
                .filter(|token| !token.is_empty())
            {
                tagged("LPM_TOKEN", &token)?
            } else {
                "login".to_owned()
            };
            (Some(server), team, credential)
        }
        RemoteCacheProvider::Vercel => {
            let server = Some(crate::vercel::api_base()?);
            let team_override = non_empty_env("LPM_REMOTE_CACHE_TEAM");
            // The same order `vercel_credential` takes them in.
            let (team, credential) = if let Some(token) = non_empty_env("TURBO_TOKEN") {
                let team = team_override
                    .or_else(|| non_empty_env("TURBO_TEAMID").map(|id| format!("id:{id}")))
                    .or_else(|| non_empty_env("TURBO_TEAM"))
                    .or(config_team);
                (team, tagged("TURBO_TOKEN", &token)?)
            } else if let Some(token) = non_empty_env("VERCEL_ARTIFACTS_TOKEN") {
                let team = team_override
                    .or_else(|| {
                        non_empty_env("VERCEL_ARTIFACTS_OWNER").map(|id| format!("id:{id}"))
                    })
                    .or(config_team);
                (team, tagged("VERCEL_ARTIFACTS_TOKEN", &token)?)
            } else {
                // The stored login names its own team when neither does;
                // that team stays out of the key, the same on both sides.
                (team_override.or(config_team), "stored-login".to_owned())
            };
            (server, team, credential)
        }
        RemoteCacheProvider::Github => {
            // Each job's runtime token carries that job's permissions, so a
            // check stands only for the job that made it.
            let token = match non_empty_env("ACTIONS_RUNTIME_TOKEN") {
                Some(token) => tagged("ACTIONS_RUNTIME_TOKEN", &token)?,
                None => "no-runtime-token".to_owned(),
            };
            (
                non_empty_env(RESULTS_URL_VARIABLE).and_then(|url| service_origin(&url).ok()),
                non_empty_env("GITHUB_REPOSITORY"),
                format!(
                    "actions:{}:{token}",
                    non_empty_env("ACTIONS_CACHE_MODE")
                        .as_deref()
                        .unwrap_or("default")
                ),
            )
        }
    };
    Ok(account_key(AccountScope {
        provider: provider.as_str(),
        server: server.as_deref(),
        team: team.as_deref(),
        credential: &credential,
    }))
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
pub(super) mod tests {
    use super::*;

    pub(in crate::commands::remote_cache) fn cached_tasks_config(
        remote: serde_json::Value,
    ) -> lpm_runner::lpm_json::LpmJsonConfig {
        serde_json::from_value(serde_json::json!({
            "remoteCache": remote,
            "tasks": {"build": {"cache": true, "outputs": ["dist/**"]}}
        }))
        .unwrap()
    }

    /// The policy with its account keyed in the home `LPM_HOME` names.
    fn policy_of(
        config: &lpm_runner::lpm_json::LpmJsonConfig,
    ) -> lpm_runner::dev_session::TaskCachePolicy {
        session_task_cache_policy(&LpmRoot::from_env().unwrap(), Some(config), false)
    }

    pub(in crate::commands::remote_cache) fn account_of(
        config: &lpm_runner::lpm_json::LpmJsonConfig,
    ) -> String {
        match policy_of(config).remote {
            lpm_runner::dev_session::RemoteTaskCachePolicy::Remote { account, .. } => account,
            other => panic!("expected a remote cache policy, got {other:?}"),
        }
    }

    const REMOTE_CACHE_VARIABLES: [&str; 22] = [
        "LPM_REMOTE_CACHE",
        "LPM_REMOTE_CACHE_PROVIDER",
        "LPM_REMOTE_CACHE_URL",
        "LPM_REMOTE_CACHE_TOKEN",
        "LPM_REMOTE_CACHE_TEAM",
        "LPM_REMOTE_CACHE_READ_ONLY",
        "LPM_REMOTE_CACHE_SIGNATURE_KEY",
        "LPM_REGISTRY_URL",
        "LPM_TOKEN",
        "LPM_VERCEL_API_URL",
        "TURBO_TOKEN",
        "TURBO_TEAM",
        "TURBO_TEAMID",
        "VERCEL_ARTIFACTS_TOKEN",
        "VERCEL_ARTIFACTS_OWNER",
        "ACTIONS_RUNTIME_TOKEN",
        "ACTIONS_RESULTS_URL",
        "ACTIONS_CACHE_MODE",
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "GITHUB_REPOSITORY",
        "GITHUB_SERVER_URL",
    ];

    pub(in crate::commands::remote_cache) fn clean_env(
        home: &std::path::Path,
        set: &[(&'static str, &str)],
    ) -> crate::test_env::ScopedEnv {
        let mut vars: Vec<(&'static str, Option<std::ffi::OsString>)> = REMOTE_CACHE_VARIABLES
            .iter()
            .map(|name| (*name, None))
            .collect();
        vars.push(("LPM_HOME", Some(home.as_os_str().to_owned())));
        vars.extend(
            set.iter()
                .map(|(name, value)| (*name, Some((*value).into()))),
        );
        crate::test_env::ScopedEnv::update(vars)
    }

    #[test]
    fn an_lpm_token_the_login_session_would_use_is_its_own_account() {
        let temp = tempfile::tempdir().unwrap();
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));
        let login = {
            let _env = clean_env(temp.path(), &[]);
            account_of(&config)
        };
        let blank = {
            let _env = clean_env(temp.path(), &[("LPM_TOKEN", " ")]);
            account_of(&config)
        };
        let padded = {
            let _env = clean_env(temp.path(), &[("LPM_TOKEN", " token ")]);
            account_of(&config)
        };
        let bare = {
            let _env = clean_env(temp.path(), &[("LPM_TOKEN", "token")]);
            account_of(&config)
        };

        assert_ne!(
            blank, login,
            "a blank LPM_TOKEN, which the client sends, shared the login's checks"
        );
        assert_ne!(padded, bare);
    }

    #[test]
    fn a_cache_token_the_client_sends_as_it_is_is_keyed_as_it_is() {
        let temp = tempfile::tempdir().unwrap();
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));
        let clean = {
            let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_TOKEN", "token-one")]);
            account_of(&config)
        };
        let with_newline = {
            let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_TOKEN", "token-one\n")]);
            account_of(&config)
        };

        assert_ne!(
            clean, with_newline,
            "a token the client sends with its newline shared the clean token's checks"
        );
    }

    #[test]
    fn two_cache_tokens_are_two_accounts_and_neither_appears_in_the_key() {
        let temp = tempfile::tempdir().unwrap();
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));
        let first = {
            let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_TOKEN", "token-one")]);
            account_of(&config)
        };
        let second = {
            let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_TOKEN", "token-two")]);
            account_of(&config)
        };
        let login = {
            let _env = clean_env(temp.path(), &[]);
            account_of(&config)
        };

        assert_ne!(first, second);
        assert_ne!(first, login);
        assert!(!first.contains("token"));
        assert_eq!(first.len(), 32);
    }

    #[test]
    fn the_vercel_team_variables_the_client_reads_change_the_account() {
        let temp = tempfile::tempdir().unwrap();
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "vercel"}));
        let account = |team: &str| {
            let _env = clean_env(
                temp.path(),
                &[("TURBO_TOKEN", "turbo"), ("TURBO_TEAM", team)],
            );
            account_of(&config)
        };

        assert_ne!(account("acme"), account("other"));
        assert_eq!(account("acme"), account("acme"));
    }

    #[test]
    fn a_launch_keys_its_account_in_the_home_it_started_in() {
        let temp = tempfile::tempdir().unwrap();
        let started_in = LpmRoot::from_dir(temp.path().join("first"));
        let named_now = temp.path().join("second");
        let _env = clean_env(&named_now, &[("LPM_REMOTE_CACHE_TOKEN", "token-one")]);
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));

        let account = match session_task_cache_policy(&started_in, Some(&config), false).remote {
            lpm_runner::dev_session::RemoteTaskCachePolicy::Remote { account, .. } => account,
            other => panic!("expected a remote cache policy, got {other:?}"),
        };

        assert_eq!(
            Ok(account.clone()),
            session_cache_account(&started_in, Some(&config))
        );
        assert_ne!(
            Ok(account),
            session_cache_account(&LpmRoot::from_dir(named_now), Some(&config)),
            "the account was keyed in the home the environment names now"
        );
    }

    #[test]
    fn personal_overrides_or_a_broken_configuration_never_name_an_account() {
        let temp = tempfile::tempdir().unwrap();
        let _env = clean_env(temp.path(), &[("LPM_REMOTE_CACHE_PROVIDER", "nope")]);
        let config = cached_tasks_config(serde_json::json!({"enabled": true}));

        assert_eq!(
            policy_of(&config).remote,
            lpm_runner::dev_session::RemoteTaskCachePolicy::Invalid
        );
    }

    #[test]
    fn a_checkout_the_client_would_refuse_never_names_an_account() {
        let temp = tempfile::tempdir().unwrap();
        for (variables, remote) in [
            (
                vec![("LPM_REMOTE_CACHE_URL", "https://cache.example.com")],
                serde_json::json!({"enabled": true}),
            ),
            (
                vec![],
                serde_json::json!({"enabled": true, "signature": true}),
            ),
            (
                vec![("TURBO_TOKEN", "turbo")],
                serde_json::json!({
                    "enabled": true,
                    "provider": "vercel",
                    "url": "https://cache.example.com"
                }),
            ),
            (
                vec![],
                serde_json::json!({"enabled": true, "provider": "github", "maxArtifactMib": 0}),
            ),
        ] {
            let _env = clean_env(temp.path(), &variables);
            let config = cached_tasks_config(remote.clone());

            assert!(
                resolve_client(Some(&config), None).is_err(),
                "the client accepted {remote}"
            );
            assert_eq!(
                policy_of(&config).remote,
                lpm_runner::dev_session::RemoteTaskCachePolicy::Invalid,
                "{remote} borrowed the account's check"
            );
        }
    }

    #[test]
    fn the_vercel_api_the_client_sends_to_changes_the_account() {
        let temp = tempfile::tempdir().unwrap();
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "vercel"}));
        let account = |api: Option<&'static str>| {
            let mut variables = vec![("TURBO_TOKEN", "turbo"), ("TURBO_TEAM", "acme")];
            variables.extend(api.map(|api| ("LPM_VERCEL_API_URL", api)));
            let _env = clean_env(temp.path(), &variables);
            account_of(&config)
        };

        assert_ne!(
            account(None),
            account(Some("https://vercel-proxy.example.com"))
        );
        assert_eq!(
            account(Some("https://vercel-proxy.example.com")),
            account(Some("https://vercel-proxy.example.com/"))
        );
    }

    #[test]
    fn the_github_cache_service_repository_and_mode_change_the_account() {
        let temp = tempfile::tempdir().unwrap();
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "github"}));
        let account = |results: &'static str, repository: &'static str, mode: &'static str| {
            let _env = clean_env(
                temp.path(),
                &[
                    ("ACTIONS_RESULTS_URL", results),
                    ("GITHUB_REPOSITORY", repository),
                    ("ACTIONS_CACHE_MODE", mode),
                ],
            );
            account_of(&config)
        };
        let base = account(
            "https://results-receiver.actions.githubusercontent.com/",
            "acme/shop",
            "read-write",
        );

        assert_ne!(
            base,
            account("https://acme.ghe.com/", "acme/shop", "read-write")
        );
        assert_ne!(
            base,
            account(
                "https://results-receiver.actions.githubusercontent.com/",
                "acme/docs",
                "read-write"
            )
        );
        assert_ne!(
            base,
            account(
                "https://results-receiver.actions.githubusercontent.com/",
                "acme/shop",
                "read-only"
            )
        );
    }

    #[test]
    fn two_github_jobs_with_their_own_runtime_tokens_are_two_accounts() {
        let temp = tempfile::tempdir().unwrap();
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "github"}));
        let account = |token: &'static str| {
            let _env = clean_env(
                temp.path(),
                &[
                    (
                        "ACTIONS_RESULTS_URL",
                        "https://results-receiver.actions.githubusercontent.com/",
                    ),
                    ("GITHUB_REPOSITORY", "acme/shop"),
                    ("ACTIONS_RUNTIME_TOKEN", token),
                ],
            );
            account_of(&config)
        };

        assert_ne!(account("job-one-token"), account("job-two-token"));
        assert!(!account("job-one-token").contains("job-one"));
    }

    #[test]
    fn a_merge_queue_run_reads_as_read_only_as_its_client_behaves() {
        let temp = tempfile::tempdir().unwrap();
        let _env = clean_env(temp.path(), &[("GITHUB_EVENT_NAME", "merge_group")]);
        let config =
            cached_tasks_config(serde_json::json!({"enabled": true, "provider": "github"}));

        assert!(matches!(
            policy_of(&config).remote,
            lpm_runner::dev_session::RemoteTaskCachePolicy::Remote {
                read_only: true,
                ..
            }
        ));
    }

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
