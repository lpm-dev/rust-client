//! The `vercel` provider: Vercel Remote Cache's credentials and teams.

use super::*;

/// The largest artifact Vercel Remote Cache stores. It refuses one byte more
/// (`size_limit_exceeded`), but only once the whole upload has arrived.
pub(super) const VERCEL_MAX_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
/// The client for Vercel Remote Cache. Its token comes only from the
/// variables CI and Vercel builds set for it, never from LPM's own
/// credentials, and goes only to Vercel's API, or to an
/// `LPM_VERCEL_API_URL` set in the same environment.
pub(super) fn resolve_vercel_client(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<RemoteCacheClient, String> {
    let api = vercel_api_for(config)?;
    let credential = vercel_credential(&api, config.and_then(|cfg| cfg.team.as_deref()))?
        .ok_or(
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM",
        )?;
    let signature_key = resolve_signature_key(config)?;
    let base_url = format!("{api}/v8");
    let limits = RequestLimits::for_cache(
        &base_url,
        credential.team.as_ref().map(|team| team.name.as_str()),
        VERCEL_UPLOAD_SLOTS,
    );
    Ok(RemoteCacheClient {
        provider: RemoteCacheProvider::Vercel,
        base_url,
        auth: credential.auth,
        credential: credential.source,
        team_by_id: credential.team.as_ref().is_some_and(|team| team.by_id),
        team: credential.team.map(|team| team.name),
        signature_key,
        read_only: read_only(config),
        env_policy: config.map(|cfg| cfg.env.clone()).unwrap_or_default(),
        max_artifact_bytes: VERCEL_MAX_ARTIFACT_BYTES,
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits,
        github: None,
    })
}

/// The Vercel API the cache's requests go to, once the configuration
/// passes the checks that need no credential.
pub(super) fn vercel_api_for(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<String, String> {
    reject_max_artifact_size(config)?;
    if config.is_some_and(|cfg| cfg.url.is_some()) {
        return Err(
            "remoteCache.url doesn't apply to the vercel provider; remove it, or set remoteCache.provider to \"lpm\" to use another cache server"
                .into(),
        );
    }
    crate::vercel::api_base()
}

/// What messages call the login `lpm login --vercel` stored.
pub(super) const STORED_VERCEL_LOGIN: &str = "your `lpm login --vercel` login";

/// A Vercel credential for the remote cache, the team its requests name, and
/// what messages call it.
pub(super) struct VercelCredential {
    pub(super) auth: RemoteCacheAuth,
    pub(super) team: Option<Team>,
    pub(super) source: &'static str,
}

/// The team a cache's requests name, and whether where it came from names
/// it by ID, as `TURBO_TEAMID` and `VERCEL_ARTIFACTS_OWNER` do, rather than
/// by a slug or either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Team {
    pub(super) name: String,
    pub(super) by_id: bool,
}

impl Team {
    pub(super) fn named(name: String) -> Self {
        Self { name, by_id: false }
    }

    pub(super) fn id(name: String) -> Self {
        Self { name, by_id: true }
    }
}

/// `TURBO_TOKEN`, with `TURBO_TEAMID` or `TURBO_TEAM`, as CI and Vercel's
/// GitHub Action set them; else `VERCEL_ARTIFACTS_TOKEN`, with the
/// `VERCEL_ARTIFACTS_OWNER` it belongs to, as Vercel's builds set them; else
/// the login `lpm login --vercel` stored, which goes only to Vercel's own
/// API (`api`). Each names the team in `remoteCache.team` when it gives
/// none, and `LPM_REMOTE_CACHE_TEAM` names it over all of them.
pub(super) fn vercel_credential(
    api: &str,
    config_team: Option<&str>,
) -> Result<Option<VercelCredential>, String> {
    let team_override = non_empty_env("LPM_REMOTE_CACHE_TEAM").map(Team::named);
    let config_team = || config_team.map(|team| Team::named(team.to_owned()));
    let from_env = |token: String, source: &'static str, team: Option<Team>| {
        if token
            .bytes()
            .all(|byte| byte == b'\t' || !(byte < 0x20 || byte == 0x7f))
        {
            Ok(Some(VercelCredential {
                auth: RemoteCacheAuth::Static(token),
                team,
                source,
            }))
        } else {
            Err(format!(
                "{source} holds a character, such as a newline, that an HTTP header can't carry"
            ))
        }
    };
    if let Some(token) = non_empty_env("TURBO_TOKEN") {
        let team = team_override
            .or_else(|| non_empty_env("TURBO_TEAMID").map(Team::id))
            .or_else(|| non_empty_env("TURBO_TEAM").map(Team::named))
            .or_else(config_team);
        return from_env(token, "TURBO_TOKEN", team);
    }
    if let Some(token) = non_empty_env("VERCEL_ARTIFACTS_TOKEN") {
        let team = team_override
            .or_else(|| non_empty_env("VERCEL_ARTIFACTS_OWNER").map(Team::id))
            .or_else(config_team);
        return from_env(token, "VERCEL_ARTIFACTS_TOKEN", team);
    }
    let Some((auth, login_team)) = stored_vercel_auth()? else {
        return Ok(None);
    };
    crate::vercel::takes_stored_login(api)?;
    Ok(Some(VercelCredential {
        auth,
        team: team_override.or_else(config_team).or(login_team),
        source: STORED_VERCEL_LOGIN,
    }))
}

/// The stored Vercel login as remote cache requests send it, and the team it
/// names.
pub(super) type StoredVercelAuth = Result<Option<(RemoteCacheAuth, Option<Team>)>, String>;

/// Each LPM home's stored Vercel login, read once a process: every task's
/// client shares its auth, and a browser login's one session, instead of
/// each task reading the credential store.
pub(super) static STORED_VERCEL_LOGINS: Mutex<BTreeMap<PathBuf, StoredVercelAuth>> =
    Mutex::new(BTreeMap::new());

pub(super) fn stored_vercel_auth() -> StoredVercelAuth {
    let home = LpmRoot::from_env()
        .map(|root| root.root().to_path_buf())
        .unwrap_or_default();
    STORED_VERCEL_LOGINS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(home)
        .or_insert_with(read_stored_vercel_auth)
        .clone()
}

pub(super) fn read_stored_vercel_auth() -> StoredVercelAuth {
    let Some((login, _)) = crate::vercel::stored_login()? else {
        return Ok(None);
    };
    let team = login
        .account()
        .team
        .as_ref()
        .map(|team| Team::id(team.id.clone()));
    let auth = match login {
        crate::vercel::StoredLogin::Token { token, .. } => RemoteCacheAuth::Static(token),
        crate::vercel::StoredLogin::Oauth {
            access_token,
            expires_at,
            ..
        } => {
            RemoteCacheAuth::VercelBrowserLogin(Arc::new(crate::vercel::oauth::OauthSession::new(
                crate::vercel::API.to_owned(),
                access_token,
                expires_at,
            )))
        }
    };
    Ok(Some((auth, team)))
}
