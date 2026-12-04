//! Vercel's REST API as `lpm login --vercel` and the `vercel` remote cache
//! provider use it, and the login `lpm login --vercel` stores.

pub(crate) mod oauth;

use lpm_auth::AuthStorageBackend;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use std::time::Duration;

/// Vercel's REST API, which also serves Remote Cache under `/v8`.
pub(crate) const API: &str = "https://api.vercel.com";
/// Points LPM at another Vercel API, such as a test server. A token LPM
/// stores is never sent there; only one from the environment or `--token`.
pub(crate) const API_OVERRIDE: &str = "LPM_VERCEL_API_URL";
/// Where a Vercel account creates the access token `lpm login --vercel` asks for.
pub(crate) const TOKENS_PAGE: &str = "https://vercel.com/account/settings/tokens";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Vercel's API, or the `LPM_VERCEL_API_URL` override's, without a
/// trailing slash.
pub(crate) fn api_base() -> Result<String, String> {
    let Some(url) = std::env::var(API_OVERRIDE)
        .ok()
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
    else {
        return Ok(API.to_string());
    };
    if !crate::release_lookup::accept_override(&url) {
        return Err(format!(
            "{API_OVERRIDE} must be an HTTPS URL, or HTTP to a loopback address, without credentials"
        ));
    }
    let parsed = reqwest::Url::parse(&url)
        .map_err(|error| format!("{API_OVERRIDE} is not a URL: {error}"))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "{API_OVERRIDE} must not include a query string or fragment"
        ));
    }
    Ok(url.trim_end_matches('/').to_string())
}

/// Whether a stored login may be sent to `base`: only to Vercel's own API.
pub(crate) fn takes_stored_login(base: &str) -> Result<(), String> {
    if base == API {
        Ok(())
    } else {
        Err(format!(
            "{API_OVERRIDE} points away from Vercel's API, and LPM sends the Vercel login it stores only to Vercel; set TURBO_TOKEN for that endpoint"
        ))
    }
}

/// A Vercel team, by the ID requests name it with and the slug people know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Team {
    pub(crate) id: String,
    pub(crate) slug: String,
}

/// Whose login it is, and the team its requests name when the project
/// names none: the one team a token is scoped to, or the team chosen at a
/// browser login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Account {
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) team: Option<Team>,
}

/// The login `lpm login --vercel` stores: an access token pasted in, or a
/// browser login's OAuth session, whose access token lasts an hour and whose
/// refresh token works once.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum StoredLogin {
    Token {
        token: String,
        account: Account,
    },
    Oauth {
        access_token: String,
        /// Unix seconds.
        expires_at: u64,
        refresh_token: String,
        client_id: String,
        account: Account,
    },
}

impl StoredLogin {
    pub(crate) fn account(&self) -> &Account {
        match self {
            Self::Token { account, .. } | Self::Oauth { account, .. } => account,
        }
    }

    /// How `whoami` and `lpm config vercel` describe it.
    pub(crate) fn describe(&self) -> String {
        let kind = match self {
            Self::Token { .. } => "access token",
            Self::Oauth { .. } => "browser login",
        };
        let account = self.account();
        match &account.team {
            Some(team) => format!("{} ({kind}, team {})", account.username, team.slug),
            None => format!("{} ({kind})", account.username),
        }
    }
}

/// The login `lpm login --vercel` stored, if any, and where.
pub(crate) fn stored_login() -> Result<Option<(StoredLogin, AuthStorageBackend)>, String> {
    let Some((serialized, backend)) = lpm_auth::stored_vercel_login() else {
        return Ok(None);
    };
    serde_json::from_str(&serialized)
        .map(|login| Some((login, backend)))
        .map_err(|_| {
            "the stored Vercel login can't be read; run `lpm login --vercel` again".to_string()
        })
}

/// Runs `change` under the lock every refresh of a browser login holds while
/// it reads, refreshes, and stores the login, so a refresh in flight can't
/// store its login back over a logout or a newer login.
pub(crate) async fn with_login_lock<T>(
    change: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let lock = lpm_auth::vercel_login_lock_path()?;
    lpm_common::paths::with_exclusive_lock_async(lock, async {
        Ok::<_, lpm_common::LpmError>(change.await)
    })
    .await
    .map_err(|error| format!("failed to lock the Vercel login: {error}"))?
}

pub(crate) fn store_login(login: &StoredLogin) -> Result<AuthStorageBackend, String> {
    let serialized = serde_json::to_string(login)
        .map_err(|error| format!("failed to encode the Vercel login: {error}"))?;
    lpm_auth::set_vercel_login_with_backend(&serialized)
}

/// What a token is: whose, the team it is scoped to if it is scoped to one,
/// every team it reaches, and that team's Remote Cache status.
#[derive(Debug)]
pub(crate) struct TokenDescription {
    pub(crate) username: String,
    pub(crate) scoped_team: Option<Team>,
    pub(crate) teams: Vec<Team>,
    pub(crate) remote_cache: Option<String>,
}

static CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    lpm_http::client_builder()
        .user_agent(lpm_http::USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|error| format!("failed to initialize the Vercel HTTP client: {error}"))
});

pub(crate) fn client() -> Result<&'static reqwest::Client, String> {
    CLIENT.as_ref().map_err(Clone::clone)
}

/// Why a request to Vercel's API failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ApiError {
    /// The request never got an answer.
    Unreachable(String),
    /// Vercel answered with a refusal, such as a token it doesn't take.
    Refused(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(message) | Self::Refused(message) => f.write_str(message),
        }
    }
}

/// Asks Vercel about `token`, as `lpm login --vercel` does before it stores
/// it. Fails when Vercel refuses the token.
pub(crate) async fn describe_token(base: &str, token: &str) -> Result<TokenDescription, ApiError> {
    let user = get_json(base, "/v2/user", token).await?;
    let username = user["user"]["username"]
        .as_str()
        .ok_or_else(|| ApiError::Refused("Vercel's account answer has no username".into()))?
        .to_owned();
    let teams = list_teams(base, token).await?;
    // A browser login's token has no token record to read; it reaches every
    // team the user granted.
    let scoped_id = get_json(base, "/v5/user/tokens/current", token)
        .await
        .ok()
        .and_then(|current| {
            current["token"]["scopes"]
                .as_array()?
                .iter()
                .find(|scope| scope["type"] == "team")?["teamId"]
                .as_str()
                .map(ToOwned::to_owned)
        });
    let scoped_team = match scoped_id {
        Some(id) => Some(match teams.iter().find(|team| team.id == id) {
            Some(team) => team.clone(),
            None => scoped_team_outside_the_list(base, token, id).await,
        }),
        None => None,
    };
    let status_path = match &scoped_team {
        Some(team) => format!("/v8/artifacts/status?teamId={}", team.id),
        None => "/v8/artifacts/status".to_string(),
    };
    let remote_cache = get_json(base, &status_path, token)
        .await
        .ok()
        .and_then(|status| status["status"].as_str().map(ToOwned::to_owned));
    Ok(TokenDescription {
        username,
        scoped_team,
        teams,
        remote_cache,
    })
}

/// The most pages of 100 teams `describe_token` reads.
const MAX_TEAM_PAGES: usize = 20;

/// The teams the token can use fully, every page of them: Vercel marks one
/// it can't, such as a SAML team without a fresh sign-in, `limited`.
async fn list_teams(base: &str, token: &str) -> Result<Vec<Team>, ApiError> {
    let mut teams = Vec::new();
    let mut until: Option<u64> = None;
    for _ in 0..MAX_TEAM_PAGES {
        let path = match until {
            Some(until) => format!("/v2/teams?limit=100&until={until}"),
            None => "/v2/teams?limit=100".to_string(),
        };
        let page = get_json(base, &path, token).await?;
        let listed = page["teams"].as_array().map_or(&[][..], Vec::as_slice);
        teams.extend(
            listed
                .iter()
                .filter(|team| team["limited"].as_bool() != Some(true))
                .filter_map(|team| {
                    Some(Team {
                        id: team["id"].as_str()?.to_owned(),
                        slug: team["slug"].as_str()?.to_owned(),
                    })
                }),
        );
        match page["pagination"]["next"].as_u64() {
            Some(next) if !listed.is_empty() => until = Some(next),
            _ => break,
        }
    }
    Ok(teams)
}

/// The team a token is scoped to that its team list leaves out, as it does a
/// `limited` one. Its ID is what requests name it by; a slug Vercel won't
/// give stands in as the ID.
async fn scoped_team_outside_the_list(base: &str, token: &str, id: String) -> Team {
    let slug = get_json(base, &format!("/v2/teams/{id}"), token)
        .await
        .ok()
        .and_then(|team| team["slug"].as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| id.clone());
    Team { id, slug }
}

async fn get_json(base: &str, path: &str, token: &str) -> Result<serde_json::Value, ApiError> {
    let response = client()
        .map_err(ApiError::Unreachable)?
        .get(format!("{base}{path}"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|error| {
            ApiError::Unreachable(format!(
                "Vercel can't be reached: {}",
                lpm_http::display_error(&error)
            ))
        })?;
    let status = response.status();
    let body = read_capped(response).await.map_err(ApiError::Unreachable)?;
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    if status.is_success() {
        return Ok(json);
    }
    Err(ApiError::Refused(refusal(status, &json)))
}

/// Vercel's reason for refusing a request, from `{"error": {"message",
/// "invalidToken"}}`.
pub(crate) fn refusal(status: reqwest::StatusCode, body: &serde_json::Value) -> String {
    if body["error"]["invalidToken"].as_bool() == Some(true) {
        return "the token isn't valid or has expired".into();
    }
    match body["error"]["message"].as_str() {
        Some(message) => format!("HTTP {}: {message}", status.as_u16()),
        None => format!("HTTP {}", status.as_u16()),
    }
}

pub(crate) async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .map_or(0, |length| length.min(MAX_RESPONSE_BYTES as u64) as usize),
    );
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        format!(
            "failed to read Vercel's answer: {}",
            lpm_http::display_error(&error)
        )
    })? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err("Vercel's answer is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_login_round_trips_and_never_shows_its_token_in_its_description() {
        let account = Account {
            username: "ada".into(),
            team: Some(Team {
                id: "team_1".into(),
                slug: "acme".into(),
            }),
        };
        for login in [
            StoredLogin::Token {
                token: "vcp_secret".into(),
                account: account.clone(),
            },
            StoredLogin::Oauth {
                access_token: "vca_secret".into(),
                expires_at: 1,
                refresh_token: "vcr_secret".into(),
                client_id: "cl_1".into(),
                account: account.clone(),
            },
        ] {
            let serialized = serde_json::to_string(&login).unwrap();
            let read: StoredLogin = serde_json::from_str(&serialized).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), serialized);
            assert_eq!(read.account(), &account);
            assert!(!read.describe().contains("secret"), "{}", read.describe());
        }
    }

    #[tokio::test]
    async fn a_token_is_described_by_its_user_its_scoped_team_and_that_team_s_cache() {
        let server = wiremock::MockServer::start().await;
        let answer = |route: &'static str, body: serde_json::Value| {
            wiremock::Mock::given(wiremock::matchers::path(route))
                .and(wiremock::matchers::header(
                    "authorization",
                    "Bearer vcp_token",
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
        };
        answer(
            "/v2/user",
            serde_json::json!({ "user": { "username": "ada" } }),
        )
        .mount(&server)
        .await;
        answer(
            "/v2/teams",
            serde_json::json!({ "teams": [
                { "id": "team_1", "slug": "acme", "limited": false },
                { "id": "team_2", "slug": "other", "limited": true },
            ] }),
        )
        .mount(&server)
        .await;
        answer(
            "/v5/user/tokens/current",
            serde_json::json!({ "token": { "scopes": [{ "type": "team", "teamId": "team_1" }] } }),
        )
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::path("/v8/artifacts/status"))
            .and(wiremock::matchers::query_param("teamId", "team_1"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "enabled" })),
            )
            .mount(&server)
            .await;

        let described = describe_token(&server.uri(), "vcp_token").await.unwrap();

        let acme = Team {
            id: "team_1".into(),
            slug: "acme".into(),
        };
        assert_eq!(described.username, "ada");
        assert_eq!(described.scoped_team, Some(acme.clone()));
        assert_eq!(described.teams, vec![acme]);
        assert_eq!(described.remote_cache.as_deref(), Some("enabled"));
    }

    #[tokio::test]
    async fn every_page_of_teams_is_read_and_a_scoped_team_outside_them_is_looked_up() {
        let server = wiremock::MockServer::start().await;
        let answer = |route: &'static str, body: serde_json::Value| {
            wiremock::Mock::given(wiremock::matchers::path(route))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
        };
        answer(
            "/v2/user",
            serde_json::json!({ "user": { "username": "ada" } }),
        )
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::path("/v2/teams"))
            .and(wiremock::matchers::query_param("until", "42"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "teams": [{ "id": "team_2", "slug": "second" }],
                    "pagination": { "next": null },
                })),
            )
            .mount(&server)
            .await;
        answer(
            "/v2/teams",
            serde_json::json!({
                "teams": [
                    { "id": "team_1", "slug": "first" },
                    { "id": "team_saml", "slug": "saml", "limited": true },
                ],
                "pagination": { "next": 42 },
            }),
        )
        .mount(&server)
        .await;
        answer(
            "/v5/user/tokens/current",
            serde_json::json!({ "token": { "scopes": [{ "type": "team", "teamId": "team_saml" }] } }),
        )
        .mount(&server)
        .await;
        answer(
            "/v2/teams/team_saml",
            serde_json::json!({ "id": "team_saml", "slug": "saml" }),
        )
        .mount(&server)
        .await;

        let described = describe_token(&server.uri(), "vcp_token").await.unwrap();

        let slugs: Vec<_> = described
            .teams
            .iter()
            .map(|team| team.slug.as_str())
            .collect();
        assert_eq!(slugs, ["first", "second"]);
        assert_eq!(
            described.scoped_team,
            Some(Team {
                id: "team_saml".into(),
                slug: "saml".into()
            })
        );
    }

    #[tokio::test]
    async fn a_token_vercel_refuses_says_so() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "forbidden", "message": "Not authorized", "invalidToken": true }
            })))
            .mount(&server)
            .await;

        let error = describe_token(&server.uri(), "vcp_revoked")
            .await
            .unwrap_err();

        assert_eq!(
            error,
            ApiError::Refused("the token isn't valid or has expired".into())
        );
    }
}
