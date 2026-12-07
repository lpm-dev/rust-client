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
    /// Vercel has nothing at that path for this credential.
    NotFound(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(message) | Self::Refused(message) | Self::NotFound(message) => {
                f.write_str(message)
            }
        }
    }
}

/// The environment variable that hands LPM a Vercel access token for
/// Vercel's REST API, as it does Vercel's own CLI.
pub(crate) const TOKEN_ENV: &str = "VERCEL_TOKEN";

/// A credential for Vercel's REST API: an access token sent as it is, or a
/// browser login's session, whose access token is refreshed shortly before
/// it expires and once more after Vercel turns it down.
pub(crate) enum ApiCredential {
    Token(String),
    BrowserLogin(oauth::OauthSession),
}

impl ApiCredential {
    /// The credential `login` holds, for Vercel's own API only.
    pub(crate) fn from_login(login: StoredLogin) -> Self {
        match login {
            StoredLogin::Token { token, .. } => Self::Token(token),
            StoredLogin::Oauth {
                access_token,
                expires_at,
                ..
            } => Self::BrowserLogin(oauth::OauthSession::new(
                API.to_owned(),
                access_token,
                expires_at,
            )),
        }
    }

    async fn bearer(&self) -> Result<String, ApiError> {
        match self {
            Self::Token(token) => Ok(token.clone()),
            Self::BrowserLogin(session) => session.bearer().await.map_err(ApiError::Refused),
        }
    }

    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<String>, ApiError> {
        match self {
            Self::Token(_) => Ok(None),
            Self::BrowserLogin(session) => session
                .refresh_after_rejection(rejected)
                .await
                .map_err(ApiError::Refused),
        }
    }
}

/// `VERCEL_TOKEN` for `base`, else the login `lpm login --vercel` stored,
/// which goes only to Vercel's own API; `None` when there is neither, or
/// only a stored login while `LPM_VERCEL_API_URL` points elsewhere.
pub(crate) fn api_credential(base: &str) -> Result<Option<ApiCredential>, String> {
    if let Some(token) = std::env::var(TOKEN_ENV)
        .ok()
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty())
    {
        if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "{TOKEN_ENV} must be a Vercel access token: printable ASCII with no spaces"
            ));
        }
        return Ok(Some(ApiCredential::Token(token)));
    }
    if takes_stored_login(base).is_err() {
        return Ok(None);
    }
    Ok(stored_login()?.map(|(login, _)| ApiCredential::from_login(login)))
}

/// GETs `path` from Vercel's API at `base` with `credential`, and once more
/// with a fresh access token when Vercel turns down a browser login's.
pub(crate) async fn get_json_with(
    base: &str,
    path: &str,
    credential: &ApiCredential,
) -> Result<serde_json::Value, ApiError> {
    let bearer = credential.bearer().await?;
    match get_json_answer(base, path, &bearer).await? {
        Answer::Rejected(refusal) => match credential.refresh_after_rejection(&bearer).await? {
            Some(fresh) => match get_json_answer(base, path, &fresh).await? {
                Answer::Rejected(refusal) => Err(ApiError::Refused(refusal)),
                Answer::Done(result) => result,
            },
            None => Err(ApiError::Refused(refusal)),
        },
        Answer::Done(result) => result,
    }
}

/// How a request names the team it acts for: by ID, or by the slug people
/// know it by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TeamSelector<'a> {
    Id(&'a str),
    Slug(&'a str),
}

impl TeamSelector<'_> {
    fn query(self) -> String {
        match self {
            Self::Id(id) => format!("teamId={}", urlencoding::encode(id)),
            Self::Slug(slug) => format!("slug={}", urlencoding::encode(slug)),
        }
    }
}

/// A project as Vercel's API describes it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Project {
    pub(crate) id: String,
    pub(crate) name: String,
    /// The ID of the team that owns it.
    pub(crate) account_id: String,
}

/// The project `project`, an ID or a name, of `team`.
pub(crate) async fn project(
    base: &str,
    credential: &ApiCredential,
    project: &str,
    team: TeamSelector<'_>,
) -> Result<Project, ApiError> {
    let path = format!(
        "/v9/projects/{}?{}",
        urlencoding::encode(project),
        team.query()
    );
    let answer = get_json_with(base, &path, credential).await?;
    Ok(Project {
        id: answer_field(&answer, "id", "project")?,
        name: answer_field(&answer, "name", "project")?,
        account_id: answer_field(&answer, "accountId", "project")?,
    })
}

/// A custom environment of a project as Vercel's API describes it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CustomEnvironment {
    pub(crate) id: String,
    pub(crate) slug: String,
}

/// The custom environment `environment`, an ID or a name, of the project
/// `project_id` that `team_id` owns.
pub(crate) async fn custom_environment(
    base: &str,
    credential: &ApiCredential,
    project_id: &str,
    environment: &str,
    team_id: &str,
) -> Result<CustomEnvironment, ApiError> {
    let path = format!(
        "/v9/projects/{}/custom-environments/{}?{}",
        urlencoding::encode(project_id),
        urlencoding::encode(environment),
        TeamSelector::Id(team_id).query()
    );
    let answer = get_json_with(base, &path, credential).await?;
    Ok(CustomEnvironment {
        id: answer_field(&answer, "id", "custom environment")?,
        slug: answer_field(&answer, "slug", "custom environment")?,
    })
}

fn answer_field(answer: &serde_json::Value, field: &str, what: &str) -> Result<String, ApiError> {
    answer[field]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| ApiError::Refused(format!("Vercel's answer for the {what} has no {field}")))
}

/// Vercel's answer to one request: a bearer it rejected, which a fresh one
/// may fix, or what the request comes to.
enum Answer {
    Rejected(String),
    Done(Result<serde_json::Value, ApiError>),
}

async fn get_json_answer(base: &str, path: &str, token: &str) -> Result<Answer, ApiError> {
    let (status, json) = get_json_status(base, path, token).await?;
    if status.is_success() {
        return Ok(Answer::Done(Ok(json)));
    }
    let refusal = refusal(status, &json);
    if status == reqwest::StatusCode::UNAUTHORIZED
        || json["error"]["invalidToken"].as_bool() == Some(true)
    {
        return Ok(Answer::Rejected(refusal));
    }
    Ok(Answer::Done(Err(
        if status == reqwest::StatusCode::NOT_FOUND {
            ApiError::NotFound(refusal)
        } else {
            ApiError::Refused(refusal)
        },
    )))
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
    let (status, json) = get_json_status(base, path, token).await?;
    if status.is_success() {
        return Ok(json);
    }
    Err(ApiError::Refused(refusal(status, &json)))
}

async fn get_json_status(
    base: &str,
    path: &str,
    token: &str,
) -> Result<(reqwest::StatusCode, serde_json::Value), ApiError> {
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
    Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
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

    /// An LPM home of its own, with file-backed credentials, and `VERCEL_TOKEN`
    /// set to `token` or unset.
    fn isolated_home(token: Option<&str>) -> (crate::test_env::ScopedEnv, tempfile::TempDir) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            (TOKEN_ENV, token.map(Into::into)),
        ]);
        (env, home)
    }

    fn fresh_until() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600
    }

    fn token_of(credential: Option<ApiCredential>) -> Option<String> {
        match credential {
            Some(ApiCredential::Token(token)) => Some(token),
            Some(ApiCredential::BrowserLogin(_)) => Some("browser login".into()),
            None => None,
        }
    }

    #[test]
    fn vercel_token_comes_before_the_stored_login_for_any_api() {
        let (_env, _home) = isolated_home(Some(" vcp_env "));
        store_login(&StoredLogin::Token {
            token: "vcp_stored".into(),
            account: Account {
                username: "ada".into(),
                team: None,
            },
        })
        .unwrap();

        assert_eq!(
            token_of(api_credential(API).unwrap()).as_deref(),
            Some("vcp_env")
        );
        assert_eq!(
            token_of(api_credential("http://127.0.0.1:9").unwrap()).as_deref(),
            Some("vcp_env")
        );
    }

    #[test]
    fn a_stored_login_goes_only_to_vercel_s_own_api() {
        let (_env, _home) = isolated_home(None);
        store_login(&StoredLogin::Token {
            token: "vcp_stored".into(),
            account: Account {
                username: "ada".into(),
                team: None,
            },
        })
        .unwrap();

        assert_eq!(
            token_of(api_credential(API).unwrap()).as_deref(),
            Some("vcp_stored")
        );
        assert_eq!(
            token_of(api_credential("http://127.0.0.1:9").unwrap()),
            None
        );
    }

    #[test]
    fn a_vercel_token_a_header_cant_carry_is_refused() {
        let (_env, _home) = isolated_home(Some("vcp_a\u{7}b"));

        let error = api_credential(API).err().unwrap();

        assert!(error.contains(TOKEN_ENV), "{error}");
    }

    #[tokio::test]
    async fn a_project_is_looked_up_for_the_team_its_slug_or_id_names() {
        let server = wiremock::MockServer::start().await;
        for (query, value) in [("slug", "acme"), ("teamId", "team_1")] {
            wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
                .and(wiremock::matchers::query_param(query, value))
                .and(wiremock::matchers::header(
                    "authorization",
                    "Bearer vcp_token",
                ))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team_1" }),
                ))
                .expect(1)
                .mount(&server)
                .await;
        }
        let credential = ApiCredential::Token("vcp_token".into());

        for team in [TeamSelector::Slug("acme"), TeamSelector::Id("team_1")] {
            assert_eq!(
                project(&server.uri(), &credential, "web", team)
                    .await
                    .unwrap(),
                Project {
                    id: "prj_1".into(),
                    name: "web".into(),
                    account_id: "team_1".into(),
                }
            );
        }
    }

    #[tokio::test]
    async fn a_custom_environment_is_looked_up_by_name_under_its_project_and_team() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/v9/projects/prj_1/custom-environments/staging",
        ))
        .and(wiremock::matchers::query_param("teamId", "team_1"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "env_9", "slug": "staging" })),
        )
        .expect(1)
        .mount(&server)
        .await;

        let environment = custom_environment(
            &server.uri(),
            &ApiCredential::Token("vcp_token".into()),
            "prj_1",
            "staging",
            "team_1",
        )
        .await
        .unwrap();

        assert_eq!(
            environment,
            CustomEnvironment {
                id: "env_9".into(),
                slug: "staging".into(),
            }
        );
    }

    #[tokio::test]
    async fn a_project_vercel_doesnt_have_is_not_found_rather_than_refused() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(404).set_body_json(
                serde_json::json!({ "error": { "code": "not_found", "message": "Project not found" } }),
            ))
            .mount(&server)
            .await;

        let error = project(
            &server.uri(),
            &ApiCredential::Token("vcp_token".into()),
            "web",
            TeamSelector::Slug("acme"),
        )
        .await
        .unwrap_err();

        assert_eq!(
            error,
            ApiError::NotFound("HTTP 404: Project not found".into())
        );
    }

    #[tokio::test]
    async fn a_token_vercel_turns_down_is_reported_after_one_request() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "forbidden", "message": "Not authorized", "invalidToken": true }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = project(
            &server.uri(),
            &ApiCredential::Token("vcp_revoked".into()),
            "web",
            TeamSelector::Slug("acme"),
        )
        .await
        .unwrap_err();

        assert_eq!(
            error,
            ApiError::Refused("the token isn't valid or has expired".into())
        );
    }

    #[tokio::test]
    async fn a_browser_login_vercel_turns_down_is_refreshed_and_the_request_sent_again() {
        let (_env, _home) = isolated_home(None);
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
            .and(wiremock::matchers::header("authorization", "Bearer vca_old"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "forbidden", "message": "Not authorized", "invalidToken": true }
            })))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer vca_new",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team_1" }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "vca_new",
                    "refresh_token": "vcr_new",
                    "expires_in": 3600,
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let expires_at = fresh_until();
        store_login(&StoredLogin::Oauth {
            access_token: "vca_old".into(),
            expires_at,
            refresh_token: "vcr_old".into(),
            client_id: "cl_test".into(),
            account: Account {
                username: "ada".into(),
                team: None,
            },
        })
        .unwrap();
        let credential = ApiCredential::BrowserLogin(oauth::OauthSession::new(
            server.uri(),
            "vca_old".into(),
            expires_at,
        ));

        let found = project(
            &server.uri(),
            &credential,
            "web",
            TeamSelector::Slug("acme"),
        )
        .await
        .unwrap();

        assert_eq!(found.id, "prj_1");
        server.verify().await;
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
