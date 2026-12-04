//! The browser login: OAuth 2.0 device authorization (RFC 8628) with LPM's
//! "Sign in with Vercel" app, and the session it leaves, whose access token
//! lasts an hour and whose refresh token works once.

use super::{StoredLogin, client, read_capped};
use secrecy::{ExposeSecret, SecretString};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// LPM's "Sign in with Vercel" app.
// Blocked: Vercel's Remote Cache permission for "Sign in with Vercel" apps is in private beta. Tracked at https://github.com/lpm-dev/rust-client/issues/1470.
const CLIENT_ID: Option<&str> = None;
/// The client ID of another "Sign in with Vercel" app, to try the browser
/// login before LPM's own app has one.
pub(crate) const CLIENT_ID_OVERRIDE: &str = "LPM_VERCEL_OAUTH_CLIENT_ID";
const SCOPE: &str = "openid profile email offline_access";
const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// An access token this close to expiring is refreshed before a request.
/// Five minutes, so a clock a little behind Vercel's still refreshes in time:
/// Vercel refuses an expired token with 403, which no request retries.
const REFRESH_AHEAD_SECONDS: u64 = 5 * 60;
/// RFC 8628's waits when Vercel names none, and its step for `slow_down`.
const DEFAULT_EXPIRY: Duration = Duration::from_secs(600);
const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
/// An `interval` of 0 would ask for the tokens in a tight loop.
const MIN_INTERVAL: Duration = Duration::from_secs(1);
const CODE_EXPIRED: &str =
    "the login code expired before it was approved; run `lpm login --vercel` again";

/// The browser login's app, or None while LPM has none to offer.
pub(crate) fn client_id() -> Option<String> {
    std::env::var(CLIENT_ID_OVERRIDE)
        .ok()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .or_else(|| CLIENT_ID.map(ToOwned::to_owned))
}

/// A login waiting for the user to approve `user_code` at `verification_uri`.
pub(crate) struct DeviceLogin {
    device_code: SecretString,
    pub(crate) user_code: String,
    pub(crate) verification_uri: String,
    pub(crate) verification_uri_complete: Option<String>,
    expires_in: Duration,
    interval: Duration,
}

/// What a token request gives: an access token, the refresh token to rotate
/// it with, and when the access token expires, in Unix seconds.
pub(crate) struct Tokens {
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_at: u64,
}

/// Asks Vercel for a code the user approves in the browser.
pub(crate) async fn start_device_login(base: &str, client_id: &str) -> Result<DeviceLogin, String> {
    let response = post_form(
        format!("{base}/login/oauth/device-authorization"),
        &[("client_id", client_id), ("scope", SCOPE)],
    )?
    .send()
    .await
    .map_err(|error| {
        format!(
            "Vercel can't be reached: {}",
            lpm_http::display_error(&error)
        )
    })?;
    let status = response.status();
    let body: serde_json::Value =
        serde_json::from_slice(&read_capped(response).await?).unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "Vercel refused to start the login: {}",
            oauth_error(status, &body)
        ));
    }
    let field = |name: &str| {
        body[name]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| format!("Vercel's login answer has no {name}"))
    };
    let seconds =
        |name: &str, default: Duration| body[name].as_u64().map_or(default, Duration::from_secs);
    // The address is opened in the browser, so only a web page will do.
    let page = |uri: String| {
        if crate::release_lookup::accept_override(&uri) {
            Ok(uri)
        } else {
            Err("Vercel's login answer names a page that isn't an HTTPS address".to_string())
        }
    };
    Ok(DeviceLogin {
        device_code: SecretString::from(field("device_code")?),
        user_code: field("user_code")?,
        verification_uri: page(field("verification_uri")?)?,
        verification_uri_complete: body["verification_uri_complete"]
            .as_str()
            .map(|uri| page(uri.to_owned()))
            .transpose()?,
        expires_in: seconds("expires_in", DEFAULT_EXPIRY),
        interval: seconds("interval", DEFAULT_INTERVAL).max(MIN_INTERVAL),
    })
}

/// Waits for the user to approve `login`.
pub(crate) async fn finish_device_login(
    base: &str,
    client_id: &str,
    login: &DeviceLogin,
) -> Result<Tokens, String> {
    let form = [
        ("grant_type", DEVICE_CODE_GRANT),
        ("device_code", login.device_code.expose_secret()),
        ("client_id", client_id),
    ];
    poll_device_login(login.expires_in, login.interval, || {
        token_request(base, &form)
    })
    .await
}

/// Asks for the tokens every `interval` as RFC 8628 says, five seconds more
/// each time Vercel asks to slow down, until the code expires.
async fn poll_device_login<F, Fut>(
    expires_in: Duration,
    mut interval: Duration,
    mut ask: F,
) -> Result<Tokens, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TokenAnswer, String>>,
{
    let deadline = tokio::time::Instant::now() + expires_in;
    loop {
        tokio::time::sleep(interval).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(CODE_EXPIRED.into());
        }
        match ask().await? {
            TokenAnswer::Tokens(tokens) => return Ok(tokens),
            TokenAnswer::Refused(code) => match code.as_str() {
                "authorization_pending" => {}
                "slow_down" => interval += SLOW_DOWN_STEP,
                "access_denied" => return Err("the login was denied in the browser".into()),
                "expired_token" => return Err(CODE_EXPIRED.into()),
                other => return Err(format!("Vercel refused the login: {other}")),
            },
        }
    }
}

enum TokenAnswer {
    Tokens(Tokens),
    /// The OAuth `error` code of a refused token request.
    Refused(String),
}

async fn token_request(base: &str, form: &[(&str, &str)]) -> Result<TokenAnswer, String> {
    let response = post_form(format!("{base}/login/oauth/token"), form)?
        .send()
        .await
        .map_err(|error| {
            format!(
                "Vercel can't be reached: {}",
                lpm_http::display_error(&error)
            )
        })?;
    let status = response.status();
    let body: serde_json::Value =
        serde_json::from_slice(&read_capped(response).await?).unwrap_or_default();
    if status.is_success() {
        let access_token = body["access_token"]
            .as_str()
            .ok_or("Vercel's token answer has no access_token")?
            .to_owned();
        let expires_in = body["expires_in"].as_u64().unwrap_or(3600);
        return Ok(TokenAnswer::Tokens(Tokens {
            access_token,
            refresh_token: body["refresh_token"].as_str().map(ToOwned::to_owned),
            expires_at: now().saturating_add(expires_in),
        }));
    }
    match body["error"].as_str() {
        Some(code) if status.is_client_error() => Ok(TokenAnswer::Refused(code.to_owned())),
        _ => Err(format!(
            "Vercel's token request failed: {}",
            oauth_error(status, &body)
        )),
    }
}

/// Why a refresh failed: Vercel no longer takes the login, or it couldn't be asked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RefreshError {
    Rejected,
    Failed(String),
}

async fn refresh(base: &str, client_id: &str, refresh_token: &str) -> Result<Tokens, RefreshError> {
    match token_request(
        base,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
    )
    .await
    {
        Ok(TokenAnswer::Tokens(tokens)) => Ok(tokens),
        Ok(TokenAnswer::Refused(code)) if code == "invalid_grant" => Err(RefreshError::Rejected),
        Ok(TokenAnswer::Refused(code)) => Err(RefreshError::Failed(format!(
            "Vercel refused to refresh the login: {code}"
        ))),
        Err(error) => Err(RefreshError::Failed(error)),
    }
}

/// Revokes `token` (RFC 7009), as `lpm logout --vercel` does with a browser
/// login's refresh token, which ends its access tokens too.
pub(crate) async fn revoke(base: &str, client_id: &str, token: &str) -> Result<(), String> {
    let response = post_form(
        format!("{base}/login/oauth/token/revoke"),
        &[("token", token), ("client_id", client_id)],
    )?
    .send()
    .await
    .map_err(|error| {
        format!(
            "Vercel can't be reached: {}",
            lpm_http::display_error(&error)
        )
    })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let body: serde_json::Value =
        serde_json::from_slice(&read_capped(response).await?).unwrap_or_default();
    Err(format!(
        "Vercel didn't revoke the login: {}",
        oauth_error(status, &body)
    ))
}

/// POSTs `fields` URL-encoded, as OAuth's endpoints take them.
fn post_form(url: String, fields: &[(&str, &str)]) -> Result<reqwest::RequestBuilder, String> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    Ok(client()?
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body))
}

fn oauth_error(status: reqwest::StatusCode, body: &serde_json::Value) -> String {
    match (body["error"].as_str(), body["error_description"].as_str()) {
        (Some(code), Some(description)) => format!("{code}: {description}"),
        (Some(code), None) => code.to_owned(),
        _ => super::refusal(status, body),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn expires_soon(expires_at: u64) -> bool {
    now().saturating_add(REFRESH_AHEAD_SECONDS) >= expires_at
}

/// The access token remote cache requests send from a browser login,
/// refreshed shortly before it expires. Each refresh runs under a lock every
/// LPM process takes and reads the stored login again first, so two
/// processes never both spend the one refresh token.
pub(crate) struct OauthSession {
    base: String,
    current: tokio::sync::Mutex<(SecretString, u64)>,
}

impl OauthSession {
    pub(crate) fn new(base: String, access_token: String, expires_at: u64) -> Self {
        Self {
            base,
            current: tokio::sync::Mutex::new((SecretString::from(access_token), expires_at)),
        }
    }

    pub(crate) async fn bearer(&self) -> Result<String, String> {
        let mut current = self.current.lock().await;
        if !expires_soon(current.1) {
            return Ok(current.0.expose_secret().to_owned());
        }
        let (token, expires_at) = refresh_stored(&self.base, None).await?;
        *current = (SecretString::from(token.clone()), expires_at);
        Ok(token)
    }

    /// A new access token after Vercel refused `rejected`, the one a request
    /// sent. A request refused alongside it finds it already replaced, here
    /// or by another process, and takes the replacement.
    pub(crate) async fn refresh_after_rejection(
        &self,
        rejected: &str,
    ) -> Result<Option<String>, String> {
        let mut current = self.current.lock().await;
        if current.0.expose_secret() != rejected {
            return Ok(Some(current.0.expose_secret().to_owned()));
        }
        let (token, expires_at) = refresh_stored(&self.base, Some(rejected)).await?;
        *current = (SecretString::from(token.clone()), expires_at);
        Ok(Some(token))
    }
}

/// The stored browser login's access token, refreshed and stored again
/// under the login lock unless another process already did so meanwhile.
/// An access token Vercel `rejected` is refreshed however long it has left.
async fn refresh_stored(base: &str, rejected: Option<&str>) -> Result<(String, u64), String> {
    super::with_login_lock(refresh_stored_locked(base, rejected)).await
}

async fn refresh_stored_locked(
    base: &str,
    rejected: Option<&str>,
) -> Result<(String, u64), String> {
    refresh_stored_locked_with(base, rejected, super::store_login).await
}

/// A refresh spends the stored refresh token, so its new tokens are this
/// run's even when `store` fails to save them for the next run.
async fn refresh_stored_locked_with(
    base: &str,
    rejected: Option<&str>,
    store: impl FnOnce(&StoredLogin) -> Result<lpm_auth::AuthStorageBackend, String>,
) -> Result<(String, u64), String> {
    let Some((
        StoredLogin::Oauth {
            access_token,
            expires_at,
            refresh_token,
            client_id,
            account,
        },
        _,
    )) = super::stored_login()?
    else {
        return Err("the Vercel browser login was removed; run `lpm login --vercel`".into());
    };
    if !expires_soon(expires_at) && rejected != Some(access_token.as_str()) {
        return Ok((access_token, expires_at));
    }
    let tokens = refresh(base, &client_id, &refresh_token)
        .await
        .map_err(|error| match error {
            RefreshError::Rejected => {
                "the Vercel login expired or was revoked; run `lpm login --vercel` again"
                    .to_string()
            }
            RefreshError::Failed(message) => message,
        })?;
    let refreshed = StoredLogin::Oauth {
        access_token: tokens.access_token.clone(),
        expires_at: tokens.expires_at,
        refresh_token: tokens.refresh_token.unwrap_or(refresh_token),
        client_id,
        account,
    };
    if let Err(error) = store(&refreshed) {
        crate::install_ui::warn_untrusted(&format!(
            "the refreshed Vercel login couldn't be saved ({error}); this run goes on with it, and the next needs `lpm login --vercel` again"
        ));
    }
    Ok((tokens.access_token, tokens.expires_at))
}

#[cfg(test)]
mod tests {
    use super::super::{Account, store_login, stored_login};
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn device_login(interval: u64, expires_in: u64) -> DeviceLogin {
        DeviceLogin {
            device_code: SecretString::from("device-code".to_string()),
            user_code: "ABCD-EFGH".into(),
            verification_uri: "https://vercel.com/device".into(),
            verification_uri_complete: None,
            expires_in: Duration::from_secs(expires_in),
            interval: Duration::from_secs(interval),
        }
    }

    /// Answers each device-code token request with the next of `answers`.
    struct TokenAnswers {
        answers: Vec<wiremock::ResponseTemplate>,
        asked: Arc<AtomicUsize>,
    }

    impl wiremock::Respond for TokenAnswers {
        fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let index = self.asked.fetch_add(1, Ordering::SeqCst);
            self.answers[index.min(self.answers.len() - 1)].clone()
        }
    }

    fn refused(code: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({ "error": code }))
    }

    fn granted(access: &str, refresh: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": access,
            "refresh_token": refresh,
            "expires_in": 3600,
            "token_type": "Bearer",
        }))
    }

    async fn token_endpoint(
        answers: Vec<wiremock::ResponseTemplate>,
    ) -> (wiremock::MockServer, Arc<AtomicUsize>) {
        let server = wiremock::MockServer::start().await;
        let asked = Arc::new(AtomicUsize::new(0));
        wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
            .respond_with(TokenAnswers {
                answers,
                asked: Arc::clone(&asked),
            })
            .mount(&server)
            .await;
        (server, asked)
    }

    #[tokio::test]
    async fn a_device_login_starts_with_the_code_the_user_approves() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/login/oauth/device-authorization",
        ))
        .and(wiremock::matchers::body_string_contains(
            "client_id=cl_test",
        ))
        .and(wiremock::matchers::body_string_contains("offline_access"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "device-code",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://vercel.com/device",
                "verification_uri_complete": "https://vercel.com/device?code=ABCD-EFGH",
                "expires_in": 900,
                "interval": 5,
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

        let login = start_device_login(&server.uri(), "cl_test").await.unwrap();

        assert_eq!(login.user_code, "ABCD-EFGH");
        assert_eq!(
            login.verification_uri_complete.as_deref(),
            Some("https://vercel.com/device?code=ABCD-EFGH")
        );
        assert_eq!(login.expires_in, Duration::from_secs(900));
        assert_eq!(login.interval, Duration::from_secs(5));
    }

    /// The token requests' answers, in turn, and how many were asked.
    fn answers(
        answers: Vec<TokenAnswer>,
    ) -> (
        impl FnMut() -> std::future::Ready<Result<TokenAnswer, String>>,
        Arc<AtomicUsize>,
    ) {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let mut answers = std::collections::VecDeque::from(answers);
        let ask = move || {
            counted.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(answers
                .pop_front()
                .unwrap_or_else(|| TokenAnswer::Refused("authorization_pending".into()))))
        };
        (ask, asked)
    }

    fn pending(code: &str) -> TokenAnswer {
        TokenAnswer::Refused(code.into())
    }

    fn tokens(access: &str) -> TokenAnswer {
        TokenAnswer::Tokens(Tokens {
            access_token: access.into(),
            refresh_token: None,
            expires_at: 0,
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_login_waits_while_pending_and_slows_down_when_asked() {
        let (ask, asked) = answers(vec![
            pending("authorization_pending"),
            pending("slow_down"),
            tokens("vca_access"),
        ]);
        let started = tokio::time::Instant::now();

        let granted =
            poll_device_login(Duration::from_secs(600), Duration::from_secs(5), ask).await;

        assert_eq!(granted.unwrap().access_token, "vca_access");
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        assert_eq!(started.elapsed(), Duration::from_secs(5 + 5 + 10));
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_login_ends_when_denied_or_once_its_code_expires() {
        let (ask, _) = answers(vec![pending("access_denied")]);
        assert_eq!(
            poll_device_login(Duration::from_secs(600), Duration::from_secs(5), ask)
                .await
                .err()
                .as_deref(),
            Some("the login was denied in the browser")
        );

        let (ask, asked) = answers(vec![]);
        assert_eq!(
            poll_device_login(Duration::from_secs(12), Duration::from_secs(5), ask)
                .await
                .err()
                .as_deref(),
            Some(CODE_EXPIRED)
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            2,
            "asked at 5 s and 10 s, not at 15 s"
        );
    }

    #[tokio::test]
    async fn a_device_login_asks_for_its_tokens_with_the_device_code() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/x-www-form-urlencoded",
            ))
            .and(wiremock::matchers::body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
            ))
            .and(wiremock::matchers::body_string_contains(
                "device_code=device-code",
            ))
            .and(wiremock::matchers::body_string_contains(
                "client_id=cl_test",
            ))
            .respond_with(granted("vca_access", "vcr_refresh"))
            .expect(1)
            .mount(&server)
            .await;
        let login = DeviceLogin {
            interval: Duration::from_millis(10),
            ..device_login(5, 600)
        };

        let tokens = finish_device_login(&server.uri(), "cl_test", &login)
            .await
            .unwrap();

        assert_eq!(tokens.access_token, "vca_access");
        assert_eq!(tokens.refresh_token.as_deref(), Some("vcr_refresh"));
        assert!(tokens.expires_at >= now() + 3590);
    }

    fn isolated_logins() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
        ]);
        (home, env)
    }

    fn store_oauth(access: &str, expires_at: u64, refresh: &str) {
        store_login(&StoredLogin::Oauth {
            access_token: access.into(),
            expires_at,
            refresh_token: refresh.into(),
            client_id: "cl_test".into(),
            account: Account {
                username: "ada".into(),
                team: None,
            },
        })
        .unwrap();
    }

    fn stored_tokens() -> (String, String) {
        match stored_login().unwrap().unwrap().0 {
            StoredLogin::Oauth {
                access_token,
                refresh_token,
                ..
            } => (access_token, refresh_token),
            StoredLogin::Token { .. } => panic!("the login is still a browser login"),
        }
    }

    #[test]
    fn a_session_refreshes_an_expiring_token_once_and_stores_the_rotated_refresh_token() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, asked) = runtime.block_on(token_endpoint(vec![granted("vca_new", "vcr_new")]));
        store_oauth("vca_old", now() + 30, "vcr_old");
        let session = OauthSession::new(server.uri(), "vca_old".into(), now() + 30);

        let first = runtime.block_on(session.bearer()).unwrap();
        let second = runtime.block_on(session.bearer()).unwrap();

        assert_eq!((first.as_str(), second.as_str()), ("vca_new", "vca_new"));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(stored_tokens(), ("vca_new".into(), "vcr_new".into()));
        let body = runtime.block_on(server.received_requests()).unwrap()[0]
            .body
            .clone();
        assert!(String::from_utf8_lossy(&body).contains("refresh_token=vcr_old"));
    }

    #[test]
    fn a_session_takes_the_token_another_process_already_refreshed() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, asked) =
            runtime.block_on(token_endpoint(vec![granted("vca_mine", "vcr_mine")]));
        store_oauth("vca_peer", now() + 3600, "vcr_peer");
        let session = OauthSession::new(server.uri(), "vca_old".into(), now() + 10);

        assert_eq!(runtime.block_on(session.bearer()).unwrap(), "vca_peer");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "the peer's refresh token isn't spent again"
        );
        assert_eq!(
            runtime
                .block_on(session.refresh_after_rejection("vca_peer"))
                .unwrap()
                .as_deref(),
            Some("vca_mine"),
            "a token Vercel refused is refreshed however long it has left"
        );
        assert_eq!(stored_tokens(), ("vca_mine".into(), "vcr_mine".into()));
    }

    #[test]
    fn requests_refused_together_refresh_the_token_they_sent_once() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, asked) = runtime.block_on(token_endpoint(vec![granted("vca_new", "vcr_new")]));
        store_oauth("vca_old", now() + 3600, "vcr_old");
        let session = OauthSession::new(server.uri(), "vca_old".into(), now() + 3600);

        let (first, second) = runtime.block_on(async {
            tokio::join!(
                session.refresh_after_rejection("vca_old"),
                session.refresh_after_rejection("vca_old")
            )
        });

        assert_eq!(first.unwrap().as_deref(), Some("vca_new"));
        assert_eq!(second.unwrap().as_deref(), Some("vca_new"));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(stored_tokens(), ("vca_new".into(), "vcr_new".into()));
    }

    #[test]
    fn a_logout_waits_for_a_refresh_in_flight_and_revokes_what_it_stored() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![
            granted("vca_new", "vcr_new").set_delay(Duration::from_millis(500)),
        ]));
        runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token/revoke"))
                .respond_with(wiremock::ResponseTemplate::new(200))
                .mount(&server),
        );
        store_oauth("vca_old", now() + 30, "vcr_old");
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
            crate::commands::logout::revoke_and_clear_vercel_login_at(&server.uri(), true)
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

    #[test]
    fn a_refresh_that_cant_be_saved_still_gives_this_run_its_new_token() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![granted("vca_new", "vcr_new")]));
        store_oauth("vca_old", now(), "vcr_old");

        let refreshed = runtime.block_on(refresh_stored_locked_with(&server.uri(), None, |_| {
            Err("the keychain is locked".into())
        }));

        assert_eq!(refreshed.unwrap().0, "vca_new");
    }

    #[tokio::test]
    async fn a_device_login_opens_only_a_web_page_and_asks_at_most_once_a_second() {
        let answer = |uri: &str, interval: u64| {
            serde_json::json!({
                "device_code": "device-code",
                "user_code": "ABCD-EFGH",
                "verification_uri": uri,
                "expires_in": 900,
                "interval": interval,
            })
        };
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/login/oauth/device-authorization",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(answer("https://vercel.com/device", 0)),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/login/oauth/device-authorization",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(answer("file:///etc/passwd", 5)),
        )
        .mount(&server)
        .await;

        let login = start_device_login(&server.uri(), "cl_test").await.unwrap();
        assert_eq!(login.interval, Duration::from_secs(1));

        assert_eq!(
            start_device_login(&server.uri(), "cl_test")
                .await
                .err()
                .as_deref(),
            Some("Vercel's login answer names a page that isn't an HTTPS address")
        );
    }

    #[test]
    fn a_refresh_vercel_rejects_asks_for_a_new_login_and_keeps_the_stored_one() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![refused("invalid_grant")]));
        store_oauth("vca_old", now(), "vcr_old");
        let session = OauthSession::new(server.uri(), "vca_old".into(), now());

        assert_eq!(
            runtime.block_on(session.bearer()).err().as_deref(),
            Some("the Vercel login expired or was revoked; run `lpm login --vercel` again")
        );
        assert_eq!(stored_tokens(), ("vca_old".into(), "vcr_old".into()));
    }

    #[test]
    fn another_app_s_client_id_turns_the_browser_login_on_ahead_of_lpm_s_own() {
        {
            let _env = crate::test_env::ScopedEnv::update([(CLIENT_ID_OVERRIDE, None)]);
            assert_eq!(client_id(), CLIENT_ID.map(ToOwned::to_owned));
        }
        let _env =
            crate::test_env::ScopedEnv::update([(CLIENT_ID_OVERRIDE, Some(" cl_try ".into()))]);
        assert_eq!(client_id().as_deref(), Some("cl_try"));
    }
}
