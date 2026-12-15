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
    token_request_within(base, form, None).await
}

/// [`token_request`] that gives up after `timeout` in place of the Vercel
/// client's own limit.
async fn token_request_within(
    base: &str,
    form: &[(&str, &str)],
    timeout: Option<Duration>,
) -> Result<TokenAnswer, String> {
    let mut request = post_form(format!("{base}/login/oauth/token"), form)?;
    if let Some(timeout) = timeout {
        request = request.timeout(timeout);
    }
    let response = request.send().await.map_err(|error| {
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

/// Refreshes within the exchange limit the process waits out as it exits.
async fn refresh(base: &str, client_id: &str, refresh_token: &str) -> Result<Tokens, RefreshError> {
    refresh_within(
        base,
        client_id,
        refresh_token,
        lpm_auth::REFRESH_EXCHANGE_TIMEOUT,
    )
    .await
}

async fn refresh_within(
    base: &str,
    client_id: &str,
    refresh_token: &str,
    timeout: Duration,
) -> Result<Tokens, RefreshError> {
    match token_request_within(
        base,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
        Some(timeout),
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
        _ => super::refusal(status, body, &[]),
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
    current: std::sync::Arc<tokio::sync::Mutex<CurrentLogin>>,
    refresh_exchanges: &'static lpm_auth::RefreshExchanges,
}

struct CurrentLogin {
    access_token: SecretString,
    expires_at: u64,
    unsaved: Option<UnsavedLogin>,
}

/// A login a refresh got but couldn't store. The refresh token stored with
/// it is spent, so the next refresh spends this one instead, while the
/// store still holds what it replaced: a login stored since, such as a new
/// `lpm login --vercel` in another terminal, takes its place.
#[derive(Clone)]
struct UnsavedLogin {
    login: StoredLogin,
    replaced_refresh_token: String,
}

impl OauthSession {
    pub(crate) fn new(base: String, access_token: String, expires_at: u64) -> Self {
        Self {
            base,
            current: std::sync::Arc::new(tokio::sync::Mutex::new(CurrentLogin {
                access_token: SecretString::from(access_token),
                expires_at,
                unsaved: None,
            })),
            refresh_exchanges: &lpm_auth::VERCEL_LOGIN_REFRESHES,
        }
    }

    /// Counts this session's refreshes on `refresh_exchanges` in place of
    /// the process's own tracker.
    #[cfg(test)]
    pub(crate) fn counting_refreshes_on(
        mut self,
        refresh_exchanges: &'static lpm_auth::RefreshExchanges,
    ) -> Self {
        self.refresh_exchanges = refresh_exchanges;
        self
    }

    pub(crate) async fn bearer(&self) -> Result<String, String> {
        let current = std::sync::Arc::clone(&self.current).lock_owned().await;
        if !expires_soon(current.expires_at) {
            return Ok(current.access_token.expose_secret().to_owned());
        }
        self.refresh_on_its_own_task(current, None).await
    }

    /// A new access token after Vercel refused `rejected`, the one a request
    /// sent. A request refused alongside it finds it already replaced, here
    /// or by another process, and takes the replacement.
    pub(crate) async fn refresh_after_rejection(
        &self,
        rejected: &str,
    ) -> Result<Option<String>, String> {
        let current = std::sync::Arc::clone(&self.current).lock_owned().await;
        if current.access_token.expose_secret() != rejected {
            return Ok(Some(current.access_token.expose_secret().to_owned()));
        }
        self.refresh_on_its_own_task(current, Some(rejected.to_owned()))
            .await
            .map(Some)
    }

    /// Vercel spends the refresh token once it answers, so the refresh runs
    /// on its own task, holding `current` until it's done: a caller that
    /// stops waiting doesn't cut it short, the next caller reuses what it
    /// got, and the process waits for it as it exits.
    async fn refresh_on_its_own_task(
        &self,
        mut current: tokio::sync::OwnedMutexGuard<CurrentLogin>,
        rejected: Option<String>,
    ) -> Result<String, String> {
        let base = self.base.clone();
        let refresh_exchanges = self.refresh_exchanges;
        let refreshing = tokio::spawn(async move {
            let (token, expires_at) = super::with_login_lock(refresh_stored_locked_with(
                &base,
                rejected.as_deref(),
                &mut current.unsaved,
                refresh_exchanges,
                super::store_login,
            ))
            .await?;
            current.access_token = SecretString::from(token.clone());
            current.expires_at = expires_at;
            Ok(token)
        });
        match refreshing.await {
            Ok(refreshed) => refreshed,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => Err(format!(
                "the Vercel login refresh stopped before it finished: {error}"
            )),
        }
    }
}

/// The browser login's access token, refreshed and stored again unless
/// another process already did so meanwhile; the caller holds the login
/// lock. An access token Vercel `rejected` is refreshed however long it has
/// left. A refresh spends the refresh token, so its new tokens are this
/// run's even when `store` fails to save them for the next run: they are
/// kept in `unsaved`, which the next refresh spends while the store still
/// holds the login they replaced.
async fn refresh_stored_locked_with(
    base: &str,
    rejected: Option<&str>,
    unsaved: &mut Option<UnsavedLogin>,
    refresh_exchanges: &'static lpm_auth::RefreshExchanges,
    store: impl FnOnce(&StoredLogin) -> Result<lpm_auth::AuthStorageBackend, String>,
) -> Result<(String, u64), String> {
    let stored = super::stored_login()?.map(|(login, _)| login);
    let stored_refresh_token = match &stored {
        Some(StoredLogin::Oauth { refresh_token, .. }) => Some(refresh_token.clone()),
        _ => None,
    };
    let kept = unsaved.take().filter(|kept| {
        stored_refresh_token.as_deref() == Some(kept.replaced_refresh_token.as_str())
    });
    let replaced_refresh_token = match &kept {
        Some(kept) => kept.replaced_refresh_token.clone(),
        None => stored_refresh_token.unwrap_or_default(),
    };
    let login = match kept {
        Some(kept) => kept.login,
        None => stored.ok_or("the Vercel browser login was removed; run `lpm login --vercel`")?,
    };
    let StoredLogin::Oauth {
        access_token,
        expires_at,
        refresh_token,
        client_id,
        account,
    } = login
    else {
        return Err("the Vercel browser login was removed; run `lpm login --vercel`".into());
    };
    if !expires_soon(expires_at) && rejected != Some(access_token.as_str()) {
        return Ok((access_token, expires_at));
    }
    let exchange = refresh_exchanges
        .begin()
        .map_err(|error| error.to_string())?;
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
    match store(&refreshed) {
        Ok(_) => exchange.stored(),
        Err(error) => {
            crate::install_ui::warn_untrusted(&format!(
                "the refreshed Vercel login couldn't be saved ({error}); this run goes on with it, and the next needs `lpm login --vercel` again"
            ));
            *unsaved = Some(UnsavedLogin {
                login: refreshed,
                replaced_refresh_token,
            });
        }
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
            .block_on(crate::commands::logout::revoke_and_clear_vercel_login_at(
                "http://127.0.0.1:9",
                true,
            ))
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

        let refreshed = runtime.block_on(refresh_stored_locked_with(
            &server.uri(),
            None,
            &mut None,
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            |_| Err("the keychain is locked".into()),
        ));

        assert_eq!(refreshed.unwrap().0, "vca_new");
    }

    #[test]
    fn a_refresh_whose_caller_stops_waiting_still_stores_the_rotated_login() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, asked) = runtime.block_on(token_endpoint(vec![
            granted("vca_new", "vcr_new").set_delay(Duration::from_millis(300)),
        ]));
        store_oauth("vca_old", now() + 30, "vcr_old");
        let session = OauthSession::new(server.uri(), "vca_old".into(), now() + 30);

        let gave_up = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(100), session.bearer()).await
        });
        assert!(gave_up.is_err(), "the caller stops waiting mid-refresh");
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while stored_tokens().1 != "vcr_new" {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the refresh must store the rotated login");
        });

        assert_eq!(stored_tokens(), ("vca_new".into(), "vcr_new".into()));
        assert_eq!(runtime.block_on(session.bearer()).unwrap(), "vca_new");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_exit_waits_for_a_refresh_storing_the_vercel_login() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![
            granted("vca_new", "vcr_new").set_delay(Duration::from_millis(300)),
        ]));
        store_oauth("vca_old", now() + 30, "vcr_old");
        let exchanges: &'static lpm_auth::RefreshExchanges =
            Box::leak(Box::new(lpm_auth::RefreshExchanges::new()));
        let session = Arc::new(
            OauthSession::new(server.uri(), "vca_old".into(), now() + 30)
                .counting_refreshes_on(exchanges),
        );
        let refreshing = {
            let session = Arc::clone(&session);
            runtime.spawn(async move { session.bearer().await })
        };
        runtime.block_on(async {
            while server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let outcome =
            lpm_auth::finish_refreshes_before_exit(&[exchanges], Duration::from_secs(5), || {});

        assert_eq!(outcome, [lpm_auth::RefreshesAtExit::Finished]);
        assert_eq!(stored_tokens(), ("vca_new".into(), "vcr_new".into()));
        assert_eq!(runtime.block_on(refreshing).unwrap().unwrap(), "vca_new");
    }

    #[test]
    fn a_login_that_couldnt_be_stored_is_the_one_the_next_refresh_spends() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![
            granted("vca_new", "vcr_new"),
            granted("vca_newer", "vcr_newer"),
        ]));
        store_oauth("vca_old", now(), "vcr_old");
        let mut unsaved = None;

        let unsaveable = |_: &StoredLogin| Err("the keychain is locked".to_string());
        let first = runtime.block_on(refresh_stored_locked_with(
            &server.uri(),
            None,
            &mut unsaved,
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            unsaveable,
        ));
        assert_eq!(first.unwrap().0, "vca_new");
        let second = runtime.block_on(refresh_stored_locked_with(
            &server.uri(),
            Some("vca_new"),
            &mut unsaved,
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            super::super::store_login,
        ));

        assert_eq!(second.unwrap().0, "vca_newer");
        let requests = runtime.block_on(server.received_requests()).unwrap();
        assert!(String::from_utf8_lossy(&requests[1].body).contains("refresh_token=vcr_new"));
        assert!(unsaved.is_none(), "a stored login is no longer kept aside");
        assert_eq!(stored_tokens(), ("vca_newer".into(), "vcr_newer".into()));
    }

    #[test]
    fn a_kept_login_gives_way_to_a_newer_one_stored_meanwhile() {
        let (_home, _env) = isolated_logins();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (server, _) = runtime.block_on(token_endpoint(vec![
            granted("vca_a2", "vcr_a2"),
            granted("vca_b2", "vcr_b2"),
        ]));
        store_oauth("vca_a", now(), "vcr_a");
        let mut unsaved = None;
        let first = runtime.block_on(refresh_stored_locked_with(
            &server.uri(),
            None,
            &mut unsaved,
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            |_| Err("the keychain is locked".to_string()),
        ));
        assert_eq!(first.unwrap().0, "vca_a2");

        // Another terminal logs in again meanwhile.
        store_oauth("vca_b", now(), "vcr_b");
        let second = runtime.block_on(refresh_stored_locked_with(
            &server.uri(),
            None,
            &mut unsaved,
            &lpm_auth::VERCEL_LOGIN_REFRESHES,
            super::super::store_login,
        ));

        assert_eq!(second.unwrap().0, "vca_b2");
        let requests = runtime.block_on(server.received_requests()).unwrap();
        assert!(String::from_utf8_lossy(&requests[1].body).contains("refresh_token=vcr_b"));
        assert!(unsaved.is_none());
        assert_eq!(stored_tokens(), ("vca_b2".into(), "vcr_b2".into()));
    }

    #[tokio::test]
    async fn a_refresh_gives_up_at_its_own_time_limit() {
        let (server, _) = token_endpoint(vec![
            granted("vca_new", "vcr_new").set_delay(Duration::from_secs(5)),
        ])
        .await;
        let started = std::time::Instant::now();

        let refreshed = refresh_within(
            &server.uri(),
            "cl_test",
            "vcr_old",
            Duration::from_millis(200),
        )
        .await;

        assert!(matches!(refreshed, Err(RefreshError::Failed(_))));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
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
