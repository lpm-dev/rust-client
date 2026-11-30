use crate::install_ui;
use lpm_common::LpmError;
use reqwest::header::HeaderMap;
#[cfg(test)]
use reqwest::header::HeaderValue;
use std::io::IsTerminal;
use std::time::{Duration, Instant};

pub const NPM_AUTH_TYPE_HEADER: &str = "npm-auth-type";
pub const NPM_COMMAND_HEADER: &str = "npm-command";
pub const NPM_AUTH_TYPE_WEB: &str = "web";
pub const NPM_COMMAND_PUBLISH: &str = "publish";
pub const NPM_COMMAND_UNPUBLISH: &str = "unpublish";

const LOGIN_ENDPOINT: &str = "-/v1/login";
const NPM_WEB_AUTH_RESPONSE_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthChallenge {
    pub auth_url: String,
    pub done_url: String,
}

impl WebAuthChallenge {
    fn new(auth_url: &str, done_url: &str, registry_url: &str) -> Result<Self, LpmError> {
        let auth_url = validate_web_auth_url(auth_url, "authUrl")?;
        let done_url = validate_web_auth_url(done_url, "doneUrl")?;
        let registry_url = reqwest::Url::parse(registry_url)
            .map_err(|_| LpmError::Config("the registry URL is not a valid URL".into()))?;
        if !same_origin(&done_url, &registry_url) {
            return Err(LpmError::Registry(
                "registry returned doneUrl outside the registry origin".into(),
            ));
        }
        Ok(Self {
            auth_url: auth_url.to_string(),
            done_url: done_url.to_string(),
        })
    }
}

pub fn terminal_is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

#[cfg(test)]
pub fn npm_web_auth_headers(npm_command: &str) -> HeaderMap {
    let mut headers = HeaderMap::with_capacity(2);
    headers.insert(
        NPM_AUTH_TYPE_HEADER,
        HeaderValue::from_static(NPM_AUTH_TYPE_WEB),
    );
    if let Ok(command) = HeaderValue::from_str(npm_command) {
        headers.insert(NPM_COMMAND_HEADER, command);
    }
    headers
}

pub fn add_npm_web_auth_headers(
    request: reqwest::RequestBuilder,
    npm_command: &str,
) -> reqwest::RequestBuilder {
    request
        .header(NPM_AUTH_TYPE_HEADER, NPM_AUTH_TYPE_WEB)
        .header(NPM_COMMAND_HEADER, npm_command)
}

pub fn parse_web_auth_challenge_from_body(
    body: &serde_json::Value,
    registry_url: &str,
) -> Option<WebAuthChallenge> {
    let auth_url = body.get("authUrl").and_then(|value| value.as_str())?;
    let done_url = body.get("doneUrl").and_then(|value| value.as_str())?;
    WebAuthChallenge::new(auth_url, done_url, registry_url).ok()
}

pub fn parse_web_login_response(
    body: &serde_json::Value,
    registry_url: &str,
) -> Result<WebAuthChallenge, LpmError> {
    let login_url = body.get("loginUrl").and_then(|value| value.as_str());
    let done_url = body.get("doneUrl").and_then(|value| value.as_str());

    match (login_url, done_url) {
        (Some(login_url), Some(done_url)) => {
            WebAuthChallenge::new(login_url, done_url, registry_url)
        }
        _ => Err(LpmError::Registry(
            "registry returned an invalid npm web-login response".into(),
        )),
    }
}

pub async fn fetch_npm_web_login_challenge(
    client: &reqwest::Client,
    registry_url: &str,
) -> Result<WebAuthChallenge, LpmError> {
    let login_url = registry_endpoint(registry_url, LOGIN_ENDPOINT)?;
    let response = client
        .post(login_url.clone())
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header(NPM_AUTH_TYPE_HEADER, NPM_AUTH_TYPE_WEB)
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "npm web login request failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;

    if !same_origin(response.url(), &login_url) {
        return Err(LpmError::Registry(
            "npm web login redirected outside the registry origin".into(),
        ));
    }

    let status = response.status();
    let body = lpm_http::read_body_capped(response, NPM_WEB_AUTH_RESPONSE_MAX_BYTES)
        .await
        .map_err(web_auth_response_error)?;
    if !status.is_success() {
        // The refusal may carry the challenge it withholds, whose URLs hold
        // the login's secrets.
        let challenge = serde_json::from_slice::<serde_json::Value>(&body).ok();
        let challenge_urls = ["loginUrl", "doneUrl"].into_iter().filter_map(|field| {
            challenge
                .as_ref()
                .and_then(|challenge| challenge.get(field))
                .and_then(serde_json::Value::as_str)
        });
        return Err(LpmError::Http {
            status: status.as_u16(),
            message: format!(
                "npm web login failed: {}",
                refusal_summary(status, Some(&body), &request_secrets(challenge_urls))
            ),
        });
    }

    let body: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| LpmError::Registry(format!("npm web login response parse error: {e}")))?;
    parse_web_login_response(&body, registry_url)
}

/// `tls` is the registry client whose `.npmrc` TLS settings the polling
/// requests use.
pub async fn complete_web_auth_challenge(
    tls: &lpm_registry::RegistryClient,
    challenge: &WebAuthChallenge,
    action: &str,
    json_output: bool,
    open_browser: bool,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<String, LpmError> {
    if !json_output {
        install_ui::phase_untrusted(&format!("Authenticate with npm to {action}"));
        println!(
            "{}",
            crate::install_ui::terminal_line!("  {}", install_ui::bold(&challenge.auth_url))
        );
    }

    if open_browser
        && let Err(e) = lpm_common::browser::open(&challenge.auth_url)
        && !json_output
    {
        install_ui::warn_untrusted(&format!(
            "Could not open browser automatically: {e}. Open the URL above manually."
        ));
    }

    if !json_output {
        install_ui::phase("Waiting for browser authentication");
    }

    poll_for_web_auth_token(tls, challenge, timeout, poll_interval).await
}

/// How long the user has to approve an lpm.dev request in the browser.
const LPM_APPROVAL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const LPM_APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Has the user approve an lpm.dev request in the browser, with their
/// passkey or authenticator: shows and opens `auth_url`, then waits on
/// `done_url` for the one-time token the request is sent with.
pub async fn complete_lpm_browser_approval(
    tls: &lpm_registry::RegistryClient,
    auth_url: &str,
    done_url: &str,
    registry_url: &str,
    action: &str,
) -> Result<String, LpmError> {
    let challenge = WebAuthChallenge::new(auth_url, done_url, registry_url)?;
    install_ui::settle_spinner();
    install_ui::phase_untrusted(&format!("Approve in your browser to {action}"));
    // Standard output is the command's answer, which `--json` callers parse.
    eprintln!(
        "{}",
        crate::install_ui::terminal_line!("  {}", install_ui::bold(&challenge.auth_url))
    );
    if terminal_is_interactive()
        && let Err(e) = lpm_common::browser::open(&challenge.auth_url)
    {
        install_ui::warn_untrusted(&format!(
            "Could not open browser automatically: {e}. Open the URL above manually."
        ));
    }
    install_ui::phase("Waiting for your approval");
    poll_for_token(
        tls,
        &challenge,
        LPM_APPROVAL_TIMEOUT,
        LPM_APPROVAL_POLL_INTERVAL,
        "browser approval",
    )
    .await
}

pub async fn poll_for_web_auth_token(
    tls: &lpm_registry::RegistryClient,
    challenge: &WebAuthChallenge,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<String, LpmError> {
    poll_for_token(
        tls,
        challenge,
        timeout,
        poll_interval,
        "npm web authentication",
    )
    .await
}

/// Polls the challenge's `done_url` until it gives a token: 202 while
/// pending, 200 with `{ token }` once approved, 410 once denied or expired.
/// `label` names the flow in errors, which leave out what either of the
/// challenge's URLs carries.
async fn poll_for_token(
    tls: &lpm_registry::RegistryClient,
    challenge: &WebAuthChallenge,
    timeout: Duration,
    poll_interval: Duration,
    label: &str,
) -> Result<String, LpmError> {
    let done_url = challenge.done_url.as_str();
    let expected_url = validate_web_auth_url(done_url, "doneUrl")?;
    let secrets = request_secrets([done_url, challenge.auth_url.as_str()]);
    let client = build_web_auth_client(
        tls.tls_client_builder_for(expected_url.as_str()).await?,
        timeout,
    )?;
    let started_at = Instant::now();

    loop {
        if started_at.elapsed() >= timeout {
            return Err(labelled_timeout(label, timeout));
        }

        let remaining = timeout.saturating_sub(started_at.elapsed());
        let response = tokio::time::timeout(
            remaining,
            client
                .get(done_url)
                .header("accept", "application/json")
                .send(),
        )
        .await
        .map_err(|_| labelled_timeout(label, timeout))?;

        let sleep_for = match response {
            Ok(response) => {
                if response.status().is_redirection() {
                    return Err(LpmError::Registry(format!(
                        "{label} refused a redirect from doneUrl"
                    )));
                }
                if !same_origin(response.url(), &expected_url) {
                    return Err(LpmError::Registry(format!(
                        "{label} response came from outside the registry origin"
                    )));
                }
                if response.status() == reqwest::StatusCode::GONE {
                    return Err(LpmError::BrowserAuth(format!(
                        "{label} was denied or expired"
                    )));
                }
                let status = response.status();
                if status == reqwest::StatusCode::ACCEPTED
                    || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                {
                    retry_after_or_default(response.headers(), poll_interval)
                } else if status.is_client_error() && status != reqwest::StatusCode::REQUEST_TIMEOUT
                {
                    // Pending approval answers 202; any other refusal stays a
                    // refusal, so waiting out the timeout would only hide it.
                    let body =
                        lpm_http::read_body_capped(response, NPM_WEB_AUTH_RESPONSE_MAX_BYTES)
                            .await
                            .ok();
                    return Err(LpmError::Http {
                        status: status.as_u16(),
                        message: format!(
                            "{label} failed: {}",
                            refusal_summary(status, body.as_deref(), &secrets)
                        ),
                    });
                } else if status.is_success() {
                    let remaining = timeout.saturating_sub(started_at.elapsed());
                    let body = tokio::time::timeout(
                        remaining,
                        lpm_http::read_body_capped(response, NPM_WEB_AUTH_RESPONSE_MAX_BYTES),
                    )
                    .await
                    .map_err(|_| labelled_timeout(label, timeout))?
                    .map_err(|error| labelled_response_error(label, error))?;
                    let body: serde_json::Value =
                        serde_json::from_slice(&body).map_err(|error| {
                            LpmError::Registry(format!("{label} response parse error: {error}"))
                        })?;
                    if let Some(token) = body.get("token").and_then(|value| value.as_str())
                        && !token.is_empty()
                    {
                        return Ok(token.to_string());
                    }
                    poll_interval
                } else {
                    poll_interval
                }
            }
            Err(error) if lpm_http::is_https_downgrade(&error) => {
                return Err(LpmError::Registry(format!(
                    "{label} failed: {}",
                    lpm_http::display_error(&error)
                )));
            }
            // No later poll gets past a certificate failure. The doneUrl
            // carries the poll's secret, so the error leaves it out.
            Err(error) if lpm_http::is_permanent_tls_failure(&error) => {
                return Err(LpmError::Network(format!(
                    "{label} failed: {}",
                    lpm_http::error_chain(&error.without_url())
                )));
            }
            Err(_) => poll_interval,
        };

        let remaining = timeout.saturating_sub(started_at.elapsed());
        if remaining.is_zero() {
            continue;
        }
        tokio::time::sleep(std::cmp::min(sleep_for, remaining)).await;
    }
}

fn build_web_auth_client(
    builder: reqwest::ClientBuilder,
    timeout: Duration,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|error| {
            LpmError::Network(format!("failed to create npm web-auth client: {error}"))
        })
}

fn validate_web_auth_url(raw: &str, field: &str) -> Result<reqwest::Url, LpmError> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|_| LpmError::Registry(format!("registry returned invalid {field}")))?;
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(LpmError::Registry(format!(
            "registry returned {field} with embedded credentials"
        )));
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if url_host_is_loopback(&parsed) => Ok(parsed),
        "http" => Err(LpmError::Registry(format!(
            "registry returned cleartext {field} for a non-loopback host"
        ))),
        _ => Err(LpmError::Registry(format!(
            "registry returned unsupported {field} scheme"
        ))),
    }
}

fn url_host_is_loopback(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(lpm_common::is_loopback_host)
}

fn same_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host() == right.host()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn labelled_timeout(label: &str, timeout: Duration) -> LpmError {
    LpmError::BrowserAuth(format!(
        "{label} timed out after {} seconds",
        timeout.as_secs()
    ))
}

fn web_auth_response_error(error: lpm_http::ResponseBodyError) -> LpmError {
    labelled_response_error("npm web authentication", error)
}

fn labelled_response_error(label: &str, error: lpm_http::ResponseBodyError) -> LpmError {
    match error {
        lpm_http::ResponseBodyError::DeclaredTooLarge { .. }
        | lpm_http::ResponseBodyError::StreamedTooLarge { .. } => LpmError::Registry(format!(
            "{label} response is too large (maximum {NPM_WEB_AUTH_RESPONSE_MAX_BYTES} bytes)"
        )),
        // A doneUrl carries the poll's secret in its path, so the error
        // leaves the URL out.
        lpm_http::ResponseBodyError::Read(error) => LpmError::Network(format!(
            "{label} response read failed: {}",
            lpm_http::error_chain(&error.without_url())
        )),
    }
}

fn registry_endpoint(registry_url: &str, endpoint: &str) -> Result<reqwest::Url, LpmError> {
    let mut base = registry_url.trim().to_string();
    if !base.ends_with('/') {
        base.push('/');
    }
    reqwest::Url::parse(&base)
        .and_then(|url| url.join(endpoint))
        .map_err(|e| {
            LpmError::Internal(format!(
                "invalid registry URL {}: {e}",
                lpm_common::safe_url_origin(registry_url)
            ))
        })
}

/// The wait a pending poll asks for, kept between one second, so a
/// `Retry-After: 0` doesn't poll in a tight loop, and a minute.
fn retry_after_or_default(headers: &HeaderMap, default: Duration) -> Duration {
    headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(default, |seconds| {
            Duration::from_secs(seconds).clamp(MIN_POLL_WAIT, MAX_POLL_WAIT)
        })
}

const MIN_POLL_WAIT: Duration = Duration::from_secs(1);
const MAX_POLL_WAIT: Duration = Duration::from_secs(60);

/// A refusal, said without the words of its `body`, which may repeat what
/// the request carried, as a poll's secret or a challenge's URLs: whether
/// the registry answered with a JSON error, its machine-readable `code` when
/// that is a plain identifier repeating none of `secrets`, and the HTTP
/// status. `None` is a body that couldn't be read.
fn refusal_summary(
    status: reqwest::StatusCode,
    body: Option<&[u8]>,
    secrets: &RequestSecrets,
) -> String {
    let status = status.as_u16();
    let Some(body) = body else {
        return format!("the registry refused it (HTTP {status})");
    };
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(fields)) => match fields
            .get("code")
            .and_then(serde_json::Value::as_str)
            .filter(|code| is_plain_code(code) && !secrets.appear_in(code))
        {
            Some(code) => format!("the registry refused it with code {code} (HTTP {status})"),
            None => format!("the registry refused it (HTTP {status})"),
        },
        _ if body.trim_ascii().is_empty() => {
            format!("the registry's answer was empty (HTTP {status})")
        }
        _ => format!("the registry's answer was not a JSON error (HTTP {status})"),
    }
}

/// Whether `code` is an identifier a refusal may show as it came: a capital
/// letter, then capitals, digits and underscores, as in
/// `WEB_LOGIN_DISABLED`.
fn is_plain_code(code: &str) -> bool {
    let mut bytes = code.bytes();
    code.len() <= 64
        && bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The values a web-auth request's URLs carry that a refusal's code must
/// not repeat, each as its ASCII letters and digits alone, lowercased: every
/// percent-decoded path segment, query value and fragment part holding 8 or
/// more of them, every run of 8 or more letters and digits in one, as the
/// groups of a UUID, and the login id npm's `doneUrl` names in `authId`,
/// whatever its length. A part whose letters and digits are lowercase
/// letters alone, such as `registry` or `cli-approvals`, names a place
/// rather than a secret. A fragment, and a URL that isn't absolute, is
/// split on `/`, `?`, `&` and `=` into its parts.
#[derive(Default)]
struct RequestSecrets(Vec<String>);

/// The fewest letters and digits a part of a URL holds to be a secret.
const SHORTEST_URL_SECRET: usize = 8;

fn request_secrets<'a>(urls: impl IntoIterator<Item = &'a str>) -> RequestSecrets {
    let mut secrets = RequestSecrets::default();
    for url in urls {
        match reqwest::Url::parse(url) {
            Ok(url) => {
                for segment in url.path_segments().into_iter().flatten() {
                    secrets.add(&percent_decoded(segment));
                }
                for (key, value) in url.query_pairs() {
                    if key.eq_ignore_ascii_case("authId") {
                        secrets.add_login_id(&value);
                    }
                    // A value such as `next=/login/cli/<id>` is a path of its own.
                    for part in value.split('/') {
                        secrets.add(part);
                    }
                    secrets.add(&value);
                }
                // A page reads its fragment as its own query or path.
                if let Some(fragment) = url.fragment() {
                    secrets.add_parts(fragment);
                    secrets.add(&percent_decoded(fragment));
                }
            }
            Err(_) => secrets.add_parts(url),
        }
    }
    secrets
}

/// `text` with its percent-escapes decoded, any bytes that aren't UTF-8
/// replaced.
fn percent_decoded(text: &str) -> String {
    String::from_utf8_lossy(&urlencoding::decode_binary(text.as_bytes())).into_owned()
}

/// `text`'s ASCII letters and digits, lowercased.
fn letters_and_digits(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

impl RequestSecrets {
    /// Adds `part` of a URL, unless its letters and digits are lowercase
    /// letters alone.
    fn add(&mut self, part: &str) {
        if !part
            .bytes()
            .filter(u8::is_ascii_alphanumeric)
            .all(|byte| byte.is_ascii_lowercase())
        {
            self.add_with(part, SHORTEST_URL_SECRET);
        }
    }

    /// Adds the parts of `text` split on `/`, `?`, `&` and `=`, each
    /// percent-decoded, and the login id an `authId` part names.
    fn add_parts(&mut self, text: &str) {
        let mut parts = text.split(['/', '?', '&', '=']).map(percent_decoded);
        while let Some(part) = parts.next() {
            if part.eq_ignore_ascii_case("authId") {
                let Some(id) = parts.next() else {
                    break;
                };
                self.add_login_id(&id);
            }
            self.add(&part);
        }
    }

    /// Adds a login id, whatever it holds.
    fn add_login_id(&mut self, id: &str) {
        self.add_with(id, 1);
    }

    /// Adds `part` when it holds `fewest` letters and digits, and each run
    /// of [`SHORTEST_URL_SECRET`] of them in it that isn't lowercase
    /// letters alone.
    fn add_with(&mut self, part: &str, fewest: usize) {
        let whole = letters_and_digits(part);
        for run in part.split(|ch: char| !ch.is_ascii_alphanumeric()) {
            if run.len() >= SHORTEST_URL_SECRET
                && run.len() < whole.len()
                && !run.bytes().all(|byte| byte.is_ascii_lowercase())
            {
                self.0.push(run.to_ascii_lowercase());
            }
        }
        if whole.len() >= fewest {
            self.0.push(whole);
        }
    }

    /// Whether `code`, compared on its letters and digits alone and in any
    /// case, repeats any of the secrets.
    fn appear_in(&self, code: &str) -> bool {
        let code = letters_and_digits(code);
        self.0.iter().any(|secret| code.contains(secret.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn parse_web_login_response_requires_login_and_done_urls() {
        let body = serde_json::json!({ "loginUrl": "https://www.npmjs.com/login" });

        let err = parse_web_login_response(&body, "https://registry.npmjs.org").unwrap_err();

        assert!(
            err.to_string().contains("invalid npm web-login response"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_web_auth_challenge_rejects_non_http_urls() {
        let body = serde_json::json!({
            "authUrl": "file:///tmp/auth",
            "doneUrl": "https://registry.npmjs.org/-/v1/done"
        });

        assert!(parse_web_auth_challenge_from_body(&body, "https://registry.npmjs.org").is_none());
    }

    #[test]
    fn parse_web_auth_challenge_rejects_cleartext_non_loopback_urls() {
        let body = serde_json::json!({
            "authUrl": "http://login.example.test/auth",
            "doneUrl": "https://registry.example.test/-/v1/done"
        });

        assert!(
            parse_web_auth_challenge_from_body(&body, "https://registry.example.test").is_none()
        );
    }

    #[test]
    fn parse_web_auth_challenge_accepts_exact_loopback_http_origins() {
        for registry in ["http://localhost:4873", "http://[::1]:4873"] {
            let body = serde_json::json!({
                "authUrl": format!("{registry}/auth"),
                "doneUrl": format!("{registry}/done"),
            });

            assert!(
                parse_web_auth_challenge_from_body(&body, registry).is_some(),
                "unexpected rejected loopback challenge for {registry}"
            );
        }
    }

    #[tokio::test]
    async fn fetch_npm_web_login_challenge_rejects_a_done_url_outside_the_registry_origin() {
        let registry = MockServer::start().await;
        let polling_target = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/v1/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "loginUrl": "https://login.example.test/auth",
                "doneUrl": format!("{}/metadata", polling_target.uri()),
            })))
            .mount(&registry)
            .await;

        let error = fetch_npm_web_login_challenge(&reqwest::Client::new(), &registry.uri())
            .await
            .expect_err("the polling endpoint must remain on the registry origin");

        assert!(error.to_string().contains("doneUrl"));
    }

    #[test]
    fn npm_web_auth_headers_advertise_web_publish() {
        let headers = npm_web_auth_headers(NPM_COMMAND_PUBLISH);

        assert_eq!(
            headers
                .get(NPM_AUTH_TYPE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(NPM_AUTH_TYPE_WEB)
        );
        assert_eq!(
            headers
                .get(NPM_COMMAND_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(NPM_COMMAND_PUBLISH)
        );
    }

    #[tokio::test]
    async fn fetch_npm_web_login_challenge_posts_web_auth_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/v1/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "loginUrl": format!("{}/login", server.uri()),
                "doneUrl": format!("{}/done", server.uri()),
            })))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let challenge = fetch_npm_web_login_challenge(&client, &server.uri())
            .await
            .expect("web login challenge should parse");

        assert_eq!(challenge.done_url, format!("{}/done", server.uri()));
        let requests = server.received_requests().await.unwrap();
        let request = requests.first().expect("login request should be recorded");
        assert_eq!(
            request
                .headers
                .get(NPM_AUTH_TYPE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(NPM_AUTH_TYPE_WEB)
        );
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_returns_token_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "web-token-123",
            })))
            .mount(&server)
            .await;

        let token = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .await
        .expect("poll should return token");

        assert_eq!(token, "web-token-123");
    }

    #[tokio::test]
    async fn poll_for_token_stops_once_the_request_is_denied_or_expired() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(410).set_body_json(serde_json::json!({
                "error": "This approval request was denied, expired, or already used.",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_secs(5),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect_err("a closed request ends the wait");

        assert_eq!(
            error.to_string(),
            "browser authentication failed: browser approval was denied or expired"
        );
        assert_eq!(error.error_code(), "browser_auth");
    }

    #[tokio::test]
    async fn poll_for_token_stops_at_a_refusal_instead_of_waiting_out_the_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;

        let started = std::time::Instant::now();
        let error = poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_secs(30),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect_err("a refused poll ends the wait");

        assert!(error.to_string().contains("HTTP 403"), "{error}");
        assert_eq!(error.http_status(), Some(403));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// What the terminal and `--json` show for `error`.
    fn rendered(error: &LpmError) -> String {
        format!("{error}\n{}", crate::cli::json_error_value(error))
    }

    /// The challenge a poll of `done_url` waits on, without a login URL.
    fn polled(done_url: &str) -> WebAuthChallenge {
        WebAuthChallenge {
            auth_url: String::new(),
            done_url: done_url.to_owned(),
        }
    }

    #[tokio::test]
    async fn a_poll_refusal_shows_its_status_and_code_but_none_of_its_words() {
        let secret = "pl-5f1d0c9a";
        let server = MockServer::start().await;
        let done_path = format!("/api/auth/cli-approvals/request-1/{secret}");
        let done_url = format!("{}{done_path}", server.uri());
        Mock::given(method("GET"))
            .and(path(done_path.as_str()))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("no approval waits at {done_url}; approval {secret} belongs to another account"),
                "message": format!("poll {secret} again"),
                "code": "APPROVAL_FORBIDDEN",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&done_url),
            Duration::from_secs(30),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect_err("a refused poll ends the wait");

        let shown = rendered(&error);
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("belongs to another account"), "{shown}");
        assert_eq!(
            error.to_string(),
            "HTTP 403: browser approval failed: the registry refused it with code APPROVAL_FORBIDDEN (HTTP 403)"
        );
        assert_eq!(error.http_status(), Some(403));
    }

    #[tokio::test]
    async fn a_poll_refusal_whose_code_is_not_a_plain_identifier_shows_only_its_status() {
        let secret = "pl-5f1d0c9a";
        let server = MockServer::start().await;
        let done_path = format!("/api/auth/cli-approvals/request-1/{secret}");
        Mock::given(method("GET"))
            .and(path(done_path.as_str()))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "code": format!("denied {secret}"),
            })))
            .mount(&server)
            .await;

        let error = poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}{done_path}", server.uri())),
            Duration::from_secs(30),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect_err("a refused poll ends the wait");

        let shown = rendered(&error);
        assert!(!shown.contains(secret), "{shown}");
        assert!(
            error
                .to_string()
                .ends_with("the registry refused it (HTTP 403)"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_npm_web_login_refusal_repeats_no_part_of_its_challenge() {
        let login_id = "f00d1e5";
        let login_url =
            format!("https://www.npmjs.com/login/cli/{login_id}?next=/login/cli/{login_id}");
        let done_url = format!("https://registry.npmjs.org/-/v1/done?authId={login_id}");
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/v1/login"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": format!("web login {login_id} is unavailable; open {login_url} or poll {done_url} through https://user:proxy-s3cret@proxy.example.test/"),
                "message": format!("login {login_id} refused"),
                "code": "WEB_LOGIN_UNAVAILABLE",
                "loginUrl": login_url,
                "doneUrl": done_url,
            })))
            .mount(&registry)
            .await;

        let error = fetch_npm_web_login_challenge(&reqwest::Client::new(), &registry.uri())
            .await
            .expect_err("the registry refused the login");

        let shown = rendered(&error);
        for secret in [login_id, "proxy-s3cret", "authId", "/login/cli/"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert_eq!(
            error.to_string(),
            "HTTP 400: npm web login failed: the registry refused it with code WEB_LOGIN_UNAVAILABLE (HTTP 400)"
        );
        assert_eq!(error.http_status(), Some(400));
    }

    async fn poll_refused_with_code(done_path: &str, query: &str, code: &str) -> LpmError {
        poll_after_login_refused_with_code("", done_path, query, code).await
    }

    /// A poll of `done_path` refused with `code`, for a challenge whose
    /// login URL is `login_url`.
    async fn poll_after_login_refused_with_code(
        login_url: &str,
        done_path: &str,
        query: &str,
        code: &str,
    ) -> LpmError {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(done_path))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(serde_json::json!({ "code": code })),
            )
            .expect(1)
            .mount(&server)
            .await;
        poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &WebAuthChallenge {
                auth_url: login_url.to_owned(),
                done_url: format!("{}{done_path}{query}", server.uri()),
            },
            Duration::from_secs(30),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect_err("a refused poll ends the wait")
    }

    const REFUSED_WITHOUT_CODE: &str =
        "HTTP 403: browser approval failed: the registry refused it (HTTP 403)";

    #[tokio::test]
    async fn a_poll_refusal_whose_code_spells_a_poll_secret_with_other_separators_shows_only_its_status()
     {
        for (done_path, query, code) in [
            (
                "/api/auth/cli-approvals/request-1/pl-5f1d0c9abe",
                "",
                "PL5F1D0C9ABE",
            ),
            (
                "/api/auth/cli-approvals/request-1/pl5f1d0c9abe",
                "",
                "PL_5F1D_0C9ABE",
            ),
            ("/-/v1/done/pl%5F5f1d0c9abe", "", "PL5F1D0C9ABE"),
            (
                "/-/v1/done",
                "?authId=3f2a1b4c-5d6e-4f80-9a1b-2c3d4e5f6071",
                "DENIED_2C3D4E5F6071",
            ),
            (
                "/-/v1/done",
                "?authId=3f2a1b4c-5d6e-4f80-9a1b-2c3d4e5f6071",
                "ID_3F2A1B4C5D6E4F809A1B2C3D4E5F6071",
            ),
        ] {
            let error = poll_refused_with_code(done_path, query, code).await;

            assert_eq!(
                error.to_string(),
                REFUSED_WITHOUT_CODE,
                "{done_path}{query}"
            );
        }
    }

    #[tokio::test]
    async fn a_poll_refusal_whose_code_repeats_the_login_url_s_secret_shows_only_its_status() {
        let error = poll_after_login_refused_with_code(
            "https://www.npmjs.com/login?next=/login/cli/9f8e7d6c5b4a3f21",
            "/-/v1/done",
            "",
            "LOGIN_9F8E7D6C5B4A3F21",
        )
        .await;

        assert_eq!(error.to_string(), REFUSED_WITHOUT_CODE);
    }

    #[tokio::test]
    async fn a_poll_refusal_shows_a_code_that_names_a_lowercase_word_of_its_path() {
        let error = poll_refused_with_code(
            "/artifactory/api/npm/registry/-/v1/done/pl-5f1d0c9a",
            "",
            "ARTIFACTORY_REGISTRY_OFFLINE",
        )
        .await;

        assert_eq!(
            error.to_string(),
            "HTTP 403: browser approval failed: the registry refused it with code ARTIFACTORY_REGISTRY_OFFLINE (HTTP 403)"
        );
    }

    #[tokio::test]
    async fn a_poll_refusal_whose_code_repeats_a_fragment_value_of_the_login_url_shows_only_its_status()
     {
        for (login_url, code) in [
            (
                "https://login.example.test/approve#token=ABC123XYZ",
                "DENIED_ABC123XYZ",
            ),
            (
                "https://login.example.test/approve#/session/ABC123XYZ",
                "DENIED_ABC123XYZ",
            ),
            ("https://login.example.test/approve#ABC123XYZ", "ABC123XYZ"),
        ] {
            let error = poll_after_login_refused_with_code(login_url, "/-/v1/done", "", code).await;

            assert_eq!(error.to_string(), REFUSED_WITHOUT_CODE, "{login_url}");
        }
    }

    #[tokio::test]
    async fn a_poll_refusal_shows_a_code_that_names_a_hyphenated_lowercase_word_of_its_path() {
        for code in ["CLI_APPROVALS_DISABLED", "CLI_APPROVAL_SESSION_EXPIRED"] {
            let error =
                poll_refused_with_code("/api/auth/cli-approvals/request-1/pl-5f1d0c9a", "", code)
                    .await;

            assert_eq!(
                error.to_string(),
                format!(
                    "HTTP 403: browser approval failed: the registry refused it with code {code} (HTTP 403)"
                )
            );
        }
    }

    #[tokio::test]
    async fn an_npm_web_login_refusal_with_relative_urls_still_hides_their_secrets() {
        for code in ["F00D1E5", "NEXT_9F8E7D6C5B4A3F21"] {
            let registry = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/-/v1/login"))
                .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "code": code,
                    "loginUrl": "/login?next=/login/cli/9f8e7d6c5b4a3f21",
                    "doneUrl": "/-/v1/done?authId=f00d1e5",
                })))
                .mount(&registry)
                .await;

            let error = fetch_npm_web_login_challenge(&reqwest::Client::new(), &registry.uri())
                .await
                .expect_err("the registry refused the login");

            assert_eq!(
                error.to_string(),
                "HTTP 400: npm web login failed: the registry refused it (HTTP 400)",
                "{code}"
            );
        }
    }

    #[tokio::test]
    async fn a_poll_refusal_whose_code_repeats_the_poll_secret_in_capitals_shows_only_its_status() {
        for (done_path, query, code) in [
            (
                "/api/auth/cli-approvals/request-1/pl5f1d0c9abe",
                "",
                "PL5F1D0C9ABE",
            ),
            (
                "/api/auth/cli-approvals/request-1/pl5f1d0c9abe",
                "",
                "DENIED_PL5F1D0C9ABE",
            ),
            ("/-/v1/done", "?authId=f00d1e5", "F00D1E5"),
            ("/-/v1/done", "?poll=q7c0ffee1234&x=1", "Q7C0FFEE1234"),
        ] {
            let error = poll_refused_with_code(done_path, query, code).await;

            let shown = rendered(&error);
            assert!(!shown.contains(code), "{code}: {shown}");
            assert_eq!(
                error.to_string(),
                "HTTP 403: browser approval failed: the registry refused it (HTTP 403)",
                "{code}"
            );
        }
    }

    #[tokio::test]
    async fn a_poll_refusal_shows_only_a_code_that_starts_with_a_capital_letter() {
        for code in ["9LIVES", "_DENIED", "denied", "DENIED-NOW"] {
            let error =
                poll_refused_with_code("/api/auth/cli-approvals/request-1/pl-5f1d0c9a", "", code)
                    .await;
            assert_eq!(
                error.to_string(),
                "HTTP 403: browser approval failed: the registry refused it (HTTP 403)",
                "{code}"
            );
        }
        let error = poll_refused_with_code(
            "/api/auth/cli-approvals/request-1/pl-5f1d0c9a",
            "",
            "APPROVAL_EXPIRED_2",
        )
        .await;
        assert_eq!(
            error.to_string(),
            "HTTP 403: browser approval failed: the registry refused it with code APPROVAL_EXPIRED_2 (HTTP 403)"
        );
    }

    #[tokio::test]
    async fn an_npm_web_login_refusal_whose_code_is_its_login_id_shows_only_its_status() {
        let login_id = "f00d1e5";
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/v1/login"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "code": login_id.to_ascii_uppercase(),
                "loginUrl": format!("https://www.npmjs.com/login?next=/login/cli/{login_id}"),
                "doneUrl": format!("https://registry.npmjs.org/-/v1/done?authId={login_id}"),
            })))
            .mount(&registry)
            .await;

        let error = fetch_npm_web_login_challenge(&reqwest::Client::new(), &registry.uri())
            .await
            .expect_err("the registry refused the login");

        let shown = rendered(&error);
        assert!(!shown.to_ascii_lowercase().contains(login_id), "{shown}");
        assert_eq!(
            error.to_string(),
            "HTTP 400: npm web login failed: the registry refused it (HTTP 400)"
        );
    }

    #[tokio::test]
    async fn an_npm_web_login_refusal_that_is_not_json_says_so() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/v1/login"))
            .respond_with(
                ResponseTemplate::new(502).set_body_string("<html>login f00d1e5 failed</html>"),
            )
            .mount(&registry)
            .await;

        let error = fetch_npm_web_login_challenge(&reqwest::Client::new(), &registry.uri())
            .await
            .expect_err("the registry refused the login");

        assert_eq!(
            error.to_string(),
            "HTTP 502: npm web login failed: the registry's answer was not a JSON error (HTTP 502)"
        );
    }

    #[test]
    fn a_registry_url_that_does_not_parse_is_reported_as_the_registry_url() {
        let error = WebAuthChallenge::new(
            "https://registry.example.test/auth",
            "https://registry.example.test/done",
            "https://exa mple.test",
        )
        .unwrap_err();

        assert_eq!(error.error_code(), "config");
        assert!(!error.to_string().contains("doneUrl"), "{error}");
        assert!(error.to_string().contains("registry URL"), "{error}");
    }

    #[tokio::test]
    async fn a_failed_poll_read_leaves_out_the_done_url_and_its_secret() {
        let secret = "poll-secret-5f1d0c";
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let unreachable = reqwest::Client::new()
            .get(format!(
                "http://127.0.0.1:{port}/api/auth/cli-approvals/request-1/{secret}"
            ))
            .send()
            .await
            .expect_err("the port was released before the request");

        let error = labelled_response_error(
            "browser approval",
            lpm_http::ResponseBodyError::Read(unreachable),
        );

        assert!(!error.to_string().contains(secret), "{error}");
        assert_eq!(error.error_code(), "network");
    }

    #[test]
    fn an_unusable_registry_url_is_not_repeated_with_its_credentials() {
        let error = registry_endpoint("http://user:registry-secret@exa mple.test", LOGIN_ENDPOINT)
            .unwrap_err();

        assert!(!error.to_string().contains("registry-secret"), "{error}");
        assert_eq!(error.error_code(), "internal");
    }

    #[test]
    fn a_zero_retry_after_still_waits_a_second_between_polls() {
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", "0".parse().unwrap());

        assert_eq!(
            retry_after_or_default(&headers, Duration::from_millis(5)),
            Duration::from_secs(1)
        );
        assert_eq!(
            retry_after_or_default(&HeaderMap::new(), Duration::from_millis(5)),
            Duration::from_millis(5)
        );
    }

    #[tokio::test]
    async fn poll_for_token_waits_while_the_request_is_pending() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "status": "pending",
            })))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "approval-token",
            })))
            .mount(&server)
            .await;

        let token = poll_for_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_secs(5),
            Duration::from_millis(1),
            "browser approval",
        )
        .await
        .expect("the approval's token");

        assert_eq!(token, "approval-token");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn complete_lpm_browser_approval_refuses_a_done_url_outside_the_registry() {
        let error = complete_lpm_browser_approval(
            &lpm_registry::RegistryClient::new(),
            "https://lpm.dev/cli/approve/approval-1",
            "https://elsewhere.example/api/auth/cli-approvals/approval-1/secret",
            "https://lpm.dev",
            "publish @lpm.dev/acme.widgets@1.2.0",
        )
        .await
        .expect_err("the token must come from the registry");

        assert!(
            error
                .to_string()
                .contains("doneUrl outside the registry origin")
        );
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_does_not_follow_cross_origin_redirects() {
        let registry = MockServer::start().await;
        let redirect_target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/token", redirect_target.uri())),
            )
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "redirected-token",
            })))
            .mount(&redirect_target)
            .await;

        let error = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", registry.uri())),
            Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .await
        .expect_err("web authentication must reject a cross-origin redirect");

        assert!(
            error.to_string().contains("redirect"),
            "unexpected error: {error}"
        );
        assert!(
            redirect_target
                .received_requests()
                .await
                .expect("redirect target request log should be available")
                .is_empty(),
            "the web-auth client must not contact the redirect target"
        );
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_times_out_when_registry_keeps_waiting() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;

        let err = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_millis(10),
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_stops_at_a_certificate_failure() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Every handshake gets a fatal unknown_ca alert, as from a server
        // that refuses this client.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut client_hello = [0u8; 2048];
                let _ = stream.read(&mut client_hello).await;
                let _ = stream
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 48])
                    .await;
            }
        });

        let err = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("https://127.0.0.1:{port}/poll-secret-value")),
            Duration::from_secs(2),
            Duration::from_millis(1),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(
            !err.contains("timed out") && err.contains("UnknownCA"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains("poll-secret-value"),
            "the poll secret leaked: {err}"
        );
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_rejects_an_oversized_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "web-token-123",
                "padding": "x".repeat(128 * 1024),
            })))
            .mount(&server)
            .await;

        let error = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_secs(1),
            Duration::from_millis(1),
        )
        .await
        .expect_err("an oversized web-auth response must be rejected");

        assert!(error.to_string().contains("too large"));
    }

    #[tokio::test]
    async fn poll_for_web_auth_token_enforces_the_deadline_during_a_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(250))
                    .set_body_json(serde_json::json!({"token": "late-token"})),
            )
            .mount(&server)
            .await;

        let started = Instant::now();
        let error = poll_for_web_auth_token(
            &lpm_registry::RegistryClient::new(),
            &polled(&format!("{}/done", server.uri())),
            Duration::from_millis(25),
            Duration::from_millis(1),
        )
        .await
        .expect_err("a stalled request must not outlive the overall deadline");

        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_millis(200));
    }
}
