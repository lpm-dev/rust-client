//! Socket.dev's API: where LPM asks and with which token, the organization
//! the token belongs to, and what Socket.dev says about npm package
//! versions. The dependency-skills check and the Socket.dev firewall both
//! ask through it.

mod lookup;
mod organization;

#[cfg(test)]
pub(crate) use lookup::Alert;
pub(crate) use lookup::{AlertAction, Answer, Row, lookup_in_batches};
#[cfg(test)]
pub(crate) use lookup::{parse_answer, purls};

use secrecy::{ExposeSecret as _, SecretString};
use std::time::Duration;

const DEFAULT_API: &str = "https://api.socket.dev/v0";
/// The variable that points LPM at another Socket.dev API.
pub(crate) const API_OVERRIDE_VARIABLE: &str = "LPM_SOCKET_API_URL";
/// The most PURLs one request may name.
pub(crate) const MAX_PURLS_PER_REQUEST: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ORGANIZATIONS_BYTES: usize = 1024 * 1024;

/// Why Socket.dev couldn't answer, and the wait it asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) reason: String,
    /// Socket.dev's `Retry-After`, when it named one.
    pub(crate) retry_after: Option<Duration>,
    /// Found on this machine before asking, such as a missing token.
    pub(crate) local: bool,
    /// Found on this machine and likely to pass, such as a runtime that
    /// couldn't start.
    pub(crate) transient: bool,
    /// Socket.dev refused for the organization's rate limit or API quota,
    /// whether or not it named a wait.
    pub(crate) rate_limited: bool,
}

impl Failure {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            retry_after: None,
            local: false,
            transient: false,
            rate_limited: false,
        }
    }

    pub(crate) fn local(reason: impl Into<String>) -> Self {
        Self {
            local: true,
            ..Self::new(reason)
        }
    }

    pub(crate) fn transient(reason: impl Into<String>) -> Self {
        Self {
            transient: true,
            ..Self::local(reason)
        }
    }
}

/// Where LPM asks Socket.dev, and the token it asks with.
pub(crate) struct Endpoint {
    base: String,
    token: SecretString,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Socket.dev's API with the user's Socket.dev token. An
    /// `LPM_SOCKET_API_URL` override gets only a token from the environment:
    /// the token LPM stores goes to Socket.dev's own API and nowhere else.
    pub(crate) fn resolve() -> Result<Self, Failure> {
        Self::resolve_if_token().unwrap_or_else(|| {
            Err(Failure::local(
                "no Socket.dev API token; run `lpm login --socket` or set SOCKET_CLI_API_TOKEN",
            ))
        })
    }

    /// [`Self::resolve`], or `None` when no Socket.dev token is set at all,
    /// as opposed to one LPM can't use.
    pub(crate) fn resolve_if_token() -> Option<Result<Self, Failure>> {
        let credential = lpm_auth::resolve_socket_credential()?;
        Some(Self::with_credential(credential))
    }

    fn with_credential(
        credential: lpm_auth::ResolvedThirdPartyCredential,
    ) -> Result<Self, Failure> {
        let base = api_override().map_err(Failure::local)?;
        if base.is_some()
            && matches!(
                credential.source(),
                lpm_auth::ThirdPartyCredentialSource::Stored(_)
            )
        {
            return Err(Failure::local(format!(
                "{API_OVERRIDE_VARIABLE} points away from Socket.dev's API, and LPM sends the Socket.dev token it stores only to Socket.dev; set SOCKET_CLI_API_TOKEN for that endpoint"
            )));
        }
        let carries = credential.with_exposed_token(|token| {
            token
                .bytes()
                .all(|byte| byte == b'\t' || !(byte < 0x20 || byte == 0x7f))
        });
        if !carries {
            return Err(Failure::local(
                "the Socket.dev API token holds a control character, such as a newline, that an HTTP header can't carry",
            ));
        }
        Ok(Self {
            base: base.unwrap_or_else(|| DEFAULT_API.to_string()),
            token: SecretString::from(credential.with_exposed_token(str::to_owned)),
        })
    }

    /// The API to check `token` against, as `lpm login --socket` does.
    fn for_token(token: &str) -> Result<Self, String> {
        Ok(Self {
            base: api_override()?.unwrap_or_else(|| DEFAULT_API.to_string()),
            token: SecretString::from(token.to_owned()),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(base: String, token: &str) -> Self {
        Self {
            base,
            token: SecretString::from(token.to_owned()),
        }
    }

    fn token(&self) -> &str {
        self.token.expose_secret()
    }

    /// The origin of the API an `LPM_SOCKET_API_URL` override points at, or
    /// `None` for Socket.dev's own.
    pub(crate) fn override_origin(&self) -> Option<String> {
        (self.base != DEFAULT_API).then(|| {
            reqwest::Url::parse(&self.base).map_or_else(
                |_| "another API".to_string(),
                |url| url.origin().ascii_serialization(),
            )
        })
    }

    /// A name for what LPM keeps about this API and token: a digest of both
    /// under `purpose`, so neither is written down and a new token or API
    /// starts afresh.
    pub(crate) fn fingerprint(&self, purpose: &str) -> String {
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"lpm-socket-dev-");
        hasher.update(purpose.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.base.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.token().as_bytes());
        hex::encode(&hasher.finalize()[..16])
    }
}

/// The `LPM_SOCKET_API_URL` override without its trailing slash, `None`
/// when unset, or why it can't be used: only HTTPS, or HTTP to a loopback
/// address, without credentials, a query or a fragment.
pub(crate) fn api_override() -> Result<Option<String>, String> {
    let Some(url) = std::env::var(API_OVERRIDE_VARIABLE)
        .ok()
        .filter(|url| !url.is_empty())
    else {
        return Ok(None);
    };
    let acceptable = crate::release_lookup::accept_override(&url)
        && reqwest::Url::parse(&url)
            .is_ok_and(|parsed| parsed.query().is_none() && parsed.fragment().is_none());
    if !acceptable {
        return Err(format!(
            "{API_OVERRIDE_VARIABLE} must be an HTTPS URL, or HTTP to a loopback address, without credentials, a query or a fragment"
        ));
    }
    Ok(Some(url.trim_end_matches('/').to_string()))
}

/// The name that keeps answers from the API LPM asks now apart from any
/// other's: Socket.dev's own, an override's, or none for an override LPM
/// can't use, so answers from one never stand in for another's.
pub(crate) fn cache_scope() -> Option<String> {
    use sha2::{Digest as _, Sha256};
    match api_override() {
        Ok(None) => Some("socket".to_string()),
        Ok(Some(url)) => Some(format!(
            "socket-{}",
            &hex::encode(Sha256::digest(url.as_bytes()))[..16]
        )),
        Err(_) => None,
    }
}

/// Forgets what LPM learned with the previous Socket.dev token, such as the
/// organization it belonged to, after `lpm login --socket` or `lpm logout
/// --socket` changed it.
pub(crate) fn credentials_changed() {
    organization::forget_all();
}

/// The client the Socket.dev requests made on the command's own runtime
/// share, so they reuse its connections. Code that runs a runtime of its
/// own builds a client with [`new_client`] instead, since a pooled
/// connection lives on the runtime that opened it.
pub(crate) fn client() -> Result<reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client.clone());
    }
    let client = new_client()?;
    Ok(CLIENT.get_or_init(|| client).clone())
}

/// A Socket.dev client of its own.
pub(crate) fn new_client() -> Result<reqwest::Client, String> {
    lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|error| format!("the Socket.dev client could not be built: {error}"))
}

/// The slug of the organization `token` belongs to, for `lpm login
/// --socket`, which always asks Socket.dev rather than a remembered answer.
pub(crate) async fn login_organization(token: &str) -> Result<String, String> {
    let endpoint = endpoint_for_login(token, cfg!(debug_assertions))?;
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    organization::fetch(&client()?, &endpoint, deadline)
        .await
        .map_err(|failure| failure.reason)
}

/// Where `lpm login --socket` checks `token`: Socket.dev's own API, since the
/// token it stores goes nowhere else. Only a debug build, for tests, may
/// check it with the `LPM_SOCKET_API_URL` override.
fn endpoint_for_login(token: &str, allow_override: bool) -> Result<Endpoint, String> {
    if !allow_override && api_override()?.is_some() {
        return Err(format!(
            "{API_OVERRIDE_VARIABLE} is set, and LPM checks the Socket.dev token it stores only with Socket.dev's own API; unset it to log in, or set SOCKET_CLI_API_TOKEN for that endpoint instead"
        ));
    }
    Endpoint::for_token(token)
}

/// The time left before `deadline` for one request, at most the usual
/// request timeout, or the failure once none is left.
fn remaining(deadline: tokio::time::Instant) -> Result<Duration, Failure> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return Err(Failure::new("Socket.dev didn't answer in time"));
    }
    Ok(left.min(REQUEST_TIMEOUT))
}

/// Why a request failed: one that couldn't even be built never left this
/// machine, so it is a failure found here.
fn unreachable(error: reqwest::Error) -> Failure {
    if error.is_builder() {
        return Failure::local(format!(
            "LPM couldn't build a request to Socket.dev: {}",
            lpm_http::display_error(&error)
        ));
    }
    Failure::new(format!(
        "Socket.dev could not be reached: {}",
        lpm_http::display_error(&error)
    ))
}

async fn read_body(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, Failure> {
    let status = response.status();
    match status {
        reqwest::StatusCode::UNAUTHORIZED => Err(Failure::new("Socket.dev rejected the API token")),
        reqwest::StatusCode::FORBIDDEN => Err(Failure::new(
            "Socket.dev refused the lookup: the token needs the packages:list scope, on an organization plan that allows package lookups",
        )),
        reqwest::StatusCode::TOO_MANY_REQUESTS => Err(Failure {
            reason: "Socket.dev's rate limit or API quota for the organization is used up for now"
                .into(),
            local: false,
            transient: false,
            rate_limited: true,
            retry_after: response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs),
        }),
        status if !status.is_success() => {
            Err(Failure::new(format!("Socket.dev answered {status}")))
        }
        _ => lpm_http::read_body_capped(response, cap)
            .await
            .map_err(|error| {
                Failure::new(format!("Socket.dev's answer could not be read: {error}"))
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_that_cant_be_sent_in_a_header_is_a_failure_found_on_this_machine() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            ("SOCKET_CLI_API_TOKEN", Some("token\nwith a newline".into())),
            ("SOCKET_SECURITY_API_TOKEN", None),
            (API_OVERRIDE_VARIABLE, None),
        ]);

        let failure = Endpoint::resolve().err().unwrap();

        assert!(failure.local, "{failure:?}");
    }

    #[test]
    fn login_refuses_to_check_a_token_with_an_override_and_each_endpoint_keeps_its_own_cache() {
        let _env = crate::test_env::ScopedEnv::set([(
            API_OVERRIDE_VARIABLE,
            "https://socket.example/v0".into(),
        )]);
        assert!(endpoint_for_login("token", false).is_err());
        assert!(endpoint_for_login("token", true).is_ok());
        let override_scope = cache_scope().unwrap();
        drop(_env);
        assert_eq!(cache_scope().as_deref(), Some("socket"));
        assert_ne!(override_scope, "socket");
    }

    #[test]
    fn an_unusable_api_override_is_refused_rather_than_ignored() {
        for url in [
            "http://socket.example/v0",
            "https://socket.example/v0?token=x",
            "https://socket.example/v0#fragment",
            "https://user:secret@socket.example/v0",
        ] {
            let _env = crate::test_env::ScopedEnv::set([(API_OVERRIDE_VARIABLE, url.into())]);
            assert!(api_override().is_err(), "{url}");
        }
        let _env = crate::test_env::ScopedEnv::set([(
            API_OVERRIDE_VARIABLE,
            "https://socket.example/v0/".into(),
        )]);
        assert_eq!(
            api_override(),
            Ok(Some("https://socket.example/v0".to_string()))
        );
    }
}
