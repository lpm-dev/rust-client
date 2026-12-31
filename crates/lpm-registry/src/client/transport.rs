use super::error_body::{AnswerFacts, RegistryOrigin, registry_refusal, unauthorized};
use super::*;
use lpm_common::RegistryKind;

mod error_redaction;
pub use error_redaction::{RefusedAnswer, SentCredentials};

pub(super) enum PublishSafeResponse {
    Response(reqwest::Response),
    Recovered(serde_json::Value),
}

enum PublishReconciliation {
    Missing,
    Matched(serde_json::Value),
}

/// What recovering a refused package read came to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReadRecovery {
    /// A credential that wasn't the refused one is at hand: read again.
    Retry,
    GiveUp,
    /// The read needed a CI read token, and may not exchange for one, for
    /// this reason.
    Declined(String),
}

/// What a package read's refusal says about the credential it carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PackageRefusal {
    /// A 401: the registry refused the credential itself, or wanted one.
    Credential,
    /// A refusal of this package alone: a 403 or 404, a denial, or a
    /// version or package an answer left out.
    Package,
}

/// `error`, the refusal of a read that needed a CI read token, with `reason`,
/// why there was none: that reason, such as a read policy that is turned off,
/// says what to fix, where "authentication required" doesn't. An error that
/// can't carry it leaves it to [`RegistryClient::ci_read_failure`]'s caller.
fn with_ci_read_reason(error: LpmError, reason: &str) -> LpmError {
    match error {
        LpmError::AuthRequired => LpmError::CiReadExchangeFailed(reason.to_owned()),
        error => {
            let note = format_args!(
                "exchanging this CI job's OIDC token for a read token failed: {reason}"
            );
            error.with_note(note).0
        }
    }
}

fn ambiguous_publish_reconciliation_error(error: LpmError) -> LpmError {
    LpmError::Registry(format!(
        "publish outcome is ambiguous and could not be reconciled: {error}. Inspect the registry before retrying"
    ))
}

/// Maximum number of retries for transient failures.
pub(super) const MAX_RETRIES: u32 = 3;

/// Fast retry schedule for `ECONNREFUSED`: 2 retries (`100 ms`, `250 ms` = 350 ms total)
/// so an unreachable local/private registry fails promptly while still surviving brief
/// daemon restarts.
pub(super) const CONNECTION_REFUSED_MAX_RETRIES: u32 = 2;
pub(super) const CONNECTION_REFUSED_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(100), Duration::from_millis(250)];

pub(super) fn connection_refused_retry_delay(attempt: u32) -> Option<Duration> {
    if attempt >= CONNECTION_REFUSED_MAX_RETRIES {
        return None;
    }
    if let Some(delay) = backoff_override() {
        return Some(delay);
    }
    Some(CONNECTION_REFUSED_RETRY_DELAYS[attempt as usize])
}

/// Base delay for exponential backoff (1 second).
pub(super) const RETRY_BASE_DELAY: Duration = Duration::from_secs(1);

/// Maximum backoff delay (10 seconds).
pub(super) const RETRY_MAX_DELAY: Duration = Duration::from_secs(10);

/// The longest rate-limit wait a request sits out, once. A registry that asks
/// for longer is told to the user with its wait instead of stalling them.
pub(super) const RATE_LIMIT_LONGEST_WAIT: Duration = Duration::from_secs(60);

const RETRY_ERROR_BODY_TIMEOUT: Duration = Duration::from_millis(500);

/// Result of a single anonymous registry health probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthProbe {
    pub status: u16,
    pub ok: bool,
}

impl RegistryClient {
    // ─── Internal: HTTP transport with retry ────────────────────────

    fn ensure_base_url_scope(&self, url: &str) -> Result<(), LpmError> {
        let parsed = reqwest::Url::parse(url)
            .map_err(|_| LpmError::Config("invalid registry endpoint URL".into()))?;
        self.validate_request_url(&parsed)?;
        if !self.is_base_url_scope(url) {
            return Err(LpmError::Internal(format!(
                "refusing authenticated registry request outside configured base URL (target origin: {})",
                lpm_common::safe_url_origin(url)
            )));
        }
        Ok(())
    }

    /// POST JSON with auth, returning the raw response (for callers that need status/headers).
    pub fn post_json_raw<'fut>(
        &'fut self,
        url: &'fut str,
        body: &'fut serde_json::Value,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move { Ok(self.post_json_raw_with_credentials(url, body).await?.0) })
    }

    /// [`Self::post_json_raw`], with the credentials the request carried,
    /// for the caller to keep out of what it shows from the answer.
    pub(super) async fn post_json_raw_with_credentials(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<(reqwest::Response, SentCredentials), LpmError> {
        self.ensure_base_url_scope(url)?;
        let mut req = self.http.for_url_inner(url).await?.post(url).json(body);
        let bearer = self.current_bearer(AuthPosture::AuthRequired)?;
        if let Some(bearer) = &bearer {
            req = req.bearer_auth(bearer);
        }
        let response = self.send_with_retry(req).await?;
        Ok((response, SentCredentials::none().with(bearer.as_deref())))
    }

    /// POST JSON with auth and, for a request that needs the account's
    /// second factor, its proof, refreshing once when a plain bearer
    /// rejection is safe to retry. Says the CLI can wait for a browser
    /// approval, which the registry then asks for as
    /// `LpmError::BrowserApprovalRequired` naming `operation`.
    ///
    /// Second-factor challenges remain command errors and never trigger a
    /// refresh. Returns the bearer from the successful attempt, including
    /// any automatic refresh.
    pub fn post_json_with_second_factor_and_bearer<'fut>(
        &'fut self,
        url: &'fut str,
        body: &'fut serde_json::Value,
        proof: Option<SecondFactorProof<'fut>>,
        command: &'static str,
        operation: &'static str,
    ) -> lpm_common::BoxFuture<'fut, Result<(serde_json::Value, SecretString), LpmError>> {
        Box::pin(async move {
            let (answer, bearer, ()) = self
                .post_json_with_second_factor_holding(url, body, proof, command, operation, || ())
                .await?;
            Ok((answer, bearer))
        })
    }

    /// [`Self::post_json_with_second_factor_and_bearer`] for a request whose
    /// answer changes a credential the caller then stores, such as a token
    /// rotation. From just before each attempt is sent, after the session's
    /// own recovery, a signal that would end the process waits; the answer
    /// comes with the [`DeferredTermination`] that holds it, for the caller
    /// to drop once it has stored what the answer gave.
    ///
    /// [`DeferredTermination`]: lpm_common::termination::DeferredTermination
    pub fn post_json_with_second_factor_and_bearer_deferring<'fut>(
        &'fut self,
        url: &'fut str,
        body: &'fut serde_json::Value,
        proof: Option<SecondFactorProof<'fut>>,
        command: &'static str,
        operation: &'static str,
    ) -> lpm_common::BoxFuture<
        'fut,
        Result<
            (
                serde_json::Value,
                SecretString,
                lpm_common::termination::DeferredTermination,
            ),
            LpmError,
        >,
    > {
        Box::pin(async move {
            self.post_json_with_second_factor_holding(
                url,
                body,
                proof,
                command,
                operation,
                lpm_common::termination::DeferredTermination::begin,
            )
            .await
        })
    }

    /// The POST of [`Self::post_json_with_second_factor_and_bearer`], calling
    /// `hold` just before each attempt is sent and handing back what the
    /// successful one's call gave.
    pub(crate) async fn post_json_with_second_factor_holding<H>(
        &self,
        url: &str,
        body: &serde_json::Value,
        proof: Option<SecondFactorProof<'_>>,
        command: &'static str,
        operation: &'static str,
        hold: impl Fn() -> H,
    ) -> Result<(serde_json::Value, SecretString, H), LpmError> {
        self.ensure_base_url_scope(url)?;
        self.execute_with_recovery(AuthPosture::AuthRequired, || async {
            let mut request = self
                .http
                .for_url_inner(url)
                .await?
                .post(url)
                .json(body)
                .header(super::second_factor::BROWSER_APPROVAL_SUPPORT_HEADER, "1");
            let bearer = SecretString::from(
                self.current_bearer(AuthPosture::AuthRequired)?
                    .ok_or(LpmError::AuthRequired)?,
            );
            request = request.bearer_auth(bearer.expose_secret());
            if let Some(proof) = proof {
                let (header, value) = proof.header();
                request = request.header(header, value);
            }
            let request = build_request(request)?;
            let credentials = SentCredentials::of(request.headers());
            let held = hold();
            let response = self.send_built_once_preserving_status(request).await?;
            let status = response.status();
            // A refusal keeps its status and code, and a proxy's HTML page
            // reads as what it is rather than as unparseable JSON.
            if !status.is_success() {
                let origin = self.registry_origin(response.url());
                let secrets = credentials.secrets();
                let facts = AnswerFacts::from_headers(response.headers(), &secrets);
                let body = read_capped_error_text(response).await;
                if status == reqwest::StatusCode::UNAUTHORIZED {
                    return Err(second_factor_or_unauthorized(
                        &facts, &body, &origin, command, operation, &secrets,
                    ));
                }
                return Err(registry_refusal(
                    status.as_u16(),
                    &facts,
                    &body,
                    &origin,
                    &secrets,
                ));
            }
            let parsed = parse_capped_api_json::<serde_json::Value>(
                response,
                &format!("{operation} response"),
            )
            .await?;
            Ok((parsed, bearer, held))
        })
        .await
    }

    /// POST JSON with the `lpm login` session's bearer, once, renewing the
    /// session on a 401 and asking again. A refusal keeps the Registry's
    /// status and code, so the caller can tell one it can try again from
    /// one it can't. `operation` names the answer in a parse error.
    pub(super) async fn post_session_json(
        &self,
        url: &str,
        body: &serde_json::Value,
        operation: &str,
    ) -> Result<serde_json::Value, LpmError> {
        self.ensure_base_url_scope(url)?;
        self.execute_with_recovery(AuthPosture::SessionRequired, || async {
            let bearer = self
                .current_bearer(AuthPosture::SessionRequired)?
                .ok_or(LpmError::SessionExpired)?;
            let request = build_request(
                self.http
                    .for_url_inner(url)
                    .await?
                    .post(url)
                    .json(body)
                    .bearer_auth(&bearer),
            )?;
            let credentials = SentCredentials::of(request.headers());
            let response = self.send_built_once_preserving_status(request).await?;
            let status = response.status();
            if !status.is_success() {
                let origin = self.registry_origin(response.url());
                let secrets = credentials.secrets();
                let facts = AnswerFacts::from_headers(response.headers(), &secrets);
                let body = read_capped_error_text(response).await;
                if status == reqwest::StatusCode::UNAUTHORIZED {
                    return Err(unauthorized(&facts, &body, &origin, &secrets));
                }
                return Err(registry_refusal(
                    status.as_u16(),
                    &facts,
                    &body,
                    &origin,
                    &secrets,
                ));
            }
            parse_capped_api_json::<serde_json::Value>(response, &format!("{operation} response"))
                .await
        })
        .await
    }

    /// POST JSON once and preserve every HTTP status for the caller.
    ///
    /// Use this for idempotent, recoverable mutations whose caller must
    /// distinguish a bounded 4xx rejection from an ambiguous transport or
    /// server failure. Network failures are returned without an automatic
    /// retry so the caller's durable recovery record remains authoritative.
    pub fn post_json_raw_status<'fut>(
        &'fut self,
        url: &'fut str,
        body: &'fut serde_json::Value,
    ) -> lpm_common::BoxFuture<'fut, Result<reqwest::Response, LpmError>> {
        Box::pin(async move {
            let request = self.post_json_request(url, body).await?;
            self.send_built_once_preserving_status(request).await
        })
    }

    /// A POST of `body` as JSON to `url`, with the bearer.
    async fn post_json_request(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<reqwest::Request, LpmError> {
        self.ensure_base_url_scope(url)?;
        let mut request = self
            .http
            .for_manual_redirect_url_inner(url)
            .await?
            .post(url)
            .json(body);
        if let Some(bearer) = self.current_bearer(AuthPosture::AuthRequired)? {
            request = request.bearer_auth(bearer);
        }
        build_request(request)
    }

    pub(super) async fn send_once_preserving_status(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, LpmError> {
        self.send_built_once_preserving_status(build_request(request)?)
            .await
    }

    /// [`Self::send_once_preserving_status`], with the credentials the
    /// request carried, for the caller to keep out of what it shows from the
    /// answer.
    pub(super) async fn send_once_preserving_status_with_credentials(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<(reqwest::Response, SentCredentials), LpmError> {
        let request = build_request(request)?;
        let credentials = SentCredentials::of(request.headers());
        let response = self.send_built_once_preserving_status(request).await?;
        Ok((response, credentials))
    }

    pub(super) async fn send_built_once_preserving_status(
        &self,
        mut request: reqwest::Request,
    ) -> Result<reqwest::Response, LpmError> {
        self.validate_base_url()?;
        if request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION)
            || lpm_http::SENSITIVE_PROOF_HEADERS
                .iter()
                .any(|header| request.headers().contains_key(*header))
        {
            self.ensure_base_url_scope(request.url().as_str())?;
        }
        self.route_to_npm_transport(&mut request);
        self.http
            .for_manual_redirect_url_inner(request.url().as_str())
            .await?
            .execute(request)
            .await
            .map_err(|error| LpmError::Network(lpm_http::error_chain(&error)))
    }

    /// Send one request without retries while following validated redirects
    /// strictly within the configured registry base scope.
    pub(super) async fn send_once_following_in_scope_redirects(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, LpmError> {
        let mut request = build_request(request)?;
        self.validate_base_url()?;
        let origin = lpm_common::safe_url_origin(request.url().as_str());
        self.ensure_base_url_scope(request.url().as_str())?;
        self.route_to_npm_transport(&mut request);
        let provider = super::http::TransferClientProvider(self.http.as_ref());
        let scope = |url: &reqwest::Url| self.is_base_url_scope_parsed(url);
        lpm_http::send_with_replayable_redirects_and_authorization_scope(
            &provider,
            request,
            None,
            Some(&scope),
        )
        .await
        .map_err(|error| match error {
            lpm_http::ReplayableRequestError::Client(err) => err,
            lpm_http::ReplayableRequestError::Request(err)
            | lpm_http::ReplayableRequestError::RequestAfterRedirect(err) => {
                let chain = lpm_http::error_chain(&err);
                if !origin.is_empty() && !chain.contains(&origin) {
                    LpmError::Network(format!("{origin}: {chain}"))
                } else {
                    LpmError::Network(chain)
                }
            }
            other => LpmError::Network(other.to_string()),
        })
    }

    /// Issue one anonymous health request without install-grade retries.
    /// Diagnostic callers apply their own whole-operation deadline.
    pub fn diagnostic_health_check_once<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<HealthProbe, LpmError>> {
        Box::pin(async move {
            let raw_url = format!("{}/api/registry/health", self.base_url);
            let mut parsed = reqwest::Url::parse(&raw_url).map_err(|error| {
                LpmError::Network(format!("invalid registry health URL: {error}"))
            })?;
            parsed.set_username("").map_err(|_| {
                LpmError::Network("registry health URL cannot contain userinfo".into())
            })?;
            parsed.set_password(None).map_err(|_| {
                LpmError::Network("registry health URL cannot contain userinfo".into())
            })?;
            let url = parsed.to_string();
            let request = self
                .build_get_with_posture(&url, AuthPosture::AnonymousOnly)
                .await?;
            let status = self
                .send_once_following_in_scope_redirects(request)
                .await?
                .status();
            Ok(HealthProbe {
                status: status.as_u16(),
                ok: status.is_success(),
            })
        })
    }

    /// POST JSON once, refresh on a bearer 401, then retry the operation once.
    /// Every non-401 HTTP status remains available to the caller, with the
    /// credentials the request carried, for the caller to keep out of
    /// anything it shows from the answer. `body_secrets` are what `body`
    /// carries that no answer may repeat, such as a token it hands over,
    /// which those credentials hold too; a 401's refusal leaves them all
    /// out.
    pub fn post_json_raw_status_with_recovery<'fut>(
        &'fut self,
        url: &'fut str,
        body: &'fut serde_json::Value,
        body_secrets: &'fut [&'fut str],
    ) -> lpm_common::BoxFuture<'fut, Result<(reqwest::Response, SentCredentials), LpmError>> {
        Box::pin(async move {
            self.execute_with_recovery(AuthPosture::AuthRequired, || async {
                let request = self.post_json_request(url, body).await?;
                let credentials =
                    SentCredentials::of(request.headers()).with(body_secrets.iter().copied());
                let response = self.send_built_once_preserving_status(request).await?;
                if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                    let origin = self.registry_origin(response.url());
                    let secrets = credentials.secrets();
                    let facts = AnswerFacts::from_headers(response.headers(), &secrets);
                    let text = read_capped_error_text(response).await;
                    return Err(unauthorized(&facts, &text, &origin, &secrets));
                }
                Ok((response, credentials))
            })
            .await
        })
    }

    /// Build a GET request with auth headers (defaults to `AuthRequired`
    /// posture). Use `build_get_with_posture` for explicit control.
    ///
    /// Async + fallible because the underlying client dispatch may
    /// lazy-build a per-origin client (and that build can fail with a
    /// cited cert error).
    pub(super) async fn build_get(&self, url: &str) -> Result<reqwest::RequestBuilder, LpmError> {
        self.build_get_with_posture(url, AuthPosture::AuthRequired)
            .await
    }

    /// Build a GET request honoring the caller's auth posture.
    ///
    /// `AnonymousOnly` and `AnonymousPreferred` postures must NOT attach
    /// the bearer even when one is stored; `current_bearer` already returns
    /// `None` for those postures.
    ///
    /// Async + fallible (see [`Self::build_get`]).
    pub(super) async fn build_get_with_posture(
        &self,
        url: &str,
        posture: AuthPosture,
    ) -> Result<reqwest::RequestBuilder, LpmError> {
        let mut req = self.http.for_url_inner(url).await?.get(url);
        if let Some(bearer) = self.current_bearer(posture)? {
            req = req.bearer_auth(bearer);
        }
        Ok(req)
    }

    /// Generic GET → deserialize JSON helper at a specified posture.
    /// Use for methods that should not attach the bearer
    /// (`AnonymousOnly` / `AnonymousPreferred`).
    pub(super) async fn get_json_anon<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        posture: AuthPosture,
    ) -> Result<T, LpmError> {
        debug_assert!(
            !posture.attaches_bearer(),
            "get_json_anon must only be called with anonymous postures; \
             use get_json + execute_with_recovery for AuthRequired/SessionRequired"
        );
        let response = self
            .send_with_retry(self.build_get_with_posture(url, posture).await?)
            .await?;
        parse_capped_api_json(response, &format!("response from {url}")).await
    }

    pub(super) async fn get_json_anon_same_origin<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        posture: AuthPosture,
    ) -> Result<T, LpmError> {
        debug_assert!(
            !posture.attaches_bearer(),
            "get_json_anon_same_origin must only be called with anonymous postures; \
             use get_json_same_origin + execute_with_recovery for AuthRequired/SessionRequired"
        );
        let response = self
            .send_with_retry_same_origin(self.build_get_with_posture(url, posture).await?)
            .await?;
        parse_capped_api_json(response, &format!("response from {url}")).await
    }

    /// Whether a request with `posture` would refresh the session before it
    /// is sent, because the stored token is missing or known to be expired.
    pub(super) fn session_refreshes_before_use(
        &self,
        posture: AuthPosture,
    ) -> Result<bool, LpmError> {
        if posture == AuthPosture::PackageRead || !posture.allows_recovery() {
            return Ok(false);
        }
        let Some(session) = &self.session else {
            return Ok(false);
        };
        let Some(source) = session.current_source()? else {
            return Ok(false);
        };
        Ok(source.refresh_policy() == RefreshPolicy::IfRefreshable
            && (!session.has_token()?
                || lpm_auth::session_needs_proactive_refresh(session.registry_url())))
    }

    /// Resolve the bearer to attach for a given posture.
    ///
    /// - `AnonymousOnly` / `AnonymousPreferred`: returns `None` even if a
    ///   token is stored. Anonymous endpoints stay anonymous.
    /// - `AuthRequired` / `SessionRequired`: returns the live bearer from
    ///   `SessionManager` if one is attached, otherwise the legacy
    ///   `self.token` (kept for tests and callers that build the client
    ///   without a session). `SessionManager` is the source of truth —
    ///   after a silent refresh rotation, this method returns the
    ///   rotated value automatically.
    ///
    /// **Never returns `Some("")`.** Empty tokens are filtered so
    /// downstream `bearer_auth(empty)` calls cannot produce
    /// `Authorization: Bearer ` (empty value) headers.
    pub(super) fn current_bearer(&self, posture: AuthPosture) -> Result<Option<String>, LpmError> {
        if !posture.attaches_bearer() {
            return Ok(None);
        }
        // Use the lazy variant so keychain classification fires on the
        // first actual network request, not at process startup. Warm /
        // offline / fully-cached runs skip the ~50 ms macOS Keychain IPC
        // entirely because this method is never reached.
        if let Some(session) = &self.session
            && let Some(b) = session.current_bearer_lazy()?
            && !b.is_empty()
        {
            return Ok(Some(b));
        }
        if let Some(token) = self
            .token
            .as_ref()
            .map(|s| s.expose_secret().to_string())
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(token));
        }
        Ok(self.ci_read_token(posture))
    }

    /// The read token the CI job's OIDC identity was exchanged for, for a
    /// request to the registry it came from that a read token can make.
    fn ci_read_token(&self, posture: AuthPosture) -> Option<String> {
        if posture == AuthPosture::SessionRequired {
            return None;
        }
        self.ci_read
            .as_ref()
            .filter(|credential| credential.serves(&self.base_url))
            .and_then(|credential| credential.token())
    }

    /// Exchanges the CI job's OIDC identity for a read token, for a caller
    /// that needs one before any read is refused, as the npm firewall's
    /// checks do. Whether this client now sends one; never when it has a
    /// credential of its own. An exchange that failed is
    /// [`LpmError::CiReadExchangeFailed`], with its reason.
    pub fn obtain_ci_read_token_for_reads<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<bool, LpmError>> {
        Box::pin(async move {
            if self.has_bearer_for_posture(AuthPosture::AuthRequired)? {
                return Ok(false);
            }
            let upfront = match self
                .ci_read
                .as_ref()
                .filter(|credential| credential.serves(&self.base_url))
            {
                Some(credential) => {
                    credential
                        .obtain(self, None, super::ci_read::CiReadPurpose::Upfront)
                        .await
                }
                None => false,
            };
            if upfront {
                return Ok(true);
            }
            match self.ci_read_exchange_failure() {
                Some(reason) => Err(LpmError::CiReadExchangeFailed(reason)),
                None => Ok(false),
            }
        })
    }

    /// Exchanges the CI job's OIDC identity for a read token after a package
    /// read was refused: with no credential at all, for any `refusal`; or with
    /// a token an earlier exchange got, which it renews only when the
    /// registry refused that token itself. A refusal of one package, such as
    /// a 404, leaves a token that works for others alone. Whether a token is
    /// now at hand that wasn't the one refused, or why the read may not
    /// exchange.
    pub(super) async fn obtain_ci_read_token(
        &self,
        rejected_bearer: Option<&str>,
        refusal: PackageRefusal,
    ) -> ReadRecovery {
        let Some(credential) = self
            .ci_read
            .as_ref()
            .filter(|credential| credential.serves(&self.base_url))
        else {
            return ReadRecovery::GiveUp;
        };
        let renewal = match rejected_bearer {
            None => false,
            Some(rejected) if credential.issued(rejected) => {
                // Another task may have renewed it since this request left.
                if credential.token().is_some_and(|token| token != rejected) {
                    return ReadRecovery::Retry;
                }
                if refusal != PackageRefusal::Credential {
                    return ReadRecovery::GiveUp;
                }
                true
            }
            Some(_) => return ReadRecovery::GiveUp,
        };
        // A token an exchange got that lapsed goes out as no credential at
        // all; replacing it is still a renewal.
        if let Some(why) = credential.declined(renewal || credential.has_issued()) {
            if credential.settled_token_other_than(rejected_bearer).await {
                return ReadRecovery::Retry;
            }
            // A 404 or 403 without a credential is most often a package
            // that doesn't exist; only a request for one says a token would
            // have helped.
            if refusal != PackageRefusal::Credential {
                return ReadRecovery::GiveUp;
            }
            return ReadRecovery::Declined(why.to_owned());
        }
        let refused_read = super::ci_read::CiReadPurpose::RefusedRead;
        if credential.obtain(self, rejected_bearer, refused_read).await {
            ReadRecovery::Retry
        } else {
            ReadRecovery::GiveUp
        }
    }

    fn ci_read_issued(&self, bearer: &str) -> bool {
        self.ci_read
            .as_ref()
            .is_some_and(|credential| credential.issued(bearer))
    }

    /// Why this client or a clone couldn't get a CI read token a read
    /// needed: the exchange failed, or a refused read the command couldn't
    /// get past may not exchange. For the caller to report once when nothing
    /// it shows already says so, as when the read was tolerated.
    pub fn ci_read_failure(&self) -> Option<String> {
        self.ci_read
            .as_ref()
            .filter(|credential| credential.serves(&self.base_url))
            .and_then(|credential| credential.unresolved_failure())
    }

    /// Why an exchange of the CI job's OIDC identity failed, if one did.
    fn ci_read_exchange_failure(&self) -> Option<String> {
        self.ci_read
            .as_ref()
            .filter(|credential| credential.serves(&self.base_url))
            .and_then(|credential| credential.failure())
    }

    /// `error`, the refusal of a read that recovery couldn't fix, with the
    /// reason an exchange of the CI job's OIDC identity failed, if one did:
    /// that reason, such as a read policy that is turned off, says what to
    /// fix, where "authentication required" doesn't. An error that can't
    /// carry it leaves it to [`Self::ci_read_failure`]'s caller.
    fn with_ci_read_failure(&self, error: LpmError) -> LpmError {
        match self.ci_read_exchange_failure() {
            Some(reason) => with_ci_read_reason(error, &reason),
            None => error,
        }
    }

    pub(super) async fn recover_package_read_session(
        &self,
        rejected_bearer: Option<&str>,
        refusal: PackageRefusal,
    ) -> Result<ReadRecovery, LpmError> {
        // A token the CI job's OIDC identity was exchanged for is renewed or
        // replaced on its own terms: once it nears expiry the session's bearer
        // differs from it without anyone having refreshed anything.
        if let Some(rejected) = rejected_bearer
            && self.ci_read_issued(rejected)
        {
            return Ok(self.obtain_ci_read_token(rejected_bearer, refusal).await);
        }
        let Some(session) = &self.session else {
            return Ok(self.obtain_ci_read_token(rejected_bearer, refusal).await);
        };
        let mut attempted = self.package_read_recovery.lock().await;
        if self.current_bearer(AuthPosture::PackageRead)?.as_deref() != rejected_bearer {
            return Ok(ReadRecovery::Retry);
        }
        if *attempted {
            return Ok(ReadRecovery::GiveUp);
        }
        if !session
            .current_source()?
            .is_some_and(|source| source.refresh_policy() == RefreshPolicy::IfRefreshable)
        {
            drop(attempted);
            return Ok(self.obtain_ci_read_token(rejected_bearer, refusal).await);
        }
        *attempted = true;
        match session.refresh_now().await {
            Ok(_) => Ok(ReadRecovery::Retry),
            Err(error) if error.is_credential_storage_failure() => Err(error),
            Err(_) => Ok(ReadRecovery::GiveUp),
        }
    }

    pub(super) async fn execute_with_package_access_recovery<F, T, Fut>(
        &self,
        op: F,
    ) -> Result<T, LpmError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, LpmError>>,
    {
        let rejected_bearer = self.current_bearer(AuthPosture::PackageRead)?;
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        match self
            .execute_with_recovery(AuthPosture::PackageRead, || {
                attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                op()
            })
            .await
        {
            // lpm.dev answers a read it won't serve without a credential with
            // 401 AUTH_REQUIRED, and one a credential may not make with 403
            // or 404. A token the CI job's OIDC identity was exchanged for is
            // renewed on any 401, such as one whose read policy's owner lost
            // access: the next exchange either works or says why it can't.
            Err(error)
                if error.is_not_found()
                    || error.is_forbidden()
                    || matches!(
                        error,
                        LpmError::AuthRequired
                            | LpmError::PackageInstallDenied { .. }
                            | LpmError::Http {
                                status: 403 | 404,
                                ..
                            }
                    )
                    || (error.http_status() == Some(401)
                        && rejected_bearer
                            .as_deref()
                            .is_some_and(|bearer| self.ci_read_issued(bearer))) =>
            {
                let refusal = if matches!(error, LpmError::AuthRequired)
                    || error.http_status() == Some(401)
                {
                    PackageRefusal::Credential
                } else {
                    PackageRefusal::Package
                };
                if attempts.load(std::sync::atomic::Ordering::Relaxed) != 1 {
                    return Err(self.with_ci_read_failure(error));
                }
                match self
                    .recover_package_read_session(rejected_bearer.as_deref(), refusal)
                    .await?
                {
                    ReadRecovery::Retry => op().await,
                    ReadRecovery::Declined(why) if self.ci_read_exchange_failure().is_none() => {
                        if let Some(credential) = &self.ci_read {
                            credential.record_unresolved_decline(&why);
                        }
                        Err(with_ci_read_reason(error, &why))
                    }
                    ReadRecovery::Declined(_) | ReadRecovery::GiveUp => {
                        Err(self.with_ci_read_failure(error))
                    }
                }
            }
            result => result,
        }
    }

    /// Execute an HTTP-bearing operation, handling lazy refresh on 401
    /// for refresh-backed sessions.
    ///
    /// Contract:
    /// 0. **Proactive pass.** If posture allows recovery AND the
    ///    session source is refresh-eligible AND we already know the
    ///    cached state needs help (empty-secret placeholder OR local
    ///    expiry metadata says past TTL), attempt a silent refresh before the
    ///    first request. Network and server failures here are best-effort
    ///    because the existing access token may still work. Credential-storage
    ///    failures are returned because continuing could use partially
    ///    persisted rotated state.
    /// 1. Run `op()` once. Closure reads bearer via `current_bearer`,
    ///    which sees any rotated token from the proactive pass.
    /// 2. If it returns `LpmError::AuthRequired` AND the posture
    ///    allows recovery AND the session source is refreshable,
    ///    attempt one silent refresh (reactive pass).
    /// 3. On refresh success, run `op()` again.
    /// 4. On refresh failure, return `LpmError::SessionExpired`.
    ///
    /// Never loops. Never refreshes for explicit/env/CI/confirmed-legacy
    /// sources. The fuse on `provider.rs::batch_disabled` only ever sees
    /// post-recovery 401s — transient 401s are absorbed here.
    ///
    /// **Why both proactive AND reactive?** The reactive pass alone
    /// requires the server to return 401 to trigger refresh. Mock
    /// registries and proxies that return 404/403 for "no bearer
    /// where one was needed" wouldn't trigger it, leaving the
    /// refresh-only-state recovery contract untestable end-to-end.
    /// The proactive pass closes that gap by acting on local state
    /// the client already knows (empty cache or expired metadata),
    /// matching the symmetric `bearer_string_for` contract used by
    /// non-RegistryClient callers.
    pub(super) async fn execute_with_recovery<F, T, Fut>(
        &self,
        posture: AuthPosture,
        op: F,
    ) -> Result<T, LpmError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, LpmError>>,
    {
        // Proactive pass.
        if posture != AuthPosture::PackageRead
            && posture.allows_recovery()
            && let Some(session) = &self.session
            && let Some(source) = session.current_source()?
            && source.refresh_policy() == RefreshPolicy::IfRefreshable
        {
            // Three triggers, all "we already know the cache can't be
            // trusted":
            //   - empty-secret placeholder (refresh-only state)
            //   - local expiry metadata says past TTL
            //   - local expiry metadata file is corrupted (can't tell
            //     whether the cache is valid → ask the server)
            //
            // Fresh-login case is preserved: login.rs writes valid
            // expiry metadata on success, so the metadata-missing
            // path stays optimistic (no refresh fired).
            let needs_proactive = !session.has_token()?
                || lpm_auth::session_needs_proactive_refresh(session.registry_url());
            if needs_proactive
                && let Err(error) = session.refresh_now().await
                && error.is_credential_storage_failure()
            {
                return Err(error);
            }
        }

        let first = op().await;
        match first {
            Err(LpmError::AuthRequired) if posture.allows_recovery() => {
                let Some(session) = &self.session else {
                    return Err(LpmError::AuthRequired);
                };
                let Some(source) = session.current_source()? else {
                    return Err(LpmError::AuthRequired);
                };
                if matches!(
                    source,
                    lpm_auth::TokenSource::EnvVar | lpm_auth::TokenSource::CiToken
                ) {
                    return Err(LpmError::EnvTokenRejected);
                }
                if source.refresh_policy() != RefreshPolicy::IfRefreshable {
                    return Err(LpmError::AuthRequired);
                }

                match session.refresh_now().await {
                    Ok(_rotated) => {
                        // Re-run; the closure re-reads `current_bearer`,
                        // which now returns the rotated value via the
                        // session cache.
                        op().await
                    }
                    Err(LpmError::SessionExpired) => Err(LpmError::SessionExpired),
                    Err(other) => Err(other),
                }
            }
            other => other,
        }
    }

    /// Generic GET → deserialize JSON helper (with auth).
    pub(super) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<T, LpmError> {
        let response = self.send_with_retry(self.build_get(url).await?).await?;
        parse_capped_api_json(response, &format!("response from {url}")).await
    }

    pub(super) async fn get_json_same_origin<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<T, LpmError> {
        let response = self
            .send_with_retry_same_origin(self.build_get(url).await?)
            .await?;
        parse_capped_api_json(response, &format!("response from {url}")).await
    }

    /// Send a publish request with safe retry logic (S4).
    ///
    /// Unlike `send_with_retry`, this reconciles every ambiguous response
    /// against the exact artifact integrity before it can replay the body.
    pub(super) async fn send_publish_safe<F>(
        &self,
        mut request_factory: F,
        payload: &lpm_http::ReplayableRequestBody,
        bearer: Option<&str>,
        encoded_name: &str,
        published_version: &str,
        published_integrity: &str,
    ) -> Result<PublishSafeResponse, LpmError>
    where
        F: FnMut() -> Result<reqwest::RequestBuilder, LpmError>,
    {
        self.validate_base_url()?;

        let mut last_error = None;
        let mut waited_long = false;
        let mut attempt = 0u32;
        let mut conn_refused_attempts = 0u32;

        loop {
            let req = request_factory()?
                .build()
                .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;
            let credentials = SentCredentials::of(req.headers()).with(bearer);

            let transfer = super::http::TransferClientProvider(self.http.as_ref());
            let first_party_scope = |url: &reqwest::Url| self.is_base_url_scope_parsed(url);
            match lpm_http::send_with_replayable_redirects_and_authorization_scope(
                &transfer,
                req,
                Some(payload),
                Some(&first_party_scope),
            )
            .await
            {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if matches!(status, 200..=299 | 304) {
                        return Ok(PublishSafeResponse::Response(response));
                    }
                    let secrets = credentials.secrets();
                    let facts = AnswerFacts::from_headers(response.headers(), &secrets);
                    let origin = self.registry_origin(response.url());

                    match status {
                        // Non-retryable client errors — fail immediately
                        401 => {
                            let body = read_capped_error_text(response).await;
                            return Err(second_factor_or_unauthorized(
                                &facts,
                                &body,
                                &origin,
                                "lpm publish",
                                "publish",
                                &secrets,
                            ));
                        }
                        403 => {
                            let body = read_capped_error_text(response).await;
                            if publish_refusal_is_version_exists(&body, published_version) {
                                return Err(version_exists_error(published_version));
                            }
                            return Err(registry_refusal(status, &facts, &body, &origin, &secrets));
                        }
                        404 => {
                            let body = read_capped_error_text(response).await;
                            return Err(registry_refusal(status, &facts, &body, &origin, &secrets));
                        }

                        // S4: 500 — do NOT retry. Server may have stored the version.
                        // Check if the version now exists on the registry.
                        500 => {
                            let body_text = read_capped_error_text(response).await;
                            tracing::warn!("publish got HTTP 500 — checking if version was stored");

                            match self
                                .reconcile_publish_artifact(
                                    encoded_name,
                                    published_version,
                                    published_integrity,
                                )
                                .await
                                .map_err(ambiguous_publish_reconciliation_error)?
                            {
                                PublishReconciliation::Matched(metadata) => {
                                    tracing::info!(
                                        version = published_version,
                                        "published artifact integrity matched after HTTP 500"
                                    );
                                    return Ok(PublishSafeResponse::Recovered(metadata));
                                }
                                PublishReconciliation::Missing => {}
                            }

                            return Err(registry_refusal(
                                status, &facts, &body_text, &origin, &secrets,
                            ));
                        }

                        // Rate limit — respect Retry-After
                        429 => {
                            let wait = if attempt < MAX_RETRIES {
                                rate_limit_wait(&facts, &mut waited_long)
                            } else {
                                None
                            };
                            let body = read_capped_error_text(response).await;
                            last_error =
                                Some(registry_refusal(status, &facts, &body, &origin, &secrets));
                            let Some(wait) = wait else {
                                break;
                            };
                            // Honor the test-only backoff override so
                            // 429-flood retry-exhaustion tests don't
                            // hang on the server-supplied Retry-After.
                            attempt += 1;
                            tokio::time::sleep(backoff_override().unwrap_or(wait)).await;
                            continue;
                        }

                        // Retryable gateway errors only (NOT 500)
                        502..=504 => {
                            let body = read_capped_error_text(response).await;
                            last_error =
                                Some(registry_refusal(status, &facts, &body, &origin, &secrets));
                            match self
                                .reconcile_publish_artifact(
                                    encoded_name,
                                    published_version,
                                    published_integrity,
                                )
                                .await
                                .map_err(ambiguous_publish_reconciliation_error)?
                            {
                                PublishReconciliation::Matched(metadata) => {
                                    tracing::info!(
                                        version = published_version,
                                        status,
                                        "published artifact integrity matched after gateway error"
                                    );
                                    return Ok(PublishSafeResponse::Recovered(metadata));
                                }
                                PublishReconciliation::Missing => {}
                            }
                            if attempt < MAX_RETRIES {
                                let delay = backoff_delay(attempt);
                                attempt += 1;
                                tokio::time::sleep(delay).await;
                                continue;
                            }
                            break;
                        }

                        // Other errors — fail immediately
                        _ => {
                            let body = read_capped_error_text(response).await;
                            return Err(registry_refusal(status, &facts, &body, &origin, &secrets));
                        }
                    }
                }
                Err(failure) => {
                    let (error, permanent, redirected, conn_refused) = match failure {
                        lpm_http::ReplayableRequestError::Client(error) => return Err(error),
                        lpm_http::ReplayableRequestError::Request(error) => (
                            LpmError::Network(lpm_http::error_chain(&error)),
                            lpm_http::is_permanent_tls_failure(&error),
                            false,
                            lpm_http::is_connection_refused(&error),
                        ),
                        lpm_http::ReplayableRequestError::RequestAfterRedirect(error) => (
                            LpmError::Network(lpm_http::error_chain(&error)),
                            lpm_http::is_permanent_tls_failure(&error),
                            true,
                            lpm_http::is_connection_refused(&error),
                        ),
                        // The deadline can run out between redirect hops,
                        // after the registry read the publish.
                        lpm_http::ReplayableRequestError::Timeout => (
                            LpmError::Network("publish request timed out".into()),
                            false,
                            false,
                            false,
                        ),
                        // A probe would wait on the same unprepared client. On
                        // a retry, the earlier attempt's answer, already
                        // reconciled, is why the publish failed.
                        lpm_http::ReplayableRequestError::TimeoutBeforeRequest => {
                            return Err(last_error.take().unwrap_or_else(|| {
                                LpmError::Network(
                                    "publish request timed out before it was sent".into(),
                                )
                            }));
                        }
                        refused => return Err(LpmError::Network(refused.to_string())),
                    };
                    // A handshake refused on the first hop means the registry
                    // never read the publish. After a redirect it may have.
                    if permanent && !redirected {
                        return Err(error);
                    }
                    last_error = Some(error);
                    match self
                        .reconcile_publish_artifact(
                            encoded_name,
                            published_version,
                            published_integrity,
                        )
                        .await
                    {
                        Ok(PublishReconciliation::Matched(metadata)) => {
                            tracing::info!(
                                version = published_version,
                                "published artifact integrity matched after network error"
                            );
                            return Ok(PublishSafeResponse::Recovered(metadata));
                        }
                        Ok(PublishReconciliation::Missing) => {}
                        Err(probe_error) => {
                            return Err(ambiguous_publish_reconciliation_error(probe_error));
                        }
                    }
                    // Replaying the publish would meet the same certificate.
                    if permanent {
                        break;
                    }
                    if conn_refused {
                        if let Some(delay) = connection_refused_retry_delay(conn_refused_attempts) {
                            conn_refused_attempts += 1;
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        break;
                    }
                    if attempt < MAX_RETRIES {
                        let delay = backoff_delay(attempt);
                        attempt += 1;
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    break;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| LpmError::Network("publish failed after retries".into())))
    }

    async fn reconcile_publish_artifact(
        &self,
        encoded_name: &str,
        published_version: &str,
        published_integrity: &str,
    ) -> Result<PublishReconciliation, LpmError> {
        let check_url = format!("{}/api/registry/{}", self.base_url, encoded_name);
        let request = self.build_get(&check_url).await.map_err(|error| {
            LpmError::Registry(format!(
                "publish recovery probe could not be built: {error}"
            ))
        })?;
        let response = match self.send_with_retry(request).await {
            Ok(response) => response,
            Err(error) if error.is_not_found() => return Ok(PublishReconciliation::Missing),
            Err(error) => {
                return Err(LpmError::Registry(format!(
                    "publish recovery probe failed: {error}"
                )));
            }
        };
        let metadata =
            parse_capped_api_json::<serde_json::Value>(response, "publish recovery metadata")
                .await?;
        let Some(version) = metadata
            .get("versions")
            .and_then(serde_json::Value::as_object)
            .and_then(|versions| versions.get(published_version))
        else {
            return Ok(PublishReconciliation::Missing);
        };
        let stored_integrity = version
            .get("dist")
            .and_then(|dist| dist.get("integrity"))
            .and_then(serde_json::Value::as_str);
        if stored_integrity == Some(published_integrity) {
            return Ok(PublishReconciliation::Matched(metadata));
        }
        Err(LpmError::Registry(format!(
            "version {published_version} exists after an ambiguous publish response, but its stored integrity {} does not match the attempted artifact integrity {published_integrity}; inspect the registry before retrying",
            stored_integrity.unwrap_or("<missing>")
        )))
    }

    /// Send a request with retry logic for transient failures.
    ///
    /// Retries on: 408 (timeout), 429 (rate limit), 500, 502, 503, 504, and
    /// network failures other than a TLS failure no retry can change, such as
    /// an untrusted certificate.
    /// Uses exponential backoff with jitter.
    /// Non-retryable errors (401, 403, 404, 422) fail immediately.
    pub(super) async fn send_with_retry(
        &self,
        request_builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, LpmError> {
        self.send_with_retry_with_npmrc_auth(request_builder, None)
            .await
    }

    pub(super) async fn send_with_retry_same_origin(
        &self,
        request_builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, LpmError> {
        let request = request_builder
            .build()
            .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;
        self.send_request_with_retry_and_client_provider_with_redirect_policy(
            request,
            None,
            None,
            self.http.as_ref(),
            FailedAnswer::Error,
            lpm_http::RedirectOriginPolicy::SameOriginOnly,
        )
        .await
        .and_then(Answered::into_response)
    }

    pub(super) async fn send_with_retry_with_npmrc_auth(
        &self,
        request_builder: reqwest::RequestBuilder,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<reqwest::Response, LpmError> {
        let request = request_builder
            .build()
            .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;

        self.send_request_with_retry_and_npmrc_auth(request, None, auth)
            .await
    }

    pub(super) async fn send_request_with_retry_and_npmrc_auth(
        &self,
        request: reqwest::Request,
        client_override: Option<reqwest::Client>,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) -> Result<reqwest::Response, LpmError> {
        self.send_request_with_retry_and_client_provider(
            request,
            client_override,
            auth,
            self.http.as_ref(),
            FailedAnswer::Error,
        )
        .await
        .and_then(Answered::into_response)
    }

    /// Sends a request as [`send_with_retry`](Self::send_with_retry) does,
    /// retrying a timeout, a rate limit, a server error or a network
    /// failure, but hands back any other answer, and the last one retried,
    /// with its status, and its body with the request's credentials
    /// redacted.
    pub(super) async fn send_with_retry_keeping_status(
        &self,
        request_builder: reqwest::RequestBuilder,
    ) -> Result<Answered, LpmError> {
        let request = request_builder
            .build()
            .map_err(|e| LpmError::Network(format!("failed to build request: {e}")))?;
        self.send_request_with_retry_and_client_provider(
            request,
            None,
            None,
            self.http.as_ref(),
            FailedAnswer::Response,
        )
        .await
    }

    pub(super) async fn send_request_with_retry_and_client_provider<P>(
        &self,
        request: reqwest::Request,
        client_override: Option<reqwest::Client>,
        auth: Option<&crate::npmrc::RegistryAuth>,
        provider: &P,
        failed: FailedAnswer,
    ) -> Result<Answered, LpmError>
    where
        P: super::http::RetriedClientProvider,
    {
        self.send_request_with_retry_and_client_provider_with_redirect_policy(
            request,
            client_override,
            auth,
            provider,
            failed,
            lpm_http::RedirectOriginPolicy::AllowCrossOrigin,
        )
        .await
    }

    #[tracing::instrument(
        target = "lpm_install_timeline",
        level = "debug",
        name = "http_request",
        skip_all
    )]
    async fn send_request_with_retry_and_client_provider_with_redirect_policy<P>(
        &self,
        request: reqwest::Request,
        client_override: Option<reqwest::Client>,
        auth: Option<&crate::npmrc::RegistryAuth>,
        provider: &P,
        failed: FailedAnswer,
        redirect_policy: lpm_http::RedirectOriginPolicy,
    ) -> Result<Answered, LpmError>
    where
        P: super::http::RetriedClientProvider,
    {
        let mut request = request;
        let routed_to_npm_transport = self.route_to_npm_transport(&mut request);
        self.validate_base_url()?;
        self.validate_request_url(request.url())?;

        let mut last_error;
        let mut waited_long = false;
        let mut first_attempt_req = request.try_clone();
        let can_reselect_redirect_clients = first_attempt_req.is_some();
        let attempts_use_provider = client_override.is_none() && can_reselect_redirect_clients;
        let mut attempt = 0u32;
        let mut conn_refused_attempts = 0u32;

        loop {
            tracing::event!(name: "request_attempt", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
            let req = match first_attempt_req.take() {
                Some(req) => req,
                None => request.try_clone().ok_or_else(|| {
                    LpmError::Network("request body cannot be retried (not cloneable)".into())
                })?,
            };

            let response = if let Some(client) = client_override.as_ref() {
                client.execute(req).await
            } else if can_reselect_redirect_clients {
                let first_party_request =
                    auth.is_none() && self.is_base_url_scope_parsed(req.url());
                let authorization_allowed = |url: &reqwest::Url| {
                    if let Some(credential) = auth {
                        credential.matches_destination(url)
                    } else {
                        self.is_base_url_scope_parsed(url)
                    }
                };
                let authorization_scope = (auth.is_some() || first_party_request).then_some(
                    &authorization_allowed as &(dyn Fn(&reqwest::Url) -> bool + Send + Sync),
                );
                match lpm_http::send_with_replayable_redirects_with_policy(
                    provider,
                    req,
                    None,
                    authorization_scope,
                    redirect_policy,
                )
                .await
                {
                    Ok(response) => Ok(response),
                    Err(lpm_http::ReplayableRequestError::Client(error)) => return Err(error),
                    Err(
                        lpm_http::ReplayableRequestError::Request(error)
                        | lpm_http::ReplayableRequestError::RequestAfterRedirect(error),
                    ) => Err(error),
                    Err(error) => return Err(LpmError::Network(error.to_string())),
                }
            } else {
                self.http
                    .for_url_inner(req.url().as_str())
                    .await?
                    .execute(req)
                    .await
            };
            match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    tracing::event!(name: "headers_observed", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64, status = u64::from(status));
                    if matches!(status, 200..=299 | 304) {
                        return Ok(Answered::Success(response));
                    }
                    let retried = matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
                        && attempt < MAX_RETRIES;
                    if attempts_use_provider && answer_fails_its_connection(status) {
                        provider.attempt_failed();
                    }
                    let credentials = SentCredentials::of(request.headers());
                    let secrets = credentials.secrets();
                    let facts = AnswerFacts::from_headers(response.headers(), &secrets);
                    let origin =
                        self.answer_origin(&request, response.url(), routed_to_npm_transport);
                    if failed == FailedAnswer::Response && !retried {
                        let body = read_capped_error_text(response).await;
                        return Ok(Answered::Failed(FailedResponse {
                            status,
                            body,
                            facts,
                            origin,
                            credentials,
                        }));
                    }

                    match status {
                        // Non-retryable errors — fail immediately
                        401 => {
                            let body = read_capped_error_text(response).await;
                            return Err(unauthorized(&facts, &body, &origin, &secrets));
                        }
                        // Retryable: rate limit
                        429 => {
                            if attempt < MAX_RETRIES
                                && let Some(wait) = rate_limit_wait(&facts, &mut waited_long)
                            {
                                // Honor the test-only backoff override here
                                // too — see the sibling site in publish-path.
                                let delay = backoff_override().unwrap_or(wait);
                                tracing::event!(name: "backoff_start", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                                tokio::time::sleep(delay).await;
                                tracing::event!(name: "backoff_end", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                                attempt += 1;
                                continue;
                            }
                            // Read only once the limit stands, for what it says.
                            let body = tokio::time::timeout(
                                RETRY_ERROR_BODY_TIMEOUT,
                                read_capped_error_text(response),
                            )
                            .await
                            .unwrap_or_default();
                            last_error =
                                Some(registry_refusal(status, &facts, &body, &origin, &secrets));
                            break;
                        }

                        // Retryable: server errors and timeouts
                        408 | 500 | 502 | 503 | 504 => {
                            let body = tokio::time::timeout(
                                RETRY_ERROR_BODY_TIMEOUT,
                                read_capped_error_text(response),
                            )
                            .await
                            .unwrap_or_default();
                            last_error =
                                Some(registry_refusal(status, &facts, &body, &origin, &secrets));
                            if attempt < MAX_RETRIES {
                                let delay = backoff_delay(attempt);
                                tracing::event!(name: "backoff_start", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                                tokio::time::sleep(delay).await;
                                tracing::event!(name: "backoff_end", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                                attempt += 1;
                                continue;
                            }
                            break;
                        }

                        // Other errors — fail immediately
                        _ => {
                            let body = read_capped_error_text(response).await;
                            return Err(registry_refusal(status, &facts, &body, &origin, &secrets));
                        }
                    }
                }
                Err(error) => {
                    tracing::event!(name: "request_failed", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                    let permanent = lpm_http::is_permanent_tls_failure(&error);
                    let conn_refused = lpm_http::is_connection_refused(&error);
                    let error = LpmError::Network(lpm_http::error_chain(&error));
                    if permanent {
                        return Err(error);
                    }
                    if attempts_use_provider {
                        provider.attempt_failed();
                    }
                    last_error = Some(error);
                    if conn_refused {
                        if let Some(delay) = connection_refused_retry_delay(conn_refused_attempts) {
                            tracing::event!(name: "backoff_start", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = conn_refused_attempts as u64);
                            tokio::time::sleep(delay).await;
                            tracing::event!(name: "backoff_end", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = conn_refused_attempts as u64);
                            conn_refused_attempts += 1;
                            continue;
                        }
                        break;
                    }
                    if attempt < MAX_RETRIES {
                        let delay = backoff_delay(attempt);
                        tracing::event!(name: "backoff_start", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                        tokio::time::sleep(delay).await;
                        tracing::event!(name: "backoff_end", target: "lpm_install_timeline", tracing::Level::DEBUG, attempt = attempt as u64);
                        attempt += 1;
                        continue;
                    }
                    break;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| LpmError::Network("request failed after retries".into())))
    }

    /// Points a request for npm's registry at the configured npm transport,
    /// and says whether it did.
    fn route_to_npm_transport(&self, request: &mut reqwest::Request) -> bool {
        let Some(url) = self.npm_transport_url_for(request.url()) else {
            return false;
        };
        *request.url_mut() = url;
        true
    }

    /// Which registry answered `request`: the host a redirect ended at, or,
    /// for a request routed to the npm transport, npm's registry, which the
    /// transport stands in for.
    fn answer_origin(
        &self,
        request: &reqwest::Request,
        answered: &reqwest::Url,
        routed_to_npm_transport: bool,
    ) -> RegistryOrigin {
        if routed_to_npm_transport && answered.origin() == request.url().origin() {
            return RegistryOrigin {
                origin: reqwest::Url::parse(&self.npm_registry_url).map_or_else(
                    |_| self.npm_registry_url.trim_end_matches('/').to_owned(),
                    |url| url.origin().ascii_serialization(),
                ),
                kind: RegistryKind::Npm,
            };
        }
        self.registry_origin(answered)
    }

    pub(super) fn npm_transport_url_for(&self, url: &reqwest::Url) -> Option<reqwest::Url> {
        let transport = self.npm_transport_url.as_deref()?;
        let Ok(parsed_transport) = reqwest::Url::parse(transport) else {
            tracing::warn!("ignoring invalid npm transport override URL");
            return None;
        };
        let is_loopback_transport = matches!(parsed_transport.scheme(), "http" | "https")
            && parsed_transport.username().is_empty()
            && parsed_transport.password().is_none()
            && parsed_transport
                .host_str()
                .is_some_and(lpm_common::is_loopback_host);
        if !is_loopback_transport {
            tracing::warn!(
                origin = %lpm_common::safe_url_origin(transport),
                "ignoring non-loopback npm transport override URL"
            );
            return None;
        }
        let rest = url
            .as_str()
            .strip_prefix(self.npm_registry_url.trim_end_matches('/'))?;
        if !(rest.is_empty() || rest.starts_with(['/', '?'])) {
            return None;
        }
        reqwest::Url::parse(&format!("{}{rest}", transport.trim_end_matches('/'))).ok()
    }
}

/// Whether a publish's 403 says the Registry has the version: by its
/// `VERSION_EXISTS` code, or by the exact message registries that predate the
/// code send.
pub(super) fn publish_refusal_is_version_exists(body: &str, version: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let field = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
    field("code") == Some("VERSION_EXISTS")
        || field("error")
            == Some(
                format!("Version {version} already exists. You cannot overwrite versions.")
                    .as_str(),
            )
}

/// The error a registry's failed answer to a request that sent `sent` is:
/// a 401 as [`unauthorized`] reads it, any other as [`registry_refusal`]
/// does, with the request's credentials redacted from what it says.
pub(super) async fn answer_refusal(
    origin: &RegistryOrigin,
    response: reqwest::Response,
    sent: &reqwest::header::HeaderMap,
) -> LpmError {
    let status = response.status().as_u16();
    let credentials = SentCredentials::of(sent);
    let secrets = credentials.secrets();
    let facts = AnswerFacts::from_headers(response.headers(), &secrets);
    let body = read_capped_error_text(response).await;
    if status == 401 {
        return unauthorized(&facts, &body, origin, &secrets);
    }
    registry_refusal(status, &facts, &body, origin, &secrets)
}

pub(super) fn build_request(
    request: reqwest::RequestBuilder,
) -> Result<reqwest::Request, LpmError> {
    request
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build request: {error}")))
}

/// How long to sit out a 429 before retrying, or None when the wait it asks
/// for is the user's to hear about. Waits up to the backoff cap are retried
/// as often as any failure; one longer wait, up to a minute, once, so a
/// registry pacing a burst doesn't fail an install it would have served.
fn rate_limit_wait(facts: &AnswerFacts, waited_long: &mut bool) -> Option<Duration> {
    let wanted = Duration::from_secs(facts.retry_after_secs.unwrap_or(1));
    if wanted <= RETRY_MAX_DELAY {
        return Some(wanted);
    }
    if *waited_long || wanted > RATE_LIMIT_LONGEST_WAIT {
        return None;
    }
    *waited_long = true;
    tracing::info!(
        "the registry rate-limited this request; waiting {}s as it asked",
        wanted.as_secs()
    );
    Some(wanted)
}

/// What a 401 that may be a second-factor challenge is: the challenge or
/// refused proof it names, or else what any 401 from that registry is.
fn second_factor_or_unauthorized(
    facts: &AnswerFacts,
    body: &str,
    origin: &RegistryOrigin,
    command: &'static str,
    operation: &str,
    secrets: &[&str],
) -> LpmError {
    let challenge = serde_json::from_str::<serde_json::Value>(body).map(|json| {
        super::second_factor::second_factor_unauthorized_error(&json, command, operation, secrets)
    });
    match challenge {
        Ok(LpmError::AuthRequired) | Err(_) => unauthorized(facts, body, origin, secrets),
        Ok(error) => error,
    }
}

/// A publish refused because the Registry has the version.
pub(super) fn version_exists_error(version: &str) -> LpmError {
    LpmError::VersionExists(format!(
        "Version {version} already exists. Verify the existing release in the registry if an earlier publish was interrupted. To publish different contents, choose a new version."
    ))
}

impl RegistryClient {
    /// Which registry `url` is: the LPM registry, npm's, or another.
    pub(super) fn registry_origin(&self, url: &reqwest::Url) -> RegistryOrigin {
        RegistryOrigin::of(url, &self.base_url, &self.npm_registry_url)
    }
}

/// The headers of a refusal the LPM registry gave, kept beside it outside
/// the retry loop.
pub(super) struct LpmRefusalHeaders<'a> {
    pub(super) retry_after_secs: Option<u64>,
    pub(super) request_id: Option<&'a str>,
    pub(super) notice: Option<&'a str>,
}

/// The error the LPM registry's refusal is, from its status, body and
/// headers, for an answer read outside the retry loop to a request that
/// carried `credentials`.
pub(super) fn lpm_refusal(
    status: u16,
    body: &str,
    headers: LpmRefusalHeaders<'_>,
    registry: &str,
    credentials: &SentCredentials,
) -> LpmError {
    let origin = RegistryOrigin {
        origin: reqwest::Url::parse(registry).map_or_else(
            |_| registry.trim_end_matches('/').to_owned(),
            |url| url.origin().ascii_serialization(),
        ),
        kind: RegistryKind::Lpm,
    };
    let facts = AnswerFacts {
        content_type: None,
        retry_after_secs: headers.retry_after_secs,
        request_id: headers.request_id.map(str::to_owned),
        notice: headers.notice.map(str::to_owned),
    };
    let secrets = credentials.secrets();
    if status == 401 {
        return unauthorized(&facts, body, &origin, &secrets);
    }
    registry_refusal(status, &facts, body, &origin, &secrets)
}

/// What the retry loop hands back for an answer that isn't a success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailedAnswer {
    /// An error: a 401 as `AuthRequired`, any other as
    /// [`registry_refusal`] makes it.
    Error,
    /// [`Answered::Failed`]: one that isn't retried, and the last one that
    /// was.
    Response,
}

/// The retry loop's answer.
#[derive(Debug)]
pub(super) enum Answered {
    Success(reqwest::Response),
    /// An answer that isn't a success, which only [`FailedAnswer::Response`]
    /// hands back.
    Failed(FailedResponse),
}

impl Answered {
    /// The success, or the error a failed answer is.
    pub(super) fn into_response(self) -> Result<reqwest::Response, LpmError> {
        match self {
            Self::Success(response) => Ok(response),
            Self::Failed(failed) => Err(failed.into_error()),
        }
    }
}

/// An answer that isn't a success, read: its status, what its headers say,
/// which registry gave it, its body, capped, as it came, for decoding, and
/// the request's credentials, which a server can echo and which everything
/// decoded from the body leaves out. A body that leaves the client goes
/// through [`SentCredentials::body_without_secrets`] first.
pub(super) struct FailedResponse {
    pub(super) status: u16,
    pub(super) body: String,
    pub(super) facts: AnswerFacts,
    pub(super) origin: RegistryOrigin,
    pub(super) credentials: SentCredentials,
}

impl std::fmt::Debug for FailedResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FailedResponse")
            .field("status", &self.status)
            .field("body", &self.credentials.body_without_secrets(&self.body))
            .field("facts", &self.facts)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl FailedResponse {
    /// The error this answer is: a 401 as [`unauthorized`] reads it, any
    /// other as [`registry_refusal`] does.
    pub(super) fn into_error(self) -> LpmError {
        let secrets = self.credentials.secrets();
        if self.status == 401 {
            return unauthorized(&self.facts, &self.body, &self.origin, &secrets);
        }
        registry_refusal(self.status, &self.facts, &self.body, &self.origin, &secrets)
    }
}

/// The seconds a 429's `Retry-After` asks to wait, in seconds or as an HTTP
/// date, for a change that isn't retried and reports the wait instead.
/// Exponential backoff with capped delay.
/// attempt 0 → 1s, attempt 1 → 2s, attempt 2 → 4s, capped at 10s.
///
/// **Test-only override** ([`backoff_override`]): when
/// `LPM_RETRY_BACKOFF_MS_OVERRIDE` is set AND we're in a debug build,
/// the override value (in ms) is returned instead of the exponential
/// schedule. Production retry policy is immune.
/// Whether an answer with `status` shows the server instance its connection
/// reaches failing: a timeout or any server error. A rate limit or a refusal
/// is the service's answer, which a new connection doesn't change.
pub(super) fn answer_fails_its_connection(status: u16) -> bool {
    status == 408 || (500..=599).contains(&status)
}

/// Reads, including the first, that one answer gets when its body breaks off
/// mid-stream. Failures before the response headers arrive are retried
/// separately, per request.
pub(super) const BODY_READ_ATTEMPTS: u32 = 3;

/// The wait before requesting an answer again after its body broke off for
/// the `failures`th time.
pub(super) fn body_retry_delay(failures: u32) -> Duration {
    backoff_override().unwrap_or(match failures {
        1 => Duration::from_millis(250),
        _ => Duration::from_secs(1),
    })
}

pub(super) fn backoff_delay(attempt: u32) -> Duration {
    if let Some(d) = backoff_override() {
        return d;
    }
    let delay = RETRY_BASE_DELAY * 2u32.pow(attempt);
    delay.min(RETRY_MAX_DELAY)
}

/// Test-only retry-backoff override knob.
///
/// Returns `Some(Duration::from_millis(N))` when ALL three conditions
/// hold:
///
/// 1. `LPM_RETRY_BACKOFF_MS_OVERRIDE` env var is set to a parseable u64.
/// 2. The build is `debug_assertions` (i.e., `cargo build` /
///    `cargo test` / `cargo nextest`).
/// 3. The parsed value fits a `Duration::from_millis(...)` (always
///    true for u64).
///
/// Returns `None` otherwise — production retry policy untouched.
///
/// Used by retry-exhaustion tests to shrink the default 1+2+4+8s
/// schedule into ~10ms so the test fits in the suite's <5s determinism
/// budget.
///
/// Also consulted by the 429 `Retry-After` sleep — without that, a
/// 429-flood test would still hang on the server-supplied
/// `Retry-After` header.
pub(super) fn backoff_override() -> Option<Duration> {
    if !cfg!(debug_assertions) {
        return None;
    }
    std::env::var("LPM_RETRY_BACKOFF_MS_OVERRIDE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_millis)
}

/// When a bounded request gives up, with an [`LpmError::Network`] that
/// names `service`. Only the request is bounded, never the session recovery
/// around it, so a request that needed a refresh still gets its answer once
/// the refresh is done.
#[derive(Clone, Copy)]
pub(super) struct ExchangeDeadline {
    at: tokio::time::Instant,
    timeout: Option<std::time::Duration>,
    service: &'static str,
}

impl ExchangeDeadline {
    /// `timeout` after now.
    pub(super) fn starting_now(timeout: std::time::Duration, service: &'static str) -> Self {
        Self {
            at: tokio::time::Instant::now() + timeout,
            timeout: Some(timeout),
            service,
        }
    }

    /// At `at`, a deadline the caller keeps across requests.
    pub(super) fn until(at: tokio::time::Instant, service: &'static str) -> Self {
        Self {
            at,
            timeout: None,
            service,
        }
    }

    /// `work` until `deadline`, or all of it without one.
    pub(super) async fn bound<T>(
        deadline: Option<Self>,
        work: impl std::future::Future<Output = Result<T, LpmError>>,
    ) -> Result<T, LpmError> {
        let Some(deadline) = deadline else {
            return work.await;
        };
        tokio::time::timeout_at(deadline.at, work)
            .await
            .unwrap_or_else(|_| Err(LpmError::Network(deadline.message())))
    }

    fn message(&self) -> String {
        let service = self.service;
        match self.timeout {
            None => format!("{service} didn't answer in time"),
            Some(timeout) if timeout < std::time::Duration::from_secs(1) => {
                format!("{service} didn't answer within {} ms", timeout.as_millis())
            }
            Some(timeout) => {
                let seconds = timeout.as_secs();
                format!(
                    "{service} didn't answer within {seconds} second{}",
                    if seconds == 1 { "" } else { "s" }
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
    }

    struct ScopedEnv {
        previous: Vec<(&'static str, Option<OsString>)>,
    }

    impl ScopedEnv {
        fn set(vars: &[(&'static str, &str)]) -> Self {
            let previous = vars
                .iter()
                .map(|(key, _)| (*key, std::env::var_os(key)))
                .collect();
            for (key, value) in vars {
                unsafe {
                    std::env::set_var(key, value);
                }
            }
            Self { previous }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            for (key, value) in self.previous.iter().rev() {
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn lpm_test_mode_does_not_enable_backoff_override_in_release_builds() {
        let _lock = env_lock();
        let _env = ScopedEnv::set(&[
            ("LPM_TEST_MODE", "1"),
            ("LPM_RETRY_BACKOFF_MS_OVERRIDE", "10"),
        ]);

        assert_eq!(backoff_override(), None);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn backoff_override_honors_retry_override_in_debug_builds() {
        let _lock = env_lock();
        let _env = ScopedEnv::set(&[("LPM_RETRY_BACKOFF_MS_OVERRIDE", "10")]);

        assert_eq!(backoff_override(), Some(Duration::from_millis(10)));
    }

    #[test]
    fn only_timeouts_and_server_errors_fail_their_connection() {
        for status in [408, 500, 502, 503, 504, 520, 599] {
            assert!(answer_fails_its_connection(status), "{status}");
        }
        for status in [200, 304, 400, 401, 403, 404, 429] {
            assert!(!answer_fails_its_connection(status), "{status}");
        }
    }

    #[test]
    fn a_rate_limit_is_sat_out_up_to_a_minute_once() {
        let facts = |secs| AnswerFacts {
            retry_after_secs: Some(secs),
            ..AnswerFacts::default()
        };
        let mut waited_long = false;
        assert_eq!(
            rate_limit_wait(&facts(5), &mut waited_long),
            Some(Duration::from_secs(5))
        );
        assert!(!waited_long);
        assert_eq!(
            rate_limit_wait(&facts(45), &mut waited_long),
            Some(Duration::from_secs(45))
        );
        assert!(waited_long);
        assert_eq!(rate_limit_wait(&facts(45), &mut waited_long), None);
        assert_eq!(
            rate_limit_wait(&facts(10), &mut waited_long),
            Some(Duration::from_secs(10))
        );
        assert_eq!(rate_limit_wait(&facts(61), &mut false), None);
        assert_eq!(
            rate_limit_wait(&AnswerFacts::default(), &mut false),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn one_long_rate_limit_wait_is_sat_out_and_a_second_is_reported() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _lock = env_lock();
        let _env = ScopedEnv::set(&[("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")]);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/paced-once"))
                .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "30"))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/paced-once"))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/paced-twice"))
                .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "30"))
                .expect(2)
                .mount(&server)
                .await;
            let client = RegistryClient::new().with_base_url(server.uri());

            let once = client
                .send_with_retry(
                    client
                        .build_get(&format!("{}/paced-once", server.uri()))
                        .await
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(once.status(), reqwest::StatusCode::OK);

            let twice = client
                .send_with_retry(
                    client
                        .build_get(&format!("{}/paced-twice", server.uri()))
                        .await
                        .unwrap(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    twice,
                    LpmError::RateLimited {
                        retry_after_secs: 30
                    }
                ),
                "{twice:?}"
            );
            server.verify().await;
        });
    }
}
