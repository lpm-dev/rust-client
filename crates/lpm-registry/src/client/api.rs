use super::transport::{
    Answered, ExchangeDeadline, FailedResponse, MAX_RETRIES, backoff_delay,
    connection_refused_retry_delay, publish_refusal_is_version_exists, version_exists_error,
};
use super::*;

/// An answer to a session-only request, with a 401 as `AuthRequired` so
/// recovery can renew the session and ask again.
fn session_answer(response: reqwest::Response) -> Result<reqwest::Response, LpmError> {
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(LpmError::AuthRequired);
    }
    Ok(response)
}

/// The Registry's refusal of a tunnel domain claim or release: its own
/// message and reason, or the status when its answer gives neither, without
/// the `credentials` the request carried. A `rate_limited` refusal is the
/// Registry's rate-limit answer, with its message and the wait `Retry-After`
/// names, or none when it names none.
async fn tunnel_domain_refusal(
    response: reqwest::Response,
    credentials: &super::SentCredentials,
) -> LpmError {
    let status = response.status().as_u16();
    let registry = response.url().origin().ascii_serialization();
    let secrets = credentials.secrets();
    let facts = super::error_body::AnswerFacts::from_headers(response.headers(), &secrets);
    let body = parse_capped_api_json::<serde_json::Value>(response, "tunnel domain refusal")
        .await
        .ok();
    let field = |name: &str| {
        body.as_ref()
            .and_then(|body| body.get(name))
            .and_then(serde_json::Value::as_str)
    };
    let reason = field("reason")
        .filter(|reason| {
            is_refusal_reason(reason) && lpm_common::secret_spans(reason, &secrets).is_empty()
        })
        .map(str::to_owned);
    let registry_message = field("error")
        .map(|message| super::error_body::registry_text_without_secrets(message, &secrets))
        .filter(|message| !message.is_empty());
    if reason.as_deref() == Some("rate_limited") {
        let message_from_registry = registry_message.is_some();
        return LpmError::RegistryHttp(Box::new(lpm_common::RegistryHttpError {
            status,
            message: registry_message.unwrap_or_else(|| {
                format!("LPM.dev Registry rate-limited tunnel domain changes with HTTP {status}.")
            }),
            registry,
            registry_kind: lpm_common::RegistryKind::Lpm,
            code: None,
            message_from_registry,
            body_kind: lpm_common::RegistryBodyKind::Json,
            request_id: facts.request_id,
            retry_after_secs: facts.retry_after_secs,
            notice: facts.notice,
            subject: None,
            note: None,
        }));
    }
    let message = registry_message
        .unwrap_or_else(|| format!("LPM.dev Registry refused it with HTTP {status}"));
    LpmError::TunnelDomain { reason, message }
}

/// A reason is the Registry's snake_case code, as `already_claimed`.
fn is_refusal_reason(reason: &str) -> bool {
    (1..=40).contains(&reason.len())
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The longest a tarball upload may take: a minute, and ten seconds a MiB,
/// about 100 KiB/s, up to half an hour.
fn tarball_upload_timeout(size: usize) -> Duration {
    let mebibytes = (size as u64).div_ceil(1024 * 1024);
    Duration::from_secs((60 + mebibytes * 10).min(30 * 60))
}

/// Headers an upload URL may ask for: its content's type, a write-once
/// condition, and storage's own. Never a credential or a framing header.
fn tarball_upload_header_is_allowed(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "content-type" || name == "if-none-match" || name.starts_with("x-amz-")
}

/// A tarball, shared with its publish, as a request body that isn't copied
/// for each try.
struct SharedTarball(Arc<Vec<u8>>);

impl AsRef<[u8]> for SharedTarball {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// The longest a tarball upload may go without the connection taking any
/// of its body or its answer arriving before it's given up as stalled.
const TARBALL_UPLOAD_STALL: Duration = Duration::from_secs(60);

/// The pieces a tarball upload sends its body in, each of which counts as
/// progress when the connection takes it.
const TARBALL_UPLOAD_CHUNK: usize = 256 * 1024;

/// When a tarball upload last made progress.
pub(super) struct UploadProgress {
    started: tokio::time::Instant,
    last_millis: std::sync::atomic::AtomicU64,
}

impl UploadProgress {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            started: tokio::time::Instant::now(),
            last_millis: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn mark(&self) {
        let millis = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_millis
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }

    /// Resolves once `limit` passes without progress.
    pub(super) async fn stalled(&self, limit: Duration) {
        loop {
            let last =
                Duration::from_millis(self.last_millis.load(std::sync::atomic::Ordering::Relaxed));
            let deadline = self.started + last + limit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// `tarball` as a request body in pieces, each marking `progress` as the
/// connection takes it.
pub(super) fn tarball_upload_chunks(
    tarball: bytes::Bytes,
    progress: Arc<UploadProgress>,
) -> impl futures::Stream<Item = Result<bytes::Bytes, std::convert::Infallible>> + Send + 'static {
    let len = tarball.len();
    futures::stream::iter((0..len).step_by(TARBALL_UPLOAD_CHUNK).map(move |start| {
        progress.mark();
        Ok(tarball.slice(start..(start + TARBALL_UPLOAD_CHUNK).min(len)))
    }))
}

/// Whether `body` is one of the Registry's refusals, which name their
/// `code`, rather than a server's answer for a route it doesn't have.
fn is_coded_refusal(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .is_some_and(|json| json.get("code").is_some_and(serde_json::Value::is_string))
}

/// The error a refusal of a publish's upload is, as the publish's own would
/// read: `VERSION_EXISTS` as the version existing, anything else as the
/// registry's refusal, with its status, message, code and request id.
fn publish_upload_refusal(failed: FailedResponse, version: &str) -> LpmError {
    if failed.status == 403 && publish_refusal_is_version_exists(&failed.body, version) {
        return version_exists_error(version);
    }
    failed.into_error()
}

/// The error a tarball upload that got no answer is, without its URL: a
/// presigned URL's query is a credential for the upload.
pub(super) fn tarball_upload_network_error(error: reqwest::Error) -> LpmError {
    LpmError::Network(format!(
        "tarball upload failed: {}",
        lpm_http::error_chain(&error.without_url())
    ))
}

/// The error storage's refusal of a tarball upload is, with the code and
/// message of its XML error where it gives one.
async fn tarball_upload_refusal(status: u16, response: reqwest::Response) -> LpmError {
    let body = read_capped_error_text(response).await;
    let element = |name: &str| {
        let open = format!("<{name}>");
        let start = body.find(&open)? + open.len();
        let end = body[start..].find(&format!("</{name}>"))? + start;
        Some(lpm_common::sanitize_terminal_inline(&body[start..end]).into_owned())
    };
    let detail = match (element("Code"), element("Message")) {
        (Some(code), Some(message)) => format!(": {code}: {message}"),
        (Some(code), None) => format!(": {code}"),
        _ => String::new(),
    };
    LpmError::Http {
        status,
        message: format!("tarball upload failed{detail}"),
    }
}

impl RegistryClient {
    // ─── Discovery Endpoints ────────────────────────────────────────

    /// Search packages.
    ///
    /// Posture: `AnonymousPreferred` — public discovery endpoint, no
    /// bearer attached even when stored.
    ///
    /// Calls: GET /api/search/packages?q=...&limit=...&mode=semantic
    pub fn search_packages<'fut>(
        &'fut self,
        query: &'fut str,
        limit: u32,
    ) -> lpm_common::BoxFuture<'fut, Result<SearchResponse, LpmError>> {
        Box::pin(async move {
            validate_search_registry_base(&self.base_url)?;
            let url = format!(
                "{}/api/search/packages?q={}&limit={}&mode=semantic",
                self.base_url,
                urlencoding::encode(query),
                limit.min(20)
            );
            let mut results: SearchResponse = self
                .get_json_anon(&url, AuthPosture::AnonymousPreferred)
                .await?;
            results.packages.truncate(limit.min(20) as usize);
            Ok(results)
        })
    }

    pub fn search_npm_packages_routed<'fut>(
        &'fut self,
        query: &'fut str,
        limit: u32,
        route: crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Result<SearchResponse, LpmError>> {
        Box::pin(async move {
            match route {
                crate::UpstreamRoute::LpmWorker => self.search_packages(query, limit).await,
                crate::UpstreamRoute::NpmDirect => self.search_npm_packages(query, limit).await,
                crate::UpstreamRoute::Custom { target, auth } => {
                    self.search_npm_packages_from(&target.base_url, query, limit, auth.as_deref())
                        .await
                }
            }
        })
    }

    pub fn search_npm_packages<'fut>(
        &'fut self,
        query: &'fut str,
        limit: u32,
    ) -> lpm_common::BoxFuture<'fut, Result<SearchResponse, LpmError>> {
        Box::pin(async move {
            self.search_npm_packages_from(&self.npm_registry_url, query, limit, None)
                .await
        })
    }

    pub fn search_npm_packages_from<'fut>(
        &'fut self,
        base_url: &'fut str,
        query: &'fut str,
        limit: u32,
        auth: Option<&'fut crate::npmrc::RegistryAuth>,
    ) -> lpm_common::BoxFuture<'fut, Result<SearchResponse, LpmError>> {
        Box::pin(async move {
            #[derive(serde::Deserialize)]
            struct NpmSearchEnvelope {
                objects: Vec<NpmSearchObject>,
            }

            #[derive(serde::Deserialize)]
            struct NpmSearchObject {
                package: NpmSearchPackage,
            }

            #[derive(serde::Deserialize)]
            struct NpmSearchPackage {
                name: String,
                #[serde(default)]
                description: Option<String>,
                version: String,
            }

            validate_search_registry_base(base_url)?;
            let destination = RequestDestination::parse(&format!(
                "{base_url}/-/v1/search?text={}&size={}",
                urlencoding::encode(query),
                limit.min(20)
            ))?;
            let req = self
                .http
                .for_destination(&destination)
                .await?
                .get(destination.as_url().clone())
                .header("Accept", "application/json");
            let req = apply_npmrc_auth_to_destination(req, &destination, auth)?;
            // A search sends the .npmrc credential for its registry, never the
            // LPM session, so even when that registry is the LPM host a missing
            // credential is .npmrc's to supply.
            let response = self
            .send_with_retry_with_npmrc_auth(req, auth)
            .await
            .map_err(|error| match error {
                LpmError::AuthRequired => LpmError::CredentialRequired(
                    "search authentication failed. Configure credentials in .npmrc for the selected npm-compatible registry.".into(),
                ),
                error => error,
            })?;
            let envelope: NpmSearchEnvelope =
                parse_capped_api_json(response, &format!("response from {}", destination.as_str()))
                    .await?;

            Ok(SearchResponse {
                packages: envelope
                    .objects
                    .into_iter()
                    .take(limit.min(20) as usize)
                    .map(|object| SearchPackage {
                        id: None,
                        name: object.package.name,
                        owner: None,
                        description: object.package.description,
                        distribution_mode: Some("npm".to_string()),
                        download_count: None,
                        latest_version: Some(object.package.version),
                        ecosystem: Some("js".to_string()),
                        quality_score: None,
                        category: None,
                        avatar_url: None,
                        is_org: None,
                        archived: None,
                    })
                    .collect(),
            })
        })
    }

    /// Search owners (users and organizations).
    ///
    /// Posture: `AnonymousPreferred` — public discovery endpoint.
    ///
    /// Calls: GET /api/search/owners?q=...&limit=...
    pub fn search_owners<'fut>(
        &'fut self,
        query: &'fut str,
        limit: u32,
    ) -> lpm_common::BoxFuture<'fut, Result<OwnerSearchResponse, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/search/owners?q={}&limit={}",
                self.base_url,
                urlencoding::encode(query),
                limit.min(10)
            );
            self.get_json_anon(&url, AuthPosture::AnonymousPreferred)
                .await
        })
    }

    /// Check if a package name is available.
    ///
    /// Posture: `AuthRequired` — the original docstring noted "prevents
    /// enumeration", which means the server gates this endpoint.
    /// Wrapped in `execute_with_recovery` so a stale stored session
    /// self-heals.
    ///
    /// Calls: GET /api/registry/check-name?name=owner.package-name
    pub fn check_name<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<CheckNameResponse, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/registry/check-name?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            self.execute_with_recovery(AuthPosture::AuthRequired, || self.get_json(&url))
                .await
        })
    }

    // ─── npm Account Endpoints ──────────────────────────────────────

    /// Get a token to publish to npm in `@<npm user>/lpm-verify`, which
    /// proves the account owns that npm account.
    ///
    /// Posture: `SessionRequired`: only an `lpm login` session can prove an
    /// npm account, never a project or CI token.
    ///
    /// Calls: POST /api/registry/-/npm-verification/token
    pub fn npm_verification_token<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<NpmVerificationToken, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/-/npm-verification/token", self.base_url);
            let value = self
                .post_session_json(&url, &serde_json::json!({}), "npm verification token")
                .await?;
            serde_json::from_value(value)
                .map_err(|e| LpmError::Registry(format!("unexpected npm verification token: {e}")))
        })
    }

    /// Ask the Registry to check the proof package `npm_username` published.
    /// A refusal keeps its code, such as `PACKAGE_NOT_FOUND` while npm
    /// hasn't served the package yet.
    ///
    /// Posture: `SessionRequired`.
    ///
    /// Calls: POST /api/registry/-/npm-verification/verify
    pub fn npm_verification_verify<'fut>(
        &'fut self,
        npm_username: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<NpmVerificationResult, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/-/npm-verification/verify", self.base_url);
            let value = self
                .post_session_json(
                    &url,
                    &serde_json::json!({ "npmUsername": npm_username }),
                    "npm verification",
                )
                .await?;
            serde_json::from_value(value)
                .map_err(|e| LpmError::Registry(format!("unexpected npm verification result: {e}")))
        })
    }

    // ─── Auth Endpoints ─────────────────────────────────────────────

    /// The signed-in account's lpm.dev profile name, from the first
    /// [`Self::whoami`] page without the organization pages after it. A
    /// request, its answer's body included, gives up `timeout` after it
    /// starts, with [`LpmError::Network`]. The session recovery around it,
    /// a silent refresh and the one retry after it, stays outside that
    /// deadline, so the lookup can take two requests' time plus the refresh.
    pub fn profile_username_within<'fut>(
        &'fut self,
        timeout: std::time::Duration,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<String>, LpmError>> {
        Box::pin(async move {
            #[derive(serde::Deserialize)]
            struct Profile {
                #[serde(default)]
                profile_username: Option<String>,
            }

            let url = format!("{}/api/registry/-/whoami", self.base_url);
            let profile: Profile = self
                .execute_with_recovery(AuthPosture::AuthRequired, || {
                    ExchangeDeadline::bound(
                        Some(ExchangeDeadline::starting_now(timeout, "the LPM Registry")),
                        self.get_json(&url),
                    )
                })
                .await?;
            Ok(profile.profile_username)
        })
    }

    /// Get current user info.
    ///
    /// Posture: `AuthRequired`. On 401 with a refresh-backed session,
    /// `execute_with_recovery` performs one silent refresh + retry.
    ///
    /// Calls: GET /api/registry/-/whoami
    pub fn whoami<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<WhoamiResponse, LpmError>> {
        Box::pin(async move {
            const MAX_ORGANIZATION_PAGES: usize = 100;

            #[derive(serde::Deserialize)]
            struct WhoamiOrganizationsPage {
                #[serde(default)]
                organizations: Vec<WhoamiOrg>,
                #[serde(default, rename = "organizations_next_cursor")]
                organizations_next_cursor: Option<String>,
            }

            let url = format!("{}/api/registry/-/whoami", self.base_url);
            let mut response: WhoamiResponse = self
                .execute_with_recovery(AuthPosture::AuthRequired, || {
                    self.get_json_same_origin(&url)
                })
                .await?;
            let has_identity = response
                .profile_username
                .as_deref()
                .is_some_and(|name| !name.trim().is_empty())
                || response
                    .username
                    .as_deref()
                    .is_some_and(|name| !name.trim().is_empty());
            if !has_identity {
                return Err(LpmError::Registry(
                    "registry whoami response did not include an account identity".to_string(),
                ));
            }
            let mut next_cursor = response.organizations_next_cursor.take();
            let mut seen_cursors = std::collections::HashSet::new();
            let mut seen_scopes: std::collections::HashSet<String> =
                response.available_scopes.iter().cloned().collect();

            for _ in 0..MAX_ORGANIZATION_PAGES {
                let Some(cursor) = next_cursor.take() else {
                    return Ok(response);
                };
                if !seen_cursors.insert(cursor.clone()) {
                    return Err(LpmError::Registry(
                        "registry returned a repeated whoami organization cursor".to_string(),
                    ));
                }

                let continuation_url = format!(
                    "{}/api/registry/-/whoami/organizations?cursor={}",
                    self.base_url,
                    urlencoding::encode(&cursor)
                );
                let page: WhoamiOrganizationsPage = self
                    .execute_with_recovery(AuthPosture::AuthRequired, || {
                        self.get_json_same_origin(&continuation_url)
                    })
                    .await?;

                for organization in page.organizations {
                    let scope = format!("@{}", organization.slug);
                    if seen_scopes.insert(scope.clone()) {
                        response.available_scopes.push(scope);
                    }
                    response.organizations.push(organization);
                }
                next_cursor = page.organizations_next_cursor;
            }

            Err(LpmError::Registry(
                "registry returned too many whoami organization pages".to_string(),
            ))
        })
    }

    /// Validate the current token.
    ///
    /// Posture: `AuthRequired`.
    ///
    /// Calls: GET /api/registry/cli/check
    pub fn check_token<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<TokenCheckResponse, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/cli/check", self.base_url);
            self.execute_with_recovery(AuthPosture::AuthRequired, || {
                self.get_json_same_origin(&url)
            })
            .await
        })
    }

    /// Asks the publish preflight whether the Registry would take
    /// `name@version`: the token's publish authorization and the version's
    /// availability, and given the `size` of the tarball it would be sent,
    /// the size cap and the account's storage. It creates no Registry state.
    /// A refusal comes back with its status and code; a timeout, a rate
    /// limit, a server error or a network failure is retried first.
    pub fn publish_preflight<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        size: Option<u64>,
    ) -> lpm_common::BoxFuture<'fut, Result<PublishPreflightVerdict, LpmError>> {
        Box::pin(async move {
            let mut url = format!(
                "{}/api/registry/-/package/publish-preflight?name={}&version={}",
                self.base_url,
                urlencoding::encode(name),
                urlencoding::encode(version)
            );
            if let Some(size) = size {
                url.push_str(&format!("&size={size}"));
            }
            let answer = self
                .execute_with_recovery(AuthPosture::AuthRequired, || async {
                    match self
                        .send_with_retry_keeping_status(self.build_get(&url).await?)
                        .await?
                    {
                        Answered::Failed(failed) if failed.status == 401 => {
                            Err(failed.into_error())
                        }
                        answer => Ok(answer),
                    }
                })
                .await?;
            let response = match answer {
                Answered::Success(response) => response,
                Answered::Failed(FailedResponse {
                    status,
                    body,
                    facts,
                    credentials,
                    ..
                }) => {
                    let json = serde_json::from_str::<serde_json::Value>(&body).ok();
                    let text = |field: &str| {
                        json.as_ref()
                            .and_then(|json| json.get(field))
                            .and_then(serde_json::Value::as_str)
                    };
                    let secrets = credentials.secrets();
                    let error = text("error")
                        .map(|error| {
                            super::error_body::registry_text_without_secrets(error, &secrets)
                        })
                        .filter(|error| !error.is_empty())
                        .unwrap_or_else(|| {
                            let status = reqwest::StatusCode::from_u16(status)
                                .map_or_else(|_| status.to_string(), |status| status.to_string());
                            format!("HTTP {status}")
                        });
                    let code =
                        text("code").and_then(|code| super::error_body::shown_code(code, &secrets));
                    let shown_body = credentials.body_without_secrets(&body);
                    return Ok(PublishPreflightVerdict::Refused {
                        status,
                        code,
                        error,
                        body: shown_body,
                        retry_after_secs: facts.retry_after_secs,
                        request_id: facts.request_id,
                        notice: facts.notice,
                        registry: self.base_url.clone(),
                        answer: super::RefusedAnswer { body, credentials },
                    });
                }
            };
            let response: PublishPreflightResponse =
                parse_capped_api_json(response, "publish preflight response").await?;
            if !response.success {
                return Err(LpmError::Registry(format!(
                    "publish preflight was denied for {name}@{version}"
                )));
            }
            if response.name != name || response.version != version {
                return Err(LpmError::Registry(format!(
                    "publish preflight returned a mismatched package identity (expected {name}@{version}, received {}@{})",
                    response.name, response.version
                )));
            }
            Ok(PublishPreflightVerdict::Accepted(response))
        })
    }

    /// Opens an upload of the tarball a publish of `name@version` sends,
    /// which the publish then names in place of the tarball, so a tarball
    /// isn't bound by the Registry's limit on a request's body. The Registry
    /// runs the publish preflight's checks with the tarball's `size` first.
    /// A refusal is the error the publish would give; a timeout, a rate
    /// limit, a server error or a network failure is retried first. None
    /// from a Registry that takes no uploads, which answers 404 or 405
    /// without a refusal's code.
    ///
    /// Calls: POST /api/registry/-/package/uploads
    pub fn create_publish_upload<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        size: u64,
        integrity: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<PublishUpload>, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/-/package/uploads", self.base_url);
            let body = serde_json::json!({
                "name": name,
                "version": version,
                "size": size,
                "integrity": integrity,
            });
            let answer = self
                .execute_with_recovery(AuthPosture::AuthRequired, || async {
                    let mut request = self.http.for_url_inner(&url).await?.post(&url).json(&body);
                    if let Some(bearer) = self.current_bearer(AuthPosture::AuthRequired)? {
                        request = request.bearer_auth(bearer);
                    }
                    match self.send_with_retry_keeping_status(request).await? {
                        Answered::Failed(failed) if failed.status == 401 => {
                            Err(failed.into_error())
                        }
                        answer => Ok(answer),
                    }
                })
                .await?;
            let response = match answer {
                Answered::Success(response) => response,
                Answered::Failed(FailedResponse {
                    status: 404 | 405,
                    body,
                    ..
                }) if !is_coded_refusal(&body) => return Ok(None),
                Answered::Failed(failed) => return Err(publish_upload_refusal(failed, version)),
            };
            let upload: PublishUpload =
                parse_capped_api_json(response, "publish upload response").await?;
            if upload.id.is_empty() {
                return Err(LpmError::Registry(
                    "the Registry opened a tarball upload without an id".into(),
                ));
            }
            Ok(Some(upload))
        })
    }

    /// Sends a publish's tarball to the URL `upload` was given, with its
    /// headers and no credential of the Registry's. The URL takes one write,
    /// so storage answering that it has the tarball already (412) means an
    /// earlier try stored it; the publish checks the bytes either way. A
    /// timeout, a rate limit, a server error or a network failure is
    /// retried, except a TLS failure no retry can change, such as an
    /// untrusted certificate.
    pub fn upload_publish_tarball<'fut>(
        &'fut self,
        upload: &'fut PublishUpload,
        tarball: &'fut Arc<Vec<u8>>,
    ) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
        Box::pin(async move {
            let url = reqwest::Url::parse(&upload.upload_url).map_err(|_| {
                LpmError::Registry("the Registry gave a tarball upload URL that isn't valid".into())
            })?;
            if let Some(refusal) = self.request_url_refusal(&url) {
                return Err(LpmError::Registry(refusal));
            }
            let mut headers = reqwest::header::HeaderMap::new();
            for (name, value) in &upload.upload_headers {
                let header = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .ok()
                    .filter(|_| tarball_upload_header_is_allowed(name))
                    .ok_or_else(|| {
                        LpmError::Registry(format!(
                            "the Registry asked for a tarball upload header LPM doesn't send: {}",
                            lpm_common::sanitize_terminal_inline(name)
                        ))
                    })?;
                // Signed header values may carry opaque non-ASCII bytes (RFC 9110 section 5.5),
                // which `http`'s string conversions reject.
                let value =
                    reqwest::header::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| {
                        LpmError::Registry(format!(
                            "the Registry gave a tarball upload header that isn't valid: {name}"
                        ))
                    })?;
                headers.insert(header, value);
            }
            let client = self.http.for_transfer_url_inner(url.as_str()).await?;
            let timeout = tarball_upload_timeout(tarball.len());
            let body = bytes::Bytes::from_owner(SharedTarball(Arc::clone(tarball)));

            let mut last_error;
            let mut attempt = 0u32;
            let mut conn_refused_attempts = 0u32;
            loop {
                let progress = UploadProgress::new();
                let request = client
                    .put(url.clone())
                    .headers(headers.clone())
                    .header(reqwest::header::CONTENT_LENGTH, body.len())
                    .timeout(timeout)
                    .body(reqwest::Body::wrap_stream(tarball_upload_chunks(
                        body.clone(),
                        Arc::clone(&progress),
                    )));
                let sent = tokio::select! {
                    sent = request.send() => match sent {
                        Err(error) if lpm_http::is_permanent_tls_failure(&error) => {
                            return Err(tarball_upload_network_error(error));
                        }
                        Err(error) => {
                            let conn_refused = lpm_http::is_connection_refused(&error);
                            Err((tarball_upload_network_error(error), conn_refused))
                        }
                        Ok(response) => Ok(response),
                    },
                    () = progress.stalled(TARBALL_UPLOAD_STALL) => Err((
                        LpmError::Network(format!(
                            "tarball upload stalled: nothing was sent or answered for {} s",
                            TARBALL_UPLOAD_STALL.as_secs()
                        )),
                        false,
                    )),
                };
                let mut conn_refused = false;
                match sent {
                    Ok(response) => match response.status().as_u16() {
                        200..=299 | 412 => return Ok(()),
                        status @ (408 | 429 | 500 | 502 | 503 | 504) => {
                            last_error = Some(tarball_upload_refusal(status, response).await);
                        }
                        status => return Err(tarball_upload_refusal(status, response).await),
                    },
                    Err((error, refused)) => {
                        conn_refused = refused;
                        last_error = Some(error);
                    }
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
            Err(last_error
                .unwrap_or_else(|| LpmError::Network("tarball upload failed after retries".into())))
        })
    }

    /// Read the current publication lifecycle state for an uploaded LPM version.
    pub fn get_publication_status<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<PublicationStatusResponse, LpmError>> {
        Box::pin(async move {
            self.get_publication_status_bounded(name, version, None)
                .await
        })
    }

    /// [`Self::get_publication_status`] whose requests give up at
    /// `deadline`, with [`LpmError::Network`]; the session recovery around
    /// them, a silent refresh, stays outside that deadline.
    pub fn get_publication_status_until<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        deadline: tokio::time::Instant,
    ) -> lpm_common::BoxFuture<'fut, Result<PublicationStatusResponse, LpmError>> {
        Box::pin(async move {
            self.get_publication_status_bounded(
                name,
                version,
                Some(ExchangeDeadline::until(deadline, "the LPM Registry")),
            )
            .await
        })
    }

    async fn get_publication_status_bounded(
        &self,
        name: &str,
        version: &str,
        deadline: Option<ExchangeDeadline>,
    ) -> Result<PublicationStatusResponse, LpmError> {
        let url = format!(
            "{}/api/registry/-/package/publication-status?name={}&version={}",
            self.base_url,
            urlencoding::encode(name),
            urlencoding::encode(version)
        );
        let response: PublicationStatusResponse = self
            .execute_with_recovery(AuthPosture::AuthRequired, || {
                ExchangeDeadline::bound(deadline, self.get_json(&url))
            })
            .await?;
        if response.name != name || response.version != version {
            return Err(LpmError::Registry(format!(
                "publication status returned a mismatched package identity (expected {name}@{version}, received {}@{})",
                response.name, response.version
            )));
        }
        Ok(response)
    }

    /// Revoke the current refresh-backed CLI session on the server.
    ///
    /// Posture: `SessionRequired`. The bearer is re-resolved inside the
    /// recovery closure so that, on a 401 → refresh → retry, the
    /// rotated token is sent on the second attempt.
    ///
    /// Calls: POST /api/cli/revoke
    pub fn revoke_session<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/cli/revoke", self.base_url);

            self.execute_with_recovery(AuthPosture::SessionRequired, || async {
                let bearer = self
                    .current_bearer(AuthPosture::SessionRequired)?
                    .ok_or(LpmError::SessionExpired)?;
                let req = self
                    .http
                    .for_url_inner(&url)
                    .await?
                    .post(&url)
                    .bearer_auth(&bearer);
                let response = self.send_with_retry_same_origin(req).await?;
                if response.status().is_success() {
                    Ok(())
                } else {
                    Err(LpmError::Registry(format!(
                        "session revocation failed: {}",
                        response.status()
                    )))
                }
            })
            .await
        })
    }

    /// Publish a package to the registry.
    ///
    /// Posture: `AuthRequired`. Wrapped in `execute_with_recovery`
    /// so a stale access token on a refresh-backed session triggers
    /// one silent refresh + retry of the entire publish. The bespoke
    /// 500-handling inside `send_publish_safe` is preserved because it
    /// lives inside the closure and runs on each attempt.
    ///
    /// Calls: PUT /api/registry/{encoded_name}
    /// Optional `otp` header for 2FA-enabled users. When the registry asks
    /// for the second factor as a browser approval instead, this returns
    /// `LpmError::BrowserApprovalRequired`; publish again with the token the
    /// approval gives through `publish_approved_package`.
    ///
    /// Uses publish-safe retry logic (S4): does NOT retry on HTTP 500
    /// (the server may have stored the version before crashing). Only retries
    /// on gateway errors (502/503/504) and network-level failures; a TLS
    /// failure no retry can change, such as an untrusted certificate, fails
    /// at once without a reconciliation probe.
    ///
    /// Timeout is scaled based on tarball size (S3): 60s + 2s per MB, cap 600s.
    pub fn publish_package<'fut>(
        &'fut self,
        encoded_name: &'fut str,
        published_version: &'fut str,
        published_integrity: &'fut str,
        payload: &'fut lpm_http::ReplayableRequestBody,
        otp: Option<&'fut str>,
        tarball_size_bytes: usize,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            self.send_publish(
                encoded_name,
                published_version,
                published_integrity,
                payload,
                otp.map(SecondFactorProof::Code),
                tarball_size_bytes,
            )
            .await
        })
    }

    /// Publish a package whose second factor the user approved in the
    /// browser, carrying the approval's one-time token. Otherwise as
    /// `publish_package`.
    pub fn publish_approved_package<'fut>(
        &'fut self,
        encoded_name: &'fut str,
        published_version: &'fut str,
        published_integrity: &'fut str,
        payload: &'fut lpm_http::ReplayableRequestBody,
        approval_token: &'fut str,
        tarball_size_bytes: usize,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            self.send_publish(
                encoded_name,
                published_version,
                published_integrity,
                payload,
                Some(SecondFactorProof::Approval(approval_token)),
                tarball_size_bytes,
            )
            .await
        })
    }

    async fn send_publish(
        &self,
        encoded_name: &str,
        published_version: &str,
        published_integrity: &str,
        payload: &lpm_http::ReplayableRequestBody,
        second_factor: Option<SecondFactorProof<'_>>,
        tarball_size_bytes: usize,
    ) -> Result<serde_json::Value, LpmError> {
        let url = format!("{}/api/registry/{}", self.base_url, encoded_name);

        // S3: Scale timeout based on tarball size
        let tarball_mb = tarball_size_bytes as u64 / (1024 * 1024);
        let timeout_secs = std::cmp::min(60 + tarball_mb * 2, 600);
        let timeout = Duration::from_secs(timeout_secs);
        let publish_client = self.http.for_url_no_build(&url).clone();

        self.execute_with_recovery(AuthPosture::AuthRequired, || async {
            let bearer = self.current_bearer(AuthPosture::AuthRequired)?;

            // S4: Publish-safe send — no retry on 500, only on gateway errors
            let response = self
                .send_publish_safe(
                    || {
                        let body = payload.body();
                        let mut request = publish_client
                            .put(&url)
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .header(reqwest::header::CONTENT_LENGTH, payload.len())
                            .header(super::second_factor::BROWSER_APPROVAL_SUPPORT_HEADER, "1")
                            .timeout(timeout)
                            .body(body);
                        if let Some(bearer) = bearer.as_ref() {
                            request = request.bearer_auth(bearer);
                        }
                        if let Some(proof) = second_factor {
                            let (header, value) = proof.header();
                            request = request.header(header, value);
                        }
                        Ok(request)
                    },
                    payload,
                    bearer.as_deref(),
                    encoded_name,
                    published_version,
                    published_integrity,
                )
                .await?;
            let (status, body) = match response {
                PublishSafeResponse::Response(response) => {
                    let status = response.status();
                    let body = parse_capped_api_json(response, "publish response").await?;
                    (status, body)
                }
                PublishSafeResponse::Recovered(body) => (reqwest::StatusCode::OK, body),
            };

            if status.is_success() {
                return Ok(body);
            }
            let error_msg = body
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("unknown error");
            let code = body.get("code").and_then(|c| c.as_str()).unwrap_or("");

            Err(LpmError::Registry(format!(
                "publish failed ({}): {} {}",
                status,
                error_msg,
                if code.is_empty() {
                    String::new()
                } else {
                    format!("[{code}]")
                }
            )))
        })
        .await
    }

    // ─── Intelligence Endpoints ─────────────────────────────────────

    /// Get quality report for a package.
    ///
    /// Public reports allow anonymous reads; private reports require publisher access.
    ///
    /// Calls: GET /api/registry/quality?name=owner.package-name
    pub fn get_quality<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<QualityResponse, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/registry/quality?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            self.execute_with_package_access_recovery(|| self.get_json(&url))
                .await
        })
    }

    /// Read an optional install report using available credentials without refreshing a session.
    pub fn get_quality_for_install<'fut>(
        &'fut self,
        name: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<QualityResponse, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/registry/quality?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            self.get_json(&url).await
        })
    }

    /// Get Agent Skills for a package.
    ///
    /// Private package skills and publisher-only
    /// pending versions must follow the same principal as package metadata
    /// and tarball access.
    ///
    /// Calls: GET /api/registry/skills?name=owner.package-name
    pub fn get_skills<'fut>(
        &'fut self,
        name: &'fut str,
        version: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<SkillsResponse, LpmError>> {
        Box::pin(async move {
            let mut url = format!(
                "{}/api/registry/skills?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            if let Some(v) = version {
                url.push_str(&format!("&version={}", urlencoding::encode(v)));
            }
            self.execute_with_package_access_recovery(|| self.get_json(&url))
                .await
        })
    }

    /// Get API documentation for a package.
    ///
    /// Posture: `AnonymousPreferred`.
    ///
    /// Calls: GET /api/registry/api-docs?name=owner.package-name
    pub fn get_api_docs<'fut>(
        &'fut self,
        name: &'fut str,
        version: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<ApiDocsResponse, LpmError>> {
        Box::pin(async move {
            let mut url = format!(
                "{}/api/registry/api-docs?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            if let Some(v) = version {
                url.push_str(&format!("&version={}", urlencoding::encode(v)));
            }
            self.get_json_anon(&url, AuthPosture::AnonymousPreferred)
                .await
        })
    }

    /// Get LLM context for a package.
    ///
    /// Posture: `AnonymousPreferred`.
    ///
    /// Calls: GET /api/registry/llm-context?name=owner.package-name
    pub fn get_llm_context<'fut>(
        &'fut self,
        name: &'fut str,
        version: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<LlmContextResponse, LpmError>> {
        Box::pin(async move {
            let mut url = format!(
                "{}/api/registry/llm-context?name={}",
                self.base_url,
                urlencoding::encode(name)
            );
            if let Some(v) = version {
                url.push_str(&format!("&version={}", urlencoding::encode(v)));
            }
            self.get_json_anon(&url, AuthPosture::AnonymousPreferred)
                .await
        })
    }

    // ─── Revenue Endpoints ──────────────────────────────────────────

    /// Get Pool revenue stats for the current user.
    ///
    /// Posture: `AuthRequired` (account-scoped data). Wrapped in
    /// `execute_with_recovery` so a stale stored session self-heals.
    ///
    /// Calls: GET /api/registry/pool/stats
    pub fn get_pool_stats<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<PoolStatsResponse, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/pool/stats", self.base_url);
            self.execute_with_recovery(AuthPosture::AuthRequired, || {
                self.get_json_same_origin(&url)
            })
            .await
        })
    }

    /// Get Marketplace earnings for the current user.
    ///
    /// Posture: `AuthRequired` (account-scoped data). Same recovery
    /// contract as `get_pool_stats`.
    ///
    /// Calls: GET /api/registry/marketplace/earnings
    pub fn get_marketplace_earnings<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<MarketplaceEarningsResponse, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/marketplace/earnings", self.base_url);
            self.execute_with_recovery(AuthPosture::AuthRequired, || self.get_json(&url))
                .await
        })
    }

    // ─── Health ─────────────────────────────────────────────────────

    /// Check registry health.
    ///
    /// Posture: `AnonymousOnly` — health endpoint is universally
    /// public and must never carry a bearer.
    ///
    /// Calls: GET /api/registry/health
    pub fn health_check<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Result<bool, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/registry/health", self.base_url);
            let response = self
                .send_with_retry(
                    self.build_get_with_posture(&url, AuthPosture::AnonymousOnly)
                        .await?,
                )
                .await?;
            Ok(response.status().is_success())
        })
    }

    // ─── Tunnel Endpoints ──────────────────────────────────────────

    /// List claimed tunnel domains.
    ///
    /// Posture: `SessionRequired`. Wrapped in `execute_with_recovery`
    /// so stale-access-token cases still self-heal for refresh-backed
    /// sessions.
    ///
    /// Calls: GET /api/tunnel/domains or GET /api/tunnel/domains?org=slug
    pub fn tunnel_list<'fut>(
        &'fut self,
        org_slug: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = if let Some(slug) = org_slug {
                format!(
                    "{}/api/tunnel/domains?org={}",
                    self.base_url,
                    urlencoding::encode(slug)
                )
            } else {
                format!("{}/api/tunnel/domains", self.base_url)
            };
            self.execute_with_recovery(AuthPosture::SessionRequired, || {
                self.get_json_same_origin(&url)
            })
            .await
        })
    }

    /// Claim a tunnel domain.
    ///
    /// Posture: `SessionRequired`. Same recovery contract as
    /// `tunnel_list`.
    ///
    /// Calls: POST /api/tunnel/domains
    /// Body: { domain: "acme-api.lpm.llc", org?: "acmecorp" }
    pub fn tunnel_claim<'fut>(
        &'fut self,
        domain: &'fut str,
        org_slug: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/tunnel/domains", self.base_url);
            let mut body = serde_json::json!({ "domain": domain });
            if let Some(slug) = org_slug {
                body["org"] = serde_json::Value::String(slug.to_string());
            }
            // A claim is sent once: a retry after a lost answer would find the
            // domain already claimed.
            let (response, credentials) = self
                .execute_with_recovery(AuthPosture::SessionRequired, || async {
                    let mut request = self.http.for_url_inner(&url).await?.post(&url).json(&body);
                    if let Some(bearer) = self.current_bearer(AuthPosture::SessionRequired)? {
                        request = request.bearer_auth(bearer);
                    }
                    let (response, credentials) = self
                        .send_once_preserving_status_with_credentials(request)
                        .await?;
                    Ok((session_answer(response)?, credentials))
                })
                .await?;
            if !response.status().is_success() {
                return Err(tunnel_domain_refusal(response, &credentials).await);
            }
            parse_capped_api_json(response, "tunnel claim response").await
        })
    }

    /// Release a claimed tunnel domain.
    ///
    /// Posture: `SessionRequired`. Same recovery contract as
    /// `tunnel_list`.
    ///
    /// Calls: DELETE /api/tunnel/domains/{domain}
    pub fn tunnel_unclaim<'fut>(
        &'fut self,
        domain: &'fut str,
        org_slug: Option<&'fut str>,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = if let Some(slug) = org_slug {
                format!(
                    "{}/api/tunnel/domains/{}?org={}",
                    self.base_url,
                    urlencoding::encode(domain),
                    urlencoding::encode(slug)
                )
            } else {
                format!(
                    "{}/api/tunnel/domains/{}",
                    self.base_url,
                    urlencoding::encode(domain)
                )
            };
            // A release is sent once: retrying one the Registry made but couldn't
            // confirm everywhere would report the domain as never claimed.
            let (response, credentials) = self
                .execute_with_recovery(AuthPosture::SessionRequired, || async {
                    let mut request = self.http.for_url_inner(&url).await?.delete(&url);
                    if let Some(bearer) = self.current_bearer(AuthPosture::SessionRequired)? {
                        request = request.bearer_auth(bearer);
                    }
                    let (response, credentials) = self
                        .send_once_preserving_status_with_credentials(request)
                        .await?;
                    Ok((session_answer(response)?, credentials))
                })
                .await?;
            if !response.status().is_success() {
                return Err(tunnel_domain_refusal(response, &credentials).await);
            }
            parse_capped_api_json(response, "tunnel unclaim response").await
        })
    }

    /// List available tunnel base domains.
    ///
    /// Posture: `AnonymousPreferred` — endpoint is documented public.
    /// No bearer attached, no recovery on 401.
    ///
    /// Calls: GET /api/tunnel/domains/available
    pub fn tunnel_available_domains<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = format!("{}/api/tunnel/domains/available", self.base_url);
            self.get_json_anon_same_origin(&url, AuthPosture::AnonymousPreferred)
                .await
        })
    }

    /// Look up a specific tunnel domain claim.
    ///
    /// Posture: `SessionRequired` (the response includes
    /// `ownedByYou` which depends on the caller's identity). Same
    /// recovery contract as `tunnel_list`.
    ///
    /// Calls: GET /api/tunnel/domains/{domain}
    pub fn tunnel_domain_lookup<'fut>(
        &'fut self,
        domain: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/tunnel/domains/{}",
                self.base_url,
                urlencoding::encode(domain)
            );
            self.execute_with_recovery(AuthPosture::SessionRequired, || {
                self.get_json_same_origin(&url)
            })
            .await
        })
    }

    /// Issue one authenticated tunnel ownership lookup without install-grade retries.
    /// Diagnostic callers apply the whole-operation deadline.
    pub fn diagnostic_tunnel_domain_lookup_once<'fut>(
        &'fut self,
        domain: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<serde_json::Value, LpmError>> {
        Box::pin(async move {
            let url = format!(
                "{}/api/tunnel/domains/{}",
                self.base_url,
                urlencoding::encode(domain)
            );
            let request = super::transport::build_request(
                self.build_get_with_posture(&url, AuthPosture::SessionRequired)
                    .await?,
            )?;
            let sent = request.headers().clone();
            let response = self.send_built_once_preserving_status(request).await?;
            if !response.status().is_success() {
                let origin = self.registry_origin(response.url());
                return Err(super::transport::answer_refusal(&origin, response, &sent).await);
            }
            parse_capped_api_json(response, "tunnel diagnostic lookup response").await
        })
    }
}

fn validate_search_registry_base(base_url: &str) -> Result<(), LpmError> {
    let base = RequestDestination::parse(base_url)?;
    if base.as_url().query().is_some() || base.as_url().fragment().is_some() {
        return Err(LpmError::Config(
            "search registry URL must not contain a query or fragment".into(),
        ));
    }
    Ok(())
}

impl PublishPreflightVerdict {
    /// The accepted answer, or the refusal as the error any other request's
    /// failure is (see [`super::transport::lpm_refusal`]), read from the
    /// body as it came, with the Registry's message where its body gives
    /// one, and the body otherwise, without the credentials the request
    /// carried.
    pub fn into_result(self) -> Result<PublishPreflightResponse, LpmError> {
        match self {
            Self::Accepted(response) => Ok(response),
            Self::Refused {
                status,
                retry_after_secs,
                request_id,
                notice,
                registry,
                answer,
                ..
            } => Err(super::transport::lpm_refusal(
                status,
                &answer.body,
                super::transport::LpmRefusalHeaders {
                    retry_after_secs,
                    request_id: request_id.as_deref(),
                    notice: notice.as_deref(),
                },
                &registry,
                &answer.credentials,
            )),
        }
    }
}
