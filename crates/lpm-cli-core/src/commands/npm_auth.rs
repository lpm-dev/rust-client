use crate::commands::publish_npm::NPM_REGISTRY_URL;
use crate::{auth, oidc};
use futures::StreamExt;
use lpm_common::LpmError;
use reqwest::StatusCode;
use std::time::Duration;

const NPM_OIDC_EXCHANGE_RESPONSE_CAP_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum NpmAuthSource {
    Token,
    Oidc,
}

impl NpmAuthSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Oidc => "oidc",
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum NpmRegistryAuthPolicy {
    RequireRegistryScopedToken,
    AllowAmbientNpmToken,
}

#[derive(Debug, Clone)]
pub(crate) struct NpmAuth {
    token: String,
    source: NpmAuthSource,
}

impl NpmAuth {
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) fn source(&self) -> NpmAuthSource {
        self.source
    }
}

/// Where an npm Trusted Publishing exchange gets its HTTP client.
#[derive(Clone, Copy)]
enum OidcExchangeClient<'a> {
    /// One a release shares across its packages.
    Shared(&'a reqwest::Client),
    /// Built for the exchange with this registry client's `.npmrc` TLS
    /// settings.
    Build(&'a lpm_registry::RegistryClient),
}

/// `tls` is the registry client whose `.npmrc` TLS settings a Trusted
/// Publishing exchange uses.
pub(crate) async fn resolve_publish_auth(
    tls: &lpm_registry::RegistryClient,
    npm_name: &str,
    registry_url: &str,
) -> Result<NpmAuth, LpmError> {
    resolve_publish_auth_with_policy(
        tls,
        npm_name,
        registry_url,
        NpmRegistryAuthPolicy::RequireRegistryScopedToken,
    )
    .await
}

pub(crate) async fn resolve_publish_auth_with_oidc_context(
    npm_name: &str,
    registry_url: &str,
    oidc_client: &reqwest::Client,
    provider_jwt: &tokio::sync::OnceCell<oidc::NpmTrustedPublishJwt>,
) -> Result<NpmAuth, LpmError> {
    resolve_publish_auth_with_policy_and_oidc_client(
        npm_name,
        registry_url,
        NpmRegistryAuthPolicy::RequireRegistryScopedToken,
        OidcExchangeClient::Shared(oidc_client),
        Some(provider_jwt),
    )
    .await
}

pub(crate) async fn resolve_publish_auth_with_policy(
    tls: &lpm_registry::RegistryClient,
    npm_name: &str,
    registry_url: &str,
    policy: NpmRegistryAuthPolicy,
) -> Result<NpmAuth, LpmError> {
    resolve_publish_auth_with_policy_and_oidc_client(
        npm_name,
        registry_url,
        policy,
        OidcExchangeClient::Build(tls),
        None,
    )
    .await
}

async fn resolve_publish_auth_with_policy_and_oidc_client(
    npm_name: &str,
    registry_url: &str,
    policy: NpmRegistryAuthPolicy,
    oidc_client: OidcExchangeClient<'_>,
    provider_jwt: Option<&tokio::sync::OnceCell<oidc::NpmTrustedPublishJwt>>,
) -> Result<NpmAuth, LpmError> {
    if oidc::npm_trusted_publish_jwt_available() {
        if registry_supports_npm_trusted_publishing(registry_url) {
            let oidc_error = match exchange_trusted_publish_token(
                npm_name,
                registry_url,
                oidc_client,
                provider_jwt,
            )
            .await
            {
                Ok(token) => {
                    return Ok(NpmAuth {
                        token,
                        source: NpmAuthSource::Oidc,
                    });
                }
                Err(err) => err,
            };

            if let Ok(fallback) = resolve_token_auth_for_registry(registry_url, policy) {
                tracing::warn!(
                    error = %oidc_error,
                    "npm Trusted Publishing exchange failed; falling back to token auth",
                );
                return Ok(fallback);
            }

            return Err(oidc_error);
        }

        tracing::warn!(
            registry_url = %crate::install_ui::safe_url_origin(registry_url),
            default_url = NPM_REGISTRY_URL,
            "npm Trusted Publishing is only attempted for registry.npmjs.org; using npm token auth",
        );
    }

    resolve_token_auth_for_registry(registry_url, policy)
}

pub(crate) fn resolve_token_auth() -> Result<NpmAuth, LpmError> {
    auth::try_get_npm_token()
        .map_err(LpmError::Config)?
        .map(|token| NpmAuth {
            token,
            source: NpmAuthSource::Token,
        })
        .ok_or_else(missing_npm_token_error)
}

pub(crate) fn resolve_token_auth_for_registry(
    registry_url: &str,
    policy: NpmRegistryAuthPolicy,
) -> Result<NpmAuth, LpmError> {
    if registry_is_default_npm(registry_url) {
        return resolve_token_auth();
    }
    if let Some(token) = custom_registry_token(registry_url) {
        return Ok(NpmAuth {
            token,
            source: NpmAuthSource::Token,
        });
    }
    if policy == NpmRegistryAuthPolicy::AllowAmbientNpmToken {
        return resolve_token_auth();
    }
    Err(missing_custom_registry_token_error(registry_url))
}

pub(crate) fn missing_npm_token_error() -> LpmError {
    LpmError::CredentialRequired(
        "no npm token found. Run `lpm login --npm` for browser login, pass `lpm login --npm --token <token>`, or set NPM_TOKEN.".into(),
    )
}

pub(crate) fn sanitized_registry_url(registry_url: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(registry_url) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let rendered = parsed.to_string();
        if parsed.path() == "/" {
            return rendered.trim_end_matches('/').to_string();
        }
        return rendered;
    }
    crate::install_ui::safe_url_origin(registry_url)
}

fn missing_custom_registry_token_error(registry_url: &str) -> LpmError {
    let registry = sanitized_registry_url(registry_url);
    LpmError::CredentialRequired(format!(
        "no registry-scoped token found for {registry}. Run `lpm login --login-registry {registry} --token <token>`. Generic NPM_TOKEN and `lpm login --npm` credentials are only used for {NPM_REGISTRY_URL}."
    ))
}

pub(crate) fn custom_registry_token(registry_url: &str) -> Option<String> {
    let normalized = normalized_registry_url(registry_url);
    auth::get_custom_registry_token(&normalized)
        .or_else(|| auth::get_custom_registry_token(&format!("{normalized}/")))
        .or_else(|| {
            if registry_url == normalized {
                None
            } else {
                auth::get_custom_registry_token(registry_url)
            }
        })
}

pub(crate) fn registry_is_default_npm(registry_url: &str) -> bool {
    normalized_registry_url(registry_url).eq_ignore_ascii_case(NPM_REGISTRY_URL)
}

fn normalized_registry_url(registry_url: &str) -> String {
    registry_url.trim_end_matches('/').to_string()
}

pub(crate) fn build_npm_oidc_exchange_client(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|error| LpmError::Network(format!("npm OIDC client build failed: {error}")))
}

async fn exchange_trusted_publish_token(
    npm_name: &str,
    registry_url: &str,
    oidc_client: OidcExchangeClient<'_>,
    provider_jwt: Option<&tokio::sync::OnceCell<oidc::NpmTrustedPublishJwt>>,
) -> Result<String, LpmError> {
    let owned_jwt;
    let jwt = if let Some(provider_jwt) = provider_jwt {
        provider_jwt
            .get_or_try_init(oidc::resolve_npm_trusted_publish_jwt)
            .await?
    } else {
        owned_jwt = oidc::resolve_npm_trusted_publish_jwt().await?;
        &owned_jwt
    };
    let url = npm_oidc_exchange_url(registry_url, npm_name);
    let owned_client;
    let client = match oidc_client {
        OidcExchangeClient::Shared(client) => client,
        OidcExchangeClient::Build(tls) => {
            owned_client = build_npm_oidc_exchange_client(tls.tls_client_builder_for(&url).await?)?;
            &owned_client
        }
    };

    let response = client
        .post(url)
        .bearer_auth(&jwt.token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "npm OIDC token exchange failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;

    let status = response.status();
    let body = read_response_body_capped(response, "npm OIDC token exchange").await?;
    if !status.is_success() {
        return Err(LpmError::Registry(npm_oidc_error_message(status)));
    }

    // The decoder's errors are rendered without the values they quote, so an
    // answer that echoes the identity token can't put it in the error or the
    // fallback's log.
    let payload: NpmOidcExchangeResponse = serde_json::from_slice(&body).map_err(|e| {
        LpmError::Registry(format!(
            "npm OIDC response parse error: {}",
            lpm_registry::json_error_without_values(&e)
        ))
    })?;
    if payload.token.trim().is_empty() {
        return Err(LpmError::Registry(
            "npm OIDC token exchange response missing token".into(),
        ));
    }

    tracing::debug!(
        source = ?jwt.source,
        package = %npm_name,
        "npm Trusted Publishing token exchange succeeded",
    );
    Ok(payload.token)
}

/// npm's answer to a Trusted Publishing exchange. Decoded as a type, an
/// answer that names `token` twice is refused rather than one of them
/// taken.
#[derive(serde::Deserialize)]
struct NpmOidcExchangeResponse {
    token: String,
}

fn npm_oidc_exchange_url(registry_url: &str, npm_name: &str) -> String {
    format!(
        "{}/-/npm/v1/oidc/token/exchange/package/{}",
        registry_url.trim_end_matches('/'),
        urlencoding::encode(npm_name),
    )
}

#[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
const NPM_OIDC_TEST_REGISTRY_ENV: &str = "LPM_INTERNAL_TEST_NPM_OIDC_REGISTRY_URL";

fn registry_supports_npm_trusted_publishing_with_test_override(
    registry_url: &str,
    test_override: Option<&str>,
) -> bool {
    let trimmed = normalized_registry_url(registry_url);
    if trimmed.eq_ignore_ascii_case(NPM_REGISTRY_URL) {
        return true;
    }
    let Some(override_url) = test_override.map(str::trim).filter(|url| !url.is_empty()) else {
        return false;
    };
    let (Ok(candidate), Ok(allowed)) = (
        reqwest::Url::parse(&trimmed),
        reqwest::Url::parse(&normalized_registry_url(override_url)),
    ) else {
        return false;
    };
    if !matches!(allowed.scheme(), "http" | "https")
        || !allowed.username().is_empty()
        || allowed.password().is_some()
        || !allowed.host_str().is_some_and(lpm_common::is_loopback_host)
    {
        return false;
    }
    lpm_common::url_matches_base_scope(&candidate, &allowed)
        && candidate.path().trim_end_matches('/') == allowed.path().trim_end_matches('/')
}

fn registry_supports_npm_trusted_publishing(registry_url: &str) -> bool {
    // Pin npm Trusted Publishing OIDC exchange to registry.npmjs.org by default
    // in every runnable build (including debug) so a repository-configured
    // loopback registry can never receive an npm-audience OIDC JWT without an
    // explicit test-harness opt-in.
    #[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
    let test_override = std::env::var(NPM_OIDC_TEST_REGISTRY_ENV).ok();
    #[cfg(not(any(test, debug_assertions, feature = "acceptance-test-hooks")))]
    let test_override: Option<String> = None;
    registry_supports_npm_trusted_publishing_with_test_override(
        registry_url,
        test_override.as_deref(),
    )
}

async fn read_response_body_capped(
    response: reqwest::Response,
    label: &str,
) -> Result<Vec<u8>, LpmError> {
    if let Some(declared) = response.content_length()
        && declared > NPM_OIDC_EXCHANGE_RESPONSE_CAP_BYTES
    {
        return Err(LpmError::Registry(format!(
            "{label} response exceeds {} B cap (declared {declared} B)",
            NPM_OIDC_EXCHANGE_RESPONSE_CAP_BYTES
        )));
    }

    let mut bytes = Vec::with_capacity(8 * 1024);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            LpmError::Network(format!(
                "{label} body read failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;
        if bytes.len() as u64 + chunk.len() as u64 > NPM_OIDC_EXCHANGE_RESPONSE_CAP_BYTES {
            return Err(LpmError::Registry(format!(
                "{label} response exceeds {} B cap mid-stream",
                NPM_OIDC_EXCHANGE_RESPONSE_CAP_BYTES
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(bytes)
}

fn npm_oidc_error_message(status: StatusCode) -> String {
    format!("npm OIDC token exchange failed with HTTP {status}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;
    use std::ffi::OsString;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const NPM_ID_TOKEN: &str = "ci-oidc-id-token";

    /// The environment a test asks for, and an LPM home of its own, where a
    /// token lookup keeps its session lock.
    fn scoped(set: &[(&'static str, &str)]) -> (ScopedEnv, tempfile::TempDir) {
        let home = tempfile::tempdir().unwrap();
        let keys = [
            "NPM_ID_TOKEN",
            "NPM_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "LPM_OIDC_TOKEN",
            "LPM_GITLAB_OIDC_TOKEN",
            "SIGSTORE_ID_TOKEN",
            NPM_OIDC_TEST_REGISTRY_ENV,
        ];
        let pairs: Vec<(&'static str, Option<OsString>)> = keys
            .into_iter()
            .map(|key| (key, None))
            .chain(
                set.iter()
                    .map(|(key, value)| (*key, Some(OsString::from(*value)))),
            )
            .chain([("LPM_HOME", Some(home.path().into()))])
            .collect();
        (ScopedEnv::update(pairs), home)
    }

    #[test]
    fn npm_oidc_exchange_url_encodes_scoped_package_name() {
        assert_eq!(
            npm_oidc_exchange_url("https://registry.npmjs.org/", "@scope/pkg"),
            "https://registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"
        );
    }

    #[test]
    fn trusted_publishing_registry_gate_requires_explicit_loopback_opt_in() {
        let _env = scoped(&[]);
        assert!(registry_supports_npm_trusted_publishing(
            "https://registry.npmjs.org/"
        ));
        assert!(
            !registry_supports_npm_trusted_publishing("http://127.0.0.1:4873"),
            "default debug/test runs must refuse arbitrary loopback registries without explicit opt-in"
        );
        assert!(
            !registry_supports_npm_trusted_publishing("http://localhost:4873"),
            "default debug/test runs must refuse localhost without explicit opt-in"
        );
        assert!(!registry_supports_npm_trusted_publishing(
            "https://npm.pkg.github.com"
        ));
        assert!(!registry_supports_npm_trusted_publishing(
            "https://registry.example.test"
        ));
        assert!(registry_supports_npm_trusted_publishing_with_test_override(
            "https://registry.npmjs.org/",
            None
        ));
        assert!(registry_supports_npm_trusted_publishing_with_test_override(
            "http://127.0.0.1:4873/",
            Some("http://127.0.0.1:4873")
        ));
        assert!(
            !registry_supports_npm_trusted_publishing_with_test_override(
                "http://127.0.0.1:9999/",
                Some("http://127.0.0.1:4873")
            ),
            "test override must match the exact pinned loopback origin and port"
        );
        assert!(
            !registry_supports_npm_trusted_publishing_with_test_override(
                "https://attacker.example",
                Some("https://attacker.example")
            ),
            "test override must never permit non-loopback registries"
        );
    }

    #[tokio::test]
    async fn resolve_publish_auth_uses_exchanged_oidc_token() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
        ]);
        Mock::given(method("POST"))
            .and(path("/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"))
            .and(header("authorization", format!("Bearer {NPM_ID_TOKEN}")))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "token_type": "oidc",
                "token": "short-lived-npm-token",
            })))
            .mount(&server)
            .await;

        let auth = resolve_publish_auth(
            &lpm_registry::RegistryClient::new(),
            "@scope/pkg",
            &server.uri(),
        )
        .await
        .expect("OIDC exchange should resolve npm auth");

        assert_eq!(auth.token(), "short-lived-npm-token");
        assert_eq!(auth.source(), NpmAuthSource::Oidc);
    }

    #[tokio::test]
    async fn npm_oidc_exchange_error_does_not_echo_the_submitted_jwt() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
        ]);
        Mock::given(method("POST"))
            .and(path("/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "message": format!("rejected bearer {NPM_ID_TOKEN}"),
            })))
            .mount(&server)
            .await;

        let tls = lpm_registry::RegistryClient::new();
        let error = exchange_trusted_publish_token(
            "@scope/pkg",
            &server.uri(),
            OidcExchangeClient::Build(&tls),
            None,
        )
        .await
        .expect_err("the reflected JWT response must fail")
        .to_string();

        assert!(!error.contains(NPM_ID_TOKEN), "OIDC JWT leaked: {error}");
        assert!(error.contains("HTTP 403") || error.contains("403 Forbidden"));
    }

    #[test]
    fn npm_oidc_exchange_answer_of_the_wrong_shape_stays_out_of_the_error_and_the_fallback_log() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = runtime.block_on(MockServer::start());
        let uri = server.uri();
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path("/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!(format!("Bearer {NPM_ID_TOKEN}"))),
                )
                .mount(&server),
        );

        {
            let _env = scoped(&[
                ("NPM_ID_TOKEN", NPM_ID_TOKEN),
                (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
            ]);
            let tls = lpm_registry::RegistryClient::new();
            let error = runtime
                .block_on(exchange_trusted_publish_token(
                    "@scope/pkg",
                    &uri,
                    OidcExchangeClient::Build(&tls),
                    None,
                ))
                .expect_err("an answer that isn't an object must fail")
                .to_string();
            assert!(!error.contains(NPM_ID_TOKEN), "OIDC JWT leaked: {error}");
        }

        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            ("NPM_TOKEN", "fallback-npm-token"),
            (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
        ]);
        let (auth, logs) = crate::test_tracing::captured_logs(|| {
            runtime.block_on(resolve_publish_auth_with_policy(
                &lpm_registry::RegistryClient::new(),
                "@scope/pkg",
                &uri,
                NpmRegistryAuthPolicy::AllowAmbientNpmToken,
            ))
        });

        assert_eq!(auth.expect("token fallback").token(), "fallback-npm-token");
        assert!(logs.contains("falling back to token auth"), "{logs}");
        assert!(!logs.contains(NPM_ID_TOKEN), "OIDC JWT leaked: {logs}");
    }

    #[test]
    fn npm_oidc_exchange_answer_with_two_tokens_is_refused_so_the_npm_token_is_used() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = runtime.block_on(MockServer::start());
        let uri = server.uri();
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path("/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    r#"{"token":"first-exchanged-token","token":"second-exchanged-token"}"#,
                    "application/json",
                ))
                .mount(&server),
        );

        {
            let _env = scoped(&[
                ("NPM_ID_TOKEN", NPM_ID_TOKEN),
                (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
            ]);
            let tls = lpm_registry::RegistryClient::new();
            let error = runtime
                .block_on(exchange_trusted_publish_token(
                    "@scope/pkg",
                    &uri,
                    OidcExchangeClient::Build(&tls),
                    None,
                ))
                .expect_err("an answer with two tokens must be refused")
                .to_string();
            assert!(error.contains("duplicate field `token`"), "{error}");
            assert!(!error.contains("exchanged-token"), "{error}");
        }

        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            ("NPM_TOKEN", "fallback-npm-token"),
            (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
        ]);
        let (auth, logs) = crate::test_tracing::captured_logs(|| {
            runtime.block_on(resolve_publish_auth_with_policy(
                &lpm_registry::RegistryClient::new(),
                "@scope/pkg",
                &uri,
                NpmRegistryAuthPolicy::AllowAmbientNpmToken,
            ))
        });

        assert_eq!(auth.expect("token fallback").token(), "fallback-npm-token");
        assert!(!logs.contains("exchanged-token"), "{logs}");
    }

    #[tokio::test]
    async fn resolve_publish_auth_allows_ambient_token_fallback_for_explicit_custom_registry() {
        let server = MockServer::start().await;
        let uri = server.uri();
        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            ("NPM_TOKEN", "fallback-npm-token"),
            (NPM_OIDC_TEST_REGISTRY_ENV, &uri),
        ]);
        Mock::given(method("POST"))
            .and(path("/-/npm/v1/oidc/token/exchange/package/%40scope%2Fpkg"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "package not configured for trusted publishing",
            })))
            .mount(&server)
            .await;

        let auth = resolve_publish_auth_with_policy(
            &lpm_registry::RegistryClient::new(),
            "@scope/pkg",
            &server.uri(),
            NpmRegistryAuthPolicy::AllowAmbientNpmToken,
        )
        .await
        .expect("explicit custom registry policy should allow npm token fallback");

        assert_eq!(auth.token(), "fallback-npm-token");
        assert_eq!(auth.source(), NpmAuthSource::Token);
    }

    #[tokio::test]
    async fn resolve_publish_auth_allows_ambient_token_for_explicit_custom_registry() {
        let _env = scoped(&[
            ("NPM_ID_TOKEN", NPM_ID_TOKEN),
            ("NPM_TOKEN", "custom-registry-token"),
        ]);

        let auth = resolve_publish_auth_with_policy(
            &lpm_registry::RegistryClient::new(),
            "@scope/pkg",
            "https://registry.example.test",
            NpmRegistryAuthPolicy::AllowAmbientNpmToken,
        )
        .await
        .expect("explicit custom npm-compatible registry should use token auth");

        assert_eq!(auth.token(), "custom-registry-token");
        assert_eq!(auth.source(), NpmAuthSource::Token);
    }

    #[test]
    fn resolve_token_auth_for_registry_rejects_ambient_token_for_repo_configured_custom_registry() {
        let _env = scoped(&[("NPM_TOKEN", "ambient-npm-token")]);

        let err = resolve_token_auth_for_registry(
            "https://registry.example.test",
            NpmRegistryAuthPolicy::RequireRegistryScopedToken,
        )
        .expect_err("repo-configured custom registry must not use ambient NPM_TOKEN");

        let message = err.to_string();
        assert!(
            message.contains("registry-scoped token")
                && message.contains("lpm login --login-registry"),
            "error should direct users to scoped registry auth, got: {message}"
        );
    }

    #[test]
    fn missing_custom_registry_token_error_preserves_registry_path_and_redacts_userinfo_and_query()
    {
        let error = missing_custom_registry_token_error(
            "https://user:secret-pass@registry.example.test/npm/?token=query-secret#frag",
        );
        let message = error.to_string();

        assert!(
            message.contains("--login-registry https://registry.example.test/npm/"),
            "{message}"
        );
        assert!(!message.contains("secret-pass"), "{message}");
        assert!(!message.contains("query-secret"), "{message}");
        assert!(!message.contains("#frag"), "{message}");
    }

    #[test]
    fn trusted_publishing_gate_refuses_loopback_when_override_is_absent() {
        assert!(registry_supports_npm_trusted_publishing_with_test_override(
            "https://registry.npmjs.org",
            None
        ));
        assert!(
            !registry_supports_npm_trusted_publishing_with_test_override(
                "http://127.0.0.1:4873",
                None
            )
        );
        assert!(
            !registry_supports_npm_trusted_publishing_with_test_override(
                "http://localhost:4873",
                None
            )
        );
        assert!(registry_supports_npm_trusted_publishing_with_test_override(
            "http://127.0.0.1:4873",
            Some("http://127.0.0.1:4873")
        ));
        assert!(
            !registry_supports_npm_trusted_publishing_with_test_override(
                "https://attacker.example",
                Some("https://attacker.example")
            )
        );
    }
}
