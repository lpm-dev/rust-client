//! OIDC token resolution for CI/CD environments.
//!
//! Two distinct consumer surfaces, each with its own audience and trust input:
//!
//! - **Registry exchange** (audience `https://lpm.dev`) — used by
//!   `lpm setup ci npmrc --oidc`, npm firewall checks in CI, the `lpm publish`
//!   auto-exchange path, and `lpm env pull --oidc`. Honors `LPM_OIDC_TOKEN` as
//!   the canonical pre-supplied bypass; `LPM_GITLAB_OIDC_TOKEN` is kept as a
//!   legacy alias. `lpm env pull --oidc` also takes a Vercel build's token
//!   (`VERCEL_OIDC_TOKEN_FILE`, then `VERCEL_OIDC_TOKEN`), re-issued for
//!   LPM's audience by Vercel first, and so do package reads once
//!   `LPM_OIDC_READ_POLICY_ID` names the read policy to send it through.
//!   Publishing never takes one. Package reads take `LPM_OIDC_READ_TOKEN`
//!   first, a token a job mints for its reads alone, so that a read never
//!   spends the one LPM.dev would take for a publish.
//! - **Sigstore provenance** (audience `sigstore`) — used by
//!   `lpm publish --provenance`. Accepts `SIGSTORE_ID_TOKEN` (canonical) and
//!   `LPM_GITLAB_OIDC_TOKEN` (legacy alias) on GitLab. `LPM_OIDC_TOKEN` is
//!   intentionally NOT honored here: it carries the wrong audience for
//!   Sigstore Fulcio and the SLSA builder needs a provider-specific tag.
//! - **npm Trusted Publishing** (audience `npm:registry.npmjs.org`) — used by
//!   `lpm publish --npm` and `lpm stage publish`. Accepts `NPM_ID_TOKEN` or
//!   fetches from the GitHub Actions runtime. Other npm commands keep using
//!   normal npm access tokens.
//!
//! `CI_JOB_JWT_V2` is intentionally not part of the documented contract:
//! its default audience is the GitLab instance URL, which the LPM origin
//! verifier rejects (it requires `aud=https://lpm.dev`).

use lpm_common::LpmError;

const REGISTRY_OIDC_RESPONSE_MAX_BYTES: usize = 64 * 1024;
const REGISTRY_OIDC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// The longest `Retry-After` an exchange LPM.dev rate-limited waits out.
/// It counts exchanges before it records the provider token, so the same
/// token can be sent again.
const RATE_LIMITED_EXCHANGE_LONGEST_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// How many rate limits one exchange waits out. LPM.dev's window is fixed,
/// so one wait lands in a fresh one; a second covers another job of the
/// same repository taking that window first.
const RATE_LIMITED_EXCHANGE_WAITS: u32 = 2;

/// The audience LPM's exchanges verify.
const LPM_OIDC_AUDIENCE: &str = "https://lpm.dev";

/// Names the read policy a Vercel build's package reads exchange its token
/// through. GitHub and GitLab tokens name the job's actor instead.
pub(crate) const READ_POLICY_ID_ENV: &str = "LPM_OIDC_READ_POLICY_ID";

/// A token a CI job mints for its package reads alone, such as a second
/// GitLab `id_tokens` entry. LPM.dev takes each OIDC token once, so a read
/// that spent `LPM_OIDC_TOKEN` would leave `lpm publish` without one.
pub(crate) const READ_TOKEN_ENV: &str = "LPM_OIDC_READ_TOKEN";

/// The path of the registry's OIDC exchange.
const REGISTRY_OIDC_EXCHANGE_PATH: &str = "/api/registry/-/token/oidc";

/// LPM.dev's refusal of an OIDC token it already exchanged.
const ASSERTION_REUSED_CODE: &str = "OIDC_ASSERTION_REUSED";

pub(crate) use lpm_common::{VAULT_OIDC_EXCHANGE_PATH, normalize_policy_id};

/// The read policy `LPM_OIDC_READ_POLICY_ID` names, if it's set.
fn read_policy_id() -> Result<Option<String>, LpmError> {
    let value = match std::env::var(READ_POLICY_ID_ENV) {
        Ok(value) if value.trim().is_empty() => return Ok(None),
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => String::new(),
    };
    normalize_policy_id(&value).map(Some).ok_or_else(|| {
        LpmError::Oidc(format!(
            "{READ_POLICY_ID_ENV} must be the ID lpm.dev shows for the read policy under \
             Settings, Tokens: a version 4 UUID"
        ))
    })
}

/// Result of an OIDC token exchange against the LPM registry.
#[derive(Debug, Clone)]
pub struct OidcToken {
    pub token: String,
    pub expires_at: Option<lpm_common::Timestamp>,
    pub publication_status: Option<OidcPublicationStatusToken>,
}

#[derive(Debug, Clone)]
pub struct OidcPublicationStatusToken {
    pub token: String,
    pub expires_at: lpm_common::Timestamp,
}

impl OidcToken {
    pub fn publication_status_token_for_wait(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<&str>, LpmError> {
        self.publication_status_token_for_wait_at(timeout, lpm_common::Timestamp::now())
    }

    fn publication_status_token_for_wait_at(
        &self,
        timeout: std::time::Duration,
        now: lpm_common::Timestamp,
    ) -> Result<Option<&str>, LpmError> {
        let timeout = lpm_common::timestamp::Duration::try_from(timeout)
            .map_err(|_| LpmError::Internal("publication wait timeout is out of range".into()))?;
        let required_until = now + timeout + lpm_common::timestamp::Duration::seconds(5);

        if let Some(credential) = &self.publication_status {
            if credential.expires_at < required_until {
                return Err(LpmError::Registry(
                    "OIDC publication-status credential expires before the requested wait timeout"
                        .into(),
                ));
            }
            return Ok(Some(&credential.token));
        }

        if self
            .expires_at
            .is_some_and(|expires_at| expires_at < required_until)
        {
            return Err(LpmError::Registry(
                "OIDC publish credential expires before the requested wait timeout; the Registry did not provide a dedicated publication-status credential"
                    .into(),
            ));
        }
        Ok(None)
    }
}

pub use lpm_sigstore::provenance::CiEnvironment;

/// Source for an npm Trusted Publishing OIDC token.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NpmTrustedPublishJwtSource {
    EnvNpmIdToken,
    GitHubActions,
}

/// JWT resolved for npm's token exchange endpoint.
#[derive(Debug, Clone)]
pub struct NpmTrustedPublishJwt {
    pub token: String,
    pub source: NpmTrustedPublishJwtSource,
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Max body size for the GitHub runtime OIDC response. A real id-token
/// JSON payload is well under 8 KB; 64 KB leaves ~8× headroom while
/// preventing a hostile/redirected endpoint from streaming a multi-GB
/// body and exhausting the CI runner.
const GITHUB_OIDC_MAX_BODY_BYTES: u64 = 64 * 1024;

/// Require HTTPS or HTTP loopback before sending the runtime bearer.
/// Custom HTTPS hosts remain supported for GitHub Enterprise Server.
fn validate_github_runtime_url(url: &str) -> Result<reqwest::Url, LpmError> {
    let parsed = reqwest::Url::parse(url).map_err(|e| {
        LpmError::Oidc(format!(
            "ACTIONS_ID_TOKEN_REQUEST_URL is not a parseable URL: {e}"
        ))
    })?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");

    if scheme == "https" {
        if host.ends_with(".actions.githubusercontent.com")
            || host == "actions.githubusercontent.com"
        {
            return Ok(parsed);
        }
        tracing::warn!(
            host = host,
            "ACTIONS_ID_TOKEN_REQUEST_URL host is not *.actions.githubusercontent.com — \
             accepting under HTTPS for GitHub Enterprise compatibility; confirm this is your GHES appliance",
        );
        return Ok(parsed);
    }
    if scheme == "http" && parsed.host_str().is_some_and(url_host_is_loopback) {
        return Ok(parsed);
    }
    Err(LpmError::Oidc(format!(
        "ACTIONS_ID_TOKEN_REQUEST_URL refused: only https:// (any host) or http:// (loopback only) is accepted, got scheme={scheme} host={host}",
    )))
}

fn url_host_is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(addr) = host.parse::<std::net::IpAddr>() {
        return addr.is_loopback();
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(addr) = inner.parse::<std::net::IpAddr>()
    {
        return addr.is_loopback();
    }
    false
}

/// One client for the GitHub Actions runtime's token endpoint, which a
/// release asks once per package.
fn github_runtime_client() -> Result<&'static reqwest::Client, LpmError> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let builder = lpm_http::client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15));
            // Each test runs its own runtime, and a later test's mock server
            // can take an earlier one's port: an idle connection kept from a
            // runtime that's gone would fail a request meant for it.
            #[cfg(test)]
            let builder = builder.pool_max_idle_per_host(0);
            builder.build().map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| LpmError::Network(format!("GitHub OIDC client build failed: {error}")))
}

/// Fetch a fresh JWT from the GitHub Actions runtime with the requested audience.
///
/// Reads `ACTIONS_ID_TOKEN_REQUEST_URL` + `ACTIONS_ID_TOKEN_REQUEST_TOKEN`,
/// requires HTTPS or HTTP loopback, then requests the runtime endpoint with
/// redirects disabled, an explicit timeout, and a capped response body.
async fn fetch_github_runtime_jwt(audience: &str) -> Result<String, LpmError> {
    let request_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").map_err(|_| {
        LpmError::Oidc(
            "ACTIONS_ID_TOKEN_REQUEST_URL not set. Add `permissions: id-token: write` to your workflow."
                .into(),
        )
    })?;
    let mut url = validate_github_runtime_url(&request_url)?;
    let request_token = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").map_err(|_| {
        LpmError::Oidc(
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN not set. Add `permissions: id-token: write` to your workflow."
                .into(),
        )
    })?;

    let parameters: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "audience")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(parameters)
        .append_pair("audience", audience);
    let client = github_runtime_client()?;
    let response = client
        .get(url)
        .bearer_auth(&request_token)
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "GitHub OIDC fetch failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;

    if !response.status().is_success() {
        return Err(LpmError::Oidc(format!(
            "GitHub OIDC fetch failed ({})",
            response.status()
        )));
    }

    if let Some(declared) = response.content_length()
        && declared > GITHUB_OIDC_MAX_BODY_BYTES
    {
        return Err(LpmError::Oidc(format!(
            "GitHub OIDC response exceeds {} B cap (declared {declared} B)",
            GITHUB_OIDC_MAX_BODY_BYTES
        )));
    }

    let mut bytes = Vec::<u8>::with_capacity(8 * 1024);
    let mut stream = response.bytes_stream();
    use futures::StreamExt;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            LpmError::Network(format!(
                "GitHub OIDC body read failed: {}",
                lpm_http::display_error(&e)
            ))
        })?;
        if bytes.len() as u64 + chunk.len() as u64 > GITHUB_OIDC_MAX_BODY_BYTES {
            return Err(LpmError::Oidc(format!(
                "GitHub OIDC response exceeds {} B cap mid-stream",
                GITHUB_OIDC_MAX_BODY_BYTES
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    let body: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| LpmError::Oidc(format!("GitHub OIDC parse error: {e}")))?;

    body.get("value")
        .and_then(|v| v.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| LpmError::Oidc("GitHub OIDC response missing 'value' field".into()))
}

fn nonblank_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn github_runtime_signal_present() -> bool {
    nonblank_env("ACTIONS_ID_TOKEN_REQUEST_URL").is_some()
        && nonblank_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN").is_some()
}

fn github_partial_runtime_hint() -> Option<&'static str> {
    let url = nonblank_env("ACTIONS_ID_TOKEN_REQUEST_URL").is_some();
    let token = nonblank_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN").is_some();
    match (url, token) {
        (true, false) => Some(
            "Detected ACTIONS_ID_TOKEN_REQUEST_URL but ACTIONS_ID_TOKEN_REQUEST_TOKEN is missing or blank. \
             Add `permissions: id-token: write` to the job.",
        ),
        (false, true) => Some(
            "Detected ACTIONS_ID_TOKEN_REQUEST_TOKEN but ACTIONS_ID_TOKEN_REQUEST_URL is missing or blank. \
             Add `permissions: id-token: write` to the job.",
        ),
        _ => None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// npm Trusted Publishing (audience: npm:registry.npmjs.org)
// ─────────────────────────────────────────────────────────────────────────────

pub const NPM_TRUSTED_PUBLISH_AUDIENCE: &str = "npm:registry.npmjs.org";

pub fn npm_trusted_publish_jwt_available() -> bool {
    nonblank_env("NPM_ID_TOKEN").is_some() || github_runtime_signal_present()
}

pub async fn resolve_npm_trusted_publish_jwt() -> Result<NpmTrustedPublishJwt, LpmError> {
    if let Some(token) = nonblank_env("NPM_ID_TOKEN") {
        return Ok(NpmTrustedPublishJwt {
            token,
            source: NpmTrustedPublishJwtSource::EnvNpmIdToken,
        });
    }
    if github_runtime_signal_present() {
        return Ok(NpmTrustedPublishJwt {
            token: fetch_github_runtime_jwt(NPM_TRUSTED_PUBLISH_AUDIENCE).await?,
            source: NpmTrustedPublishJwtSource::GitHubActions,
        });
    }

    let base = "no OIDC signal found for npm Trusted Publishing. Set NPM_ID_TOKEN \
                with audience `npm:registry.npmjs.org`, or run inside GitHub Actions \
                with `permissions: id-token: write`.";
    Err(LpmError::Oidc(match github_partial_runtime_hint() {
        Some(hint) => format!("{base} {hint}"),
        None => base.to_string(),
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Registry exchange (audience: https://lpm.dev)
// ─────────────────────────────────────────────────────────────────────────────

/// Cheap synchronous gate: does the environment carry any signal we could use
/// to attempt registry-side OIDC exchange?
///
/// True if `LPM_OIDC_TOKEN`, both GitHub Actions runtime vars, or the legacy
/// `LPM_GITLAB_OIDC_TOKEN` is nonblank. Lets callers skip the exchange entirely
/// when there is nothing to try.
pub fn registry_exchange_jwt_available() -> bool {
    nonblank_env("LPM_OIDC_TOKEN").is_some()
        || github_runtime_signal_present()
        || nonblank_env("LPM_GITLAB_OIDC_TOKEN").is_some()
}

/// Cheap synchronous gate for a registry read exchange: what
/// [`registry_exchange_jwt_available`] counts, a token minted for reads, or
/// a Vercel build's token with a read policy named to send it through. A
/// Vercel build without one keeps the sign-in error it gets today.
pub fn registry_read_exchange_available() -> bool {
    registry_exchange_jwt_available()
        || nonblank_env(READ_TOKEN_ENV).is_some()
        || (vercel_oidc_signal_present() && nonblank_env(READ_POLICY_ID_ENV).is_some())
}

/// Resolve a JWT for registry-side OIDC exchange (audience `https://lpm.dev`).
///
/// Precedence:
/// 1. `LPM_OIDC_TOKEN` — canonical pre-supplied bypass. Matches the
///    `id_tokens.LPM_OIDC_TOKEN` snippet emitted by `lpm setup ci gitlab`.
/// 2. GitHub Actions runtime — fetched fresh with audience `https://lpm.dev`.
/// 3. `LPM_GITLAB_OIDC_TOKEN` — legacy alias kept for back-compat.
///
/// The bypass wins over the GitHub runtime so self-hosted runners that mirror
/// GitHub's env vars but supply their own JWT can opt out of the runtime fetch
/// by setting `LPM_OIDC_TOKEN` explicitly.
pub async fn resolve_registry_exchange_jwt() -> Result<String, LpmError> {
    resolve_lpm_jwt(None).await
}

/// [`resolve_registry_exchange_jwt`] for the vault's exchange, the request
/// to `exchange_url`, which also takes a Vercel build's token, re-issued by
/// Vercel for `https://lpm.dev`, after every explicit or CI-provider signal.
/// A Vercel token is refused before Vercel is asked unless `exchange_url`
/// is exactly one of LPM's exchanges that take it ([`vercel_jwt_may_go_to`]);
/// the caller sends the request to that same URL.
pub(crate) async fn resolve_vault_exchange_jwt(
    exchange_url: &reqwest::Url,
) -> Result<String, LpmError> {
    resolve_lpm_jwt(Some(exchange_url)).await
}

/// `vercel_destination` is the request a Vercel build's token would be sent
/// in; none leaves Vercel out.
async fn resolve_lpm_jwt(vercel_destination: Option<&reqwest::Url>) -> Result<String, LpmError> {
    if let Some((_, token)) = fixed_lpm_assertion() {
        return Ok(token);
    }
    if github_runtime_signal_present() {
        return fetch_github_runtime_jwt(LPM_OIDC_AUDIENCE).await;
    }
    if let Some(destination) = vercel_destination
        && vercel_oidc_signal_present()
    {
        if !vercel_jwt_may_go_to(destination) {
            return Err(destination_refused(
                destination,
                "a Vercel build's OIDC token",
                "set LPM_OIDC_TOKEN to a token for this registry",
            ));
        }
        return fetch_vercel_lpm_jwt().await;
    }
    Err(no_oidc_signal(vercel_destination.is_some()))
}

/// The fixed token a publish or vault exchange sends, and the variable that
/// holds it, ahead of the GitHub Actions runtime and a Vercel build:
/// `LPM_OIDC_TOKEN`, which also opts a job out of the runtime fetch, then the
/// legacy `LPM_GITLAB_OIDC_TOKEN` outside GitHub Actions. LPM.dev takes each
/// once.
fn fixed_lpm_assertion() -> Option<(&'static str, String)> {
    if let Some(token) = nonblank_env("LPM_OIDC_TOKEN") {
        return Some(("LPM_OIDC_TOKEN", token));
    }
    if github_runtime_signal_present() {
        return None;
    }
    nonblank_env("LPM_GITLAB_OIDC_TOKEN").map(|token| ("LPM_GITLAB_OIDC_TOKEN", token))
}

/// The variable holding the fixed token a publish exchange sends, when the
/// job set one. LPM.dev takes it once, so it covers one publish.
pub(crate) fn fixed_publish_token_variable() -> Option<&'static str> {
    fixed_lpm_assertion().map(|(variable, _)| variable)
}

/// Why a release of `packages` LPM.dev packages can't run on `variable`, a
/// fixed token LPM.dev exchanges for one package's publish only.
pub(crate) fn fixed_token_publishes_one_package(variable: &str, packages: usize) -> LpmError {
    let mut instead = format!(
        "To release them all, release each from a job of its own with `lpm release publish \
         --filter <package>`, or unset {variable} and set LPM_TOKEN to a publish token."
    );
    if nonblank_env("GITHUB_ACTIONS").is_some() {
        instead.push_str(&format!(
            " In GitHub Actions, leaving {variable} unset in a job with `permissions: id-token: \
             write` also works: LPM then asks the runtime for a fresh token for each package."
        ));
    }
    LpmError::Publish(format!(
        "this release has {packages} packages for the registry, and each needs an OIDC exchange \
         of its own, even one already published, but the registry takes each OIDC token once, so \
         {variable} covers one of them. {instead}"
    ))
}

/// Why `what` isn't sent to `destination`, and `otherwise`, the credential
/// that request takes in its place.
fn destination_refused(destination: &reqwest::Url, what: &str, otherwise: &str) -> LpmError {
    let registry = if destination
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("lpm.dev"))
    {
        "this registry URL adds a path, a port, a query or credentials to it".to_owned()
    } else {
        format!(
            "the registry here is {}",
            lpm_common::safe_url_origin(destination.as_str())
        )
    };
    LpmError::Oidc(format!(
        "LPM sends {what} only to https://lpm.dev itself, and {registry}. Drop --registry or \
         unset LPM_REGISTRY_URL, or {otherwise}."
    ))
}

/// The error for an environment with no OIDC token to exchange; `vercel`
/// adds where a Vercel build's comes from.
fn no_oidc_signal(vercel: bool) -> LpmError {
    let base = "no OIDC signal found for registry exchange. Set LPM_OIDC_TOKEN \
                (canonical) or run inside GitHub Actions with `permissions: id-token: write`. \
                GitLab CI: mint LPM_OIDC_TOKEN via `id_tokens` with `aud: https://lpm.dev`.";
    let vercel = if vercel {
        " Vercel builds: LPM reads VERCEL_OIDC_TOKEN; if a build has none, check \
         \"Secure backend access with OIDC federation\" in the project's security settings."
    } else {
        ""
    };
    LpmError::Oidc(match github_partial_runtime_hint() {
        Some(hint) => format!("{base}{vercel} {hint}"),
        None => format!("{base}{vercel}"),
    })
}

/// Which OIDC sources a read exchange may take a token from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadSources {
    /// Every source, as `lpm setup ci npmrc --oidc` and the npm firewall's
    /// checks take them: a token minted for reads first, then the ones a
    /// publish takes.
    Any,
    /// Only the sources a refused package read may spend: a token minted for
    /// reads, and the GitHub Actions runtime and a Vercel build, which mint
    /// a fresh assertion each time. A job's own `LPM_OIDC_TOKEN` is spent by
    /// its first exchange, and a later `lpm publish` needs it.
    Spendable,
}

/// A provider token for a read exchange, and the read policy it goes
/// through, which only a Vercel build's names.
struct ReadJwt {
    token: String,
    read_policy_id: Option<String>,
    /// The variable that held it, when it's a token LPM.dev exchanges once.
    fixed: Option<&'static str>,
}

/// The provider token a read exchange to `destination` sends, from
/// `sources` in the usual order. A Vercel build's token counts only with a
/// read policy named, and only for LPM's own read exchange.
async fn resolve_read_jwt(
    destination: &reqwest::Url,
    sources: ReadSources,
) -> Result<ReadJwt, LpmError> {
    let fixed = |variable, token| ReadJwt {
        token,
        read_policy_id: None,
        fixed: Some(variable),
    };
    if let Some(token) = nonblank_env(READ_TOKEN_ENV) {
        for variable in ["LPM_OIDC_TOKEN", "LPM_GITLAB_OIDC_TOKEN"] {
            if nonblank_env(variable).is_some_and(|other| other.trim() == token.trim()) {
                return Err(LpmError::Oidc(format!(
                    "{READ_TOKEN_ENV} holds the same token as {variable}, and LPM.dev takes \
                     each OIDC token once. {}",
                    own_read_token_advice(READ_TOKEN_ENV)
                )));
            }
        }
        return Ok(fixed(READ_TOKEN_ENV, token));
    }
    if let Some((variable, token)) = fixed_lpm_assertion() {
        return match sources {
            ReadSources::Any => Ok(fixed(variable, token)),
            ReadSources::Spendable => Err(LpmError::Oidc(kept_for_publish(variable))),
        };
    }
    if github_runtime_signal_present() {
        return Ok(ReadJwt {
            token: fetch_github_runtime_jwt(LPM_OIDC_AUDIENCE).await?,
            read_policy_id: None,
            fixed: None,
        });
    }
    if vercel_oidc_signal_present() {
        let Some(read_policy_id) = read_policy_id()? else {
            return Err(LpmError::Oidc(format!(
                "a Vercel build reads packages through a read policy: set {READ_POLICY_ID_ENV} \
                 to the ID lpm.dev shows for it under Settings, Tokens"
            )));
        };
        if !vercel_jwt_may_go_to(destination) {
            return Err(destination_refused(
                destination,
                "a Vercel build's OIDC token",
                "set LPM_TOKEN to a token that can read from this registry",
            ));
        }
        return Ok(ReadJwt {
            token: fetch_vercel_lpm_jwt().await?,
            read_policy_id: Some(read_policy_id),
            fixed: None,
        });
    }
    Err(no_read_oidc_signal())
}

/// The error for a read with no OIDC token to exchange.
fn no_read_oidc_signal() -> LpmError {
    let base = format!(
        "no OIDC signal found for a read exchange. Run inside GitHub Actions with \
         `permissions: id-token: write`, or mint {READ_TOKEN_ENV} in GitLab CI through \
         `id_tokens` with `aud: {LPM_OIDC_AUDIENCE}`."
    );
    LpmError::Oidc(match github_partial_runtime_hint() {
        Some(hint) => format!("{base} {hint}"),
        None => base,
    })
}

/// Fixed OIDC tokens one command's reads have exchanged, by variable.
/// LPM.dev takes each once, so asking again only gets a refusal.
#[derive(Default)]
struct SpentAssertions {
    /// Every token sent for an exchange.
    sent: std::sync::Mutex<Vec<&'static str>>,
    /// The ones LPM.dev took: the exchange answered, or it failed in
    /// transport after the token left. A refusal doesn't spend the token.
    taken: std::sync::Mutex<Vec<&'static str>>,
}

impl SpentAssertions {
    /// Records that `variable`'s token is being exchanged, unless it was.
    fn spend(&self, variable: &'static str) -> Result<(), LpmError> {
        let mut spent = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if spent.contains(&variable) {
            return Err(LpmError::Oidc(format!(
                "{variable} was exchanged once already by this command, and LPM.dev takes each \
                 OIDC token once, so the read token it gave can't be renewed. A command that \
                 outlasts its read token, or whose read token LPM.dev stops taking, needs \
                 LPM_TOKEN"
            )));
        }
        spent.push(variable);
        Ok(())
    }

    /// Records that LPM.dev took `variable`'s token.
    fn taken(&self, variable: &'static str) {
        let mut taken = self
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !taken.contains(&variable) {
            taken.push(variable);
        }
    }

    /// The job's own fixed token, `LPM_OIDC_TOKEN` or the legacy
    /// `LPM_GITLAB_OIDC_TOKEN`, if LPM.dev took it for a read.
    fn took_own_token(&self) -> Option<&'static str> {
        Self::own_token_in(&self.taken)
    }

    /// The job's own fixed token, if it was sent for an exchange.
    fn sent_own_token(&self) -> Option<&'static str> {
        Self::own_token_in(&self.sent)
    }

    fn own_token_in(variables: &std::sync::Mutex<Vec<&'static str>>) -> Option<&'static str> {
        variables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .find(|variable| *variable != READ_TOKEN_ENV)
    }
}

/// While the npm firewall's up-front exchange runs: if the command drops it
/// before it ends, as when another part of the install fails first, a job's
/// own token that was sent counts as spent, since LPM.dev may have taken it.
struct SpendIfDropped<'a> {
    spent: &'a SpentAssertions,
    armed: bool,
}

impl Drop for SpendIfDropped<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Some(variable) = self.spent.sent_own_token()
        {
            record_spent_by_the_firewall(variable);
        }
    }
}

/// How a job whose reads can't spend `variable` gives them a token of their
/// own, for the CI system it runs in, ending in a sentence.
fn own_read_token_advice(variable: &str) -> String {
    if nonblank_env("GITLAB_CI").is_some() {
        format!(
            "Give reads an `id_tokens` entry of their own, {READ_TOKEN_ENV}, with \
             `aud: {LPM_OIDC_AUDIENCE}`, as `lpm setup ci gitlab` prints. {ONE_READING_COMMAND}"
        )
    } else if nonblank_env("GITHUB_ACTIONS").is_some() {
        // Each of these comes ahead of the runtime, so leaving `variable`
        // unset alone could hand reads to the next.
        let mut ahead_of_runtime = vec![variable];
        for other in [READ_TOKEN_ENV, "LPM_OIDC_TOKEN"] {
            if other != variable && nonblank_env(other).is_some() {
                ahead_of_runtime.push(other);
            }
        }
        format!(
            "Leave {} unset in a job with `permissions: id-token: write`, so LPM asks the GitHub \
             Actions runtime for a fresh token each time.",
            ahead_of_runtime.join(" and ")
        )
    } else {
        format!(
            "Set {READ_TOKEN_ENV} to an OIDC token of its own for reads, with the audience \
             {LPM_OIDC_AUDIENCE}. {ONE_READING_COMMAND}"
        )
    }
}

/// Only one LPM command in a job can read with a fixed token, since each
/// exchanges its own.
const ONE_READING_COMMAND: &str = "Only one LPM command in a job can read with that token, \
     counting each install that checks the npm firewall, so a job with more needs LPM_TOKEN, \
     which `lpm setup ci npmrc` takes without --oidc.";

/// Why a read LPM.dev refused doesn't exchange `variable`, the job's own
/// fixed token.
fn kept_for_publish(variable: &str) -> String {
    format!(
        "this job's own OIDC token, {variable}, is the one `lpm publish` needs, so a read \
         LPM.dev refused doesn't exchange it. {}",
        own_read_token_advice(variable)
    )
}

/// Why the read token this command's npm firewall check got through
/// `variable`, the job's own fixed token, isn't renewed.
fn spent_up_front(variable: &str) -> String {
    format!(
        "this command exchanged {variable} once already, for its npm firewall check, and LPM.dev \
         takes each OIDC token once, so the read token it gave can't be renewed. {}",
        own_read_token_advice(variable)
    )
}

pub use lpm_cli_ui::oidc_warnings::read_exchange_failure_was_shown;
pub(crate) use lpm_cli_ui::oidc_warnings::{
    attach_spent_by_the_firewall_warning, take_spent_by_the_firewall_warning_for_document,
    warn_spent_by_the_firewall_if_unreported,
};
#[cfg(test)]
use lpm_cli_ui::oidc_warnings::{
    reset_spent_by_the_firewall, take_spent_by_the_firewall_warning,
    take_spent_by_the_firewall_warning_to_print,
};

/// Records that the npm firewall check spent `variable`, the job's own
/// token, unless the command already did.
fn record_spent_by_the_firewall(variable: &'static str) {
    lpm_cli_ui::oidc_warnings::record_spent_by_the_firewall(|| spent_by_the_firewall(variable));
}

/// Why a later publish in the job can't use `variable`, the job's own token,
/// which the npm firewall check exchanged.
fn spent_by_the_firewall(variable: &str) -> String {
    format!(
        "the npm firewall check exchanged {variable}, this job's own OIDC token, for a read \
         token. LPM.dev takes each OIDC token once, so a later `lpm publish` or `lpm release` in \
         this job can't use {variable}. {}",
        own_read_token_advice(variable)
    )
}

/// What a refusal of an already-exchanged `variable` adds for a read.
fn read_reuse_hint(variable: &str) -> String {
    let advice = if variable == READ_TOKEN_ENV && nonblank_env("GITHUB_ACTIONS").is_none() {
        ONE_READING_COMMAND.to_owned()
    } else {
        own_read_token_advice(variable)
    };
    format!(
        "LPM.dev takes each OIDC token once, and an earlier LPM command in this job exchanged \
         {variable}. {advice}"
    )
}

/// What a refusal of an already-exchanged token adds for a publish that sent
/// a fixed token the job set.
fn publish_reuse_hint() -> Option<String> {
    let (variable, _) = fixed_lpm_assertion()?;
    let spent_by = if nonblank_env(READ_TOKEN_ENV).is_some() {
        "an `lpm publish` or `lpm release`, dry runs included".to_owned()
    } else {
        "an `lpm publish` or `lpm release`, dry runs included, or a read such as an install's \
         npm firewall check"
            .to_owned()
    };
    let reads = if nonblank_env(READ_TOKEN_ENV).is_some() {
        String::new()
    } else {
        format!(" {}", own_read_token_advice(variable))
    };
    Some(format!(
        "LPM.dev takes each OIDC token once, and an earlier LPM command in this job exchanged \
         {variable}: {spent_by}.{reads} A job can publish once with {variable}: publish from jobs \
         of their own, or unset {variable} and set LPM_TOKEN to a publish token"
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Vercel builds (re-issued for audience https://lpm.dev)
// ─────────────────────────────────────────────────────────────────────────────

/// Vercel's endpoint that re-issues a build's OIDC token for another
/// audience. It takes only the token itself as a credential.
const VERCEL_OIDC_EXCHANGE_URL: &str = "https://oidc.vercel.com/~token";
/// Cap on a Vercel OIDC token file and on Vercel's response; a token is a
/// few kilobytes.
const VERCEL_OIDC_MAX_BYTES: usize = 64 * 1024;
const VERCEL_OIDC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Test builds only: a loopback stand-in for Vercel's exchange, which also
/// lets a loopback registry take a Vercel token.
const VERCEL_OIDC_TEST_URL_ENV: &str = "LPM_INTERNAL_TEST_VERCEL_OIDC_URL";
/// Test builds only: lets a loopback registry take `LPM_OIDC_READ_TOKEN`.
const READ_TOKEN_TEST_LOOPBACK_ENV: &str = "LPM_INTERNAL_TEST_READ_TOKEN_LOOPBACK";

fn vercel_oidc_token_file() -> Option<std::path::PathBuf> {
    std::env::var_os("VERCEL_OIDC_TOKEN_FILE")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
}

fn vercel_oidc_signal_present() -> bool {
    vercel_oidc_token_file().is_some() || nonblank_env("VERCEL_OIDC_TOKEN").is_some()
}

/// The build's Vercel OIDC token: from the file `VERCEL_OIDC_TOKEN_FILE`
/// names, for an environment that rotates the token there, before
/// `VERCEL_OIDC_TOKEN`, the order `@vercel/oidc` 4 reads them in. A named
/// file that can't be read, isn't a regular file or is empty is an error
/// rather than a reason to use the variable, as there.
fn read_vercel_oidc_token() -> Result<String, LpmError> {
    if let Some(path) = vercel_oidc_token_file() {
        let (contents, _) = lpm_common::bounded_read::read_text_regular_file_capped_with_metadata(
            &path,
            VERCEL_OIDC_MAX_BYTES as u64,
        )
        .map_err(|error| {
            LpmError::Oidc(format!("VERCEL_OIDC_TOKEN_FILE could not be read: {error}"))
        })?;
        let token = contents.trim();
        if token.is_empty() {
            return Err(LpmError::Oidc(format!(
                "VERCEL_OIDC_TOKEN_FILE ({}) is empty",
                path.display()
            )));
        }
        return Ok(token.to_owned());
    }
    nonblank_env("VERCEL_OIDC_TOKEN")
        .map(|token| token.trim().to_owned())
        .ok_or_else(|| LpmError::Oidc("VERCEL_OIDC_TOKEN is not set".into()))
}

/// Whether `url` names a loopback IP address, not a name a resolver
/// answers for.
#[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
fn is_loopback_ip(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

/// The loopback stand-in for Vercel's endpoint a test build was given, if
/// any. Nothing but a loopback IP can stand in, so a build's token goes to
/// Vercel or stays on the machine.
#[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
fn vercel_oidc_test_url() -> Result<Option<reqwest::Url>, LpmError> {
    let Some(candidate) = nonblank_env(VERCEL_OIDC_TEST_URL_ENV) else {
        return Ok(None);
    };
    let url = reqwest::Url::parse(candidate.trim()).map_err(|error| {
        LpmError::Oidc(format!("{VERCEL_OIDC_TEST_URL_ENV} is not a URL: {error}"))
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || !is_loopback_ip(&url)
    {
        return Err(LpmError::Oidc(format!(
            "{VERCEL_OIDC_TEST_URL_ENV} must be a loopback IP http(s) URL without credentials"
        )));
    }
    Ok(Some(url))
}

/// Vercel's exchange endpoint, or in a test build the loopback stand-in,
/// which is reached without a proxy (the flag).
fn vercel_oidc_exchange_url() -> Result<(reqwest::Url, bool), LpmError> {
    #[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
    if let Some(url) = vercel_oidc_test_url()? {
        return Ok((url, true));
    }
    reqwest::Url::parse(VERCEL_OIDC_EXCHANGE_URL)
        .map(|url| (url, false))
        .map_err(|error| LpmError::Internal(format!("Vercel OIDC URL is invalid: {error}")))
}

/// Whether the request to `exchange_url` may carry a Vercel build's
/// re-issued token: exactly `https://lpm.dev/api/vault/oidc`, or the
/// registry's read exchange `https://lpm.dev/api/registry/-/token/oidc?scope=read`,
/// or in a test build given a Vercel stand-in, those on a loopback IP. The
/// check is on the URL the request is sent to, not the registry it was built
/// from: a project's configuration can name the registry, and a preview of a
/// fork's pull request must not be able to send the token anywhere it could
/// be replayed from, including another route on LPM's own host.
pub(crate) fn vercel_jwt_may_go_to(exchange_url: &reqwest::Url) -> bool {
    matches!(
        (exchange_url.path(), exchange_url.query()),
        (VAULT_OIDC_EXCHANGE_PATH, None) | (REGISTRY_OIDC_EXCHANGE_PATH, Some("scope=read"))
    ) && only_lpm_dev(exchange_url, VERCEL_OIDC_TEST_URL_ENV)
}

/// Whether `exchange_url` is exactly LPM.dev's read exchange, the only place
/// `LPM_OIDC_READ_TOKEN`, minted for `https://lpm.dev`, goes.
fn read_token_may_go_to(exchange_url: &reqwest::Url) -> bool {
    (exchange_url.path(), exchange_url.query()) == (REGISTRY_OIDC_EXCHANGE_PATH, Some("scope=read"))
        && only_lpm_dev(exchange_url, READ_TOKEN_TEST_LOOPBACK_ENV)
}

/// Whether `exchange_url` is on `https://lpm.dev` itself, with no port,
/// credentials or fragment. In test builds, the internal variable
/// `test_hook` also lets a loopback server stand in for it.
fn only_lpm_dev(exchange_url: &reqwest::Url, test_hook: &str) -> bool {
    if !exchange_url.username().is_empty()
        || exchange_url.password().is_some()
        || exchange_url.fragment().is_some()
    {
        return false;
    }
    #[cfg(any(test, debug_assertions, feature = "acceptance-test-hooks"))]
    if nonblank_env(test_hook).is_some()
        && matches!(exchange_url.scheme(), "http" | "https")
        && is_loopback_ip(exchange_url)
    {
        return true;
    }
    #[cfg(not(any(test, debug_assertions, feature = "acceptance-test-hooks")))]
    let _ = test_hook;
    exchange_url.scheme() == "https"
        && exchange_url.port().is_none()
        && exchange_url.host_str() == Some("lpm.dev")
}

/// Exchanges the build's Vercel OIDC token for one with LPM's audience.
///
/// Every exchange sends a fresh `jti`, so two exchanges in the same second
/// still yield different tokens: LPM refuses a token it has exchanged once.
async fn fetch_vercel_lpm_jwt() -> Result<String, LpmError> {
    use rand::RngExt as _;

    let source = read_vercel_oidc_token()?;
    let (url, test_endpoint) = vercel_oidc_exchange_url()?;
    let jti = hex::encode(rand::rng().random::<[u8; 16]>());
    let mut builder = lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(VERCEL_OIDC_TIMEOUT)
        .user_agent(lpm_http::USER_AGENT);
    if test_endpoint {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|error| LpmError::Network(format!("Vercel OIDC client build failed: {error}")))?;
    let response = client
        .post(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&serde_json::json!({
            "token": source,
            "aud": LPM_OIDC_AUDIENCE,
            "jti": jti,
        }))
        .send()
        .await
        .map_err(|error| {
            LpmError::Network(format!(
                "Vercel OIDC exchange failed: {}",
                lpm_http::display_error(&error)
            ))
        })?;
    let status = response.status();
    let body = lpm_http::read_body_capped(response, VERCEL_OIDC_MAX_BYTES)
        .await
        .map_err(|error| match error {
            lpm_http::ResponseBodyError::Read(read) => LpmError::Network(format!(
                "Vercel OIDC exchange response body read error: {}",
                lpm_http::display_error(&read)
            )),
            too_large => LpmError::Oidc(format!("Vercel OIDC exchange response {too_large}")),
        })?;
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
    if !status.is_success() {
        // Vercel answers this endpoint with {"error": "…"}; its REST API
        // with {"error": {"message": "…"}}, which the shared reader covers
        // along with other shapes and a body that isn't JSON.
        let raw = parsed
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(|error| error.get("message"))
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || crate::outbound_http::refusal_reason(parsed.as_ref(), &body),
                std::borrow::Cow::Borrowed,
            );
        let reason = Some(crate::outbound_http::server_text(&raw, &[&source]))
            .filter(|reason| !reason.is_empty())
            .map(|reason| format!(": {reason}"))
            .unwrap_or_default();
        let message = format!("Vercel OIDC exchange failed ({status}){reason}");
        // Vercel being down or busy is a network failure a CI job may retry,
        // not a configuration to fix.
        return Err(
            if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                LpmError::Network(message)
            } else {
                LpmError::Oidc(message)
            },
        );
    }
    parsed
        .as_ref()
        .and_then(|value| value.get("token"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| LpmError::Oidc("Vercel OIDC exchange response has no token".into()))
}

/// Exchanges the CI job's OIDC token for a short-lived LPM read token, over
/// a client with `tls`'s `.npmrc` TLS settings. A Vercel build's token goes
/// through the read policy `LPM_OIDC_READ_POLICY_ID` names, over LPM's own
/// TLS settings.
pub async fn exchange_read_oidc_token(
    tls: &lpm_registry::RegistryClient,
    registry_url: &str,
) -> Result<OidcToken, LpmError> {
    exchange_read_oidc_token_from(
        tls,
        registry_url,
        ReadSources::Any,
        &SpentAssertions::default(),
    )
    .await
}

/// Whether a refused package read may exchange a token without spending a
/// job's own: with a token minted for reads, in GitHub Actions, or in a
/// Vercel build with a read policy named. Otherwise why it may not.
pub fn refused_reads() -> lpm_registry::CiRefusedReads {
    if nonblank_env(READ_TOKEN_ENV).is_some() {
        return lpm_registry::CiRefusedReads::Exchange;
    }
    if let Some((variable, _)) = fixed_lpm_assertion() {
        return lpm_registry::CiRefusedReads::Decline {
            refused: kept_for_publish(variable),
            renewal: spent_up_front(variable),
        };
    }
    if github_runtime_signal_present()
        || (vercel_oidc_signal_present() && nonblank_env(READ_POLICY_ID_ENV).is_some())
    {
        lpm_registry::CiRefusedReads::Exchange
    } else {
        let none = "this job has no OIDC token a read may exchange".to_owned();
        lpm_registry::CiRefusedReads::Decline {
            refused: none.clone(),
            renewal: none,
        }
    }
}

/// The exchange a registry client runs for a read token from its own
/// registry, over its own TLS settings: from any source when a caller asks
/// up front, and only from one a read may spend when a package read was
/// refused. A fixed token is exchanged once. The client keeps a failure's
/// reason for the error of the read that needed it, or for
/// [`report_read_exchange_failure`].
pub fn package_read_exchange() -> lpm_registry::CiReadExchange {
    let spent = std::sync::Arc::new(SpentAssertions::default());
    std::sync::Arc::new(move |client, purpose| {
        let spent = std::sync::Arc::clone(&spent);
        Box::pin(async move {
            let sources = match purpose {
                lpm_registry::CiReadPurpose::RefusedRead => ReadSources::Spendable,
                lpm_registry::CiReadPurpose::Upfront => ReadSources::Any,
            };
            let registry_url = client.base_url().to_owned();
            let mut dropped = SpendIfDropped {
                spent: &spent,
                armed: sources == ReadSources::Any,
            };
            let exchanged =
                exchange_read_oidc_token_from(&client, &registry_url, sources, &spent).await;
            dropped.armed = false;
            // Without a token minted for reads, the up-front exchange, the
            // npm firewall's, takes the job's own: the one a publish needs.
            if sources == ReadSources::Any
                && let Some(variable) = spent.took_own_token()
            {
                record_spent_by_the_firewall(variable);
            }
            let exchanged = exchanged?;
            Ok(lpm_registry::CiReadToken {
                token: exchanged.token,
                expires_at: exchanged.expires_at.map(Into::into),
            })
        })
    })
}

/// Tells the user why this CI job's OIDC token couldn't be exchanged for a
/// read token, once, at the end of a command that went on without the reads
/// that needed it, as it does for an optional dependency, or that failed
/// with an error that doesn't say so.
pub fn report_read_exchange_failure(reason: &str, json_output: bool) {
    let fix = if reason.contains("LPM_TOKEN") {
        "Fix what it names"
    } else {
        "Fix what it names, or set LPM_TOKEN"
    };
    let reason = reason.trim_end_matches('.');
    let message = format!(
        "this CI job's OIDC token couldn't be exchanged for a read token: {reason}. {fix}."
    );
    if json_output {
        tracing::warn!("{}", lpm_common::sanitize_for_terminal(&message));
    } else {
        crate::output::warn(&message);
    }
}

async fn exchange_read_oidc_token_from(
    tls: &lpm_registry::RegistryClient,
    registry_url: &str,
    sources: ReadSources,
    spent: &SpentAssertions,
) -> Result<OidcToken, LpmError> {
    validate_registry_exchange_url(registry_url)?;
    let url = registry_oidc_exchange_url(registry_url, "read");
    let destination = reqwest::Url::parse(&url)
        .map_err(|error| LpmError::Config(format!("OIDC registry URL is invalid: {error}")))?;
    let jwt = resolve_read_jwt(&destination, sources).await?;
    if jwt.fixed == Some(READ_TOKEN_ENV) && !read_token_may_go_to(&destination) {
        return Err(destination_refused(
            &destination,
            READ_TOKEN_ENV,
            "set LPM_TOKEN to a token that can read from this registry",
        ));
    }
    // A Vercel build's token, which can be exchanged for more until it
    // expires, goes over LPM's own TLS settings: a project's .npmrc, which a
    // fork's preview build controls, mustn't loosen the request that carries
    // it. The read token it gets back is sent like any other credential.
    let builder = if jwt.read_policy_id.is_some() {
        let builder = lpm_http::client_builder();
        if destination
            .host_str()
            .is_some_and(lpm_common::is_loopback_host)
        {
            builder.no_proxy()
        } else {
            builder
        }
    } else {
        tls.tls_client_builder_for(registry_url).await?
    };
    let client = build_registry_oidc_exchange_client_with_timeout(builder, REGISTRY_OIDC_TIMEOUT)?;
    // Spent once the request may leave: LPM.dev takes the token on receipt.
    if let Some(variable) = jwt.fixed {
        spent.spend(variable)?;
    }
    let exchanged = send_classified_registry_oidc_exchange(
        &client,
        &url,
        ExchangeRequest {
            package_name: None,
            publication_wait_timeout: None,
            read_policy_id: jwt.read_policy_id.as_deref(),
            reuse_hint: jwt.fixed.map(read_reuse_hint),
        },
        &jwt.token,
    )
    .await;
    if let Some(variable) = jwt.fixed
        && exchanged
            .as_ref()
            .map_or_else(|failure| !failure.unspent, |_| true)
    {
        spent.taken(variable);
    }
    exchanged.map_err(|failure| failure.error)
}

pub async fn exchange_publish_oidc_token(
    tls: &lpm_registry::RegistryClient,
    registry_url: &str,
    package_name: &str,
    publication_wait_timeout: Option<std::time::Duration>,
) -> Result<OidcToken, LpmError> {
    exchange_oidc_token_request(
        tls,
        registry_url,
        Some(package_name),
        "publish",
        publication_wait_timeout,
    )
    .await
}

pub(crate) fn build_registry_oidc_exchange_client(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::Client, LpmError> {
    build_registry_oidc_exchange_client_with_timeout(builder, REGISTRY_OIDC_TIMEOUT)
}

pub(crate) async fn exchange_publish_oidc_token_with_client_and_jwt(
    client: &reqwest::Client,
    registry_url: &str,
    package_name: &str,
    provider_jwt: &str,
    publication_wait_timeout: Option<std::time::Duration>,
) -> Result<OidcToken, LpmError> {
    validate_registry_exchange_url(registry_url)?;
    send_registry_oidc_exchange(
        client,
        &registry_oidc_exchange_url(registry_url, "publish"),
        ExchangeRequest {
            package_name: Some(package_name),
            publication_wait_timeout,
            read_policy_id: None,
            reuse_hint: publish_reuse_hint(),
        },
        provider_jwt,
    )
    .await
}

async fn exchange_oidc_token_request(
    tls: &lpm_registry::RegistryClient,
    registry_url: &str,
    package_name: Option<&str>,
    scope: &str,
    publication_wait_timeout: Option<std::time::Duration>,
) -> Result<OidcToken, LpmError> {
    exchange_oidc_token_request_with_timeout(
        tls,
        registry_url,
        package_name,
        scope,
        publication_wait_timeout,
        REGISTRY_OIDC_TIMEOUT,
    )
    .await
}

async fn exchange_oidc_token_request_with_timeout(
    tls: &lpm_registry::RegistryClient,
    registry_url: &str,
    package_name: Option<&str>,
    scope: &str,
    publication_wait_timeout: Option<std::time::Duration>,
    request_timeout: std::time::Duration,
) -> Result<OidcToken, LpmError> {
    let client = build_registry_oidc_exchange_client_with_timeout(
        tls.tls_client_builder_for(registry_url).await?,
        request_timeout,
    )?;
    exchange_oidc_token_request_with_client(
        &client,
        registry_url,
        package_name,
        scope,
        publication_wait_timeout,
    )
    .await
}

fn build_registry_oidc_exchange_client_with_timeout(
    builder: reqwest::ClientBuilder,
    request_timeout: std::time::Duration,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(request_timeout)
        .build()
        .map_err(|error| LpmError::Network(format!("OIDC client build failed: {error}")))
}

async fn exchange_oidc_token_request_with_client(
    client: &reqwest::Client,
    registry_url: &str,
    package_name: Option<&str>,
    scope: &str,
    publication_wait_timeout: Option<std::time::Duration>,
) -> Result<OidcToken, LpmError> {
    validate_registry_exchange_url(registry_url)?;
    let jwt = resolve_registry_exchange_jwt().await?;

    send_registry_oidc_exchange(
        client,
        &registry_oidc_exchange_url(registry_url, scope),
        ExchangeRequest {
            package_name,
            publication_wait_timeout,
            read_policy_id: None,
            reuse_hint: (scope == "publish").then(publish_reuse_hint).flatten(),
        },
        &jwt,
    )
    .await
}

fn registry_oidc_exchange_url(registry_url: &str, scope: &str) -> String {
    format!("{registry_url}{REGISTRY_OIDC_EXCHANGE_PATH}?scope={scope}")
}

/// What an exchange asks for besides the provider token.
struct ExchangeRequest<'a> {
    package_name: Option<&'a str>,
    publication_wait_timeout: Option<std::time::Duration>,
    read_policy_id: Option<&'a str>,
    /// What to add when LPM.dev refuses the token as already exchanged.
    reuse_hint: Option<String>,
}

/// How long to wait before sending a rate-limited exchange again: what its
/// `Retry-After` asks, when that is at most
/// [`RATE_LIMITED_EXCHANGE_LONGEST_WAIT`].
fn rate_limited_exchange_wait(headers: &reqwest::header::HeaderMap) -> Option<std::time::Duration> {
    crate::outbound_http::retry_after_secs(headers)
        .map(std::time::Duration::from_secs)
        .filter(|wait| *wait <= RATE_LIMITED_EXCHANGE_LONGEST_WAIT)
}

async fn send_registry_oidc_exchange(
    client: &reqwest::Client,
    url: &str,
    request: ExchangeRequest<'_>,
    provider_jwt: &str,
) -> Result<OidcToken, LpmError> {
    send_classified_registry_oidc_exchange(client, url, request, provider_jwt)
        .await
        .map_err(|failure| failure.error)
}

/// Why an exchange failed, and whether LPM.dev left the token unspent: it
/// refused the exchange, which it answers before it records the token, or
/// the request never reached it.
struct ExchangeFailure {
    error: LpmError,
    unspent: bool,
}

impl From<LpmError> for ExchangeFailure {
    fn from(error: LpmError) -> Self {
        Self {
            error,
            unspent: false,
        }
    }
}

async fn send_classified_registry_oidc_exchange(
    client: &reqwest::Client,
    url: &str,
    request: ExchangeRequest<'_>,
    provider_jwt: &str,
) -> Result<OidcToken, ExchangeFailure> {
    let mut body = serde_json::json!({ "token": provider_jwt });
    if let Some(pkg) = request.package_name {
        body["package"] = serde_json::json!(pkg);
    }
    if let Some(timeout) = request.publication_wait_timeout {
        body["publicationWaitTimeoutSeconds"] = serde_json::json!(timeout.as_secs());
    }
    if let Some(policy_id) = request.read_policy_id {
        body["policyId"] = serde_json::json!(policy_id);
    }

    let mut waits = 0;
    let response = loop {
        let response =
            client
                .post(url)
                .json(&body)
                .send()
                .await
                .map_err(|error| ExchangeFailure {
                    unspent: error.is_connect(),
                    error: LpmError::Network(format!(
                        "OIDC exchange failed: {}",
                        lpm_http::display_error(&error)
                    )),
                })?;
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
            && waits < RATE_LIMITED_EXCHANGE_WAITS
            && let Some(wait) = rate_limited_exchange_wait(response.headers())
        {
            waits += 1;
            tracing::warn!(
                "the registry rate-limited an OIDC exchange; sending it again in {} s",
                wait.as_secs()
            );
            drop(response);
            tokio::time::sleep(wait).await;
            continue;
        }
        break response;
    };

    let status = response.status();
    // LPM.dev answers a refusal (4xx) before it records the token. A server
    // error can come from a gateway after it did, so it counts as spent.
    let unspent = status.is_client_error();
    let body = lpm_http::read_body_capped(response, REGISTRY_OIDC_RESPONSE_MAX_BYTES)
        .await
        .map_err(|error| ExchangeFailure {
            error: crate::outbound_http::body_error("OIDC exchange response ", &error),
            unspent,
        })?;
    if !status.is_success() {
        return Err(ExchangeFailure {
            error: LpmError::Registry(exchange_refusal(
                status,
                &body,
                provider_jwt,
                request.reuse_hint.as_deref(),
            )),
            unspent,
        });
    }

    let result: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| LpmError::Registry(format!("OIDC response parse error: {e}")))?;

    let token = result
        .get("token")
        .and_then(|v| v.as_str())
        .filter(|token| !token.is_empty())
        .ok_or_else(|| LpmError::Registry("OIDC response missing token".into()))?
        .to_string();

    let expires_at = parse_optional_oidc_timestamp(&result, "expiresAt")?;
    let publication_status_token = result
        .get("publicationStatusToken")
        .and_then(serde_json::Value::as_str);
    let publication_status_expires_at =
        parse_optional_oidc_timestamp(&result, "publicationStatusExpiresAt")?;
    let publication_status = match (publication_status_token, publication_status_expires_at) {
        (Some(token), Some(expires_at)) => Some(OidcPublicationStatusToken {
            token: token.to_string(),
            expires_at,
        }),
        (None, None) => None,
        _ => {
            return Err(LpmError::Registry(
                "OIDC response must include both publicationStatusToken and publicationStatusExpiresAt"
                    .into(),
            )
            .into());
        }
    };

    Ok(OidcToken {
        token,
        expires_at,
        publication_status,
    })
}

/// The registry's refusal of an exchange: its status, its stable `code`, and
/// its message, which names what to fix, such as a read policy that is
/// turned off, then `reuse_hint` if LPM.dev refused the token as already
/// exchanged. Text that repeats the provider token is cut.
fn exchange_refusal(
    status: reqwest::StatusCode,
    body: &[u8],
    provider_jwt: &str,
    reuse_hint: Option<&str>,
) -> String {
    let answer: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let code = answer
        .as_ref()
        .and_then(|answer| answer["code"].as_str())
        .filter(|code| {
            (1..=64).contains(&code.len())
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
    let reason = crate::outbound_http::server_text(
        &crate::outbound_http::refusal_reason(answer.as_ref(), body),
        &[provider_jwt],
    );
    let mut message = format!("OIDC exchange failed with HTTP {status}");
    if let Some(code) = code {
        message.push_str(&format!(" ({code})"));
    }
    if !reason.is_empty() {
        message.push_str(": ");
        message.push_str(&reason);
    }
    if code == Some(ASSERTION_REUSED_CODE)
        && let Some(hint) = reuse_hint
    {
        if !message.ends_with(['.', '!', '?']) {
            message.push('.');
        }
        message.push(' ');
        message.push_str(hint);
    }
    message
}

pub(crate) fn validate_registry_exchange_url(registry_url: &str) -> Result<(), LpmError> {
    let parsed = reqwest::Url::parse(registry_url)
        .map_err(|error| LpmError::Config(format!("OIDC registry URL is invalid: {error}")))?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().unwrap_or("");
    if scheme == "https"
        || (scheme == "http" && parsed.host_str().is_some_and(url_host_is_loopback))
    {
        return Ok(());
    }
    Err(LpmError::Config(format!(
        "OIDC registry URL refused: only https:// or loopback http:// is accepted, got scheme={scheme} host={host}",
    )))
}

fn parse_optional_oidc_timestamp(
    response: &serde_json::Value,
    key: &str,
) -> Result<Option<lpm_common::Timestamp>, LpmError> {
    let Some(value) = response.get(key) else {
        return Ok(None);
    };
    let Some(value) = value.as_str() else {
        return Err(LpmError::Registry(format!(
            "OIDC response field {key} must be an RFC 3339 timestamp"
        )));
    };
    lpm_common::Timestamp::parse_rfc3339(value)
        .map(Some)
        .map_err(|error| {
            LpmError::Registry(format!(
                "OIDC response field {key} is not a valid RFC 3339 timestamp: {error}"
            ))
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Provenance (audience: sigstore)
// ─────────────────────────────────────────────────────────────────────────────

/// Resolve the provider tag and a Sigstore-audience JWT for `lpm publish --provenance`.
///
/// GitHub Actions: fetches a fresh runtime JWT with audience `sigstore`.
/// GitLab CI: accepts `SIGSTORE_ID_TOKEN` (canonical, minted via `id_tokens`
/// with `aud: sigstore`) or `LPM_GITLAB_OIDC_TOKEN` (legacy alias).
///
/// `LPM_OIDC_TOKEN` is intentionally NOT honored here: its audience is
/// `https://lpm.dev`, which Fulcio rejects.
pub async fn resolve_provenance_jwt() -> Result<(CiEnvironment, String), LpmError> {
    if github_runtime_signal_present() {
        let jwt = fetch_github_runtime_jwt("sigstore").await?;
        return Ok((CiEnvironment::GitHubActions, jwt));
    }
    if let Some(jwt) = nonblank_env("SIGSTORE_ID_TOKEN") {
        return Ok((CiEnvironment::GitLabCI, jwt));
    }
    if let Some(jwt) = nonblank_env("LPM_GITLAB_OIDC_TOKEN") {
        return Ok((CiEnvironment::GitLabCI, jwt));
    }
    let base = "--provenance requires a CI environment with a Sigstore-audience OIDC token. \
                GitHub Actions: enable `permissions: id-token: write`. \
                GitLab CI: mint SIGSTORE_ID_TOKEN via `id_tokens` with `aud: sigstore`.";
    Err(LpmError::Oidc(match github_partial_runtime_hint() {
        Some(hint) => format!("{base} {hint}"),
        None => base.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;
    use std::ffi::OsString;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Env vars we touch across these tests. Cleared at the start of each scope
    /// so leftover state from the surrounding shell can't leak in.
    const ALL_VARS: &[&str] = &[
        "LPM_OIDC_TOKEN",
        "LPM_GITLAB_OIDC_TOKEN",
        "NPM_ID_TOKEN",
        "SIGSTORE_ID_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITLAB_CI",
        "CI_JOB_JWT_V2",
        "VERCEL_OIDC_TOKEN",
        "VERCEL_OIDC_TOKEN_FILE",
        VERCEL_OIDC_TEST_URL_ENV,
        READ_POLICY_ID_ENV,
        READ_TOKEN_ENV,
        READ_TOKEN_TEST_LOOPBACK_ENV,
        "GITHUB_ACTIONS",
    ];

    fn refused_reads_exchange() -> bool {
        refused_reads() == lpm_registry::CiRefusedReads::Exchange
    }

    fn scoped(set: &[(&'static str, &str)]) -> ScopedEnv {
        let pairs: Vec<(&'static str, Option<OsString>)> = ALL_VARS
            .iter()
            .map(|k| (*k, None))
            .chain(set.iter().map(|(k, v)| (*k, Some(OsString::from(*v)))))
            .collect();
        ScopedEnv::update(pairs)
    }

    #[test]
    fn publication_wait_prefers_a_sufficient_status_credential() {
        let oidc_token = OidcToken {
            token: "publish-token".into(),
            expires_at: Some(
                lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(15),
            ),
            publication_status: Some(OidcPublicationStatusToken {
                token: "status-token".into(),
                expires_at: lpm_common::Timestamp::now()
                    + lpm_common::timestamp::Duration::minutes(65),
            }),
        };

        assert_eq!(
            oidc_token
                .publication_status_token_for_wait(std::time::Duration::from_secs(3600))
                .unwrap(),
            Some("status-token")
        );
    }

    #[test]
    fn publication_wait_rejects_a_status_credential_that_expires_too_soon() {
        let oidc_token = OidcToken {
            token: "publish-token".into(),
            expires_at: Some(
                lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(15),
            ),
            publication_status: Some(OidcPublicationStatusToken {
                token: "status-token".into(),
                expires_at: lpm_common::Timestamp::now()
                    + lpm_common::timestamp::Duration::seconds(30),
            }),
        };

        let error = oidc_token
            .publication_status_token_for_wait(std::time::Duration::from_secs(60))
            .unwrap_err();

        assert!(format!("{error}").contains("publication-status credential expires"));
    }

    #[test]
    fn publication_wait_rechecks_credential_coverage_after_publish_work() {
        let exchange_time = lpm_common::Timestamp::parse_rfc3339("2026-08-11T12:00:00Z").unwrap();
        let oidc_token = OidcToken {
            token: "publish-token".into(),
            expires_at: Some(exchange_time + lpm_common::timestamp::Duration::minutes(15)),
            publication_status: Some(OidcPublicationStatusToken {
                token: "status-token".into(),
                expires_at: exchange_time + lpm_common::timestamp::Duration::seconds(75),
            }),
        };
        let timeout = std::time::Duration::from_secs(60);

        assert!(
            oidc_token
                .publication_status_token_for_wait_at(timeout, exchange_time)
                .is_ok()
        );
        assert!(
            oidc_token
                .publication_status_token_for_wait_at(
                    timeout,
                    exchange_time + lpm_common::timestamp::Duration::seconds(11),
                )
                .is_err()
        );
    }

    #[test]
    fn publication_wait_uses_a_legacy_publish_credential_only_when_it_is_sufficient() {
        let oidc_token = OidcToken {
            token: "publish-token".into(),
            expires_at: Some(
                lpm_common::Timestamp::now() + lpm_common::timestamp::Duration::minutes(15),
            ),
            publication_status: None,
        };

        assert_eq!(
            oidc_token
                .publication_status_token_for_wait(std::time::Duration::from_secs(60))
                .unwrap(),
            None
        );
        assert!(
            oidc_token
                .publication_status_token_for_wait(std::time::Duration::from_secs(900))
                .is_err()
        );
    }

    #[test]
    fn malformed_oidc_expiration_is_rejected() {
        let response = serde_json::json!({ "expiresAt": "not-a-timestamp" });

        let error = parse_optional_oidc_timestamp(&response, "expiresAt").unwrap_err();

        assert!(format!("{error}").contains("not a valid RFC 3339 timestamp"));
    }

    // ─── registry_exchange_jwt_available ─────────────────────────────────

    #[test]
    fn registry_signal_lpm_oidc_token() {
        let _e = scoped(&[("LPM_OIDC_TOKEN", "jwt")]);
        assert!(registry_exchange_jwt_available());
    }

    #[test]
    fn registry_signal_github_runtime() {
        let _e = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", "https://example.com"),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "tok"),
        ]);
        assert!(registry_exchange_jwt_available());
    }

    #[test]
    fn registry_signal_legacy_gitlab() {
        let _e = scoped(&[("LPM_GITLAB_OIDC_TOKEN", "jwt")]);
        assert!(registry_exchange_jwt_available());
    }

    #[test]
    fn registry_signal_none() {
        let _e = scoped(&[]);
        assert!(!registry_exchange_jwt_available());
    }

    #[test]
    fn registry_signal_does_not_count_ci_job_jwt_v2() {
        // CI_JOB_JWT_V2 has the wrong audience for the LPM origin verifier;
        // it must not silently pass the gate.
        let _e = scoped(&[("CI_JOB_JWT_V2", "some-token"), ("GITLAB_CI", "true")]);
        assert!(!registry_exchange_jwt_available());
    }

    // ─── resolve_registry_exchange_jwt ───────────────────────────────────

    #[tokio::test]
    async fn resolve_registry_bypass_returns_lpm_oidc_token_verbatim() {
        let _e = scoped(&[("LPM_OIDC_TOKEN", "supplied-jwt")]);
        let jwt = resolve_registry_exchange_jwt().await.unwrap();
        assert_eq!(jwt, "supplied-jwt");
    }

    #[tokio::test]
    async fn resolve_registry_bypass_wins_over_github_runtime() {
        // If both are set, the explicit bypass wins — self-hosted runners that
        // mirror GH env vars but supply their own JWT must be able to opt out
        // of the runtime fetch.
        let _e = scoped(&[
            ("LPM_OIDC_TOKEN", "supplied-jwt"),
            // Bogus URL — would fail if we actually tried to fetch.
            ("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:1/"),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "tok"),
        ]);
        let jwt = resolve_registry_exchange_jwt().await.unwrap();
        assert_eq!(jwt, "supplied-jwt");
    }

    #[tokio::test]
    async fn resolve_registry_legacy_gitlab_alias() {
        let _e = scoped(&[("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt")]);
        let jwt = resolve_registry_exchange_jwt().await.unwrap();
        assert_eq!(jwt, "legacy-jwt");
    }

    #[tokio::test]
    async fn resolve_registry_no_signals_errors_with_named_vars() {
        let _e = scoped(&[]);
        let err = resolve_registry_exchange_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("LPM_OIDC_TOKEN"),
            "error must name LPM_OIDC_TOKEN: {msg}"
        );
        assert!(
            msg.contains("GitHub Actions"),
            "error must name GitHub Actions: {msg}"
        );
        assert!(
            msg.contains("aud: https://lpm.dev"),
            "error must document the GitLab audience: {msg}"
        );
    }

    #[tokio::test]
    async fn registry_oidc_exchange_rejects_plain_http_non_loopback_before_network() {
        let _environment = scoped(&[("LPM_OIDC_TOKEN", "registry-jwt-must-not-be-sent")]);

        let error = exchange_oidc_token_request_with_timeout(
            &lpm_registry::RegistryClient::new(),
            "http://192.0.2.1:4873",
            Some("@lpm.dev/acme.package"),
            "publish",
            None,
            std::time::Duration::from_millis(10),
        )
        .await
        .expect_err("cleartext non-loopback exchange must be rejected")
        .to_string();

        assert!(
            error.contains("refused") && error.contains("http"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn registry_oidc_exchange_does_not_forward_jwt_across_origins() {
        let jwt = "registry-jwt-must-stay-at-source";
        let _environment = scoped(&[("LPM_OIDC_TOKEN", jwt)]);
        let source = MockServer::start().await;
        let sink = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/stolen"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "attacker-selected-token"
            })))
            .expect(0)
            .mount(&sink)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/stolen", sink.uri())),
            )
            .expect(1)
            .mount(&source)
            .await;

        let result = exchange_publish_oidc_token(
            &lpm_registry::RegistryClient::new(),
            &source.uri(),
            "@lpm.dev/acme.package",
            None,
        )
        .await;

        assert!(result.is_err(), "OIDC exchange followed a redirect");
        sink.verify().await;
    }

    #[tokio::test]
    async fn registry_oidc_exchange_rejects_oversized_success_responses() {
        let _environment = scoped(&[("LPM_OIDC_TOKEN", "registry-jwt")]);
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 65 * 1024]))
            .mount(&server)
            .await;

        let error = exchange_publish_oidc_token(
            &lpm_registry::RegistryClient::new(),
            &server.uri(),
            "@lpm.dev/acme.package",
            None,
        )
        .await
        .expect_err("oversized OIDC response must fail")
        .to_string();

        assert!(error.contains("exceeds"), "wrong size error: {error}");
    }

    #[tokio::test]
    async fn registry_oidc_exchange_error_does_not_echo_the_submitted_jwt() {
        let jwt = "registry-jwt-must-not-appear-in-errors";
        let _environment = scoped(&[("LPM_OIDC_TOKEN", jwt)]);
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string(format!("invalid token: {jwt}")),
            )
            .mount(&server)
            .await;

        let error = exchange_publish_oidc_token(
            &lpm_registry::RegistryClient::new(),
            &server.uri(),
            "@lpm.dev/acme.package",
            None,
        )
        .await
        .expect_err("rejected OIDC exchange must fail")
        .to_string();

        assert!(!error.contains(jwt), "OIDC error exposed the JWT: {error}");
    }

    #[tokio::test]
    async fn registry_oidc_exchange_bounds_the_complete_request_time() {
        let _environment = scoped(&[("LPM_OIDC_TOKEN", "registry-jwt")]);
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_secs(2))
                    .set_body_json(serde_json::json!({"token": "too-late"})),
            )
            .mount(&server)
            .await;

        let started = std::time::Instant::now();
        let result = exchange_oidc_token_request_with_timeout(
            &lpm_registry::RegistryClient::new(),
            &server.uri(),
            Some("@lpm.dev/acme.package"),
            "publish",
            None,
            std::time::Duration::from_millis(50),
        )
        .await;

        assert!(result.is_err());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "OIDC request ignored its timeout",
        );
    }

    // ─── npm Trusted Publishing ─────────────────────────────────────────

    #[test]
    fn npm_trusted_publish_signal_uses_npm_id_token() {
        let _e = scoped(&[("NPM_ID_TOKEN", "npm-jwt")]);
        assert!(npm_trusted_publish_jwt_available());
    }

    #[test]
    fn npm_trusted_publish_signal_ignores_lpm_oidc_tokens() {
        let _e = scoped(&[
            ("LPM_OIDC_TOKEN", "lpm-jwt"),
            ("LPM_GITLAB_OIDC_TOKEN", "legacy-lpm-jwt"),
            ("SIGSTORE_ID_TOKEN", "sigstore-jwt"),
        ]);
        assert!(!npm_trusted_publish_jwt_available());
    }

    #[tokio::test]
    async fn resolve_npm_trusted_publish_env_token_wins_over_github_runtime() {
        let _e = scoped(&[
            ("NPM_ID_TOKEN", "npm-id-token"),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:1/oidc"),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "github-runtime-token"),
        ]);
        let jwt = resolve_npm_trusted_publish_jwt().await.unwrap();
        assert_eq!(jwt.token, "npm-id-token");
        assert_eq!(jwt.source, NpmTrustedPublishJwtSource::EnvNpmIdToken);
    }

    #[tokio::test]
    async fn resolve_npm_trusted_publish_no_signals_errors_with_audience() {
        let _e = scoped(&[]);
        let err = resolve_npm_trusted_publish_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("NPM_ID_TOKEN"),
            "error must name NPM_ID_TOKEN: {msg}"
        );
        assert!(
            msg.contains("npm:registry.npmjs.org"),
            "error must document npm audience: {msg}"
        );
    }

    // ─── resolve_provenance_jwt ──────────────────────────────────────────

    #[tokio::test]
    async fn resolve_provenance_lpm_oidc_token_does_not_trigger() {
        // LPM_OIDC_TOKEN must NOT drive provenance — wrong audience for Fulcio.
        let _e = scoped(&[("LPM_OIDC_TOKEN", "registry-jwt")]);
        let err = resolve_provenance_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("--provenance"),
            "error must mention --provenance: {msg}"
        );
        assert!(
            msg.contains("SIGSTORE_ID_TOKEN"),
            "error must name SIGSTORE_ID_TOKEN: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_provenance_gitlab_sigstore_id_token() {
        let _e = scoped(&[("SIGSTORE_ID_TOKEN", "sigstore-jwt")]);
        let (ci, jwt) = resolve_provenance_jwt().await.unwrap();
        assert_eq!(ci, CiEnvironment::GitLabCI);
        assert_eq!(jwt, "sigstore-jwt");
    }

    #[tokio::test]
    async fn resolve_provenance_gitlab_legacy_alias() {
        let _e = scoped(&[("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt")]);
        let (ci, jwt) = resolve_provenance_jwt().await.unwrap();
        assert_eq!(ci, CiEnvironment::GitLabCI);
        assert_eq!(jwt, "legacy-jwt");
    }

    #[tokio::test]
    async fn resolve_provenance_sigstore_token_wins_over_legacy() {
        let _e = scoped(&[
            ("SIGSTORE_ID_TOKEN", "sigstore-jwt"),
            ("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt"),
        ]);
        let (_, jwt) = resolve_provenance_jwt().await.unwrap();
        assert_eq!(jwt, "sigstore-jwt");
    }

    #[tokio::test]
    async fn resolve_provenance_no_signals_errors() {
        let _e = scoped(&[]);
        let err = resolve_provenance_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("--provenance"));
        assert!(msg.contains("SIGSTORE_ID_TOKEN"));
        assert!(msg.contains("GitHub Actions"));
        assert!(msg.contains("aud: sigstore"));
    }

    // ─── partial-signal diagnostics ──────────────────────────────────────

    #[tokio::test]
    async fn resolve_registry_partial_url_only_includes_named_var_hint() {
        let _e = scoped(&[("ACTIONS_ID_TOKEN_REQUEST_URL", "https://example/oidc")]);
        let err = resolve_registry_exchange_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("ACTIONS_ID_TOKEN_REQUEST_TOKEN is missing"),
            "partial-signal hint must name the missing token var: {msg}"
        );
        assert!(
            msg.contains("permissions: id-token: write"),
            "hint must point at the workflow fix: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_registry_partial_token_only_includes_named_var_hint() {
        let _e = scoped(&[("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "tok")]);
        let err = resolve_registry_exchange_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("ACTIONS_ID_TOKEN_REQUEST_URL is missing"),
            "partial-signal hint must name the missing URL var: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_provenance_partial_token_only_includes_named_var_hint() {
        let _e = scoped(&[("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "tok")]);
        let err = resolve_provenance_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("--provenance"),
            "provenance error must lead with the flag: {msg}"
        );
        assert!(
            msg.contains("ACTIONS_ID_TOKEN_REQUEST_URL is missing"),
            "partial-signal hint must surface on provenance too: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_registry_no_partial_signal_no_hint() {
        // With zero GH vars, the partial hint must NOT appear.
        let _e = scoped(&[]);
        let err = resolve_registry_exchange_jwt().await.unwrap_err();
        let msg = format!("{err}");
        assert!(
            !msg.contains("Detected ACTIONS_ID_TOKEN_REQUEST"),
            "no partial signal should mean no partial hint: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_provenance_ignores_ci_job_jwt_v2() {
        let _e = scoped(&[
            ("CI_JOB_JWT_V2", "wrong-audience-jwt"),
            ("GITLAB_CI", "true"),
        ]);
        let err = resolve_provenance_jwt().await.unwrap_err();
        assert!(format!("{err}").contains("--provenance"));
    }

    // ─── M35: ACTIONS_ID_TOKEN_REQUEST_URL host/scheme gating ────────────

    #[test]
    fn github_runtime_url_accepts_canonical_https_host() {
        assert!(validate_github_runtime_url(
            "https://abc123.actions.githubusercontent.com/_apis/distributedtask/hubs/Actions/oidc/abc?api-version=2.0"
        ).is_ok());
        assert!(
            validate_github_runtime_url(
                "https://actions.githubusercontent.com/path?api-version=2.0"
            )
            .is_ok()
        );
    }

    #[test]
    fn github_runtime_url_accepts_https_non_canonical_for_ghes() {
        // GitHub Enterprise Server installations rewrite the URL host
        // to their appliance; we accept any HTTPS host with a warn.
        assert!(validate_github_runtime_url("https://ghes.corp.example/_apis/oidc/abc").is_ok());
    }

    #[test]
    fn github_runtime_url_rejects_plain_http_non_loopback() {
        let err = validate_github_runtime_url("http://attacker.example/_apis/oidc/abc")
            .expect_err("plain http non-loopback must refuse");
        let msg = format!("{err}");
        assert!(
            msg.contains("refused") && msg.contains("scheme=http"),
            "error must label the failure: {msg}"
        );
    }

    #[test]
    fn github_runtime_url_accepts_http_for_loopback() {
        // Workflow tests target a local mock — must still work.
        assert!(validate_github_runtime_url("http://127.0.0.1:8080/oidc").is_ok());
        assert!(validate_github_runtime_url("http://localhost:9090/oidc").is_ok());
        assert!(validate_github_runtime_url("http://[::1]:8080/oidc").is_ok());
    }

    #[test]
    fn github_runtime_url_rejects_other_schemes() {
        assert!(validate_github_runtime_url("ftp://example.com/oidc").is_err());
        assert!(validate_github_runtime_url("file:///etc/passwd").is_err());
        assert!(validate_github_runtime_url("javascript:alert(1)").is_err());
        assert!(validate_github_runtime_url("not a url").is_err());
    }

    #[tokio::test]
    async fn github_runtime_fetch_failure_leaves_the_runtime_url_query_out() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let runtime_url = format!("http://127.0.0.1:{port}/oidc?sig=runtime-query-secret");
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", runtime_url.as_str()),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-bearer"),
        ]);

        let error = fetch_github_runtime_jwt("sigstore").await.unwrap_err();

        let message = error.to_string();
        assert!(
            !message.contains("runtime-query-secret"),
            "runtime URL query leaked: {message}"
        );
        assert!(matches!(error, LpmError::Network(_)), "{error:?}");
    }

    #[tokio::test]
    async fn github_runtime_refusal_is_an_oidc_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/oidc"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let runtime_url = format!("{}/oidc", server.uri());
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", runtime_url.as_str()),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-bearer"),
        ]);

        let error = fetch_github_runtime_jwt("sigstore").await.unwrap_err();

        assert_eq!(error.error_code(), "oidc", "{error}");
        assert!(
            error.to_string().contains("GitHub OIDC fetch failed"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn missing_ci_identity_is_an_oidc_error() {
        let _env = scoped(&[]);

        for error in [
            resolve_provenance_jwt().await.unwrap_err(),
            resolve_registry_exchange_jwt().await.unwrap_err(),
            resolve_npm_trusted_publish_jwt().await.unwrap_err(),
        ] {
            assert_eq!(error.error_code(), "oidc", "{error}");
        }
    }

    #[tokio::test]
    async fn blank_oidc_tokens_do_not_mask_valid_sources() {
        for blank in ["", " \t "] {
            let _env = scoped(&[
                ("LPM_OIDC_TOKEN", blank),
                ("SIGSTORE_ID_TOKEN", blank),
                ("ACTIONS_ID_TOKEN_REQUEST_URL", blank),
                ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", blank),
                ("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt"),
            ]);
            assert!(registry_exchange_jwt_available());
            assert!(!npm_trusted_publish_jwt_available());
            assert_eq!(resolve_registry_exchange_jwt().await.unwrap(), "legacy-jwt");
            assert_eq!(resolve_provenance_jwt().await.unwrap().1, "legacy-jwt");
        }
    }

    #[test]
    fn blank_oidc_environment_does_not_report_available_credentials() {
        let _env = scoped(&[
            ("LPM_OIDC_TOKEN", " "),
            ("LPM_GITLAB_OIDC_TOKEN", ""),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", ""),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", " "),
        ]);
        assert!(!registry_exchange_jwt_available());
        assert!(!npm_trusted_publish_jwt_available());
    }

    // ─── Vercel builds ───────────────────────────────────────────────────

    async fn vercel_exchange_server(response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/~token"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    fn vercel_reissued(token: &str) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "token": token, "expiry": 1_900_000_000 }))
    }

    async fn sent_bodies(server: &MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect()
    }

    /// The vault exchange a registry at `base` answers, as env pull builds it.
    fn exchange_at(base: &str) -> reqwest::Url {
        reqwest::Url::parse(&format!("{base}{VAULT_OIDC_EXCHANGE_PATH}")).unwrap()
    }

    /// Where a test build's vault exchange may send a Vercel token.
    const LOOPBACK_REGISTRY: &str = "http://127.0.0.1:4873";

    async fn vault_jwt() -> Result<String, LpmError> {
        resolve_vault_exchange_jwt(&exchange_at(LOOPBACK_REGISTRY)).await
    }

    #[tokio::test]
    async fn the_vault_exchange_takes_a_vercel_build_token_reissued_for_lpm() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        assert_eq!(vault_jwt().await.unwrap(), "lpm-audience-jwt");
        let requests = server.received_requests().await.unwrap();
        let [request] = requests.as_slice() else {
            panic!("expected one request, got {}", requests.len());
        };
        assert_eq!(
            request.headers.get("user-agent").unwrap(),
            lpm_http::USER_AGENT
        );
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["token"], "vercel-build-jwt");
        assert_eq!(body["aud"], "https://lpm.dev");
        let jti = body["jti"].as_str().unwrap();
        assert_eq!(jti.len(), 32);
        assert!(jti.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    const READ_POLICY: &str = "0b9f6c1e-3d2a-4c8b-9e7f-5a6b7c8d9e0f";

    #[tokio::test]
    async fn publishing_never_uses_a_vercel_build_token_even_with_a_read_policy() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            (READ_POLICY_ID_ENV, READ_POLICY),
        ]);

        assert!(!registry_exchange_jwt_available());
        assert!(resolve_registry_exchange_jwt().await.is_err());
        let client = build_registry_oidc_exchange_client(lpm_http::client_builder()).unwrap();
        let error = exchange_oidc_token_request_with_client(
            &client,
            "http://127.0.0.1:1",
            Some("@lpm.dev/acme.web"),
            "publish",
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{error}").contains("no OIDC signal"), "{error}");
        assert!(sent_bodies(&server).await.is_empty());
    }

    async fn registry_exchange_answering(response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .and(query_param("scope", "read"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    async fn read_exchange(registry: &str) -> Result<OidcToken, LpmError> {
        exchange_read_oidc_token(&lpm_registry::RegistryClient::new(), registry).await
    }

    #[tokio::test]
    async fn a_vercel_build_reads_packages_through_the_read_policy_it_names() {
        let vercel = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", vercel.uri());
        let registry = registry_exchange_answering(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({
                "token": "lpm-read-token",
                "scope": "read",
                "expiresAt": "2030-01-01T00:00:00Z",
            }),
        ))
        .await;
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            (READ_POLICY_ID_ENV, &READ_POLICY.to_uppercase()),
        ]);

        assert!(registry_read_exchange_available());
        let token = read_exchange(&registry.uri()).await.unwrap();

        assert_eq!(token.token, "lpm-read-token");
        let [body] = sent_bodies(&registry).await.try_into().unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "token": "lpm-audience-jwt", "policyId": READ_POLICY })
        );
    }

    #[tokio::test]
    async fn a_vercel_build_without_a_read_policy_is_told_to_name_one_and_asks_nobody() {
        let vercel = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", vercel.uri());
        let registry = registry_exchange_answering(ResponseTemplate::new(500)).await;
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        assert!(!registry_read_exchange_available());
        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains(READ_POLICY_ID_ENV), "{error}");
        assert!(sent_bodies(&vercel).await.is_empty());
        assert!(sent_bodies(&registry).await.is_empty());
    }

    #[tokio::test]
    async fn a_read_policy_id_that_isnt_a_uuid_is_refused_before_anything_is_sent() {
        let vercel = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", vercel.uri());
        let registry = registry_exchange_answering(ResponseTemplate::new(500)).await;
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            (READ_POLICY_ID_ENV, "policy-1"),
        ]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("must be the ID lpm.dev shows"), "{error}");
        assert!(sent_bodies(&vercel).await.is_empty());
        assert!(sent_bodies(&registry).await.is_empty());
    }

    #[tokio::test]
    async fn a_read_policy_id_of_another_uuid_version_is_refused_as_not_version_4() {
        let vercel = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", vercel.uri());
        let registry = registry_exchange_answering(ResponseTemplate::new(500)).await;
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            // A version 7 UUID: well formed, but not the version lpm.dev issues.
            (READ_POLICY_ID_ENV, "018f3b0c-6d2a-7c1e-9a4b-1f2e3d4c5b6a"),
        ]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("a version 4 UUID"), "{error}");
        assert!(sent_bodies(&vercel).await.is_empty());
        assert!(sent_bodies(&registry).await.is_empty());
    }

    #[tokio::test]
    async fn only_a_vercel_build_names_a_read_policy_and_a_malformed_one_doesnt_stop_others() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        for read_policy in [None, Some(READ_POLICY), Some("not-a-uuid")] {
            let mut set = vec![("LPM_OIDC_TOKEN", "explicit-jwt")];
            if let Some(read_policy) = read_policy {
                set.push((READ_POLICY_ID_ENV, read_policy));
            }
            let _env = scoped(&set);
            read_exchange(&registry.uri()).await.unwrap();
        }

        assert_eq!(
            sent_bodies(&registry).await,
            vec![serde_json::json!({ "token": "explicit-jwt" }); 3]
        );
    }

    #[tokio::test]
    async fn a_refused_read_never_spends_a_job_s_fixed_assertion() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        for name in ["LPM_OIDC_TOKEN", "LPM_GITLAB_OIDC_TOKEN"] {
            let _env = scoped(&[(name, "fixed-gitlab-jwt")]);

            let error = exchange_read_oidc_token_from(
                &lpm_registry::RegistryClient::new(),
                &registry.uri(),
                ReadSources::Spendable,
                &SpentAssertions::default(),
            )
            .await
            .unwrap_err();

            assert!(
                error.to_string().contains("is the one `lpm publish` needs")
                    && error.to_string().contains(READ_TOKEN_ENV),
                "{name}: {error}"
            );
            assert!(!refused_reads_exchange(), "{name}");
        }
        assert!(sent_bodies(&registry).await.is_empty());
    }

    #[tokio::test]
    async fn a_legacy_gitlab_assertion_leaves_refused_reads_to_the_github_runtime_ahead_of_it() {
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .expect(1)
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/token?api-version=2.0", runtime.uri());
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", &runtime_url),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
            ("LPM_GITLAB_OIDC_TOKEN", "fixed-gitlab-jwt"),
        ]);

        assert!(refused_reads_exchange());
        exchange_read_oidc_token_from(
            &lpm_registry::RegistryClient::new(),
            &registry.uri(),
            ReadSources::Spendable,
            &SpentAssertions::default(),
        )
        .await
        .unwrap();

        assert_eq!(
            sent_bodies(&registry).await,
            vec![serde_json::json!({ "token": "gh-jwt" })]
        );
        runtime.verify().await;
    }

    #[tokio::test]
    async fn a_legacy_gitlab_assertion_keeps_a_vercel_build_s_refused_reads_off() {
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (READ_POLICY_ID_ENV, READ_POLICY),
            ("LPM_GITLAB_OIDC_TOKEN", "fixed-gitlab-jwt"),
        ]);

        assert!(registry_read_exchange_available());
        assert!(!refused_reads_exchange());
    }

    #[tokio::test]
    async fn a_job_s_own_assertion_keeps_refused_reads_off_the_github_runtime() {
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .expect(0)
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/token?api-version=2.0", runtime.uri());
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", &runtime_url),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
            ("LPM_OIDC_TOKEN", "self-hosted-jwt"),
        ]);

        assert!(!refused_reads_exchange());
        let error = exchange_read_oidc_token_from(
            &lpm_registry::RegistryClient::new(),
            "http://127.0.0.1:1",
            ReadSources::Spendable,
            &SpentAssertions::default(),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains(READ_TOKEN_ENV), "{error}");
        runtime.verify().await;
    }

    /// A registry that exchanged every provider token before, and so answers
    /// a `scope` exchange with LPM.dev's refusal of a reused one, quoting
    /// `token` back.
    async fn registry_that_exchanged_every_token_before(scope: &str, token: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .and(query_param("scope", scope))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "code": ASSERTION_REUSED_CODE,
                "error": format!("This OIDC assertion has already been exchanged: {token}"),
            })))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_read_token_is_what_every_read_exchanges_and_the_job_s_own_token_is_left() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .expect(0)
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/token?api-version=2.0", runtime.uri());
        let _env = scoped(&[
            (READ_TOKEN_ENV, "read-jwt"),
            (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
            ("LPM_OIDC_TOKEN", "own-jwt"),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", &runtime_url),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
        ]);

        assert!(registry_read_exchange_available());
        assert!(refused_reads_exchange());
        for sources in [ReadSources::Any, ReadSources::Spendable] {
            exchange_read_oidc_token_from(
                &lpm_registry::RegistryClient::new(),
                &registry.uri(),
                sources,
                &SpentAssertions::default(),
            )
            .await
            .unwrap();
        }

        assert_eq!(
            sent_bodies(&registry).await,
            vec![serde_json::json!({ "token": "read-jwt" }); 2]
        );
        runtime.verify().await;
    }

    #[tokio::test]
    async fn a_read_token_alone_lets_a_refused_read_exchange() {
        let _env = scoped(&[(READ_TOKEN_ENV, "read-jwt")]);

        assert!(registry_read_exchange_available());
        assert!(refused_reads_exchange());
    }

    #[tokio::test]
    async fn a_read_token_goes_only_to_lpm_dev_s_read_exchange_and_never_leaves_otherwise() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let _env = scoped(&[(READ_TOKEN_ENV, "read-jwt")]);

        let refused = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(
            refused.contains("LPM sends LPM_OIDC_READ_TOKEN only to https://lpm.dev itself")
                && refused.contains("set LPM_TOKEN"),
            "{refused}"
        );
        assert!(sent_bodies(&registry).await.is_empty());
        for (url, goes) in [
            ("https://lpm.dev/api/registry/-/token/oidc?scope=read", true),
            (
                "https://lpm.dev/api/registry/-/token/oidc?scope=publish",
                false,
            ),
            ("https://lpm.dev/api/vault/oidc", false),
            (
                "https://lpm.dev:8443/api/registry/-/token/oidc?scope=read",
                false,
            ),
            (
                "https://mirror.example/api/registry/-/token/oidc?scope=read",
                false,
            ),
            ("http://lpm.dev/api/registry/-/token/oidc?scope=read", false),
        ] {
            assert_eq!(
                read_token_may_go_to(&reqwest::Url::parse(url).unwrap()),
                goes,
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_token_that_copies_the_job_s_own_token_is_refused_before_anything_is_sent() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        for own in ["LPM_OIDC_TOKEN", "LPM_GITLAB_OIDC_TOKEN"] {
            let _env = scoped(&[
                (READ_TOKEN_ENV, "same-jwt"),
                (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
                (own, "same-jwt"),
            ]);

            let error = read_exchange(&registry.uri())
                .await
                .unwrap_err()
                .to_string();

            assert!(
                error.contains(&format!("{READ_TOKEN_ENV} holds the same token as {own}")),
                "{own}: {error}"
            );
        }
        assert!(sent_bodies(&registry).await.is_empty());
    }

    #[tokio::test]
    async fn one_command_exchanges_a_fixed_token_once_and_says_why_it_cant_renew() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let _env = scoped(&[
            (READ_TOKEN_ENV, "read-jwt"),
            (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
        ]);
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());

        exchange(
            client.clone_with_config(),
            lpm_registry::CiReadPurpose::Upfront,
        )
        .await
        .unwrap();
        let renewal = exchange(client, lpm_registry::CiReadPurpose::RefusedRead)
            .await
            .unwrap_err()
            .to_string();

        assert!(
            renewal.contains(READ_TOKEN_ENV)
                && renewal.contains("exchanged once already")
                && renewal.contains("needs LPM_TOKEN"),
            "{renewal}"
        );
        assert_eq!(sent_bodies(&registry).await.len(), 1);
    }

    #[tokio::test]
    async fn a_read_token_an_earlier_command_exchanged_is_refused_with_what_to_do() {
        let registry = registry_that_exchanged_every_token_before("read", "read-jwt").await;
        let _env = scoped(&[
            (READ_TOKEN_ENV, "read-jwt"),
            (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
        ]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains(ASSERTION_REUSED_CODE), "{error}");
        assert!(
            error.contains("an earlier LPM command in this job exchanged LPM_OIDC_READ_TOKEN")
                && error.contains("counting each install that checks the npm firewall")
                && error.contains("needs LPM_TOKEN"),
            "{error}"
        );
        assert!(!error.contains("of its own for reads"), "{error}");
        assert!(!error.contains("read-jwt"), "{error}");
    }

    #[tokio::test]
    async fn a_job_s_own_token_a_read_spent_is_refused_with_both_fixes_at_once() {
        let registry = registry_that_exchanged_every_token_before("read", "own-jwt").await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "own-jwt"), ("GITLAB_CI", "true")]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("exchanged LPM_OIDC_TOKEN")
                && error.contains(&format!("`id_tokens` entry of their own, {READ_TOKEN_ENV}"))
                && error.contains("a job with more needs LPM_TOKEN"),
            "{error}"
        );
        assert!(!error.contains("own-jwt"), "{error}");
    }

    #[tokio::test]
    async fn a_publish_whose_token_an_earlier_command_spent_names_both_causes_and_the_fixes() {
        let registry = registry_that_exchanged_every_token_before("publish", "own-jwt").await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "own-jwt"), ("GITLAB_CI", "true")]);

        let error = exchange_publish_oidc_token(
            &lpm_registry::RegistryClient::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            None,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains(ASSERTION_REUSED_CODE), "{error}");
        assert!(
            error.contains("an `lpm publish` or `lpm release`, dry runs included")
                && error.contains("npm firewall check")
                && error.contains(&format!("`id_tokens` entry of their own, {READ_TOKEN_ENV}"))
                && error.contains("A job can publish once with LPM_OIDC_TOKEN"),
            "{error}"
        );
        assert!(!error.contains("own-jwt"), "{error}");
    }

    #[tokio::test]
    async fn a_publish_in_a_job_with_a_read_token_blames_an_earlier_publish_not_a_read() {
        let registry = registry_that_exchanged_every_token_before("publish", "own-jwt").await;
        let _env = scoped(&[
            ("LPM_OIDC_TOKEN", "own-jwt"),
            (READ_TOKEN_ENV, "read-jwt"),
            ("GITLAB_CI", "true"),
        ]);

        let error = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "own-jwt",
            None,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("an `lpm publish` or `lpm release`, dry runs included.")
                && error.contains("A job can publish once with LPM_OIDC_TOKEN")
                && error.contains("unset LPM_OIDC_TOKEN and set LPM_TOKEN"),
            "{error}"
        );
        assert!(!error.contains("npm firewall"), "{error}");
        assert!(!error.contains("id_tokens"), "{error}");
    }

    #[tokio::test]
    async fn the_publish_hint_names_the_variable_the_publish_sent() {
        let runtime = [
            (
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "https://token.actions.example/x",
            ),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
        ];
        for (set, named) in [
            (vec![("LPM_OIDC_TOKEN", "a")], Some("LPM_OIDC_TOKEN")),
            (
                vec![("LPM_OIDC_TOKEN", "a"), runtime[0], runtime[1]],
                Some("LPM_OIDC_TOKEN"),
            ),
            (
                vec![("LPM_OIDC_TOKEN", "a"), ("LPM_GITLAB_OIDC_TOKEN", "b")],
                Some("LPM_OIDC_TOKEN"),
            ),
            (
                vec![("LPM_GITLAB_OIDC_TOKEN", "b")],
                Some("LPM_GITLAB_OIDC_TOKEN"),
            ),
            (
                vec![("LPM_GITLAB_OIDC_TOKEN", "b"), runtime[0], runtime[1]],
                None,
            ),
            (vec![runtime[0], runtime[1]], None),
            (vec![(READ_TOKEN_ENV, "r")], None),
        ] {
            let _env = scoped(&set);

            let hint = publish_reuse_hint();

            match named {
                Some(variable) => assert!(
                    hint.as_deref()
                        .is_some_and(|hint| hint.contains(&format!("exchanged {variable}:"))),
                    "{set:?}: {hint:?}"
                ),
                None => assert_eq!(hint, None, "{set:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_publish_with_a_fresh_github_token_adds_no_reuse_hint() {
        let registry = registry_that_exchanged_every_token_before("publish", "gh-jwt").await;
        let _env = scoped(&[
            (
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "https://token.actions.example/x",
            ),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
        ]);

        let error = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "gh-jwt",
            None,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains(ASSERTION_REUSED_CODE), "{error}");
        assert!(!error.contains(READ_TOKEN_ENV), "{error}");
    }

    #[tokio::test]
    async fn a_refused_read_kept_off_a_job_s_own_token_says_how_to_give_reads_one() {
        for (platform, advice) in [
            (
                Some("GITLAB_CI"),
                "`id_tokens` entry of their own, LPM_OIDC_READ_TOKEN",
            ),
            (Some("GITHUB_ACTIONS"), "Leave LPM_OIDC_TOKEN unset"),
            (None, "Set LPM_OIDC_READ_TOKEN to an OIDC token of its own"),
        ] {
            let mut set = vec![("LPM_OIDC_TOKEN", "own-jwt")];
            if let Some(platform) = platform {
                set.push((platform, "true"));
            }
            let _env = scoped(&set);

            let lpm_registry::CiRefusedReads::Decline { refused, renewal } = refused_reads() else {
                panic!("{platform:?}: refused reads leave a job's own token to publish");
            };

            assert!(
                refused.contains("LPM_OIDC_TOKEN, is the one `lpm publish` needs")
                    && refused.contains(advice),
                "{platform:?}: {refused}"
            );
            assert!(
                renewal.contains("this command exchanged LPM_OIDC_TOKEN once already")
                    && renewal.contains(advice),
                "{platform:?}: {renewal}"
            );
        }
    }

    #[tokio::test]
    async fn a_reuse_hint_follows_a_registry_message_that_ends_a_sentence_without_doubling_it() {
        let message = exchange_refusal(
            reqwest::StatusCode::CONFLICT,
            br#"{"code":"OIDC_ASSERTION_REUSED","error":"Already exchanged."}"#,
            "jwt",
            Some("Hint."),
        );

        assert!(message.ends_with("Already exchanged. Hint."), "{message}");
    }

    #[tokio::test]
    async fn one_command_renews_through_the_github_runtime_as_often_as_it_needs() {
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .expect(2)
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/token?api-version=2.0", runtime.uri());
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", &runtime_url),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
            (READ_TOKEN_ENV, " \t "),
        ]);
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());

        for purpose in [
            lpm_registry::CiReadPurpose::Upfront,
            lpm_registry::CiReadPurpose::RefusedRead,
        ] {
            exchange(client.clone_with_config(), purpose).await.unwrap();
        }

        assert_eq!(sent_bodies(&registry).await.len(), 2);
        runtime.verify().await;
    }

    #[tokio::test]
    async fn an_answered_up_front_exchange_of_the_jobs_own_token_is_reported_once() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "job-jwt")]);
        reset_spent_by_the_firewall();
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());

        exchange(client, lpm_registry::CiReadPurpose::Upfront)
            .await
            .unwrap();

        let warning = take_spent_by_the_firewall_warning().expect("the job's own token was spent");
        assert!(warning.contains("exchanged LPM_OIDC_TOKEN"), "{warning}");
        assert!(!warning.contains("job-jwt"), "{warning}");
        assert!(
            take_spent_by_the_firewall_warning().is_none(),
            "reported once"
        );
    }

    #[tokio::test]
    async fn an_up_front_exchange_dropped_after_sending_the_jobs_own_token_counts_as_spent() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "token": "t" }))
                .set_delay(std::time::Duration::from_secs(30)),
        )
        .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "job-jwt")]);
        reset_spent_by_the_firewall();
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());
        let mut running = exchange(client, lpm_registry::CiReadPurpose::Upfront);

        // The command drops the exchange once LPM.dev has the request.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while registry
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the exchange was sent"
            );
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), &mut running).await;
        }
        drop(running);

        let warning =
            take_spent_by_the_firewall_warning().expect("a token that left may have been taken");
        assert!(warning.contains("exchanged LPM_OIDC_TOKEN"), "{warning}");
    }

    #[test]
    fn a_firewall_report_leaves_the_warning_while_stderr_is_muted() {
        let _env = scoped(&[("LPM_OIDC_TOKEN", "job-jwt")]);
        reset_spent_by_the_firewall();
        record_spent_by_the_firewall("LPM_OIDC_TOKEN");

        assert!(
            take_spent_by_the_firewall_warning_to_print(true).is_none(),
            "the JSON document carries it"
        );
        {
            let _mute = crate::output::suppress_stderr(true).unwrap();
            assert!(
                take_spent_by_the_firewall_warning_to_print(false).is_none(),
                "kept while stderr is muted"
            );
        }
        let warning = take_spent_by_the_firewall_warning_to_print(false)
            .expect("printed once stderr is back");
        assert!(warning.contains("exchanged LPM_OIDC_TOKEN"), "{warning}");
        assert!(take_spent_by_the_firewall_warning_to_print(false).is_none());
    }

    #[tokio::test]
    async fn an_up_front_exchange_a_gateway_fails_counts_as_spent() {
        let registry = registry_exchange_answering(ResponseTemplate::new(504)).await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "job-jwt")]);
        reset_spent_by_the_firewall();
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());

        let _ = exchange(client, lpm_registry::CiReadPurpose::Upfront).await;

        assert!(
            take_spent_by_the_firewall_warning().is_some(),
            "LPM.dev can record the token before a gateway answers 504"
        );
    }

    #[tokio::test]
    async fn a_refusal_whose_body_is_too_long_to_read_leaves_the_token_unspent() {
        let registry =
            registry_exchange_answering(ResponseTemplate::new(403).set_body_bytes(vec![
                b'x';
                REGISTRY_OIDC_RESPONSE_MAX_BYTES
                    + 1
            ]))
            .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "job-jwt")]);
        reset_spent_by_the_firewall();
        let exchange = package_read_exchange();
        let client = lpm_registry::RegistryClient::new().with_base_url(registry.uri());

        let _ = exchange(client, lpm_registry::CiReadPurpose::Upfront).await;

        assert!(take_spent_by_the_firewall_warning().is_none());
    }

    #[tokio::test]
    async fn an_up_front_exchange_that_never_spends_the_jobs_own_token_reports_nothing() {
        let refusing = registry_exchange_answering(
            ResponseTemplate::new(403).set_body_json(serde_json::json!({ "error": "no access" })),
        )
        .await;
        let answering = registry_exchange_answering(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
        )
        .await;
        let refusing_url = refusing.uri();
        let answering_url = answering.uri();
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", listener.local_addr().unwrap())
        };
        let cases: [(&str, &[(&'static str, &str)]); 3] = [
            // LPM.dev refuses before it records the token.
            (refusing_url.as_str(), &[("LPM_OIDC_TOKEN", "job-jwt")]),
            // The request never reached LPM.dev.
            (closed.as_str(), &[("LPM_OIDC_TOKEN", "job-jwt")]),
            // Reads have a token of their own.
            (
                answering_url.as_str(),
                &[
                    ("LPM_OIDC_TOKEN", "job-jwt"),
                    (READ_TOKEN_ENV, "read-jwt"),
                    (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
                ],
            ),
        ];
        for (registry_url, env) in cases {
            let _env = scoped(env);
            reset_spent_by_the_firewall();
            let exchange = package_read_exchange();
            let client = lpm_registry::RegistryClient::new().with_base_url(registry_url);

            let _ = exchange(client, lpm_registry::CiReadPurpose::Upfront).await;

            assert!(
                take_spent_by_the_firewall_warning().is_none(),
                "{registry_url} with {env:?}"
            );
        }
    }

    #[tokio::test]
    async fn publish_and_the_vault_never_take_a_token_minted_for_reads() {
        let _env = scoped(&[(READ_TOKEN_ENV, "read-jwt")]);

        let publish = resolve_registry_exchange_jwt().await.unwrap_err();
        let vault = resolve_vault_exchange_jwt(&exchange_at("https://lpm.dev"))
            .await
            .unwrap_err();

        for error in [publish, vault] {
            assert!(error.to_string().contains("no OIDC signal"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_blank_read_token_counts_as_unset() {
        let _env = scoped(&[(READ_TOKEN_ENV, " \t ")]);

        assert!(!registry_read_exchange_available());
        assert!(!refused_reads_exchange());
    }

    #[tokio::test]
    async fn publish_takes_the_github_runtime_ahead_of_the_legacy_gitlab_token() {
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .expect(1)
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/token?api-version=2.0", runtime.uri());
        let _env = scoped(&[
            ("ACTIONS_ID_TOKEN_REQUEST_URL", &runtime_url),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-request-token"),
            ("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt"),
        ]);

        assert_eq!(resolve_registry_exchange_jwt().await.unwrap(), "gh-jwt");
        runtime.verify().await;
    }

    #[tokio::test]
    async fn github_actions_advice_names_every_token_that_comes_ahead_of_the_runtime() {
        let registry = registry_that_exchanged_every_token_before("read", "read-jwt").await;
        let _env = scoped(&[
            (READ_TOKEN_ENV, "read-jwt"),
            (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
            ("LPM_OIDC_TOKEN", "own-jwt"),
            ("GITHUB_ACTIONS", "true"),
        ]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("Leave LPM_OIDC_READ_TOKEN and LPM_OIDC_TOKEN unset"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_spent_read_token_in_github_actions_points_at_the_runtime() {
        let registry = registry_that_exchanged_every_token_before("read", "read-jwt").await;
        let _env = scoped(&[
            (READ_TOKEN_ENV, "read-jwt"),
            (READ_TOKEN_TEST_LOOPBACK_ENV, "1"),
            ("GITHUB_ACTIONS", "true"),
        ]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("Leave LPM_OIDC_READ_TOKEN unset") && !error.contains("needs LPM_TOKEN"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_exchange_lpm_dev_rate_limited_waits_its_retry_after_once_and_sends_again() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "1")
                    .set_body_json(serde_json::json!({ "code": "RATE_LIMITED", "error": "Rate limit exceeded." })),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
            )
            .with_priority(2)
            .mount(&registry)
            .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "own-jwt")]);
        let started = std::time::Instant::now();

        let token = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "own-jwt",
            None,
        )
        .await
        .unwrap();

        assert_eq!(token.token, "t");
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "the retry waits out Retry-After"
        );
        assert_eq!(
            sent_bodies(&registry).await,
            vec![serde_json::json!({ "token": "own-jwt", "package": "@lpm.dev/acme.ui" }); 2]
        );
    }

    #[tokio::test]
    async fn an_exchange_lpm_dev_rate_limited_twice_waits_both_out_and_sends_again() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "1")
                    .set_body_json(serde_json::json!({ "code": "RATE_LIMITED", "error": "Rate limit exceeded." })),
            )
            .up_to_n_times(2)
            .with_priority(1)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "t" })),
            )
            .with_priority(2)
            .mount(&registry)
            .await;
        let _env = scoped(&[]);

        let token = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "own-jwt",
            None,
        )
        .await
        .unwrap();

        assert_eq!(token.token, "t");
        assert_eq!(sent_bodies(&registry).await.len(), 3);
    }

    #[test]
    fn an_exchange_waits_out_a_rate_limit_of_up_to_a_minute() {
        let retry_after = |value: &str| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::RETRY_AFTER, value.parse().unwrap());
            rate_limited_exchange_wait(&headers)
        };
        assert_eq!(retry_after("60"), Some(std::time::Duration::from_secs(60)));
        assert_eq!(retry_after("61"), None);
        assert_eq!(
            rate_limited_exchange_wait(&reqwest::header::HeaderMap::new()),
            None
        );
    }

    #[tokio::test]
    async fn an_exchange_lpm_dev_keeps_rate_limiting_waits_out_two_limits_at_most() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "1")
                    .set_body_json(serde_json::json!({ "code": "RATE_LIMITED", "error": "Rate limit exceeded." })),
            )
            .mount(&registry)
            .await;
        let _env = scoped(&[]);

        let error = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "own-jwt",
            None,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("RATE_LIMITED"), "{error}");
        assert_eq!(
            sent_bodies(&registry).await.len(),
            3,
            "the first exchange and two sent again after a wait"
        );
    }

    #[tokio::test]
    async fn an_exchange_lpm_dev_rate_limits_for_longer_than_a_minute_is_refused_at_once() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(REGISTRY_OIDC_EXCHANGE_PATH))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "120")
                    .set_body_json(serde_json::json!({ "code": "RATE_LIMITED", "error": "Rate limit exceeded." })),
            )
            .mount(&registry)
            .await;
        let _env = scoped(&[]);

        let error = exchange_publish_oidc_token_with_client_and_jwt(
            &reqwest::Client::new(),
            &registry.uri(),
            "@lpm.dev/acme.ui",
            "own-jwt",
            None,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("RATE_LIMITED"), "{error}");
        assert_eq!(sent_bodies(&registry).await.len(), 1);
    }

    #[tokio::test]
    async fn a_release_too_big_for_a_fixed_token_names_the_runtime_in_github_actions() {
        for (platform, says_runtime) in [(Some("GITHUB_ACTIONS"), true), (None, false)] {
            let mut set = vec![("LPM_OIDC_TOKEN", "own-jwt")];
            if let Some(platform) = platform {
                set.push((platform, "true"));
            }
            let _env = scoped(&set);

            let message = fixed_token_publishes_one_package("LPM_OIDC_TOKEN", 3).to_string();

            assert!(
                message.contains("3 packages") && message.contains("--filter <package>"),
                "{message}"
            );
            assert_eq!(
                message.contains(
                    "leaving LPM_OIDC_TOKEN unset in a job with `permissions: id-token: write`"
                ),
                says_runtime,
                "{platform:?}: {message}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_with_no_oidc_token_names_the_read_token_gitlab_mints() {
        let _env = scoped(&[]);

        let error = read_exchange("http://127.0.0.1:1")
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("no OIDC signal") && error.contains(READ_TOKEN_ENV),
            "{error}"
        );
    }

    #[tokio::test]
    async fn the_registry_s_refusal_reaches_the_user_with_its_code_and_without_the_token() {
        let registry = registry_exchange_answering(ResponseTemplate::new(403).set_body_json(
            serde_json::json!({
                "code": "OIDC_READ_POLICY_DISABLED",
                "error": "The read policy for acme/web is turned off. Save it again under Settings, Tokens. explicit-jwt",
            }),
        ))
        .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "explicit-jwt")]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("HTTP 403 Forbidden (OIDC_READ_POLICY_DISABLED)")
                && error.contains("is turned off. Save it again under Settings, Tokens."),
            "{error}"
        );
        assert!(!error.contains("explicit-jwt"), "{error}");
    }

    #[tokio::test]
    async fn a_code_that_could_move_a_terminal_is_left_out_of_the_refusal() {
        let registry = registry_exchange_answering(
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({ "code": "BAD\u{1b}[2J", "error": "refused" })),
        )
        .await;
        let _env = scoped(&[("LPM_OIDC_TOKEN", "explicit-jwt")]);

        let error = read_exchange(&registry.uri())
            .await
            .unwrap_err()
            .to_string();

        assert_eq!(
            error,
            "registry error: OIDC exchange failed with HTTP 403 Forbidden: refused"
        );
    }

    #[tokio::test]
    async fn each_vercel_exchange_sends_a_fresh_jti() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        vault_jwt().await.unwrap();
        vault_jwt().await.unwrap();

        let [first, second] = sent_bodies(&server).await.try_into().unwrap();
        assert_ne!(first["jti"], second["jti"]);
    }

    #[tokio::test]
    async fn the_vercel_token_file_wins_over_the_variable() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "rotated-build-jwt\n").unwrap();
        let token_file = file.path().to_str().unwrap().to_owned();
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "stale-build-jwt"),
            ("VERCEL_OIDC_TOKEN_FILE", &token_file),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        vault_jwt().await.unwrap();

        let [body] = sent_bodies(&server).await.try_into().unwrap();
        assert_eq!(body["token"], "rotated-build-jwt");
    }

    #[tokio::test]
    async fn an_unusable_vercel_token_file_is_an_error_not_a_fallback() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let directory = tempfile::tempdir().unwrap();
        let empty = directory.path().join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        let oversized = directory.path().join("oversized");
        std::fs::write(&oversized, "e".repeat(VERCEL_OIDC_MAX_BYTES + 1)).unwrap();
        let missing = directory.path().join("missing");
        // Every platform refuses a directory, with its own wording.
        for (token_file, expected) in [
            (empty, Some("is empty")),
            (oversized, Some("exceeds")),
            (missing, Some("not found")),
            (directory.path().to_path_buf(), None),
        ] {
            let token_file = token_file.to_str().unwrap().to_owned();
            let _env = scoped(&[
                ("VERCEL_OIDC_TOKEN", "build-jwt"),
                ("VERCEL_OIDC_TOKEN_FILE", &token_file),
                (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            ]);
            let message = format!("{}", vault_jwt().await.unwrap_err());
            assert!(message.contains("VERCEL_OIDC_TOKEN_FILE"), "{message}");
            if let Some(expected) = expected {
                assert!(message.contains(expected), "{token_file}: {message}");
            }
        }
        assert!(sent_bodies(&server).await.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_vercel_token_file_that_is_a_fifo_is_refused_without_blocking() {
        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let token_file = fifo.to_str().unwrap().to_owned();
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "build-jwt"),
            ("VERCEL_OIDC_TOKEN_FILE", &token_file),
        ]);
        // On a thread nothing waits for, so a regression that blocks on the
        // open fails here instead of hanging the run.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(read_vercel_oidc_token().map_err(|error| error.to_string()));
        });
        let read = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("reading the token file must not block");
        let message = read.unwrap_err();
        assert!(message.contains("not a regular file"), "{message}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_vercel_token_file_path_that_isnt_unicode_is_still_read() {
        use std::os::unix::ffi::OsStrExt as _;

        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join(std::ffi::OsStr::from_bytes(b"token-\xff"));
        std::fs::write(&path, "file-build-jwt").unwrap();
        let _env =
            crate::test_env::ScopedEnv::update(ALL_VARS.iter().map(|key| (*key, None)).chain([
                (
                    "VERCEL_OIDC_TOKEN",
                    Some(OsString::from("variable-build-jwt")),
                ),
                ("VERCEL_OIDC_TOKEN_FILE", Some(path.into_os_string())),
                (
                    VERCEL_OIDC_TEST_URL_ENV,
                    Some(OsString::from(&exchange_url)),
                ),
            ]));

        vault_jwt().await.unwrap();

        let [body] = sent_bodies(&server).await.try_into().unwrap();
        assert_eq!(body["token"], "file-build-jwt");
    }

    #[tokio::test]
    async fn explicit_and_ci_provider_tokens_win_over_a_vercel_build_token() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let runtime = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/github"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "value": "gh-jwt" })),
            )
            .mount(&runtime)
            .await;
        let runtime_url = format!("{}/github", runtime.uri());
        for (signal, expected) in [
            (vec![("LPM_OIDC_TOKEN", "supplied-jwt")], "supplied-jwt"),
            (
                vec![
                    ("ACTIONS_ID_TOKEN_REQUEST_URL", runtime_url.as_str()),
                    ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token"),
                ],
                "gh-jwt",
            ),
            (vec![("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt")], "legacy-jwt"),
        ] {
            let mut set = signal;
            set.push(("VERCEL_OIDC_TOKEN", "vercel-build-jwt"));
            set.push((VERCEL_OIDC_TEST_URL_ENV, &exchange_url));
            let _env = scoped(&set);
            assert_eq!(
                resolve_vault_exchange_jwt(&exchange_at("https://registry.example.com"))
                    .await
                    .unwrap(),
                expected
            );
        }
        assert!(sent_bodies(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_refused_vercel_exchange_reports_vercels_reason_without_the_token() {
        let server = vercel_exchange_server(ResponseTemplate::new(400).set_body_json(
            serde_json::json!({ "error": "Invalid token secret-build-jwt-0123456789abcdef" }),
        ))
        .await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "secret-build-jwt-0123456789abcdef"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        let message = format!("{}", vault_jwt().await.unwrap_err());
        assert!(message.contains("400"), "{message}");
        assert!(message.contains("Invalid token"), "{message}");
        assert!(!message.contains("secret-build-jwt"), "{message}");
    }

    #[tokio::test]
    async fn vercel_being_down_or_busy_is_a_network_error() {
        for status in [503, 429] {
            let server = vercel_exchange_server(ResponseTemplate::new(status)).await;
            let exchange_url = format!("{}/~token", server.uri());
            let _env = scoped(&[
                ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
                (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            ]);
            let error = vault_jwt().await.unwrap_err();
            assert!(matches!(error, LpmError::Network(_)), "{status}: {error:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_in_vercels_rest_shape_still_reports_the_reason() {
        let server = vercel_exchange_server(ResponseTemplate::new(403).set_body_json(
            serde_json::json!({ "error": { "code": "forbidden", "message": "OIDC is turned off" } }),
        ))
        .await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        let message = format!("{}", vault_jwt().await.unwrap_err());
        assert!(message.contains("OIDC is turned off"), "{message}");
    }

    #[tokio::test]
    async fn the_vault_exchange_refuses_a_vercel_token_for_another_registry_before_asking_vercel() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        // A trailing space after the root vanishes when the registry is
        // parsed alone, and becomes a path segment of the request.
        for (registry, says) in [
            (
                "https://registry.example.com",
                "the registry here is https://registry.example.com",
            ),
            ("https://lpm.dev/ingest", "adds a path, a port, a query"),
            ("https://lpm.dev/ ", "adds a path, a port, a query"),
            ("https://lpm.dev\\", "adds a path, a port, a query"),
            ("https://lpm.dev/\t", "adds a path, a port, a query"),
        ] {
            let message = format!(
                "{}",
                resolve_vault_exchange_jwt(&exchange_at(registry))
                    .await
                    .unwrap_err()
            );
            assert!(
                message.contains("only to https://lpm.dev itself"),
                "{message}"
            );
            assert!(message.contains(says), "{registry}: {message}");
            assert!(message.contains("--registry"), "{message}");
            assert!(message.contains("set LPM_OIDC_TOKEN"), "{message}");
        }
        assert!(sent_bodies(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_read_refuses_a_vercel_token_for_another_registry_and_points_at_lpm_token() {
        let server = vercel_exchange_server(vercel_reissued("lpm-audience-jwt")).await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
            (READ_POLICY_ID_ENV, READ_POLICY),
        ]);

        let message = read_exchange("https://registry.example.com")
            .await
            .unwrap_err()
            .to_string();

        assert!(
            message.contains("only to https://lpm.dev itself"),
            "{message}"
        );
        assert!(message.contains("set LPM_TOKEN"), "{message}");
        assert!(!message.contains("LPM_OIDC_TOKEN"), "{message}");
        assert!(sent_bodies(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_vercel_response_without_a_token_is_refused() {
        let server = vercel_exchange_server(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "expiry": 1 })),
        )
        .await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);
        let message = format!("{}", vault_jwt().await.unwrap_err());
        assert!(message.contains("has no token"), "{message}");
    }

    #[tokio::test]
    async fn a_vercel_response_over_the_cap_is_refused_as_an_oidc_error() {
        let padding = "p".repeat(VERCEL_OIDC_MAX_BYTES);
        let server =
            vercel_exchange_server(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "token": "lpm-audience-jwt", "padding": padding }),
            ))
            .await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);
        let error = vault_jwt().await.unwrap_err();
        assert!(matches!(error, LpmError::Oidc(_)), "{error:?}");
        assert!(format!("{error}").contains("exceeds"), "{error}");
    }

    #[tokio::test]
    async fn the_vercel_exchange_does_not_follow_a_redirect_with_the_token() {
        let sink = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(vercel_reissued("stolen"))
            .expect(0)
            .mount(&sink)
            .await;
        let server = vercel_exchange_server(
            ResponseTemplate::new(307).insert_header("location", format!("{}/~token", sink.uri())),
        )
        .await;
        let exchange_url = format!("{}/~token", server.uri());
        let _env = scoped(&[
            ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
            (VERCEL_OIDC_TEST_URL_ENV, &exchange_url),
        ]);

        let message = format!("{}", vault_jwt().await.unwrap_err());
        assert!(message.contains("307"), "{message}");
        sink.verify().await;
    }

    #[tokio::test]
    async fn only_a_loopback_url_can_stand_in_for_vercel() {
        for candidate in [
            "https://oidc.example.com/~token",
            "http://user:pass@127.0.0.1:1/~token",
            "ftp://127.0.0.1/~token",
            "http://localhost:1/~token",
        ] {
            let _env = scoped(&[
                ("VERCEL_OIDC_TOKEN", "vercel-build-jwt"),
                (VERCEL_OIDC_TEST_URL_ENV, candidate),
            ]);
            let message = format!("{}", vault_jwt().await.unwrap_err());
            assert!(message.contains("loopback"), "{candidate}: {message}");
        }
    }

    #[test]
    fn the_vercel_exchange_goes_to_vercel_without_a_test_override() {
        let _env = scoped(&[("VERCEL_OIDC_TOKEN", "vercel-build-jwt")]);
        let (url, test_endpoint) = vercel_oidc_exchange_url().unwrap();
        assert_eq!(url.as_str(), "https://oidc.vercel.com/~token");
        assert!(!test_endpoint);
    }

    #[test]
    fn a_vercel_token_goes_only_to_lpm_s_vault_exchange() {
        let _env = scoped(&[]);
        let check = |url: &str| vercel_jwt_may_go_to(&reqwest::Url::parse(url).unwrap());
        for allowed in [
            "https://lpm.dev/api/vault/oidc",
            "https://LPM.dev/api/vault/oidc",
            "https://lpm.dev/api/registry/-/token/oidc?scope=read",
        ] {
            assert!(check(allowed), "{allowed}");
        }
        for refused in [
            "http://lpm.dev/api/vault/oidc",
            "https://staging.lpm.dev/api/vault/oidc",
            "https://x.t.lpm.dev/api/vault/oidc",
            "https://lpm.dev./api/vault/oidc",
            "https://lpm.dev.example.com/api/vault/oidc",
            "https://evil-lpm.dev/api/vault/oidc",
            "https://lpm.dev:8443/api/vault/oidc",
            "https://user@lpm.dev/api/vault/oidc",
            "https://lpm.dev@evil.example/api/vault/oidc",
            "https://lpm.dev/ingest/api/vault/oidc",
            "https://lpm.dev/%20/api/vault/oidc",
            "https://lpm.dev/api/vault/oidc/",
            "https://lpm.dev/api/vault/oidc?next=/x",
            "https://lpm.dev/api/vault/oidc#x",
            "https://lpm.dev/",
            "https://registry.example.com/api/vault/oidc",
            "https://lpm.dev/api/registry/-/token/oidc",
            "https://lpm.dev/api/registry/-/token/oidc?scope=publish",
            "https://lpm.dev/api/registry/-/token/oidc?scope=read&package=x",
            "https://lpm.dev/api/registry/-/token/oidc?scope=read#x",
            "https://lpm.dev/api/vault/oidc?scope=read",
            "https://registry.example.com/api/registry/-/token/oidc?scope=read",
            // Loopback only with a Vercel stand-in.
            "http://127.0.0.1:4873/api/vault/oidc",
        ] {
            assert!(!check(refused), "{refused}");
        }
    }

    #[test]
    fn a_test_build_with_a_vercel_stand_in_also_sends_to_a_loopback_ip() {
        let _env = scoped(&[(VERCEL_OIDC_TEST_URL_ENV, "http://127.0.0.1:1/~token")]);
        let check = |url: &str| vercel_jwt_may_go_to(&reqwest::Url::parse(url).unwrap());
        assert!(check("http://127.0.0.1:4873/api/vault/oidc"));
        assert!(check("http://[::1]:4873/api/vault/oidc"));
        assert!(!check("http://localhost:4873/api/vault/oidc"));
        assert!(!check("http://127.0.0.1:4873/prefix/api/vault/oidc"));
    }

    #[tokio::test]
    async fn enforce_firewall_preflight_exchanges_ci_oidc_token_when_no_bearer_exists() {
        use lpm_cli_install::install::firewall_test_support::{
            NpmFirewallLookupMode, NpmFirewallMode, request_npm_firewall_preflight,
        };
        use std::ffi::OsString;
        use std::sync::Arc;
        use wiremock::matchers::{body_string_contains, header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_OIDC_TOKEN", Some(OsString::from("ci-oidc-jwt"))),
            ("LPM_GITLAB_OIDC_TOKEN", None),
            ("LPM_OIDC_READ_TOKEN", None),
            ("LPM_OIDC_READ_POLICY_ID", None),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", None),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None),
            ("LPM_TOKEN", None),
        ]);
        let server = MockServer::start().await;
        let client = {
            let base = lpm_registry::RegistryClient::new().with_base_url(server.uri());
            Arc::new(base.with_ci_read_exchange(package_read_exchange(), refused_reads()))
        };

        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .and(query_param("scope", "read"))
            .and(body_string_contains("\"token\":\"ci-oidc-jwt\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "exchanged-firewall-token"
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .and(header("authorization", "Bearer exchanged-firewall-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "requestId": "req-ci",
                "policyMode": "product_default",
                "summary": {
                    "total": 1,
                    "allow": 1,
                    "warn": 0,
                    "block": 0,
                    "unknown": 0,
                    "matched": 0
                },
                "decisions": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = request_npm_firewall_preflight(
            NpmFirewallMode::Enforce,
            NpmFirewallLookupMode::PackageOnly,
            lpm_registry::client::NpmFirewallPolicyProfile::default(),
            client,
            vec![lpm_registry::client::NpmFirewallBatchPackage {
                name: "left-pad".to_string(),
                version: "1.3.0".to_string(),
                integrity: None,
                published_at: None,
            }],
            false,
        )
        .await
        .expect("firewall preflight should use the OIDC-exchanged token");

        assert_eq!(result.stats.checked_count, 1);
        assert_eq!(result.stats.allow_count, 1);
    }

    #[tokio::test]
    async fn enforce_firewall_preflight_prefers_existing_bearer_over_ci_oidc() {
        use lpm_cli_install::install::firewall_test_support::{
            NpmFirewallLookupMode, NpmFirewallMode, request_npm_firewall_preflight,
        };
        use std::ffi::OsString;
        use std::sync::Arc;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_OIDC_TOKEN", Some(OsString::from("ci-oidc-jwt"))),
            ("LPM_GITLAB_OIDC_TOKEN", None),
            ("LPM_OIDC_READ_TOKEN", None),
            ("LPM_OIDC_READ_POLICY_ID", None),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", None),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None),
            ("LPM_TOKEN", None),
        ]);
        let server = MockServer::start().await;
        let client = Arc::new(
            lpm_registry::RegistryClient::new()
                .with_base_url(server.uri())
                .with_token("existing-firewall-token")
                .with_ci_read_exchange(package_read_exchange(), refused_reads()),
        );
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .and(header("authorization", "Bearer existing-firewall-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "requestId": "req-existing",
                "policyMode": "product_default",
                "summary": {
                    "total": 1,
                    "allow": 1,
                    "warn": 0,
                    "block": 0,
                    "unknown": 0,
                    "matched": 0
                },
                "decisions": []
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = request_npm_firewall_preflight(
            NpmFirewallMode::Enforce,
            NpmFirewallLookupMode::PackageOnly,
            lpm_registry::client::NpmFirewallPolicyProfile::default(),
            client,
            vec![lpm_registry::client::NpmFirewallBatchPackage {
                name: "left-pad".to_string(),
                version: "1.3.0".to_string(),
                integrity: None,
                published_at: None,
            }],
            false,
        )
        .await
        .expect("firewall preflight should keep the existing bearer");

        assert_eq!(result.stats.checked_count, 1);
        assert_eq!(result.stats.allow_count, 1);
    }

    #[tokio::test]
    async fn chunked_enforce_firewall_preflight_exchanges_ci_oidc_token_once() {
        use lpm_cli_install::install::firewall_test_support::{
            NpmFirewallChunkedPreflightConfig, NpmFirewallLookupMode, NpmFirewallMode,
            spawn_chunked_npm_firewall_preflight,
        };
        use lpm_registry::RouteTable;
        use std::ffi::OsString;
        use std::sync::Arc;
        use tokio::sync::mpsc;
        use wiremock::matchers::{body_string_contains, header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_OIDC_TOKEN", Some(OsString::from("ci-oidc-jwt"))),
            ("LPM_GITLAB_OIDC_TOKEN", None),
            ("LPM_OIDC_READ_TOKEN", None),
            ("LPM_OIDC_READ_POLICY_ID", None),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", None),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None),
            ("LPM_TOKEN", None),
        ]);
        let server = MockServer::start().await;
        let client = {
            let base = lpm_registry::RegistryClient::new().with_base_url(server.uri());
            Arc::new(base.with_ci_read_exchange(package_read_exchange(), refused_reads()))
        };

        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .and(query_param("scope", "read"))
            .and(body_string_contains("\"token\":\"ci-oidc-jwt\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "exchanged-firewall-token"
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-firewall/verdicts"))
            .and(header("authorization", "Bearer exchanged-firewall-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "requestId": "req-ci",
                "policyMode": "product_default",
                "summary": {
                    "total": 1,
                    "allow": 1,
                    "warn": 0,
                    "block": 0,
                    "unknown": 0,
                    "matched": 0
                },
                "decisions": []
            })))
            .expect(2)
            .mount(&server)
            .await;

        let (selected_tx, selected_rx) = mpsc::channel(1);
        let (fetch_tx, mut fetch_rx) = mpsc::channel(1);
        let join = spawn_chunked_npm_firewall_preflight(
            selected_rx,
            fetch_tx,
            Arc::clone(&client),
            NpmFirewallChunkedPreflightConfig {
                route_table: RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
                mode: NpmFirewallMode::Enforce,
                lookup_mode: NpmFirewallLookupMode::PackageOnly,
                policy_profile: lpm_registry::client::NpmFirewallPolicyProfile::default(),
                offline: false,
                chunk_size: 1,
                bypass: crate::firewall_bypass::FirewallBypassRules::none(),
                released_bypasses: Arc::default(),
                stopped: None,
                pre_resolved: Vec::new(),
            },
        );

        for name in ["left-pad", "is-number"] {
            selected_tx
                .send(lpm_resolver::SelectedPackageEvent {
                    name: name.to_string(),
                    version: "1.0.0".to_string(),
                    is_lpm: false,
                    tarball_url: None,
                    integrity: None,
                    unpacked_size: None,
                    platform: None,
                    node_engine: None,
                    optional: false,
                })
                .await
                .expect("selected package receiver should be open");
        }
        drop(selected_tx);

        let drain = join.drain();
        let collect = async {
            let mut released = Vec::with_capacity(2);
            while let Some(event) = fetch_rx.recv().await {
                released.push(event.name);
            }
            released
        };
        let (result, mut released) = tokio::join!(drain, collect);
        let result = result.expect("chunked firewall preflight should use one exchanged token");
        drop(client);

        released.sort();

        assert_eq!(result.stats.checked_count, 2);
        assert_eq!(result.stats.chunk_count, 2);
        assert_eq!(result.stats.allow_count, 2);
        assert_eq!(released, ["is-number", "left-pad"]);
    }
}
