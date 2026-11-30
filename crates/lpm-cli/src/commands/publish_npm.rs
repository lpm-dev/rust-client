//! npm registry publish logic.
//!
//! Handles building the npm-compatible payload, sending the PUT request,
//! OTP detection and retry, and npm-specific error handling.

use crate::commands::publish_common::{
    NpmPayloadOptions, NpmProvenanceAttachment, build_npm_payload,
};
use crate::commands::web_auth;
use crate::output;
use crate::prompt::PromptResultExt as _;
use lpm_common::LpmError;
use lpm_runner::lpm_json::NpmPublishConfig;
use serde::de::{DeserializeSeed as _, IgnoredAny, MapAccess, Visitor};
use std::time::Duration;

const NPM_PUBLISH_RESPONSE_MAX_BYTES: usize = 10 * 1024 * 1024;
const NPM_METADATA_RESPONSE_MAX_BYTES: usize = 100 * 1024 * 1024;
const NPM_VERSION_DOCUMENT_RESPONSE_MAX_BYTES: usize = 1024 * 1024;
#[cfg(any(debug_assertions, feature = "acceptance-test-hooks"))]
const NPM_PUBLISH_CLIENT_BUILD_MARKER_ENV: &str =
    "LPM_INTERNAL_TEST_NPM_PUBLISH_CLIENT_BUILD_MARKER";

/// Default npm registry URL.
pub(crate) const NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NpmPublishVersionPreflight {
    Available,
    AlreadyPublished,
}

#[derive(serde::Deserialize)]
struct NpmPublishVersionSummary {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

/// Zero-allocation summary for non-requested versions in a packument: only
/// checks whether `"deprecated"` is a JSON string and skips every other field.
struct NpmNonRequestedVersionSummary {
    is_deprecated: bool,
}

impl<'de> serde::Deserialize<'de> for NpmNonRequestedVersionSummary {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SummaryVisitor;

        impl<'de> Visitor<'de> for SummaryVisitor {
            type Value = NpmNonRequestedVersionSummary;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an npm version summary object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut is_deprecated = false;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key.as_ref() == "deprecated" {
                        is_deprecated = map.next_value::<IsJsonString>()?.0;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(NpmNonRequestedVersionSummary { is_deprecated })
            }
        }

        deserializer.deserialize_map(SummaryVisitor)
    }
}

struct IsJsonString(bool);

impl<'de> serde::Deserialize<'de> for IsJsonString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct JsonStringVisitor;

        impl<'de> Visitor<'de> for JsonStringVisitor {
            type Value = IsJsonString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(IsJsonString(true))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(IsJsonString(false))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(IsJsonString(false))
            }
        }

        deserializer.deserialize_any(JsonStringVisitor)
    }
}

struct NpmPublishPackumentEvaluation {
    name: String,
    requested_version: Option<Option<NpmPublishVersionSummary>>,
    highest_stable_version: Option<lpm_semver::Version>,
}

struct NpmPublishPackumentSeed<'a> {
    requested_version: &'a str,
}

impl<'de> serde::de::DeserializeSeed<'de> for NpmPublishPackumentSeed<'_> {
    type Value = NpmPublishPackumentEvaluation;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(NpmPublishPackumentVisitor {
            requested_version: self.requested_version,
        })
    }
}

struct NpmPublishPackumentVisitor<'a> {
    requested_version: &'a str,
}

impl<'de> Visitor<'de> for NpmPublishPackumentVisitor<'_> {
    type Value = NpmPublishPackumentEvaluation;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an npm packument object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut name = None;
        let mut versions = None;
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "name" => {
                    if name.is_some() {
                        return Err(serde::de::Error::duplicate_field("name"));
                    }
                    name = Some(map.next_value()?);
                }
                "versions" => {
                    if versions.is_some() {
                        return Err(serde::de::Error::duplicate_field("versions"));
                    }
                    versions = Some(map.next_value_seed(NpmPublishVersionsSeed {
                        requested_version: self.requested_version,
                    })?);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let name = name.ok_or_else(|| serde::de::Error::missing_field("name"))?;
        let versions = versions.ok_or_else(|| serde::de::Error::missing_field("versions"))?;
        Ok(NpmPublishPackumentEvaluation {
            name,
            requested_version: versions.requested_version,
            highest_stable_version: versions.highest_stable_version,
        })
    }
}

struct NpmPublishVersionsSeed<'a> {
    requested_version: &'a str,
}

impl<'de> serde::de::DeserializeSeed<'de> for NpmPublishVersionsSeed<'_> {
    type Value = NpmPublishVersionsEvaluation;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(NpmPublishVersionsVisitor {
            requested_version: self.requested_version,
        })
    }
}

struct NpmPublishVersionsEvaluation {
    requested_version: Option<Option<NpmPublishVersionSummary>>,
    highest_stable_version: Option<lpm_semver::Version>,
}

struct NpmPublishVersionsVisitor<'a> {
    requested_version: &'a str,
}

impl<'de> Visitor<'de> for NpmPublishVersionsVisitor<'_> {
    type Value = NpmPublishVersionsEvaluation;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an npm versions object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut requested_version = None;
        let mut highest_stable_version = None;
        while let Some(published_version) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if published_version.as_ref() == self.requested_version {
                let summary = map.next_value::<Option<NpmPublishVersionSummary>>()?;
                if requested_version.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate npm version entry {published_version}"
                    )));
                }
                requested_version = Some(summary);
                continue;
            }
            let summary = map.next_value::<Option<NpmNonRequestedVersionSummary>>()?;
            if summary.is_some_and(|data| data.is_deprecated) {
                continue;
            }
            let Ok(version) = lpm_semver::Version::parse(published_version.as_ref()) else {
                continue;
            };
            if version.is_prerelease() {
                continue;
            }
            if highest_stable_version
                .as_ref()
                .is_none_or(|highest| version > *highest)
            {
                highest_stable_version = Some(version);
            }
        }
        Ok(NpmPublishVersionsEvaluation {
            requested_version,
            highest_stable_version,
        })
    }
}

/// Result of a single registry publish attempt.
#[derive(Debug)]
pub struct NpmPublishResult {
    /// Why the registry refused the publish; `None` when it took it.
    pub refusal: Option<NpmPublishRefusal>,
    pub duration: std::time::Duration,
}

/// An npm-compatible registry's refusal of a publish: what it means, by
/// the status the registry answered with, and what LPM says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmPublishRefusal {
    kind: NpmRefusalKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NpmRefusalKind {
    /// The version is already published.
    VersionExists,
    /// 401: the registry didn't take the credential.
    AuthRequired,
    /// 403: the credential may not publish this package.
    Forbidden,
    /// 404, which npm answers for a missing or unusable credential too.
    NotFound,
    /// 429, with the wait npm's `Retry-After` gave, if it gave one.
    RateLimited { retry_after_secs: Option<u64> },
    /// A 5xx: the registry failed, and may or may not have published.
    RegistryFailed,
    /// Any other refusal of the package, such as a 400 or 402.
    Refused,
}

impl NpmPublishRefusal {
    /// What LPM says about the refusal.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The refusal a registry's `status`, `headers` and `body` make.
    #[cfg(test)]
    pub(crate) fn for_test(
        status: u16,
        headers: &reqwest::header::HeaderMap,
        body: serde_json::Value,
    ) -> Self {
        handle_npm_response_body(
            reqwest::StatusCode::from_u16(status).expect("a valid status"),
            headers,
            body,
            &[],
            "plain-pkg",
            "1.0.0",
            std::time::Instant::now(),
        )
        .refusal
        .expect("a non-success status is a refusal")
    }

    /// The refusal as the error a publish reports, under the code its
    /// status means.
    pub(crate) fn to_error(&self) -> LpmError {
        self.error_with_message(self.message.clone())
    }

    /// The refusal under the code its status means, described by
    /// `message`, which a rate limit with a wait shows as a warning, since
    /// its error carries no message.
    pub(crate) fn error_with_message(&self, message: String) -> LpmError {
        match self.kind {
            NpmRefusalKind::VersionExists => LpmError::VersionExists(message),
            NpmRefusalKind::AuthRequired => LpmError::CredentialRequired(message),
            NpmRefusalKind::Forbidden => LpmError::Forbidden(message),
            NpmRefusalKind::NotFound => LpmError::NotFound(message),
            NpmRefusalKind::RateLimited { retry_after_secs } => {
                crate::outbound_http::rate_limit_error(retry_after_secs, message)
            }
            NpmRefusalKind::RegistryFailed => LpmError::Registry(message),
            NpmRefusalKind::Refused => LpmError::Publish(message),
        }
    }
}

/// The command an npm publish runs for, as its second-factor errors name
/// it, with what to do when npm asks for a second factor the run can't ask
/// for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NpmPublishCommand {
    pub(crate) name: &'static str,
    pub(crate) otp_help: &'static str,
    pub(crate) browser_approval_help: &'static str,
}

const PUBLISH_OTP_HELP: &str = "Run the command in an interactive terminal, without `--json` or `--yes`, to enter npm's one-time password, or publish with an npm automation or granular access token that needs none. `--otp` codes go to lpm.dev only.";
const PUBLISH_BROWSER_APPROVAL_HELP: &str = "Run the command in an interactive terminal, without `--json` or `--yes`, to approve the publish in the browser, or publish with an npm automation or granular access token that needs no second factor.";

pub(crate) const NPM_PUBLISH_COMMAND: NpmPublishCommand = NpmPublishCommand {
    name: "lpm publish",
    otp_help: PUBLISH_OTP_HELP,
    browser_approval_help: PUBLISH_BROWSER_APPROVAL_HELP,
};

pub(crate) const NPM_RELEASE_PUBLISH_COMMAND: NpmPublishCommand = NpmPublishCommand {
    name: "lpm release publish",
    otp_help: PUBLISH_OTP_HELP,
    browser_approval_help: PUBLISH_BROWSER_APPROVAL_HELP,
};

/// Resolve the npm package name for publishing.
///
/// Priority: lpm.json `publish.npm.name` → package.json `name` → error if `@lpm.dev/`.
pub fn resolve_npm_name(
    pkg_json_name: &str,
    npm_config: Option<&NpmPublishConfig>,
) -> Result<String, LpmError> {
    // 1. Check lpm.json override
    if let Some(config) = npm_config
        && let Some(name) = &config.name
    {
        validate_npm_name(name)?;
        return Ok(name.clone());
    }

    // 2. Use package.json name if it's npm-compatible
    if pkg_json_name.starts_with("@lpm.dev/") {
        return Err(LpmError::Config(
            "cannot publish @lpm.dev/ name to npm. Set publish.npm.name in lpm.json.\n  \
				 Example: {\"publish\": {\"npm\": {\"name\": \"@scope/pkg\"}}}"
                .to_string(),
        ));
    }

    // 3. Validate npm name rules
    validate_npm_name(pkg_json_name)?;

    Ok(pkg_json_name.to_string())
}

/// Validate that a package name is valid for npm.
pub(crate) fn validate_npm_name(name: &str) -> Result<(), LpmError> {
    npm_name_problem(name).map_err(LpmError::InvalidPackageName)
}

/// Why `name` isn't a name npm takes for a new package, if it isn't.
pub(crate) fn npm_name_problem(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("npm package name cannot be empty".into());
    }
    if name.len() > 214 {
        return Err(format!(
            "npm package name too long ({} chars, max 214)",
            name.len()
        ));
    }
    if name.starts_with("@lpm.dev/") {
        return Err("npm package names cannot use the reserved @lpm.dev/ scope".into());
    }
    if matches!(name, "node_modules" | "favicon.ico") {
        return Err(format!("npm package name is reserved: \"{name}\""));
    }

    let (scope, package_name) = if let Some(scoped) = name.strip_prefix('@') {
        let Some((scope, package_name)) = scoped.split_once('/') else {
            return Err(format!(
                "npm scoped package name must contain one slash: \"{name}\""
            ));
        };
        if package_name.contains('/') {
            return Err(format!(
                "npm scoped package name must contain one slash: \"{name}\""
            ));
        }
        (Some(scope), package_name)
    } else if name.contains('/') {
        return Err(format!(
            "unscoped npm package name must not contain a slash: \"{name}\""
        ));
    } else {
        (None, name)
    };

    if let Some(scope) = scope {
        validate_npm_scope(scope, name)?;
    }
    validate_npm_package_component(package_name, name, scope.is_some())
}

fn validate_npm_scope(scope: &str, full_name: &str) -> Result<(), String> {
    if scope.is_empty() {
        return Err(format!(
            "npm package scope cannot be empty: \"{full_name}\""
        ));
    }
    validate_npm_name_case(scope, full_name)?;
    if !scope.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.' | b'_' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
    }) {
        return Err(format!(
            "npm package scope contains characters that are not URL-safe: \"{full_name}\""
        ));
    }
    Ok(())
}

fn validate_npm_package_component(
    component: &str,
    full_name: &str,
    is_scoped: bool,
) -> Result<(), String> {
    if component.is_empty() {
        return Err(format!("npm package name cannot be empty: \"{full_name}\""));
    }
    let invalid_leading_character = component
        .as_bytes()
        .first()
        .is_some_and(|byte| *byte == b'.' || !is_scoped && matches!(byte, b'-' | b'_'));
    if invalid_leading_character {
        return Err(format!(
            "npm package name has an invalid leading character: \"{full_name}\""
        ));
    }
    validate_npm_name_case(component, full_name)?;
    if !component
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(format!(
            "npm package name contains characters that are invalid for new packages: \"{full_name}\""
        ));
    }
    Ok(())
}

fn validate_npm_name_case(component: &str, full_name: &str) -> Result<(), String> {
    if component.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(format!(
            "npm package name must be lowercase: \"{full_name}\""
        ));
    }
    Ok(())
}

pub(crate) fn validate_npm_access(access: &str, source: &str) -> Result<(), LpmError> {
    if matches!(access, "public" | "restricted") {
        return Ok(());
    }
    Err(LpmError::Config(format!(
        "{source} must be \"public\" or \"restricted\""
    )))
}

pub(crate) fn validate_npm_tag(tag: &str) -> Result<(), LpmError> {
    match npm_dist_tag_problem(tag) {
        Some(problem) => Err(LpmError::Config(format!("publish.npm.tag {problem}"))),
        None => Ok(()),
    }
}

/// Why `tag` isn't a dist-tag npm takes, if it isn't.
pub(crate) fn npm_dist_tag_problem(tag: &str) -> Option<&'static str> {
    let characters_are_url_safe = !tag.is_empty()
        && tag.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.' | b'_' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                )
        });
    if !characters_are_url_safe {
        return Some("must be a non-empty URL-safe dist-tag");
    }
    if lpm_semver::Version::parse(tag).is_ok() || lpm_semver::VersionReq::parse(tag).is_ok() {
        return Some("must not be a semantic version or range");
    }
    None
}

pub(crate) fn validate_npm_registry(registry: &str) -> Result<(), LpmError> {
    validate_npm_registry_setting(registry, "publish.npm.registry")
}

pub(crate) fn validate_npm_registry_setting(registry: &str, source: &str) -> Result<(), LpmError> {
    let parsed = reqwest::Url::parse(registry).map_err(|_| {
        LpmError::Config(format!(
            "{source} must be a valid HTTPS URL (got \"remote-url\")"
        ))
    })?;
    let safe_origin = parsed.origin().ascii_serialization();
    let safe_origin = if safe_origin == "null" {
        "remote-url"
    } else {
        &safe_origin
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LpmError::Config(format!(
            "{source} must not contain credentials: \"{safe_origin}\""
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(LpmError::Config(format!(
            "{source} must not contain a query or fragment: \"{safe_origin}\""
        )));
    }
    if registry_may_receive_credentials(&parsed) {
        return Ok(());
    }
    Err(LpmError::Config(format!(
        "{source} requires HTTPS except for loopback development registries (got \"{safe_origin}\")"
    )))
}

/// Whether a registry at `url` may receive a publish credential: over
/// HTTPS, or over HTTP to a loopback host. The host is the one the URL
/// parser reads, as the request is sent, so `http://127.1:4873` is loopback
/// and `https:/npm.example.com` is `https://npm.example.com`.
fn registry_may_receive_credentials(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        || url.scheme() == "http" && url.host_str().is_some_and(lpm_common::is_loopback_host)
}

pub(crate) fn validate_npm_publish_config(
    npm_config: Option<&NpmPublishConfig>,
    validate_registry: bool,
) -> Result<(), LpmError> {
    let Some(config) = npm_config else {
        return Ok(());
    };
    if let Some(tag) = config.tag.as_deref() {
        validate_npm_tag(tag)?;
    }
    if validate_registry && let Some(registry) = config.registry.as_deref() {
        validate_npm_registry(registry)?;
    }
    Ok(())
}

/// Resolve the npm access level.
///
/// All packages default to "public".
/// lpm.json `publish.npm.access` overrides the default.
pub fn resolve_npm_access(_npm_name: &str, npm_config: Option<&NpmPublishConfig>) -> String {
    if let Some(config) = npm_config
        && let Some(access) = &config.access
    {
        return access.clone();
    }

    // npm default: all packages default to public (npm requires explicit for first scoped publish)
    "public".to_string()
}

/// Resolve the npm registry URL.
///
/// Project config may route npm-compatible publishing to another
/// HTTPS registry, but authentication for non-default registries is
/// resolved separately as registry-scoped auth.
pub fn resolve_npm_registry(npm_config: Option<&NpmPublishConfig>) -> String {
    let resolved = npm_config
        .and_then(|c| c.registry.as_deref())
        .unwrap_or(NPM_REGISTRY_URL)
        .to_string();
    if resolved.trim_end_matches('/') != NPM_REGISTRY_URL.trim_end_matches('/') {
        tracing::warn!(
            target_url = %crate::install_ui::safe_url_origin(&resolved),
            default_url = NPM_REGISTRY_URL,
            "publish.npm.registry overridden; registry-scoped auth is required for non-default npm registries",
        );
    }
    resolved
}

/// Resolve the npm dist-tag.
pub fn resolve_npm_tag(npm_config: Option<&NpmPublishConfig>) -> String {
    npm_config
        .and_then(|c| c.tag.as_deref())
        .unwrap_or("latest")
        .to_string()
}

pub(crate) fn build_npm_publish_preflight_client(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|error| {
            LpmError::Network(format!("failed to create npm metadata client: {error}"))
        })
}

pub(crate) async fn preflight_npm_publish_version_with_client(
    client: &reqwest::Client,
    token: &str,
    npm_name: &str,
    version: &str,
    tag_explicit: bool,
    registry_url: &str,
) -> Result<NpmPublishVersionPreflight, LpmError> {
    let current = lpm_semver::Version::parse(version)?;
    if current.is_prerelease() && !tag_explicit {
        return Err(prerelease_needs_a_tag());
    }

    validate_npm_publish_credential(token)?;
    validate_npm_registry_setting(registry_url, "npm publish preflight registry")?;
    let encoded_name = urlencoding::encode(npm_name);
    let registry_url = registry_url.trim_end_matches('/');
    let url = if tag_explicit {
        let encoded_version = urlencoding::encode(version);
        format!("{registry_url}/{encoded_name}/{encoded_version}")
    } else {
        format!("{registry_url}/{encoded_name}")
    };
    let accept = if tag_explicit {
        "application/json"
    } else {
        "application/vnd.npm.install-v1+json"
    };
    let response = web_auth::add_npm_web_auth_headers(
        client.get(url).header("accept", accept),
        web_auth::NPM_COMMAND_PUBLISH,
    )
    .bearer_auth(token)
    .send()
    .await
    .map_err(|error| {
        LpmError::Network(format!(
            "npm metadata preflight failed: {}",
            lpm_http::display_error(&error)
        ))
    })?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(NpmPublishVersionPreflight::Available);
    }
    let headers = response.headers().clone();
    let response_cap = if tag_explicit {
        NPM_VERSION_DOCUMENT_RESPONSE_MAX_BYTES
    } else {
        NPM_METADATA_RESPONSE_MAX_BYTES
    };
    let body = lpm_http::read_body_capped(response, response_cap)
        .await
        .map_err(|error| crate::outbound_http::body_error("npm metadata preflight ", &error))?;
    if !status.is_success() {
        return Err(crate::outbound_http::refusal_error(
            status,
            &headers,
            format!("npm metadata preflight failed with HTTP {status}"),
        ));
    }
    let body = lpm_common::strip_utf8_bom_bytes(&body);
    if tag_explicit {
        let metadata: NpmPublishVersionSummary =
            serde_json::from_slice(body).map_err(|error| preflight_answer_invalid(&error))?;
        validate_npm_version_document_identity(&metadata, npm_name, version)?;
        return Ok(NpmPublishVersionPreflight::AlreadyPublished);
    }

    let metadata = parse_npm_publish_packument(body, version)
        .map_err(|error| preflight_answer_invalid(&error))?;
    evaluate_npm_publish_packument(metadata, npm_name, version)
}

/// npm's preflight answer that didn't decode, described without the values
/// the decoder quotes, which repeat whatever the answer held.
fn preflight_answer_invalid(error: &serde_json::Error) -> LpmError {
    LpmError::Registry(format!(
        "npm metadata preflight returned invalid JSON: {}",
        lpm_registry::json_error_without_values(error)
    ))
}

fn parse_npm_publish_packument(
    body: &[u8],
    requested_version: &str,
) -> Result<NpmPublishPackumentEvaluation, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let metadata = NpmPublishPackumentSeed { requested_version }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(metadata)
}

fn evaluate_npm_publish_packument(
    metadata: NpmPublishPackumentEvaluation,
    npm_name: &str,
    version: &str,
) -> Result<NpmPublishVersionPreflight, LpmError> {
    if metadata.name != npm_name {
        return Err(unexpected_npm_metadata_identity(npm_name, &metadata.name));
    }
    if let Some(version_metadata) = metadata.requested_version {
        let version_metadata = version_metadata.ok_or_else(|| {
            LpmError::Registry(format!(
                "npm metadata for {npm_name}@{version} contains an invalid version document"
            ))
        })?;
        validate_npm_version_document_identity(&version_metadata, npm_name, version)?;
        return Ok(NpmPublishVersionPreflight::AlreadyPublished);
    }
    reject_implicit_latest_downgrade(metadata.highest_stable_version.into_iter(), version)?;
    Ok(NpmPublishVersionPreflight::Available)
}

fn validate_npm_publish_credential(token: &str) -> Result<(), LpmError> {
    if token.starts_with("lpm_") {
        return Err(LpmError::Config(
            "refusing an LPM credential for an npm-compatible registry".into(),
        ));
    }
    Ok(())
}

fn unexpected_npm_metadata_identity(expected: &str, actual: &str) -> LpmError {
    LpmError::Registry(format!(
        "npm metadata returned an unexpected package (expected '{expected}', received '{actual}')"
    ))
}

fn validate_npm_version_document_identity(
    metadata: &NpmPublishVersionSummary,
    npm_name: &str,
    version: &str,
) -> Result<(), LpmError> {
    if metadata.name.as_deref() != Some(npm_name) || metadata.version.as_deref() != Some(version) {
        return Err(LpmError::Registry(format!(
            "npm metadata returned an unexpected version identity for {npm_name}@{version}"
        )));
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct NpmVersionPolicyMetadata {
    name: Option<String>,
    versions: Option<std::collections::HashMap<String, NpmVersionPolicyVersion>>,
}

#[derive(Debug, serde::Deserialize)]
struct NpmVersionPolicyVersion {
    name: Option<String>,
    version: Option<String>,
    deprecated: Option<serde_json::Value>,
}

pub(crate) fn enforce_npm_version_policy(
    metadata: &NpmVersionPolicyMetadata,
    npm_name: &str,
    version: &str,
    tag_explicit: bool,
) -> Result<(), LpmError> {
    let actual_name = metadata
        .name
        .as_deref()
        .ok_or_else(|| LpmError::Registry("npm metadata is missing package identity".into()))?;
    if actual_name != npm_name {
        return Err(unexpected_npm_metadata_identity(npm_name, actual_name));
    }
    let versions = metadata.versions.as_ref().ok_or_else(|| {
        LpmError::Registry(format!(
            "npm metadata for {npm_name} is missing published versions"
        ))
    })?;

    if let Some(version_metadata) = versions.get(version) {
        let actual_version_name = version_metadata.name.as_deref();
        let actual_version = version_metadata.version.as_deref();
        if actual_version_name != Some(npm_name) || actual_version != Some(version) {
            return Err(LpmError::Registry(format!(
                "npm metadata returned an unexpected version identity for {npm_name}@{version}"
            )));
        }
        return Err(LpmError::VersionExists(format!(
            "version {version} already exists on npm for {npm_name}"
        )));
    }

    let current = lpm_semver::Version::parse(version)?;
    if current.is_prerelease() && !tag_explicit {
        return Err(prerelease_needs_a_tag());
    }
    if tag_explicit {
        return Ok(());
    }

    reject_implicit_latest_downgrade(
        versions
            .iter()
            .filter(|(_, data)| {
                !data
                    .deprecated
                    .as_ref()
                    .is_some_and(serde_json::Value::is_string)
            })
            .filter_map(|(published_version, _)| lpm_semver::Version::parse(published_version).ok())
            .filter(|published_version| !published_version.is_prerelease()),
        version,
    )
}

fn reject_implicit_latest_downgrade(
    published_versions: impl Iterator<Item = lpm_semver::Version>,
    version: &str,
) -> Result<(), LpmError> {
    let current = lpm_semver::Version::parse(version)?;
    if let Some(highest) = published_versions
        .filter(|published_version| !published_version.is_prerelease())
        .max()
        && highest >= current
    {
        return Err(LpmError::Publish(format!(
            "Cannot implicitly apply the \"latest\" tag because previously published version {highest} is higher than the new version {version}. Set publish.npm.tag, or use --tag with `lpm stage publish`."
        )));
    }
    Ok(())
}

fn prerelease_needs_a_tag() -> LpmError {
    LpmError::Publish(
        "You must specify a tag when publishing a prerelease version. Set publish.npm.tag, or use --tag with `lpm stage publish`.".into(),
    )
}

/// Publish a package to the npm registry, over a client with `tls`'s
/// `.npmrc` TLS settings for `registry_url`.
///
/// Handles OTP detection and retry, npm-specific error codes.
#[allow(clippy::too_many_arguments)]
pub async fn publish_to_npm(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    npm_name: &str,
    version: &str,
    version_data: &serde_json::Value,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &crate::commands::publish_common::TarballHashes,
    provenance_attachment: Option<&NpmProvenanceAttachment>,
    access: &str,
    tag: &str,
    registry_url: &str,
    otp_preempt: bool,
    json_output: bool,
    yes: bool,
    command: NpmPublishCommand,
) -> Result<NpmPublishResult, LpmError> {
    publish_to_npm_impl(
        token,
        npm_name,
        version,
        version_data,
        tarball_data,
        tarball_hashes,
        provenance_attachment,
        access,
        tag,
        registry_url,
        otp_preempt,
        json_output,
        yes,
        command,
        NpmPublishRuntime::production(),
        NpmPublishClientSource::Build(tls),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_to_npm_with_clients(
    clients: &NpmRegistryClients,
    token: &str,
    npm_name: &str,
    version: &str,
    version_data: &serde_json::Value,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &crate::commands::publish_common::TarballHashes,
    provenance_attachment: Option<&NpmProvenanceAttachment>,
    access: &str,
    tag: &str,
    registry_url: &str,
    otp_preempt: bool,
    json_output: bool,
    yes: bool,
    command: NpmPublishCommand,
) -> Result<NpmPublishResult, LpmError> {
    publish_to_npm_impl(
        token,
        npm_name,
        version,
        version_data,
        tarball_data,
        tarball_hashes,
        provenance_attachment,
        access,
        tag,
        registry_url,
        otp_preempt,
        json_output,
        yes,
        command,
        NpmPublishRuntime::production(),
        NpmPublishClientSource::Shared(clients),
    )
    .await
}

type NpmClientBuild =
    Box<dyn Fn(reqwest::ClientBuilder) -> Result<reqwest::Client, LpmError> + Send + Sync>;

/// HTTP clients for npm-compatible registries, one per origin, each built
/// on first use with that registry's `.npmrc` TLS settings, so a release
/// reuses connections across its packages without one registry's
/// certificate authority deciding another's trust. As the client provider
/// for redirects, it gives each hop the client for the hop's own origin, so
/// a redirect never carries one registry's client certificate to another.
pub(crate) struct NpmRegistryClients {
    tls: lpm_registry::RegistryClient,
    build: NpmClientBuild,
    clients: tokio::sync::Mutex<std::collections::HashMap<String, reqwest::Client>>,
}

impl NpmRegistryClients {
    pub(crate) fn new(
        tls: &lpm_registry::RegistryClient,
        build: impl Fn(reqwest::ClientBuilder) -> Result<reqwest::Client, LpmError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            tls: tls.clone_with_config(),
            build: Box::new(build),
            clients: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The release's shared npm publish clients.
    pub(crate) fn for_publishing(tls: &lpm_registry::RegistryClient) -> Self {
        Self::new(tls, |builder| {
            build_npm_publish_request_client(builder, Duration::from_secs(600))
        })
    }

    pub(crate) fn tls(&self) -> &lpm_registry::RegistryClient {
        &self.tls
    }

    pub(crate) async fn for_registry(
        &self,
        registry_url: &str,
    ) -> Result<reqwest::Client, LpmError> {
        let origin = reqwest::Url::parse(registry_url).map_or_else(
            |_| registry_url.to_string(),
            |url| url.origin().ascii_serialization(),
        );
        let mut clients = self.clients.lock().await;
        if let Some(client) = clients.get(&origin) {
            return Ok(client.clone());
        }
        let client = (self.build)(self.tls.tls_client_builder_for(registry_url).await?)?;
        clients.insert(origin, client.clone());
        Ok(client)
    }
}

impl lpm_http::ReplayableHttpClientProvider for NpmRegistryClients {
    type Error = LpmError;

    fn client_for_url(
        &self,
        url: &reqwest::Url,
    ) -> impl std::future::Future<Output = Result<reqwest::Client, Self::Error>> + Send {
        self.for_registry(url.as_str())
    }
}

/// Where an npm publish gets its HTTP client.
#[derive(Clone, Copy)]
enum NpmPublishClientSource<'a> {
    /// A release's clients, shared across its packages.
    Shared(&'a NpmRegistryClients),
    /// Built for this publish with the registry client's `.npmrc` TLS
    /// settings.
    Build(&'a lpm_registry::RegistryClient),
}

impl NpmPublishClientSource<'_> {
    fn tls(&self) -> &lpm_registry::RegistryClient {
        match self {
            Self::Shared(clients) => clients.tls(),
            Self::Build(tls) => tls,
        }
    }
}

#[derive(Clone, Copy)]
struct NpmPublishRuntime {
    allow_http: bool,
    interactive: Option<bool>,
    open_browser: bool,
    web_auth_timeout: Duration,
    web_auth_poll_interval: Duration,
}

impl NpmPublishRuntime {
    fn production() -> Self {
        Self {
            allow_http: false,
            interactive: None,
            open_browser: true,
            web_auth_timeout: Duration::from_secs(5 * 60),
            web_auth_poll_interval: Duration::from_secs(1),
        }
    }

    #[cfg(test)]
    fn test() -> Self {
        Self {
            allow_http: true,
            interactive: Some(true),
            open_browser: false,
            web_auth_timeout: Duration::from_secs(1),
            web_auth_poll_interval: Duration::from_millis(1),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_to_npm_impl(
    token: &str,
    npm_name: &str,
    version: &str,
    version_data: &serde_json::Value,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &crate::commands::publish_common::TarballHashes,
    provenance_attachment: Option<&NpmProvenanceAttachment>,
    access: &str,
    tag: &str,
    registry_url: &str,
    otp_preempt: bool,
    json_output: bool,
    yes: bool,
    command: NpmPublishCommand,
    runtime: NpmPublishRuntime,
    clients: NpmPublishClientSource<'_>,
) -> Result<NpmPublishResult, LpmError> {
    let start = std::time::Instant::now();

    validate_npm_publish_credential(token)?;

    if !runtime.allow_http
        && !reqwest::Url::parse(registry_url)
            .is_ok_and(|url| registry_may_receive_credentials(&url))
    {
        return Err(LpmError::Internal(format!(
            "refusing to publish to {} — credentials require HTTPS or HTTP loopback",
            crate::install_ui::safe_url_origin(registry_url)
        )));
    }

    let payload = build_npm_payload(
        registry_url,
        npm_name,
        version,
        version_data,
        crate::commands::publish_common::TarballRef {
            data: tarball_data,
            hashes: tarball_hashes,
        },
        access,
        NpmPayloadOptions {
            tag: Some(tag),
            provenance_attachment,
        },
    )?;

    // S3: Scale timeout based on tarball size
    let tarball_mb = tarball_data.len() as u64 / (1024 * 1024);
    let timeout_secs = std::cmp::min(60 + tarball_mb * 2, 600);
    let timeout = std::time::Duration::from_secs(timeout_secs);

    let owned_clients;
    let hop_clients = match clients {
        NpmPublishClientSource::Shared(shared) => shared,
        NpmPublishClientSource::Build(tls) => {
            owned_clients = NpmRegistryClients::new(tls, move |builder| {
                build_npm_publish_request_client(builder, timeout)
            });
            &owned_clients
        }
    };
    let client = &hop_clients.for_registry(registry_url).await?;

    let encoded_name = urlencoding::encode(npm_name);
    let registry_url = registry_url.trim_end_matches('/');
    let url = format!("{registry_url}/{encoded_name}");

    // Pre-emptive OTP prompt if configured
    let mut otp_code: Option<String> = None;
    if otp_preempt && !json_output && !yes {
        let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
        if is_tty {
            otp_code = Some(prompt_npm_otp()?);
        }
    }

    // First attempt
    let mut req = npm_publish_request(client, &url, &payload, token, timeout);
    if let Some(code) = &otp_code {
        req = req.header("npm-otp", code);
    }

    let response = execute_npm_publish_request(hop_clients, registry_url, req, &payload)
        .await
        .map_err(|e| crate::outbound_http::request_error("npm publish request failed", e))?;

    let status = response.status();
    let headers = response.headers().clone();

    // OTP required? (A4)
    if status == reqwest::StatusCode::UNAUTHORIZED {
        let body = response_json_or_empty(response).await?;
        if let Some(challenge) = web_auth::parse_web_auth_challenge_from_body(&body, registry_url) {
            if !can_handle_interactive_challenge(json_output, yes, runtime) {
                return Err(LpmError::BrowserApprovalUnavailable {
                    action: format!("npm publish of {npm_name}@{version}"),
                    help: command.browser_approval_help,
                });
            }

            let otp = web_auth::complete_web_auth_challenge(
                clients.tls(),
                &challenge,
                "publish",
                json_output,
                runtime.open_browser,
                runtime.web_auth_timeout,
                runtime.web_auth_poll_interval,
            )
            .await?;

            let retry_req =
                npm_publish_request(client, &url, &payload, token, timeout).header("npm-otp", &otp);

            let retry_response =
                execute_npm_publish_request(hop_clients, registry_url, retry_req, &payload)
                    .await
                    .map_err(|e| {
                        crate::outbound_http::request_error("npm publish retry failed", e)
                    })?;

            let secrets = [token, otp_code.as_deref().unwrap_or(""), otp.as_str()];
            return handle_npm_response(retry_response, &secrets, npm_name, version, start).await;
        }

        if is_otp_required(status, &headers) {
            if !can_handle_interactive_challenge(json_output, yes, runtime) {
                return Err(LpmError::OtpRequired {
                    command: command.name,
                    help: command.otp_help,
                });
            }

            if !json_output {
                output::warn("npm requires a one-time password");
            }

            let otp = prompt_npm_otp()?;

            // Retry with OTP header
            let retry_req =
                npm_publish_request(client, &url, &payload, token, timeout).header("npm-otp", &otp);

            let retry_response =
                execute_npm_publish_request(hop_clients, registry_url, retry_req, &payload)
                    .await
                    .map_err(|e| {
                        crate::outbound_http::request_error("npm publish retry failed", e)
                    })?;

            let secrets = [token, otp_code.as_deref().unwrap_or(""), otp.as_str()];
            return handle_npm_response(retry_response, &secrets, npm_name, version, start).await;
        }

        let secrets = [token, otp_code.as_deref().unwrap_or("")];
        return Ok(handle_npm_response_body(
            status, &headers, body, &secrets, npm_name, version, start,
        ));
    }

    let secrets = [token, otp_code.as_deref().unwrap_or("")];
    handle_npm_response(response, &secrets, npm_name, version, start).await
}

fn build_npm_publish_request_client(
    builder: reqwest::ClientBuilder,
    timeout: Duration,
) -> Result<reqwest::Client, LpmError> {
    #[cfg(any(debug_assertions, feature = "acceptance-test-hooks"))]
    if let Ok(path) = std::env::var(NPM_PUBLISH_CLIENT_BUILD_MARKER_ENV) {
        use std::io::Write as _;
        let mut marker = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(LpmError::Io)?;
        writeln!(marker, "build").map_err(LpmError::Io)?;
    }
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|e| LpmError::Network(format!("failed to create HTTP client: {e}")))
}

fn npm_publish_request(
    client: &reqwest::Client,
    url: &str,
    payload: &crate::commands::publish_common::PreparedPublishBody,
    token: &str,
    timeout: Duration,
) -> reqwest::RequestBuilder {
    web_auth::add_npm_web_auth_headers(client.put(url), web_auth::NPM_COMMAND_PUBLISH)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::CONTENT_LENGTH, payload.len())
        .timeout(timeout)
        .body(payload.request_body())
        .bearer_auth(token)
}

async fn execute_npm_publish_request(
    hop_clients: &NpmRegistryClients,
    registry_url: &str,
    request: reqwest::RequestBuilder,
    payload: &crate::commands::publish_common::PreparedPublishBody,
) -> Result<reqwest::Response, lpm_http::ReplayableRequestError<LpmError>> {
    let request = request
        .build()
        .map_err(lpm_http::ReplayableRequestError::request)?;
    let base = reqwest::Url::parse(registry_url).ok();
    let authorization_allowed = |url: &reqwest::Url| {
        base.as_ref()
            .is_some_and(|base| lpm_common::url_matches_base_scope(url, base))
    };
    lpm_http::send_with_replayable_redirects_and_authorization_scope(
        hop_clients,
        request,
        Some(payload.replayable()),
        Some(&authorization_allowed),
    )
    .await
}

/// Handle npm publish response, mapping HTTP status codes to clear errors.
async fn handle_npm_response(
    response: reqwest::Response,
    secrets: &[&str],
    npm_name: &str,
    version: &str,
    start: std::time::Instant,
) -> Result<NpmPublishResult, LpmError> {
    let status = response.status();
    let headers = response.headers().clone();
    let body = response_json_or_empty(response).await?;

    Ok(handle_npm_response_body(
        status, &headers, body, secrets, npm_name, version, start,
    ))
}

fn handle_npm_response_body(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: serde_json::Value,
    secrets: &[&str],
    npm_name: &str,
    version: &str,
    start: std::time::Instant,
) -> NpmPublishResult {
    let duration = start.elapsed();
    if status.is_success() {
        return NpmPublishResult {
            refusal: None,
            duration,
        };
    }

    let raw_error = body.get("error").and_then(|e| e.as_str()).unwrap_or("");
    let names_this_version = matches!(status.as_u16(), 403 | 409)
        && refusal_says_version_is_published(&body, raw_error, version);
    let error_msg = crate::outbound_http::server_text(raw_error, secrets);
    let version_exists = || format!("version {version} already exists on npm for {npm_name}");
    let (kind, message) = match status.as_u16() {
        401 => (
            NpmRefusalKind::AuthRequired,
            "check token permissions. Run `lpm login --npm`".to_string(),
        ),
        404 => (
            NpmRefusalKind::NotFound,
            "this usually means the auth token is missing or invalid. Run `lpm login --npm`"
                .to_string(),
        ),
        402 => (
            NpmRefusalKind::Refused,
            "npm requires a paid plan for private packages. Publish with `access: \"public\"` or upgrade your npm plan.".to_string(),
        ),
        403 | 409 if names_this_version => (NpmRefusalKind::VersionExists, version_exists()),
        403 => (
            NpmRefusalKind::Forbidden,
            format!(
                "token may lack publish permission. Create a granular token at npmjs.com/settings/tokens.\n  npm says: {error_msg}"
            ),
        ),
        409 => (
            NpmRefusalKind::Refused,
            format!("publish failed (HTTP {status}): {error_msg}"),
        ),
        429 => (
            NpmRefusalKind::RateLimited {
                retry_after_secs: crate::outbound_http::retry_after_secs(headers),
            },
            "npm rate limit exceeded. Wait and try again.".to_string(),
        ),
        400 => (NpmRefusalKind::Refused, format!("bad request: {error_msg}")),
        500..=599 => (
            NpmRefusalKind::RegistryFailed,
            format!("publish failed (HTTP {status}): {error_msg}"),
        ),
        _ => (
            NpmRefusalKind::Refused,
            format!("publish failed (HTTP {status}): {error_msg}"),
        ),
    };

    NpmPublishResult {
        refusal: Some(NpmPublishRefusal { kind, message }),
        duration,
    }
}

/// Whether npm's refusal says that `version` itself is already published:
/// npm's `EPUBLISHCONFLICT` code, or its words for a duplicate together
/// with the version. A refusal that says less, such as a provenance policy
/// ("new versions of this package must be published with provenance") or a
/// write conflict, isn't one, since an idempotent release skips a version
/// that is.
fn refusal_says_version_is_published(body: &serde_json::Value, error: &str, version: &str) -> bool {
    const DUPLICATE_PHRASES: [&str; 4] = [
        "previously published",
        "cannot publish over",
        "already exists",
        "already published",
    ];
    if body
        .get("code")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|code| code.eq_ignore_ascii_case("EPUBLISHCONFLICT"))
    {
        return true;
    }
    let error = error.to_ascii_lowercase();
    DUPLICATE_PHRASES
        .iter()
        .any(|phrase| error.contains(phrase))
        && names_version(&error, &version.to_ascii_lowercase())
}

/// Whether `text` names `version` whole, not as part of another version
/// such as `11.0.0` or `1.0.0-beta.1`. A sentence's closing `.` may follow.
fn names_version(text: &str, version: &str) -> bool {
    let continues_version =
        |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+' | '_');
    text.match_indices(version).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let mut after = text[start + version.len()..].chars();
        let starts_whole = before.is_none_or(|ch| !continues_version(ch));
        let ends_whole = match after.next() {
            None => true,
            Some('.') => after.next().is_none_or(|ch| !continues_version(ch)),
            Some(ch) => !continues_version(ch),
        };
        starts_whole && ends_whole
    })
}

async fn response_json_or_empty(
    response: reqwest::Response,
) -> Result<serde_json::Value, LpmError> {
    let body = lpm_http::read_body_capped(response, NPM_PUBLISH_RESPONSE_MAX_BYTES)
        .await
        .map_err(|error| crate::outbound_http::body_error("npm publish response ", &error))?;
    Ok(
        serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&body))
            .unwrap_or_else(|_| serde_json::json!({})),
    )
}

fn can_handle_interactive_challenge(
    json_output: bool,
    yes: bool,
    runtime: NpmPublishRuntime,
) -> bool {
    if json_output || yes {
        return false;
    }
    runtime
        .interactive
        .unwrap_or_else(web_auth::terminal_is_interactive)
}

/// Prompt the user for an npm OTP code.
pub(crate) fn prompt_npm_otp() -> Result<String, LpmError> {
    let code: String = cliclack::input("npm one-time password")
        .validate(|input: &String| {
            if input.len() == 6 && input.chars().all(|c| c.is_ascii_digit()) {
                Ok(())
            } else {
                Err("Must be a 6-digit code")
            }
        })
        .interact()
        .map_prompt_err(LpmError::Io)?;
    Ok(code)
}

/// Detect if an HTTP response indicates OTP is required.
pub(crate) fn is_otp_required(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> bool {
    status == reqwest::StatusCode::UNAUTHORIZED
        && headers
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("otp"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::sync::Arc;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn resolve_npm_name_with_config_override() {
        let config = NpmPublishConfig {
            name: Some("@tolga/highlight".into()),
            ..Default::default()
        };
        let name = resolve_npm_name("@lpm.dev/neo.highlight", Some(&config)).unwrap();
        assert_eq!(name, "@tolga/highlight");
    }

    #[test]
    fn resolve_npm_name_plain_package_json() {
        let name = resolve_npm_name("my-package", None).unwrap();
        assert_eq!(name, "my-package");
    }

    #[test]
    fn resolve_npm_name_rejects_lpm_prefix() {
        let result = resolve_npm_name("@lpm.dev/owner.pkg", None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("publish.npm.name"));
    }

    #[test]
    fn validate_npm_name_rejects_uppercase() {
        let result = validate_npm_name("MyPackage");
        assert!(result.is_err());
    }

    #[test]
    fn validate_npm_name_rejects_too_long() {
        let long_name = "a".repeat(215);
        let result = validate_npm_name(&long_name);
        assert!(result.is_err());
    }

    #[test]
    fn validate_npm_name_rejects_malformed_scope_and_slash_shapes() {
        for name in ["@/pkg", "@Scope/pkg", "foo/bar"] {
            assert!(validate_npm_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn validate_npm_name_rejects_reserved_names_and_lpm_scope() {
        for name in ["node_modules", "favicon.ico", "@lpm.dev/owner.package"] {
            assert!(validate_npm_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn validate_npm_name_matches_new_package_leading_character_rules() {
        assert!(validate_npm_name("-pkg").is_err());
        assert!(validate_npm_name("@scope/_pkg").is_ok());
        assert!(validate_npm_name("@scope/-pkg").is_ok());
    }

    #[test]
    fn resolve_npm_name_validates_config_override() {
        let config = NpmPublishConfig {
            name: Some("@/pkg".into()),
            ..Default::default()
        };

        assert!(resolve_npm_name("valid-name", Some(&config)).is_err());
    }

    #[test]
    fn validate_npm_name_allows_valid() {
        assert!(validate_npm_name("my-package").is_ok());
        assert!(validate_npm_name("pkg123").is_ok());
        assert!(validate_npm_name("my.package").is_ok());
        assert!(validate_npm_name("my_package").is_ok());
    }

    #[test]
    fn resolve_npm_access_defaults() {
        assert_eq!(resolve_npm_access("@scope/pkg", None), "public");
        assert_eq!(resolve_npm_access("my-pkg", None), "public");
    }

    #[test]
    fn resolve_npm_access_with_config() {
        let config = NpmPublishConfig {
            access: Some("restricted".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_npm_access("@scope/pkg", Some(&config)),
            "restricted"
        );
    }

    #[test]
    fn validate_npm_access_rejects_unknown_value() {
        let error = validate_npm_access("private", "publish.npm.access").unwrap_err();

        assert!(error.to_string().contains("publish.npm.access"));
    }

    #[test]
    fn validate_npm_access_names_the_field_without_its_value() {
        let error = validate_npm_access("npm_AccessTokenPastedByMistake", "publish.npm.access")
            .unwrap_err();

        let message = error.to_string();
        assert!(
            !message.contains("npm_AccessToken"),
            "value echoed: {message}"
        );
        assert!(
            message.contains("publish.npm.access")
                && message.contains("\"public\"")
                && message.contains("\"restricted\""),
            "{message}"
        );
        assert_eq!(error.error_code(), "config", "{error}");
    }

    #[test]
    fn validate_npm_tag_matches_npm_package_arg_rules() {
        assert!(validate_npm_tag("1.2.3").is_err());
        assert!(validate_npm_tag("bad tag").is_err());
        assert!(validate_npm_tag("next").is_ok());
        for tag in ["-canary", "_next", "~beta", "release!", "release(test)"] {
            assert!(validate_npm_tag(tag).is_ok(), "{tag}");
        }
    }

    #[test]
    fn validate_npm_tag_names_the_field_and_rule_without_the_value() {
        let error =
            validate_npm_tag("https://user:npm_TagTokenPastedByMistake@example.test").unwrap_err();

        let message = error.to_string();
        assert!(!message.contains("npm_TagToken"), "value echoed: {message}");
        assert!(!message.contains("example.test"), "value echoed: {message}");
        assert!(
            message.contains("publish.npm.tag") && message.contains("URL-safe dist-tag"),
            "{message}"
        );
        assert_eq!(error.error_code(), "config", "{error}");
    }

    #[test]
    fn validate_npm_registry_allows_https_and_loopback_http_only() {
        assert!(validate_npm_registry("https://registry.example.test/npm").is_ok());
        assert!(validate_npm_registry("http://127.0.0.1:4873").is_ok());
        assert!(validate_npm_registry("http://registry.example.test/npm").is_err());
    }

    #[tokio::test]
    async fn publish_to_npm_sends_to_every_registry_spelling_its_validation_accepts() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let port = server.address().port();
        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);

        for registry in [
            format!("http://127.1:{port}"),
            format!("http:/127.0.0.1:{port}"),
            format!("http:127.0.0.1:{port}"),
        ] {
            validate_npm_registry(&registry).expect("the registry setting is accepted");

            let published = publish_to_npm_impl(
                "npm_token",
                "plain-pkg",
                "1.0.0",
                &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
                &tarball,
                &hashes,
                None,
                "public",
                "latest",
                &registry,
                false,
                false,
                false,
                NPM_PUBLISH_COMMAND,
                NpmPublishRuntime::production(),
                NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
            )
            .await;

            assert!(
                published
                    .as_ref()
                    .is_ok_and(|result| result.refusal.is_none()),
                "{registry}: {published:?}"
            );
        }
    }

    #[tokio::test]
    async fn npm_metadata_preflight_decode_errors_never_quote_the_answer() {
        let secret = "npm_PreflightSecretEchoedByAProxy";
        for (tag_explicit, route, body) in [
            (
                true,
                "/plain-pkg/1.0.0",
                serde_json::json!(format!("Bearer {secret}")),
            ),
            (
                false,
                "/plain-pkg",
                serde_json::json!(format!("Bearer {secret}")),
            ),
            (
                false,
                "/plain-pkg",
                serde_json::json!({ "name": "plain-pkg", "versions": format!("Bearer {secret}") }),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&server)
                .await;
            let client = build_npm_publish_preflight_client(lpm_http::client_builder()).unwrap();

            let error = preflight_npm_publish_version_with_client(
                &client,
                "npm-token",
                "plain-pkg",
                "1.0.0",
                tag_explicit,
                &server.uri(),
            )
            .await
            .expect_err("a malformed answer must fail")
            .to_string();

            assert!(!error.contains(secret), "{body}: {error}");
            assert!(error.contains("invalid JSON"), "{body}: {error}");
        }
    }

    #[tokio::test]
    async fn publish_to_npm_rejects_an_lpm_credential_without_panicking() {
        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);

        let error = publish_to_npm_impl(
            "lpm_not_an_npm_token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            "http://127.0.0.1:9",
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect_err("an LPM credential must be rejected");

        assert!(error.to_string().contains("refusing an LPM credential"));
    }

    #[tokio::test]
    async fn explicit_tag_preflight_requests_an_exact_json_version_document() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plain-pkg/1.0.0"))
            .and(header("accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "plain-pkg",
                "version": "1.0.0"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = build_npm_publish_preflight_client(lpm_http::client_builder()).unwrap();

        let outcome = preflight_npm_publish_version_with_client(
            &client,
            "npm-token",
            "plain-pkg",
            "1.0.0",
            true,
            &server.uri(),
        )
        .await
        .expect("exact-version preflight must succeed");

        assert_eq!(outcome, NpmPublishVersionPreflight::AlreadyPublished);
        server.verify().await;
    }

    #[tokio::test]
    async fn implicit_tag_preflight_rejects_a_packument_without_versions() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "plain-pkg"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = build_npm_publish_preflight_client(lpm_http::client_builder()).unwrap();

        let error = preflight_npm_publish_version_with_client(
            &client,
            "npm-token",
            "plain-pkg",
            "1.0.0",
            false,
            &server.uri(),
        )
        .await
        .expect_err("a missing versions field must fail closed");

        assert!(error.to_string().contains("versions"));
        server.verify().await;
    }

    #[test]
    fn implicit_packument_parser_retains_only_requested_and_highest_stable_versions() {
        let metadata = parse_npm_publish_packument(
            br#"{
                "name":"plain-pkg",
                "versions":{
                    "1.0.0":{"name":"plain-pkg","version":"1.0.0"},
                    "8.0.0":{"deprecated":"do not use"},
                    "7.0.0-beta.1":{},
                    "6.0.0":{},
                    "invalid":{}
                }
            }"#,
            "1.0.0",
        )
        .expect("parse compact npm packument evaluation");

        assert_eq!(metadata.name, "plain-pkg");
        let requested = metadata
            .requested_version
            .expect("requested version key")
            .expect("requested version document");
        assert_eq!(requested.name.as_deref(), Some("plain-pkg"));
        assert_eq!(requested.version.as_deref(), Some("1.0.0"));
        assert_eq!(
            metadata
                .highest_stable_version
                .expect("highest stable version")
                .to_string(),
            "6.0.0"
        );
    }

    #[test]
    fn otp_header_detection() {
        use reqwest::header::HeaderMap;

        let mut headers = HeaderMap::new();
        headers.insert("www-authenticate", "OTP".parse().unwrap());
        assert!(is_otp_required(reqwest::StatusCode::UNAUTHORIZED, &headers));

        // No OTP header
        let empty_headers = HeaderMap::new();
        assert!(!is_otp_required(
            reqwest::StatusCode::UNAUTHORIZED,
            &empty_headers
        ));

        // Wrong status
        assert!(!is_otp_required(reqwest::StatusCode::FORBIDDEN, &headers));
    }

    #[tokio::test]
    async fn publish_to_npm_sends_web_auth_publish_headers() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("publish should succeed");

        assert!(result.refusal.is_none(), "{:?}", result.refusal);
        let requests = server.received_requests().await.unwrap();
        let publish_request = requests
            .iter()
            .find(|request| request.method.as_str() == "PUT")
            .expect("publish request should be recorded");
        assert_eq!(
            publish_request
                .headers
                .get(web_auth::NPM_AUTH_TYPE_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(web_auth::NPM_AUTH_TYPE_WEB)
        );
        assert_eq!(
            publish_request
                .headers
                .get(web_auth::NPM_COMMAND_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(web_auth::NPM_COMMAND_PUBLISH)
        );
    }

    #[tokio::test]
    async fn publish_to_npm_redacts_a_registry_reflection_of_its_bearer() {
        let token = "npm-publish-reflection-secret";
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": format!("submitted bearer was {token}"),
            })))
            .expect(1)
            .mount(&server)
            .await;
        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);

        let result = publish_to_npm_impl(
            token,
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("registry rejection is represented in the publish result");
        let refusal = result
            .refusal
            .expect("registry rejection must include an error");
        let error = refusal.message();

        assert!(
            !error.contains(token),
            "reflected bearer leaked through the error: {error}"
        );
        assert!(error.contains("<redacted>"));
    }

    #[tokio::test]
    async fn publish_to_npm_replays_exact_put_body_across_same_origin_307() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", "/redirected-publish"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/redirected-publish"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let tarball = Arc::new(b"redirected-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("same-origin 307 should replay npm publish");

        assert!(result.refusal.is_none(), "{:?}", result.refusal);
        let requests = server.received_requests().await.unwrap();
        let publish_requests = requests
            .iter()
            .filter(|request| request.method.as_str() == "PUT")
            .collect::<Vec<_>>();
        assert_eq!(publish_requests.len(), 2);
        assert_eq!(publish_requests[0].body, publish_requests[1].body);
        assert_eq!(
            publish_requests[1]
                .headers
                .get("content-length")
                .and_then(|value| value.to_str().ok()),
            Some(publish_requests[1].body.len().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn publish_to_npm_strips_bearer_and_otp_across_cross_origin_303() {
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/capture"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&target)
            .await;

        let redirector = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "web-otp-token"
            })))
            .mount(&redirector)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .and(header("npm-otp", "web-otp-token"))
            .respond_with(
                ResponseTemplate::new(303)
                    .insert_header("location", format!("{}/capture", target.uri())),
            )
            .with_priority(1)
            .mount(&redirector)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "authUrl": format!("{}/auth", redirector.uri()),
                "doneUrl": format!("{}/done", redirector.uri())
            })))
            .with_priority(2)
            .mount(&redirector)
            .await;

        let tarball = Arc::new(b"redirected-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &redirector.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("cross-origin 303 should complete without forwarding credentials");

        assert!(result.refusal.is_none(), "{:?}", result.refusal);
        let requests = target.received_requests().await.unwrap();
        let redirected = requests.first().expect("redirect target request");
        assert!(redirected.headers.get("authorization").is_none());
        assert!(redirected.headers.get("x-otp").is_none());
        assert!(redirected.headers.get("npm-otp").is_none());
    }

    #[tokio::test]
    async fn publish_to_npm_rejects_oversized_response_body() {
        const RESPONSE_CAP: usize = 10 * 1024 * 1024;
        let server = MockServer::start().await;
        let mut body = String::with_capacity(RESPONSE_CAP + 32);
        body.push_str(r#"{"padding":""#);
        body.extend(std::iter::repeat_n('x', RESPONSE_CAP));
        body.push_str(r#""}"#);
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(
                ResponseTemplate::new(201).set_body_raw(body.into_bytes(), "application/json"),
            )
            .mount(&server)
            .await;

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let error = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect_err("oversized npm response must be rejected");

        assert!(error.to_string().contains("exceeds cap"));
    }

    #[tokio::test]
    async fn publish_to_npm_attaches_explicit_sigstore_bundle() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let provenance = NpmProvenanceAttachment {
            media_type: "application/vnd.dev.sigstore.bundle+json;version=0.2".into(),
            data: r#"{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.2"}"#.into(),
        };

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            Some(&provenance),
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("publish should succeed");

        assert!(result.refusal.is_none(), "{:?}", result.refusal);
        let requests = server.received_requests().await.unwrap();
        let publish_request = requests
            .iter()
            .find(|request| request.method.as_str() == "PUT")
            .expect("publish request should be recorded");
        let payload: serde_json::Value = serde_json::from_slice(&publish_request.body).unwrap();
        let attachment = &payload["_attachments"]["plain-pkg-1.0.0.sigstore"];
        assert_eq!(attachment["content_type"], provenance.media_type.as_ref());
        assert_eq!(attachment["data"], provenance.data.as_ref());
        assert_eq!(attachment["length"], provenance.data.len());
    }

    #[tokio::test]
    async fn publish_to_npm_retries_with_web_auth_otp_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "web-otp-token",
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .and(header("npm-otp", "web-otp-token"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "authUrl": format!("{}/auth", server.uri()),
                "doneUrl": format!("{}/done", server.uri()),
            })))
            .with_priority(2)
            .mount(&server)
            .await;

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("publish should complete after web-auth OTP retry");

        assert!(result.refusal.is_none(), "{:?}", result.refusal);
        let requests = server.received_requests().await.unwrap();
        let publish_requests: Vec<_> = requests
            .iter()
            .filter(|request| request.method.as_str() == "PUT")
            .collect();
        assert_eq!(publish_requests.len(), 2);
        assert_eq!(publish_requests[0].body, publish_requests[1].body);
        let payload: serde_json::Value = serde_json::from_slice(&publish_requests[0].body).unwrap();
        let encoded = payload["_attachments"]["plain-pkg-1.0.0.tgz"]["data"]
            .as_str()
            .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
            b"fake-tarball"
        );
        assert_eq!(
            publish_requests[1]
                .headers
                .get("npm-otp")
                .and_then(|value| value.to_str().ok()),
            Some("web-otp-token")
        );
        for request in publish_requests {
            assert_eq!(
                request
                    .headers
                    .get(web_auth::NPM_AUTH_TYPE_HEADER)
                    .and_then(|value| value.to_str().ok()),
                Some(web_auth::NPM_AUTH_TYPE_WEB)
            );
            assert_eq!(
                request
                    .headers
                    .get(web_auth::NPM_COMMAND_HEADER)
                    .and_then(|value| value.to_str().ok()),
                Some(web_auth::NPM_COMMAND_PUBLISH)
            );
        }
    }

    #[tokio::test]
    async fn publish_to_npm_preserves_classic_otp_noninteractive_error() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("www-authenticate", "OTP")
                    .set_body_json(serde_json::json!({})),
            )
            .mount(&server)
            .await;

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let err = publish_to_npm_impl(
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            true,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(
                err,
                LpmError::OtpRequired {
                    command: "lpm publish",
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
        let help = miette::Diagnostic::help(&err).unwrap().to_string();
        assert!(
            help.contains("`--otp` codes go to lpm.dev only"),
            "help must not send the npm code to --otp: {help}"
        );
    }

    #[tokio::test]
    async fn npm_publish_reflected_otp_and_web_auth_proof_are_redacted_from_error() {
        let server = MockServer::start().await;
        let token_secret = "npm-publish-secret-token";
        let web_proof = "npm-web-auth-proof-secret";
        let auth_url = format!("{}/auth/start", server.uri());
        let done_url = format!("{}/auth/done", server.uri());

        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .and(header("npm-otp", web_proof))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("denied proof={web_proof} token={token_secret}")
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "authUrl": auth_url,
                "doneUrl": done_url,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/auth/done"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": web_proof,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tarball = Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = publish_to_npm_impl(
            token_secret,
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            "public",
            "latest",
            &server.uri(),
            false,
            false,
            false,
            NPM_PUBLISH_COMMAND,
            NpmPublishRuntime::test(),
            NpmPublishClientSource::Build(&lpm_registry::RegistryClient::new()),
        )
        .await
        .expect("403 returns structured publish failure");

        let refusal = result.refusal.expect("403 must carry error text");
        let error = refusal.message();
        assert!(!error.contains(web_proof), "web-auth proof leaked: {error}");
        assert!(!error.contains(token_secret), "token leaked: {error}");
        assert!(
            error.contains("<redacted>"),
            "expected redaction marker: {error}"
        );

        let direct = handle_npm_response_body(
            reqwest::StatusCode::BAD_REQUEST,
            &reqwest::header::HeaderMap::new(),
            serde_json::json!({ "error": "invalid otp 123456 for npm-publish-secret-token" }),
            &[token_secret, "123456"],
            "plain-pkg",
            "1.0.0",
            std::time::Instant::now(),
        );
        let direct_refusal = direct.refusal.expect("400 must carry error text");
        let direct_err = direct_refusal.message();
        assert!(!direct_err.contains("123456"), "OTP leaked: {direct_err}");
        assert!(
            !direct_err.contains(token_secret),
            "token leaked: {direct_err}"
        );
    }

    #[test]
    fn npm_publish_refusals_report_the_code_their_status_means() {
        let refusal = |status: u16, error: &str| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::RETRY_AFTER, "30".parse().unwrap());
            handle_npm_response_body(
                reqwest::StatusCode::from_u16(status).unwrap(),
                &headers,
                serde_json::json!({ "error": error }),
                &[],
                "plain-pkg",
                "1.0.0",
                std::time::Instant::now(),
            )
            .refusal
            .expect("a non-success status is a refusal")
            .to_error()
        };

        let cases = [
            (401, "", "auth_required"),
            (403, "You do not have permission", "forbidden"),
            (
                403,
                "You cannot publish over the previously published versions: 1.0.0.",
                "version_exists",
            ),
            (404, "", "not_found"),
            (409, "", "publish"),
            (429, "", "rate_limited"),
            (400, "invalid package", "publish"),
            (402, "", "publish"),
            (503, "unavailable", "registry"),
        ];
        for (status, error, code) in cases {
            let refused = refusal(status, error);
            assert_eq!(refused.error_code(), code, "{status}: {refused}");
        }
        assert!(matches!(
            refusal(429, ""),
            LpmError::RateLimited {
                retry_after_secs: 30
            }
        ));
        assert_eq!(
            refusal(
                403,
                "You cannot publish over the previously published versions: 1.0.0."
            )
            .to_string(),
            "version 1.0.0 already exists on npm for plain-pkg"
        );
    }

    #[test]
    fn npm_publish_refusal_is_version_exists_only_when_npm_says_this_version_is_a_duplicate() {
        let refusal = |status: u16, body: serde_json::Value| {
            handle_npm_response_body(
                reqwest::StatusCode::from_u16(status).unwrap(),
                &reqwest::header::HeaderMap::new(),
                body,
                &[],
                "plain-pkg",
                "1.0.0",
                std::time::Instant::now(),
            )
            .refusal
            .expect("a non-success status is a refusal")
            .to_error()
        };
        let said = |error: &str| serde_json::json!({ "error": error });

        let cases = [
            (
                403,
                said("new versions of this package must be published with provenance"),
                "forbidden",
            ),
            (
                403,
                said("Package already exists under another owner"),
                "forbidden",
            ),
            (
                403,
                said("You cannot publish over the previously published versions: 11.0.0."),
                "forbidden",
            ),
            (
                403,
                said("You cannot publish over the previously published versions: 1.0.0-beta.1."),
                "forbidden",
            ),
            (
                403,
                said("Cannot publish over previously published version \"1.0.0\"."),
                "version_exists",
            ),
            (
                403,
                said("VERSION 1.0.0 IS ALREADY PUBLISHED"),
                "version_exists",
            ),
            (409, said("Document update conflict."), "publish"),
            (409, said("this package is already present"), "publish"),
            (409, said("version 1.0.0 already exists"), "version_exists"),
            (
                409,
                serde_json::json!({ "code": "EPUBLISHCONFLICT", "error": "conflict" }),
                "version_exists",
            ),
            (
                400,
                said("You cannot publish over the previously published versions: 1.0.0."),
                "publish",
            ),
        ];
        for (status, body, code) in cases {
            let refused = refusal(status, body.clone());
            assert_eq!(refused.error_code(), code, "{status} {body}: {refused}");
        }

        let conflict = refusal(409, said("Document update conflict.")).to_string();
        assert!(conflict.contains("Document update conflict."), "{conflict}");
        let policy = refusal(
            403,
            said("new versions of this package must be published with provenance"),
        )
        .to_string();
        assert!(
            policy.contains("must be published with provenance"),
            "{policy}"
        );
    }

    #[test]
    fn npm_publish_rate_limit_without_retry_after_is_http_429_with_its_message() {
        let refused = handle_npm_response_body(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &reqwest::header::HeaderMap::new(),
            serde_json::json!({}),
            &[],
            "plain-pkg",
            "1.0.0",
            std::time::Instant::now(),
        )
        .refusal
        .expect("a 429 is a refusal")
        .to_error();

        assert_eq!(refused.error_code(), "http", "{refused:?}");
        assert_eq!(refused.http_status(), Some(429), "{refused:?}");
        assert!(
            refused.to_string().contains("npm rate limit exceeded"),
            "{refused}"
        );
    }

    #[test]
    fn packument_preflight_parser_handles_non_requested_deprecations_without_losing_requested_summary()
     {
        let packument = serde_json::json!({
            "name": "sample-pkg",
            "versions": {
                "1.0.0": { "name": "sample-pkg", "version": "1.0.0", "deprecated": false },
                "2.0.0": { "name": "sample-pkg", "version": "2.0.0", "deprecated": "use 1.x" },
                "2.1.0-alpha.1": { "name": "sample-pkg", "version": "2.1.0-alpha.1" },
                "1.5.0": { "name": "sample-pkg", "version": "1.5.0", "dist": { "tarball": "https://example.test/t.tgz" } }
            }
        });
        let bytes = serde_json::to_vec(&packument).unwrap();
        let mut de = serde_json::Deserializer::from_slice(&bytes);
        let parsed = NpmPublishPackumentSeed {
            requested_version: "1.5.0",
        }
        .deserialize(&mut de)
        .expect("parse packument");

        assert_eq!(parsed.name, "sample-pkg");
        let requested = parsed
            .requested_version
            .expect("requested version present")
            .expect("requested version non-null");
        assert_eq!(requested.name.as_deref(), Some("sample-pkg"));
        assert_eq!(requested.version.as_deref(), Some("1.5.0"));
        assert_eq!(
            parsed
                .highest_stable_version
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("1.0.0")
        );
    }
}
