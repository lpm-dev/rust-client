use crate::commands::publish_common::{
    NpmPayloadOptions, NpmProvenanceAttachment, TarballRef, build_npm_payload,
};
use crate::commands::publish_npm::NPM_REGISTRY_URL;
use crate::commands::web_auth;
use crate::outbound_http::KnownSecrets;
use crate::output;
use crate::prompt::PromptResultExt as _;
use flate2::read::GzDecoder;
use lpm_common::LpmError;
use lpm_runner::lpm_json::NpmPublishConfig;
use reqwest::Method;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const NPM_COMMAND_STAGE: &str = "stage";
const STAGE_LIST_PER_PAGE: u32 = 100;
const MAX_STAGE_LIST_ITEMS: usize = 10_000;
const MAX_STAGE_LIST_PAGES: usize = 100;
const MAX_STAGE_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_STAGE_PACKUMENT_RESPONSE_BYTES: usize = 100 * 1024 * 1024;
const MAX_STAGE_UNCOMPRESSED_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_STAGE_UNCOMPRESSED_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
/// The fields of a staged entry `lpm stage` documents and shows: its id,
/// the package's name and version, its dist-tag, its status and its times.
/// npm spells them `id`, `packageName` and `createdAt`; `stageId`,
/// `stage_id` and `name` are the other spellings LPM reads an id and a
/// name from.
const STAGE_ENTRY_FIELDS: [&str; 10] = [
    "id",
    "stageId",
    "stage_id",
    "packageName",
    "name",
    "version",
    "tag",
    "status",
    "createdAt",
    "updatedAt",
];

#[derive(Debug)]
pub(crate) struct StagePublishResult {
    pub(crate) stage_id: String,
    pub(crate) data: serde_json::Value,
    pub(crate) duration: Duration,
}

#[derive(Debug)]
pub(crate) struct StageListResult {
    pub(crate) items: Vec<serde_json::Value>,
    pub(crate) total: usize,
}

#[derive(Debug)]
pub(crate) struct StageDownloadResult {
    pub(crate) path: PathBuf,
    pub(crate) bytes: u64,
    pub(crate) manifest: serde_json::Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NpmStageRegistrySource {
    Default,
    Cli,
    Config,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NpmStageRegistry {
    url: String,
    source: NpmStageRegistrySource,
}

impl NpmStageRegistry {
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    pub(crate) fn source(&self) -> NpmStageRegistrySource {
        self.source
    }
}

#[derive(Clone, Copy)]
struct NpmStageRuntime {
    open_browser: bool,
    web_auth_timeout: Duration,
    web_auth_poll_interval: Duration,
    #[cfg(test)]
    assume_interactive: bool,
}

impl NpmStageRuntime {
    fn production() -> Self {
        Self {
            open_browser: true,
            web_auth_timeout: Duration::from_secs(5 * 60),
            web_auth_poll_interval: Duration::from_secs(1),
            #[cfg(test)]
            assume_interactive: false,
        }
    }

    #[cfg(test)]
    fn test() -> Self {
        Self {
            open_browser: false,
            web_auth_timeout: Duration::from_secs(5),
            web_auth_poll_interval: Duration::from_millis(10),
            assume_interactive: true,
        }
    }
}

pub(crate) fn resolve_npm_stage_registry_with_source(
    npm_config: Option<&NpmPublishConfig>,
    cli_registry: Option<&str>,
) -> Result<NpmStageRegistry, LpmError> {
    let (registry, source) = match cli_registry {
        Some(raw) => (
            raw.trim_end_matches('/').to_string(),
            NpmStageRegistrySource::Cli,
        ),
        None => match npm_config.and_then(|config| config.registry.as_deref()) {
            Some(raw) => (
                raw.trim_end_matches('/').to_string(),
                NpmStageRegistrySource::Config,
            ),
            None => match crate::commands::publish_npm::read_npm_config_registry_env()? {
                Some(raw) => (
                    raw.trim_end_matches('/').to_string(),
                    NpmStageRegistrySource::Config,
                ),
                None => (
                    NPM_REGISTRY_URL.to_string(),
                    NpmStageRegistrySource::Default,
                ),
            },
        },
    };

    validate_npm_stage_registry(&registry)?;
    if registry != NPM_REGISTRY_URL {
        tracing::warn!(
            target_url = %lpm_common::safe_url_origin(&registry),
            default_url = NPM_REGISTRY_URL,
            "npm staged publish registry overridden; confirm the target and credentials are intentional",
        );
    }
    Ok(NpmStageRegistry {
        url: registry,
        source,
    })
}

/// A registry a stage request may go to, from `lpm.json` or a command line
/// clap already checked.
pub(crate) fn validate_npm_stage_registry(registry_url: &str) -> Result<(), LpmError> {
    npm_stage_registry_problem(registry_url).map_err(LpmError::Config)
}

/// Why a stage request may not go to `registry_url`, naming it by origin
/// alone, if it may not.
fn npm_stage_registry_problem(registry_url: &str) -> Result<(), String> {
    let safe_origin = lpm_common::safe_url_origin(registry_url);
    let parsed = reqwest::Url::parse(registry_url)
        .map_err(|_| format!("refusing invalid npm staged publish registry {safe_origin:?}"))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "refusing npm staged publish registry {safe_origin:?}: query and fragment components are not allowed"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "refusing npm staged publish registry {safe_origin:?}: embedded credentials are not allowed"
        ));
    }
    if crate::commands::publish_npm::registry_may_receive_credentials(&parsed) {
        return Ok(());
    }

    Err(format!(
        "refusing npm staged publish registry {safe_origin:?}: use HTTPS, or HTTP loopback for local testing"
    ))
}

/// The `--npm-registry` parser: the value must be a registry a stage
/// request may go to. Its rejection names the registry by origin alone and
/// never repeats the value, as clap's own value errors do, since a URL with
/// a password or token in it would otherwise reach the terminal, the JSON
/// `value` field and CI logs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NpmStageRegistryArg;

impl clap::builder::TypedValueParser for NpmStageRegistryArg {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        let raw = clap::builder::StringValueParser::new().parse_ref(cmd, arg, value)?;
        let problem = if raw.trim().is_empty() {
            Err("must not be empty".to_owned())
        } else {
            npm_stage_registry_problem(raw.trim_end_matches('/'))
        };
        let Err(reason) = problem else {
            return Ok(raw);
        };
        let argument = arg.map_or_else(|| "--npm-registry".to_owned(), ToString::to_string);
        let mut error = clap::Error::raw(
            clap::error::ErrorKind::ValueValidation,
            format!("invalid value for '{argument}': {reason}"),
        )
        .with_cmd(cmd);
        error.insert(
            clap::error::ContextKind::InvalidArg,
            clap::error::ContextValue::String(argument),
        );
        Err(error)
    }
}

/// A staged package's id. npm's are UUIDs, which keeps one to a single
/// segment of the stage routes it's sent in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StageId(String);

impl StageId {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let bytes = raw.as_bytes();
        let is_uuid = bytes.len() == 36
            && bytes.iter().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            });
        if is_uuid {
            Ok(Self(raw.to_owned()))
        } else {
            Err("expected a UUID".to_owned())
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StageId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The `lpm stage list <package>` filter as npm takes it: a package name,
/// with `@*` (any version) allowed and dropped. A blank one is empty, and
/// filters nothing.
pub(crate) fn parse_stage_list_filter(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }

    let name = raw.strip_suffix("@*").unwrap_or(raw);
    let version_delimiter = if name.starts_with('@') {
        name.rfind('@').filter(|index| *index > 0)
    } else {
        name.find('@')
    };
    if version_delimiter.is_some() {
        return Err("version specifiers are not supported for listing staged packages".into());
    }
    if name.contains(char::is_whitespace) {
        return Err(format!(
            "invalid package filter {name:?}: package names cannot contain whitespace"
        ));
    }
    if name.starts_with('@') && !name.contains('/') {
        return Err(format!(
            "invalid package filter {name:?}: scoped package names must include /"
        ));
    }
    Ok(name.to_owned())
}

pub(crate) async fn fetch_package_metadata(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    npm_name: &str,
    registry_url: &str,
) -> Result<crate::commands::publish_npm::NpmVersionPolicyMetadata, LpmError> {
    let timeout = Duration::from_secs(60);
    let clients = stage_hop_clients(tls, timeout);
    let client = clients.for_registry(registry_url).await?;
    let url = endpoint_url(registry_url, &urlencoding::encode(npm_name));
    let response = send_stage_get(
        &clients,
        registry_url,
        web_auth::add_npm_web_auth_headers(client.get(url), NPM_COMMAND_STAGE)
            .header(
                reqwest::header::ACCEPT,
                "application/vnd.npm.install-v1+json",
            )
            .bearer_auth(token),
        timeout,
    )
    .await
    .map_err(|e| crate::outbound_http::request_error("npm package metadata request failed", e))?;

    let status = response.status();
    let headers = response.headers().clone();
    let bytes = read_stage_response_body_with_limit(
        response,
        "npm package metadata",
        MAX_STAGE_PACKUMENT_RESPONSE_BYTES,
    )
    .await?;
    if status.is_success() {
        return serde_json::from_slice(&bytes).map_err(|error| {
            LpmError::Registry(format!(
                "npm package metadata response was invalid: {}",
                lpm_registry::json_error_without_values(&error)
            ))
        });
    }

    let body = parse_json_response_or_empty(&bytes);

    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(LpmError::NotFound(format!(
            "npm staged publish requires {npm_name} to already exist on the registry"
        )));
    }

    Err(stage_error(
        "npm package metadata request",
        registry_url,
        status,
        &headers,
        &body,
        &[token],
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stage_publish(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    npm_name: &str,
    version: &str,
    version_data: &serde_json::Value,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &crate::commands::publish_common::TarballHashes,
    provenance_attachment: Option<&NpmProvenanceAttachment>,
    access: Option<&str>,
    tag: &str,
    registry_url: &str,
) -> Result<StagePublishResult, LpmError> {
    stage_publish_impl(
        tls,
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
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn stage_publish_impl(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    npm_name: &str,
    version: &str,
    version_data: &serde_json::Value,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &crate::commands::publish_common::TarballHashes,
    provenance_attachment: Option<&NpmProvenanceAttachment>,
    access: Option<&str>,
    tag: &str,
    registry_url: &str,
) -> Result<StagePublishResult, LpmError> {
    validate_npm_stage_registry(registry_url)?;
    let started_at = std::time::Instant::now();
    let payload = build_npm_payload(
        registry_url,
        npm_name,
        version,
        version_data,
        TarballRef {
            data: tarball_data,
            hashes: tarball_hashes,
        },
        access,
        NpmPayloadOptions {
            tag: Some(tag),
            provenance_attachment,
        },
    )?;
    let tarball_mb = tarball_data.len() as u64 / (1024 * 1024);
    let timeout = Duration::from_secs(std::cmp::min(60 + tarball_mb * 2, 600));
    let hop_clients = stage_hop_clients(tls, timeout);
    let client = hop_clients.for_registry(registry_url).await?;
    let url = endpoint_url(
        registry_url,
        &format!("-/stage/package/{}", urlencoding::encode(npm_name)),
    );

    let request = web_auth::add_npm_web_auth_headers(client.post(url), NPM_COMMAND_STAGE)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::CONTENT_LENGTH, payload.len())
        .timeout(timeout)
        .body(payload.request_body())
        .bearer_auth(token)
        .build()
        .map_err(|e| {
            LpmError::Network(format!(
                "failed to build npm stage request: {}",
                lpm_http::display_error(&e)
            ))
        })?;
    let authorization_allowed = stage_authorization_allowed(registry_url);
    let response = lpm_http::send_with_replayable_redirects_and_authorization_scope(
        &hop_clients,
        request,
        Some(payload.replayable()),
        Some(&authorization_allowed),
    )
    .await
    .map_err(|e| crate::outbound_http::request_error("npm stage publish request failed", e))?;

    let status = response.status();
    let headers = response.headers().clone();
    let body = response_json_or_empty(response, "npm stage publish").await?;
    if status.is_success() {
        let data = stage_entry(&body, &KnownSecrets::new(&[token]));
        let stage_id = ["stageId", "stage_id", "id"]
            .into_iter()
            .find_map(|field| data.get(field).and_then(serde_json::Value::as_str))
            .ok_or_else(|| LpmError::Registry("npm stage publish response missing stageId".into()))?
            .to_string();

        return Ok(StagePublishResult {
            stage_id,
            data,
            duration: started_at.elapsed(),
        });
    }

    Err(stage_error(
        "npm stage publish",
        registry_url,
        status,
        &headers,
        &body,
        &[token],
    ))
}

pub(crate) async fn list_staged_packages(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    package_filter: Option<&str>,
) -> Result<StageListResult, LpmError> {
    validate_npm_stage_registry(registry_url)?;
    let timeout = Duration::from_secs(60);
    let clients = stage_hop_clients(tls, timeout);
    let client = clients.for_registry(registry_url).await?;
    let secrets = KnownSecrets::new(&[token]);
    let mut page = 0_usize;
    let mut items = Vec::new();

    loop {
        let mut query = Vec::with_capacity(3);
        query.push(("page", page.to_string()));
        query.push(("perPage", STAGE_LIST_PER_PAGE.to_string()));
        if let Some(package) = package_filter {
            query.push(("package", package.to_string()));
        }

        let response = send_stage_get(
            &clients,
            registry_url,
            web_auth::add_npm_web_auth_headers(
                client.get(endpoint_url(registry_url, "-/stage")),
                NPM_COMMAND_STAGE,
            )
            .query(&query)
            .bearer_auth(token),
            timeout,
        )
        .await
        .map_err(|e| crate::outbound_http::request_error("npm stage list request failed", e))?;

        let status = response.status();
        let headers = response.headers().clone();
        let body = response_json_or_empty(response, "npm stage list").await?;
        if !status.is_success() {
            return Err(stage_error(
                "npm stage list",
                registry_url,
                status,
                &headers,
                &body,
                &[token],
            ));
        }
        let page_items = body
            .get("items")
            .and_then(|value| value.as_array())
            .ok_or_else(|| LpmError::Registry("npm stage list response missing items".into()))?;
        let page_total_u64 = body
            .get("total")
            .and_then(|value| value.as_u64())
            .unwrap_or_else(|| (items.len() + page_items.len()) as u64);
        let page_total = usize::try_from(page_total_u64).map_err(|_| {
            LpmError::Registry("npm stage list total exceeds the supported item limit".into())
        })?;
        if page_total > MAX_STAGE_LIST_ITEMS {
            return Err(LpmError::Registry(format!(
                "npm stage list total exceeds the {MAX_STAGE_LIST_ITEMS}-item limit"
            )));
        }
        if items.len().saturating_add(page_items.len()) > MAX_STAGE_LIST_ITEMS {
            return Err(LpmError::Registry(format!(
                "npm stage list exceeds the {MAX_STAGE_LIST_ITEMS}-item limit"
            )));
        }
        items.reserve(page_items.len());
        items.extend(page_items.iter().map(|item| stage_entry(item, &secrets)));

        if items.len() >= page_total || page_items.len() < STAGE_LIST_PER_PAGE as usize {
            return Ok(StageListResult {
                total: page_total,
                items,
            });
        }
        page = page
            .checked_add(1)
            .ok_or_else(|| LpmError::Internal("npm stage list page overflow".into()))?;
        if page >= MAX_STAGE_LIST_PAGES {
            return Err(LpmError::Registry(format!(
                "npm stage list exceeds the {MAX_STAGE_LIST_PAGES}-page limit"
            )));
        }
    }
}

pub(crate) async fn view_staged_package(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    stage_id: &StageId,
) -> Result<serde_json::Value, LpmError> {
    stage_json_get(
        tls,
        token,
        registry_url,
        &format!("-/stage/{stage_id}"),
        "npm stage view",
    )
    .await
}

pub(crate) async fn approve_staged_package(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    stage_id: &StageId,
    otp: Option<&str>,
    json_output: bool,
    yes: bool,
) -> Result<serde_json::Value, LpmError> {
    stage_otp_mutation(
        tls,
        token,
        registry_url,
        &format!("-/stage/{stage_id}/approve"),
        Method::POST,
        StageMutation::APPROVE,
        otp,
        json_output,
        yes,
        NpmStageRuntime::production(),
    )
    .await
}

pub(crate) async fn reject_staged_package(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    stage_id: &StageId,
    otp: Option<&str>,
    json_output: bool,
    yes: bool,
) -> Result<serde_json::Value, LpmError> {
    stage_otp_mutation(
        tls,
        token,
        registry_url,
        &format!("-/stage/{stage_id}"),
        Method::DELETE,
        StageMutation::REJECT,
        otp,
        json_output,
        yes,
        NpmStageRuntime::production(),
    )
    .await
}

pub(crate) async fn download_staged_package(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    stage_id: &StageId,
    output_dir: &Path,
) -> Result<StageDownloadResult, LpmError> {
    validate_npm_stage_registry(registry_url)?;
    let timeout = Duration::from_secs(10 * 60);
    let clients = stage_hop_clients(tls, timeout);
    let client = clients.for_registry(registry_url).await?;
    let response = send_stage_get(
        &clients,
        registry_url,
        web_auth::add_npm_web_auth_headers(
            client.get(endpoint_url(
                registry_url,
                &format!("-/stage/{stage_id}/tarball"),
            )),
            NPM_COMMAND_STAGE,
        )
        .bearer_auth(token),
        timeout,
    )
    .await
    .map_err(|e| crate::outbound_http::request_error("npm stage download request failed", e))?;

    let status = response.status();
    if !status.is_success() {
        let headers = response.headers().clone();
        let body = response_json_or_empty(response, "npm stage download error").await?;
        return Err(stage_error(
            "npm stage download",
            registry_url,
            status,
            &headers,
            &body,
            &[token],
        ));
    }

    if let Some(content_length) = response.content_length()
        && content_length > lpm_registry::MAX_COMPRESSED_TARBALL_SIZE
    {
        return Err(LpmError::Registry(format!(
            "staged tarball Content-Length exceeds maximum compressed size ({content_length} bytes > {} bytes limit)",
            lpm_registry::MAX_COMPRESSED_TARBALL_SIZE
        )));
    }
    let temporary = tempfile::NamedTempFile::new_in(output_dir).map_err(LpmError::Io)?;
    let temporary_writer = temporary.reopen().map_err(LpmError::Io)?;
    let mut temporary_writer = tokio::fs::File::from_std(temporary_writer);
    let mut bytes = 0_u64;
    let mut stream = response.bytes_stream();
    use futures::StreamExt as _;
    use tokio::io::AsyncWriteExt as _;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            LpmError::Network(format!(
                "npm stage download body failed: {}",
                lpm_http::display_error(&error)
            ))
        })?;
        bytes = bytes
            .checked_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| LpmError::Internal("staged tarball size overflow".into()))?;
        if bytes > lpm_registry::MAX_COMPRESSED_TARBALL_SIZE {
            return Err(LpmError::Registry(format!(
                "staged tarball exceeds maximum compressed size of {} bytes",
                lpm_registry::MAX_COMPRESSED_TARBALL_SIZE
            )));
        }
        temporary_writer
            .write_all(&chunk)
            .await
            .map_err(LpmError::Io)?;
    }
    temporary_writer.flush().await.map_err(LpmError::Io)?;
    temporary_writer.sync_all().await.map_err(LpmError::Io)?;
    drop(temporary_writer);
    let archive = std::fs::File::open(temporary.path()).map_err(LpmError::Io)?;
    let manifest = read_manifest_from_tarball_reader(archive, 100_000)?;
    let name = manifest
        .get("name")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::Registry("downloaded staged tarball missing package name".into())
        })?;
    let version = manifest
        .get("version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            LpmError::Registry("downloaded staged tarball missing package version".into())
        })?;
    crate::commands::publish_npm::npm_name_problem(name).map_err(|reason| {
        LpmError::Registry(format!(
            "downloaded staged tarball has an invalid package name: {reason}"
        ))
    })?;
    crate::commands::publish::validate_publish_version(version).map_err(|error| {
        LpmError::Registry(format!(
            "downloaded staged tarball has an invalid package version {version:?}: {error}"
        ))
    })?;
    let suffix = format!("-{stage_id}.tgz");
    let mut filename = format!("{}-{version}", safe_tarball_name(name));
    filename.truncate(filename.floor_char_boundary(255 - suffix.len()));
    filename.push_str(&suffix);
    let path = output_dir.join(filename);
    if path.parent() != Some(output_dir) {
        return Err(LpmError::Internal(
            "downloaded staged tarball identity did not produce a contained filename".into(),
        ));
    }
    temporary.persist_noclobber(&path).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.error.kind(),
            format!(
                "failed to write staged tarball to {}: {}",
                path.display(),
                error.error
            ),
        ))
    })?;

    Ok(StageDownloadResult {
        path,
        bytes,
        manifest,
    })
}

async fn stage_json_get(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    route: &str,
    action: &str,
) -> Result<serde_json::Value, LpmError> {
    validate_npm_stage_registry(registry_url)?;
    let timeout = Duration::from_secs(60);
    let clients = stage_hop_clients(tls, timeout);
    let client = clients.for_registry(registry_url).await?;
    let response = send_stage_get(
        &clients,
        registry_url,
        web_auth::add_npm_web_auth_headers(
            client.get(endpoint_url(registry_url, route)),
            NPM_COMMAND_STAGE,
        )
        .bearer_auth(token),
        timeout,
    )
    .await
    .map_err(|e| crate::outbound_http::request_error(&format!("{action} request failed"), e))?;

    let status = response.status();
    let headers = response.headers().clone();
    let body = response_json_or_empty(response, action).await?;
    if status.is_success() {
        return Ok(stage_entry(&body, &KnownSecrets::new(&[token])));
    }

    Err(stage_error(
        action,
        registry_url,
        status,
        &headers,
        &body,
        &[token],
    ))
}

/// A change to a staged package: the command that asks for it, and the
/// action its messages name.
#[derive(Clone, Copy)]
struct StageMutation {
    command: &'static str,
    action: &'static str,
}

impl StageMutation {
    const APPROVE: Self = Self {
        command: "lpm stage approve",
        action: "approve staged package",
    };
    const REJECT: Self = Self {
        command: "lpm stage reject",
        action: "reject staged package",
    };
}

const STAGE_BROWSER_APPROVAL_HELP: &str = "Run the command in an interactive terminal, without `--json`, to approve it in the browser. With an authenticator app, you can pass a 6-digit code with `--otp <CODE>` instead.";

#[allow(clippy::too_many_arguments)]
async fn stage_otp_mutation(
    tls: &lpm_registry::RegistryClient,
    token: &str,
    registry_url: &str,
    route: &str,
    method: Method,
    mutation: StageMutation,
    otp: Option<&str>,
    json_output: bool,
    yes: bool,
    runtime: NpmStageRuntime,
) -> Result<serde_json::Value, LpmError> {
    let action = mutation.action;
    validate_npm_stage_registry(registry_url)?;
    let timeout = Duration::from_secs(60);
    let mutation_clients = stage_hop_clients(tls, timeout);
    let response = send_stage_mutation(
        &mutation_clients,
        token,
        registry_url,
        route,
        method.clone(),
        otp,
        timeout,
    )
    .await
    .map_err(|e| crate::outbound_http::request_error(&format!("{action} request failed"), e))?;
    if !stage_authorization_allowed(registry_url)(response.url()) {
        return Err(LpmError::Registry(format!(
            "refused {action} response redirected outside configured registry scope ({})",
            lpm_common::safe_url_origin(response.url().as_str())
        )));
    }
    let status = response.status();
    let headers = response.headers().clone();

    if status.is_success() {
        let body = response_json_or_empty(response, action).await?;
        return Ok(stage_entry(
            &body,
            &KnownSecrets::new(&[token, otp.unwrap_or("")]),
        ));
    }

    if status == reqwest::StatusCode::UNAUTHORIZED {
        let body = response_json_or_empty(response, action).await?;
        if let Some(challenge) = web_auth::parse_web_auth_challenge_from_body(&body, registry_url) {
            if !can_prompt(json_output, yes, runtime) {
                return Err(LpmError::BrowserApprovalUnavailable {
                    action: mutation.command.into(),
                    help: STAGE_BROWSER_APPROVAL_HELP,
                });
            }

            let retry_otp = web_auth::complete_web_auth_challenge(
                tls,
                &challenge,
                action,
                json_output,
                runtime.open_browser,
                runtime.web_auth_timeout,
                runtime.web_auth_poll_interval,
            )
            .await?;
            let retry = send_stage_mutation(
                &mutation_clients,
                token,
                registry_url,
                route,
                method,
                Some(&retry_otp),
                timeout,
            )
            .await
            .map_err(|e| {
                crate::outbound_http::request_error(&format!("{action} retry failed"), e)
            })?;
            let secrets = [token, otp.unwrap_or(""), retry_otp.as_str()];
            return stage_mutation_response(action, registry_url, retry, &secrets).await;
        }

        if is_otp_required(&headers) {
            if otp.is_some() {
                let secrets = [token, otp.unwrap_or("")];
                let reason = crate::outbound_http::refusal_reason(Some(&body), &[]);
                let said = crate::outbound_http::server_text(&reason, &secrets);
                return Err(LpmError::Publish(format!(
                    "{action} failed: the provided --otp code was rejected by the registry ({said}); pass a fresh 6-digit code and retry"
                )));
            }
            if !can_prompt(json_output, yes, runtime) {
                return Err(LpmError::OtpRequired {
                    command: mutation.command,
                    help: lpm_common::OTP_REQUIRED_HELP,
                });
            }

            if !json_output {
                output::warn("npm requires a one-time password");
            }

            let retry_otp = prompt_npm_otp()?;
            let retry = send_stage_mutation(
                &mutation_clients,
                token,
                registry_url,
                route,
                method,
                Some(&retry_otp),
                timeout,
            )
            .await
            .map_err(|e| {
                crate::outbound_http::request_error(&format!("{action} retry failed"), e)
            })?;
            let secrets = [token, otp.unwrap_or(""), retry_otp.as_str()];
            return stage_mutation_response(action, registry_url, retry, &secrets).await;
        }

        let secrets = [token, otp.unwrap_or("")];
        return Err(stage_error(
            action,
            registry_url,
            status,
            &headers,
            &body,
            &secrets,
        ));
    }

    let secrets = [token, otp.unwrap_or("")];
    stage_mutation_response(action, registry_url, response, &secrets).await
}

async fn send_stage_mutation(
    clients: &crate::commands::publish_npm::NpmRegistryClients,
    token: &str,
    registry_url: &str,
    route: &str,
    method: Method,
    otp: Option<&str>,
    timeout: Duration,
) -> Result<reqwest::Response, lpm_http::ReplayableRequestError<LpmError>> {
    let client = clients
        .for_registry(registry_url)
        .await
        .map_err(lpm_http::ReplayableRequestError::Client)?;
    let mut request = web_auth::add_npm_web_auth_headers(
        client.request(method, endpoint_url(registry_url, route)),
        NPM_COMMAND_STAGE,
    )
    .bearer_auth(token);
    if let Some(code) = otp {
        request = request.header("npm-otp", code);
    }
    let request = request
        .timeout(timeout)
        .build()
        .map_err(lpm_http::ReplayableRequestError::request)?;
    let authorization_allowed = stage_authorization_allowed(registry_url);
    lpm_http::send_with_replayable_redirects_and_authorization_scope(
        clients,
        request,
        None,
        Some(&authorization_allowed),
    )
    .await
}

async fn stage_mutation_response(
    action: &str,
    registry_url: &str,
    response: reqwest::Response,
    secrets: &[&str],
) -> Result<serde_json::Value, LpmError> {
    if !stage_authorization_allowed(registry_url)(response.url()) {
        return Err(LpmError::Registry(format!(
            "refused {action} response redirected outside configured registry scope ({})",
            lpm_common::safe_url_origin(response.url().as_str())
        )));
    }
    let status = response.status();
    let headers = response.headers().clone();
    let body = response_json_or_empty(response, action).await?;
    if status.is_success() {
        return Ok(stage_entry(&body, &KnownSecrets::new(secrets)));
    }

    Err(stage_error(
        action,
        registry_url,
        status,
        &headers,
        &body,
        secrets,
    ))
}

/// The clients a stage request follows redirects with: each hop gets the
/// client for its own origin, with that origin's `.npmrc` TLS settings.
fn stage_hop_clients(
    tls: &lpm_registry::RegistryClient,
    timeout: Duration,
) -> crate::commands::publish_npm::NpmRegistryClients {
    crate::commands::publish_npm::NpmRegistryClients::new(tls, move |builder| {
        stage_manual_redirect_http_client(builder, timeout)
    })
}

fn stage_authorization_allowed(registry_url: &str) -> impl Fn(&reqwest::Url) -> bool {
    let base = reqwest::Url::parse(registry_url).ok();
    move |url: &reqwest::Url| {
        base.as_ref()
            .is_some_and(|base| lpm_common::url_matches_base_scope(url, base))
    }
}

/// Sends a stage GET, following its redirects within one `timeout`.
async fn send_stage_get(
    clients: &crate::commands::publish_npm::NpmRegistryClients,
    registry_url: &str,
    request: reqwest::RequestBuilder,
    timeout: Duration,
) -> Result<reqwest::Response, lpm_http::ReplayableRequestError<LpmError>> {
    let request = request
        .timeout(timeout)
        .build()
        .map_err(lpm_http::ReplayableRequestError::request)?;
    let authorization_allowed = stage_authorization_allowed(registry_url);
    lpm_http::send_with_replayable_redirects_and_authorization_scope(
        clients,
        request,
        None,
        Some(&authorization_allowed),
    )
    .await
}

fn stage_manual_redirect_http_client(
    builder: reqwest::ClientBuilder,
    timeout: Duration,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|e| LpmError::Network(format!("failed to create HTTP client: {e}")))
}

pub(crate) fn endpoint_url(registry_url: &str, route: &str) -> String {
    format!(
        "{}/{}",
        registry_url.trim_end_matches('/'),
        route.trim_start_matches('/')
    )
}

fn can_prompt(json_output: bool, yes: bool, runtime: NpmStageRuntime) -> bool {
    #[cfg(test)]
    let interactive = runtime.assume_interactive || web_auth::terminal_is_interactive();
    #[cfg(not(test))]
    let interactive = {
        let _ = runtime;
        web_auth::terminal_is_interactive()
    };
    !json_output && !yes && interactive
}

fn is_otp_required(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("otp"))
}

fn prompt_npm_otp() -> Result<String, LpmError> {
    cliclack::input("Enter npm one-time password")
        .interact()
        .map_prompt_err(LpmError::Io)
}

async fn response_json_or_empty(
    response: reqwest::Response,
    label: &str,
) -> Result<serde_json::Value, LpmError> {
    let bytes = read_stage_response_body(response, label).await?;
    Ok(parse_json_response_or_empty(&bytes))
}

async fn read_stage_response_body(
    response: reqwest::Response,
    label: &str,
) -> Result<Vec<u8>, LpmError> {
    read_stage_response_body_with_limit(response, label, MAX_STAGE_JSON_RESPONSE_BYTES).await
}

async fn read_stage_response_body_with_limit(
    response: reqwest::Response,
    label: &str,
    limit: usize,
) -> Result<Vec<u8>, LpmError> {
    lpm_http::read_body_capped(response, limit)
        .await
        .map_err(|error| {
            crate::outbound_http::body_error(
                &format!("{label} response body limit exceeded or could not be read: "),
                &error,
            )
        })
}

fn parse_json_response_or_empty(bytes: &[u8]) -> serde_json::Value {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return serde_json::json!({});
    }
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| serde_json::json!({ "error": String::from_utf8_lossy(bytes) }))
}

/// `reply` as the staged entry `lpm stage` shows: only
/// [`STAGE_ENTRY_FIELDS`], each without `secrets`, the request's
/// credentials, or any URL's userinfo and query.
fn stage_entry(reply: &serde_json::Value, secrets: &KnownSecrets) -> serde_json::Value {
    crate::outbound_http::documented_fields(reply, &STAGE_ENTRY_FIELDS, secrets)
}

/// npm's refusal of a stage request, under the code its status means, with
/// what npm said shown without the credentials the request carried.
fn stage_error(
    action: &str,
    registry_url: &str,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &serde_json::Value,
    secrets: &[&str],
) -> LpmError {
    let error = crate::outbound_http::refusal_reason(Some(body), &[]);
    let error = crate::outbound_http::server_text(&error, secrets);
    let registry_display = crate::commands::npm_auth::sanitized_registry_url(registry_url);
    let is_default_npm = crate::commands::npm_auth::registry_is_default_npm(registry_url);
    let message = match status.as_u16() {
        401 => {
            if is_default_npm {
                format!(
                    "{action} failed: authentication failed. Run `lpm login --npm` or set NPM_TOKEN."
                )
            } else {
                format!(
                    "{action} failed: authentication failed for {registry_display}. Run `lpm login --login-registry {registry_display} --token <token>`."
                )
            }
        }
        403 => format!(
            "{action} forbidden — token may lack npm staged-publish permission. npm says: {error}"
        ),
        404 => format!("{action} failed: staged package or endpoint not found. npm says: {error}"),
        409 => format!(
            "{action} failed: package version already exists or is already staged. npm says: {error}"
        ),
        429 => format!("{action} failed: npm rate limit exceeded. Wait and try again."),
        _ => format!("{action} failed (HTTP {status}): {error}"),
    };
    crate::outbound_http::refusal_error(status, headers, message)
}

#[cfg(test)]
fn read_manifest_from_tarball_with_entry_limit(
    data: &[u8],
    max_entries: usize,
) -> Result<serde_json::Value, LpmError> {
    read_manifest_from_tarball_reader(data, max_entries)
}

fn read_manifest_from_tarball_reader(
    reader: impl Read,
    max_entries: usize,
) -> Result<serde_json::Value, LpmError> {
    let decoder = GzDecoder::new(reader);
    let mut archive_limits = lpm_extractor::TarArchiveLimits::new(max_entries);
    archive_limits.max_entry_bytes = MAX_STAGE_UNCOMPRESSED_ENTRY_BYTES;
    archive_limits.max_total_entry_bytes = MAX_STAGE_UNCOMPRESSED_ARCHIVE_BYTES;
    let (_, manifest) = lpm_extractor::visit_tar_archive(decoder, archive_limits, |mut entry| {
        if entry.path() == Path::new("package/package.json") {
            if entry.size() > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
                return Err(LpmError::Registry(format!(
                    "staged manifest exceeds the {}-byte limit",
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
                )));
            }
            let mut content = Vec::with_capacity(entry.size() as usize);
            entry
                .by_ref()
                .take(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES.saturating_add(1))
                .read_to_end(&mut content)
                .map_err(|e| {
                    LpmError::Io(std::io::Error::new(
                        e.kind(),
                        format!("failed to read staged manifest: {e}"),
                    ))
                })?;
            if content.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
                return Err(LpmError::Registry(format!(
                    "staged manifest exceeds the {}-byte limit",
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
                )));
            }
            let manifest = serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&content))
                .map_err(|e| LpmError::Registry(format!("staged manifest is invalid JSON: {e}")))?;
            return Ok(std::ops::ControlFlow::Break(manifest));
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?;

    manifest.ok_or_else(|| {
        LpmError::Registry("downloaded staged tarball missing package/package.json".into())
    })
}

fn safe_tarball_name(name: &str) -> String {
    name.trim_start_matches('@').replace('/', "-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn staged_tarball(manifest: serde_json::Value) -> Vec<u8> {
        use std::io::Write as _;

        let manifest = serde_json::to_vec(&manifest).unwrap();
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", manifest.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn staged_manifest_scan_enforces_its_entry_limit() {
        use std::io::Write as _;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for path in ["package/a", "package/b", "package/package.json"] {
                let content: &[u8] = if path.ends_with("package.json") {
                    b"{}"
                } else {
                    b""
                };
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, content).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        let archive = encoder.finish().unwrap();

        let error = read_manifest_from_tarball_with_entry_limit(&archive, 2)
            .expect_err("the staged manifest scan accepted too many entries");

        assert!(
            error.to_string().contains("too many"),
            "expected entry-count limit error, got: {error}"
        );
    }

    #[test]
    fn staged_manifest_scan_rejects_an_oversized_declared_uncompressed_entry() {
        use std::io::Write as _;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut manifest_header = tar::Header::new_gnu();
            manifest_header.set_size(2);
            manifest_header.set_mode(0o644);
            manifest_header.set_cksum();
            builder
                .append_data(&mut manifest_header, "package/package.json", &b"{}"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        tar_data.truncate(tar_data.len().saturating_sub(1024));
        let mut oversized_header = tar::Header::new_gnu();
        oversized_header.set_path("package/oversized.bin").unwrap();
        oversized_header.set_size(512 * 1024 * 1024 + 1);
        oversized_header.set_mode(0o644);
        oversized_header.set_cksum();
        tar_data.extend_from_slice(oversized_header.as_bytes());
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        let archive = encoder.finish().unwrap();

        let error = read_manifest_from_tarball_with_entry_limit(&archive, 100_000)
            .expect_err("an oversized declared uncompressed entry must be rejected");

        assert!(
            error.to_string().contains("per-entry cap"),
            "staged archive refusal must identify the expansion limit: {error}"
        );
    }

    #[test]
    fn endpoint_url_joins_registry_and_route_once() {
        assert_eq!(
            endpoint_url("https://registry.npmjs.org/", "/-/stage"),
            "https://registry.npmjs.org/-/stage"
        );
    }

    #[test]
    fn stage_id_accepts_uuid_shape() {
        assert_eq!(
            StageId::parse("123e4567-e89b-12d3-a456-426614174000")
                .unwrap()
                .as_str(),
            "123e4567-e89b-12d3-a456-426614174000"
        );
    }

    #[test]
    fn stage_id_rejects_what_could_leave_its_route_segment() {
        for raw in [
            "not-a-stage-id",
            "123e4567-e89b-12d3-a456-42661417400/",
            "../e4567-e89b-12d3-a456-426614174000",
            "123e4567-e89b-12d3-a456-4266141740000",
        ] {
            assert_eq!(StageId::parse(raw).unwrap_err(), "expected a UUID", "{raw}");
        }
    }

    #[test]
    fn parse_stage_list_filter_rejects_version_specifiers() {
        let err = parse_stage_list_filter("@scope/pkg@1.0.0").unwrap_err();
        assert!(err.contains("version specifiers"), "{err}");
    }

    #[test]
    fn parse_stage_list_filter_accepts_scoped_star_filter() {
        assert_eq!(
            parse_stage_list_filter("@scope/pkg@*").unwrap(),
            "@scope/pkg"
        );
        assert_eq!(parse_stage_list_filter("  ").unwrap(), "");
    }

    #[test]
    fn resolve_npm_stage_registry_allows_loopback_http() {
        let registry =
            resolve_npm_stage_registry_with_source(None, Some("http://127.0.0.1:4873")).unwrap();

        assert_eq!(registry.url(), "http://127.0.0.1:4873");
        assert_eq!(registry.source(), NpmStageRegistrySource::Cli);
    }

    #[test]
    fn resolve_npm_stage_registry_reads_a_loopback_host_as_the_url_parser_does() {
        let registry =
            resolve_npm_stage_registry_with_source(None, Some("http://127.1:4873")).unwrap();

        assert_eq!(registry.url(), "http://127.1:4873");
    }

    #[test]
    fn resolve_npm_stage_registry_rejects_non_loopback_http() {
        let err =
            resolve_npm_stage_registry_with_source(None, Some("http://packages.example.test"))
                .unwrap_err()
                .to_string();
        assert!(err.contains("use HTTPS"));
    }

    #[test]
    fn resolve_npm_stage_registry_rejects_query_and_fragment_without_echoing_them() {
        let secret = "registry-query-secret";
        let error = resolve_npm_stage_registry_with_source(
            None,
            Some(&format!(
                "https://registry.example.test/npm?token={secret}#fragment"
            )),
        )
        .expect_err("registry query and fragment components must be rejected")
        .to_string();

        assert!(error.contains("query") || error.contains("fragment"));
        assert!(
            !error.contains(secret),
            "registry errors must redact URL query text"
        );
    }

    #[tokio::test]
    async fn stage_publish_attaches_explicit_sigstore_bundle() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/stage/package/plain-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "stageId": "stage-123"
            })))
            .mount(&server)
            .await;
        let provenance = NpmProvenanceAttachment {
            media_type: "application/vnd.dev.sigstore.bundle+json;version=0.2".into(),
            data: r#"{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.2"}"#.into(),
        };

        let tarball = std::sync::Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = stage_publish_impl(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({"name": "plain-pkg", "version": "1.0.0"}),
            &tarball,
            &hashes,
            Some(&provenance),
            Some("public"),
            "latest",
            &server.uri(),
        )
        .await
        .expect("stage publish should succeed");

        assert_eq!(result.stage_id, "stage-123");
        let requests = server.received_requests().await.unwrap();
        let request = requests
            .iter()
            .find(|request| request.method.as_str() == "POST")
            .expect("stage request should be recorded");
        let payload: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let attachment = &payload["_attachments"]["plain-pkg-1.0.0.sigstore"];
        assert_eq!(attachment["content_type"], provenance.media_type.as_ref());
        assert_eq!(attachment["data"], provenance.data.as_ref());
        assert_eq!(attachment["length"], provenance.data.len());
    }

    #[tokio::test]
    async fn stage_metadata_ignores_irrelevant_packument_documents() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/plain-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "plain-pkg",
                "dist-tags": ["intentionally", "not", "an", "object"],
                "time": {"created": ["not", "a", "timestamp"]},
                "readme": {"unexpected": "shape"},
                "_attachments": {"ignored.tgz": {"data": [1, 2, 3]}},
                "versions": {
                    "1.0.0": {
                        "name": "plain-pkg",
                        "version": "1.0.0",
                        "dependencies": ["unexpected", "shape"],
                        "dist": "also ignored"
                    }
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let metadata = fetch_package_metadata(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            "plain-pkg",
            &server.uri(),
        )
        .await
        .expect("irrelevant packument documents must not affect stage policy metadata");

        assert!(
            crate::commands::publish_npm::enforce_npm_version_policy(
                &metadata,
                "plain-pkg",
                "1.1.0",
                false,
            )
            .is_ok(),
        );
    }

    #[tokio::test]
    async fn stage_metadata_requests_and_accepts_a_large_abbreviated_packument() {
        let server = MockServer::start().await;
        let packument = serde_json::json!({
            "name": "plain-pkg",
            "versions": {},
            "padding": "x".repeat(17 * 1024 * 1024),
        })
        .to_string();
        Mock::given(method("GET"))
            .and(path("/plain-pkg"))
            .and(header("accept", "application/vnd.npm.install-v1+json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(packument))
            .expect(1)
            .mount(&server)
            .await;

        let metadata = fetch_package_metadata(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            "plain-pkg",
            &server.uri(),
        )
        .await
        .expect("large abbreviated packuments within the npm metadata cap must be accepted");

        assert!(
            crate::commands::publish_npm::enforce_npm_version_policy(
                &metadata,
                "plain-pkg",
                "1.0.0",
                false,
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn stage_list_rejects_a_remote_total_above_the_aggregate_limit() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/-/stage"))
            .and(query_param("page", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": vec![serde_json::json!({"id": "stage"}); 100],
                "total": u64::MAX,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/-/stage"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [],
                "total": u64::MAX,
            })))
            .mount(&server)
            .await;

        let error = list_staged_packages(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &server.uri(),
            None,
        )
        .await
        .expect_err("an unbounded remote pagination total must be rejected");

        assert!(
            error.to_string().contains("limit"),
            "pagination refusal must name the aggregate limit: {error}"
        );
    }

    #[tokio::test]
    async fn stage_download_rejects_manifest_identity_that_can_escape_the_output_directory() {
        let stage_id = "123e4567-e89b-12d3-a456-426614174000";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/-/stage/{stage_id}/tarball")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(staged_tarball(
                serde_json::json!({
                    "name": "plain-pkg",
                    "version": "1.0.0/../../escaped",
                }),
            )))
            .expect(1)
            .mount(&server)
            .await;
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("downloads");
        std::fs::create_dir_all(output.join("plain-pkg-1.0.0")).unwrap();
        let escaped = root.path().join(format!("escaped-{stage_id}.tgz"));

        let error = download_staged_package(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &server.uri(),
            &StageId::parse(stage_id).unwrap(),
            &output,
        )
        .await
        .expect_err("manifest identity must not influence the destination path");

        assert!(error.to_string().contains("version"));
        assert!(
            !escaped.exists(),
            "staged download escaped its output directory"
        );
    }

    #[tokio::test]
    async fn stage_list_redacts_a_registry_reflection_of_its_bearer() {
        let token = "stage-reflection-secret";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/-/stage"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("submitted bearer was {token}"),
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = list_staged_packages(
            &lpm_registry::RegistryClient::new(),
            token,
            &server.uri(),
            None,
        )
        .await
        .expect_err("registry rejection must remain an error")
        .to_string();

        assert!(
            !error.contains(token),
            "reflected bearer leaked through the error: {error}"
        );
        assert!(error.contains("<redacted>"));
    }

    #[tokio::test]
    async fn stage_list_bounds_a_non_json_refusal_and_leaves_its_quoted_credentials_out() {
        let token = "stage+bearer/secret";
        let encoded = urlencoding::encode(token).into_owned();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/-/stage"))
            .respond_with(ResponseTemplate::new(403).set_body_string(format!(
                "<html>proxy saw Authorization: Bearer {encoded} from \
                 https://user:proxy-pass@proxy.example/?sig=proxy-sig\n{}</html>",
                "x".repeat(64 * 1024)
            )))
            .expect(1)
            .mount(&server)
            .await;

        let error = list_staged_packages(
            &lpm_registry::RegistryClient::new(),
            token,
            &server.uri(),
            None,
        )
        .await
        .expect_err("registry rejection must remain an error");

        let message = error.to_string();
        assert!(
            !message.contains(&encoded),
            "encoded bearer leaked: {message}"
        );
        assert!(
            !message.contains("proxy-pass"),
            "URL userinfo leaked: {message}"
        );
        assert!(
            !message.contains("proxy-sig"),
            "URL query leaked: {message}"
        );
        assert!(!message.contains('\n'), "{message}");
        assert!(message.len() < 2048, "the whole body was echoed: {message}");
        assert_eq!(error.error_code(), "forbidden", "{error}");
    }

    #[tokio::test]
    async fn stage_download_rejects_an_oversized_declared_tarball_before_reading_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Closing a socket with unread request bytes sends a reset, which can reach the
            // client before it reads the response headers.
            let mut request = Vec::with_capacity(1024);
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "the client closed before sending its request");
                request.extend_from_slice(&chunk[..read]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                lpm_registry::MAX_COMPRESSED_TARBALL_SIZE + 1
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let output = tempfile::tempdir().unwrap();

        let error = download_staged_package(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &format!("http://{address}"),
            &StageId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            output.path(),
        )
        .await
        .expect_err("an oversized staged tarball must be rejected");
        server.await.unwrap();

        assert!(
            error.to_string().contains("maximum compressed size"),
            "the download must fail at its declared-size boundary: {error}",
        );
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn stage_publish_replays_exact_post_body_across_same_origin_307() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/stage/package/plain-pkg"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", "/redirected-stage"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/redirected-stage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "stageId": "stage-redirected"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let tarball = std::sync::Arc::new(b"redirected-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);
        let result = stage_publish_impl(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({"name": "plain-pkg", "version": "1.0.0"}),
            &tarball,
            &hashes,
            None,
            Some("public"),
            "latest",
            &server.uri(),
        )
        .await
        .expect("same-origin 307 should replay staged publish");

        assert_eq!(result.stage_id, "stage-redirected");
        let requests = server.received_requests().await.unwrap();
        let stage_requests = requests
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .collect::<Vec<_>>();
        assert_eq!(stage_requests.len(), 2);
        assert_eq!(stage_requests[0].body, stage_requests[1].body);
        assert_eq!(
            stage_requests[1]
                .headers
                .get("content-length")
                .and_then(|value| value.to_str().ok()),
            Some(stage_requests[1].body.len().to_string().as_str())
        );
    }

    #[tokio::test]
    async fn stage_mutation_strips_bearer_and_otp_across_cross_origin_303() {
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/capture"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true
            })))
            .expect(1)
            .mount(&target)
            .await;

        let redirector = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .respond_with(
                ResponseTemplate::new(303)
                    .insert_header("location", format!("{}/capture", target.uri())),
            )
            .expect(1)
            .mount(&redirector)
            .await;

        let err = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &redirector.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some("123456"),
            false,
            false,
            NpmStageRuntime::production(),
        )
        .await
        .expect_err("cross-origin 303 must not trust out-of-scope success response");

        assert!(
            err.to_string()
                .contains("outside configured registry scope"),
            "{err}"
        );
        let requests = target.received_requests().await.unwrap();
        let redirected = requests.first().expect("redirect target request");
        assert!(redirected.headers.get("authorization").is_none());
        assert!(redirected.headers.get("x-otp").is_none());
        assert!(redirected.headers.get("npm-otp").is_none());
    }

    #[tokio::test]
    async fn stage_mutation_strips_credentials_and_rejects_same_origin_sibling_path_redirect() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/npm/-/stage/stage-id/approve"))
            .respond_with(
                ResponseTemplate::new(303)
                    .insert_header("location", format!("{}/sibling/capture", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/sibling/capture"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"success": true})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let registry_url = format!("{}/npm", server.uri());
        let err = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &registry_url,
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some("123456"),
            false,
            false,
            NpmStageRuntime::production(),
        )
        .await
        .expect_err("same-origin sibling 303 must not trust out-of-scope success response");

        assert!(
            err.to_string()
                .contains("outside configured registry scope"),
            "{err}"
        );
        let requests = server.received_requests().await.unwrap();
        let sibling = requests
            .iter()
            .find(|r| r.url.path() == "/sibling/capture")
            .expect("sibling request captured");
        assert!(sibling.headers.get("authorization").is_none());
        assert!(sibling.headers.get("npm-otp").is_none());
    }

    #[tokio::test]
    async fn stage_redirect_within_the_registry_path_keeps_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/npm/-/stage/stage-id/approve"))
            .respond_with(ResponseTemplate::new(307).insert_header(
                "location",
                format!("{}/npm/v2/-/stage/stage-id/approve", server.uri()),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/npm/v2/-/stage/stage-id/approve"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"id": "stage-id", "status": "approved"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let registry_url = format!("{}/npm", server.uri());
        let result = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            "npm-token",
            &registry_url,
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some("123456"),
            false,
            false,
            NpmStageRuntime::production(),
        )
        .await
        .expect("in-scope redirect under registry path should succeed");
        assert_eq!(result["status"], "approved");
        let requests = server.received_requests().await.unwrap();
        let redirected = requests
            .iter()
            .find(|r| r.url.path() == "/npm/v2/-/stage/stage-id/approve")
            .expect("in-scope redirected request");
        assert_eq!(
            redirected
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer npm-token")
        );
        assert_eq!(
            redirected
                .headers
                .get("npm-otp")
                .and_then(|v| v.to_str().ok()),
            Some("123456")
        );
    }

    #[tokio::test]
    async fn stage_metadata_decode_errors_never_quote_the_answer() {
        let secret = "npm_StageMetadataSecretEchoed";
        for body in [
            serde_json::json!(format!("Bearer {secret}")),
            serde_json::json!({
                "name": "@scope/pkg",
                "versions": { "1.0.0": format!("Bearer {secret}") },
            }),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/%40scope%2Fpkg"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&server)
                .await;

            let error = fetch_package_metadata(
                &lpm_registry::RegistryClient::new(),
                "npm-token",
                "@scope/pkg",
                &server.uri(),
            )
            .await
            .expect_err("a malformed answer must fail")
            .to_string();

            assert!(!error.contains(secret), "{body}: {error}");
            assert!(error.contains("was invalid"), "{body}: {error}");
        }
    }

    /// A staged entry that echoes what the request carried, as a debugging
    /// proxy may: in fields `lpm stage` documents, the first OTP as a JSON
    /// number and the last as text, and in fields it doesn't.
    fn reflecting_reply(token: &str, otps: &[&str]) -> serde_json::Value {
        let mut reply = serde_json::json!({
            "id": "stage-id",
            "packageName": format!("plain-pkg {token}"),
            "version": "1.0.0",
            "status": format!("see https://proxy.example/debug?otp={}", otps.join(",")),
            "echo": {
                "authorization": format!("Bearer {token}"),
                "npm-otp": otps,
            },
            format!("seen {token}"): [format!("token={}", urlencoding::encode(token))],
        });
        if let Some(first) = otps.first() {
            reply["tag"] = serde_json::json!(first.parse::<u64>().unwrap());
        }
        if let Some(last) = otps.last() {
            reply["updatedAt"] = serde_json::json!(last);
        }
        reply
    }

    fn assert_reply_leaves_out(reply: &serde_json::Value, secrets: &[&str]) {
        let rendered = reply.to_string();
        for secret in secrets {
            assert!(!rendered.contains(secret), "{secret} leaked: {rendered}");
        }
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert_eq!(reply["id"], "stage-id", "{rendered}");
        assert_eq!(reply["version"], "1.0.0", "{rendered}");
        assert!(
            reply
                .as_object()
                .unwrap()
                .keys()
                .all(|field| STAGE_ENTRY_FIELDS.contains(&field.as_str())),
            "{rendered}"
        );
    }

    #[test]
    fn a_stage_entry_keeps_only_its_documented_fields_and_redacts_a_number_that_is_an_otp() {
        let reply = serde_json::json!({
            "id": "stage-id",
            "packageName": "plain-pkg",
            "version": "1.0.0",
            "tag": 246810,
            "createdAt": 1_780_000_000,
            "status": ["not", "text"],
            "shasum": "abc123",
        });

        let entry = stage_entry(&reply, &KnownSecrets::new(&["npm-token", "246810"]));

        assert_eq!(
            entry,
            serde_json::json!({
                "id": "stage-id",
                "packageName": "plain-pkg",
                "version": "1.0.0",
                "tag": "<redacted>",
                "createdAt": 1_780_000_000,
            })
        );
    }

    #[tokio::test]
    async fn stage_mutation_reply_leaves_out_the_bearer_and_otp_it_reflects() {
        let server = MockServer::start().await;
        let token = "npm-stage-reply-token";
        let otp = "246810";
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .and(header("npm-otp", otp))
            .respond_with(ResponseTemplate::new(200).set_body_json(reflecting_reply(token, &[otp])))
            .expect(1)
            .mount(&server)
            .await;

        let reply = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            token,
            &server.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some(otp),
            true,
            false,
            NpmStageRuntime::production(),
        )
        .await
        .expect("a 200 approves the stage");

        assert_reply_leaves_out(&reply, &[token, otp]);
    }

    #[tokio::test]
    async fn stage_mutation_retry_reply_leaves_out_the_bearer_and_both_otps_it_reflects() {
        let server = MockServer::start().await;
        let token = "npm-stage-retry-token";
        let first_otp = "135791";
        let web_proof = "web-auth-proof-reflected-777";
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .and(header("npm-otp", web_proof))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(reflecting_reply(token, &[first_otp, web_proof])),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "authUrl": format!("{}/auth/start", server.uri()),
                "doneUrl": format!("{}/auth/done", server.uri()),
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

        let reply = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            token,
            &server.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some(first_otp),
            false,
            false,
            NpmStageRuntime::test(),
        )
        .await
        .expect("the retried approval succeeds");

        assert_reply_leaves_out(&reply, &[token, first_otp, web_proof]);
    }

    #[tokio::test]
    async fn stage_publish_and_view_replies_leave_out_the_bearer_they_reflect() {
        let server = MockServer::start().await;
        let token = "npm-stage-view-token";
        let mut published = reflecting_reply(token, &[]);
        published["stageId"] = serde_json::json!("stage-id");
        Mock::given(method("POST"))
            .and(path("/-/stage/package/plain-pkg"))
            .respond_with(ResponseTemplate::new(200).set_body_json(published))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/-/stage/123e4567-e89b-12d3-a456-426614174000"))
            .respond_with(ResponseTemplate::new(200).set_body_json(reflecting_reply(token, &[])))
            .expect(1)
            .mount(&server)
            .await;
        let tarball = std::sync::Arc::new(b"fake-tarball".to_vec());
        let hashes = crate::commands::publish_common::compute_hashes(&tarball);

        let staged = stage_publish(
            &lpm_registry::RegistryClient::new(),
            token,
            "plain-pkg",
            "1.0.0",
            &serde_json::json!({ "name": "plain-pkg", "version": "1.0.0" }),
            &tarball,
            &hashes,
            None,
            Some("public"),
            "latest",
            &server.uri(),
        )
        .await
        .expect("the stage publish succeeds");
        let viewed = view_staged_package(
            &lpm_registry::RegistryClient::new(),
            token,
            &server.uri(),
            &StageId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap(),
        )
        .await
        .expect("the stage view succeeds");

        assert_eq!(staged.stage_id, "stage-id");
        assert_reply_leaves_out(&staged.data, &[token]);
        assert_reply_leaves_out(&viewed, &[token]);
    }

    #[tokio::test]
    async fn stage_mutation_reflected_otp_is_redacted_from_error() {
        let server = MockServer::start().await;
        let otp_secret = "654321";
        let token_secret = "npm-stage-secret-token";
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("rejected otp={otp_secret} bearer={token_secret}")
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            token_secret,
            &server.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some(otp_secret),
            false,
            false,
            NpmStageRuntime::production(),
        )
        .await
        .expect_err("403 stage mutation must fail")
        .to_string();

        assert!(!err.contains(otp_secret), "OTP leaked in error: {err}");
        assert!(!err.contains(token_secret), "token leaked in error: {err}");
        assert!(
            err.contains("<redacted>"),
            "expected redaction marker: {err}"
        );
    }

    #[tokio::test]
    async fn stage_mutation_reflected_web_auth_proof_is_redacted_from_error() {
        let server = MockServer::start().await;
        let token_secret = "npm-stage-web-token";
        let web_proof = "web-auth-proof-secret-999";
        let auth_url = format!("{}/auth/start", server.uri());
        let done_url = format!("{}/auth/done", server.uri());

        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .and(header("npm-otp", web_proof))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("denied proof={web_proof} token={token_secret}")
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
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

        let err = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            token_secret,
            &server.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            None,
            false,
            false,
            NpmStageRuntime::test(),
        )
        .await
        .expect_err("reflected web-auth proof failure must return an error")
        .to_string();

        assert!(!err.contains(web_proof), "web-auth proof leaked: {err}");
        assert!(!err.contains(token_secret), "token leaked: {err}");
        assert!(
            err.contains("<redacted>"),
            "expected redaction marker: {err}"
        );
    }

    #[test]
    fn npm_stage_registry_resolution_honors_npm_config_registry_env_var() {
        let _env = crate::test_env::ScopedEnv::update([
            (
                "NPM_CONFIG_REGISTRY",
                Some("https://stage-private.example.test/".into()),
            ),
            ("npm_config_registry", None),
        ]);
        let resolved = resolve_npm_stage_registry_with_source(None, None).unwrap();
        assert_eq!(resolved.url, "https://stage-private.example.test");
    }

    #[tokio::test]
    async fn stage_rejected_otp_reports_rejection_instead_of_missing_otp() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/-/stage/stage-id/approve"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("www-authenticate", "OTP")
                    .set_body_json(serde_json::json!({ "error": "invalid otp" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let err = stage_otp_mutation(
            &lpm_registry::RegistryClient::new(),
            "test-token",
            &server.uri(),
            "-/stage/stage-id/approve",
            Method::POST,
            StageMutation::APPROVE,
            Some("123456"),
            true,
            true,
            NpmStageRuntime::test(),
        )
        .await
        .expect_err("rejected OTP must fail");
        assert!(
            !matches!(err, LpmError::OtpRequired { .. }),
            "a provided OTP that was rejected must not be reported as missing OTP: {err:?}"
        );
    }
}
