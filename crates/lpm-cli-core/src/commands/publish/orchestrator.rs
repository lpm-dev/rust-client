use super::npm_artifact::{prepare_npm_target_artifact, sigstore_signing_failed};
use super::output::{
    DryRunSummary, NpmTargetPreview, add_npm_target_preview, format_failure_help,
    format_lpm_publication_notice, format_multi_publish_partial_summary,
    format_multi_publish_success_summary, format_publish_retry_detail,
    format_single_publish_success_summary, format_swift_preparation_hint, format_upload_message,
    lpm_visibility, print_dry_run_summary, print_npm_targets, print_swift_release_rejection,
    print_tarball_contents, print_upload_details, publish_check_json, publish_detail,
    publish_result_json, tarball_files_json, visibility_from_access,
};
#[cfg(test)]
use super::prepare::read_publish_manifest;
use super::prepare::{
    PublishSource, prepare_publish_project_from_manifest_with_options,
    read_publish_manifest_from_source, validate_lpm_registry_body_size,
    validate_lpm_registry_file_count, validate_lpm_registry_tarball_size,
    validate_publish_tarball_size,
};
use super::provenance::{
    ProvenanceRequest, load_provenance_request_file, materialize_provenance_request,
    resolve_provenance_request_from_project_source,
};
use super::quality_gate::{quality_json, run_publish_quality_gate};
use super::secret_scan::run_publish_secret_scan;
use super::skills::compute_published_skills_digest;
use super::target::{MIN_SCORE_NEEDS_LPM, WAIT_NEEDS_LPM, check_target_flags, resolve_targets};
use super::types::{
    LpmPublicationStatus, NpmTargetArtifact, NpmTargetArtifactInput, PublicationFailure,
    PublicationWaitResult, PublishProject, PublishQualityGateInput, PublishResult, PublishTarget,
    ReportedFailure, ResolvedProvenance, hold_explanation,
};
use super::upload_lpm::{
    LpmPublishBody, OtpFailure, PUBLISH_COMMAND, RELEASE_PUBLISH_COMMAND, lpm_second_factor,
    publish_to_lpm,
};
use super::version_data::{build_publish_version_data, integrity_to_sha512_hex};
use super::wait::{DEFAULT_PUBLICATION_WAIT_TIMEOUT, wait_for_lpm_publication_with_oidc};
use crate::commands::skills::author;
use crate::commands::{npm_auth, publish_common, publish_npm};
use crate::prompt::PromptResultExt as _;
use crate::{auth, install_ui, oidc, provenance, sigstore};
use lpm_common::{LpmError, PackageName};
use lpm_registry::{PublishPreflightVerdict, RegistryClient};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Names the package a failed Trusted Publisher exchange was for, keeping
/// the failure's own code.
fn trusted_publisher_exchange_failed(error: LpmError, package: &str) -> LpmError {
    relayed_with_context(
        error,
        &format!("Trusted Publisher exchange for {package}"),
        format_args!("Trusted Publisher exchange failed for {package}"),
    )
}

/// An error a publish step relays with what the step was doing, keeping the
/// error's own code: a registry's answer names `subject`, and any other
/// error carries `context` in its message, or in a warning when its message
/// can't carry it.
fn relayed_with_context(
    error: LpmError,
    subject: &str,
    context: std::fmt::Arguments<'_>,
) -> LpmError {
    match error {
        LpmError::RegistryHttp(ref answer) if answer.subject.is_none() => {
            error.with_registry_subject(subject)
        }
        error => crate::commands::npmrc::report_note(error.with_note(context)),
    }
}

struct NpmFilePreflightInput<'a> {
    provenance_request: &'a ProvenanceRequest,
    targets: &'a [PublishTarget],
    target_names: &'a HashMap<String, String>,
    package_json_name: &'a str,
    version: &'a str,
    version_data: &'a serde_json::Value,
    source_bin_string: Option<&'a str>,
    tarball_data: &'a std::sync::Arc<Vec<u8>>,
    tarball_hashes: &'a std::sync::Arc<publish_common::TarballHashes>,
    rewritten_tarballs: &'a HashMap<String, publish_common::RewrittenTarball>,
    json_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmCompatiblePublishEndpoint {
    registry_url: String,
    tag_explicit: bool,
}

struct ResolvedNpmTargetCredential {
    token: String,
    auth_source: Option<&'static str>,
}

pub(crate) struct ReleasePublishClients {
    npm_preflight: Option<publish_npm::NpmRegistryClients>,
    registry_oidc: Option<reqwest::Client>,
    npm_oidc: Option<publish_npm::NpmRegistryClients>,
    /// The publish token each package's preflight exchanged, by registry and
    /// package, which its upload takes: the registry takes each provider
    /// token once.
    registry_publish_tokens: std::sync::Mutex<HashMap<(String, String), oidc::OidcToken>>,
    npm_provider_jwt: tokio::sync::OnceCell<oidc::NpmTrustedPublishJwt>,
    lpm_whoami: tokio::sync::OnceCell<lpm_registry::WhoamiResponse>,
    npm_publish: Option<publish_npm::NpmRegistryClients>,
}

impl ReleasePublishClients {
    /// The clients a release shares across its packages, each with `tls`'s
    /// `.npmrc` TLS settings for the registry it talks to.
    pub(crate) async fn new(
        tls: &RegistryClient,
        has_npm_compatible_targets: bool,
        has_lpm_target: bool,
        has_npm_target: bool,
        prepare_upload_clients: bool,
    ) -> Result<Self, LpmError> {
        let registry_oidc = if has_lpm_target && oidc::registry_exchange_jwt_available() {
            Some(oidc::build_registry_oidc_exchange_client(
                tls.tls_client_builder_for(tls.base_url()).await?,
            )?)
        } else {
            None
        };
        let npm_oidc = (has_npm_target && oidc::npm_trusted_publish_jwt_available()).then(|| {
            publish_npm::NpmRegistryClients::new(tls, npm_auth::build_npm_oidc_exchange_client)
        });
        let npm_preflight = has_npm_compatible_targets.then(|| {
            publish_npm::NpmRegistryClients::new(
                tls,
                publish_npm::build_npm_publish_preflight_client,
            )
        });
        let npm_publish = (has_npm_compatible_targets && prepare_upload_clients)
            .then(|| publish_npm::NpmRegistryClients::for_publishing(tls));
        Ok(Self {
            npm_preflight,
            registry_oidc,
            npm_oidc,
            registry_publish_tokens: std::sync::Mutex::new(HashMap::new()),
            npm_provider_jwt: tokio::sync::OnceCell::new(),
            lpm_whoami: tokio::sync::OnceCell::new(),
            npm_publish,
        })
    }

    /// The release's Trusted Publisher exchange of its CI identity for a
    /// publish token for `package_name`, or `None` when the release has no
    /// CI identity to exchange. A package's preflight exchanges, and its
    /// upload takes the token the preflight got while it is still good. Each
    /// exchange sends a provider token of its own, since LPM.dev takes each
    /// once: the GitHub Actions runtime mints a fresh one every time. An
    /// upload whose kept token expired, where a job's fixed OIDC token can't
    /// be exchanged again, is the error, before any exchange.
    fn registry_publish_token_exchange<'a>(
        &'a self,
        registry_url: &'a str,
        package_name: &'a str,
        publication_wait_timeout: Option<std::time::Duration>,
    ) -> Result<
        Option<impl std::future::Future<Output = Result<oidc::OidcToken, LpmError>> + 'a>,
        LpmError,
    > {
        let Some(client) = self.registry_oidc.as_ref() else {
            return Ok(None);
        };
        let kept = match publication_wait_timeout {
            None => self.preflight_publish_token(registry_url, package_name)?,
            Some(_) => KeptPublishToken::Refresh { fallback: None },
        };
        Ok(Some(async move {
            let fallback = match kept {
                KeptPublishToken::Take(token) => return Ok(token),
                KeptPublishToken::Refresh { fallback } => fallback,
            };
            oidc::validate_registry_exchange_url(registry_url)?;
            let exchanged = async {
                let provider_jwt = oidc::resolve_registry_exchange_jwt().await?;
                oidc::exchange_publish_oidc_token_with_client_and_jwt(
                    client,
                    registry_url,
                    package_name,
                    &provider_jwt,
                    publication_wait_timeout,
                )
                .await
            }
            .await;
            upload_token_after_refresh(
                exchanged,
                fallback,
                package_name,
                lpm_common::Timestamp::now(),
            )
        }))
    }

    /// Keeps the publish token `package_name`'s preflight on `registry_url`
    /// exchanged, for its upload.
    fn keep_preflight_publish_token(
        &self,
        registry_url: &str,
        package_name: &str,
        token: &oidc::OidcToken,
    ) {
        self.registry_publish_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (registry_url.to_owned(), package_name.to_owned()),
                token.clone(),
            );
    }

    /// What the upload of `package_name` to `registry_url` does with the
    /// publish token its preflight exchanged; see [`kept_publish_token`].
    fn preflight_publish_token(
        &self,
        registry_url: &str,
        package_name: &str,
    ) -> Result<KeptPublishToken, LpmError> {
        let kept = self
            .registry_publish_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(registry_url.to_owned(), package_name.to_owned()));
        kept_publish_token(
            kept,
            oidc::fixed_publish_token_variable(),
            package_name,
            lpm_common::Timestamp::now(),
        )
    }
}

/// What an upload does with the publish token its preflight exchanged.
#[derive(Debug)]
enum KeptPublishToken {
    Take(oidc::OidcToken),
    /// Exchange afresh, and fall back to `fallback`, the preflight's token,
    /// if that exchange fails and the token still lasts
    /// [`FALLBACK_SHORTEST_LIFE`] by then.
    Refresh {
        fallback: Option<oidc::OidcToken>,
    },
}

/// How long a preflight's publish token must still last for its upload to
/// take it, where a fresh exchange is free instead: two thirds of the 15
/// minutes LPM.dev gives one, so a slow upload of a large tarball doesn't
/// outlast it.
const FRESH_EXCHANGE_MARGIN: lpm_common::timestamp::Duration =
    lpm_common::timestamp::Duration::minutes(10);

/// How long a preflight's publish token must still last for its upload to
/// fall back to it when a fresh exchange failed.
const FALLBACK_SHORTEST_LIFE: lpm_common::timestamp::Duration =
    lpm_common::timestamp::Duration::MINUTE;

fn lasts_past(
    token: &oidc::OidcToken,
    now: lpm_common::Timestamp,
    margin: lpm_common::timestamp::Duration,
) -> bool {
    now.checked_add(margin)
        .is_some_and(|at| token.expires_at.is_none_or(|expires_at| expires_at > at))
}

/// What an upload at `now` does with `kept`, the publish token its
/// preflight exchanged. Where a fresh exchange is free, as with the GitHub
/// Actions runtime, one that expires within [`FRESH_EXCHANGE_MARGIN`] is left
/// for a fresh exchange, so an upload never races it. A job's fixed OIDC
/// token, `fixed`, can't be exchanged again, so with one the upload takes
/// the preflight's token while it is good at all, and one that expired is
/// the error.
fn kept_publish_token(
    kept: Option<oidc::OidcToken>,
    fixed: Option<&'static str>,
    package_name: &str,
    now: lpm_common::Timestamp,
) -> Result<KeptPublishToken, LpmError> {
    let Some(token) = kept else {
        return Ok(KeptPublishToken::Refresh { fallback: None });
    };
    let margin = if fixed.is_some() {
        lpm_common::timestamp::Duration::ZERO
    } else {
        FRESH_EXCHANGE_MARGIN
    };
    match (lasts_past(&token, now, margin), fixed) {
        (true, _) => Ok(KeptPublishToken::Take(token)),
        (false, None) => {
            let fallback = lasts_past(&token, now, FALLBACK_SHORTEST_LIFE).then_some(token);
            Ok(KeptPublishToken::Refresh { fallback })
        }
        (false, Some(variable)) => Err(LpmError::Publish(format!(
            "the publish token this release's preflight got for {package_name} expired \
             before its upload, and the registry takes {variable} once, so it can't get \
             another: release {package_name} again from a new job, or unset {variable} and \
             set LPM_TOKEN to a publish token"
        ))),
    }
}

/// The publish token an upload at `now` takes once its fresh exchange
/// ended as `exchanged`: that exchange's, or when it failed, `fallback`
/// while it still lasts [`FALLBACK_SHORTEST_LIFE`]. A fresh exchange can
/// wait out rate limits for a minute or more, so the fallback's life is
/// judged again after it.
fn upload_token_after_refresh(
    exchanged: Result<oidc::OidcToken, LpmError>,
    fallback: Option<oidc::OidcToken>,
    package_name: &str,
    now: lpm_common::Timestamp,
) -> Result<oidc::OidcToken, LpmError> {
    match (exchanged, fallback) {
        (Err(error), Some(token)) if lasts_past(&token, now, FALLBACK_SHORTEST_LIFE) => {
            tracing::debug!(
                "a fresh publish token for {package_name} failed ({error}); its \
                 preflight's still works"
            );
            Ok(token)
        }
        (exchanged, _) => exchanged,
    }
}

struct PublishTransactionRoot {
    path: PathBuf,
    directory: cap_std::fs::Dir,
    identity: same_file::Handle,
}

impl PublishTransactionRoot {
    #[inline]
    fn path(&self) -> &Path {
        &self.path
    }
}

pub(crate) struct PreparedPublish {
    publish_started: std::time::Instant,
    dry_run: bool,
    check_only: bool,
    wait_for_publication: bool,
    otp: Option<String>,
    yes: bool,
    json_output: bool,
    targets: Vec<PublishTarget>,
    targets_lpm: bool,
    cli_access: Option<String>,
    publication_wait_timeout: Option<std::time::Duration>,
    target_names: HashMap<String, String>,
    has_skills: bool,
    local_skills_digest: Option<String>,
    /// What the skill checks found that doesn't stop the publish, reported
    /// with the LPM.dev result.
    skill_notices: Vec<String>,
    /// What the lpm.config.json checks found that doesn't stop the publish,
    /// reported with every target's result.
    source_config_warnings: Vec<String>,
    pkg_json: serde_json::Value,
    name: String,
    version: String,
    publish_config: Option<lpm_runner::lpm_json::PublishConfig>,
    readme: Option<String>,
    tarball_data: std::sync::Arc<Vec<u8>>,
    tarball_hashes: std::sync::Arc<publish_common::TarballHashes>,
    tarball_files: Vec<publish_common::TarballFile>,
    tarball_size: usize,
    lpm_config: Option<serde_json::Value>,
    detected_ecosystem: String,
    swift_manifest: Option<serde_json::Value>,
    provenance_request: ProvenanceRequest,
    rewritten_tarballs: HashMap<String, publish_common::RewrittenTarball>,
    version_data: serde_json::Value,
    precomputed_npm_artifacts: HashMap<String, NpmTargetArtifact>,
    quality_report: Option<lpm_security::quality::QualityReport>,
    npm_version_preflighted: bool,
    publish_lifecycle: Option<std::sync::Arc<super::lifecycle::PublishLifecycle>>,
    publish_lifecycle_dir: PathBuf,
}

/// What a publish reports when a target it published to failed.
pub(crate) const TARGETS_FAILED: &str = "one or more publish targets failed";

pub(crate) struct PublishExecutionReport {
    pub(crate) success: bool,
    pub(crate) results: Vec<serde_json::Value>,
    pub(crate) warnings: Vec<String>,
    json_output: bool,
    any_upload_failed: bool,
    publication_failure: Option<PublicationFailure>,
    lifecycle_error: Option<ReportedFailure>,
}

impl PublishExecutionReport {
    fn successful_with_warnings(json_output: bool, warnings: Vec<String>) -> Self {
        Self {
            success: true,
            results: Vec::new(),
            warnings,
            json_output,
            any_upload_failed: false,
            publication_failure: None,
            lifecycle_error: None,
        }
    }

    fn into_command_result(self) -> Result<(), LpmError> {
        if self.success {
            return Ok(());
        }
        if self.json_output || self.lifecycle_error.is_some() {
            Err(LpmError::ExitCode(1))
        } else if self.any_upload_failed {
            Err(LpmError::Publish(TARGETS_FAILED.into()))
        } else if let Some(failure) = self.publication_failure {
            Err(LpmError::Registry(failure.summary().into()))
        } else {
            Ok(())
        }
    }

    /// Why the publish failed, as a release's result for the package
    /// reports it.
    pub(crate) fn failure(&self) -> ReportedFailure {
        if let Some(error) = &self.lifecycle_error {
            return ReportedFailure {
                message: lpm_common::sanitize_terminal_inline(&error.message).into_owned(),
                ..error.clone()
            };
        }
        if self.any_upload_failed {
            return ReportedFailure::new(TARGETS_FAILED, "publish");
        }
        if let Some(failure) = self.publication_failure {
            return ReportedFailure::new(failure.summary(), "registry");
        }
        ReportedFailure::new("publish failed", "publish")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedPublishTarget {
    target: PublishTarget,
    name: String,
    npm_endpoint: Option<NpmCompatiblePublishEndpoint>,
}

pub(crate) struct PublishTargetPreflight {
    pub(crate) target_display: String,
    pub(crate) version_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublishIntent {
    project_directory_identity: crate::commands::publish_common::DirectoryIdentity,
    package_name: String,
    package_version: String,
    package_manifest_fingerprint: [u8; 32],
    projected_manifest_fingerprint: [u8; 32],
    publish_config_fingerprint: [u8; 32],
    targets: Vec<ResolvedPublishTarget>,
}

impl PublishIntent {
    pub(crate) fn package_name(&self) -> &str {
        &self.package_name
    }

    pub(crate) fn package_version(&self) -> &str {
        &self.package_version
    }

    pub(crate) fn preflight_target_count(&self) -> usize {
        self.targets.len()
    }

    pub(crate) fn has_npm_compatible_targets(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.npm_endpoint.is_some())
    }

    pub(crate) fn has_lpm_target(&self) -> bool {
        self.targets
            .iter()
            .any(|target| matches!(target.target, PublishTarget::Lpm))
    }

    pub(crate) fn has_npm_target(&self) -> bool {
        self.targets
            .iter()
            .any(|target| matches!(target.target, PublishTarget::Npm))
    }

    pub(crate) async fn preflight_target(
        &self,
        target_index: usize,
        client: &RegistryClient,
        clients: &ReleasePublishClients,
        permits: &ReleasePreflightPermits,
    ) -> Result<PublishTargetPreflight, LpmError> {
        let resolved = self.targets.get(target_index).ok_or_else(|| {
            LpmError::Internal("release publish preflight target index is invalid".into())
        })?;
        let version_exists = match &resolved.target {
            PublishTarget::Lpm => {
                let light_permit = permits.acquire_light().await?;
                let oidc_client;
                let client = if let Some(exchange) = clients.registry_publish_token_exchange(
                    client.base_url(),
                    &resolved.name,
                    None,
                )? {
                    let oidc_token = exchange.await.map_err(|error| {
                        trusted_publisher_exchange_failed(error, &resolved.name)
                    })?;
                    clients.keep_preflight_publish_token(
                        client.base_url(),
                        &resolved.name,
                        &oidc_token,
                    );
                    oidc_client = client
                        .clone_with_config()
                        .with_token_override(oidc_token.token);
                    &oidc_client
                } else {
                    client
                };
                let verdict = client
                    .publish_preflight(&resolved.name, &self.package_version, None)
                    .await?;
                drop(light_permit);
                if let PublishPreflightVerdict::Refused {
                    status,
                    code,
                    error,
                    ..
                } = &verdict
                    && lpm_dev_has_the_version(
                        *status,
                        code.as_deref(),
                        error,
                        &self.package_version,
                    )
                {
                    return Ok(PublishTargetPreflight {
                        target_display: resolved.target.display_name().to_string(),
                        version_exists: true,
                    });
                }
                // Any other refusal is the error the request's failure is,
                // as `--json` reports it.
                let accepted = verdict.into_result().map_err(|error| {
                    relayed_with_context(
                        error,
                        &preflight_subject(&resolved.name, &self.package_version),
                        format_args!(
                            "LPM.dev publish preflight failed for {}@{}",
                            resolved.name, self.package_version
                        ),
                    )
                })?;
                if !accepted.package_exists {
                    false
                } else {
                    let _metadata_permit = permits.acquire_heavy_metadata().await?;
                    let package_name = PackageName::parse(&resolved.name)?;
                    match client.refetch_package_metadata(&package_name).await {
                        Ok(metadata) => {
                            if metadata.name != resolved.name {
                                return Err(LpmError::Registry(format!(
                                    "LPM metadata returned an unexpected package (expected '{}', received '{}')",
                                    resolved.name, metadata.name
                                )));
                            }
                            metadata.versions.contains_key(&self.package_version)
                        }
                        Err(error) if error.is_not_found() => false,
                        Err(error) => return Err(error),
                    }
                }
            }
            PublishTarget::Npm
            | PublishTarget::GitHub
            | PublishTarget::GitLab
            | PublishTarget::Custom(_) => {
                let endpoint = resolved.npm_endpoint.as_ref().ok_or_else(|| {
                    LpmError::Internal(format!(
                        "no npm-compatible endpoint resolved for {}",
                        resolved.target.display_name()
                    ))
                })?;
                let npm_client = clients
                    .npm_preflight
                    .as_ref()
                    .ok_or_else(|| {
                        LpmError::Internal("npm publish preflight client is unavailable".into())
                    })?
                    .for_registry(&endpoint.registry_url)
                    .await?;
                let _permit = if endpoint.tag_explicit {
                    permits.acquire_light().await?
                } else {
                    permits.acquire_heavy_metadata().await?
                };
                let credential = resolve_npm_target_credential(
                    client,
                    &resolved.target,
                    &resolved.name,
                    &endpoint.registry_url,
                    Some(clients),
                )
                .await?;
                matches!(
                    publish_npm::preflight_npm_publish_version_with_client(
                        &npm_client,
                        &credential.token,
                        &resolved.name,
                        &self.package_version,
                        endpoint.tag_explicit,
                        &endpoint.registry_url,
                    )
                    .await?,
                    publish_npm::NpmPublishVersionPreflight::AlreadyPublished
                )
            }
        };
        Ok(PublishTargetPreflight {
            target_display: resolved.target.display_name().to_string(),
            version_exists,
        })
    }

    pub(crate) fn publication_coordinates<'a>(
        &'a self,
        lpm_registry_url: &'a str,
    ) -> impl Iterator<Item = (&'static str, &'a str, &'a str, &'a str)> + 'a {
        self.targets.iter().map(move |resolved| {
            let (protocol, endpoint) = match &resolved.npm_endpoint {
                Some(endpoint) => ("npm", endpoint.registry_url.as_str()),
                None => ("lpm", lpm_registry_url),
            };
            (
                protocol,
                endpoint,
                resolved.name.as_str(),
                self.package_version.as_str(),
            )
        })
    }
}

/// Bounds release preflight HTTP concurrency separately from full-packument
/// memory concurrency so lightweight preflight probes do not stall behind one
/// large metadata download while full packuments remain strictly capped.
pub(crate) struct ReleasePreflightPermits {
    requests: tokio::sync::Semaphore,
    heavy_metadata: tokio::sync::Semaphore,
}

pub(crate) struct ReleasePreflightGuard<'a> {
    _request: tokio::sync::SemaphorePermit<'a>,
    _heavy: Option<tokio::sync::SemaphorePermit<'a>>,
}

impl ReleasePreflightPermits {
    pub(crate) fn new(request_limit: usize, heavy_metadata_limit: usize) -> Self {
        Self {
            requests: tokio::sync::Semaphore::new(request_limit),
            heavy_metadata: tokio::sync::Semaphore::new(heavy_metadata_limit),
        }
    }

    pub(crate) async fn acquire_light(&self) -> Result<ReleasePreflightGuard<'_>, LpmError> {
        let request = self.requests.acquire().await.map_err(|_| {
            LpmError::Internal("release preflight scheduler closed unexpectedly".into())
        })?;
        Ok(ReleasePreflightGuard {
            _request: request,
            _heavy: None,
        })
    }

    pub(crate) async fn acquire_heavy_metadata(
        &self,
    ) -> Result<ReleasePreflightGuard<'_>, LpmError> {
        // Acquire heavy_metadata before requests so waiting packument fetches
        // never hold an HTTP slot idle while queued behind another packument.
        let heavy = self.heavy_metadata.acquire().await.map_err(|_| {
            LpmError::Internal("release preflight scheduler closed unexpectedly".into())
        })?;
        let request = self.requests.acquire().await.map_err(|_| {
            LpmError::Internal("release preflight scheduler closed unexpectedly".into())
        })?;
        Ok(ReleasePreflightGuard {
            _request: request,
            _heavy: Some(heavy),
        })
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_publish_intent(
    project_dir: &Path,
    workspace: &lpm_workspace::Workspace,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
) -> Result<PublishIntent, LpmError> {
    let manifest = read_publish_manifest(project_dir)?;
    publish_intent_from_manifest(
        &manifest,
        workspace,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_publish_intent_from_source(
    source: PublishSource,
    workspace: &lpm_workspace::Workspace,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    allow_ts_exports: bool,
) -> Result<PublishIntent, LpmError> {
    let manifest =
        super::prepare::select_publish_projection(read_publish_manifest_from_source(source)?)?;
    publish_intent_from_manifest(
        &manifest,
        workspace,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        allow_ts_exports,
    )
}

#[allow(clippy::too_many_arguments)]
fn publish_intent_from_manifest(
    manifest: &super::prepare::PublishManifest,
    workspace: &lpm_workspace::Workspace,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    allow_ts_exports: bool,
) -> Result<PublishIntent, LpmError> {
    let (targets, target_names) = resolve_publish_targets(
        manifest,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        None,
    )?;
    let mut resolved_targets = Vec::with_capacity(targets.len());
    for target in targets {
        let key = target.key();
        let name = target_names.get(&key).cloned().ok_or_else(|| {
            LpmError::Internal(format!("no name resolved for {}", target.display_name()))
        })?;
        let npm_endpoint =
            resolve_npm_compatible_publish_endpoint(&target, manifest.publish_config.as_ref())?;
        resolved_targets.push(ResolvedPublishTarget {
            target,
            name,
            npm_endpoint,
        });
    }
    let publish_config = serde_json::to_vec(&manifest.publish_config).map_err(|error| {
        LpmError::Internal(format!("failed to fingerprint publish config: {error}"))
    })?;
    let (projected_manifest_fingerprint, projected_pkg) =
        projected_manifest_fingerprint(manifest, workspace)?;
    let _ = crate::commands::manifest_projection::validate_executable_ts_entrypoints_in_dir(
        &projected_pkg,
        manifest.package_json_path.parent(),
        &manifest.name,
        "publish",
        allow_ts_exports,
    )?;
    Ok(PublishIntent {
        project_directory_identity:
            crate::commands::publish_common::DirectoryIdentity::from_directory(
                &manifest.package_json_parent,
            )
            .map_err(LpmError::Io)?,
        package_name: manifest.name.clone(),
        package_version: manifest.version.clone(),
        package_manifest_fingerprint: Sha256::digest(manifest.package_json_content.as_bytes())
            .into(),
        projected_manifest_fingerprint,
        publish_config_fingerprint: Sha256::digest(&publish_config).into(),
        targets: resolved_targets,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_publish_intent(
    project_dir: &Path,
    manifest: &super::prepare::PublishManifest,
    workspace: &lpm_workspace::Workspace,
    expected: &PublishIntent,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    allow_ts_exports: bool,
) -> Result<(), LpmError> {
    let actual = publish_intent_from_manifest(
        manifest,
        workspace,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        allow_ts_exports,
    )?;
    if actual != *expected {
        let subject = if actual.package_manifest_fingerprint
            == expected.package_manifest_fingerprint
            && actual.projected_manifest_fingerprint != expected.projected_manifest_fingerprint
        {
            "workspace or catalog dependency projection"
        } else {
            "publish inputs"
        };
        return Err(LpmError::Release(format!(
            "{subject} for {} changed after release publish preflight; retry the command",
            project_dir.display(),
        )));
    }
    Ok(())
}

fn projected_manifest_fingerprint(
    manifest: &super::prepare::PublishManifest,
    workspace: &lpm_workspace::Workspace,
) -> Result<([u8; 32], serde_json::Value), LpmError> {
    let source = manifest.package_json_content.as_bytes();
    let mut projected = manifest.pkg_json.clone();
    let package_dir = manifest
        .package_json_path
        .parent()
        .unwrap_or(&workspace.root);
    let ws_rewritten = publish_common::rewrite_workspace_deps_in_package_json_value(
        &mut projected,
        workspace,
        package_dir,
    )?;
    let cfg_projected = crate::commands::manifest_projection::apply_publish_config_projection(
        &mut projected,
        "publish",
    )?;
    if !ws_rewritten && !cfg_projected {
        return Ok((Sha256::digest(source).into(), projected));
    }
    let projected_bytes = serde_json::to_vec_pretty(&projected).map_err(|error| {
        LpmError::Internal(format!(
            "failed to fingerprint projected package.json: {error}"
        ))
    })?;
    Ok((Sha256::digest(projected_bytes).into(), projected))
}

#[allow(clippy::too_many_arguments)]
fn resolve_publish_targets(
    manifest: &super::prepare::PublishManifest,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    cli_access: Option<&str>,
) -> Result<(Vec<PublishTarget>, HashMap<String, String>), LpmError> {
    let targets = resolve_targets(
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        manifest.publish_config.as_ref(),
    )?;
    const MAX_REGISTRIES: usize = 5;
    if targets.len() > MAX_REGISTRIES {
        return Err(LpmError::Publish(format!(
            "too many target registries ({}, max {MAX_REGISTRIES})",
            targets.len()
        )));
    }
    if cli_access.is_some() && targets.iter().all(|t| matches!(t, PublishTarget::Lpm)) {
        return Err(LpmError::Publish(
            "`--access` applies only to npm-compatible registries (pass `--npm`, `--github`, `--gitlab`, or `--registry` alongside `--access`)"
                .into(),
        ));
    }
    let target_names = resolve_target_names_with_access(manifest, &targets, cli_access)?;
    let mut destinations = HashMap::with_capacity(targets.len());
    for target in &targets {
        let Some(endpoint) =
            resolve_npm_compatible_publish_endpoint(target, manifest.publish_config.as_ref())?
        else {
            continue;
        };
        let endpoint = super::target::normalized_custom_publish_endpoint(&endpoint.registry_url)
            .ok_or_else(|| LpmError::Internal("invalid publish registry endpoint".into()))?;
        let name = target_names.get(&target.key()).ok_or_else(|| {
            LpmError::Internal("publish target has no resolved package name".into())
        })?;
        if let Some(previous) = destinations.insert((endpoint, name), target.display_name()) {
            return Err(LpmError::Publish(format!(
                "{previous} and {} resolve to the same publication destination for {name}; select only one target",
                target.display_name()
            )));
        }
    }
    Ok((targets, target_names))
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    dry_run: bool,
    check_only: bool,
    wait_for_publication: bool,
    wait_timeout_seconds: Option<u64>,
    otp: Option<&str>,
    yes: bool,
    ignore_scripts: bool,
    json_output: bool,
    min_score: Option<u32>,
    allow_secrets: bool,
    allow_ts_exports: bool,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    cli_access: Option<&str>,
    provenance_flag: bool,
    no_provenance: bool,
    provenance_file: Option<&Path>,
) -> Result<(), LpmError> {
    check_target_flags(
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        min_score,
        wait_for_publication,
    )?;
    let publish_source = PublishSource::open(project_dir)?;
    let project_dir = publish_source.project_dir().to_path_buf();
    let transaction_root = select_publish_transaction_root(&project_dir, &publish_source)?;
    let prepare = async {
        ensure_publish_transaction_root_unchanged(
            &project_dir,
            &publish_source,
            &transaction_root,
        )?;
        publish_source.validate_named_project_root()?;
        if dry_run || check_only {
            crate::release_plan::ensure_no_pending_release_transaction_from_open_root(
                transaction_root.path(),
                &transaction_root.directory,
            )?;
        } else if crate::release_plan::has_release_transaction_from_open_root(
            transaction_root.path(),
            &transaction_root.directory,
        )? {
            let workspace = lpm_workspace::discover_workspace_from_open_root(
                transaction_root.path(),
                &transaction_root.directory,
                transaction_root.path(),
            )
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
            let allowed_manifests = workspace.map_or_else(
                || vec![transaction_root.path().join("package.json")],
                |workspace| {
                    crate::commands::release::release_workspace_manifest_paths(&workspace, true)
                },
            );
            crate::release_plan::recover_pending_release_transaction_from_open_root(
                transaction_root.path(),
                &transaction_root.directory,
                &allowed_manifests,
            )?;
        }
        prepare_with_workspace_lock_held(
            &project_dir,
            publish_source,
            dry_run,
            check_only,
            wait_for_publication,
            wait_timeout_seconds,
            otp,
            yes,
            ignore_scripts,
            json_output,
            min_score,
            allow_secrets,
            allow_ts_exports,
            cli_npm,
            cli_lpm,
            cli_github,
            cli_gitlab,
            cli_registry,
            cli_access,
            provenance_flag,
            no_provenance,
            provenance_file,
        )
        .await
    };
    if check_only || (dry_run && ignore_scripts) {
        let lock_directory = open_publish_lock_directory_readonly_fallback(&transaction_root)?;
        lpm_common::paths::with_project_shared_lock_async_readonly_fallback(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            async {
                let prepared = prepare.await?;
                execute_prepared(client, prepared).await
            },
        )
        .await
    } else if dry_run {
        let lock_directory =
            open_publish_lock_directory_exclusive_readonly_fallback(&transaction_root)?;
        lpm_common::paths::with_project_exclusive_lock_async_readonly_fallback(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            async {
                let prepared = prepare.await?;
                execute_prepared(client, prepared).await
            },
        )
        .await
    } else {
        let lock_directory = open_publish_lock_directory(&transaction_root)?;
        let publication_lock_directory = lock_directory.try_clone()?;
        with_publish_install_lock(lock_directory, false, async {
            let prepared = prepare.await?;
            with_publish_publication_lock(
                publication_lock_directory,
                execute_prepared(client, prepared),
            )
            .await
        })
        .await
    }
}

fn open_publish_lock_directory(
    transaction_root: &PublishTransactionRoot,
) -> Result<lpm_common::ProjectLockDirectory, LpmError> {
    lpm_common::ProjectLockDirectory::open_or_create(
        &transaction_root.directory,
        transaction_root.path(),
    )
}

fn open_publish_lock_directory_readonly_fallback(
    transaction_root: &PublishTransactionRoot,
) -> Result<Option<lpm_common::ProjectLockDirectory>, LpmError> {
    lpm_common::ProjectLockDirectory::open_or_create_readonly_fallback(
        &transaction_root.directory,
        transaction_root.path(),
    )
}

fn open_publish_lock_directory_exclusive_readonly_fallback(
    transaction_root: &PublishTransactionRoot,
) -> Result<Option<lpm_common::ProjectLockDirectory>, LpmError> {
    lpm_common::ProjectLockDirectory::open_or_create_exclusive_readonly_fallback(
        &transaction_root.directory,
        transaction_root.path(),
    )
}

async fn with_publish_install_lock<R>(
    lock_directory: lpm_common::ProjectLockDirectory,
    shared: bool,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    if shared {
        lpm_common::with_project_shared_lock_async(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            body,
        )
        .await
    } else {
        lpm_common::with_project_exclusive_lock_async(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            body,
        )
        .await
    }
}

async fn with_publish_publication_lock<R>(
    lock_directory: lpm_common::ProjectLockDirectory,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    lpm_common::with_project_exclusive_lock_async(
        lock_directory,
        lpm_common::ProjectLockKind::Publish,
        body,
    )
    .await
}

pub(crate) async fn with_publish_install_lock_for_project<R>(
    project_dir: &Path,
    shared: bool,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let publish_source = PublishSource::open(project_dir)?;
    let transaction_root = select_publish_transaction_root(project_dir, &publish_source)?;
    let lock_directory = open_publish_lock_directory(&transaction_root)?;
    with_publish_install_lock(lock_directory, shared, async {
        ensure_publish_transaction_root_unchanged(project_dir, &publish_source, &transaction_root)?;
        crate::release_plan::ensure_no_pending_release_transaction_from_open_root(
            transaction_root.path(),
            &transaction_root.directory,
        )?;
        body.await
    })
    .await
}

fn select_publish_transaction_root(
    project_dir: &Path,
    publish_source: &PublishSource,
) -> Result<PublishTransactionRoot, LpmError> {
    publish_source.validate_named_project_root()?;
    let project_directory = publish_source.try_clone_directory()?;
    let workspace =
        lpm_workspace::find_workspace_root_from_open_project(project_dir, &project_directory)
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let (path, directory) = workspace.map_or_else(
        || (project_dir.to_path_buf(), project_directory),
        lpm_workspace::OpenWorkspaceRoot::into_parts,
    );
    let identity =
        same_file::Handle::from_file(directory.try_clone().map_err(LpmError::Io)?.into_std_file())
            .map_err(LpmError::Io)?;
    Ok(PublishTransactionRoot {
        path,
        directory,
        identity,
    })
}

fn ensure_publish_transaction_root_unchanged(
    project_dir: &Path,
    publish_source: &PublishSource,
    expected: &PublishTransactionRoot,
) -> Result<(), LpmError> {
    let current = select_publish_transaction_root(project_dir, publish_source)?;
    if current.path != expected.path || current.identity != expected.identity {
        return Err(LpmError::Publish(format!(
            "publish project scope changed while waiting for the transaction lock ({} -> {}); retry the command",
            expected.path.display(),
            current.path.display()
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_with_workspace_lock_held(
    project_dir: &Path,
    publish_source: PublishSource,
    dry_run: bool,
    check_only: bool,
    wait_for_publication: bool,
    wait_timeout_seconds: Option<u64>,
    otp: Option<&str>,
    yes: bool,
    ignore_scripts: bool,
    json_output: bool,
    min_score: Option<u32>,
    allow_secrets: bool,
    allow_ts_exports: bool,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    cli_access: Option<&str>,
    provenance_flag: bool,
    no_provenance: bool,
    provenance_file: Option<&Path>,
) -> Result<PreparedPublish, LpmError> {
    let publish_lifecycle = if check_only {
        None
    } else {
        super::lifecycle::PublishLifecycle::load_for_publish(
            project_dir,
            yes,
            ignore_scripts,
            json_output,
        )?
    };
    if let Some(lifecycle) = &publish_lifecycle {
        lifecycle.run_before_pack(project_dir, json_output)?;
    }
    let publish_manifest = super::prepare::select_publish_projection(
        read_publish_manifest_from_source(publish_source)?,
    )?;
    let workspace = super::prepare::discover_workspace_for_publish(project_dir, &publish_manifest)?;
    let mut prepared = prepare_publish_manifest_with_workspace_lock_held(
        project_dir,
        publish_manifest,
        workspace.as_ref(),
        dry_run,
        check_only,
        wait_for_publication,
        wait_timeout_seconds,
        otp,
        yes,
        json_output,
        min_score,
        allow_secrets,
        allow_ts_exports,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        cli_access,
        provenance_flag,
        no_provenance,
        provenance_file,
        false,
    )
    .await?;
    if let Some(lifecycle) = &publish_lifecycle {
        lifecycle.run_after_pack(project_dir, json_output)?;
    }
    prepared.publish_lifecycle = publish_lifecycle.map(std::sync::Arc::new);
    Ok(prepared)
}

pub(crate) fn finish_release_publish_preparation(
    mut prepared: PreparedPublish,
    publish_lifecycle: Option<std::sync::Arc<super::lifecycle::PublishLifecycle>>,
    project_dir: &Path,
    json_output: bool,
) -> Result<PreparedPublish, LpmError> {
    if let Some(lifecycle) = &publish_lifecycle {
        lifecycle.run_after_pack(project_dir, json_output)?;
    }
    prepared.publish_lifecycle = publish_lifecycle;
    prepared.publish_lifecycle_dir = project_dir.to_path_buf();
    Ok(prepared)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_intent_with_workspace_lock_held(
    project_dir: &Path,
    publish_manifest: super::prepare::PublishManifest,
    workspace: &lpm_workspace::Workspace,
    intent: &PublishIntent,
    dry_run: bool,
    check_only: bool,
    wait_for_publication: bool,
    wait_timeout_seconds: Option<u64>,
    otp: Option<&str>,
    yes: bool,
    json_output: bool,
    min_score: Option<u32>,
    allow_secrets: bool,
    allow_ts_exports: bool,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    provenance_flag: bool,
    no_provenance: bool,
    provenance_file: Option<&Path>,
) -> Result<PreparedPublish, LpmError> {
    validate_publish_intent(
        project_dir,
        &publish_manifest,
        workspace,
        intent,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        allow_ts_exports,
    )?;
    prepare_publish_manifest_with_workspace_lock_held(
        project_dir,
        publish_manifest,
        Some(workspace),
        dry_run,
        check_only,
        wait_for_publication,
        wait_timeout_seconds,
        otp,
        yes,
        json_output,
        min_score,
        allow_secrets,
        allow_ts_exports,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        None,
        provenance_flag,
        no_provenance,
        provenance_file,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_intent_with_workspace_lock_held(
    project_dir: &Path,
    publish_manifest: &super::prepare::PublishManifest,
    workspace: &lpm_workspace::Workspace,
    intent: &PublishIntent,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    allow_ts_exports: bool,
) -> Result<(), LpmError> {
    validate_publish_intent(
        project_dir,
        publish_manifest,
        workspace,
        intent,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        allow_ts_exports,
    )
}

#[allow(clippy::too_many_arguments)]
async fn prepare_publish_manifest_with_workspace_lock_held(
    project_dir: &Path,
    publish_manifest: super::prepare::PublishManifest,
    workspace: Option<&lpm_workspace::Workspace>,
    dry_run: bool,
    check_only: bool,
    wait_for_publication: bool,
    wait_timeout_seconds: Option<u64>,
    otp: Option<&str>,
    yes: bool,
    json_output: bool,
    min_score: Option<u32>,
    allow_secrets: bool,
    allow_ts_exports: bool,
    cli_npm: bool,
    cli_lpm: bool,
    cli_github: bool,
    cli_gitlab: bool,
    cli_registry: Option<&str>,
    cli_access: Option<&str>,
    provenance_flag: bool,
    no_provenance: bool,
    provenance_file: Option<&Path>,
    npm_version_preflighted: bool,
) -> Result<PreparedPublish, LpmError> {
    let publish_started = std::time::Instant::now();
    let (targets, target_names) = resolve_publish_targets(
        &publish_manifest,
        cli_npm,
        cli_lpm,
        cli_github,
        cli_gitlab,
        cli_registry,
        cli_access,
    )?;

    let targets_lpm = targets.contains(&PublishTarget::Lpm);
    if min_score.is_some() && !targets_lpm {
        return Err(LpmError::Publish(MIN_SCORE_NEEDS_LPM.into()));
    }
    if wait_for_publication && !targets_lpm {
        return Err(LpmError::Publish(WAIT_NEEDS_LPM.into()));
    }
    let publication_wait_timeout = wait_for_publication.then(|| {
        wait_timeout_seconds.map_or(
            DEFAULT_PUBLICATION_WAIT_TIMEOUT,
            std::time::Duration::from_secs,
        )
    });
    let mut skill_notices: Vec<String> = Vec::new();
    let validated_skills = {
        let validation =
            author::validate_publish_directory(&publish_manifest.package_json_parent, project_dir)?;

        if !validation.security_issues.is_empty() {
            for located in &validation.security_issues {
                let issue = &located.issue;
                install_ui::warn_untrusted(&format!(
                    "Skill security: {} — {} at line {} ({})",
                    lpm_common::sanitize_terminal_inline(&located.path),
                    lpm_common::sanitize_terminal_inline(&issue.category),
                    issue.line_number,
                    lpm_common::sanitize_terminal_inline(&issue.rule_id)
                ));
            }
            return Err(LpmError::Skills(
                "skills contain blocked security patterns".into(),
            ));
        }

        if !validation.errors.is_empty() {
            for error in &validation.errors {
                install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(error));
            }
            return Err(LpmError::Skills(
                "skills validation failed — fix errors above".into(),
            ));
        }

        if targets_lpm {
            skill_notices = validation
                .security_warnings
                .iter()
                .map(|located| format!("Skill security warning: {}", located.message()))
                .chain(validation.skill_directory_problems.iter().map(|problem| {
                    format!("{problem}; LPM.dev review won't approve this skill directory as it is")
                }))
                .chain(validation.skill_directories_unreviewed.iter().cloned())
                .collect();
            if !json_output {
                for notice in &skill_notices {
                    install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(notice));
                }
            }
        }

        let has_authored_skills = !validation.validated_files.is_empty();
        if has_authored_skills && targets_lpm && !json_output {
            install_ui::done_untrusted(&format!(
                "{} skill(s) validated",
                validation.valid_files.len()
            ));
        }
        validation.validated_files
    };
    let has_skills = !validated_skills.is_empty();

    let PublishProject {
        source_dir,
        publish_control,
        pkg_json,
        name,
        version,
        publish_config,
        readme,
        tarball_data,
        tarball_hashes,
        tarball_files,
        secret_scan,
        tarball_size,
        lpm_config,
        detected_ecosystem,
        swift_manifest,
        quality_collector,
        package_json_bytes,
        warnings: project_warnings,
    } = prepare_publish_project_from_manifest_with_options(
        publish_manifest,
        workspace,
        &validated_skills,
        !allow_secrets,
        targets_lpm,
        allow_ts_exports,
    )?;
    let mut source_config_warnings = match &lpm_config {
        Some(document) => super::source_config::check_source_config(
            document,
            &tarball_files,
            &tarball_data,
            targets_lpm,
        )?,
        None => Vec::new(),
    };
    source_config_warnings.extend(project_warnings);
    if !json_output {
        for warning in &source_config_warnings {
            install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    let publish_config_ref = publish_config.as_ref();

    let npm_config = publish_config_ref.and_then(|p| p.npm.as_ref());
    let github_config = publish_config_ref.and_then(|p| p.github.as_ref());
    let gitlab_config = publish_config_ref.and_then(|p| p.gitlab.as_ref());

    let (provenance_source, provenance_pkg_json) = publish_control
        .as_ref()
        .map_or((&source_dir, &pkg_json), |control| {
            (&control.source_dir, &control.pkg_json)
        });
    let provenance_request = resolve_provenance_request_from_project_source(
        project_dir,
        provenance_source,
        provenance_pkg_json,
        provenance_flag,
        no_provenance,
        provenance_file,
    )?;
    if matches!(provenance_request, ProvenanceRequest::File(_)) && targets_lpm {
        return Err(LpmError::Publish(
            "--provenance-file is only supported for npm-compatible publish targets".into(),
        ));
    }
    if !matches!(provenance_request, ProvenanceRequest::Disabled) {
        for target in &targets {
            if !is_npm_compatible_target(target) {
                continue;
            }
            let npm_name_str = target_names.get(&target.key()).ok_or_else(|| {
                LpmError::Internal(format!("no name resolved for {}", target.display_name()))
            })?;
            let (npm_access, access_setting) = resolve_npm_target_access(
                target,
                npm_config,
                github_config,
                gitlab_config,
                cli_access,
            );
            if npm_access == Some("restricted") {
                return Err(LpmError::Publish(format!(
                    "npm provenance requires public access for {npm_name_str}. \
                     Set {access_setting} to \"public\"."
                )));
            }
        }
    }

    let mut rewritten_tarballs = prepare_rewritten_target_tarballs(
        &targets,
        &target_names,
        &name,
        &tarball_data,
        !allow_secrets,
    )?;
    if targets_lpm {
        validate_lpm_registry_file_count(tarball_files.len())?;
        check_lpm_target_tarball(
            &target_names,
            &name,
            &tarball_data,
            &tarball_hashes,
            &rewritten_tarballs,
        )?;
    }
    let version_data = build_publish_version_data(
        &pkg_json,
        &name,
        &version,
        readme.as_deref(),
        &tarball_hashes,
        &tarball_files,
    );
    let precomputed_npm_artifacts = precompute_file_provenance_artifacts(NpmFilePreflightInput {
        provenance_request: &provenance_request,
        targets: &targets,
        target_names: &target_names,
        package_json_name: &name,
        version: &version,
        version_data: &version_data,
        source_bin_string: pkg_json.get("bin").and_then(serde_json::Value::as_str),
        tarball_data: &tarball_data,
        tarball_hashes: &tarball_hashes,
        rewritten_tarballs: &rewritten_tarballs,
        json_output,
    })
    .await?;

    let mut final_secret_scans = Vec::with_capacity(targets.len().saturating_add(1));
    if !allow_secrets {
        let base_secret_scan = secret_scan.as_ref().ok_or_else(|| {
            LpmError::Internal("base publish artifact was prepared without a secret scan".into())
        })?;
        final_secret_scans.push(base_secret_scan);
        for target in &targets {
            let target_name = target_names.get(&target.key()).ok_or_else(|| {
                LpmError::Internal(format!("no name resolved for {}", target.display_name()))
            })?;
            if target_name != &name {
                let rewritten_secret_scan = rewritten_tarballs
                    .get(target_name)
                    .and_then(|tarball| tarball.secret_scan.as_ref())
                    .ok_or_else(|| {
                        LpmError::Internal(format!(
                            "rewritten publish artifact for {target_name} was prepared without a secret scan"
                        ))
                    })?;
                final_secret_scans.push(rewritten_secret_scan);
            }
        }
    }
    run_publish_secret_scan(final_secret_scans, &pkg_json, json_output, allow_secrets)?;

    let tarball_data = release_or_spool_base_tarball(
        &targets,
        &target_names,
        &name,
        tarball_data,
        std::sync::Arc::clone(&tarball_hashes),
        &mut rewritten_tarballs,
    )?;

    // The quality checks score the tarball LPM.dev Registry receives, using
    // the archive data collected during packing without re-decompressing it.
    let quality_report = if targets_lpm {
        let mut collector = quality_collector.ok_or_else(|| {
            LpmError::Internal("publish artifact was prepared without quality collection".into())
        })?;
        let lpm_name = lpm_target_name(&target_names, &name);
        let lpm_manifest = if lpm_name != name {
            let rewritten_manifest = rewritten_tarballs
                .get(lpm_name)
                .and_then(|tarball| tarball.package_json_content.as_deref())
                .ok_or_else(|| {
                    LpmError::Internal(format!(
                        "missing rewritten package.json for renamed package {lpm_name}"
                    ))
                })?;
            collector.replace_manifest_size(rewritten_manifest.len() as u64);
            (rewritten_manifest.len() as u64 <= lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .then_some(rewritten_manifest)
        } else {
            package_json_bytes.as_deref()
        };
        Some(run_publish_quality_gate(PublishQualityGateInput {
            collector,
            manifest: lpm_manifest,
            swift_manifest: swift_manifest.as_ref(),
            min_score,
            json_output,
            check_only,
        })?)
    } else {
        None
    };
    if targets_lpm {
        check_lpm_target_body(
            LpmTargetSource {
                target_names: &target_names,
                name: &name,
                version: &version,
                version_data: &version_data,
                tarball_data: &tarball_data,
                tarball_hashes: &tarball_hashes,
                rewritten_tarballs: &rewritten_tarballs,
            },
            &LpmPublishParts {
                readme: readme.as_deref(),
                tarball_files: &tarball_files,
                lpm_config: lpm_config.as_ref(),
                detected_ecosystem: &detected_ecosystem,
                swift_manifest: swift_manifest.as_ref(),
            },
            matches!(provenance_request, ProvenanceRequest::Generate),
        )?;
    }

    let local_skills_digest =
        has_skills.then(|| author::compute_validated_digest(&validated_skills));

    Ok(PreparedPublish {
        publish_started,
        dry_run,
        check_only,
        wait_for_publication,
        otp: otp.map(str::to_owned),
        yes,
        json_output,
        targets,
        targets_lpm,
        cli_access: cli_access.map(str::to_owned),
        publication_wait_timeout,
        target_names,
        has_skills,
        local_skills_digest,
        skill_notices,
        source_config_warnings,
        pkg_json,
        name,
        version,
        publish_config,
        readme,
        tarball_data,
        tarball_hashes,
        tarball_files,
        tarball_size,
        lpm_config,
        detected_ecosystem,
        swift_manifest,
        provenance_request,
        rewritten_tarballs,
        version_data,
        precomputed_npm_artifacts,
        quality_report,
        npm_version_preflighted,
        publish_lifecycle: None,
        publish_lifecycle_dir: project_dir.to_path_buf(),
    })
}

impl PreparedPublish {
    pub(crate) fn warnings(&self) -> &[String] {
        &self.source_config_warnings
    }
}

pub(crate) async fn execute_prepared(
    client: &RegistryClient,
    prepared: PreparedPublish,
) -> Result<(), LpmError> {
    execute_prepared_inner(client, prepared, true, None)
        .await?
        .into_command_result()
}

pub(crate) async fn execute_prepared_for_release(
    client: &RegistryClient,
    prepared: PreparedPublish,
    release_clients: &ReleasePublishClients,
) -> Result<PublishExecutionReport, LpmError> {
    execute_prepared_inner(client, prepared, false, Some(release_clients)).await
}

/// The warnings the registry answered a publish with, leaving out those the
/// CLI already reported from its own checks: the registry runs the same
/// checks, with the same words, for clients that don't.
fn registry_warnings<'a>(
    response: &'a serde_json::Value,
    reported: &'a [String],
) -> impl Iterator<Item = &'a str> {
    response
        .get("warnings")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .filter(move |warning| !reported.iter().any(|known| known == warning))
}

async fn execute_prepared_inner(
    client: &RegistryClient,
    prepared: PreparedPublish,
    emit_summary: bool,
    release_clients: Option<&ReleasePublishClients>,
) -> Result<PublishExecutionReport, LpmError> {
    let PreparedPublish {
        publish_started,
        dry_run,
        check_only,
        wait_for_publication,
        otp,
        yes,
        json_output,
        targets,
        targets_lpm,
        cli_access,
        publication_wait_timeout,
        target_names,
        has_skills,
        local_skills_digest,
        skill_notices,
        source_config_warnings,
        pkg_json,
        name,
        version,
        publish_config,
        readme,
        tarball_data,
        tarball_hashes,
        tarball_files,
        tarball_size,
        lpm_config,
        detected_ecosystem,
        swift_manifest,
        provenance_request,
        rewritten_tarballs,
        version_data,
        mut precomputed_npm_artifacts,
        quality_report,
        npm_version_preflighted,
        publish_lifecycle,
        publish_lifecycle_dir,
    } = prepared;
    let (publish_command, npm_publish_command) = if release_clients.is_some() {
        (
            RELEASE_PUBLISH_COMMAND,
            publish_npm::NPM_RELEASE_PUBLISH_COMMAND,
        )
    } else {
        (PUBLISH_COMMAND, publish_npm::NPM_PUBLISH_COMMAND)
    };
    let publish_config = publish_config.as_ref();
    let npm_config = publish_config.and_then(|config| config.npm.as_ref());
    let github_config = publish_config.and_then(|config| config.github.as_ref());
    let gitlab_config = publish_config.and_then(|config| config.gitlab.as_ref());

    // OIDC auto-exchange is limited to LPM publishes, real publish, and dry-run.
    //
    // Gated on `targets_lpm && !check_only`:
    //
    // - **`targets_lpm`** — `--npm` / `--github` / `--gitlab`-only publishes
    //   never touch the LPM target client, so leaking the package name to the
    //   LPM exchange endpoint would be a privacy violation with no upside.
    // - **`!check_only`** — `--check` is a local-validation surface; running
    //   a real CI OIDC exchange there mints a session token the user never
    //   asked for and contradicts the documented contract. `--dry-run` IS
    //   honored — it forms part of the LPM-side preflight (alongside the
    //   skills-staleness lookup below) so OIDC trust misconfiguration
    //   surfaces before a real publish. The dry-run authorization and version
    //   check runs below; upload-only checks still run only on a real publish.
    //
    // This runs before the skill-staleness check so the first LPM network
    // call uses the exchanged client too.
    //
    // The origin requires `package` for `scope=publish`, and the package name
    // only becomes known after `package.json` is parsed — that's why this
    // can't live in main.rs.
    //
    let mut oidc_token_for_wait = None;
    let using_registry_oidc = targets_lpm && !check_only && oidc::registry_exchange_jwt_available();
    let oidc_swapped_client;
    let client: &RegistryClient = if using_registry_oidc {
        let resolved_lpm_name = target_names.get("lpm").ok_or_else(|| {
            LpmError::Internal("no resolved LPM.dev package name for OIDC exchange".into())
        })?;
        let release_exchange = match release_clients {
            Some(clients) => clients.registry_publish_token_exchange(
                client.base_url(),
                resolved_lpm_name,
                publication_wait_timeout,
            )?,
            None => None,
        };
        let oidc_token = match release_exchange {
            Some(exchange) => exchange.await,
            None => {
                oidc::exchange_publish_oidc_token(
                    client,
                    client.base_url(),
                    resolved_lpm_name,
                    publication_wait_timeout,
                )
                .await
            }
        }
        .map_err(|error| trusted_publisher_exchange_failed(error, resolved_lpm_name))?;
        if let Some(timeout) = publication_wait_timeout {
            oidc_token.publication_status_token_for_wait(timeout)?;
            oidc_token_for_wait = Some(oidc_token.clone());
        }
        oidc_swapped_client = client
            .clone_with_config()
            .with_token_override(oidc_token.token);
        if !json_output {
            install_ui::phase("Using OIDC-exchanged session token for LPM publish");
        }
        &oidc_swapped_client
    } else {
        client
    };
    let local_whoami = tokio::sync::OnceCell::new();
    let lpm_whoami_cache = Some(
        release_clients
            .filter(|_| !using_registry_oidc)
            .map_or(&local_whoami, |clients| &clients.lpm_whoami),
    );

    // Skills staleness check is an LPM network read, so skip it in --check.
    //
    // Gated to skip in `--check` mode: this is a network read against the
    // LPM registry, and `--check` is the local-validation surface. Kept on
    // for `--dry-run` because the staleness diagnostic ("your skills are
    // identical to the previously published version") is part of the
    // LPM-side preflight a dry-run is meant to surface.
    if has_skills && targets_lpm && !check_only {
        let resolved_lpm_name = target_names.get("lpm").ok_or_else(|| {
            LpmError::Internal("no resolved LPM.dev package name for skills preflight".into())
        })?;
        let name_short = resolved_lpm_name
            .strip_prefix("@lpm.dev/")
            .unwrap_or(resolved_lpm_name);
        let prev = match client.get_skills(name_short, None).await {
            Ok(prev) => Some(prev),
            Err(error) if error.is_not_found() => None,
            Err(error) => {
                return Err(relayed_with_context(
                    error,
                    &format!("previously published skills of {resolved_lpm_name}"),
                    format_args!(
                        "could not check previously published skills for {resolved_lpm_name}"
                    ),
                ));
            }
        };
        if let Some(prev) = prev
            && !prev.skills.is_empty()
        {
            let published_digest = compute_published_skills_digest(&prev.skills);
            if local_skills_digest.as_deref() == Some(published_digest.as_str()) && !json_output {
                install_ui::warn(
                    "Skills are identical to the previously published version — consider updating them",
                );
            }
        }
    }

    // Check-only and dry-run modes stop before publishing.
    let npm_targets = if check_only || dry_run {
        npm_target_previews(&targets, publish_config, cli_access.as_deref())?
    } else {
        HashMap::new()
    };
    if check_only {
        if emit_summary && json_output {
            let warnings: Vec<String> = source_config_warnings
                .iter()
                .chain(&skill_notices)
                .cloned()
                .collect();
            let json = publish_check_json(
                quality_report.as_ref(),
                &targets,
                &target_names,
                &npm_targets,
                &tarball_files,
                &warnings,
            );
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if emit_summary {
            print_npm_targets(&targets, &npm_targets);
            print_tarball_contents(&tarball_files);
        }
        return Ok(PublishExecutionReport::successful_with_warnings(
            json_output,
            source_config_warnings,
        ));
    }

    let lpm_source = LpmTargetSource {
        target_names: &target_names,
        name: &name,
        version: &version,
        version_data: &version_data,
        tarball_data: &tarball_data,
        tarball_hashes: &tarball_hashes,
        rewritten_tarballs: &rewritten_tarballs,
    };
    if dry_run {
        if targets_lpm {
            let request = lpm_target_request(lpm_source)?;
            let failed = |error: LpmError| {
                relayed_with_context(
                    error,
                    &preflight_subject(request.name, &version),
                    format_args!(
                        "LPM.dev publish preflight failed for {}@{version}",
                        request.name
                    ),
                )
            };
            let verdict = client
                .publish_preflight(request.name, &version, Some(request.tarball.len() as u64))
                .await
                .map_err(failed)?;
            if let PublishPreflightVerdict::Refused {
                status,
                code,
                error,
                ..
            } = &verdict
            {
                let refusal = lpm_common::sanitize_terminal_inline(error);
                if lpm_dev_has_the_version(*status, code.as_deref(), &refusal, &version) {
                    return Err(LpmError::VersionExists(format!(
                        "LPM.dev publish preflight failed for {}@{version}: {refusal}",
                        request.name
                    )));
                }
            }
            verdict.into_result().map_err(failed)?;
        }
        let mut checked_credentials = if matches!(provenance_request, ProvenanceRequest::Generate) {
            refuse_provenance_for_private_targets(
                client,
                &targets,
                &target_names,
                publish_config,
                cli_access.as_deref(),
                release_clients,
            )
            .await?
        } else {
            HashMap::new()
        };
        if !npm_version_preflighted && targets.iter().any(is_npm_compatible_target) {
            let owned_preflight_clients;
            let preflight_clients =
                match release_clients.and_then(|clients| clients.npm_preflight.as_ref()) {
                    Some(shared) => shared,
                    None => {
                        owned_preflight_clients = publish_npm::NpmRegistryClients::new(
                            client,
                            publish_npm::build_npm_publish_preflight_client,
                        );
                        &owned_preflight_clients
                    }
                };
            for target in targets
                .iter()
                .filter(|target| is_npm_compatible_target(target))
            {
                let target_name = target_names.get(&target.key()).ok_or_else(|| {
                    LpmError::Internal(format!("no name resolved for {}", target.display_name()))
                })?;
                let endpoint = resolve_npm_compatible_publish_endpoint(target, publish_config)?
                    .ok_or_else(|| {
                        LpmError::Internal(format!(
                            "no npm-compatible endpoint resolved for {}",
                            target.display_name()
                        ))
                    })?;
                let credential = match checked_credentials.remove(&target.key()) {
                    Some(credential) => credential,
                    None => {
                        resolve_npm_target_credential(
                            client,
                            target,
                            target_name,
                            &endpoint.registry_url,
                            release_clients,
                        )
                        .await?
                    }
                };
                let preflight_client = preflight_clients
                    .for_registry(&endpoint.registry_url)
                    .await?;
                if matches!(
                    publish_npm::preflight_npm_publish_version_with_client(
                        &preflight_client,
                        &credential.token,
                        target_name,
                        &version,
                        endpoint.tag_explicit,
                        &endpoint.registry_url,
                    )
                    .await?,
                    publish_npm::NpmPublishVersionPreflight::AlreadyPublished
                ) {
                    return Err(LpmError::VersionExists(format!(
                        "version {version} already exists on {} for {target_name}",
                        target.display_name()
                    )));
                }
            }
        }
        if let Some(lifecycle) = &publish_lifecycle {
            lifecycle.run_after_publish(&publish_lifecycle_dir, json_output)?;
        }
        if emit_summary && json_output {
            let mut json = serde_json::json!({
                "success": true,
                "dry_run": true,
                "name": name,
                "version": version,
                "files": tarball_files.len(),
                "tarball_files": tarball_files_json(&tarball_files),
                "tarball_size": tarball_size,
                "quality": quality_report.as_ref().map(quality_json),
                "targets": targets.iter().map(|t| {
                    let key = t.key();
                    let name = target_names.get(&key);
                    let mut json = serde_json::json!({"registry": t.output_key(), "name": name});
                    add_npm_target_preview(&mut json, npm_targets.get(&key));
                    json
                }).collect::<Vec<_>>(),
            });
            if !source_config_warnings.is_empty() {
                json["warnings"] = serde_json::json!(source_config_warnings);
                json["warning_details"] =
                    serde_json::json!(crate::commands::publish_common::structured_warning_details(
                        &source_config_warnings
                    ));
            }
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if emit_summary {
            let eco = detected_ecosystem.clone();

            let summary = DryRunSummary {
                name: &name,
                version: &version,
                target_names: &target_names,
                npm_targets: &npm_targets,
                file_count: tarball_files.len(),
                tarball_size,
                quality_report: quality_report.as_ref(),
                has_skills,
                ecosystem: &eco,
                targets: &targets,
            };
            print_dry_run_summary(&summary);
            print_tarball_contents(&tarball_files);
        }
        return Ok(PublishExecutionReport::successful_with_warnings(
            json_output,
            source_config_warnings,
        ));
    }

    // Prompt before a real human-facing publish unless explicitly confirmed.
    if !json_output && !yes {
        println!();
        let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
        if is_tty {
            let safe_name = lpm_common::sanitize_terminal_inline(&name);
            let safe_version = lpm_common::sanitize_terminal_inline(&version);
            let prompt_msg = if targets.len() > 1 {
                format!(
                    "Publish {safe_name}@{safe_version} to {}?",
                    targets
                        .iter()
                        .map(|t| t.display_name())
                        .collect::<Vec<_>>()
                        .join(" + ")
                )
            } else {
                format!("Publish {safe_name}@{safe_version}?")
            };
            let confirm = cliclack::confirm(prompt_msg)
                .initial_value(true)
                .interact()
                .map_prompt_err(LpmError::Io)?;

            if !confirm {
                return Err(LpmError::ConfirmationDeclined("Publish cancelled".into()));
            }
        }
    }

    // lpm.dev's second factor is checked before any target publishes too,
    // so one `--json` that can't send one publishes none. The LPM target
    // asks for a code itself, just before its publish request. A version
    // lpm.dev already has needs none, and an account that can't be read yet
    // is the LPM target's to read again.
    let mut lpm_dev_has_the_version = None;
    if targets_lpm && targets.len() > 1 {
        lpm_dev_has_the_version =
            refuse_before_any_publish_what_lpm_dev_refuses(client, lpm_source, &version).await?;
        if lpm_dev_has_the_version.is_none()
            && let Err(OtpFailure::Final(error)) = lpm_second_factor(
                client,
                otp.as_deref(),
                json_output,
                lpm_whoami_cache,
                publish_command,
            )
            .await
        {
            return Err(error);
        }
    }

    let provenance_context = match provenance_request {
        ProvenanceRequest::File(_) => None,
        request => materialize_provenance_request(request).await?,
    };
    let npm_preflight_clients =
        (!npm_version_preflighted && targets.iter().any(is_npm_compatible_target)).then(|| {
            publish_npm::NpmRegistryClients::new(
                client,
                publish_npm::build_npm_publish_preflight_client,
            )
        });

    let mut checked_credentials =
        if matches!(provenance_context, Some(ResolvedProvenance::Generate(_))) {
            refuse_provenance_for_private_targets(
                client,
                &targets,
                &target_names,
                publish_config,
                cli_access.as_deref(),
                release_clients,
            )
            .await?
        } else {
            HashMap::new()
        };

    // Publish sequentially so per-target auth prompts and summaries stay deterministic.
    // All per-target errors are caught and collected — the loop NEVER aborts early.
    let mut results: Vec<PublishResult> = Vec::with_capacity(targets.len());

    for target in &targets {
        let start = std::time::Instant::now();

        match target {
            PublishTarget::Lpm => {
                // Wrap the entire LPM publish path so any error becomes a PublishResult
                let lpm_result: Result<serde_json::Value, LpmError> = async {
                    if let Some(refusal) = &lpm_dev_has_the_version {
                        return Err(LpmError::VersionExists(refusal.clone()));
                    }
                    let mut request = lpm_target_request(LpmTargetSource {
                        target_names: &target_names,
                        name: &name,
                        version: &version,
                        version_data: &version_data,
                        tarball_data: &tarball_data,
                        tarball_hashes: &tarball_hashes,
                        rewritten_tarballs: &rewritten_tarballs,
                    })?;
                    let lpm_name = request.name;

                    // Generate per-target provenance from the final rewritten tarball
                    if let Some(ref provenance) = provenance_context {
                        let ResolvedProvenance::Generate(context) = provenance else {
                            return Err(LpmError::Internal(
                                "--provenance-file is only supported for npm-compatible publish targets"
                                    .into(),
                            ));
                        };
                        let sha512_hex = integrity_to_sha512_hex(&request.tarball.hashes.integrity);
                        let slsa = provenance::build_slsa_statement(
                            &context.ci,
                            lpm_name,
                            &version,
                            &sha512_hex,
                        );
                        let slsa_json = serde_json::to_vec(&slsa)
                            .map_err(|e| LpmError::Internal(format!("failed to serialize SLSA statement: {e}")))?;

                        // --provenance is strict: fail if Sigstore fails
                        let bundle = sigstore::sign_and_record(&context.jwt, &slsa_json).await
                            .map_err(|error| sigstore_signing_failed(error, "--provenance"))?;

                        if !json_output {
                            install_ui::done("Sigstore provenance generated and recorded in Rekor");
                        }
                        let bundle_json = serde_json::to_value(&bundle).unwrap_or_default();
                        request.version_data["_provenance"] = bundle_json.clone();
                        request.version_data["_npmProvenanceAttestations"] = bundle_json;
                    }

                    let lpm_tarball_data = request.tarball.read_data()?;

                    let upload_spinner = if json_output {
                        None
                    } else {
                        Some(install_ui::spin_line(format_upload_message("lpm.dev")))
                    };
                    let response = publish_to_lpm(
                        client,
                        request.body(&LpmPublishParts {
                            readme: readme.as_deref(),
                            tarball_files: &tarball_files,
                            lpm_config: lpm_config.as_ref(),
                            detected_ecosystem: &detected_ecosystem,
                            swift_manifest: swift_manifest.as_ref(),
                        }),
                        &lpm_tarball_data,
                        otp.as_deref(),
                        json_output,
                        lpm_whoami_cache,
                        publish_command,
                    )
                    .await?;
                    drop(upload_spinner);
                    if !json_output {
                        print_upload_details(lpm_name, &version, lpm_visibility(&pkg_json), "latest");
                    }
                    Ok(response)
                }
                .await;

                let duration = start.elapsed();
                let lpm_name = target_names
                    .get("lpm")
                    .map_or(name.as_str(), |s| s.as_str());
                match lpm_result {
                    Ok(resp) => {
                        let publication_status =
                            LpmPublicationStatus::from_registry_response(&resp);
                        let current_latest_version = resp
                            .get("currentLatestVersion")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string);
                        if !json_output {
                            if let Some(url) = lpm_package_url(client.base_url(), lpm_name) {
                                publish_detail("url", install_ui::url(&url));
                            }
                            if let Some(notice) = publication_status
                                .as_ref()
                                .and_then(format_lpm_publication_notice)
                            {
                                install_ui::warn_line(notice);
                            }
                            if !wait_for_publication
                                && detected_ecosystem == "swift"
                                && publication_status == Some(LpmPublicationStatus::Processing)
                            {
                                install_ui::detail_line(format_swift_preparation_hint(
                                    emit_summary,
                                ));
                            }
                            if !matches!(
                                publication_status.as_ref(),
                                Some(LpmPublicationStatus::Active)
                            ) {
                                publish_detail(
                                    "current latest",
                                    install_ui::yellow(
                                        current_latest_version.as_deref().unwrap_or("none"),
                                    ),
                                );
                            }
                            for message in registry_warnings(&resp, &skill_notices) {
                                install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(
                                    message,
                                ));
                            }
                        }
                        results.push(PublishResult {
                            warnings: source_config_warnings
                                .iter()
                                .chain(&skill_notices)
                                .cloned()
                                .chain(registry_warnings(&resp, &skill_notices).map(str::to_string))
                                .collect(),
                            target: "lpm".into(),
                            success: true,
                            error: None,
                            auth: None,
                            publication_status,
                            current_latest_version,
                            publication_wait: None,
                            duration,
                        });
                    }
                    Err(error @ LpmError::ExitCode(crate::prompt::PROMPT_CANCELLED_EXIT_CODE)) => {
                        return Err(error);
                    }
                    Err(error) => {
                        results.push(PublishResult {
                            warnings: Vec::new(),
                            target: "lpm".into(),
                            success: false,
                            error: Some(failed_target(&error, "LPM", json_output)),
                            auth: None,
                            publication_status: None,
                            current_latest_version: None,
                            publication_wait: None,
                            duration,
                        });
                    }
                }
            }
            PublishTarget::Npm
            | PublishTarget::GitHub
            | PublishTarget::GitLab
            | PublishTarget::Custom(_) => {
                let checked_credential = checked_credentials.remove(&target.key());
                // Wrap the entire npm-like target path so any error becomes a PublishResult.
                // This ensures the loop always continues to the next target.
                let npm_target_result: Result<PublishResult, LpmError> = async {
                    let npm_name_str = target_names.get(&target.key()).ok_or_else(|| {
                        LpmError::Internal(format!(
                            "no name resolved for {}",
                            target.display_name()
                        ))
                    })?;

                    let endpoint = resolve_npm_compatible_publish_endpoint(target, publish_config)?
                        .ok_or_else(|| {
                            LpmError::Internal(format!(
                                "no npm-compatible endpoint resolved for {}",
                                target.display_name()
                            ))
                        })?;
                    let credential = match checked_credential {
                        Some(credential) => credential,
                        None => {
                            resolve_npm_target_credential(
                                client,
                                target,
                                npm_name_str,
                                &endpoint.registry_url,
                                release_clients,
                            )
                            .await?
                        }
                    };
                    let registry_url = endpoint.registry_url;
                    let token = credential.token;
                    let display = target.display_name();
                    let auth_source = credential.auth_source;

                    if matches!(target, PublishTarget::GitLab)
                        && !registry_url.starts_with("https://gitlab.com/api/v4/projects/")
                    {
                        tracing::warn!(
                            target_url = %crate::install_ui::safe_url_origin(&registry_url),
                            "publish.gitlab.registry overridden — an exact registry-scoped token is required",
                        );
                    }

                    if auth_source == Some("oidc") && !json_output {
                        install_ui::phase("Using npm Trusted Publishing (OIDC)");
                    }

                    // Per-target access
                    let (npm_access, access_setting) = resolve_npm_target_access(
                        target,
                        npm_config,
                        github_config,
                        gitlab_config,
                        cli_access.as_deref(),
                    );
                    if provenance_context.is_some() && npm_access == Some("restricted") {
                        return Err(LpmError::Publish(format!(
                            "npm provenance requires public access for {npm_name_str}. \
                             Set {access_setting} to \"public\"."
                        )));
                    }
                    let npm_tag = publish_npm::resolve_npm_tag(npm_config);
                    if let Some(preflight_clients) = npm_preflight_clients.as_ref() {
                        let preflight_client = preflight_clients.for_registry(&registry_url).await?;
                        if matches!(
                            publish_npm::preflight_npm_publish_version_with_client(
                                &preflight_client,
                                &token,
                                npm_name_str,
                                &version,
                                endpoint.tag_explicit,
                                &registry_url,
                            )
                            .await?,
                            publish_npm::NpmPublishVersionPreflight::AlreadyPublished
                        ) {
                            return Err(LpmError::VersionExists(format!(
                                "version {version} already exists on npm for {npm_name_str}"
                            )));
                        }
                    }

                    // OTP preemption
                    let registry_key_for_otp = match target {
                        PublishTarget::Npm => "npmjs.org",
                        PublishTarget::GitHub => "github.com",
                        PublishTarget::GitLab => "gitlab.com",
                        _ => "",
                    };
                    let otp_preempt = npm_config
                        .and_then(|c| c.otp_required)
                        .unwrap_or(false)
                        || auth::is_otp_required(registry_key_for_otp);

                    let target_key = target.key();
                    let final_tarball = target_tarball(
                        npm_name_str,
                        &name,
                        &tarball_data,
                        &tarball_hashes,
                        &rewritten_tarballs,
                    )?;
                    let target_artifact =
                        if let Some(artifact) = precomputed_npm_artifacts.remove(&target_key) {
                            artifact
                        } else {
                            prepare_npm_target_artifact(NpmTargetArtifactInput {
                                npm_name: npm_name_str,
                                version: &version,
                                base_version_data: &version_data,
                                source_bin_string: pkg_json
                                    .get("bin")
                                    .and_then(serde_json::Value::as_str),
                                final_tarball_hashes: std::sync::Arc::clone(final_tarball.hashes),
                                provenance_context: provenance_context.as_ref(),
                                target_label: display,
                                json_output,
                            })
                            .await?
                        };
                    let final_tarball_data = final_tarball.read_data()?;

                    let upload_spinner = if json_output {
                        None
                    } else {
                        Some(install_ui::spin_line(format_upload_message(display)))
                    };
                    let npm_result = if let Some(clients) =
                        release_clients.and_then(|clients| clients.npm_publish.as_ref())
                    {
                        publish_npm::publish_to_npm_with_clients(
                            clients,
                            &token,
                            npm_name_str,
                            &version,
                            &target_artifact.version_data,
                            &final_tarball_data,
                            &target_artifact.tarball_hashes,
                            target_artifact.provenance_attachment.as_ref(),
                            npm_access,
                            &npm_tag,
                            &registry_url,
                            otp_preempt,
                            json_output,
                            yes,
                            npm_publish_command,
                        )
                        .await?
                    } else {
                        publish_npm::publish_to_npm(
                            client,
                            &token,
                            npm_name_str,
                            &version,
                            &target_artifact.version_data,
                            &final_tarball_data,
                            &target_artifact.tarball_hashes,
                            target_artifact.provenance_attachment.as_ref(),
                            npm_access,
                            &npm_tag,
                            &registry_url,
                            otp_preempt,
                            json_output,
                            yes,
                            npm_publish_command,
                        )
                        .await?
                    };
                    drop(upload_spinner);
                    if !json_output {
                        print_upload_details(
                            npm_name_str,
                            &version,
                            visibility_from_access(npm_access),
                            &npm_tag,
                        );
                    }

                    if npm_result.refusal.is_none() && !json_output {
                        let package_url = match target {
                            PublishTarget::Npm => {
                                npm_auth::registry_is_default_npm(&registry_url).then(|| {
                                    format!("https://www.npmjs.com/package/{npm_name_str}")
                                })
                            }
                            PublishTarget::GitHub => npm_name_str
                                .strip_prefix('@')
                                .and_then(|s| s.split_once('/'))
                                .map(|(scope, pkg)| {
                                    format!("https://github.com/users/{scope}/packages/npm/package/{pkg}")
                                }),
                            PublishTarget::GitLab => {
                                let gl_cfg = publish_config.and_then(|p| p.gitlab.as_ref());
                                let host = gl_cfg
                                    .and_then(|c| c.registry.as_deref())
                                    .unwrap_or("https://gitlab.com");
                                gl_cfg
                                    .and_then(|c| c.project_id.as_deref())
                                    .map(|pid| format!("{host}/projects/{pid}/packages"))
                            }
                            _ => None,
                        };
                        if let Some(url) = package_url {
                            publish_detail("url", install_ui::url(&url));
                        }
                    }

                    Ok(PublishResult {
                        warnings: source_config_warnings.clone(),
                        target: target.output_key(),
                        success: npm_result.refusal.is_none(),
                        error: npm_result.refusal.as_ref().map(|refusal| {
                            failed_target(&refusal.to_error(), display, json_output)
                        }),
                        auth: auth_source,
                        publication_status: None,
                        current_latest_version: None,
                        publication_wait: None,
                        duration: npm_result.duration,
                    })
                }
                .await;

                // Catch any error from the npm-like target and convert to a failed PublishResult.
                // This ensures the loop always continues to the next target.
                match npm_target_result {
                    Ok(result) => results.push(result),
                    Err(error @ LpmError::ExitCode(crate::prompt::PROMPT_CANCELLED_EXIT_CODE)) => {
                        return Err(error);
                    }
                    Err(error) => {
                        let duration = start.elapsed();
                        results.push(PublishResult {
                            warnings: Vec::new(),
                            target: target.output_key(),
                            success: false,
                            error: Some(failed_target(&error, target.display_name(), json_output)),
                            auth: None,
                            publication_status: None,
                            current_latest_version: None,
                            publication_wait: None,
                            duration,
                        });
                    }
                }
            }
        }
    }

    if wait_for_publication {
        let lpm_name = target_names
            .get("lpm")
            .map_or(name.as_str(), String::as_str);
        if let Some(result) = results
            .iter_mut()
            .find(|result| result.target == "lpm" && result.success)
        {
            if !json_output {
                install_ui::phase("Waiting for LPM.dev Registry publication");
            }
            let timeout = publication_wait_timeout.unwrap_or(DEFAULT_PUBLICATION_WAIT_TIMEOUT);
            let wait_result = match result.publication_status.clone() {
                Some(LpmPublicationStatus::Active) => PublicationWaitResult::active()
                    .with_current_latest_version(result.current_latest_version.clone()),
                Some(status) if status.is_terminal_rejection() => {
                    PublicationWaitResult::terminal(status)
                        .with_current_latest_version(result.current_latest_version.clone())
                }
                _ => {
                    wait_for_lpm_publication_with_oidc(
                        client,
                        lpm_name,
                        &version,
                        timeout,
                        oidc_token_for_wait.as_ref(),
                        |hold| {
                            if !json_output {
                                install_ui::warn_untrusted(&format!(
                                    "{lpm_name}@{version} isn't available yet. {}",
                                    hold_explanation(hold)
                                ));
                            }
                        },
                    )
                    .await
                }
            };
            if let Some(status) = wait_result.status.clone() {
                result.publication_status = Some(status);
            }
            if let Some(current_latest_version) = wait_result.current_latest_version.clone() {
                result.current_latest_version = Some(current_latest_version);
            }
            if !json_output {
                if wait_result.success {
                    install_ui::done("LPM.dev Registry publication is active");
                } else if let Some(rejection) = wait_result.swift_rejection() {
                    print_swift_release_rejection(rejection, targets.len() > 1);
                } else if let Some(error) = wait_result.error.as_deref() {
                    install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(error));
                }
            }
            result.publication_wait = Some(wait_result);
        }
    }

    // Final summary after every target has had a chance to publish.
    let any_failed = results.iter().any(|r| !r.success);
    let publication_failure = results.iter().find_map(PublishResult::publication_failure);
    let any_publication_failed = publication_failure.is_some();
    let upload_or_publication_failed = any_failed || any_publication_failed;
    let lifecycle_error = if upload_or_publication_failed {
        None
    } else if let Some(lifecycle) = &publish_lifecycle {
        lifecycle
            .run_after_publish(&publish_lifecycle_dir, json_output)
            .err()
            .map(|error| ReportedFailure::from_error(&error))
    } else {
        None
    };
    let command_failed = upload_or_publication_failed || lifecycle_error.is_some();
    let succeeded = results.iter().filter(|r| r.success).count();
    let lpm_publication_status = results
        .iter()
        .find(|result| result.target == "lpm" && result.success)
        .and_then(|result| result.publication_status.as_ref());

    if emit_summary && json_output {
        let mut json = serde_json::json!({
            "success": !command_failed,
            "results": results.iter().map(publish_result_json).collect::<Vec<_>>(),
        });
        if !source_config_warnings.is_empty() {
            json["warnings"] = serde_json::json!(source_config_warnings);
            json["warning_details"] =
                serde_json::json!(crate::commands::publish_common::structured_warning_details(
                    &source_config_warnings
                ));
        }
        if let Some(error) = &lifecycle_error {
            json["lifecycle_error"] = serde_json::Value::String(error.message.clone());
            json["retry_warning"] = serde_json::Value::String(
                "The upload succeeded and this package version may already exist; inspect the registry before retrying."
                    .into(),
            );
        }
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
    } else if emit_summary && let Some(error) = &lifecycle_error {
        install_ui::warn_untrusted(&format!(
            "Upload succeeded, but a publish lifecycle script failed: {}",
            lpm_common::sanitize_terminal_inline(&error.message)
        ));
        install_ui::warn(
            "This package version may already exist; inspect the registry before retrying.",
        );
    } else if emit_summary && targets.len() > 1 && any_failed {
        install_ui::warn_line(format_multi_publish_partial_summary(
            succeeded,
            targets.len(),
            lpm_publication_status,
        ));
        for (target, result) in targets.iter().zip(results.iter()) {
            if !result.success {
                install_ui::detail_line(format_publish_retry_detail(target));
            }
        }
    } else if emit_summary && !any_publication_failed && targets.len() > 1 {
        let elapsed = install_ui::format_duration(publish_started.elapsed());
        install_ui::done_line(format_multi_publish_success_summary(
            targets.len(),
            &elapsed,
            lpm_publication_status,
        ));
    } else if emit_summary && !any_publication_failed && !any_failed {
        let target = &targets[0];
        let key = target.key();
        let published_name = target_names.get(&key).map_or(name.as_str(), |s| s.as_str());
        let elapsed = install_ui::format_duration(publish_started.elapsed());
        install_ui::done_line(format_single_publish_success_summary(
            published_name,
            &version,
            &elapsed,
            lpm_publication_status,
        ));
    }

    Ok(PublishExecutionReport {
        success: !command_failed,
        results: results.iter().map(publish_result_json).collect(),
        warnings: source_config_warnings,
        json_output,
        any_upload_failed: any_failed,
        publication_failure,
        lifecycle_error,
    })
}

/// What the result of a target that failed with `error` reports, after
/// telling human output that `display`'s publish failed and what to do.
fn failed_target(error: &LpmError, display: &str, json_output: bool) -> ReportedFailure {
    let failure = ReportedFailure::from_error(error);
    if !json_output {
        install_ui::warn_untrusted(&format!(
            "{} publish failed: {}",
            lpm_common::sanitize_terminal_inline(display),
            lpm_common::sanitize_terminal_inline(&failure.message)
        ));
        if let Some(help) = &failure.help {
            install_ui::detail_line(format_failure_help(help));
        }
    }
    failure
}

fn prepare_rewritten_target_tarballs(
    targets: &[PublishTarget],
    target_names: &HashMap<String, String>,
    package_json_name: &str,
    base_tarball_data: &[u8],
    scan_secrets: bool,
) -> Result<HashMap<String, publish_common::RewrittenTarball>, LpmError> {
    let mut rewritten_tarballs = HashMap::with_capacity(targets.len());
    for target in targets {
        let target_name = target_names.get(&target.key()).ok_or_else(|| {
            LpmError::Internal(format!("no name resolved for {}", target.display_name()))
        })?;
        if target_name == package_json_name || rewritten_tarballs.contains_key(target_name) {
            continue;
        }

        let rewritten = publish_common::rewrite_tarball_name_for_publish(
            base_tarball_data,
            package_json_name,
            target_name,
            scan_secrets,
        )?
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "target tarball rewrite was skipped for renamed package {target_name}"
            ))
        })?;
        validate_publish_tarball_size(rewritten.len())?;
        rewritten_tarballs.insert(target_name.clone(), rewritten);
    }
    Ok(rewritten_tarballs)
}

fn release_or_spool_base_tarball(
    targets: &[PublishTarget],
    target_names: &HashMap<String, String>,
    package_json_name: &str,
    tarball_data: std::sync::Arc<Vec<u8>>,
    tarball_hashes: std::sync::Arc<publish_common::TarballHashes>,
    rewritten_tarballs: &mut HashMap<String, publish_common::RewrittenTarball>,
) -> Result<std::sync::Arc<Vec<u8>>, LpmError> {
    let uses_original = targets.iter().any(|target| {
        target_names
            .get(&target.key())
            .is_some_and(|target_name| target_name == package_json_name)
    });
    if !uses_original {
        return Ok(std::sync::Arc::new(Vec::new()));
    }
    let uses_rewrite = targets.iter().any(|target| {
        target_names
            .get(&target.key())
            .is_some_and(|target_name| target_name != package_json_name)
    });
    if !uses_rewrite {
        return Ok(tarball_data);
    }
    rewritten_tarballs.insert(
        package_json_name.to_string(),
        publish_common::RewrittenTarball::spool_base(&tarball_data, tarball_hashes)?,
    );
    Ok(std::sync::Arc::new(Vec::new()))
}

#[derive(Clone, Copy)]
enum TargetTarballData<'a> {
    Base(&'a std::sync::Arc<Vec<u8>>),
    Rewritten(&'a publish_common::RewrittenTarball),
}

struct TargetTarball<'a> {
    data: TargetTarballData<'a>,
    hashes: &'a std::sync::Arc<publish_common::TarballHashes>,
    package_json_size: Option<u64>,
}

impl TargetTarball<'_> {
    fn len(&self) -> usize {
        match self.data {
            TargetTarballData::Base(data) => data.len(),
            TargetTarballData::Rewritten(tarball) => tarball.len(),
        }
    }

    fn read_data(&self) -> Result<std::sync::Arc<Vec<u8>>, LpmError> {
        match self.data {
            TargetTarballData::Base(data) => Ok(std::sync::Arc::clone(data)),
            TargetTarballData::Rewritten(tarball) => tarball.read_data().map(std::sync::Arc::new),
        }
    }
}

/// lpm.dev's name for the package: its target's, or package.json's.
fn lpm_target_name<'a>(target_names: &'a HashMap<String, String>, name: &'a str) -> &'a str {
    target_names.get("lpm").map_or(name, String::as_str)
}

/// The version metadata lpm.dev receives, named as its target and carrying
/// the hashes of the tarball it's sent.
fn lpm_target_version_data(
    version_data: &serde_json::Value,
    lpm_name: &str,
    version: &str,
    hashes: &publish_common::TarballHashes,
) -> serde_json::Value {
    let mut lpm_version_data = version_data.clone();
    lpm_version_data["name"] = serde_json::json!(lpm_name);
    lpm_version_data["_id"] = serde_json::json!(format!("{lpm_name}@{version}"));
    lpm_version_data["dist"] = serde_json::json!({
        "shasum": hashes.shasum,
        "integrity": hashes.integrity,
    });
    lpm_version_data
}

/// Refuses, before any target publishes, a tarball lpm.dev would refuse for
/// its size: the one it's sent, renamed for it where its name differs from
/// package.json's.
fn check_lpm_target_tarball(
    target_names: &HashMap<String, String>,
    name: &str,
    tarball_data: &std::sync::Arc<Vec<u8>>,
    tarball_hashes: &std::sync::Arc<publish_common::TarballHashes>,
    rewritten_tarballs: &HashMap<String, publish_common::RewrittenTarball>,
) -> Result<(), LpmError> {
    let lpm_tarball = target_tarball(
        lpm_target_name(target_names, name),
        name,
        tarball_data,
        tarball_hashes,
        rewritten_tarballs,
    )?;
    validate_lpm_registry_tarball_size(lpm_tarball.len())
}

/// What lpm.dev's request is made from: the package as prepared, and the
/// tarballs prepared for each target.
#[derive(Clone, Copy)]
struct LpmTargetSource<'a> {
    target_names: &'a HashMap<String, String>,
    name: &'a str,
    version: &'a str,
    version_data: &'a serde_json::Value,
    tarball_data: &'a std::sync::Arc<Vec<u8>>,
    tarball_hashes: &'a std::sync::Arc<publish_common::TarballHashes>,
    rewritten_tarballs: &'a HashMap<String, publish_common::RewrittenTarball>,
}

/// What lpm.dev's request carries beside its tarball and version metadata.
struct LpmPublishParts<'a> {
    readme: Option<&'a str>,
    tarball_files: &'a [publish_common::TarballFile],
    lpm_config: Option<&'a serde_json::Value>,
    detected_ecosystem: &'a str,
    swift_manifest: Option<&'a serde_json::Value>,
}

/// lpm.dev's request: its name for the package, the tarball it's sent, and
/// version metadata named as its target and carrying that tarball's hashes.
/// The size check and the upload both build it here, so the request checked
/// is the request sent.
struct LpmTargetRequest<'a> {
    name: &'a str,
    version: &'a str,
    tarball: TargetTarball<'a>,
    version_data: serde_json::Value,
}

fn lpm_target_request(source: LpmTargetSource<'_>) -> Result<LpmTargetRequest<'_>, LpmError> {
    let name = lpm_target_name(source.target_names, source.name);
    let tarball = target_tarball(
        name,
        source.name,
        source.tarball_data,
        source.tarball_hashes,
        source.rewritten_tarballs,
    )?;
    let version_data =
        lpm_target_version_data(source.version_data, name, source.version, tarball.hashes);
    Ok(LpmTargetRequest {
        name,
        version: source.version,
        tarball,
        version_data,
    })
}

impl LpmTargetRequest<'_> {
    fn body<'b>(&'b self, parts: &LpmPublishParts<'b>) -> LpmPublishBody<'b> {
        LpmPublishBody {
            name: self.name,
            version: self.version,
            readme: parts.readme,
            version_data: &self.version_data,
            tarball_files: parts.tarball_files,
            package_json_size_override: self.tarball.package_json_size,
            lpm_config: parts.lpm_config,
            detected_ecosystem: parts.detected_ecosystem,
            swift_manifest: parts.swift_manifest,
        }
    }

    /// The bytes `publish_to_lpm` sends, but for a provenance bundle.
    fn len(&self, parts: &LpmPublishParts<'_>) -> Result<u64, LpmError> {
        self.body(parts).len_with(self.tarball.len())
    }
}

/// The preflight's code for a version lpm.dev already has.
const VERSION_EXISTS_CODE: &str = "VERSION_EXISTS";

/// Whether an lpm.dev preflight refusal says lpm.dev already has `version`:
/// by its code, or, from a Registry that sends none, by the message it
/// gives that refusal.
fn lpm_dev_has_the_version(status: u16, code: Option<&str>, error: &str, version: &str) -> bool {
    match code {
        Some(code) => code == VERSION_EXISTS_CODE,
        None => {
            status == 403
                && error
                    .strip_prefix("Version ")
                    .and_then(|rest| rest.strip_prefix(version))
                    .is_some_and(|rest| rest.starts_with(" already exists."))
        }
    }
}

/// Whether an lpm.dev preflight refusal is one no retry of the same publish
/// gets past: the account's storage or package limit, its billing, a second
/// factor it requires, the tarball's size, or the token's permission. A
/// version lpm.dev already has, as after a partial publish, isn't one, nor a
/// request the Registry can't read, a rate limit or a server error, which
/// the upload judges.
fn refusal_stops_every_target(status: u16, code: Option<&str>, error: &str, version: &str) -> bool {
    matches!(status, 402 | 403 | 413) && !lpm_dev_has_the_version(status, code, error, version)
}

/// Stops a publish to more than one target before any publishes when
/// lpm.dev refuses it for good, so the other targets don't publish a version
/// lpm.dev won't take. Returns lpm.dev's refusal of a version it already
/// has, as after a partial publish, which the other targets still publish.
/// Any other answer leaves each target to its own upload, as does a
/// Registry that can't be asked.
async fn refuse_before_any_publish_what_lpm_dev_refuses(
    client: &RegistryClient,
    source: LpmTargetSource<'_>,
    version: &str,
) -> Result<Option<String>, LpmError> {
    let request = lpm_target_request(source)?;
    let Ok(verdict) = client
        .publish_preflight(request.name, version, Some(request.tarball.len() as u64))
        .await
    else {
        return Ok(None);
    };
    let PublishPreflightVerdict::Refused {
        status,
        code,
        error,
        ..
    } = &verdict
    else {
        return Ok(None);
    };
    let refusal = lpm_common::sanitize_terminal_inline(error).into_owned();
    if lpm_dev_has_the_version(*status, code.as_deref(), &refusal, version) {
        return Ok(Some(refusal));
    }
    if !refusal_stops_every_target(*status, code.as_deref(), &refusal, version) {
        return Ok(None);
    }
    verdict.into_result().map_err(|error| {
        relayed_with_context(
            error,
            &preflight_subject(request.name, version),
            format_args!(
                "LPM.dev refuses {}@{version}, so no target was published",
                request.name
            ),
        )
    })?;
    Ok(None)
}

/// What a preflight's refusal names as the request it refused.
fn preflight_subject(name: &str, version: &str) -> String {
    format!("publish preflight for {name}@{version}")
}

/// Room a `--provenance` publish keeps for its Sigstore bundle, which goes
/// into lpm.dev's version metadata twice once the upload signs it: twice
/// the 512 KiB the Registry keeps of one, while a bundle is about 10 KB.
const PROVENANCE_BODY_RESERVE_BYTES: u64 = 1024 * 1024;

/// Refuses, before any target publishes, a publish request lpm.dev would
/// refuse for its size, keeping room for a provenance bundle when one is
/// signed.
fn check_lpm_target_body(
    source: LpmTargetSource<'_>,
    parts: &LpmPublishParts<'_>,
    provenance: bool,
) -> Result<(), LpmError> {
    let reserve = if provenance {
        PROVENANCE_BODY_RESERVE_BYTES
    } else {
        0
    };
    validate_lpm_registry_body_size(lpm_target_request(source)?.len(parts)?, reserve)
}

fn target_tarball<'a>(
    target_name: &str,
    package_json_name: &str,
    base_tarball_data: &'a std::sync::Arc<Vec<u8>>,
    base_tarball_hashes: &'a std::sync::Arc<publish_common::TarballHashes>,
    rewritten_tarballs: &'a HashMap<String, publish_common::RewrittenTarball>,
) -> Result<TargetTarball<'a>, LpmError> {
    if target_name == package_json_name && !base_tarball_data.is_empty() {
        return Ok(TargetTarball {
            data: TargetTarballData::Base(base_tarball_data),
            hashes: base_tarball_hashes,
            package_json_size: None,
        });
    }
    rewritten_tarballs
        .get(target_name)
        .map(|tarball| TargetTarball {
            data: TargetTarballData::Rewritten(tarball),
            hashes: &tarball.hashes,
            package_json_size: tarball.package_json_size,
        })
        .ok_or_else(|| {
            LpmError::Internal(format!(
                "missing prepared tarball for renamed package {target_name}"
            ))
        })
}

async fn precompute_file_provenance_artifacts(
    input: NpmFilePreflightInput<'_>,
) -> Result<HashMap<String, NpmTargetArtifact>, LpmError> {
    let ProvenanceRequest::File(request) = input.provenance_request else {
        return Ok(HashMap::new());
    };
    let file = load_provenance_request_file(request).await?;
    let provenance = ResolvedProvenance::File(file);
    let npm_target_count = input
        .targets
        .iter()
        .filter(|target| is_npm_compatible_target(target))
        .count();
    let mut artifacts = HashMap::with_capacity(npm_target_count);

    for target in input.targets {
        if !is_npm_compatible_target(target) {
            continue;
        }
        let key = target.key();
        let npm_name = input.target_names.get(&key).ok_or_else(|| {
            LpmError::Internal(format!("no name resolved for {}", target.display_name()))
        })?;
        let tarball = target_tarball(
            npm_name,
            input.package_json_name,
            input.tarball_data,
            input.tarball_hashes,
            input.rewritten_tarballs,
        )?;
        let artifact = prepare_npm_target_artifact(NpmTargetArtifactInput {
            npm_name,
            version: input.version,
            base_version_data: input.version_data,
            source_bin_string: input.source_bin_string,
            final_tarball_hashes: std::sync::Arc::clone(tarball.hashes),
            provenance_context: Some(&provenance),
            target_label: target.display_name(),
            json_output: input.json_output,
        })
        .await?;
        artifacts.insert(key, artifact);
    }

    Ok(artifacts)
}

fn is_npm_compatible_target(target: &PublishTarget) -> bool {
    matches!(
        target,
        PublishTarget::Npm
            | PublishTarget::GitHub
            | PublishTarget::GitLab
            | PublishTarget::Custom(_)
    )
}

fn resolve_npm_compatible_publish_endpoint(
    target: &PublishTarget,
    publish_config: Option<&lpm_runner::lpm_json::PublishConfig>,
) -> Result<Option<NpmCompatiblePublishEndpoint>, LpmError> {
    let npm_config = publish_config.and_then(|config| config.npm.as_ref());
    let registry_url = match target {
        PublishTarget::Lpm => return Ok(None),
        PublishTarget::Npm => publish_npm::resolve_npm_registry(npm_config)?,
        PublishTarget::GitHub => "https://npm.pkg.github.com".to_string(),
        PublishTarget::GitLab => {
            let gitlab_config = publish_config.and_then(|config| config.gitlab.as_ref());
            let project_id = gitlab_config
                .and_then(|config| config.project_id.as_deref())
                .ok_or_else(|| {
                    LpmError::Publish(
                        "GitLab Packages requires publish.gitlab.projectId in lpm.json".into(),
                    )
                })?;
            let registry = gitlab_config
                .and_then(|config| config.registry.as_deref())
                .unwrap_or("https://gitlab.com");
            format!(
                "{}/api/v4/projects/{}/packages/npm",
                registry.trim_end_matches('/'),
                urlencoding::encode(project_id)
            )
        }
        PublishTarget::Custom(url) => url.clone(),
    };
    Ok(Some(NpmCompatiblePublishEndpoint {
        registry_url,
        tag_explicit: npm_config
            .and_then(|config| config.tag.as_deref())
            .is_some(),
    }))
}

#[cfg(test)]
mod lpm_target_limit_tests {
    use super::{
        LpmPublishParts, LpmTargetSource, PROVENANCE_BODY_RESERVE_BYTES, check_lpm_target_body,
        check_lpm_target_tarball, lpm_dev_has_the_version, lpm_target_request, publish_common,
        refusal_stops_every_target,
    };
    use std::collections::HashMap;
    use std::sync::Arc;

    const MIB: usize = 1024 * 1024;

    #[test]
    fn reads_a_version_lpm_dev_has_from_its_code_or_a_codeless_registry_s_message() {
        // What a Registry without the code answers.
        let deployed = "Version 1.0.0 already exists. You cannot overwrite versions.";
        assert!(lpm_dev_has_the_version(
            403,
            Some("VERSION_EXISTS"),
            "",
            "1.0.0"
        ));
        assert!(lpm_dev_has_the_version(403, None, deployed, "1.0.0"));
        assert!(!lpm_dev_has_the_version(403, None, deployed, "1.0"));
        assert!(!lpm_dev_has_the_version(403, None, deployed, "1.0.0-beta"));
        assert!(!lpm_dev_has_the_version(402, None, deployed, "1.0.0"));
        assert!(!lpm_dev_has_the_version(
            403,
            Some("STORAGE_LIMIT_EXCEEDED"),
            deployed,
            "1.0.0"
        ));
        assert!(!lpm_dev_has_the_version(
            403,
            None,
            "Insufficient permissions",
            "1.0.0"
        ));

        assert!(!refusal_stops_every_target(403, None, deployed, "1.0.0"));
        assert!(!refusal_stops_every_target(
            403,
            Some("VERSION_EXISTS"),
            "",
            "1.0.0"
        ));
        assert!(refusal_stops_every_target(
            403,
            None,
            "Insufficient permissions",
            "1.0.0"
        ));
        assert!(refusal_stops_every_target(
            402,
            Some("ORG_BILLING_LAPSED"),
            "",
            "1.0.0"
        ));
        assert!(refusal_stops_every_target(413, None, "", "1.0.0"));
        for status in [400, 404, 408, 429, 500, 503] {
            assert!(
                !refusal_stops_every_target(status, None, "", "1.0.0"),
                "{status}"
            );
        }
    }

    fn hashes() -> Arc<publish_common::TarballHashes> {
        Arc::new(publish_common::TarballHashes {
            shasum: "0".repeat(40),
            integrity: "sha512-AAAA".into(),
        })
    }

    fn renamed_to(lpm_name: &str) -> HashMap<String, String> {
        HashMap::from([("lpm".to_owned(), lpm_name.to_owned())])
    }

    #[test]
    fn measures_the_tarball_lpm_dev_is_sent() {
        let limit = publish_common::MAX_LPM_REGISTRY_TARBALL_BYTES as usize;
        let past = Arc::new(vec![0_u8; limit + 1]);
        let within = Arc::new(vec![0_u8; limit]);
        let no_copies = HashMap::new();

        let error = check_lpm_target_tarball(&HashMap::new(), "pkg", &past, &hashes(), &no_copies)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("tarball too large for the LPM registry"),
            "{error}"
        );
        check_lpm_target_tarball(&HashMap::new(), "pkg", &within, &hashes(), &no_copies).unwrap();

        // Renamed for lpm.dev, it's sent the copy, whatever the packed one's size.
        let copies = HashMap::from([(
            "@lpm.dev/acme.pkg".to_owned(),
            publish_common::RewrittenTarball::spool_base(&[0_u8; 16], hashes()).unwrap(),
        )]);
        check_lpm_target_tarball(
            &renamed_to("@lpm.dev/acme.pkg"),
            "pkg",
            &past,
            &hashes(),
            &copies,
        )
        .unwrap();
    }

    fn source<'a>(
        tarball_data: &'a Arc<Vec<u8>>,
        tarball_hashes: &'a Arc<publish_common::TarballHashes>,
        version_data: &'a serde_json::Value,
        no_copies: &'a HashMap<String, publish_common::RewrittenTarball>,
        target_names: &'a HashMap<String, String>,
    ) -> LpmTargetSource<'a> {
        LpmTargetSource {
            target_names,
            name: "pkg",
            version: "1.0.0",
            version_data,
            tarball_data,
            tarball_hashes,
            rewritten_tarballs: no_copies,
        }
    }

    fn parts(tarball_files: &[publish_common::TarballFile]) -> LpmPublishParts<'_> {
        parts_with_readme(None, tarball_files)
    }

    fn parts_with_readme<'a>(
        readme: Option<&'a str>,
        tarball_files: &'a [publish_common::TarballFile],
    ) -> LpmPublishParts<'a> {
        LpmPublishParts {
            readme,
            tarball_files,
            lpm_config: None,
            detected_ecosystem: "js",
            swift_manifest: None,
        }
    }

    #[test]
    fn measures_the_request_without_its_tarball_which_is_uploaded_apart() {
        let version_data = serde_json::json!({ "name": "pkg", "version": "1.0.0" });
        let (hashes, no_copies, names) = (hashes(), HashMap::new(), HashMap::new());
        let length = |size: usize| {
            let tarball = Arc::new(vec![0_u8; size]);
            lpm_target_request(source(&tarball, &hashes, &version_data, &no_copies, &names))
                .unwrap()
                .len(&parts(&[]))
                .unwrap()
        };

        // Only the tarball's length, in digits, is in the request.
        assert_eq!(length(100 * MIB) - length(MIB), 2);
        assert!(length(100 * MIB) < 4 * 1024, "{}", length(100 * MIB));
    }

    #[test]
    fn refuses_a_request_its_metadata_takes_past_the_body_limit() {
        let tarball = Arc::new(vec![0_u8; 16]);
        let version_data = serde_json::json!({ "name": "pkg", "version": "1.0.0" });
        let few: Vec<_> = (0..10)
            .map(|index| publish_common::TarballFile {
                path: format!("package/{index}.js"),
                size: 1,
            })
            .collect();
        let many: Vec<_> = (0..100_000)
            .map(|index| publish_common::TarballFile {
                path: format!("package/{}/{index}.js", "d".repeat(1_100)),
                size: 1,
            })
            .collect();
        let (hashes, no_copies, names) = (hashes(), HashMap::new(), HashMap::new());
        let source = source(&tarball, &hashes, &version_data, &no_copies, &names);

        check_lpm_target_body(source, &parts(&few), false).unwrap();
        let error = check_lpm_target_body(source, &parts(&many), false).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("publish request too large for the LPM registry"),
            "{error}"
        );
    }

    #[test]
    fn keeps_room_for_a_provenance_bundle_when_one_is_signed() {
        let tarball = Arc::new(vec![0_u8; 16]);
        let version_data = serde_json::json!({ "name": "pkg", "version": "1.0.0" });
        let (hashes, no_copies, names) = (hashes(), HashMap::new(), HashMap::new());
        let files = [];
        let source = || source(&tarball, &hashes, &version_data, &no_copies, &names);
        // An ASCII README adds a byte to the request for each of its own.
        let length = |readme: &str| {
            lpm_target_request(source())
                .unwrap()
                .len(&parts_with_readme(Some(readme), &files))
                .unwrap()
        };
        let room = publish_common::MAX_LPM_REGISTRY_BODY_BYTES - PROVENANCE_BODY_RESERVE_BYTES;
        let fits = "a".repeat((room - length("")) as usize);
        assert_eq!(length(&fits), room);
        let past = format!("{fits}a");
        let check = |readme: &str, provenance: bool| {
            check_lpm_target_body(
                source(),
                &parts_with_readme(Some(readme), &files),
                provenance,
            )
        };

        check(&fits, true).unwrap();
        check(&past, false).unwrap();
        let error = check(&past, true).unwrap_err().to_string();
        assert!(
            error.contains("publish request too large for the LPM registry")
                && error.contains("less 1 MiB kept for its provenance bundle"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod npm_compatible_publish_endpoint_tests {
    use super::{
        NpmCompatiblePublishEndpoint, PublishTarget, resolve_npm_compatible_publish_endpoint,
    };

    #[test]
    fn github_preflight_uses_the_github_packages_registry() {
        let endpoint = resolve_npm_compatible_publish_endpoint(&PublishTarget::GitHub, None)
            .unwrap()
            .expect("GitHub must resolve an npm-compatible endpoint");

        assert_eq!(
            endpoint,
            NpmCompatiblePublishEndpoint {
                registry_url: "https://npm.pkg.github.com".to_string(),
                tag_explicit: false,
            }
        );
    }

    #[test]
    fn custom_registry_preflight_uses_the_exact_configured_endpoint() {
        let registry = "https://registry.example.test/npm/private";
        let endpoint = resolve_npm_compatible_publish_endpoint(
            &PublishTarget::Custom(registry.to_string()),
            None,
        )
        .unwrap()
        .expect("custom registries must resolve an npm-compatible endpoint");

        assert_eq!(endpoint.registry_url, registry);
    }

    #[tokio::test]
    async fn preflight_permits_allow_lightweight_probes_while_one_heavy_metadata_is_held() {
        let permits = super::ReleasePreflightPermits::new(4, 1);

        let heavy = permits.acquire_heavy_metadata().await.unwrap();
        let light_1 = permits.acquire_light().await.unwrap();
        let light_2 = permits.acquire_light().await.unwrap();
        let light_3 = permits.acquire_light().await.unwrap();

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                permits.acquire_light(),
            )
            .await
            .is_err(),
            "fifth concurrent request must wait on the request semaphore"
        );
        drop(light_3);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                permits.acquire_heavy_metadata(),
            )
            .await
            .is_err(),
            "second heavy metadata fetch must wait while one heavy permit is held"
        );

        drop((light_1, light_2, heavy));
        let next_heavy = permits.acquire_heavy_metadata().await.unwrap();
        drop(next_heavy);
    }
}

/// `tls` is the registry client whose `.npmrc` TLS settings an npm Trusted
/// Publishing exchange outside a release uses.
/// Refuses generated provenance while nothing is published or signed yet, when
/// a target would show the package to nobody but its owners. Returns the
/// credentials it read by target key: some can be read only once.
async fn refuse_provenance_for_private_targets(
    client: &RegistryClient,
    targets: &[PublishTarget],
    target_names: &HashMap<String, String>,
    publish_config: Option<&lpm_runner::lpm_json::PublishConfig>,
    cli_access: Option<&str>,
    release_clients: Option<&ReleasePublishClients>,
) -> Result<HashMap<String, ResolvedNpmTargetCredential>, LpmError> {
    let mut credentials = HashMap::new();
    let mut owned_clients = None;
    for target in targets {
        let (access, access_setting) = resolve_npm_target_access(
            target,
            publish_config.and_then(|config| config.npm.as_ref()),
            publish_config.and_then(|config| config.github.as_ref()),
            publish_config.and_then(|config| config.gitlab.as_ref()),
            cli_access,
        );
        let Some(endpoint) = resolve_npm_compatible_publish_endpoint(target, publish_config)?
        else {
            continue;
        };
        if access.is_some() {
            continue;
        }
        let name = target_names.get(&target.key()).ok_or_else(|| {
            LpmError::Internal(format!("no name resolved for {}", target.display_name()))
        })?;
        let credential = resolve_npm_target_credential(
            client,
            target,
            name,
            &endpoint.registry_url,
            release_clients,
        )
        .await?;
        let clients = match release_clients.and_then(|clients| clients.npm_preflight.as_ref()) {
            Some(shared) => shared,
            None => owned_clients.get_or_insert_with(|| {
                publish_npm::NpmRegistryClients::new(
                    client,
                    publish_npm::build_npm_publish_preflight_client,
                )
            }),
        };
        publish_npm::require_public_package_for_provenance(
            &clients.for_registry(&endpoint.registry_url).await?,
            &credential.token,
            name,
            &endpoint.registry_url,
            access_setting,
        )
        .await?;
        credentials.insert(target.key(), credential);
    }
    Ok(credentials)
}

async fn resolve_npm_target_credential(
    tls: &RegistryClient,
    target: &PublishTarget,
    npm_name: &str,
    registry_url: &str,
    release_clients: Option<&ReleasePublishClients>,
) -> Result<ResolvedNpmTargetCredential, LpmError> {
    match target {
        PublishTarget::Npm => {
            let npm_auth = if let Some((oidc_clients, provider_jwt)) =
                release_clients.and_then(|clients| {
                    clients
                        .npm_oidc
                        .as_ref()
                        .map(|oidc_clients| (oidc_clients, &clients.npm_provider_jwt))
                }) {
                let oidc_client = oidc_clients.for_registry(registry_url).await?;
                npm_auth::resolve_publish_auth_with_oidc_context(
                    npm_name,
                    registry_url,
                    &oidc_client,
                    provider_jwt,
                )
                .await?
            } else {
                npm_auth::resolve_publish_auth(tls, npm_name, registry_url).await?
            };
            Ok(ResolvedNpmTargetCredential {
                token: npm_auth.token().to_string(),
                auth_source: Some(npm_auth.source().as_str()),
            })
        }
        PublishTarget::GitHub => Ok(ResolvedNpmTargetCredential {
            token: auth::get_github_token().ok_or_else(|| {
                LpmError::CredentialRequired(
                    "no GitHub Packages token found. Run `gh auth login --hostname github.com`, run `lpm login --github --token <pat>`, or set GITHUB_TOKEN."
                        .into(),
                )
            })?,
            auth_source: None,
        }),
        PublishTarget::GitLab => Ok(ResolvedNpmTargetCredential {
            token: auth::get_gitlab_token_for_host(registry_url).ok_or_else(|| {
                LpmError::CredentialRequired(
                    "no GitLab Packages token found. For gitlab.com, run `glab auth login`; otherwise run `lpm login --login-registry <gitlab-package-registry-url> --token <token>`. Use the full project endpoint ending in `/api/v4/projects/<project-id>/packages/npm`, not only the instance origin."
                        .into(),
                )
            })?,
            auth_source: None,
        }),
        PublishTarget::Custom(url) => Ok(ResolvedNpmTargetCredential {
            token: npm_auth::custom_registry_token(url).ok_or_else(|| {
                let registry = npm_auth::sanitized_registry_url(url);
                LpmError::CredentialRequired(format!(
                    "no token found for {registry}. Run `lpm login --login-registry {registry} --token <token>`."
                ))
            })?,
            auth_source: None,
        }),
        PublishTarget::Lpm => Err(LpmError::Internal(
            "LPM is not an npm-compatible publish target".into(),
        )),
    }
}

fn resolve_target_names_with_access(
    manifest: &super::prepare::PublishManifest,
    targets: &[PublishTarget],
    cli_access: Option<&str>,
) -> Result<HashMap<String, String>, LpmError> {
    let publish_config = manifest.publish_config.as_ref();
    let lpm_config = publish_config.and_then(|config| config.lpm.as_ref());
    let npm_config = publish_config.and_then(|config| config.npm.as_ref());
    let github_config = publish_config.and_then(|config| config.github.as_ref());
    let gitlab_config = publish_config.and_then(|config| config.gitlab.as_ref());

    if targets.contains(&PublishTarget::GitLab) {
        let project_id = gitlab_config
            .and_then(|config| config.project_id.as_deref())
            .ok_or_else(|| {
                LpmError::Publish(
                    "GitLab Packages requires publish.gitlab.projectId in lpm.json".into(),
                )
            })?;
        if project_id.trim().is_empty() || project_id.trim() != project_id {
            return Err(LpmError::Publish(
                "publish.gitlab.projectId must be a non-empty value without surrounding whitespace"
                    .into(),
            ));
        }
        if let Some(registry) = gitlab_config.and_then(|config| config.registry.as_deref()) {
            publish_npm::validate_npm_registry_setting(registry, "publish.gitlab.registry")?;
        }
    }

    if targets.iter().any(is_npm_compatible_target) {
        publish_npm::validate_npm_publish_config(
            npm_config,
            targets.contains(&PublishTarget::Npm),
        )?;
        if npm_config
            .and_then(|config| config.tag.as_deref())
            .is_none()
            && lpm_semver::Version::parse(&manifest.version)?.is_prerelease()
        {
            return Err(LpmError::Publish(
                "prerelease publishing requires an explicit publish.npm.tag".into(),
            ));
        }
    }

    let mut target_names = HashMap::with_capacity(targets.len());
    for target in targets {
        let resolved = match target {
            PublishTarget::Lpm => lpm_config
                .and_then(|config| config.name.clone())
                .unwrap_or_else(|| manifest.name.clone()),
            PublishTarget::Npm => publish_npm::resolve_npm_name(&manifest.name, npm_config)?,
            PublishTarget::GitHub => {
                let name = github_config
                    .and_then(|config| config.name.clone())
                    .or_else(|| npm_config.and_then(|config| config.name.clone()))
                    .map_or_else(|| publish_npm::resolve_npm_name(&manifest.name, None), Ok)?;
                if !name.starts_with('@') {
                    return Err(LpmError::Publish(
                        "GitHub Packages requires scoped package names (@owner/package). \
						 Set publish.github.name in lpm.json."
                            .into(),
                    ));
                }
                name
            }
            PublishTarget::GitLab => gitlab_config
                .and_then(|config| config.name.clone())
                .or_else(|| npm_config.and_then(|config| config.name.clone()))
                .map_or_else(|| publish_npm::resolve_npm_name(&manifest.name, None), Ok)?,
            PublishTarget::Custom(_) => npm_config
                .and_then(|config| config.name.clone())
                .map_or_else(|| publish_npm::resolve_npm_name(&manifest.name, None), Ok)?,
        };
        if matches!(target, PublishTarget::Lpm) {
            validate_lpm_publish_name(&resolved)?;
        } else {
            publish_npm::validate_npm_name(&resolved)?;
            let (access, source) = resolve_npm_target_access(
                target,
                npm_config,
                github_config,
                gitlab_config,
                cli_access,
            );
            if let Some(access) = access {
                publish_npm::validate_npm_access(access, source)?;
            }
            if matches!(target, PublishTarget::Npm)
                && access == Some("restricted")
                && !resolved.starts_with('@')
            {
                return Err(LpmError::Publish(
                    "npm cannot restrict access to an unscoped package".into(),
                ));
            }
        }
        target_names.insert(target.key(), resolved);
    }
    Ok(target_names)
}

/// Where each npm-compatible target's publish goes and the access it sets.
fn npm_target_previews(
    targets: &[PublishTarget],
    publish_config: Option<&lpm_runner::lpm_json::PublishConfig>,
    cli_access: Option<&str>,
) -> Result<HashMap<String, NpmTargetPreview>, LpmError> {
    let mut previews = HashMap::with_capacity(targets.len());
    for target in targets {
        let Some(endpoint) = resolve_npm_compatible_publish_endpoint(target, publish_config)?
        else {
            continue;
        };
        let (access, _) = resolve_npm_target_access(
            target,
            publish_config.and_then(|config| config.npm.as_ref()),
            publish_config.and_then(|config| config.github.as_ref()),
            publish_config.and_then(|config| config.gitlab.as_ref()),
            cli_access,
        );
        previews.insert(
            target.key(),
            NpmTargetPreview {
                url: install_ui::safe_url_origin(&endpoint.registry_url),
                access: access.map(str::to_owned),
                tag: publish_npm::resolve_npm_tag(
                    publish_config.and_then(|config| config.npm.as_ref()),
                ),
            },
        );
    }
    Ok(previews)
}

fn resolve_npm_target_access<'a>(
    target: &PublishTarget,
    npm_config: Option<&'a lpm_runner::lpm_json::NpmPublishConfig>,
    github_config: Option<&'a lpm_runner::lpm_json::GithubPublishConfig>,
    gitlab_config: Option<&'a lpm_runner::lpm_json::GitlabPublishConfig>,
    cli_access: Option<&'a str>,
) -> (Option<&'a str>, &'static str) {
    if !matches!(target, PublishTarget::Lpm)
        && let Some(access) = cli_access
    {
        return (Some(access), "--access");
    }
    match target {
        PublishTarget::GitHub => github_config
            .and_then(|config| config.access.as_deref())
            .map_or_else(
                || publish_npm::configured_npm_access(npm_config),
                |access| (Some(access), "publish.github.access"),
            ),
        PublishTarget::GitLab => gitlab_config
            .and_then(|config| config.access.as_deref())
            .map_or_else(
                || publish_npm::configured_npm_access(npm_config),
                |access| (Some(access), "publish.gitlab.access"),
            ),
        PublishTarget::Npm | PublishTarget::Custom(_) => {
            publish_npm::configured_npm_access(npm_config)
        }
        PublishTarget::Lpm => (None, "publish.npm.access"),
    }
}

fn validate_lpm_publish_name(name: &str) -> Result<(), LpmError> {
    let Some(identity) = name.strip_prefix("@lpm.dev/") else {
        return Err(LpmError::InvalidPackageName(format!(
            "LPM publish name must use the exact lowercase @lpm.dev/owner.package format: {name}"
        )));
    };
    let Some((owner, package)) = identity.split_once('.') else {
        return Err(LpmError::InvalidPackageName(format!(
            "LPM publish name must use the exact lowercase @lpm.dev/owner.package format: {name}"
        )));
    };
    let owner_is_canonical = !owner.is_empty()
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let package_is_canonical = !package.is_empty()
        && package
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !owner_is_canonical || !package_is_canonical {
        return Err(LpmError::InvalidPackageName(format!(
            "LPM publish name must use the exact lowercase @lpm.dev/owner.package format: {name}"
        )));
    }
    Ok(())
}

pub(super) fn lpm_package_url(registry_url: &str, name: &str) -> Option<String> {
    let package = name.strip_prefix("@lpm.dev/")?;
    let (owner, package_name) = package.split_once('.')?;
    if owner.is_empty()
        || package_name.is_empty()
        || !package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let registry = reqwest::Url::parse(registry_url).ok()?;
    if !matches!(registry.scheme(), "http" | "https") {
        return None;
    }
    Some(format!(
        "{}/{package}",
        registry.origin().ascii_serialization()
    ))
}

#[cfg(test)]
mod transaction_root_tests {
    #[cfg(unix)]
    use super::open_publish_lock_directory;
    #[cfg(unix)]
    use super::{ensure_publish_transaction_root_unchanged, select_publish_transaction_root};
    use crate::commands::publish::prepare::PublishSource;

    #[cfg(unix)]
    #[test]
    fn publish_transaction_root_rejects_a_linked_workspace_manifest() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let project = workspace.join("packages/app");
        std::fs::create_dir_all(&project).unwrap();
        let external = root.path().join("external-package.json");
        std::fs::write(&external, r#"{"name":"root","workspaces":["packages/*"]}"#).unwrap();
        std::os::unix::fs::symlink(&external, workspace.join("package.json")).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();

        let source = PublishSource::open(&project).unwrap();
        let Err(error) = select_publish_transaction_root(&project.canonicalize().unwrap(), &source)
        else {
            panic!("linked workspace metadata must not select the publish lock scope");
        };
        let error = error.to_string();

        assert!(
            error.contains("workspace") || error.contains("unsafe"),
            "{error}"
        );
    }

    // Windows refuses to rename a directory while it is open, so this
    // replacement cannot happen there; see
    // `an_open_publish_source_keeps_its_directory_in_place`.
    #[cfg(unix)]
    #[test]
    fn publish_transaction_root_rejects_same_path_directory_replacement() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let displaced = root.path().join("displaced");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"selected","version":"1.0.0"}"#,
        )
        .unwrap();
        let source = PublishSource::open(&project).unwrap();
        let project_path = project.canonicalize().unwrap();
        let expected = select_publish_transaction_root(&project_path, &source).unwrap();
        std::fs::rename(&project, &displaced).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"replacement","version":"9.9.9"}"#,
        )
        .unwrap();

        let error = ensure_publish_transaction_root_unchanged(&project_path, &source, &expected)
            .expect_err("the publish transaction root identity must remain stable")
            .to_string();

        assert!(
            error.contains("changed") && error.contains("retry"),
            "{error}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn an_open_publish_source_keeps_its_directory_in_place() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let displaced = root.path().join("displaced");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"selected","version":"1.0.0"}"#,
        )
        .unwrap();
        let source = PublishSource::open(&project).unwrap();

        assert!(std::fs::rename(&project, &displaced).is_err());
        drop(source);
        std::fs::rename(&project, &displaced).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn publish_install_lock_rejects_a_linked_state_directory() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let outside = root.path().join("outside");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"selected","version":"1.0.0"}"#,
        )
        .unwrap();
        let source = PublishSource::open(&project).unwrap();
        let transaction_root =
            select_publish_transaction_root(&project.canonicalize().unwrap(), &source).unwrap();
        std::os::unix::fs::symlink(&outside, project.join(".lpm")).unwrap();

        let result = open_publish_lock_directory(&transaction_root);

        assert!(
            result.is_err() && std::fs::read_dir(&outside).unwrap().next().is_none(),
            "a linked state directory must not receive publish lock files: {result:?}"
        );
    }
}

#[cfg(test)]
mod rewritten_tarball_tests {
    use super::{
        HashMap, PublishTarget, prepare_rewritten_target_tarballs, release_or_spool_base_tarball,
    };
    use std::io::Write as _;

    fn package_tarball(name: &str) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let manifest = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", manifest.as_bytes())
                .unwrap();
            builder.finish().unwrap();
        }
        encoder.flush().unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn rewritten_target_tarballs_keep_no_archive_bytes_resident() {
        let targets = [PublishTarget::Npm, PublishTarget::GitHub];
        let target_names = HashMap::from([
            ("npm".to_string(), "npm-name".to_string()),
            ("github".to_string(), "@owner/github-name".to_string()),
        ]);
        let base = package_tarball("source-name");

        let rewritten =
            prepare_rewritten_target_tarballs(&targets, &target_names, "source-name", &base, false)
                .unwrap();
        let resident_bytes: usize = rewritten
            .values()
            .map(crate::commands::publish_common::RewrittenTarball::resident_archive_bytes)
            .sum();

        assert_eq!(resident_bytes, 0);
    }

    #[test]
    fn renamed_only_targets_release_the_resident_base_archive() {
        let targets = [PublishTarget::Npm, PublishTarget::GitHub];
        let target_names = HashMap::from([
            ("npm".to_string(), "npm-name".to_string()),
            ("github".to_string(), "@owner/github-name".to_string()),
        ]);
        let base = std::sync::Arc::new(package_tarball("source-name"));

        let hashes = std::sync::Arc::new(crate::commands::publish_common::compute_hashes(&base));
        let mut rewritten =
            prepare_rewritten_target_tarballs(&targets, &target_names, "source-name", &base, false)
                .unwrap();
        let released = release_or_spool_base_tarball(
            &targets,
            &target_names,
            "source-name",
            base,
            hashes,
            &mut rewritten,
        )
        .unwrap();

        assert!(released.is_empty());
    }

    #[test]
    fn an_original_name_target_retains_the_resident_base_archive() {
        let targets = [PublishTarget::Lpm];
        let target_names = HashMap::from([("lpm".to_string(), "source-name".to_string())]);
        let base = std::sync::Arc::new(vec![7_u8; 1024]);

        let hashes = std::sync::Arc::new(crate::commands::publish_common::compute_hashes(&base));
        let mut rewritten = HashMap::new();
        let retained = release_or_spool_base_tarball(
            &targets,
            &target_names,
            "source-name",
            base,
            hashes,
            &mut rewritten,
        )
        .unwrap();

        assert_eq!(retained.len(), 1024);
    }

    #[test]
    fn mixed_original_and_renamed_targets_spool_the_base_archive() {
        let targets = [PublishTarget::Lpm, PublishTarget::Npm];
        let target_names = HashMap::from([
            ("lpm".to_string(), "source-name".to_string()),
            ("npm".to_string(), "npm-name".to_string()),
        ]);
        let base = std::sync::Arc::new(package_tarball("source-name"));
        let hashes = std::sync::Arc::new(crate::commands::publish_common::compute_hashes(&base));
        let mut rewritten =
            prepare_rewritten_target_tarballs(&targets, &target_names, "source-name", &base, false)
                .unwrap();

        let released = release_or_spool_base_tarball(
            &targets,
            &target_names,
            "source-name",
            base,
            hashes,
            &mut rewritten,
        )
        .unwrap();

        assert!(released.is_empty());
        assert_eq!(
            rewritten["source-name"].read_data().unwrap(),
            package_tarball("source-name")
        );
    }

    #[test]
    fn file_backed_rewritten_tarball_hashes_match_staged_bytes() {
        let targets = [PublishTarget::Npm];
        let target_names = HashMap::from([("npm".to_string(), "target-name".to_string())]);
        let base = package_tarball("source-name");
        let rewritten =
            prepare_rewritten_target_tarballs(&targets, &target_names, "source-name", &base, false)
                .unwrap();
        let tarball = &rewritten["target-name"];

        let data = tarball.read_data().unwrap();

        assert_eq!(
            crate::commands::publish_common::compute_hashes(&data),
            *tarball.hashes
        );
    }

    #[test]
    fn file_backed_rewritten_tarball_can_be_read_more_than_once() {
        let targets = [PublishTarget::Npm];
        let target_names = HashMap::from([("npm".to_string(), "target-name".to_string())]);
        let base = package_tarball("source-name");
        let rewritten =
            prepare_rewritten_target_tarballs(&targets, &target_names, "source-name", &base, false)
                .unwrap();
        let tarball = &rewritten["target-name"];

        assert_eq!(tarball.read_data().unwrap(), tarball.read_data().unwrap());
    }
}

#[cfg(test)]
mod relayed_error_tests {
    use super::{relayed_with_context, trusted_publisher_exchange_failed};
    use lpm_common::LpmError;

    fn lpm_dev_answer(status: u16) -> lpm_common::RegistryHttpError {
        lpm_common::RegistryHttpError {
            status,
            registry: "https://lpm.dev".into(),
            registry_kind: lpm_common::RegistryKind::Lpm,
            code: None,
            message: "publisher policy denied".into(),
            message_from_registry: true,
            body_kind: lpm_common::RegistryBodyKind::Json,
            request_id: None,
            retry_after_secs: None,
            notice: None,
            subject: None,
            note: None,
        }
    }

    #[test]
    fn a_failed_trusted_publisher_exchange_keeps_a_network_failure_s_code_and_names_the_package() {
        let error = trusted_publisher_exchange_failed(
            LpmError::Network("connection refused".into()),
            "@lpm.dev/acme.widget",
        );

        assert_eq!(error.error_code(), "network");
        assert_eq!(
            error.to_string(),
            "network error: connection refused; Trusted Publisher exchange failed for @lpm.dev/acme.widget"
        );
    }

    #[test]
    fn a_relayed_registry_refusal_keeps_its_status_code_and_names_its_subject() {
        let error = relayed_with_context(
            LpmError::RegistryHttp(Box::new(lpm_dev_answer(403))),
            "previously published skills of @lpm.dev/acme.widget",
            format_args!("could not check previously published skills for @lpm.dev/acme.widget"),
        );

        assert_eq!(error.error_code(), "forbidden");
        assert!(
            error
                .to_string()
                .starts_with("previously published skills of @lpm.dev/acme.widget: "),
            "{error}"
        );
    }
}

#[cfg(test)]
mod kept_publish_token_tests {
    use super::{KeptPublishToken, kept_publish_token, upload_token_after_refresh};
    use crate::oidc::OidcToken;
    use lpm_common::LpmError;
    use lpm_common::Timestamp;
    use lpm_common::timestamp::Duration;

    const PACKAGE: &str = "@lpm.dev/acme.alpha";

    fn now() -> Timestamp {
        Timestamp::from_unix_seconds(1_800_000_000).unwrap()
    }

    fn later(seconds: i64) -> Timestamp {
        now().checked_add(Duration::seconds(seconds)).unwrap()
    }

    fn lasting(seconds: i64) -> OidcToken {
        OidcToken {
            token: format!("lasting-{seconds}"),
            expires_at: Some(later(seconds)),
            publication_status: None,
        }
    }

    fn refresh_failed() -> Result<OidcToken, LpmError> {
        Err(LpmError::Publish(
            "the registry rate-limited an OIDC exchange".into(),
        ))
    }

    fn kept(token: OidcToken, fixed: Option<&'static str>) -> KeptPublishToken {
        kept_publish_token(Some(token), fixed, PACKAGE, now()).unwrap()
    }

    fn fallback_of(kept: KeptPublishToken) -> Option<String> {
        match kept {
            KeptPublishToken::Refresh { fallback } => fallback.map(|token| token.token),
            KeptPublishToken::Take(token) => panic!("took {} instead of refreshing", token.token),
        }
    }

    #[test]
    fn an_upload_with_a_fresh_exchange_at_hand_takes_a_preflight_token_lasting_over_ten_minutes() {
        assert!(matches!(
            kept(lasting(601), None),
            KeptPublishToken::Take(token) if token.token == "lasting-601"
        ));
    }

    #[test]
    fn an_upload_with_a_fresh_exchange_at_hand_refreshes_a_preflight_token_lasting_ten_minutes_or_less()
     {
        assert_eq!(
            fallback_of(kept(lasting(600), None)).as_deref(),
            Some("lasting-600")
        );
        assert_eq!(
            fallback_of(kept(lasting(61), None)).as_deref(),
            Some("lasting-61")
        );
        assert_eq!(
            fallback_of(kept(lasting(60), None)),
            None,
            "a token lasting a minute or less is no fallback"
        );
    }

    #[test]
    fn an_upload_without_a_preflight_token_exchanges_afresh_with_no_fallback() {
        assert_eq!(
            fallback_of(kept_publish_token(None, None, PACKAGE, now()).unwrap()),
            None
        );
    }

    #[test]
    fn an_upload_through_a_fixed_token_takes_its_preflight_token_while_it_lasts_at_all() {
        assert!(matches!(
            kept(lasting(1), Some("LPM_OIDC_TOKEN")),
            KeptPublishToken::Take(token) if token.token == "lasting-1"
        ));
        let error = kept_publish_token(Some(lasting(0)), Some("LPM_OIDC_TOKEN"), PACKAGE, now())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("expired before its upload")
                && error.contains("takes LPM_OIDC_TOKEN once")
                && error.contains(PACKAGE),
            "{error}"
        );
    }

    #[test]
    fn an_upload_whose_fresh_exchange_failed_falls_back_to_a_preflight_token_still_lasting_a_minute()
     {
        let token =
            upload_token_after_refresh(refresh_failed(), Some(lasting(90)), PACKAGE, later(29))
                .unwrap();
        assert_eq!(token.token, "lasting-90");
    }

    #[test]
    fn an_upload_whose_fresh_exchange_outlasted_its_fallback_reports_the_exchange_failure() {
        for at in [later(30), later(31)] {
            let error =
                upload_token_after_refresh(refresh_failed(), Some(lasting(90)), PACKAGE, at)
                    .unwrap_err()
                    .to_string();
            assert!(error.contains("rate-limited an OIDC exchange"), "{error}");
        }
    }

    #[test]
    fn an_upload_takes_a_preflight_token_that_never_expires() {
        let forever = || OidcToken {
            token: "forever".into(),
            expires_at: None,
            publication_status: None,
        };
        for fixed in [None, Some("LPM_OIDC_TOKEN")] {
            assert!(matches!(
                kept(forever(), fixed),
                KeptPublishToken::Take(token) if token.token == "forever"
            ));
        }
        let token =
            upload_token_after_refresh(refresh_failed(), Some(forever()), PACKAGE, later(3600))
                .unwrap();
        assert_eq!(token.token, "forever");
    }

    #[test]
    fn an_upload_whose_fresh_exchange_worked_takes_its_token_over_the_fallback() {
        let token = upload_token_after_refresh(Ok(lasting(900)), Some(lasting(90)), PACKAGE, now())
            .unwrap();
        assert_eq!(token.token, "lasting-900");
    }
}
