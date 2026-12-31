//! Registry HTTP client.
//!
//! Handles communication with the LPM registry at `lpm.dev`.
//! Publish, token, and OIDC operations are implemented in publish.rs, npmrc.rs, oidc.rs.
//! Uses ETag conditional requests and MessagePack binary cache.

#[cfg(test)]
use crate::npmrc::TaggedPath;
use crate::npmrc::{OriginKey, OriginTlsOverrides, TaggedRoot, TlsOverrides};
#[cfg(any(test, feature = "experimental-http3"))]
use crate::tls_identity::load_identity;
use crate::tls_identity::{
    EnvThenTtyPassphrase, LoadedIdentity, PassphraseProvider,
    load_identity_with_material_and_reservation,
};
use crate::types::*;
use lpm_auth::{RefreshPolicy, SessionManager};
use lpm_common::{DEFAULT_REGISTRY_URL, LpmError, LpmRoot, NPM_REGISTRY_URL, PackageName};
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

mod api;
mod auth;
mod body;
pub use self::body::json_error_without_values;
mod cache;
mod ci_read;
mod config;
mod error_body;
pub use self::error_body::{registry_error_message, registry_text_without_secrets};
mod firewall;
mod history_cache;
mod http;
mod install_accounting;
mod manifest;
mod mcp;
mod metadata;
mod metadata_response;
mod projection;
mod public_npm;
mod release_time_stream;
mod second_factor;
mod server_text;
pub use self::server_text::{
    KnownSecrets, SERVER_TEXT_SCANNED_BYTES, SERVER_TEXT_SHOWN_CHARS, scanned_text, server_text,
};
mod state;
mod tarball;
#[cfg(test)]
mod tests;
mod transport;
mod url_gate;
mod version_release_time;

pub use self::auth::AuthPosture;
pub use self::body::parse_capped_api_json;
pub use self::cache::{
    CachedPlatformMetadata, CachedPlatformVersion, CachedVersionManifestSummary,
    ensure_private_metadata_cache_dir, open_regular_cache_file, set_metadata_cache_validation_time,
    valid_metadata_cache_content_id,
};
pub use self::ci_read::{CiReadExchange, CiReadPurpose, CiReadToken, CiRefusedReads};
pub use self::firewall::{
    NpmFirewallAction, NpmFirewallBatchPackage, NpmFirewallBatchResponse,
    NpmFirewallCacheDirective, NpmFirewallClientTiming, NpmFirewallDecision,
    NpmFirewallDecisionAuthority, NpmFirewallDecisionDisplay, NpmFirewallDecisionPolicy,
    NpmFirewallDiagnostics, NpmFirewallFlaggedPackageIndexDiagnostics, NpmFirewallLookupDuration,
    NpmFirewallMatchSources, NpmFirewallPolicyAction, NpmFirewallPolicyProfile, NpmFirewallSummary,
};
pub use self::install_accounting::{
    InstallCheckError, MANAGED_INSTALL_ACCOUNTING_HEADER, MANAGED_INSTALL_ACCOUNTING_VERSION,
    MAX_MANAGED_POOL_INSTALL_EDGES, MAX_MANAGED_POOL_INSTALL_LPM_NODES,
    MAX_MANAGED_POOL_INSTALL_NODES, ManagedInstallAccounting, ManagedInstallGraph,
    ManagedInstallNode, ManagedInstallRoot, PoolInstallReport,
};
pub use self::manifest::ManifestVersionMetadata;
pub use self::mcp::{HostedMcpAnswer, HostedMcpRequest, MAX_HOSTED_MCP_RESPONSE_BYTES};
pub use self::metadata::{
    BatchMetadataEntryStream, LocalProjectionProbeRequest, ReleaseTimeSuffixHint,
};
pub use self::projection::{
    MetadataProjection, NoProjection, OUTDATED_VERSIONS_PROJECTION_FORMAT, ProjectionBodyReader,
    ProjectionSlot, ResolutionMetadata, StaleResolverView,
};
pub use self::public_npm::PublicNpmAccess;
pub use self::second_factor::SecondFactorProof;
pub use self::state::{
    AdaptiveDownloadedTarball, BufferedTarball, CompressedTarballSpoolReservation,
    DEFAULT_PREFER_OFFLINE_MAX_STALENESS, DownloadedTarball, FanOutStats,
    FullPackageMetadataOutcome, HttpClients, MetadataFreshness, PackageMetadataFetchError,
    PackageMetadataFetchTimings, RegistryClient, TimedDirectResolution, TimedPackageMetadata,
    TimedPreferredMetadata, TimedPreferredResolution, TimedReleaseTimeMetadata,
};
pub use self::tarball::{
    MAX_COMPRESSED_TARBALL_SIZE, MAX_COMPRESSED_TARBALL_SPOOL_BYTES, MAX_IN_MEMORY_TARBALL_BYTES,
    TARBALL_BODY_ATTEMPTS, TarballBodyError, TarballBodyRetry,
    effective_max_in_memory_tarball_bytes, reserve_compressed_tarball_spool,
};
pub use self::transport::{HealthProbe, RefusedAnswer, SentCredentials};
pub use self::url_gate::{
    GateDecision, evaluate_cached_url, evaluate_cached_url_for_package, is_http_url, is_https_url,
    is_localhost_url,
};

use self::auth::{
    RequestDestination, apply_npmrc_auth, apply_npmrc_auth_to_destination,
    apply_npmrc_auth_to_request, bearer_principal_fingerprint, cert_pem_fingerprint,
    principal_fingerprint,
};
use self::body::{
    MAX_METADATA_BYTES, MAX_VERSION_METADATA_BYTES, elapsed_millis,
    parse_capped_api_json_with_timing, parse_capped_metadata, parse_capped_metadata_with_timing,
    read_capped_error_text,
};
use self::cache::{CachedResolution, MetadataCacheDirective};
use self::http::{CONNECT_TIMEOUT, READ_TIMEOUT, build_per_origin_http_client};
#[cfg(test)]
use self::http::{HttpClientSet, request_lane_count};
use self::metadata_response::{MetadataReplay, MetadataResponse, MetadataRoute};
use self::projection::{ProjectionFacts, ProjectionSource};
#[cfg(test)]
use self::state::CacheContent;
use self::state::{
    CacheValidator, CachedClient, DefaultClient, MetadataCacheEntry, MetadataCacheMutation,
    MetadataCommandCachePolicy, MetadataMemoryEntry, TlsMaterialBudget,
};
use self::state::{LazyIdentityCert, LazyIdentityMaterial, MAX_NPMRC_TLS_CLIENT_SETS};
use self::transport::PublishSafeResponse;
use self::url_gate::validate_pem_root;

#[cfg(test)]
use self::body::MAX_API_RESPONSE_BYTES;
#[cfg(test)]
use self::cache::{METADATA_CACHE_FILE_CAP, METADATA_CACHE_MAGIC, METADATA_CACHE_TTL};
#[cfg(test)]
use self::tarball::{flush_tarball_file, write_tarball_chunk};
#[cfg(test)]
use self::transport::{MAX_RETRIES, RETRY_MAX_DELAY, backoff_delay};
