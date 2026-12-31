//! HTTP client for the LPM package registry.
//!
//! Handles all communication between the Rust client and the LPM registry
//! at `lpm.dev`, as well as the upstream npm registry for non-LPM packages.

pub mod client;
pub mod npmrc;
pub mod route;
pub mod timing;
pub mod tls_identity;
pub mod types;

pub use client::{
    AdaptiveDownloadedTarball, BatchMetadataEntryStream, BufferedTarball, CachedPlatformMetadata,
    CachedPlatformVersion, CachedVersionManifestSummary, CiReadExchange, CiReadPurpose,
    CiReadToken, CiRefusedReads, CompressedTarballSpoolReservation,
    DEFAULT_PREFER_OFFLINE_MAX_STALENESS, DownloadedTarball, FanOutStats,
    FullPackageMetadataOutcome, GateDecision, HealthProbe, HostedMcpAnswer, HostedMcpRequest,
    InstallCheckError, KnownSecrets, LocalProjectionProbeRequest,
    MANAGED_INSTALL_ACCOUNTING_HEADER, MANAGED_INSTALL_ACCOUNTING_VERSION,
    MAX_COMPRESSED_TARBALL_SIZE, MAX_COMPRESSED_TARBALL_SPOOL_BYTES, MAX_HOSTED_MCP_RESPONSE_BYTES,
    MAX_IN_MEMORY_TARBALL_BYTES, MAX_MANAGED_POOL_INSTALL_EDGES,
    MAX_MANAGED_POOL_INSTALL_LPM_NODES, MAX_MANAGED_POOL_INSTALL_NODES, ManagedInstallAccounting,
    ManagedInstallGraph, ManagedInstallNode, ManagedInstallRoot, MetadataFreshness,
    MetadataProjection, NoProjection, OUTDATED_VERSIONS_PROJECTION_FORMAT,
    PackageMetadataFetchTimings, PoolInstallReport, ProjectionBodyReader, ProjectionSlot,
    PublicNpmAccess, RefusedAnswer, RegistryClient, ReleaseTimeSuffixHint, ResolutionMetadata,
    SERVER_TEXT_SCANNED_BYTES, SERVER_TEXT_SHOWN_CHARS, SecondFactorProof, SentCredentials,
    StaleResolverView, TARBALL_BODY_ATTEMPTS, TarballBodyError, TarballBodyRetry,
    TimedDirectResolution, TimedPackageMetadata, TimedPreferredMetadata, TimedPreferredResolution,
    TimedReleaseTimeMetadata, effective_max_in_memory_tarball_bytes,
    ensure_private_metadata_cache_dir, evaluate_cached_url, evaluate_cached_url_for_package,
    is_https_url, is_localhost_url, json_error_without_values, open_regular_cache_file,
    parse_capped_api_json, registry_error_message, registry_text_without_secrets,
    reserve_compressed_tarball_spool, scanned_text, server_text,
    set_metadata_cache_validation_time, valid_metadata_cache_content_id,
};
pub use npmrc::{
    NpmrcConfig, OriginKey, OriginTlsOverrides, RegistryAuth, RegistryKind, RegistryTarget,
    TaggedBool, TaggedPath, TaggedRoot, TlsOverrides,
};
pub use route::{NpmrcLoadErrors, RouteMode, RouteTable, UpstreamRoute, WorkspaceResolutionKey};
pub use tls_identity::{
    EnvThenTtyPassphrase, KEY_PASSPHRASE_ENV, LoadedIdentity, PassphraseCache, PassphraseProvider,
    load_identity,
};
pub use types::*;

/// Resolve the authoritative registry URL for `name` under `route_table` and `client`.
pub fn registry_source_url_for(
    name: &str,
    route_table: &RouteTable,
    client: &RegistryClient,
) -> String {
    match route_table.route_for_package(name) {
        UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => client.base_url().to_string(),
        UpstreamRoute::LpmWorker | UpstreamRoute::NpmDirect => {
            client.npm_registry_url().to_string()
        }
        UpstreamRoute::Custom { target, .. } => target.base_url.as_ref().to_string(),
    }
}
