#[cfg(not(test))]
pub use lpm_sigstore::provenance_fetch::*;

#[cfg(test)]
pub use lpm_sigstore::provenance_fetch::{
    AvailabilityMode, DriftIgnorePolicy, EnforceMode, EnforceModeSource, ProvenanceArtifactKey,
    ProvenanceFetch, ProvenanceFetchRequest, ProvenanceTimings, SkipPolicy, VerificationScope,
    VerifyPolicy, fetch_unverified_snapshot, map_fetch_result_to_status,
    provenance_batch_call_count, relabel_skip_status_for_enforce_mode,
    reset_provenance_batch_call_count,
};

#[cfg(test)]
pub fn read_cached_provenance_snapshot(
    cache_root: &std::path::Path,
    registry_url: &str,
    name: &str,
    version: &str,
    integrity: Option<&str>,
) -> Result<Option<lpm_common::ProvenanceSnapshot>, lpm_common::LpmError> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::provenance_fetch::read_cached_provenance_snapshot(
        cache_root,
        registry_url,
        name,
        version,
        integrity,
    )
}

#[cfg(test)]
pub async fn fetch_provenance_snapshot(
    http: &lpm_sigstore::provenance_bundle::ProvenanceHttpClient,
    cache_root: &std::path::Path,
    request: ProvenanceFetchRequest<'_>,
    timings: Option<&ProvenanceTimings>,
) -> Result<Option<lpm_common::ProvenanceSnapshot>, lpm_common::LpmError> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::provenance_fetch::fetch_provenance_snapshot(http, cache_root, request, timings)
        .await
}

#[cfg(test)]
pub async fn fetch_provenance_evidence(
    http: &lpm_sigstore::provenance_bundle::ProvenanceHttpClient,
    cache_root: &std::path::Path,
    request: ProvenanceFetchRequest<'_>,
    timings: Option<&ProvenanceTimings>,
) -> Result<ProvenanceFetch, lpm_common::LpmError> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::provenance_fetch::fetch_provenance_evidence(http, cache_root, request, timings)
        .await
}

#[cfg(test)]
pub async fn fetch_provenance_for_artifacts(
    registry: &lpm_registry::RegistryClient,
    routes: &lpm_registry::RouteTable,
    pkgs: &[ProvenanceArtifactKey],
    verify_policy: &VerifyPolicy,
) -> std::collections::HashMap<ProvenanceArtifactKey, lpm_common::ProvenanceStatus> {
    lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
    lpm_sigstore::provenance_fetch::fetch_provenance_for_artifacts(
        registry,
        routes,
        pkgs,
        verify_policy,
    )
    .await
}

/// Resolve the operator-persistent posture for commands that do not surface
/// their own `--unverified-provenance{,-all}` flags, reading
/// `[sigstore] verify` from `~/.lpm/config.toml`.
pub fn resolve_verify_policy_no_cli() -> VerifyPolicy {
    let cfg = lpm_cli_config::GlobalConfig::load();
    VerifyPolicy::resolve_no_cli_with(|| cfg.get_sigstore_verify())
}
