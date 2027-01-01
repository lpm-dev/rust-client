//! PubGrub-based dependency resolution for LPM.
//!
//! Adapts the PubGrub algorithm for npm's package ecosystem:
//! - npm semver range syntax (^, ~, ||, *, x, hyphen ranges)
//! - Multiple versions of the same package (iterative split-retry approach)
//! - peerDependencies, optionalDependencies
//! - overrides/resolutions for forcing versions

mod effective_deps;
mod greedy;
mod npm_version;
mod overrides;
mod package;
mod package_extensions;
mod policy;
pub mod profile;
mod provider;
pub mod ranges;
mod resolve;
mod spec_redaction;
pub mod specifier;
mod speculation;
mod walker;

#[cfg(test)]
pub(crate) fn metadata_fetch_detail_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub use greedy::PeerConflictReport;
pub use greedy::WorkspaceResolveOutcome;
pub use greedy::{
    ExperimentalMetadataFetchTimings, ExperimentalVersionSelection,
    ExperimentalVersionSelectionOutcome, SharedMetadataConcurrency,
    dedupe_peer_dependents_across_importers,
    dedupe_peer_dependents_across_importers_with_readonly_tail,
    experimental_fetch_cached_package_info_with_policy,
    experimental_fetch_cached_package_info_with_policy_and_timings,
    experimental_fetch_exact_cached_package_info_with_policy_and_timings,
    experimental_select_version_with_policy, experimental_select_version_with_policy_and_overrides,
    experimental_select_version_with_policy_and_overrides_outcome, resolve_greedy_fused,
    resolve_greedy_fused_attempt_roots, resolve_greedy_fused_with_cache,
    resolve_greedy_fused_with_cache_options, resolve_greedy_fused_with_cache_options_and_policy,
    resolve_greedy_fused_with_cache_options_and_policy_roots,
    resolve_greedy_fused_with_cache_options_policy_and_selected_events,
    resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots,
    resolve_greedy_fused_workspace_with_cache_options_and_policy,
    resolve_greedy_fused_workspace_with_cache_options_policy_and_selected_events,
};
pub use npm_version::NpmVersion;
pub use overrides::{
    NpmRangeMatcher, OverrideEntry, OverrideError, OverrideHit, OverrideSelector, OverrideSet,
    OverrideSource, OverrideTarget, OverrideWarning, normalized_override_selector_key,
    override_selector_target_name, parse_override_selector,
};
pub use package::{CanonicalKey, ResolverPackage};
pub use package_extensions::{PackageExtensionError, PackageExtensionInput, PackageExtensionSet};
pub use policy::{
    DirectPinMap, DirectPinSet, EdgePinMap, EdgePinSet, EdgePinTargetMap, EdgePinTargetedMap,
    PackagePolicyExclusion, PreferredVersionMap, PreferredVersionSet, PublishTimeEvidence,
    ReleaseAgeExclusion, ReleaseTimeStatus, ResolutionMode, ResolverPolicy, TrustEvidence,
    TrustPolicyExclusion, TrustPolicyMode, format_before_cutoff_nanos_rfc3339,
    format_before_cutoff_rfc3339, parse_before_cutoff_nanos, parse_npm_time_nanos,
    parse_npm_time_unix,
};
pub use provider::{
    CachedDistInfo, CachedPackageInfo, ManifestDependency, ManifestDependencyIter,
    ManifestDependencyRef, ManifestPeerDependency, ManifestPeerDependencyIter,
    ManifestPeerDependencyRef, ManifestVersion, PlatformMeta, insert_or_merge_cached_package_info,
    is_platform_compatible, is_platform_compatible_values, is_platform_compatible_with_target,
};
pub use provider::{NotifyMap, SharedCache, StreamingBfsMetrics, WalkerDone};
pub use ranges::NpmRange;
pub use resolve::{
    CompiledPeerRules, PeerStageTiming, PeerWarning, RegistryFetchFailure, ResolveError,
    ResolveResult, ResolvedPackage, RootDependencies, RootResolution, SelectedPackageEvent,
    StageTiming, WorkspaceSpecs, WorkspaceUnionStageTiming, check_unmet_peers,
    check_unmet_peers_with_removed_peers, check_unmet_peers_with_removed_peers_and_root_package,
    resolve_dependencies, resolve_dependencies_routed, resolve_dependencies_routed_with_policy,
    resolve_dependencies_with_overrides, resolve_with_shared_cache,
    resolve_with_shared_cache_options, resolve_with_shared_cache_options_and_policy,
    resolve_with_shared_cache_options_and_policy_roots, validate_allowed_versions_range,
    validate_allowed_versions_selector,
};
pub use spec_redaction::{source_without_url_secrets, spec_without_url_secrets};

/// Evaluates `trust-policy = "no-downgrade"` for one or more published versions
/// against the full registry packument `metadata`, parsing the packument once.
/// Fails closed if a non-excluded version is unparsable, missing from the
/// packument, or lacks a publish timestamp while other versions carry trust
/// evidence.
pub fn check_package_metadata_versions_trust_downgrade<'a>(
    metadata: &lpm_registry::PackageMetadata,
    versions: &'a [String],
    policy: &ResolverPolicy,
) -> Option<(&'a str, String)> {
    if !policy.trust_policy().is_no_downgrade() || versions.is_empty() {
        return None;
    }
    let canonical = CanonicalKey::from_dep_name(&metadata.name);
    if !policy.trust_policy_applies_to_package(&canonical) {
        return None;
    }
    let info = provider::parse_full_metadata_to_cache_info(metadata);
    for version in versions {
        let Ok(parsed_version) = NpmVersion::parse(version) else {
            return Some((
                version.as_str(),
                format!(
                    "{version} is not a valid semver version and cannot be verified under trust-policy no-downgrade"
                ),
            ));
        };
        if policy.trust_policy_version_excluded(&canonical, &parsed_version) {
            continue;
        }
        if !metadata.versions.contains_key(version) {
            return Some((
                version.as_str(),
                format!(
                    "{version} is missing from registry metadata and cannot be verified under trust-policy no-downgrade"
                ),
            ));
        }
        if !info.trust_is_empty() && info.published_at_unix_for(&parsed_version).is_none() {
            return Some((
                version.as_str(),
                format!(
                    "{version} has no publish timestamp in registry metadata while other versions carry trust evidence"
                ),
            ));
        }
        if let Some(reason) = provider::trust_downgrade_violation_unprofiled(
            &canonical,
            &info,
            &parsed_version,
            policy,
        ) {
            return Some((version.as_str(), reason));
        }
    }
    None
}

/// Evaluates `trust-policy = "no-downgrade"` for a specific published `version`
/// against the full registry packument `metadata`.
pub fn check_package_metadata_trust_downgrade(
    metadata: &lpm_registry::PackageMetadata,
    version: &str,
    policy: &ResolverPolicy,
) -> Option<String> {
    let single = [version.to_string()];
    check_package_metadata_versions_trust_downgrade(metadata, &single, policy)
        .map(|(_, reason)| reason)
}
pub use specifier::{Specifier, SpecifierParseError, exotic_subdep_kind, normalize_jsr_dependency};
pub use speculation::SpeculativePackageMetadata;
pub use walker::{
    BfsWalker, DEFAULT_NPM_FANOUT, LevelTiming, MAX_NPM_FANOUT, WalkerError, WalkerSummary,
};

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_parse_metadata_to_cache_info(
    metadata: &lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    provider::parse_metadata_to_cache_info(metadata)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_parse_full_metadata_to_cache_info(
    metadata: &lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    provider::parse_full_metadata_to_cache_info(metadata)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_parse_owned_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    provider::parse_owned_metadata_to_cache_info(metadata)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_parse_owned_full_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    provider::parse_owned_full_metadata_to_cache_info(metadata)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_parse_owned_partial_metadata_to_cache_info(
    metadata: lpm_registry::PackageMetadata,
) -> CachedPackageInfo {
    provider::parse_owned_partial_metadata_to_cache_info(metadata)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn benchmark_merge_cached_package_info(
    existing: &CachedPackageInfo,
    incoming: &CachedPackageInfo,
) -> CachedPackageInfo {
    provider::merge_cached_package_info(existing, incoming)
}
