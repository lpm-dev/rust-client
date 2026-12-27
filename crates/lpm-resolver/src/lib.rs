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
    OverrideSource, OverrideTarget, normalized_override_selector_key,
    override_selector_target_name, parse_override_selector,
};
pub use package::{CanonicalKey, ResolverPackage};
pub use package_extensions::{PackageExtensionError, PackageExtensionInput, PackageExtensionSet};
pub use policy::{
    PackagePolicyExclusion, PreferredVersionMap, PreferredVersionSet, ReleaseAgeExclusion,
    ReleaseTimeStatus, ResolutionMode, ResolverPolicy, TrustEvidence, TrustPolicyExclusion,
    TrustPolicyMode, format_before_cutoff_nanos_rfc3339, format_before_cutoff_rfc3339,
    parse_before_cutoff_nanos, parse_npm_time_nanos, parse_npm_time_unix,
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
