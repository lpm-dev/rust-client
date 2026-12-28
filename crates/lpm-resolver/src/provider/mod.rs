//! PubGrub DependencyProvider implementation for LPM.
//!
//! Bridges PubGrub's resolution algorithm with the LPM/npm registries.
//!
//! Resolver compatibility: peerDeps, optionalDeps, overrides, workspace:*, platform filtering.

mod cache;
mod config;
mod error;
mod fetch;
mod manifest_core;
pub(crate) use fetch::revalidate_metadata;
mod parse;
mod platform;
mod policy;
mod pubgrub_impl;
mod types;

#[cfg(test)]
mod tests;

pub(crate) use error::ProviderError;
pub use manifest_core::{
    CachedDistInfo, CachedPackageInfo, ManifestDependency, ManifestDependencyIter,
    ManifestDependencyRef, ManifestPeerDependency, ManifestPeerDependencyIter,
    ManifestPeerDependencyRef, ManifestVersion, PlatformMeta,
};
pub(crate) use manifest_core::{ManifestCore, ManifestProjection, ProjectionQuery};
#[allow(unused_imports)]
pub(crate) use parse::is_valid_dep_name;
pub(crate) use parse::{
    merge_release_times_into_cache_info, parse_full_metadata_to_cache_info,
    parse_metadata_to_cache_info, parse_owned_full_metadata_to_cache_info,
    parse_owned_metadata_to_cache_info, parse_owned_partial_metadata_to_cache_info,
    parse_partial_metadata_to_cache_info,
};
#[cfg(test)]
pub(crate) use platform::Platform;
pub use platform::{
    is_platform_compatible, is_platform_compatible_values, is_platform_compatible_with_target,
};
pub(crate) use policy::{
    OverrideTargetRejection, release_age_status_for_version,
    release_age_status_for_version_unprofiled, select_override_target,
    select_override_target_for_edge, trust_downgrade_violation,
    trust_downgrade_violation_unprofiled, version_allowed_by_policy,
    version_allowed_by_policy_non_strict_fallback,
};
pub(crate) use pubgrub_impl::unusable_versions_of;
pub(crate) use types::{LpmDependencyProvider, PubGrubSolution, UnusableVersions};
pub use types::{NotifyMap, SharedCache, StreamingBfsMetrics, WalkerDone};
pub(crate) use types::{SkippedDependency, SkippedDependencyReason};

mod prelude {
    #[allow(unused_imports)]
    pub(super) use super::cache::activate_workspace_fallback;
    #[allow(unused_imports)]
    pub(super) use super::error::{ProviderError, classify_registry_error, fetch_error};
    #[allow(unused_imports)]
    pub(super) use super::manifest_core::{CachedDistInfo, CachedPackageInfo, PlatformMeta};
    #[allow(unused_imports)]
    pub(super) use super::parse::{
        is_valid_dep_name, is_valid_version_string, merge_release_times_into_cache_info,
        parse_metadata_to_cache_info, parse_owned_full_metadata_to_cache_info,
        parse_owned_metadata_to_cache_info, parse_owned_partial_metadata_to_cache_info,
    };
    #[cfg(test)]
    pub(super) use super::platform::check_platform_filter;
    #[allow(unused_imports)]
    pub(super) use super::platform::{
        Platform, is_platform_compatible, is_platform_compatible_for,
    };
    #[allow(unused_imports)]
    pub(super) use super::policy::{
        OverrideTargetRejection, release_age_status_for_version,
        release_age_status_for_version_unprofiled, select_override_target,
        select_override_target_for_edge, trust_downgrade_violation,
        trust_downgrade_violation_unprofiled, version_allowed_by_policy,
    };
    #[allow(unused_imports)]
    pub(super) use super::pubgrub_impl::deep_followup_enabled;
    #[allow(unused_imports)]
    pub(super) use super::types::{
        LpmDependencyProvider, NotifyMap, SharedCache, SkippedDependency, SkippedDependencyReason,
        StreamingBfsMetrics, UnusableVersions, WalkerDone,
    };
    #[allow(unused_imports)]
    pub(super) use crate::npm_version::NpmVersion;
    #[allow(unused_imports)]
    pub(super) use crate::overrides::{OverrideHit, OverrideSet, OverrideTarget};
    #[allow(unused_imports)]
    pub(super) use crate::package::{CanonicalKey, ResolverPackage};
    #[allow(unused_imports)]
    pub(super) use crate::policy::{
        ReleaseTimeStatus, ResolverPolicy, TrustEvidence, TrustPolicyMode, parse_npm_time_unix,
    };
    #[allow(unused_imports)]
    pub(super) use crate::ranges::NpmRange;
    #[allow(unused_imports)]
    pub(super) use crate::resolve::RootDependencies;
    #[allow(unused_imports)]
    pub(super) use dashmap::DashMap;
    #[allow(unused_imports)]
    pub(super) use lpm_registry::{RegistryClient, RouteMode, RouteTable, UpstreamRoute};
    #[allow(unused_imports)]
    pub(super) use parking_lot::Mutex;
    #[allow(unused_imports)]
    pub(super) use pubgrub::{
        Dependencies, DependencyConstraints, DependencyProvider, PackageResolutionStatistics,
    };
    #[allow(unused_imports)]
    pub(super) use std::collections::{HashMap, HashSet};
    #[allow(unused_imports)]
    pub(super) use std::sync::Arc;
    #[allow(unused_imports)]
    pub(super) use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    #[allow(unused_imports)]
    pub(super) use std::time::{Duration, Instant};
    #[allow(unused_imports)]
    pub(super) use tokio::runtime::Handle;
    #[allow(unused_imports)]
    pub(super) use tokio::sync::Notify;
    #[allow(unused_imports)]
    pub(super) use version_ranges::Ranges;
}

pub(crate) use cache::activate_workspace_fallback;
pub use cache::insert_or_merge_cached_package_info;
pub(crate) use cache::merge_cached_package_info;
pub(crate) use cache::record_refused_exact_version_in_cache;
pub(crate) use cache::replace_preserving_local_overrides;
