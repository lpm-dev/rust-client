//! High-level resolution entry point.
//!
//! Iterative split-retry approach:
//! 1. Try flat resolution (one version per package) — works for ~90% of real trees
//! 2. On conflict, identify packages needing multiple versions and retry with splits
//! 3. Keep adding new split candidates until resolution succeeds or no new candidates remain

mod dispatch;
mod error;
mod format;
mod peers;
mod types;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use dispatch::{
    resolve_dependencies, resolve_dependencies_routed, resolve_dependencies_routed_with_policy,
    resolve_dependencies_with_overrides, resolve_with_shared_cache,
    resolve_with_shared_cache_options, resolve_with_shared_cache_options_and_policy,
    resolve_with_shared_cache_options_and_policy_roots,
};
#[allow(unused_imports)]
pub(crate) use error::dependency_edge_name;
pub use error::{RegistryFetchFailure, ResolveError};
pub(crate) use format::mark_optional_reachability;
#[allow(unused_imports)]
pub use peers::{
    CompiledPeerRules, PeerWarning, check_unmet_peers, check_unmet_peers_with_removed_peers,
    check_unmet_peers_with_removed_peers_and_root_package,
    validate_allowed_versions_range, validate_allowed_versions_selector,
};
pub(crate) use types::UnionDeclarations;
#[allow(unused_imports)]
pub use types::{
    PeerStageTiming, ResolveResult, ResolvedPackage, RootDependencies, RootResolution,
    SelectedPackageEvent, StageTiming, WorkspaceSpecs, WorkspaceUnionStageTiming,
};

mod prelude {
    #[allow(unused_imports)]
    pub(super) use super::dispatch::{
        resolve_dependencies, resolve_dependencies_routed, resolve_dependencies_with_overrides,
        resolve_with_shared_cache, resolve_with_shared_cache_options,
        resolve_with_shared_cache_options_and_policy,
        resolve_with_shared_cache_options_and_policy_roots,
    };
    #[allow(unused_imports)]
    pub(super) use super::error::{
        ResolveError, extract_conflicting_packages, extract_conflicts_fallback,
        extract_conflicts_primary, map_pubgrub_error, no_solution_error,
    };
    #[cfg(test)]
    pub(super) use super::format::dedupe_peer_superset_packages;
    #[allow(unused_imports)]
    pub(super) use super::format::{
        FormattedSolution, format_solution, mark_optional_reachability,
    };
    #[allow(unused_imports)]
    pub(super) use super::peers::{
        AllowedVersionsSelector, CompiledPeerRules, GlobPattern, ParentSelector, PeerWarning,
        check_unmet_peers, compute_resolved_peers, resolve_peer_binding_version,
        select_peer_candidate, validate_allowed_versions_range, validate_allowed_versions_selector,
    };
    #[allow(unused_imports)]
    pub(super) use super::types::{
        PubGrubResult, ResolveResult, ResolvedPackage, RootDependencies, RootResolution,
        SelectedPackageEvent, StageTiming,
    };
    #[allow(unused_imports)]
    pub(super) use crate::npm_version::NpmVersion;
    #[allow(unused_imports)]
    pub(super) use crate::overrides::{OverrideHit, OverrideSet};
    #[allow(unused_imports)]
    pub(super) use crate::package::{CanonicalKey, ResolverPackage};
    #[allow(unused_imports)]
    pub(super) use crate::policy::ResolverPolicy;
    #[allow(unused_imports)]
    pub(super) use crate::provider::{
        CachedPackageInfo, LpmDependencyProvider, NotifyMap, PlatformMeta, PubGrubSolution,
        SharedCache, SkippedDependency, StreamingBfsMetrics, UnusableVersions,
        unusable_versions_of,
    };
    #[allow(unused_imports)]
    pub(super) use crate::ranges::NpmRange;
    #[allow(unused_imports)]
    pub(super) use lpm_registry::{RegistryClient, RouteMode, RouteTable};
    #[allow(unused_imports)]
    pub(super) use pubgrub::{DefaultStringReporter, Reporter};
    #[allow(unused_imports)]
    pub(super) use std::collections::{HashMap, HashSet, VecDeque};
    #[allow(unused_imports)]
    pub(super) use std::sync::Arc;
    #[allow(unused_imports)]
    pub(super) use std::time::Duration;
    #[allow(unused_imports)]
    pub(super) use tokio::runtime::Handle;
}
