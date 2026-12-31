//! Greedy multi-version resolver.
//!
//! Replaces PubGrub-with-split-retry with a greedy enqueue + first-match
//! version pick that doubles as the fetch dispatcher.
//!
//! ## Scope
//!
//! - **Multi-version-per-canonical via exact selected-identity reuse.** Each
//!   edge chooses its natural or overridden target before deduplication. Two
//!   edges selecting `lodash@4.17.21` reuse one node; an edge selecting
//!   `lodash@3.10.1` allocates another. Both versions live independently in
//!   the resolved tree, keyed by `(canonical, version)`, and selection does
//!   not depend on which compatible range happened to arrive first.
//! - **Required + optional deps.** Peer deps are recorded but not
//!   eagerly installed; the existing post-resolve [`crate::check_unmet_peers`]
//!   pass continues to surface peer warnings.
//! - **Overrides** are applied at version-pick time inside
//!   [`process_edge`]. Mirrors [`crate::provider::LpmDependencyProvider::choose_version`]'s
//!   pubgrub-arm semantics: compute the natural version, look up
//!   `OverrideSet::find_match` against (canonical, natural, parent_ctx),
//!   select from the [`OverrideTarget`] without constraining it to the
//!   consumer range, and record an [`OverrideHit`] when the selected version
//!   changes. An unavailable or policy-blocked target falls through to the
//!   natural version.
//!   `OverrideSet::split_targets` informs reuse-vs-allocate so two parents
//!   forcing distinct versions split into independent nodes.
//! - **npm-aliases** are passed through from the cache (the `aliases` map
//!   on each `CachedPackageInfo` is already populated by
//!   [`crate::provider::parse_metadata_to_cache_info`]) and surfaced in the
//!   resolved tree.
//!
//! ## Dispatch model
//!
//! The loop is single-threaded; parallelism comes from the I/O fan-out
//! (the BfsWalker's 50-permit batch fetch + the existing 24-permit download
//! pool). Each iteration:
//!
//! 1. Pop an [`Edge`] off `task_queue`.
//! 2. Resolve its canonical's manifest via [`ensure_manifest`] — fast path
//!    is the [`crate::provider::SharedCache`] hit (the walker has been
//!    prefetching concurrently); slow path waits on the per-canonical
//!    [`tokio::sync::Notify`] up to `fetch_wait_timeout`, then falls
//!    through to a direct registry fetch.
//! 3. Pick a version with [`find_best_version`] (reverse-iterate sorted
//!    versions; first satisfying match wins).
//! 4. Either reuse an existing node for the exact selected package identity,
//!    or allocate a new one and enqueue its deps as fresh edges.
//! 5. Repeat until `task_queue` is empty.
//!
//! No backtracking. No split-retry. The cost model is O(edges × log
//! versions) — measured at ~600-1000 `find_best_version` calls per cold
//! install on `bench/fixture-large`, each ~µs.

mod dedupe_peers;
mod deps;
mod edge;
mod entry;
mod fused;
mod manifest;
mod metrics;
mod peer;
mod peer_scope;
mod policy;
mod state;
#[cfg(test)]
mod tests;
mod tree_policy;
mod types;
mod version;
mod workspace;

use std::sync::Arc;

use lpm_registry::{RegistryClient, RouteTable};

use crate::npm_version::NpmVersion;
use crate::overrides::{OverrideHit, OverrideSet};
use crate::package::CanonicalKey;
use crate::policy::ResolverPolicy;
use crate::provider::CachedPackageInfo;
use crate::ranges::NpmRange;
use crate::resolve::ResolveError;

pub use dedupe_peers::{
    dedupe_peer_dependents_across_importers,
    dedupe_peer_dependents_across_importers_with_readonly_tail,
};
pub use entry::resolve_greedy_with_root_dependencies_options_and_policy;
pub use fused::{
    SharedMetadataConcurrency, resolve_greedy_fused, resolve_greedy_fused_attempt_roots,
    resolve_greedy_fused_with_cache, resolve_greedy_fused_with_cache_options,
    resolve_greedy_fused_with_cache_options_and_policy,
    resolve_greedy_fused_with_cache_options_and_policy_roots,
    resolve_greedy_fused_with_cache_options_policy_and_selected_events,
    resolve_greedy_fused_with_cache_options_policy_and_selected_events_roots,
};
pub use types::PeerConflictReport;
pub(crate) use version::missing_enforced_locked_version;
pub use workspace::{
    WorkspaceResolveOutcome, resolve_greedy_fused_workspace_with_cache_options_and_policy,
    resolve_greedy_fused_workspace_with_cache_options_policy_and_selected_events,
};

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExperimentalVersionSelection {
    Picked(NpmVersion),
    NoSatisfying,
    BlockedByReleaseAge {
        version: NpmVersion,
        remaining_secs: u64,
        minimum_secs: u64,
    },
    BlockedByBeforeCutoff {
        version: NpmVersion,
        published_unix: Option<i64>,
    },
    BlockedByTrustPolicy {
        version: NpmVersion,
        reason: String,
    },
    BlockedByFirewall(Box<crate::RegistryFetchFailure>),
}

const _: () = assert!(std::mem::size_of::<ExperimentalVersionSelection>() <= 64);

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentalVersionSelectionOutcome {
    pub selection: ExperimentalVersionSelection,
    pub override_hit: Option<OverrideHit>,
    pub override_selected: bool,
}

#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct ExperimentalMetadataFetchTimings {
    pub package: String,
    pub route: &'static str,
    pub total_ms: u128,
    pub raw_fetch_ms: u128,
    pub cache_read_ms: u128,
    pub validator_read_ms: u128,
    pub http_ms: u128,
    pub body_read_ms: u128,
    pub json_decode_ms: u128,
    pub cache_after_304_ms: u128,
    pub cache_write_dispatch_ms: u128,
    pub cache_info_parse_ms: u128,
    pub policy_release_time_ms: u128,
    pub policy_release_time_fetch_ms: u128,
    pub policy_release_time_fetch: Option<lpm_registry::PackageMetadataFetchTimings>,
    pub policy_release_time_version_count: u64,
    pub policy_full_metadata_ms: u128,
    pub body_bytes: u64,
    pub version_count: u64,
    pub cache_hit: bool,
    pub not_modified: bool,
    pub projection_hit: bool,
}

impl From<version::VersionPick> for ExperimentalVersionSelection {
    fn from(value: version::VersionPick) -> Self {
        match value {
            version::VersionPick::Picked(version) => Self::Picked(version),
            version::VersionPick::NoSatisfying => Self::NoSatisfying,
            version::VersionPick::BlockedByReleaseAge {
                version,
                remaining_secs,
                minimum_secs,
            } => Self::BlockedByReleaseAge {
                version,
                remaining_secs,
                minimum_secs,
            },
            version::VersionPick::BlockedByBeforeCutoff {
                version,
                published_unix,
            } => Self::BlockedByBeforeCutoff {
                version,
                published_unix,
            },
            version::VersionPick::BlockedByTrustPolicy { version, reason } => {
                Self::BlockedByTrustPolicy { version, reason }
            }
            version::VersionPick::BlockedByFirewall(failure) => Self::BlockedByFirewall(failure),
            version::VersionPick::MissingLockedVersion { .. } => Self::NoSatisfying,
        }
    }
}

#[doc(hidden)]
pub fn experimental_select_version_with_policy(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
) -> ExperimentalVersionSelection {
    version::find_best_version_with_policy(canonical, info, range, policy).into()
}

#[doc(hidden)]
pub fn experimental_select_version_with_policy_and_overrides(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    overrides: &OverrideSet,
    parent_canonical: Option<&str>,
) -> (ExperimentalVersionSelection, Option<OverrideHit>) {
    let outcome = experimental_select_version_with_policy_and_overrides_outcome(
        canonical,
        info,
        range,
        policy,
        overrides,
        parent_canonical,
    );
    (outcome.selection, outcome.override_hit)
}

#[doc(hidden)]
pub fn experimental_select_version_with_policy_and_overrides_outcome(
    canonical: &CanonicalKey,
    info: &CachedPackageInfo,
    range: &NpmRange,
    policy: &ResolverPolicy,
    overrides: &OverrideSet,
    parent_canonical: Option<&str>,
) -> ExperimentalVersionSelectionOutcome {
    let natural_pick = version::find_best_version_with_policy_for_edge(
        canonical,
        info,
        range,
        policy,
        parent_canonical.is_none(),
    );
    if overrides.is_empty() {
        return ExperimentalVersionSelectionOutcome {
            selection: natural_pick.into(),
            override_hit: None,
            override_selected: false,
        };
    }

    let natural = match &natural_pick {
        version::VersionPick::Picked(version) => Some(version),
        _ => None,
    };
    let canonical_name = canonical.to_string();
    let Some(entry) = overrides.find_match_optional(&canonical_name, natural, parent_canonical)
    else {
        return ExperimentalVersionSelectionOutcome {
            selection: natural_pick.into(),
            override_hit: None,
            override_selected: false,
        };
    };
    let Some(forced) = policy::apply_override_target_greedy(canonical, info, &entry.target, policy)
    else {
        return ExperimentalVersionSelectionOutcome {
            selection: natural_pick.into(),
            override_hit: None,
            override_selected: false,
        };
    };
    let hit =
        OverrideHit::changed_selection(entry, canonical_name, natural, &forced, parent_canonical);
    ExperimentalVersionSelectionOutcome {
        selection: ExperimentalVersionSelection::Picked(forced),
        override_hit: hit,
        override_selected: true,
    }
}

#[doc(hidden)]
pub fn experimental_fetch_cached_package_info_with_policy<'fut>(
    client: &'fut RegistryClient,
    route_table: &'fut RouteTable,
    canonical: &'fut CanonicalKey,
    policy: &'fut ResolverPolicy,
) -> lpm_common::BoxFuture<'fut, Result<Arc<CachedPackageInfo>, ResolveError>> {
    Box::pin(async move {
        // Callers resolve dist-tags themselves and can't see a kept document.
        let policy = policy.clone().without_cached_metadata_reuse();
        manifest::fetch_metadata_for_resolver(client, route_table, canonical, &policy, false)
            .await
            .map(|fetched| fetched.info)
    })
}

#[doc(hidden)]
pub fn experimental_fetch_cached_package_info_with_policy_and_timings<'fut>(
    client: &'fut RegistryClient,
    route_table: &'fut RouteTable,
    canonical: &'fut CanonicalKey,
    policy: &'fut ResolverPolicy,
) -> lpm_common::BoxFuture<
    'fut,
    Result<(Arc<CachedPackageInfo>, ExperimentalMetadataFetchTimings), ResolveError>,
> {
    Box::pin(async move {
        // Callers resolve dist-tags themselves and can't see a kept document.
        let policy = policy.clone().without_cached_metadata_reuse();
        manifest::fetch_metadata_for_resolver_with_timings(
            client,
            route_table,
            canonical,
            &policy,
            false,
        )
        .await
        .map(|(fetched, timings)| (fetched.info, timings))
    })
}

#[doc(hidden)]
pub fn experimental_fetch_exact_cached_package_info_with_policy_and_timings<'fut>(
    client: &'fut RegistryClient,
    route_table: &'fut RouteTable,
    canonical: &'fut CanonicalKey,
    version: &'fut str,
    policy: &'fut ResolverPolicy,
) -> lpm_common::BoxFuture<
    'fut,
    Result<(Arc<CachedPackageInfo>, ExperimentalMetadataFetchTimings), ResolveError>,
> {
    Box::pin(async move {
        manifest::fetch_exact_metadata_for_resolver_with_timings(
            client,
            route_table,
            canonical,
            version,
            policy,
            false,
        )
        .await
        .map(|(fetched, timings)| (fetched.info, timings))
    })
}

mod prelude {
    pub(super) use crate::npm_version::NpmVersion;
    pub(super) use crate::overrides::{OverrideHit, OverrideSet, OverrideTarget};
    pub(super) use crate::package::{CanonicalKey, ResolverPackage};
    pub(super) use crate::policy::{ReleaseTimeStatus, ResolverPolicy};
    pub(super) use crate::provider::{
        CachedPackageInfo, ManifestProjection, NotifyMap, SharedCache, StreamingBfsMetrics,
        WalkerDone, activate_workspace_fallback, insert_or_merge_cached_package_info,
        merge_release_times_into_cache_info, parse_metadata_to_cache_info,
        parse_owned_full_metadata_to_cache_info, parse_owned_metadata_to_cache_info,
        parse_owned_partial_metadata_to_cache_info, parse_partial_metadata_to_cache_info,
        release_age_status_for_version, release_age_status_for_version_unprofiled,
        select_override_target, select_override_target_for_edge, trust_downgrade_violation,
        trust_downgrade_violation_unprofiled, version_allowed_by_policy,
    };
    pub(super) use crate::ranges::NpmRange;
    pub(super) use crate::resolve::{
        ResolveError, ResolveResult, ResolvedPackage, RootResolution, StageTiming,
    };
    pub(super) use crate::speculation::SpeculativePackageMetadata;
    pub(super) use ahash::{AHashMap, AHashSet};
    pub(super) use lpm_common::{ResolutionErrorContext, ResolutionFailureKind};
    #[cfg(test)]
    pub(super) use lpm_registry::RouteMode;
    pub(super) use lpm_registry::{RegistryClient, RouteTable, UpstreamRoute};
    pub(super) use sha2::{Digest, Sha256};
    pub(super) use std::collections::{HashMap, HashSet, VecDeque};
    pub(super) use std::sync::Arc;
    pub(super) use std::sync::atomic::Ordering;
    pub(super) use std::time::{Duration, Instant};
    pub(super) use tokio::sync::Notify;
}
