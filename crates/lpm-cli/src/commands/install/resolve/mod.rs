pub(super) mod experimental;
mod fetch_schedule;
mod graph;
mod incremental;
pub(super) mod metadata;
pub(super) mod metrics;
pub(super) mod online;
pub(super) mod parity;
mod peer;
#[cfg(test)]
mod tests;

pub(super) use fetch_schedule::{
    LARGE_FETCH_SCHEDULE_BYTES, SECONDARY_STREAMING_CANDIDATE_MIN_BYTES, fetch_schedule_order,
    is_streaming_candidate, prioritize_fetch_schedule, promote_fetch_candidate,
    reserve_v2_streaming_candidates, streaming_candidate_order,
};
pub(super) use metadata::{
    MetadataCaches, MetadataRequestContext, MetadataStats, metadata_for_package,
};
pub(super) use metrics::{ExperimentalResolverStageTimings, ExperimentalResolverStats};
pub(super) use online::{
    OnlineResolutionPhaseInput, OnlineResolutionPhaseResult, run_online_resolution_phase,
};
pub(super) use parity::{
    ExperimentalResolverParity, ExperimentalResolverParityMode,
    compare_package_parity_with_baseline,
};

pub(super) type PackageIdentity = (String, String);

#[derive(Debug, Clone)]
pub(super) struct ResolveRequest {
    pub(super) local_name: String,
    pub(super) target_name: String,
    pub(super) range: String,
    pub(super) parent: Option<PackageIdentity>,
    pub(super) root_ancestor: String,
    pub(super) depth: u16,
    pub(super) optional: bool,
    pub(super) root: bool,
    pub(super) direct: bool,
}
