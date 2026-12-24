mod lifecycle;
mod npm_artifact;
mod orchestrator;
mod output;
mod prepare;
mod provenance;
mod quality_gate;
pub(crate) mod secret_scan;
mod skills;
mod source_config;
mod swift;
mod target;
mod types;
mod upload_lpm;
mod version_data;
mod wait;

pub(crate) use lifecycle::{PublishLifecycle, PublishReadCache, manifest_before_scripts};
pub(crate) use npm_artifact::prepare_npm_target_artifact;
pub use orchestrator::run;
pub(crate) use orchestrator::{
    PreparedPublish, PublishExecutionReport, PublishIntent, PublishTargetPreflight,
    ReleasePreflightPermits, ReleasePublishClients, TARGETS_FAILED, execute_prepared_for_release,
    finish_release_publish_preparation, plan_publish_intent_from_source,
    prepare_intent_with_workspace_lock_held, validate_intent_with_workspace_lock_held,
    with_publish_install_lock_for_project,
};
pub(crate) use output::format_failure_help;
pub(crate) use prepare::{
    PublishManifest, PublishSource, bundled_lpm_json, configured_publish_targets, lpm_json_refusal,
    prepare_publish_project, read_optional_lpm_config_from_source_root,
    read_publish_manifest_from_source, select_publish_projection, shipped_lpm_json,
    validate_publish_tarball_size, validate_publish_version,
};
pub(crate) use provenance::{
    ProvenanceRequest, materialize_provenance_request,
    resolve_provenance_request_from_project_source,
};
pub(crate) use quality_gate::{quality_json, run_publish_quality_gate};
pub(crate) use secret_scan::run_publish_secret_scan;
pub(crate) use source_config::check_source_config;
#[allow(unused_imports)]
pub use target::resolve_targets;
pub(crate) use target::{check_publish_registry_flag, check_target_flag_conflicts};
#[allow(unused_imports)]
pub(crate) use types::{
    NpmTargetArtifactInput, ProvenanceContext, PublishProject, PublishQualityGateInput,
    PublishResult, PublishTarget, ReportedFailure, ResolvedProvenance,
};
pub(crate) use version_data::build_publish_version_data;

#[cfg(test)]
mod tests;
