use crate::commands::config::GlobalConfig;
use lpm_common::LpmError;

pub(crate) use lpm_cli_config::exotic_subdeps_config::{
    BLOCK_EXOTIC_SUBDEPS_KEY, DEFAULT_BLOCK_EXOTIC_SUBDEPS, ExoticSubdepsRequest,
    ExoticSubdepsRequestSource, exotic_subdeps_request, read_block_exotic_subdeps,
};

pub(crate) fn resolve_runtime_block_exotic_subdeps_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<bool, LpmError> {
    let request = exotic_subdeps_request(config)?;
    crate::security_approval::resolve_runtime_block_exotic_subdeps_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )
}
