use crate::commands::config::GlobalConfig;
use lpm_common::LpmError;

pub(crate) const BLOCK_EXOTIC_SUBDEPS_KEY: &str = "block-exotic-subdeps";
pub(crate) const DEFAULT_BLOCK_EXOTIC_SUBDEPS: bool = true;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExoticSubdepsRequestSource {
    Default,
    Config,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ExoticSubdepsRequest {
    pub(crate) enabled: bool,
    pub(crate) source: ExoticSubdepsRequestSource,
}

pub(crate) fn read_block_exotic_subdeps(config: &GlobalConfig) -> Result<bool, LpmError> {
    Ok(config
        .get_block_exotic_subdeps()?
        .unwrap_or(DEFAULT_BLOCK_EXOTIC_SUBDEPS))
}

pub(crate) fn exotic_subdeps_request(
    config: &GlobalConfig,
) -> Result<ExoticSubdepsRequest, LpmError> {
    match config.get_block_exotic_subdeps()? {
        Some(enabled) => Ok(ExoticSubdepsRequest {
            enabled,
            source: ExoticSubdepsRequestSource::Config,
        }),
        None => Ok(ExoticSubdepsRequest {
            enabled: DEFAULT_BLOCK_EXOTIC_SUBDEPS,
            source: ExoticSubdepsRequestSource::Default,
        }),
    }
}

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
