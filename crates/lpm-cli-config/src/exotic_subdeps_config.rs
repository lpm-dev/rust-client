use crate::global_config::GlobalConfig;
use lpm_common::LpmError;

pub const BLOCK_EXOTIC_SUBDEPS_KEY: &str = "block-exotic-subdeps";
pub const DEFAULT_BLOCK_EXOTIC_SUBDEPS: bool = true;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExoticSubdepsRequestSource {
    Default,
    Config,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExoticSubdepsRequest {
    pub enabled: bool,
    pub source: ExoticSubdepsRequestSource,
}

pub fn read_block_exotic_subdeps(config: &GlobalConfig) -> Result<bool, LpmError> {
    Ok(config
        .get_block_exotic_subdeps()?
        .unwrap_or(DEFAULT_BLOCK_EXOTIC_SUBDEPS))
}

pub fn exotic_subdeps_request(config: &GlobalConfig) -> Result<ExoticSubdepsRequest, LpmError> {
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
