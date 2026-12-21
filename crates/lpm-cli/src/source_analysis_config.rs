use lpm_common::LpmError;

use crate::commands::config::GlobalConfig;

pub(crate) use lpm_cli_config::source_analysis_config::{
    DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS, INSTALL_TIME_SOURCE_ANALYSIS_KEY,
    read_install_time_source_analysis,
};

pub(crate) const DEFAULT_SECURITY_ANALYSIS_POLICY: lpm_store::SecurityAnalysisPolicy =
    lpm_store::SecurityAnalysisPolicy::Disabled;

const _: () =
    assert!(DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS == DEFAULT_SECURITY_ANALYSIS_POLICY.is_enabled());

pub(crate) fn resolve_install_time_source_analysis_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<bool, LpmError> {
    let enabled = read_install_time_source_analysis(config)?;
    crate::security_approval::ensure_runtime_install_time_source_analysis_authorized_with_effective(
        effective,
        project_dir,
        json_output,
        enabled,
    )?;
    Ok(enabled)
}

pub(crate) fn resolve_install_time_source_analysis(
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<bool, LpmError> {
    let enabled = read_install_time_source_analysis(config)?;
    crate::security_approval::ensure_runtime_install_time_source_analysis_authorized(
        project_dir,
        json_output,
        enabled,
    )?;
    Ok(enabled)
}
