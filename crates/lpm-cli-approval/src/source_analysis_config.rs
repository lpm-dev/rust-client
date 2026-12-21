use lpm_cli_config::GlobalConfig;
use lpm_common::LpmError;

pub use lpm_cli_config::source_analysis_config::{
    DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS, INSTALL_TIME_SOURCE_ANALYSIS_KEY,
    read_install_time_source_analysis,
};

pub fn resolve_install_time_source_analysis_with_effective(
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

pub fn resolve_install_time_source_analysis(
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
