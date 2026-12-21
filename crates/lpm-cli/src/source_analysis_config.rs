pub(crate) use lpm_cli_approval::source_analysis_config::{
    DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS, INSTALL_TIME_SOURCE_ANALYSIS_KEY,
    read_install_time_source_analysis, resolve_install_time_source_analysis,
    resolve_install_time_source_analysis_with_effective,
};

pub(crate) const DEFAULT_SECURITY_ANALYSIS_POLICY: lpm_store::SecurityAnalysisPolicy =
    lpm_store::SecurityAnalysisPolicy::Disabled;

const _: () =
    assert!(DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS == DEFAULT_SECURITY_ANALYSIS_POLICY.is_enabled());
