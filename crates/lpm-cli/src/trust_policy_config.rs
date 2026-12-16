use crate::commands::config::GlobalConfig;
use lpm_common::LpmError;
use lpm_resolver::TrustPolicyMode;

pub(crate) const TRUST_POLICY_KEY: &str = "trust-policy";
pub(crate) const DEFAULT_TRUST_POLICY: TrustPolicyMode = TrustPolicyMode::Off;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TrustPolicyRequestSource {
    Default,
    Config,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrustPolicyRequest {
    pub(crate) mode: TrustPolicyMode,
    pub(crate) source: TrustPolicyRequestSource,
}

pub(crate) fn read_trust_policy(config: &GlobalConfig) -> Result<TrustPolicyMode, LpmError> {
    Ok(config.get_trust_policy()?.unwrap_or(DEFAULT_TRUST_POLICY))
}

pub(crate) fn trust_policy_request(config: &GlobalConfig) -> Result<TrustPolicyRequest, LpmError> {
    match config.get_trust_policy()? {
        Some(mode) => Ok(TrustPolicyRequest {
            mode,
            source: TrustPolicyRequestSource::Config,
        }),
        None => Ok(TrustPolicyRequest {
            mode: DEFAULT_TRUST_POLICY,
            source: TrustPolicyRequestSource::Default,
        }),
    }
}

pub(crate) fn resolve_runtime_trust_policy(
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<TrustPolicyMode, LpmError> {
    let request = trust_policy_request(config)?;
    crate::security_approval::resolve_runtime_trust_policy(project_dir, json_output, request)
}

pub(crate) fn resolve_runtime_trust_policy_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<TrustPolicyMode, LpmError> {
    let request = trust_policy_request(config)?;
    crate::security_approval::resolve_runtime_trust_policy_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(contents: &str) -> GlobalConfig {
        let value: toml::Value = toml::from_str(contents).unwrap();
        GlobalConfig::from_table(value.as_table().unwrap().clone())
    }

    #[test]
    fn trust_policy_defaults_to_off_when_absent() {
        let request = trust_policy_request(&GlobalConfig::empty()).unwrap();
        assert_eq!(request.mode, TrustPolicyMode::Off);
        assert_eq!(request.source, TrustPolicyRequestSource::Default);
    }

    #[test]
    fn trust_policy_reads_explicit_config_mode() {
        let request = trust_policy_request(&config("trust-policy = \"no-downgrade\"")).unwrap();
        assert_eq!(request.mode, TrustPolicyMode::NoDowngrade);
        assert_eq!(request.source, TrustPolicyRequestSource::Config);
    }

    #[test]
    fn trust_policy_rejects_invalid_config_value() {
        let error = trust_policy_request(&config("trust-policy = \"strict\"")).unwrap_err();
        assert!(error.to_string().contains("off or no-downgrade"));
    }
}
