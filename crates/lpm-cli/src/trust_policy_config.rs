use crate::commands::config::GlobalConfig;
use lpm_common::LpmError;
use lpm_resolver::{TrustPolicyExclusion, TrustPolicyMode};

pub(crate) const TRUST_POLICY_KEY: &str = "trust-policy";
pub(crate) const TRUST_POLICY_EXCLUDE_KEY: &str = "trust-policy-exclude";
pub(crate) const TRUST_POLICY_IGNORE_AFTER_KEY: &str = "trust-policy-ignore-after-secs";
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrustPolicyIgnoreAfterRequest {
    pub(crate) secs: Option<u64>,
    pub(crate) source: TrustPolicyRequestSource,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResolvedTrustPolicyConfig {
    pub(crate) mode: TrustPolicyMode,
    pub(crate) excludes: Vec<TrustPolicyExclusion>,
    pub(crate) ignore_after_secs: Option<u64>,
}

/// Returns true when `requested` is strictly looser than `floor`.
/// `None` enforces trust checks on all versions regardless of age (strictest);
/// a shorter duration exempts more versions than a longer duration.
#[inline]
pub(crate) fn trust_policy_ignore_after_loosens(
    requested: Option<u64>,
    floor: Option<u64>,
) -> bool {
    match (requested, floor) {
        (Some(_), None) => true,
        (Some(req), Some(flr)) => req < flr,
        (None, _) => false,
    }
}

pub(crate) fn parse_trust_policy_ignore_after(raw: &str) -> Result<Option<u64>, LpmError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(LpmError::Config(format!(
            "invalid trust-policy-ignore-after '{raw}': expected off, none, 0, or a duration like 30d, 12w, 1y, or seconds"
        )));
    }
    if matches!(raw, "off" | "none" | "0") {
        return Ok(None);
    }
    let (digits, multiplier) = if let Some(rest) = raw.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = raw.strip_suffix('m') {
        (rest, 60u64)
    } else if let Some(rest) = raw.strip_suffix('h') {
        (rest, 3_600u64)
    } else if let Some(rest) = raw.strip_suffix('d') {
        (rest, 86_400u64)
    } else if let Some(rest) = raw.strip_suffix('w') {
        (rest, 7 * 86_400u64)
    } else if let Some(rest) = raw.strip_suffix('y') {
        (rest, 365 * 86_400u64)
    } else {
        (raw, 1u64)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LpmError::Config(format!(
            "invalid trust-policy-ignore-after '{raw}': expected off, none, 0, or a duration like 30d, 12w, 1y, or seconds"
        )));
    }
    let amount = digits.parse::<u64>().map_err(|_| {
        LpmError::Config(format!(
            "invalid trust-policy-ignore-after '{raw}': duration is too large"
        ))
    })?;
    if amount == 0 {
        return Ok(None);
    }
    let secs = amount
        .checked_mul(multiplier)
        .filter(|&value| value <= i64::MAX as u64)
        .ok_or_else(|| {
            LpmError::Config(format!(
                "invalid trust-policy-ignore-after '{raw}': duration overflows supported range"
            ))
        })?;
    Ok(Some(secs))
}

pub(crate) fn format_trust_policy_ignore_after(secs: Option<u64>) -> String {
    let Some(secs) = secs.filter(|&v| v > 0) else {
        return "off".to_string();
    };
    if secs.is_multiple_of(365 * 86_400) {
        format!("{}y", secs / (365 * 86_400))
    } else if secs.is_multiple_of(7 * 86_400) {
        format!("{}w", secs / (7 * 86_400))
    } else if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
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

pub(crate) fn read_trust_policy_ignore_after_secs(
    config: &GlobalConfig,
) -> Result<Option<u64>, LpmError> {
    let Some(value) = config.get_value(TRUST_POLICY_IGNORE_AFTER_KEY) else {
        return Ok(None);
    };
    let parsed = match value {
        toml::Value::Integer(n) if *n >= 0 => *n as u64,
        toml::Value::String(raw) => {
            return parse_trust_policy_ignore_after(raw);
        }
        _ => {
            return Err(LpmError::Config(format!(
                "invalid `{TRUST_POLICY_IGNORE_AFTER_KEY}` in ~/.lpm/config.toml; must be a non-negative integer"
            )));
        }
    };
    Ok((parsed > 0).then_some(parsed))
}

pub(crate) fn trust_policy_ignore_after_request(
    config: &GlobalConfig,
) -> Result<TrustPolicyIgnoreAfterRequest, LpmError> {
    if config.get_value(TRUST_POLICY_IGNORE_AFTER_KEY).is_none() {
        return Ok(TrustPolicyIgnoreAfterRequest {
            secs: None,
            source: TrustPolicyRequestSource::Default,
        });
    }
    let secs = read_trust_policy_ignore_after_secs(config)?;
    Ok(TrustPolicyIgnoreAfterRequest {
        secs,
        source: TrustPolicyRequestSource::Config,
    })
}

pub(crate) fn validate_trust_policy_excludes(config: &GlobalConfig) -> Result<(), LpmError> {
    let Some(value) = config.get_value(TRUST_POLICY_EXCLUDE_KEY) else {
        return Ok(());
    };
    let entries = value.as_array().ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
        ))
    })?;
    for entry in entries {
        let raw = entry.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
            ))
        })?;
        raw.parse::<TrustPolicyExclusion>().map_err(|reason| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` selector '{raw}': {reason}"
            ))
        })?;
    }
    Ok(())
}

pub(crate) fn read_trust_policy_excludes(
    config: &GlobalConfig,
) -> Result<(Vec<String>, Vec<TrustPolicyExclusion>), LpmError> {
    let Some(value) = config.get_value(TRUST_POLICY_EXCLUDE_KEY) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let entries = value.as_array().ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
        ))
    })?;
    let mut normalized = std::collections::BTreeMap::new();
    for entry in entries {
        let raw = entry.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
            ))
        })?;
        let parsed = raw.parse::<TrustPolicyExclusion>().map_err(|reason| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` selector '{raw}': {reason}"
            ))
        })?;
        normalized.entry(parsed.to_string()).or_insert(parsed);
    }
    let mut strings = Vec::with_capacity(normalized.len());
    let mut parsed = Vec::with_capacity(normalized.len());
    for (key, value) in normalized {
        strings.push(key);
        parsed.push(value);
    }
    Ok((strings, parsed))
}

pub(crate) fn read_trust_policy_excludes_strings(
    config: &GlobalConfig,
) -> Result<Vec<String>, LpmError> {
    Ok(read_trust_policy_excludes(config)?.0)
}

pub(crate) fn resolve_runtime_trust_policy_config(
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<ResolvedTrustPolicyConfig, LpmError> {
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    resolve_runtime_trust_policy_config_with_effective(&effective, config, project_dir, json_output)
}

pub(crate) fn resolve_runtime_trust_policy_config_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<ResolvedTrustPolicyConfig, LpmError> {
    let request = trust_policy_request(config)?;
    let mode = crate::security_approval::resolve_runtime_trust_policy_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )?;
    if !mode.is_no_downgrade() {
        return Ok(ResolvedTrustPolicyConfig {
            mode,
            excludes: Vec::new(),
            ignore_after_secs: None,
        });
    }
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    let ignore_after_secs =
        crate::security_approval::resolve_runtime_trust_policy_ignore_after_with_effective(
            effective,
            project_dir,
            json_output,
            ignore_after_req,
        )?;
    let (configured_excludes, excludes) = read_trust_policy_excludes(config)?;
    crate::security_approval::ensure_runtime_trust_policy_excludes_authorized_with_effective(
        effective,
        project_dir,
        json_output,
        &configured_excludes,
    )?;
    Ok(ResolvedTrustPolicyConfig {
        mode,
        excludes,
        ignore_after_secs,
    })
}

pub(crate) fn authorize_runtime_trust_policy_config(
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let request = trust_policy_request(config)?;
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    let has_excludes = config
        .get_value(TRUST_POLICY_EXCLUDE_KEY)
        .and_then(toml::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let may_weaken_mode =
        request.source == TrustPolicyRequestSource::Config && !request.mode.is_no_downgrade();
    let may_weaken_ignore_after = ignore_after_req.source == TrustPolicyRequestSource::Config
        && ignore_after_req.secs.is_some();
    if !may_weaken_mode && !may_weaken_ignore_after && !has_excludes {
        return Ok(());
    }
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    authorize_runtime_trust_policy_config_with_effective(
        &effective,
        config,
        project_dir,
        json_output,
    )
}

pub(crate) fn authorize_runtime_trust_policy_config_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    config: &GlobalConfig,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let request = trust_policy_request(config)?;
    let mode = crate::security_approval::resolve_runtime_trust_policy_with_effective(
        effective,
        project_dir,
        json_output,
        request,
    )?;
    if !mode.is_no_downgrade() {
        return Ok(());
    }
    let ignore_after_req = trust_policy_ignore_after_request(config)?;
    crate::security_approval::resolve_runtime_trust_policy_ignore_after_with_effective(
        effective,
        project_dir,
        json_output,
        ignore_after_req,
    )?;
    let configured_excludes = read_trust_policy_excludes_strings(config)?;
    crate::security_approval::ensure_runtime_trust_policy_excludes_authorized_with_effective(
        effective,
        project_dir,
        json_output,
        &configured_excludes,
    )?;
    Ok(())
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

    #[test]
    fn ignore_after_parser_handles_units_off_and_rejects_bad_inputs() {
        assert_eq!(parse_trust_policy_ignore_after("off").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("none").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("0").unwrap(), None);
        assert_eq!(parse_trust_policy_ignore_after("30m").unwrap(), Some(1_800));
        assert_eq!(parse_trust_policy_ignore_after("2h").unwrap(), Some(7_200));
        assert_eq!(
            parse_trust_policy_ignore_after("30d").unwrap(),
            Some(30 * 86_400)
        );
        assert_eq!(
            parse_trust_policy_ignore_after("2w").unwrap(),
            Some(14 * 86_400)
        );
        assert_eq!(
            parse_trust_policy_ignore_after("1y").unwrap(),
            Some(365 * 86_400)
        );
        assert_eq!(parse_trust_policy_ignore_after("120").unwrap(), Some(120));
        assert_eq!(parse_trust_policy_ignore_after("90s").unwrap(), Some(90));
        assert_eq!(parse_trust_policy_ignore_after("0s").unwrap(), None);
        assert!(parse_trust_policy_ignore_after("").is_err());
        assert!(parse_trust_policy_ignore_after(" 30d").is_err());
        assert!(parse_trust_policy_ignore_after("-1d").is_err());
        assert!(parse_trust_policy_ignore_after("30x").is_err());
        assert!(parse_trust_policy_ignore_after("9223372036854775808").is_err());
        assert!(parse_trust_policy_ignore_after("999999999999y").is_err());
    }

    #[test]
    fn ignore_after_format_round_trips_through_parser() {
        for value in [
            None,
            Some(90),
            Some(1_800),
            Some(7_200),
            Some(86_400),
            Some(14 * 86_400),
            Some(365 * 86_400),
        ] {
            let formatted = format_trust_policy_ignore_after(value);
            assert_eq!(
                parse_trust_policy_ignore_after(&formatted).unwrap(),
                value,
                "formatted value {formatted:?} must round-trip"
            );
        }
    }

    #[test]
    fn ignore_after_monotonicity_treats_none_as_strictest_and_shorter_as_looser() {
        assert!(trust_policy_ignore_after_loosens(Some(86_400), None));
        assert!(trust_policy_ignore_after_loosens(
            Some(30 * 86_400),
            Some(180 * 86_400)
        ));
        assert!(!trust_policy_ignore_after_loosens(None, None));
        assert!(!trust_policy_ignore_after_loosens(None, Some(86_400)));
        assert!(!trust_policy_ignore_after_loosens(
            Some(180 * 86_400),
            Some(30 * 86_400)
        ));
        assert!(!trust_policy_ignore_after_loosens(
            Some(86_400),
            Some(86_400)
        ));
    }

    #[test]
    fn read_trust_policy_excludes_rejects_ranges_and_normalizes_valid_selectors() {
        let valid = read_trust_policy_excludes_strings(&config(
            "trust-policy-exclude = [\"@org/*\", \"lodash@4.17.21\", \"lodash@4.17.21\"]",
        ))
        .unwrap();
        assert_eq!(valid, vec!["@org/*", "lodash@4.17.21"]);

        assert!(
            read_trust_policy_excludes_strings(&config("trust-policy-exclude = \"lodash\""))
                .is_err()
        );
        assert!(
            read_trust_policy_excludes_strings(&config(
                "trust-policy-exclude = [\"lodash@^4.17.0\"]"
            ))
            .is_err()
        );
    }
}
