use crate::global_config::GlobalConfig;
use lpm_common::{LpmError, TrustPolicyMode};

pub const TRUST_POLICY_KEY: &str = "trust-policy";
pub const TRUST_POLICY_EXCLUDE_KEY: &str = "trust-policy-exclude";
pub const TRUST_POLICY_IGNORE_AFTER_KEY: &str = "trust-policy-ignore-after-secs";
pub const DEFAULT_TRUST_POLICY: TrustPolicyMode = TrustPolicyMode::Off;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustPolicyRequestSource {
    Default,
    Config,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustPolicyRequest {
    pub mode: TrustPolicyMode,
    pub source: TrustPolicyRequestSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustPolicyIgnoreAfterRequest {
    pub secs: Option<u64>,
    pub source: TrustPolicyRequestSource,
}

/// Returns true when `requested` is strictly looser than `floor`.
/// `None` enforces trust checks on all versions regardless of age (strictest);
/// a shorter duration exempts more versions than a longer duration.
#[inline]
pub fn trust_policy_ignore_after_loosens(requested: Option<u64>, floor: Option<u64>) -> bool {
    match (requested, floor) {
        (Some(_), None) => true,
        (Some(req), Some(flr)) => req < flr,
        (None, _) => false,
    }
}

pub fn parse_trust_policy_ignore_after(raw: &str) -> Result<Option<u64>, LpmError> {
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

pub fn format_trust_policy_ignore_after(secs: Option<u64>) -> String {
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

pub fn read_trust_policy(config: &GlobalConfig) -> Result<TrustPolicyMode, LpmError> {
    Ok(config.get_trust_policy()?.unwrap_or(DEFAULT_TRUST_POLICY))
}

pub fn trust_policy_request(config: &GlobalConfig) -> Result<TrustPolicyRequest, LpmError> {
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

pub fn read_trust_policy_ignore_after_secs(config: &GlobalConfig) -> Result<Option<u64>, LpmError> {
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

pub fn trust_policy_ignore_after_request(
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

pub fn validate_trust_policy_excludes(config: &GlobalConfig) -> Result<(), LpmError> {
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
        lpm_semver::parse_policy_exclusion_selector(raw).map_err(|reason| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` selector '{raw}': {reason}"
            ))
        })?;
    }
    Ok(())
}

pub fn read_trust_policy_excludes_strings(config: &GlobalConfig) -> Result<Vec<String>, LpmError> {
    let Some(value) = config.get_value(TRUST_POLICY_EXCLUDE_KEY) else {
        return Ok(Vec::new());
    };
    let entries = value.as_array().ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
        ))
    })?;
    let mut normalized = std::collections::BTreeSet::new();
    for entry in entries {
        let raw = entry.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` in ~/.lpm/config.toml; must be an array of strings"
            ))
        })?;
        let parsed = lpm_semver::parse_policy_exclusion_selector(raw).map_err(|reason| {
            LpmError::Config(format!(
                "invalid `{TRUST_POLICY_EXCLUDE_KEY}` selector '{raw}': {reason}"
            ))
        })?;
        normalized.insert(parsed.to_string());
    }
    Ok(normalized.into_iter().collect())
}
