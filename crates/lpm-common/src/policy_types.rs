//! Shared security and store policy enums used across configuration,
//! resolver, store, and registry crates without coupling them to each other.

use serde::{Deserialize, Serialize};

/// Default minimum release age (in seconds) when unset.
pub const DEFAULT_MIN_RELEASE_AGE_SECS: u64 = 0;

/// Environment variable selecting the v2/v3 store object integrity policy.
pub const ENV_V2_OBJECT_INTEGRITY: &str = "LPM_V2_OBJECT_INTEGRITY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrustPolicyMode {
    #[default]
    Off,
    NoDowngrade,
}

impl TrustPolicyMode {
    #[inline]
    pub fn is_no_downgrade(self) -> bool {
        matches!(self, Self::NoDowngrade)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::NoDowngrade => "no-downgrade",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "no-downgrade" => Some(Self::NoDowngrade),
            _ => None,
        }
    }

    #[inline]
    pub const fn loosens(self, floor: Self) -> bool {
        matches!((self, floor), (Self::Off, Self::NoDowngrade))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectIntegrityPolicy {
    Tree,
    Source,
}

impl ObjectIntegrityPolicy {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            value if value.eq_ignore_ascii_case("source") => Some(Self::Source),
            value if value.eq_ignore_ascii_case("tree") => Some(Self::Tree),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Source => "source",
        }
    }

    pub fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(value) if value.eq_ignore_ascii_case("tree") => Self::Tree,
            Some(value)
                if value.eq_ignore_ascii_case("source")
                    || value.eq_ignore_ascii_case("sri")
                    || value.eq_ignore_ascii_case("tarball") =>
            {
                Self::Source
            }
            None | Some("") => Self::Source,
            _ => Self::Tree,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NpmFirewallPolicyAction {
    Allow,
    Warn,
    Block,
}

impl NpmFirewallPolicyAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallPolicyProfile {
    pub trusted_public_malicious_advisories: NpmFirewallPolicyAction,
    pub lpm_ai_confirmed_malware: NpmFirewallPolicyAction,
    pub lpm_ai_dependency_script_policy: NpmFirewallPolicyAction,
    pub lpm_ai_agent_control_surface: NpmFirewallPolicyAction,
    pub lpm_ai_telemetry: NpmFirewallPolicyAction,
    pub lpm_ai_suspicious: NpmFirewallPolicyAction,
    pub critical_vulnerability: NpmFirewallPolicyAction,
}

impl Default for NpmFirewallPolicyProfile {
    fn default() -> Self {
        Self {
            trusted_public_malicious_advisories: NpmFirewallPolicyAction::Block,
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Block,
            lpm_ai_dependency_script_policy: NpmFirewallPolicyAction::Block,
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Warn,
            lpm_ai_telemetry: NpmFirewallPolicyAction::Warn,
            lpm_ai_suspicious: NpmFirewallPolicyAction::Warn,
            critical_vulnerability: NpmFirewallPolicyAction::Warn,
        }
    }
}
