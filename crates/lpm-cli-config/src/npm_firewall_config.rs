use crate::global_config::GlobalConfig;
use lpm_common::{LpmError, NpmFirewallPolicyAction, NpmFirewallPolicyProfile};

pub const FIREWALL_CONFIG_SECTION: &str = "firewall";
pub const FIREWALL_CONFIG_MODE_KEY: &str = "mode";
pub const FIREWALL_CONFIG_PATH: &str = "[firewall].mode";
pub const FIREWALL_NPM_CONFIG_SECTION: &str = "npm";
pub const FIREWALL_NPM_POLICIES_CONFIG_SECTION: &str = "policies";
pub const FIREWALL_NPM_POLICIES_CONFIG_PATH: &str = "[firewall.npm.policies]";

pub const TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY: &str =
    "trusted_public_malicious_advisories";
pub const LPM_AI_CONFIRMED_MALWARE_POLICY_KEY: &str = "lpm_ai_confirmed_malware";
pub const LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY: &str = "lpm_ai_dependency_script_policy";
pub const LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY: &str = "lpm_ai_agent_control_surface";
pub const LPM_AI_TELEMETRY_POLICY_KEY: &str = "lpm_ai_telemetry";
pub const LPM_AI_SUSPICIOUS_POLICY_KEY: &str = "lpm_ai_suspicious";
pub const CRITICAL_VULNERABILITY_POLICY_KEY: &str = "critical_vulnerability";
pub const LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY: &str = "static_only_suspicious";

const ENV_NPM_FIREWALL: &str = "LPM_NPM_FIREWALL";
const ENV_EXPERIMENT_NPM_FIREWALL: &str = "LPM_EXPERIMENT_NPM_FIREWALL";

/// Where the effective `lpm_ai_telemetry` action comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryPolicyOrigin {
    Default,
    Config,
    /// Telemetry warnings used to be part of `lpm_ai_suspicious`, so a policy
    /// table that predates `lpm_ai_telemetry` keeps applying its AI-suspicious
    /// action (or the legacy `static_only_suspicious` one) to telemetry.
    InheritedFromAiSuspicious,
}

pub fn telemetry_policy_origin(policies: Option<&toml::Table>) -> TelemetryPolicyOrigin {
    let Some(policies) = policies else {
        return TelemetryPolicyOrigin::Default;
    };
    if policies.contains_key(LPM_AI_TELEMETRY_POLICY_KEY) {
        TelemetryPolicyOrigin::Config
    } else if policies.contains_key(LPM_AI_SUSPICIOUS_POLICY_KEY)
        || policies.contains_key(LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY)
    {
        TelemetryPolicyOrigin::InheritedFromAiSuspicious
    } else {
        TelemetryPolicyOrigin::Default
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NpmFirewallMode {
    #[default]
    Off,
    Monitor,
    Enforce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NpmFirewallModeRequestSource {
    Config,
    Env,
    ConfigAndEnv,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NpmFirewallModeRequest {
    mode: NpmFirewallMode,
    source: NpmFirewallModeRequestSource,
}

impl NpmFirewallModeRequest {
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_config(mode: NpmFirewallMode) -> Self {
        Self {
            mode,
            source: NpmFirewallModeRequestSource::Config,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_env(mode: NpmFirewallMode) -> Self {
        Self {
            mode,
            source: NpmFirewallModeRequestSource::Env,
        }
    }

    pub fn mode(self) -> NpmFirewallMode {
        self.mode
    }

    pub fn source(self) -> NpmFirewallModeRequestSource {
        self.source
    }

    pub fn source_label(self) -> &'static str {
        match self.source {
            NpmFirewallModeRequestSource::Config => "~/.lpm/config.toml [firewall].mode",
            NpmFirewallModeRequestSource::Env => "environment",
            NpmFirewallModeRequestSource::ConfigAndEnv => {
                "~/.lpm/config.toml [firewall].mode + environment"
            }
        }
    }

    pub fn downgrade_message(self) -> &'static str {
        match self.source {
            NpmFirewallModeRequestSource::Config => {
                "The persisted global [firewall].mode setting weakens npm firewall checks for this project."
            }
            NpmFirewallModeRequestSource::Env => {
                "The environment npm firewall setting weakens npm firewall checks for this project."
            }
            NpmFirewallModeRequestSource::ConfigAndEnv => {
                "The combined persisted global [firewall].mode and environment npm firewall settings weaken npm firewall checks for this project."
            }
        }
    }
}

impl NpmFirewallMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "no" | "disabled" => Some(Self::Off),
            "monitor" | "report" | "warn" => Some(Self::Monitor),
            "enforce" | "deny" | "block" | "true" | "1" | "yes" | "enabled" | "on" => {
                Some(Self::Enforce)
            }
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
        }
    }

    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Only enforcement has to see a verdict before package bytes arrive;
    /// monitor mode reports verdicts without changing the install.
    pub fn disables_tarball_prefetch(self) -> bool {
        matches!(self, Self::Enforce)
    }

    pub fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    pub fn stricter(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Monitor => 1,
            Self::Enforce => 2,
        }
    }
}

pub fn config_mode(global: &GlobalConfig) -> Result<Option<NpmFirewallMode>, LpmError> {
    let Some(section) = global.get_value(FIREWALL_CONFIG_SECTION) else {
        return Ok(None);
    };
    let table = section.as_table().ok_or_else(|| {
        LpmError::Config(format!(
            "`[{FIREWALL_CONFIG_SECTION}]` must be a TOML table"
        ))
    })?;
    let Some(value) = table.get(FIREWALL_CONFIG_MODE_KEY) else {
        return Ok(None);
    };
    let raw = value.as_str().ok_or_else(|| {
        LpmError::Config(format!(
            "`{FIREWALL_CONFIG_PATH}` must be a string: off | monitor | enforce"
        ))
    })?;
    NpmFirewallMode::parse(raw).map(Some).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{FIREWALL_CONFIG_PATH}` value `{raw}`; must be one of: off | monitor | enforce (`report` is accepted as a legacy alias)"
        ))
    })
}

pub fn config_policy_profile(global: &GlobalConfig) -> Result<NpmFirewallPolicyProfile, LpmError> {
    Ok(config_policy_request(global)?.unwrap_or_default())
}

/// The profile `~/.lpm/config.toml` asks for, with the built-in default for
/// each group its table leaves out, or `None` without a table or with an
/// empty one.
pub fn config_policy_request(
    global: &GlobalConfig,
) -> Result<Option<NpmFirewallPolicyProfile>, LpmError> {
    policy_request_over(global, NpmFirewallPolicyProfile::default(), None)
}

/// What an approved profile makes of the groups a `[firewall.npm.policies]`
/// table in `~/.lpm/config.toml` leaves out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyTableBase {
    /// What installs run for a group the table leaves out.
    pub tableless: NpmFirewallPolicyProfile,
    /// The approved telemetry action, which telemetry following
    /// `lpm_ai_suspicious` never goes below, or `None` where a local approved
    /// firewall is off and so binds no action. A managed profile binds
    /// whenever the firewall runs, so it always holds telemetry.
    pub approved_telemetry: Option<NpmFirewallPolicyAction>,
}

impl PolicyTableBase {
    /// The base an `approved` profile gives under `approved_mode`; a managed
    /// profile applies as written.
    pub fn of(
        approved: NpmFirewallPolicyProfile,
        approved_mode: NpmFirewallMode,
        managed: bool,
    ) -> Self {
        Self {
            tableless: tableless_policy_profile(approved, managed),
            approved_telemetry: (managed || approved_mode != NpmFirewallMode::Off)
                .then_some(approved.lpm_ai_telemetry),
        }
    }
}

/// The profile `~/.lpm/config.toml` asks for over `base`: each group its
/// `[firewall.npm.policies]` table names, and what installs run without a
/// table for the rest, or `None` without a table or with an empty one.
pub fn config_policy_request_over(
    global: &GlobalConfig,
    base: PolicyTableBase,
) -> Result<Option<NpmFirewallPolicyProfile>, LpmError> {
    policy_request_over(global, base.tableless, base.approved_telemetry)
}

fn policy_request_over(
    global: &GlobalConfig,
    base: NpmFirewallPolicyProfile,
    telemetry_floor: Option<NpmFirewallPolicyAction>,
) -> Result<Option<NpmFirewallPolicyProfile>, LpmError> {
    firewall_policy_table(global.table())
        .and_then(|policies| {
            policies
                .filter(|policies| !policies.is_empty())
                .map(|policies| parse_policy_table_over(policies, base, telemetry_floor))
                .transpose()
        })
        .map_err(LpmError::Config)
}

/// The `[firewall.npm.policies]` table under a config-shaped TOML table, as
/// both `~/.lpm/config.toml` and the managed security policy lay it out.
pub fn firewall_policy_table(top: &toml::Table) -> Result<Option<&toml::Table>, String> {
    let Some(section) = top.get(FIREWALL_CONFIG_SECTION) else {
        return Ok(None);
    };
    let table = section
        .as_table()
        .ok_or_else(|| format!("`[{FIREWALL_CONFIG_SECTION}]` must be a TOML table"))?;
    let Some(npm) = table.get(FIREWALL_NPM_CONFIG_SECTION) else {
        return Ok(None);
    };
    let npm_table = npm
        .as_table()
        .ok_or_else(|| "`[firewall.npm]` must be a TOML table".to_string())?;
    let Some(policies) = npm_table.get(FIREWALL_NPM_POLICIES_CONFIG_SECTION) else {
        return Ok(None);
    };
    policies
        .as_table()
        .map(Some)
        .ok_or_else(|| format!("`{FIREWALL_NPM_POLICIES_CONFIG_PATH}` must be a TOML table"))
}

pub fn parse_policy_table(policies: &toml::Table) -> Result<NpmFirewallPolicyProfile, String> {
    parse_policy_table_over(policies, NpmFirewallPolicyProfile::default(), None)
}

/// The table's actions over `base`: a group the table leaves out keeps its
/// `base` action, except that telemetry follows `lpm_ai_suspicious` when only
/// that is set, though never below `telemetry_floor`.
fn parse_policy_table_over(
    policies: &toml::Table,
    base: NpmFirewallPolicyProfile,
    telemetry_floor: Option<NpmFirewallPolicyAction>,
) -> Result<NpmFirewallPolicyProfile, String> {
    let mut profile = base;
    let has_canonical_ai_suspicious = policies.contains_key(LPM_AI_SUSPICIOUS_POLICY_KEY);
    for (key, value) in policies {
        if key == LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY && has_canonical_ai_suspicious {
            continue;
        }
        let raw = value.as_str().ok_or_else(|| {
            format!(
                "`{FIREWALL_NPM_POLICIES_CONFIG_PATH}.{key}` must be a string: allow | warn | block"
            )
        })?;
        let action = NpmFirewallPolicyAction::parse(raw).ok_or_else(|| {
            format!(
                "invalid `{FIREWALL_NPM_POLICIES_CONFIG_PATH}.{key}` value `{raw}`; must be one of: allow | warn | block"
            )
        })?;
        let canonical_key = if key == LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY {
            LPM_AI_SUSPICIOUS_POLICY_KEY
        } else {
            key.as_str()
        };
        let Some(slot) = policy_action_mut(&mut profile, canonical_key) else {
            return Err(format!(
                "unknown `{FIREWALL_NPM_POLICIES_CONFIG_PATH}` key `{key}`"
            ));
        };
        *slot = action;
    }
    if telemetry_policy_origin(Some(policies)) == TelemetryPolicyOrigin::InheritedFromAiSuspicious {
        // Leaving the telemetry key out never asks for less than the approved
        // telemetry action, so dropping it can't make installs refuse.
        let enforce = NpmFirewallMode::Enforce;
        profile.lpm_ai_telemetry = match telemetry_floor {
            Some(floor)
                if enforced_rank(enforce, floor)
                    > enforced_rank(enforce, profile.lpm_ai_suspicious) =>
            {
                floor
            }
            _ => profile.lpm_ai_suspicious,
        };
    }
    Ok(profile)
}

/// Every policy group the profile decides, in the order LPM shows them.
pub const POLICY_KEYS: [&str; 7] = [
    TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY,
    LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
    LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY,
    LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY,
    LPM_AI_TELEMETRY_POLICY_KEY,
    LPM_AI_SUSPICIOUS_POLICY_KEY,
    CRITICAL_VULNERABILITY_POLICY_KEY,
];

pub fn policy_action(
    profile: &NpmFirewallPolicyProfile,
    key: &str,
) -> Option<NpmFirewallPolicyAction> {
    Some(match key {
        TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY => {
            profile.trusted_public_malicious_advisories
        }
        LPM_AI_CONFIRMED_MALWARE_POLICY_KEY => profile.lpm_ai_confirmed_malware,
        LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY => profile.lpm_ai_dependency_script_policy,
        LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY => profile.lpm_ai_agent_control_surface,
        LPM_AI_TELEMETRY_POLICY_KEY => profile.lpm_ai_telemetry,
        LPM_AI_SUSPICIOUS_POLICY_KEY => profile.lpm_ai_suspicious,
        CRITICAL_VULNERABILITY_POLICY_KEY => profile.critical_vulnerability,
        _ => return None,
    })
}

pub fn policy_action_mut<'a>(
    profile: &'a mut NpmFirewallPolicyProfile,
    key: &str,
) -> Option<&'a mut NpmFirewallPolicyAction> {
    Some(match key {
        TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY => {
            &mut profile.trusted_public_malicious_advisories
        }
        LPM_AI_CONFIRMED_MALWARE_POLICY_KEY => &mut profile.lpm_ai_confirmed_malware,
        LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY => &mut profile.lpm_ai_dependency_script_policy,
        LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY => &mut profile.lpm_ai_agent_control_surface,
        LPM_AI_TELEMETRY_POLICY_KEY => &mut profile.lpm_ai_telemetry,
        LPM_AI_SUSPICIOUS_POLICY_KEY => &mut profile.lpm_ai_suspicious,
        CRITICAL_VULNERABILITY_POLICY_KEY => &mut profile.critical_vulnerability,
        _ => return None,
    })
}

/// The policy groups whose action differs from the default profile, as the
/// signed posture and the managed policy store them.
pub fn policy_profile_overrides(
    profile: &NpmFirewallPolicyProfile,
) -> std::collections::BTreeMap<String, String> {
    let default = NpmFirewallPolicyProfile::default();
    POLICY_KEYS
        .iter()
        .filter_map(|key| {
            let action = policy_action(profile, key)?;
            (Some(action) != policy_action(&default, key))
                .then(|| ((*key).to_string(), action.as_str().to_string()))
        })
        .collect()
}

/// Rebuilds a profile from [`policy_profile_overrides`]. Keys a newer LPM
/// wrote and actions it can't read keep their default, so an unreadable
/// entry never allows more than the default profile does.
pub fn policy_profile_from_overrides(
    overrides: &std::collections::BTreeMap<String, String>,
) -> NpmFirewallPolicyProfile {
    let mut profile = NpmFirewallPolicyProfile::default();
    for (key, raw) in overrides {
        if let (Some(slot), Some(action)) = (
            policy_action_mut(&mut profile, key),
            NpmFirewallPolicyAction::parse(raw),
        ) {
            *slot = action;
        }
    }
    profile
}

/// Every policy group with its action, for status views.
pub fn policy_profile_entries(
    profile: &NpmFirewallPolicyProfile,
) -> std::collections::BTreeMap<String, String> {
    POLICY_KEYS
        .iter()
        .filter_map(|key| {
            policy_action(profile, key)
                .map(|action| ((*key).to_string(), action.as_str().to_string()))
        })
        .collect()
}

/// A policy group the requested firewall settings handle more leniently than
/// the approved ones do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoosenedFirewallPolicy {
    pub key: &'static str,
    pub requested: NpmFirewallPolicyAction,
    pub approved: NpmFirewallPolicyAction,
}

/// The policy groups where the requested mode and profile stop or report
/// less than the approved mode and profile. With the firewall off nothing is
/// checked, and monitor mode reports a block without stopping the command,
/// so a profile only weakens what the approved mode actually enforced.
pub fn loosened_firewall_policies(
    requested_mode: NpmFirewallMode,
    requested: &NpmFirewallPolicyProfile,
    approved_mode: NpmFirewallMode,
    approved: &NpmFirewallPolicyProfile,
) -> Vec<LoosenedFirewallPolicy> {
    POLICY_KEYS
        .iter()
        .filter_map(|key| {
            let requested_action = policy_action(requested, key)?;
            let approved_action = policy_action(approved, key)?;
            policy_action_loosens(
                requested_mode,
                requested_action,
                approved_mode,
                approved_action,
            )
            .then_some(LoosenedFirewallPolicy {
                key,
                requested: requested_action,
                approved: approved_action,
            })
        })
        .collect()
}

/// Whether `requested_action` under `requested_mode` stops or reports less
/// than `approved_action` under `approved_mode`.
pub fn policy_action_loosens(
    requested_mode: NpmFirewallMode,
    requested_action: NpmFirewallPolicyAction,
    approved_mode: NpmFirewallMode,
    approved_action: NpmFirewallPolicyAction,
) -> bool {
    enforced_rank(requested_mode, requested_action) < enforced_rank(approved_mode, approved_action)
}

/// The loosest action that, run at `requested_mode`, stops or reports as much
/// as `approved_action` does under `approved_mode`.
pub fn loosest_action_meeting(
    requested_mode: NpmFirewallMode,
    approved_mode: NpmFirewallMode,
    approved_action: NpmFirewallPolicyAction,
) -> NpmFirewallPolicyAction {
    [
        NpmFirewallPolicyAction::Allow,
        NpmFirewallPolicyAction::Warn,
    ]
    .into_iter()
    .find(|candidate| {
        !policy_action_loosens(requested_mode, *candidate, approved_mode, approved_action)
    })
    .unwrap_or(NpmFirewallPolicyAction::Block)
}

#[inline]
pub fn action_strictness(action: NpmFirewallPolicyAction) -> u8 {
    match action {
        NpmFirewallPolicyAction::Allow => 0,
        NpmFirewallPolicyAction::Warn => 1,
        NpmFirewallPolicyAction::Block => 2,
    }
}

fn enforced_rank(mode: NpmFirewallMode, action: NpmFirewallPolicyAction) -> u8 {
    let action_rank = action_strictness(action);
    match mode {
        NpmFirewallMode::Off => 0,
        NpmFirewallMode::Monitor => action_rank.min(1),
        NpmFirewallMode::Enforce => action_rank,
    }
}

/// The modes a requested profile and the approved one are compared at. A
/// managed profile binds whenever the firewall runs, so both sides use the
/// requested mode. When the mode itself loosens, that is the mode check's to
/// report, so both sides use the approved mode. Otherwise each side uses its
/// own mode.
pub fn policy_comparison_modes(
    requested_mode: NpmFirewallMode,
    approved_mode: NpmFirewallMode,
    policies_managed: bool,
) -> (NpmFirewallMode, NpmFirewallMode) {
    if policies_managed {
        (requested_mode, requested_mode)
    } else if requested_mode.loosens(approved_mode) {
        (approved_mode, approved_mode)
    } else {
        (requested_mode, approved_mode)
    }
}

pub fn tableless_policy_profile(
    approved: NpmFirewallPolicyProfile,
    managed: bool,
) -> NpmFirewallPolicyProfile {
    if managed {
        approved
    } else {
        stricter_policy_profile(&NpmFirewallPolicyProfile::default(), &approved)
    }
}

/// The profile that is at least as strict as both `current` and `proposed` in
/// every group, so adopting it never loosens anything.
pub fn stricter_policy_profile(
    current: &NpmFirewallPolicyProfile,
    proposed: &NpmFirewallPolicyProfile,
) -> NpmFirewallPolicyProfile {
    let mut stricter = *current;
    for key in POLICY_KEYS {
        if let (Some(slot), Some(proposed_action)) = (
            policy_action_mut(&mut stricter, key),
            policy_action(proposed, key),
        ) && enforced_rank(NpmFirewallMode::Enforce, proposed_action)
            > enforced_rank(NpmFirewallMode::Enforce, *slot)
        {
            *slot = proposed_action;
        }
    }
    stricter
}

pub fn describe_loosened_policies(loosened: &[LoosenedFirewallPolicy]) -> String {
    let mut text = String::with_capacity(loosened.len() * 48);
    for (index, entry) in loosened.iter().enumerate() {
        if index > 0 {
            text.push_str(", ");
        }
        text.push_str(entry.key);
        text.push_str(" = ");
        text.push_str(entry.requested.as_str());
        text.push_str(" (approved: ");
        text.push_str(entry.approved.as_str());
        text.push(')');
    }
    text
}

pub fn env_mode() -> Result<Option<NpmFirewallMode>, LpmError> {
    if let Some(mode) = parse_env_mode(ENV_NPM_FIREWALL)? {
        return Ok(Some(mode));
    }
    parse_env_mode(ENV_EXPERIMENT_NPM_FIREWALL)
}

fn parse_env_mode(key: &str) -> Result<Option<NpmFirewallMode>, LpmError> {
    match std::env::var(key) {
        Ok(raw) => NpmFirewallMode::parse(&raw).map(Some).ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{key}` value `{raw}`; must be one of: off | monitor | enforce (`report` is accepted as a legacy alias)"
            ))
        }),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(LpmError::Config(format!(
            "`{key}` must be valid UTF-8: off | monitor | enforce"
        ))),
    }
}

pub fn runtime_request_mode(
    global: &GlobalConfig,
) -> Result<Option<NpmFirewallModeRequest>, LpmError> {
    let config = config_mode(global)?;
    let env = env_mode()?;
    let request = match (config, env) {
        (Some(config), Some(env)) => Some(NpmFirewallModeRequest {
            mode: config.stricter(env),
            source: NpmFirewallModeRequestSource::ConfigAndEnv,
        }),
        (Some(config), None) => Some(NpmFirewallModeRequest {
            mode: config,
            source: NpmFirewallModeRequestSource::Config,
        }),
        (None, Some(env)) => Some(NpmFirewallModeRequest {
            mode: env,
            source: NpmFirewallModeRequestSource::Env,
        }),
        (None, None) => None,
    };
    Ok(request)
}
