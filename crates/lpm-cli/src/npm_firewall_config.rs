use crate::commands::config::GlobalConfig;
#[cfg(test)]
use lpm_cli_config::npm_firewall_config::tableless_policy_profile;
use lpm_common::LpmError;
#[cfg(test)]
use lpm_registry::client::NpmFirewallPolicyAction;
use lpm_registry::client::NpmFirewallPolicyProfile;
use std::path::Path;

pub(crate) use lpm_cli_config::npm_firewall_config::{
    CRITICAL_VULNERABILITY_POLICY_KEY, FIREWALL_CONFIG_MODE_KEY, FIREWALL_CONFIG_PATH,
    FIREWALL_CONFIG_SECTION, FIREWALL_NPM_CONFIG_SECTION, FIREWALL_NPM_POLICIES_CONFIG_PATH,
    FIREWALL_NPM_POLICIES_CONFIG_SECTION, LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY,
    LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY, LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
    LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY, LPM_AI_SUSPICIOUS_POLICY_KEY, LPM_AI_TELEMETRY_POLICY_KEY,
    LoosenedFirewallPolicy, NpmFirewallMode, NpmFirewallModeRequest, NpmFirewallModeRequestSource,
    POLICY_KEYS, PolicyTableBase, TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY,
    TelemetryPolicyOrigin, action_strictness, config_mode, config_policy_profile,
    config_policy_request, config_policy_request_over, describe_loosened_policies, env_mode,
    firewall_policy_table, loosened_firewall_policies, loosest_action_meeting, parse_policy_table,
    policy_action, policy_action_loosens, policy_action_mut, policy_comparison_modes,
    policy_profile_entries, policy_profile_from_overrides, policy_profile_overrides,
    runtime_request_mode, stricter_policy_profile, telemetry_policy_origin,
};

pub(crate) fn approval_source(
    request: NpmFirewallModeRequest,
) -> crate::security_approval::ApprovalSource {
    match request.source() {
        NpmFirewallModeRequestSource::Config => {
            crate::security_approval::ApprovalSource::GlobalConfig
        }
        NpmFirewallModeRequestSource::Env => crate::security_approval::ApprovalSource::EnvVar,
        NpmFirewallModeRequestSource::ConfigAndEnv => {
            crate::security_approval::ApprovalSource::ConfigAndEnv
        }
    }
}

pub(crate) fn policy_table_base_of_posture(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
) -> PolicyTableBase {
    PolicyTableBase::of(
        effective.posture.firewall_policy_profile(),
        effective.posture.firewall_mode(),
        matches!(
            effective.sources.firewall_policies,
            crate::security_approval::PostureSourceKind::ManagedPolicy
        ),
    )
}

/// What a command asks for: the groups `~/.lpm/config.toml` names, and for
/// the rest what it runs without a table, so leaving a group out never asks
/// for less than the approved profile allows.
pub(crate) fn runtime_policy_request(
    global: &GlobalConfig,
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
) -> Result<Option<NpmFirewallPolicyProfile>, LpmError> {
    config_policy_request_over(global, policy_table_base_of_posture(effective))
}

/// The profile a command runs with: the `config.toml` table when there is
/// one, else the default raised to the approved profile wherever that is
/// stricter. An approved looser action is a permission the table has to ask
/// for; a managed profile applies as written.
pub(crate) fn runtime_policy_profile(
    request: Option<NpmFirewallPolicyProfile>,
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
) -> NpmFirewallPolicyProfile {
    request.unwrap_or_else(|| policy_table_base_of_posture(effective).tableless)
}

/// The profile installs enforce: what they run, with each group they would
/// refuse as looser than the approved profile held at its approved action.
pub(crate) fn enforced_policy_profile(
    global: &GlobalConfig,
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
) -> Result<NpmFirewallPolicyProfile, LpmError> {
    let mut profile = runtime_policy_profile(runtime_policy_request(global, effective)?, effective);
    let approved = effective.posture.firewall_policy_profile();
    let approved_mode = effective.posture.firewall_mode();
    let requested_mode =
        runtime_request_mode(global)?.map_or(approved_mode, |request| request.mode());
    let (requested_mode, approved_mode) = policy_comparison_modes(
        requested_mode,
        approved_mode,
        matches!(
            effective.sources.firewall_policies,
            crate::security_approval::PostureSourceKind::ManagedPolicy
        ),
    );
    for loosened in loosened_firewall_policies(requested_mode, &profile, approved_mode, &approved) {
        if let Some(slot) = policy_action_mut(&mut profile, loosened.key) {
            *slot = loosened.approved;
        }
    }
    Ok(profile)
}

/// The firewall mode, policy profile and bypass rules a command runs with,
/// after checking that neither mode nor profile is weaker than the approved
/// posture allows.
#[derive(Clone, Debug)]
pub(crate) struct RuntimeFirewall {
    pub(crate) mode: NpmFirewallMode,
    pub(crate) policy_profile: NpmFirewallPolicyProfile,
    pub(crate) bypass: crate::firewall_bypass::FirewallBypassRules,
}

/// Which bypass rules a command applies: those for every project, and the
/// project rules of the project `ProjectAndGlobal` names when it has one.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BypassRuleScope<'a> {
    ProjectAndGlobal(&'a Path),
    GlobalOnly,
}

pub(crate) fn resolve_runtime_firewall(
    global: &GlobalConfig,
    project_dir: &Path,
    json_output: bool,
    bypass_scope: BypassRuleScope<'_>,
) -> Result<RuntimeFirewall, LpmError> {
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    let mode_request = runtime_request_mode(global)?;
    let policy_request = runtime_policy_request(global, &effective)?;
    crate::security_approval::ensure_runtime_npm_firewall_config_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        mode_request,
        policy_request.as_ref(),
    )?;
    let mode = mode_request.map_or_else(|| effective.posture.firewall_mode(), |r| r.mode());
    let bypass = if mode.is_enabled() {
        let policy_dir = match bypass_scope {
            BypassRuleScope::ProjectAndGlobal(dir) => Some(dir),
            BypassRuleScope::GlobalOnly => None,
        };
        crate::firewall_bypass::FirewallBypassRules::for_command(
            &effective,
            policy_dir,
            !crate::firewall_bypass::forced_floor_refuses_additions(global, &effective)?,
        )
    } else {
        crate::firewall_bypass::FirewallBypassRules::none()
    };
    Ok(RuntimeFirewall {
        mode,
        policy_profile: runtime_policy_profile(policy_request, &effective),
        bypass,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_firewall_mode_parses_product_values_and_aliases() {
        assert_eq!(NpmFirewallMode::parse("off"), Some(NpmFirewallMode::Off));
        assert_eq!(
            NpmFirewallMode::parse(" Monitor "),
            Some(NpmFirewallMode::Monitor)
        );
        assert_eq!(
            NpmFirewallMode::parse(" Report "),
            Some(NpmFirewallMode::Monitor)
        );
        assert_eq!(
            NpmFirewallMode::parse("TRUE"),
            Some(NpmFirewallMode::Enforce)
        );
    }

    #[test]
    fn npm_firewall_mode_rejects_unknown_values() {
        assert_eq!(NpmFirewallMode::parse("maybe"), None);
    }

    #[test]
    fn npm_firewall_mode_can_only_tighten_when_resolving_env_override() {
        assert_eq!(
            NpmFirewallMode::Enforce.stricter(NpmFirewallMode::Off),
            NpmFirewallMode::Enforce
        );
        assert_eq!(
            NpmFirewallMode::Monitor.stricter(NpmFirewallMode::Enforce),
            NpmFirewallMode::Enforce
        );
    }

    #[test]
    fn npm_firewall_config_policy_profile_uses_defaults_without_policy_table() {
        let global = GlobalConfig::empty();

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(
            profile.trusted_public_malicious_advisories,
            NpmFirewallPolicyAction::Block
        );
        assert_eq!(
            profile.lpm_ai_agent_control_surface,
            NpmFirewallPolicyAction::Warn
        );
        assert_eq!(
            profile.critical_vulnerability,
            NpmFirewallPolicyAction::Warn
        );
        assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Warn);
        assert_eq!(profile.lpm_ai_telemetry, NpmFirewallPolicyAction::Warn);
        assert_eq!(
            profile.lpm_ai_dependency_script_policy,
            NpmFirewallPolicyAction::Block
        );
    }

    fn global_with_policies(entries: &[(&str, &str)]) -> GlobalConfig {
        let policies: toml::Table = entries
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_string(),
                    toml::Value::String((*value).to_string()),
                )
            })
            .collect();
        let mut npm = toml::Table::new();
        npm.insert(
            FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::Table::new();
        firewall.insert(
            FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut table = toml::Table::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        GlobalConfig::from_table(table)
    }

    #[test]
    fn npm_firewall_config_policy_profile_parses_explicit_telemetry_actions() {
        for (raw, expected) in [
            ("allow", NpmFirewallPolicyAction::Allow),
            ("warn", NpmFirewallPolicyAction::Warn),
            ("block", NpmFirewallPolicyAction::Block),
        ] {
            let global = global_with_policies(&[(LPM_AI_TELEMETRY_POLICY_KEY, raw)]);

            let profile = config_policy_profile(&global).unwrap();

            assert_eq!(
                profile.lpm_ai_telemetry, expected,
                "lpm_ai_telemetry = {raw}"
            );
            assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Warn);
        }
    }

    #[test]
    fn npm_firewall_config_telemetry_inherits_ai_suspicious_action_when_unset() {
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "block")]);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(profile.lpm_ai_telemetry, NpmFirewallPolicyAction::Block);
    }

    #[test]
    fn npm_firewall_config_telemetry_inherits_legacy_static_only_suspicious_action() {
        let global = global_with_policies(&[(LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY, "allow")]);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(profile.lpm_ai_telemetry, NpmFirewallPolicyAction::Allow);
    }

    #[test]
    fn npm_firewall_config_explicit_telemetry_action_wins_over_ai_suspicious() {
        let global = global_with_policies(&[
            (LPM_AI_SUSPICIOUS_POLICY_KEY, "block"),
            (LPM_AI_TELEMETRY_POLICY_KEY, "allow"),
        ]);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(profile.lpm_ai_telemetry, NpmFirewallPolicyAction::Allow);
        assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Block);
    }

    #[test]
    fn npm_firewall_config_rejects_invalid_telemetry_action() {
        let global = global_with_policies(&[(LPM_AI_TELEMETRY_POLICY_KEY, "deny")]);

        let err = config_policy_profile(&global).unwrap_err();

        assert!(
            err.to_string()
                .contains("invalid `[firewall.npm.policies].lpm_ai_telemetry` value `deny`"),
            "{err}"
        );
    }

    #[test]
    fn npm_firewall_config_telemetry_origin_reports_config_inherited_or_default() {
        let explicit = toml::Table::from_iter([(
            LPM_AI_TELEMETRY_POLICY_KEY.to_string(),
            toml::Value::String("warn".to_string()),
        )]);
        let inherited = toml::Table::from_iter([(
            LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("warn".to_string()),
        )]);
        let unrelated = toml::Table::from_iter([(
            CRITICAL_VULNERABILITY_POLICY_KEY.to_string(),
            toml::Value::String("block".to_string()),
        )]);

        assert_eq!(
            telemetry_policy_origin(Some(&explicit)),
            TelemetryPolicyOrigin::Config
        );
        assert_eq!(
            telemetry_policy_origin(Some(&inherited)),
            TelemetryPolicyOrigin::InheritedFromAiSuspicious
        );
        assert_eq!(
            telemetry_policy_origin(Some(&unrelated)),
            TelemetryPolicyOrigin::Default
        );
        assert_eq!(
            telemetry_policy_origin(None),
            TelemetryPolicyOrigin::Default
        );
    }

    #[test]
    fn npm_firewall_config_policy_profile_parses_dependency_script_policy_actions() {
        for (raw, expected) in [
            ("allow", NpmFirewallPolicyAction::Allow),
            ("warn", NpmFirewallPolicyAction::Warn),
            ("block", NpmFirewallPolicyAction::Block),
        ] {
            let global = global_with_policies(&[(LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY, raw)]);

            let profile = config_policy_profile(&global).unwrap();

            assert_eq!(
                profile.lpm_ai_dependency_script_policy, expected,
                "lpm_ai_dependency_script_policy = {raw}"
            );
        }
    }

    #[test]
    fn npm_firewall_config_dependency_script_policy_does_not_inherit_confirmed_malware_action() {
        let global = global_with_policies(&[(LPM_AI_CONFIRMED_MALWARE_POLICY_KEY, "warn")]);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(
            profile.lpm_ai_dependency_script_policy,
            NpmFirewallPolicyAction::Block
        );
    }

    #[test]
    fn npm_firewall_config_policy_profile_parses_custom_actions() {
        let mut policies = toml::map::Map::new();
        policies.insert(
            LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY.to_string(),
            toml::Value::String("warn".to_string()),
        );
        policies.insert(
            TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY.to_string(),
            toml::Value::String("block".to_string()),
        );
        policies.insert(
            LPM_AI_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("allow".to_string()),
        );
        let mut npm = toml::map::Map::new();
        npm.insert(
            FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut table = toml::map::Map::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let global = GlobalConfig::from_table(table);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(
            profile.lpm_ai_agent_control_surface,
            NpmFirewallPolicyAction::Warn
        );
        assert_eq!(
            profile.trusted_public_malicious_advisories,
            NpmFirewallPolicyAction::Block
        );
        assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Allow);
    }

    #[test]
    fn npm_firewall_config_policy_profile_accepts_legacy_static_only_suspicious_key() {
        let mut policies = toml::map::Map::new();
        policies.insert(
            LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("allow".to_string()),
        );
        let mut npm = toml::map::Map::new();
        npm.insert(
            FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut table = toml::map::Map::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let global = GlobalConfig::from_table(table);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Allow);
    }

    #[test]
    fn npm_firewall_config_policy_profile_prefers_canonical_ai_suspicious_key() {
        let mut policies = toml::map::Map::new();
        policies.insert(
            LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("allow".to_string()),
        );
        policies.insert(
            LPM_AI_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("warn".to_string()),
        );
        let mut npm = toml::map::Map::new();
        npm.insert(
            FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut table = toml::map::Map::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let global = GlobalConfig::from_table(table);

        let profile = config_policy_profile(&global).unwrap();

        assert_eq!(profile.lpm_ai_suspicious, NpmFirewallPolicyAction::Warn);
    }

    #[test]
    fn npm_firewall_env_rejects_invalid_product_value() {
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_NPM_FIREWALL", Some(std::ffi::OsString::from("enfore"))),
            ("LPM_EXPERIMENT_NPM_FIREWALL", None),
        ]);

        let err = env_mode().unwrap_err();

        assert!(err.to_string().contains("invalid `LPM_NPM_FIREWALL`"));
    }

    #[test]
    fn npm_firewall_env_rejects_invalid_legacy_value() {
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_NPM_FIREWALL", None),
            (
                "LPM_EXPERIMENT_NPM_FIREWALL",
                Some(std::ffi::OsString::from("enfore")),
            ),
        ]);

        let err = env_mode().unwrap_err();

        assert!(
            err.to_string()
                .contains("invalid `LPM_EXPERIMENT_NPM_FIREWALL`")
        );
    }

    #[test]
    fn npm_firewall_config_rejects_unknown_mode() {
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            FIREWALL_CONFIG_MODE_KEY.to_string(),
            toml::Value::String("enfore".to_string()),
        );
        let mut table = toml::map::Map::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let global = GlobalConfig::from_table(table);

        let err = config_mode(&global).unwrap_err();

        assert!(err.to_string().contains("invalid `[firewall].mode`"));
    }

    #[test]
    fn npm_firewall_config_rejects_non_table_section() {
        let mut table = toml::map::Map::new();
        table.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::String("enforce".to_string()),
        );
        let global = GlobalConfig::from_table(table);

        let err = config_mode(&global).unwrap_err();

        assert!(
            err.to_string()
                .contains("`[firewall]` must be a TOML table")
        );
    }

    fn profile_with(key: &str, action: NpmFirewallPolicyAction) -> NpmFirewallPolicyProfile {
        let mut profile = NpmFirewallPolicyProfile::default();
        *policy_action_mut(&mut profile, key).unwrap() = action;
        profile
    }

    #[test]
    fn loosened_policies_name_groups_the_request_handles_more_leniently() {
        let requested = profile_with(
            LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            NpmFirewallPolicyAction::Allow,
        );

        let loosened = loosened_firewall_policies(
            NpmFirewallMode::Enforce,
            &requested,
            NpmFirewallMode::Enforce,
            &NpmFirewallPolicyProfile::default(),
        );

        assert_eq!(
            loosened,
            vec![LoosenedFirewallPolicy {
                key: LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                requested: NpmFirewallPolicyAction::Allow,
                approved: NpmFirewallPolicyAction::Block,
            }]
        );
    }

    #[test]
    fn loosened_policies_ignore_stricter_groups() {
        let requested = profile_with(LPM_AI_TELEMETRY_POLICY_KEY, NpmFirewallPolicyAction::Block);

        assert!(
            loosened_firewall_policies(
                NpmFirewallMode::Enforce,
                &requested,
                NpmFirewallMode::Enforce,
                &NpmFirewallPolicyProfile::default(),
            )
            .is_empty()
        );
    }

    #[test]
    fn no_policy_loosens_an_approved_firewall_that_is_off() {
        let requested = profile_with(
            LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            NpmFirewallPolicyAction::Allow,
        );

        assert!(
            loosened_firewall_policies(
                NpmFirewallMode::Enforce,
                &requested,
                NpmFirewallMode::Off,
                &NpmFirewallPolicyProfile::default(),
            )
            .is_empty()
        );
    }

    #[test]
    fn allowing_a_group_monitor_mode_reports_is_a_loosening() {
        let requested = profile_with(
            LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            NpmFirewallPolicyAction::Allow,
        );

        let loosened = loosened_firewall_policies(
            NpmFirewallMode::Monitor,
            &requested,
            NpmFirewallMode::Monitor,
            &NpmFirewallPolicyProfile::default(),
        );

        assert_eq!(loosened.len(), 1);
        assert_eq!(loosened[0].key, LPM_AI_CONFIRMED_MALWARE_POLICY_KEY);
    }

    #[test]
    fn warn_and_block_are_equivalent_in_monitor_mode() {
        let requested = profile_with(
            LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            NpmFirewallPolicyAction::Warn,
        );

        assert!(
            loosened_firewall_policies(
                NpmFirewallMode::Monitor,
                &requested,
                NpmFirewallMode::Monitor,
                &NpmFirewallPolicyProfile::default(),
            )
            .is_empty()
        );
    }

    #[test]
    fn policy_overrides_round_trip_and_omit_default_actions() {
        let profile = profile_with(
            LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY,
            NpmFirewallPolicyAction::Block,
        );

        let overrides = policy_profile_overrides(&profile);

        assert_eq!(
            overrides,
            std::collections::BTreeMap::from([(
                LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY.to_string(),
                "block".to_string()
            )])
        );
        assert_eq!(policy_profile_from_overrides(&overrides), profile);
        assert!(policy_profile_overrides(&NpmFirewallPolicyProfile::default()).is_empty());
    }

    #[test]
    fn unreadable_policy_overrides_keep_the_default_action() {
        let overrides = std::collections::BTreeMap::from([
            ("lpm_ai_future_group".to_string(), "allow".to_string()),
            (
                LPM_AI_CONFIRMED_MALWARE_POLICY_KEY.to_string(),
                "permit".to_string(),
            ),
        ]);

        assert_eq!(
            policy_profile_from_overrides(&overrides),
            NpmFirewallPolicyProfile::default()
        );
    }

    #[test]
    fn without_a_table_an_approved_looser_action_waits_for_a_request() {
        let approved = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Allow,
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };

        let runtime = tableless_policy_profile(approved, false);

        assert_eq!(
            runtime.lpm_ai_confirmed_malware,
            NpmFirewallPolicyAction::Block
        );
        assert_eq!(
            runtime.lpm_ai_agent_control_surface,
            NpmFirewallPolicyAction::Block
        );
        assert_eq!(tableless_policy_profile(approved, true), approved);
    }

    #[test]
    fn telemetry_follows_suspicious_but_not_below_an_approved_stricter_action() {
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "allow")]);
        let strict_base = NpmFirewallPolicyProfile {
            lpm_ai_telemetry: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };

        let inherited = config_policy_request(&global).unwrap().unwrap();
        let held = config_policy_request_over(
            &global,
            PolicyTableBase::of(strict_base, NpmFirewallMode::Enforce, false),
        )
        .unwrap()
        .unwrap();

        assert_eq!(inherited.lpm_ai_telemetry, NpmFirewallPolicyAction::Allow);
        assert_eq!(held.lpm_ai_telemetry, NpmFirewallPolicyAction::Block);
        assert_eq!(held.lpm_ai_suspicious, NpmFirewallPolicyAction::Allow);
    }

    #[test]
    fn telemetry_follows_suspicious_but_never_below_any_approved_action() {
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "allow")]);
        let approved_at = |telemetry| {
            let approved = NpmFirewallPolicyProfile {
                lpm_ai_suspicious: NpmFirewallPolicyAction::Allow,
                lpm_ai_telemetry: telemetry,
                ..NpmFirewallPolicyProfile::default()
            };
            config_policy_request_over(
                &global,
                PolicyTableBase::of(approved, NpmFirewallMode::Enforce, false),
            )
            .unwrap()
            .unwrap()
            .lpm_ai_telemetry
        };

        assert_eq!(
            approved_at(NpmFirewallPolicyAction::Warn),
            NpmFirewallPolicyAction::Warn
        );
        assert_eq!(
            approved_at(NpmFirewallPolicyAction::Allow),
            NpmFirewallPolicyAction::Allow
        );
    }

    #[test]
    fn a_managed_profile_holds_telemetry_even_where_its_mode_is_off() {
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "allow")]);
        let managed = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: NpmFirewallPolicyAction::Allow,
            lpm_ai_telemetry: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };
        let base = PolicyTableBase::of(managed, NpmFirewallMode::Off, true);

        let request = config_policy_request_over(&global, base).unwrap().unwrap();

        assert_eq!(request.lpm_ai_telemetry, NpmFirewallPolicyAction::Block);
    }

    #[test]
    fn telemetry_follows_suspicious_freely_where_the_approved_firewall_is_off() {
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "allow")]);
        let base = PolicyTableBase::of(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallMode::Off,
            false,
        );

        let request = config_policy_request_over(&global, base).unwrap().unwrap();

        assert_eq!(request.lpm_ai_telemetry, NpmFirewallPolicyAction::Allow);
    }

    #[test]
    fn an_empty_policy_table_requests_nothing() {
        let global = global_with_policies(&[]);

        assert_eq!(config_policy_request(&global).unwrap(), None);
    }

    #[test]
    fn a_partial_table_requests_only_the_groups_it_names() {
        let base = NpmFirewallPolicyProfile {
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };
        let global = global_with_policies(&[(LPM_AI_SUSPICIOUS_POLICY_KEY, "block")]);

        let request = config_policy_request_over(
            &global,
            PolicyTableBase::of(base, NpmFirewallMode::Enforce, false),
        )
        .unwrap()
        .unwrap();

        assert_eq!(
            request.lpm_ai_agent_control_surface,
            NpmFirewallPolicyAction::Block
        );
        assert_eq!(request.lpm_ai_suspicious, NpmFirewallPolicyAction::Block);
        assert_eq!(request.lpm_ai_telemetry, NpmFirewallPolicyAction::Block);
    }

    #[test]
    fn config_policy_request_is_absent_without_a_policy_table() {
        assert_eq!(config_policy_request(&GlobalConfig::empty()).unwrap(), None);
        let global = global_with_policies(&[(LPM_AI_TELEMETRY_POLICY_KEY, "block")]);
        assert_eq!(
            config_policy_request(&global)
                .unwrap()
                .unwrap()
                .lpm_ai_telemetry,
            NpmFirewallPolicyAction::Block
        );
    }
}
