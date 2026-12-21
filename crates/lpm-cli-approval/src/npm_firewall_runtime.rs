use crate::firewall_bypass::{FirewallBypassRules, forced_floor_refuses_additions};
use crate::security_approval::{
    ApprovalSource, EffectiveAuthorizedPosture, PostureSourceKind,
    ensure_runtime_npm_firewall_config_authorized_with_effective,
    load_effective_authorized_posture,
};
use lpm_cli_config::global_config::GlobalConfig;
use lpm_cli_config::npm_firewall_config::{
    NpmFirewallMode, NpmFirewallModeRequest, NpmFirewallModeRequestSource, PolicyTableBase,
    config_policy_request_over, loosened_firewall_policies, policy_action_mut,
    policy_comparison_modes, runtime_request_mode,
};
use lpm_common::{LpmError, NpmFirewallPolicyProfile};
use std::path::Path;

pub fn approval_source(request: NpmFirewallModeRequest) -> ApprovalSource {
    match request.source() {
        NpmFirewallModeRequestSource::Config => ApprovalSource::GlobalConfig,
        NpmFirewallModeRequestSource::Env => ApprovalSource::EnvVar,
        NpmFirewallModeRequestSource::ConfigAndEnv => ApprovalSource::ConfigAndEnv,
    }
}

pub fn policy_table_base_of_posture(effective: &EffectiveAuthorizedPosture) -> PolicyTableBase {
    PolicyTableBase::of(
        effective.posture.firewall_policy_profile(),
        effective.posture.firewall_mode(),
        matches!(
            effective.sources.firewall_policies,
            PostureSourceKind::ManagedPolicy
        ),
    )
}

/// What a command asks for: the groups `~/.lpm/config.toml` names, and for
/// the rest what it runs without a table, so leaving a group out never asks
/// for less than the approved profile allows.
pub fn runtime_policy_request(
    global: &GlobalConfig,
    effective: &EffectiveAuthorizedPosture,
) -> Result<Option<NpmFirewallPolicyProfile>, LpmError> {
    config_policy_request_over(global, policy_table_base_of_posture(effective))
}

/// The profile a command runs with: the `config.toml` table when there is
/// one, else the default raised to the approved profile wherever that is
/// stricter. An approved looser action is a permission the table has to ask
/// for; a managed profile applies as written.
pub fn runtime_policy_profile(
    request: Option<NpmFirewallPolicyProfile>,
    effective: &EffectiveAuthorizedPosture,
) -> NpmFirewallPolicyProfile {
    request.unwrap_or_else(|| policy_table_base_of_posture(effective).tableless)
}

/// The profile installs enforce: what they run, with each group they would
/// refuse as looser than the approved profile held at its approved action.
pub fn enforced_policy_profile(
    global: &GlobalConfig,
    effective: &EffectiveAuthorizedPosture,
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
            PostureSourceKind::ManagedPolicy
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
pub struct RuntimeFirewall {
    pub mode: NpmFirewallMode,
    pub policy_profile: NpmFirewallPolicyProfile,
    pub bypass: FirewallBypassRules,
}

/// Which bypass rules a command applies: those for every project, and the
/// project rules of the project `ProjectAndGlobal` names when it has one.
#[derive(Clone, Copy, Debug)]
pub enum BypassRuleScope<'a> {
    ProjectAndGlobal(&'a Path),
    GlobalOnly,
}

pub fn resolve_runtime_firewall(
    global: &GlobalConfig,
    project_dir: &Path,
    json_output: bool,
    bypass_scope: BypassRuleScope<'_>,
) -> Result<RuntimeFirewall, LpmError> {
    let effective = load_effective_authorized_posture()?;
    let mode_request = runtime_request_mode(global)?;
    let policy_request = runtime_policy_request(global, &effective)?;
    ensure_runtime_npm_firewall_config_authorized_with_effective(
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
        FirewallBypassRules::for_command(
            &effective,
            policy_dir,
            !forced_floor_refuses_additions(global, &effective)?,
        )
    } else {
        FirewallBypassRules::none()
    };
    Ok(RuntimeFirewall {
        mode,
        policy_profile: runtime_policy_profile(policy_request, &effective),
        bypass,
    })
}
