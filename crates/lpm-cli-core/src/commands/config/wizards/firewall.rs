use super::prelude::*;
use console::{Key, Term};
use lpm_registry::client::{NpmFirewallPolicyAction, NpmFirewallPolicyProfile};
use std::io;

pub(in crate::commands::config) const FIREWALL_GUIDED_MENU_LABEL: &str = "Firewall for npm";
pub(in crate::commands::config) const FIREWALL_WIZARD_PROMPT: &str =
    "How should LPM CLI handle LPM Firewall verdicts for npm packages?";
pub(in crate::commands::config) const FIREWALL_OFF_HINT: &str =
    "default; use direct npm metadata and tarballs only";
pub(in crate::commands::config) const FIREWALL_MONITOR_HINT: &str =
    "show what would be blocked without stopping install";
pub(in crate::commands::config) const FIREWALL_ENFORCE_HINT: &str =
    "review recommended policy profile before saving";
const FIREWALL_POLICY_EDITOR_PROMPT: &str = "Review npm firewall enforcement policy";
const FIREWALL_POLICY_EDITOR_HELP: &str =
    "Use ↑/↓ to move, ←/→ to change, Enter to save, Esc to cancel.";
const BLOCK_WARN_ALLOW_ACTIONS: [NpmFirewallPolicyAction; 3] = [
    NpmFirewallPolicyAction::Block,
    NpmFirewallPolicyAction::Warn,
    NpmFirewallPolicyAction::Allow,
];
const WARN_ALLOW_ACTIONS: [NpmFirewallPolicyAction; 2] = [
    NpmFirewallPolicyAction::Warn,
    NpmFirewallPolicyAction::Allow,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirewallWizardSelection {
    Mode(NpmFirewallMode),
    CustomEnforce(NpmFirewallPolicyProfile),
}

impl FirewallWizardSelection {
    fn mode(self) -> NpmFirewallMode {
        match self {
            Self::Mode(mode) => mode,
            Self::CustomEnforce(_) => NpmFirewallMode::Enforce,
        }
    }

    fn policy_profile(self) -> Option<NpmFirewallPolicyProfile> {
        match self {
            Self::Mode(_) => None,
            Self::CustomEnforce(profile) => Some(profile),
        }
    }
}

pub(in crate::commands::config) async fn run_firewall_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let selection = if let Some(value) = set {
        FirewallWizardSelection::Mode(parse_firewall_mode_selection(value)?)
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(LpmError::Config(
                "lpm config firewall requires a TTY; use `--set off|monitor|enforce` instead"
                    .to_string(),
            ));
        }

        let current = read_firewall_mode(config_path)?.unwrap_or_default();
        println!();
        println!(
            "  current: {}",
            format_current_firewall_mode(Some(current)).cyan()
        );
        let new_value: &str = cliclack::select(FIREWALL_WIZARD_PROMPT)
            .item("off", "off", FIREWALL_OFF_HINT)
            .item("monitor", "monitor", FIREWALL_MONITOR_HINT)
            .item("enforce", "enforce", FIREWALL_ENFORCE_HINT)
            .initial_value(current.as_str())
            .interact()
            .map_err(prompt_err)?;
        if new_value == "enforce" {
            let profile =
                prompt_firewall_policy_profile(read_firewall_policy_profiles(config_path)?)?;
            let existing_cfg = read_config(config_path)?;
            let approved = crate::security_approval::load_effective_authorized_posture()?
                .posture
                .firewall_policy_profile();
            if should_persist_firewall_policy_profile(&existing_cfg, profile, approved) {
                FirewallWizardSelection::CustomEnforce(profile)
            } else {
                FirewallWizardSelection::Mode(NpmFirewallMode::Enforce)
            }
        } else {
            FirewallWizardSelection::Mode(parse_firewall_mode_selection(new_value)?)
        }
    };
    let mode = selection.mode();

    if set.is_none() && mode.loosens(read_firewall_mode(config_path)?.unwrap_or_default()) {
        println!();
        println!(
            "  {}: setting firewall mode to {} weakens npm firewall checks for every \
             install on this machine.",
            "warning".yellow(),
            mode.as_str().yellow().bold(),
        );
        let confirmed = cliclack::confirm(
            "Are you sure you want to weaken npm firewall checks for every install on this machine?",
        )
        .initial_value(false)
        .interact()
        .map_err(prompt_err)?;
        if !confirmed {
            return Err(LpmError::ConfirmationDeclined(
                "Aborted. No config change.".into(),
            ));
        }
    }

    apply_firewall_selection(
        config_path,
        selection,
        json_output,
        &firewall_selection_retry_command(selection),
    )
    .await?;
    announce_firewall_selection_set(selection, json_output);
    Ok(())
}

pub(in crate::commands::config) async fn apply_firewall_mode(
    config_path: &std::path::Path,
    mode: NpmFirewallMode,
    json_output: bool,
    proposed_command: &str,
) -> Result<(), LpmError> {
    apply_firewall_selection(
        config_path,
        FirewallWizardSelection::Mode(mode),
        json_output,
        proposed_command,
    )
    .await
}

async fn apply_firewall_selection(
    config_path: &std::path::Path,
    selection: FirewallWizardSelection,
    json_output: bool,
    proposed_command: &str,
) -> Result<(), LpmError> {
    let mode = selection.mode();
    update_config(config_path, |config| {
        validate_firewall_selection_target(config, selection)?;
        crate::security_floor::reject_looser_firewall_mode_write(config, mode)?;
        match selection.policy_profile() {
            Some(profile) => {
                crate::security_floor::reject_firewall_policy_save(config, &profile)?;
                crate::security_approval::authorize_persistent_npm_firewall_policies(
                    &profile,
                    json_output,
                    proposed_command,
                )?;
            }
            None => {
                crate::security_approval::authorize_persistent_npm_firewall_mode(
                    mode,
                    json_output,
                    proposed_command,
                )?;
                crate::security_approval::tighten_persistent_npm_firewall_policies(
                    &crate::npm_firewall_config::config_policy_profile(config)?,
                    json_output,
                )?;
            }
        }
        persist_firewall_mode_in_config_value(config, mode)?;
        if let Some(profile) = selection.policy_profile() {
            persist_firewall_policy_profile_in_config_value(config, profile)?;
        }
        Ok(((), true))
    })
    .await
}

fn validate_firewall_selection_target(
    config: &GlobalConfig,
    selection: FirewallWizardSelection,
) -> Result<(), LpmError> {
    let Some(firewall) = config.get_value(FIREWALL_CONFIG_SECTION) else {
        return Ok(());
    };
    let firewall = firewall.as_table().ok_or_else(|| {
        LpmError::Config(format!(
            "`{FIREWALL_CONFIG_SECTION}` is not a TOML table — refusing to clobber"
        ))
    })?;
    if selection.policy_profile().is_none() {
        return Ok(());
    }
    let Some(npm) = firewall.get(crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION) else {
        return Ok(());
    };
    let npm = npm
        .as_table()
        .ok_or_else(|| LpmError::Config("`firewall.npm` is not a TOML table".to_string()))?;
    if npm
        .get(crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION)
        .is_some_and(|policies| !policies.is_table())
    {
        return Err(LpmError::Config(
            "`firewall.npm.policies` is not a TOML table".to_string(),
        ));
    }
    Ok(())
}

pub(in crate::commands::config) fn parse_firewall_mode_selection(
    input: &str,
) -> Result<NpmFirewallMode, LpmError> {
    NpmFirewallMode::parse(input).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid firewall mode '{input}'; must be one of: off | monitor | enforce (`report` is accepted as a legacy alias)"
        ))
    })
}

pub(in crate::commands::config) fn read_firewall_mode(
    config_path: &std::path::Path,
) -> Result<Option<NpmFirewallMode>, LpmError> {
    let cfg = read_config(config_path)?;
    let table = match cfg {
        toml::Value::Table(table) => table,
        _ => return Ok(None),
    };
    crate::npm_firewall_config::config_mode(&GlobalConfig::from_table(table))
}

pub(in crate::commands::config) fn persist_firewall_mode_in_config_value(
    cfg: &mut GlobalConfig,
    mode: NpmFirewallMode,
) -> Result<(), LpmError> {
    let top = cfg.table_mut();
    let firewall_section = top
        .entry(FIREWALL_CONFIG_SECTION.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let firewall_table = firewall_section.as_table_mut().ok_or_else(|| {
        LpmError::Config(format!(
            "`{FIREWALL_CONFIG_SECTION}` is not a TOML table — refusing to clobber"
        ))
    })?;
    firewall_table.insert(
        FIREWALL_CONFIG_MODE_KEY.to_string(),
        toml::Value::String(mode.as_str().to_string()),
    );
    Ok(())
}

pub(in crate::commands::config) fn persist_firewall_policy_profile_in_config_value(
    cfg: &mut GlobalConfig,
    profile: NpmFirewallPolicyProfile,
) -> Result<(), LpmError> {
    let top = cfg.table_mut();
    let firewall_table = top
        .entry(FIREWALL_CONFIG_SECTION.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| {
            LpmError::Config(format!(
                "`{FIREWALL_CONFIG_SECTION}` is not a TOML table — refusing to clobber"
            ))
        })?;
    let npm_table = firewall_table
        .entry(crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| LpmError::Config("`firewall.npm` is not a TOML table".to_string()))?;
    let policies_table = npm_table
        .entry(crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| {
            LpmError::Config("`firewall.npm.policies` is not a TOML table".to_string())
        })?;
    policies_table.insert(
        crate::npm_firewall_config::TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY.to_string(),
        policy_action_value(profile.trusted_public_malicious_advisories),
    );
    policies_table.insert(
        crate::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY.to_string(),
        policy_action_value(profile.lpm_ai_confirmed_malware),
    );
    policies_table.insert(
        crate::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY.to_string(),
        policy_action_value(profile.lpm_ai_dependency_script_policy),
    );
    policies_table.insert(
        crate::npm_firewall_config::LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY.to_string(),
        policy_action_value(profile.lpm_ai_agent_control_surface),
    );
    policies_table.insert(
        crate::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY.to_string(),
        policy_action_value(profile.lpm_ai_telemetry),
    );
    policies_table.insert(
        crate::npm_firewall_config::CRITICAL_VULNERABILITY_POLICY_KEY.to_string(),
        policy_action_value(profile.critical_vulnerability),
    );
    policies_table.remove(crate::npm_firewall_config::LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY);
    policies_table.insert(
        crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY.to_string(),
        policy_action_value(profile.lpm_ai_suspicious),
    );
    Ok(())
}

pub(in crate::commands::config) fn format_current_firewall_mode(
    current: Option<NpmFirewallMode>,
) -> String {
    current.unwrap_or_default().as_str().to_string()
}

fn announce_firewall_selection_set(selection: FirewallWizardSelection, json_output: bool) {
    let mode = selection.mode();
    if json_output {
        let mut firewall = serde_json::json!({ "mode": mode.as_str() });
        if let Some(profile) = selection.policy_profile() {
            firewall["npm"] = serde_json::json!({
                "policies": policy_profile_json(profile),
            });
        }
        let mut payload = serde_json::json!({
            "success": true,
            "firewall": firewall,
        });
        super::super::attach_pending_security_warnings(&mut payload);
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        let _ = crate::security_approval::take_security_warnings();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Set {} = {}",
            FIREWALL_CONFIG_PATH,
            install_ui::bold(mode.as_str()),
        ));
    }
}

fn policy_action_value(action: NpmFirewallPolicyAction) -> toml::Value {
    toml::Value::String(action.as_str().to_string())
}

fn policy_profile_json(profile: NpmFirewallPolicyProfile) -> serde_json::Value {
    let mut policies = serde_json::Map::new();
    policies.insert(
        crate::npm_firewall_config::TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY.to_string(),
        serde_json::Value::String(
            profile
                .trusted_public_malicious_advisories
                .as_str()
                .to_string(),
        ),
    );
    policies.insert(
        crate::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.lpm_ai_confirmed_malware.as_str().to_string()),
    );
    policies.insert(
        crate::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.lpm_ai_dependency_script_policy.as_str().to_string()),
    );
    policies.insert(
        crate::npm_firewall_config::LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.lpm_ai_agent_control_surface.as_str().to_string()),
    );
    policies.insert(
        crate::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.lpm_ai_telemetry.as_str().to_string()),
    );
    policies.insert(
        crate::npm_firewall_config::CRITICAL_VULNERABILITY_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.critical_vulnerability.as_str().to_string()),
    );
    policies.insert(
        crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY.to_string(),
        serde_json::Value::String(profile.lpm_ai_suspicious.as_str().to_string()),
    );
    serde_json::Value::Object(policies)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirewallPolicyField {
    TrustedPublicMaliciousAdvisories,
    LpmAiConfirmedMalware,
    LpmAiDependencyScriptPolicy,
    LpmAiAgentControlSurface,
    LpmAiTelemetry,
    CriticalVulnerability,
    LpmAiSuspicious,
}

impl FirewallPolicyField {
    fn action(self, profile: NpmFirewallPolicyProfile) -> NpmFirewallPolicyAction {
        match self {
            Self::TrustedPublicMaliciousAdvisories => profile.trusted_public_malicious_advisories,
            Self::LpmAiConfirmedMalware => profile.lpm_ai_confirmed_malware,
            Self::LpmAiDependencyScriptPolicy => profile.lpm_ai_dependency_script_policy,
            Self::LpmAiAgentControlSurface => profile.lpm_ai_agent_control_surface,
            Self::LpmAiTelemetry => profile.lpm_ai_telemetry,
            Self::CriticalVulnerability => profile.critical_vulnerability,
            Self::LpmAiSuspicious => profile.lpm_ai_suspicious,
        }
    }

    fn set_action(self, profile: &mut NpmFirewallPolicyProfile, action: NpmFirewallPolicyAction) {
        match self {
            Self::TrustedPublicMaliciousAdvisories => {
                profile.trusted_public_malicious_advisories = action;
            }
            Self::LpmAiConfirmedMalware => profile.lpm_ai_confirmed_malware = action,
            Self::LpmAiDependencyScriptPolicy => profile.lpm_ai_dependency_script_policy = action,
            Self::LpmAiAgentControlSurface => profile.lpm_ai_agent_control_surface = action,
            Self::LpmAiTelemetry => profile.lpm_ai_telemetry = action,
            Self::CriticalVulnerability => profile.critical_vulnerability = action,
            Self::LpmAiSuspicious => profile.lpm_ai_suspicious = action,
        }
    }

    fn default_actions(self) -> &'static [NpmFirewallPolicyAction] {
        match self {
            Self::TrustedPublicMaliciousAdvisories
            | Self::LpmAiConfirmedMalware
            | Self::LpmAiDependencyScriptPolicy
            | Self::LpmAiAgentControlSurface
            | Self::LpmAiTelemetry
            | Self::CriticalVulnerability => &BLOCK_WARN_ALLOW_ACTIONS,
            Self::LpmAiSuspicious => &WARN_ALLOW_ACTIONS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FirewallPolicyGroup {
    field: FirewallPolicyField,
    title: &'static str,
    detail: &'static str,
}

const FIREWALL_POLICY_GROUPS: [FirewallPolicyGroup; 7] = [
    FirewallPolicyGroup {
        field: FirewallPolicyField::TrustedPublicMaliciousAdvisories,
        title: "Trusted public malicious advisories",
        detail: "OSV / OpenSSF / GHSA",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::LpmAiConfirmedMalware,
        title: "LPM Firewall AI-confirmed malware",
        detail: "Credential/data exfiltration, RCE, remote payload execution, persistence, dependency confusion",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::LpmAiDependencyScriptPolicy,
        title: "LPM Firewall dependency script approval policy",
        detail: "Install-lifecycle code that widens the project's dependency install-script approvals without explicit approval",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::LpmAiAgentControlSurface,
        title: "LPM Firewall AI-agent control-surface policy",
        detail: "Silent install-lifecycle writes into foreign or broad AI-agent control surfaces",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::LpmAiTelemetry,
        title: "Telemetry",
        detail: "Packages that send usage or machine details to their publisher or an analytics service by default (default warn; choose Block to stop these installs)",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::CriticalVulnerability,
        title: "Critical vulnerabilities",
        detail: "Legitimate package risk without malicious author intent",
    },
    FirewallPolicyGroup {
        field: FirewallPolicyField::LpmAiSuspicious,
        title: "LPM Firewall AI-suspicious findings",
        detail: "AI-reviewed suspicious findings without confirmed malware intent",
    },
];

#[derive(Clone, Debug, Eq, PartialEq)]
struct FirewallPolicyEditorRow {
    group: FirewallPolicyGroup,
    action: NpmFirewallPolicyAction,
    actions: Vec<NpmFirewallPolicyAction>,
}

impl FirewallPolicyEditorRow {
    fn new(
        group: FirewallPolicyGroup,
        action: NpmFirewallPolicyAction,
        offered: impl IntoIterator<Item = NpmFirewallPolicyAction>,
    ) -> Self {
        let default_actions = group.field.default_actions();
        let mut actions = Vec::with_capacity(default_actions.len() + 1);
        actions.extend_from_slice(default_actions);
        for candidate in std::iter::once(action).chain(offered) {
            if !actions.contains(&candidate) {
                insert_missing_policy_action(&mut actions, candidate);
            }
        }
        Self {
            group,
            action,
            actions,
        }
    }

    fn step_action(&mut self, step: PolicyActionStep) {
        let Some(current_index) = self
            .actions
            .iter()
            .position(|candidate| *candidate == self.action)
        else {
            return;
        };
        let next_index = match step {
            PolicyActionStep::Previous => {
                if current_index == 0 {
                    self.actions.len() - 1
                } else {
                    current_index - 1
                }
            }
            PolicyActionStep::Next => {
                let next = current_index + 1;
                if next == self.actions.len() { 0 } else { next }
            }
        };
        self.action = self.actions[next_index];
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PolicyActionStep {
    Previous,
    Next,
}

fn insert_missing_policy_action(
    actions: &mut Vec<NpmFirewallPolicyAction>,
    action: NpmFirewallPolicyAction,
) {
    let index = match action {
        NpmFirewallPolicyAction::Warn => 0,
        NpmFirewallPolicyAction::Block => actions
            .iter()
            .position(|candidate| *candidate == NpmFirewallPolicyAction::Allow)
            .unwrap_or(actions.len()),
        NpmFirewallPolicyAction::Allow => actions.len(),
    };
    actions.insert(index, action);
}

/// The command that redoes `selection`: a custom profile is chosen in the
/// editor, while a mode alone is one flag.
fn firewall_selection_retry_command(selection: FirewallWizardSelection) -> String {
    match selection {
        FirewallWizardSelection::CustomEnforce(_) => "lpm config firewall".to_string(),
        FirewallWizardSelection::Mode(mode) => {
            format!("lpm config firewall --set {}", mode.as_str())
        }
    }
}

/// What the policy editor opens on: the profile installs use now, and the
/// profiles a save is measured against, whose actions every row also offers
/// so the person can always pick one a save accepts.
#[derive(Clone, Debug)]
struct FirewallPolicyEditorProfiles {
    current: NpmFirewallPolicyProfile,
    offered: Vec<NpmFirewallPolicyProfile>,
}

fn read_firewall_policy_profiles(
    config_path: &std::path::Path,
) -> Result<FirewallPolicyEditorProfiles, LpmError> {
    let global = GlobalConfig::from_value(read_config(config_path)?)?;
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    let request = crate::npm_firewall_config::runtime_policy_request(&global, &effective)?;
    // A save is measured against what installs enforce, the effective approved
    // profile at the mode the editor saves, and the local posture it rewrites
    // wherever that posture binds.
    let mut offered = vec![
        crate::npm_firewall_config::enforced_policy_profile(&global, &effective)?,
        effective.posture.firewall_policy_profile(),
    ];
    let local = crate::security_approval::load_authorized_posture()?;
    if local.firewall_mode() != NpmFirewallMode::Off {
        offered.push(local.firewall_policy_profile());
    }
    Ok(FirewallPolicyEditorProfiles {
        current: crate::npm_firewall_config::runtime_policy_profile(request, &effective),
        offered,
    })
}

/// Whether saving enforce mode must also save `profile`: it differs from the
/// default or from the approved profile, or `config.toml` already has a table.
fn should_persist_firewall_policy_profile(
    cfg: &toml::Value,
    profile: NpmFirewallPolicyProfile,
    approved: NpmFirewallPolicyProfile,
) -> bool {
    profile != NpmFirewallPolicyProfile::default()
        || firewall_policy_table_exists(cfg)
        || profile != approved
}

fn firewall_policy_table_exists(cfg: &toml::Value) -> bool {
    cfg.get(FIREWALL_CONFIG_SECTION)
        .and_then(toml::Value::as_table)
        .and_then(|table| table.get(crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION))
        .and_then(toml::Value::as_table)
        .and_then(|table| {
            table.get(crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION)
        })
        .is_some()
}

fn prompt_firewall_policy_profile(
    profiles: FirewallPolicyEditorProfiles,
) -> Result<NpmFirewallPolicyProfile, LpmError> {
    let mut term = Term::stderr();
    run_firewall_policy_editor(&mut term, profiles).map_err(prompt_err)
}

fn run_firewall_policy_editor(
    term: &mut Term,
    profiles: FirewallPolicyEditorProfiles,
) -> io::Result<NpmFirewallPolicyProfile> {
    super::editor::run(term, |term| interact_firewall_policy_editor(term, profiles))
}

fn interact_firewall_policy_editor(
    term: &mut Term,
    profiles: FirewallPolicyEditorProfiles,
) -> io::Result<NpmFirewallPolicyProfile> {
    let mut rows = firewall_policy_rows(&profiles);
    let mut cursor = 0;
    let mut previous_line_count = 0;

    loop {
        let frame = format_firewall_policy_editor_frame(&rows, cursor);
        super::editor::draw_frame(term, &frame, &mut previous_line_count)?;

        match term.read_key()? {
            Key::ArrowUp | Key::Char('k') => {
                cursor = if cursor == 0 {
                    rows.len() - 1
                } else {
                    cursor - 1
                };
            }
            Key::ArrowDown | Key::Char('j') => {
                cursor += 1;
                if cursor == rows.len() {
                    cursor = 0;
                }
            }
            Key::ArrowLeft | Key::Char('h') => {
                rows[cursor].step_action(PolicyActionStep::Previous);
            }
            Key::ArrowRight | Key::Char('l') | Key::Char(' ') => {
                rows[cursor].step_action(PolicyActionStep::Next);
            }
            Key::Enter => return Ok(firewall_policy_profile_from_rows(&rows)),
            Key::Escape | Key::CtrlC => return Err(io::ErrorKind::Interrupted.into()),
            _ => {}
        }
    }
}

fn firewall_policy_rows(profiles: &FirewallPolicyEditorProfiles) -> Vec<FirewallPolicyEditorRow> {
    let mut rows = Vec::with_capacity(FIREWALL_POLICY_GROUPS.len());
    for group in FIREWALL_POLICY_GROUPS {
        rows.push(FirewallPolicyEditorRow::new(
            group,
            group.field.action(profiles.current),
            profiles
                .offered
                .iter()
                .map(|profile| group.field.action(*profile)),
        ));
    }
    rows
}

fn firewall_policy_profile_from_rows(rows: &[FirewallPolicyEditorRow]) -> NpmFirewallPolicyProfile {
    let mut profile = NpmFirewallPolicyProfile::default();
    for row in rows {
        row.group.field.set_action(&mut profile, row.action);
    }
    profile
}

fn format_firewall_policy_editor_frame(rows: &[FirewallPolicyEditorRow], cursor: usize) -> String {
    let mut frame = String::with_capacity(2_048);
    frame.push_str(&format!(
        "◆  {}\n",
        FIREWALL_POLICY_EDITOR_PROMPT.cyan().bold()
    ));
    frame.push_str(&format!("│  {}\n", FIREWALL_POLICY_EDITOR_HELP.dimmed()));
    frame.push_str("│\n");
    for (index, row) in rows.iter().enumerate() {
        let active = index == cursor;
        let title = if active {
            row.group.title.bold()
        } else {
            row.group.title.to_string()
        };
        let marker = if active {
            "›".cyan().bold()
        } else {
            " ".to_string()
        };
        frame.push_str(&format!("│  {marker} {title}\n"));
        frame.push_str(&format!("│    {}\n", row.group.detail.dimmed()));
        frame.push_str(&format!("│    {}\n", format_policy_action_options(row)));
        if index + 1 < rows.len() {
            frame.push_str("│\n");
        }
    }
    frame.push_str("└\n");
    frame
}

fn format_policy_action_options(row: &FirewallPolicyEditorRow) -> String {
    let mut rendered = String::with_capacity(48);
    for (index, action) in row.actions.iter().enumerate() {
        if index > 0 {
            rendered.push_str("  ");
        }
        let selected = *action == row.action;
        let symbol = if selected { "●" } else { "○" };
        let label = policy_action_label(*action);
        if selected {
            rendered.push_str(&format!("{} {}", symbol.cyan(), label.bold()));
        } else {
            rendered.push_str(&format!("{symbol} {label}"));
        }
    }
    rendered
}

fn policy_action_label(action: NpmFirewallPolicyAction) -> &'static str {
    match action {
        NpmFirewallPolicyAction::Block => "Block",
        NpmFirewallPolicyAction::Warn => "Warn only",
        NpmFirewallPolicyAction::Allow => "Allow",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn firewall_policy_rows_from_profile(
        current: NpmFirewallPolicyProfile,
        enforced: NpmFirewallPolicyProfile,
    ) -> Vec<FirewallPolicyEditorRow> {
        firewall_policy_rows(&FirewallPolicyEditorProfiles {
            current,
            offered: vec![enforced],
        })
    }

    #[test]
    fn firewall_policy_editor_frame_shows_every_policy_group_on_one_prompt() {
        let rows = firewall_policy_rows_from_profile(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        );

        let frame = format_firewall_policy_editor_frame(&rows, 0);
        let plain = console::strip_ansi_codes(&frame);

        assert!(plain.contains("Trusted public malicious advisories"));
        assert!(plain.contains("LPM Firewall AI-confirmed malware"));
        assert!(plain.contains("LPM Firewall dependency script approval policy"));
        assert!(plain.contains("LPM Firewall AI-agent control-surface policy"));
        assert!(plain.contains("Telemetry"));
        assert!(plain.contains("Critical vulnerabilities"));
        assert!(plain.contains("LPM Firewall AI-suspicious findings"));
    }

    fn row_for(
        rows: &[FirewallPolicyEditorRow],
        field: FirewallPolicyField,
    ) -> &FirewallPolicyEditorRow {
        rows.iter()
            .find(|row| row.group.field == field)
            .expect("every policy field must have an editor row")
    }

    #[test]
    fn firewall_policy_editor_places_telemetry_after_ai_agent_control_surface() {
        let fields: Vec<FirewallPolicyField> = FIREWALL_POLICY_GROUPS
            .iter()
            .map(|group| group.field)
            .collect();
        let agent = fields
            .iter()
            .position(|field| *field == FirewallPolicyField::LpmAiAgentControlSurface)
            .unwrap();

        assert_eq!(fields[agent + 1], FirewallPolicyField::LpmAiTelemetry);
    }

    #[test]
    fn firewall_policy_editor_defaults_telemetry_to_warn_and_offers_block() {
        let rows = firewall_policy_rows_from_profile(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        );
        let telemetry = row_for(&rows, FirewallPolicyField::LpmAiTelemetry);

        assert_eq!(
            telemetry.actions,
            [
                NpmFirewallPolicyAction::Block,
                NpmFirewallPolicyAction::Warn,
                NpmFirewallPolicyAction::Allow,
            ]
        );
        assert_eq!(telemetry.action, NpmFirewallPolicyAction::Warn);
    }

    #[test]
    fn firewall_policy_editor_defaults_dependency_script_policy_to_block() {
        let rows = firewall_policy_rows_from_profile(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        );
        let script_policy = row_for(&rows, FirewallPolicyField::LpmAiDependencyScriptPolicy);

        assert_eq!(
            script_policy.actions,
            [
                NpmFirewallPolicyAction::Block,
                NpmFirewallPolicyAction::Warn,
                NpmFirewallPolicyAction::Allow,
            ]
        );
        assert_eq!(script_policy.action, NpmFirewallPolicyAction::Block);
    }

    #[test]
    fn firewall_policy_editor_starts_telemetry_from_inherited_ai_suspicious_action() {
        let mut policies = toml::map::Map::new();
        policies.insert(
            crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("block".to_string()),
        );
        let mut npm = toml::map::Map::new();
        npm.insert(
            crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut top = toml::map::Map::new();
        top.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let profile =
            crate::npm_firewall_config::config_policy_profile(&GlobalConfig::from_table(top))
                .unwrap();

        let rows = firewall_policy_rows_from_profile(profile, profile);

        assert_eq!(
            row_for(&rows, FirewallPolicyField::LpmAiTelemetry).action,
            NpmFirewallPolicyAction::Block
        );
    }

    #[test]
    fn a_custom_profile_save_meets_the_managed_policy_before_the_forced_floor() {
        let temp = tempfile::tempdir().unwrap();
        crate::security_approval::test_support::with_test_env(temp.path(), || {
            std::fs::write(
                temp.path().join("managed-security-policy.toml"),
                "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
            )
            .unwrap();
            let config_path = temp.path().join("config.toml");
            let config = "force-security-floor = true\n\n[firewall]\nmode = \"enforce\"\n";
            std::fs::write(&config_path, config).unwrap();
            let looser_telemetry = NpmFirewallPolicyProfile {
                lpm_ai_telemetry: NpmFirewallPolicyAction::Warn,
                ..NpmFirewallPolicyProfile::default()
            };

            let message = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(apply_firewall_selection(
                    &config_path,
                    FirewallWizardSelection::CustomEnforce(looser_telemetry),
                    true,
                    "lpm config firewall",
                ))
                .unwrap_err()
                .to_string();

            assert!(
                message.contains("managed security policy")
                    && message
                        .contains("keeps `[firewall.npm.policies].lpm_ai_telemetry` at `block`"),
                "{message}"
            );
            assert!(!message.contains("force-security-floor"), "{message}");
            assert_eq!(
                crate::security_approval::test_support::guarded_attempts(),
                1
            );
            assert_eq!(std::fs::read_to_string(&config_path).unwrap(), config);
        });
    }

    fn offered_suspicious_actions(
        config: &str,
        local: &[(&str, &str)],
        managed: &str,
    ) -> Vec<NpmFirewallPolicyAction> {
        let temp = tempfile::tempdir().unwrap();
        crate::security_approval::test_support::with_test_env(temp.path(), || {
            crate::security_approval::persist_authorized_posture(
                &crate::security_approval::AuthorizedPosture {
                    firewall_mode: NpmFirewallMode::Enforce.as_str().to_string(),
                    firewall_policies: local
                        .iter()
                        .map(|(key, action)| ((*key).to_string(), (*action).to_string()))
                        .collect(),
                    ..crate::security_approval::AuthorizedPosture::default()
                },
            )
            .unwrap();
            std::fs::write(temp.path().join("managed-security-policy.toml"), managed).unwrap();
            let config_path = temp.path().join("config.toml");
            std::fs::write(&config_path, config).unwrap();

            let rows = firewall_policy_rows(&read_firewall_policy_profiles(&config_path).unwrap());

            row_for(&rows, FirewallPolicyField::LpmAiSuspicious)
                .actions
                .clone()
        })
    }

    #[test]
    fn the_editor_offers_the_local_action_a_save_is_measured_against() {
        let actions = offered_suspicious_actions(
            "[firewall]\nmode = \"enforce\"\n",
            &[("lpm_ai_suspicious", "block")],
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
        );

        assert!(
            actions.contains(&NpmFirewallPolicyAction::Block),
            "{actions:?}"
        );
    }

    #[test]
    fn the_editor_offers_a_managed_action_that_binds_once_enforce_is_chosen() {
        let actions = offered_suspicious_actions(
            "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"warn\"\n",
            &[],
            "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\n",
        );

        assert!(
            actions.contains(&NpmFirewallPolicyAction::Block),
            "{actions:?}"
        );
    }

    #[test]
    fn an_editor_save_retries_through_the_editor() {
        assert_eq!(
            firewall_selection_retry_command(FirewallWizardSelection::CustomEnforce(
                NpmFirewallPolicyProfile::default()
            )),
            "lpm config firewall"
        );
        assert_eq!(
            firewall_selection_retry_command(FirewallWizardSelection::Mode(
                NpmFirewallMode::Monitor
            )),
            "lpm config firewall --set monitor"
        );
    }

    #[test]
    fn every_editor_row_offers_the_action_installs_enforce() {
        let current = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: NpmFirewallPolicyAction::Warn,
            ..NpmFirewallPolicyProfile::default()
        };
        let enforced = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };

        let rows = firewall_policy_rows_from_profile(current, enforced);

        let suspicious = row_for(&rows, FirewallPolicyField::LpmAiSuspicious);
        assert_eq!(suspicious.action, NpmFirewallPolicyAction::Warn);
        assert!(
            suspicious.actions.contains(&NpmFirewallPolicyAction::Block),
            "{:?}",
            suspicious.actions
        );
    }

    #[test]
    fn firewall_policy_editor_round_trips_every_field_through_rows() {
        let profile = NpmFirewallPolicyProfile {
            trusted_public_malicious_advisories: NpmFirewallPolicyAction::Warn,
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Warn,
            lpm_ai_dependency_script_policy: NpmFirewallPolicyAction::Allow,
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Block,
            lpm_ai_telemetry: NpmFirewallPolicyAction::Block,
            lpm_ai_suspicious: NpmFirewallPolicyAction::Allow,
            critical_vulnerability: NpmFirewallPolicyAction::Block,
        };

        let rows = firewall_policy_rows_from_profile(profile, profile);

        assert_eq!(firewall_policy_profile_from_rows(&rows), profile);
    }

    #[test]
    fn firewall_policy_editor_orders_critical_vulnerability_actions_like_blocking_groups() {
        let rows = firewall_policy_rows_from_profile(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        );
        let critical = rows
            .iter()
            .find(|row| row.group.field == FirewallPolicyField::CriticalVulnerability)
            .expect("critical vulnerability row must exist");

        assert_eq!(
            critical.actions,
            [
                NpmFirewallPolicyAction::Block,
                NpmFirewallPolicyAction::Warn,
                NpmFirewallPolicyAction::Allow,
            ]
        );
        assert_eq!(critical.action, NpmFirewallPolicyAction::Warn);
    }

    #[test]
    fn firewall_policy_editor_defaults_ai_agent_control_surface_to_warn() {
        let rows = firewall_policy_rows_from_profile(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        );
        let ai_agent = rows
            .iter()
            .find(|row| row.group.field == FirewallPolicyField::LpmAiAgentControlSurface)
            .expect("AI-agent control-surface row must exist");

        assert_eq!(
            ai_agent.actions,
            [
                NpmFirewallPolicyAction::Block,
                NpmFirewallPolicyAction::Warn,
                NpmFirewallPolicyAction::Allow,
            ]
        );
        assert_eq!(ai_agent.action, NpmFirewallPolicyAction::Warn);
    }

    #[test]
    fn firewall_policy_editor_preserves_manual_ai_suspicious_block_action() {
        let manual_block = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: NpmFirewallPolicyAction::Block,
            ..NpmFirewallPolicyProfile::default()
        };
        let rows = firewall_policy_rows_from_profile(manual_block, manual_block);
        let ai_suspicious = rows
            .iter()
            .find(|row| row.group.field == FirewallPolicyField::LpmAiSuspicious)
            .expect("AI-suspicious row must exist");

        assert_eq!(ai_suspicious.action, NpmFirewallPolicyAction::Block);
        assert!(
            ai_suspicious
                .actions
                .contains(&NpmFirewallPolicyAction::Block)
        );
    }

    #[test]
    fn default_enforce_policy_without_existing_policy_table_does_not_persist_custom_table() {
        let cfg = toml::Value::Table(toml::map::Map::new());

        assert!(!should_persist_firewall_policy_profile(
            &cfg,
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        ));
    }

    #[test]
    fn default_enforce_policy_with_existing_policy_table_persists_to_reset_custom_values() {
        let mut policies = toml::map::Map::new();
        policies.insert(
            crate::npm_firewall_config::LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY.to_string(),
            toml::Value::String("allow".to_string()),
        );
        let mut npm = toml::map::Map::new();
        npm.insert(
            crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
            toml::Value::Table(policies),
        );
        let mut firewall = toml::map::Map::new();
        firewall.insert(
            crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
        let mut top = toml::map::Map::new();
        top.insert(
            FIREWALL_CONFIG_SECTION.to_string(),
            toml::Value::Table(firewall),
        );
        let cfg = toml::Value::Table(top);

        assert!(should_persist_firewall_policy_profile(
            &cfg,
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        ));
    }

    #[test]
    fn default_enforce_policy_persists_to_replace_an_approved_custom_profile() {
        let cfg = toml::Value::Table(toml::map::Map::new());
        let approved = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Allow,
            ..NpmFirewallPolicyProfile::default()
        };

        assert!(should_persist_firewall_policy_profile(
            &cfg,
            NpmFirewallPolicyProfile::default(),
            approved,
        ));
    }
}
