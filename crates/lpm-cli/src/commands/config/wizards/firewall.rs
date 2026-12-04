use super::prelude::*;
use crate::npm_firewall_config::policy_key_title;
use console::{Key, Term};
use lpm_registry::client::{
    NpmFirewallPolicyAction, NpmFirewallPolicyKey, NpmFirewallPolicyProfile,
};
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
    "Use ↑/↓ to move, ←/→ to change, Tab to open or close a group, Enter to save, Esc to cancel.";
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
    crate::npm_firewall_config::config_mode(&GlobalConfig { table })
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
    let policies_table = firewall_policies_table_mut(cfg)?;
    policies_table.remove(crate::npm_firewall_config::LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY);
    for key in crate::npm_firewall_config::POLICY_DISPLAY_ORDER {
        match profile.action(key) {
            Some(action) => {
                policies_table.insert(key.as_str().to_string(), policy_action_value(action));
            }
            None => {
                policies_table.remove(key.as_str());
            }
        }
    }
    Ok(())
}

/// `[firewall.npm.policies]` in `cfg`, created with its parent tables where
/// missing, refusing to replace any of them that isn't a table.
fn firewall_policies_table_mut(
    cfg: &mut GlobalConfig,
) -> Result<&mut toml::map::Map<String, toml::Value>, LpmError> {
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
    npm_table
        .entry(crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| LpmError::Config("`firewall.npm.policies` is not a TOML table".to_string()))
}

/// Sets one `[firewall.npm.policies]` key, as `lpm config set` does, or with
/// no `action` leaves an optional key to its parent, as `lpm config delete`
/// does. A key left to its parent leaves the approved posture too, since a
/// category a table leaves out keeps the action the posture sets for it. The
/// profile installs run afterwards must pass a managed security policy and
/// the forced floor, and what it loosens against the approved posture needs
/// approval, which signs it; the firewall mode stays as it is.
///
/// Returns whether there was anything to change: always for a set, and for a
/// removal whether `config.toml` or the local approved posture set the key.
pub(in crate::commands::config) async fn apply_firewall_policy_setting(
    config_path: &std::path::Path,
    key: NpmFirewallPolicyKey,
    action: Option<NpmFirewallPolicyAction>,
    json_output: bool,
    proposed_command: &str,
) -> Result<bool, LpmError> {
    debug_assert!(
        action.is_some() || key.is_optional(),
        "only an optional key can be left to its parent"
    );
    update_config(config_path, |config| {
        let mut after = GlobalConfig::from_value(toml::Value::Table(config.table().clone()))?;
        let in_config = match action {
            Some(action) => {
                let policies = firewall_policies_table_mut(&mut after)?;
                if key == NpmFirewallPolicyKey::LpmAiSuspicious {
                    policies.remove(
                        crate::npm_firewall_config::LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY,
                    );
                }
                policies.insert(key.as_str().to_string(), policy_action_value(action));
                true
            }
            None => super::super::io::remove_config_value_at_path(
                after.table_mut(),
                &format!(
                    "{FIREWALL_CONFIG_SECTION}.{}.{}.{}",
                    crate::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION,
                    crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION,
                    key.as_str()
                ),
            ),
        };
        if action.is_none()
            && !in_config
            && crate::security_approval::load_authorized_posture()?
                .firewall_policy_profile()
                .action(key)
                .is_none()
        {
            return Ok((false, false));
        }

        let effective = crate::security_approval::load_effective_authorized_posture()?;
        let base = crate::npm_firewall_config::PolicyTableBase::of_posture(&effective);
        let mut requested = crate::npm_firewall_config::config_policy_request_over(&after, base)?
            .unwrap_or(base.tableless);
        let local_base = super::super::io::local_policy_table_base()?;
        let mut local_requested =
            crate::npm_firewall_config::config_policy_request_over(&after, local_base)?
                .unwrap_or(local_base.tableless);
        if action.is_none() {
            // Installs run a managed policy's profile as written, so only a
            // base the local posture gives loses the key with it.
            if !matches!(
                effective.sources.firewall_policies,
                crate::security_approval::PostureSourceKind::ManagedPolicy
            ) {
                requested.clear_action(key);
            }
            local_requested.clear_action(key);
        }
        crate::security_floor::reject_firewall_policy_set(config, &requested, &local_requested)?;
        let requested_mode = crate::npm_firewall_config::runtime_request_mode(config)?.map_or_else(
            || effective.posture.firewall_mode(),
            |request| request.mode(),
        );
        crate::security_approval::authorize_persistent_npm_firewall_policy_table(
            &requested,
            &local_requested,
            requested_mode,
            json_output,
            proposed_command,
        )?;
        *config = after;
        Ok((true, true))
    })
    .await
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
                "policies": crate::npm_firewall_config::policy_profile_entries(&profile),
            });
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "firewall": firewall,
            }))
            .unwrap()
        );
    } else {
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

/// The keys that fold under one parent row of the policy editor and follow
/// that parent while unset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FirewallPolicySection {
    parent: NpmFirewallPolicyKey,
    members: &'static [NpmFirewallPolicyKey],
    noun: &'static str,
}

const FIREWALL_POLICY_SECTIONS: [FirewallPolicySection; 2] = [
    FirewallPolicySection {
        parent: NpmFirewallPolicyKey::LpmAiConfirmedMalware,
        members: &NpmFirewallPolicyKey::AI_MALWARE_TYPES,
        noun: "types",
    },
    FirewallPolicySection {
        parent: NpmFirewallPolicyKey::LpmPolicyBlocks,
        members: &NpmFirewallPolicyKey::POLICY_BLOCK_CATEGORIES,
        noun: "rules",
    },
];

fn section_with_member(key: NpmFirewallPolicyKey) -> Option<usize> {
    FIREWALL_POLICY_SECTIONS
        .iter()
        .position(|section| section.members.contains(&key))
}

fn section_headed_by(key: NpmFirewallPolicyKey) -> Option<usize> {
    FIREWALL_POLICY_SECTIONS
        .iter()
        .position(|section| section.parent == key)
}

/// The line under a row's title; the rows a section folds have none.
fn policy_key_detail(key: NpmFirewallPolicyKey) -> &'static str {
    use NpmFirewallPolicyKey as Key;
    match key {
        Key::TrustedPublicMaliciousAdvisories => "OSV / OpenSSF / GHSA",
        Key::LpmAiConfirmedMalware => {
            "Malware LPM Firewall's AI review confirmed; each type follows this unless set"
        }
        Key::LpmPolicyBlocks => {
            "Blocks a review rule requires although the AI review found no malware intent"
        }
        Key::LpmAiDependencyScriptPolicy => {
            "Install-lifecycle code that widens the project's dependency install-script approvals without explicit approval"
        }
        Key::LpmAiAgentControlSurface => {
            "Silent install-lifecycle writes into foreign or broad AI-agent control surfaces"
        }
        Key::LpmAiTelemetry => {
            "Packages that send usage or machine details to their publisher or an analytics service by default (default warn; choose Block to stop these installs)"
        }
        Key::CriticalVulnerability => "Legitimate package risk without malicious author intent",
        Key::LpmAiSuspicious => "AI-reviewed suspicious findings without confirmed malware intent",
        _ => "",
    }
}

fn default_policy_actions(key: NpmFirewallPolicyKey) -> &'static [NpmFirewallPolicyAction] {
    if key == NpmFirewallPolicyKey::LpmAiSuspicious {
        &WARN_ALLOW_ACTIONS
    } else {
        &BLOCK_WARN_ALLOW_ACTIONS
    }
}

/// One key of the policy editor and the choices it cycles through. A `None`
/// choice leaves an optional key to its parent.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FirewallPolicyEditorRow {
    key: NpmFirewallPolicyKey,
    choice: Option<NpmFirewallPolicyAction>,
    choices: Vec<Option<NpmFirewallPolicyAction>>,
}

impl FirewallPolicyEditorRow {
    fn new(
        key: NpmFirewallPolicyKey,
        choice: Option<NpmFirewallPolicyAction>,
        offered: impl IntoIterator<Item = NpmFirewallPolicyAction>,
    ) -> Self {
        let default_actions = default_policy_actions(key);
        let mut actions = Vec::with_capacity(default_actions.len() + 1);
        actions.extend_from_slice(default_actions);
        for candidate in choice.into_iter().chain(offered) {
            if !actions.contains(&candidate) {
                insert_missing_policy_action(&mut actions, candidate);
            }
        }
        let mut choices = Vec::with_capacity(actions.len() + 1);
        if key.is_optional() {
            choices.push(None);
        }
        choices.extend(actions.into_iter().map(Some));
        Self {
            key,
            choice,
            choices,
        }
    }

    fn step_choice(&mut self, step: PolicyActionStep) {
        let Some(current_index) = self
            .choices
            .iter()
            .position(|candidate| *candidate == self.choice)
        else {
            return;
        };
        let next_index = match step {
            PolicyActionStep::Previous => {
                if current_index == 0 {
                    self.choices.len() - 1
                } else {
                    current_index - 1
                }
            }
            PolicyActionStep::Next => {
                let next = current_index + 1;
                if next == self.choices.len() { 0 } else { next }
            }
        };
        self.choice = self.choices[next_index];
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
    let mut editor = FirewallPolicyEditor::new(&profiles);
    let mut previous_line_count = 0;

    loop {
        let (height, width) = term.size();
        let frame = editor.frame(usize::from(height), usize::from(width));
        super::editor::draw_frame(term, &frame, &mut previous_line_count)?;

        match term.read_key()? {
            Key::ArrowUp | Key::Char('k') => editor.move_cursor(CursorMove::Up),
            Key::ArrowDown | Key::Char('j') => editor.move_cursor(CursorMove::Down),
            Key::ArrowLeft | Key::Char('h') => editor.step_choice(PolicyActionStep::Previous),
            Key::ArrowRight | Key::Char('l') | Key::Char(' ') => {
                editor.step_choice(PolicyActionStep::Next);
            }
            Key::Tab => editor.toggle_section(),
            Key::Enter => return Ok(editor.profile()),
            Key::Escape | Key::CtrlC => return Err(io::ErrorKind::Interrupted.into()),
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CursorMove {
    Up,
    Down,
}

/// The policy editor: one row per policy key, in the order `lpm config`
/// shows them, with each section's rows folded under its parent until Tab
/// opens it.
#[derive(Clone, Debug)]
struct FirewallPolicyEditor {
    rows: Vec<FirewallPolicyEditorRow>,
    expanded: [bool; FIREWALL_POLICY_SECTIONS.len()],
    cursor: usize,
    /// The first body line shown while the frame is taller than the terminal.
    scroll: usize,
}

impl FirewallPolicyEditor {
    fn new(profiles: &FirewallPolicyEditorProfiles) -> Self {
        let rows = crate::npm_firewall_config::POLICY_DISPLAY_ORDER
            .into_iter()
            .map(|key| {
                FirewallPolicyEditorRow::new(
                    key,
                    profiles.current.action(key),
                    profiles
                        .offered
                        .iter()
                        .filter_map(|profile| profile.action(key)),
                )
            })
            .collect();
        Self {
            rows,
            expanded: [false; FIREWALL_POLICY_SECTIONS.len()],
            cursor: 0,
            scroll: 0,
        }
    }

    fn is_visible(&self, index: usize) -> bool {
        section_with_member(self.rows[index].key).is_none_or(|section| self.expanded[section])
    }

    fn move_cursor(&mut self, direction: CursorMove) {
        let count = self.rows.len();
        let mut index = self.cursor;
        loop {
            index = match direction {
                CursorMove::Up => (index + count - 1) % count,
                CursorMove::Down => (index + 1) % count,
            };
            if self.is_visible(index) {
                self.cursor = index;
                return;
            }
        }
    }

    /// Opens or closes the section the cursor's row heads or belongs to.
    /// Closing it from one of its rows moves the cursor to the parent row.
    fn toggle_section(&mut self) {
        let key = self.rows[self.cursor].key;
        let Some(section) = section_headed_by(key).or_else(|| section_with_member(key)) else {
            return;
        };
        self.expanded[section] = !self.expanded[section];
        if !self.is_visible(self.cursor) {
            let parent = FIREWALL_POLICY_SECTIONS[section].parent;
            if let Some(index) = self.rows.iter().position(|row| row.key == parent) {
                self.cursor = index;
            }
        }
    }

    fn step_choice(&mut self, step: PolicyActionStep) {
        self.rows[self.cursor].step_choice(step);
    }

    fn profile(&self) -> NpmFirewallPolicyProfile {
        let mut profile = NpmFirewallPolicyProfile::default();
        for row in &self.rows {
            match row.choice {
                Some(action) => profile.set_action(row.key, action),
                None => profile.clear_action(row.key),
            }
        }
        profile
    }

    /// The editor as a terminal `height` rows tall and `width` columns wide
    /// shows it. A frame taller than the terminal shows the part around the
    /// cursor, since redrawing can't clear lines that scrolled away.
    fn frame(&mut self, height: usize, width: usize) -> String {
        let body = self.body_lines();
        let mut frame = String::with_capacity(2_048 + body.lines.len() * 96);
        let prompt = format!("◆  {}", FIREWALL_POLICY_EDITOR_PROMPT.cyan().bold());
        let help = format!("│  {}", FIREWALL_POLICY_EDITOR_HELP.dimmed());
        // The prompt and help as they wrap, the blank and closing lines, and
        // the row the cursor rests on after the frame.
        let chrome = terminal_rows(&prompt, width) + terminal_rows(&help, width) + 3;
        let available = height.saturating_sub(chrome);
        frame.push_str(&prompt);
        frame.push('\n');
        frame.push_str(&help);
        frame.push('\n');
        frame.push_str("│\n");
        let shown = visible_body_lines(
            &body.lines,
            body.cursor.clone(),
            &mut self.scroll,
            available,
            width,
        );
        let clipped = shown.start > 0 || shown.end < body.lines.len();
        if clipped {
            frame.push_str(if shown.start > 0 {
                "│  ↑ more\n"
            } else {
                "│\n"
            });
        }
        for line in &body.lines[shown.clone()] {
            frame.push_str(line);
            frame.push('\n');
        }
        if clipped {
            frame.push_str(if shown.end < body.lines.len() {
                "│  ↓ more\n"
            } else {
                "│\n"
            });
        }
        frame.push_str("└\n");
        frame
    }

    fn body_lines(&self) -> EditorBody {
        let profile = self.profile();
        let mut lines = Vec::with_capacity(self.rows.len() * 4);
        let mut cursor = 0..0;
        let mut first = true;
        for (index, row) in self.rows.iter().enumerate() {
            if !self.is_visible(index) {
                continue;
            }
            let active = index == self.cursor;
            let marker = if active {
                "›".cyan().bold()
            } else {
                " ".to_string()
            };
            if let Some(section) = section_with_member(row.key) {
                let start = lines.len();
                lines.push(format!(
                    "│    {marker} {}",
                    format_member_row(row, active, member_title_width(section), &profile)
                ));
                if active {
                    cursor = start..lines.len();
                }
                continue;
            }
            if !first {
                lines.push("│".to_string());
            }
            first = false;
            let start = lines.len();
            let title = policy_key_title(row.key);
            let title = if active {
                title.bold()
            } else {
                title.to_string()
            };
            let summary = section_headed_by(row.key)
                .map(|section| format!("  {}", self.section_summary(section).dimmed()))
                .unwrap_or_default();
            lines.push(format!("│  {marker} {title}{summary}"));
            lines.push(format!("│    {}", policy_key_detail(row.key).dimmed()));
            lines.push(format!("│    {}", format_row_choices(row, &profile)));
            if active {
                cursor = start..lines.len();
            }
        }
        EditorBody { lines, cursor }
    }

    fn section_summary(&self, section: usize) -> String {
        let members = FIREWALL_POLICY_SECTIONS[section].members;
        let set = self
            .rows
            .iter()
            .filter(|row| members.contains(&row.key) && row.choice.is_some())
            .count();
        let arrow = if self.expanded[section] { "▾" } else { "▸" };
        let noun = FIREWALL_POLICY_SECTIONS[section].noun;
        if set == 0 {
            format!("{arrow} {} {noun}", members.len())
        } else {
            format!("{arrow} {} {noun} · {set} set", members.len())
        }
    }
}

struct EditorBody {
    lines: Vec<String>,
    /// The lines of the row the cursor is on.
    cursor: std::ops::Range<usize>,
}

/// The body lines to show in `available` terminal rows `width` columns wide:
/// all of them when they fit, otherwise a window that keeps the cursor's
/// lines in view, moved from `scroll` as little as it can be, with a row
/// above and below it for the more-lines markers.
fn visible_body_lines(
    lines: &[String],
    cursor: std::ops::Range<usize>,
    scroll: &mut usize,
    available: usize,
    width: usize,
) -> std::ops::Range<usize> {
    let heights: Vec<usize> = lines
        .iter()
        .map(|line| terminal_rows(line, width))
        .collect();
    if heights.iter().sum::<usize>() <= available {
        *scroll = 0;
        return 0..lines.len();
    }
    let capacity = available.saturating_sub(2).max(1);
    let mut start = (*scroll).min(cursor.start);
    let mut through_cursor: usize = heights[start..cursor.end].iter().sum();
    while start < cursor.start && through_cursor > capacity {
        through_cursor -= heights[start];
        start += 1;
    }
    let mut end = start;
    let mut used = 0;
    while end < lines.len() && used + heights[end] <= capacity {
        used += heights[end];
        end += 1;
    }
    *scroll = start;
    start..end.max(cursor.end)
}

fn terminal_rows(line: &str, width: usize) -> usize {
    console::measure_text_width(line).saturating_sub(1) / width.max(1) + 1
}

/// The widest title among a section's rows, so their choices line up.
fn member_title_width(section: usize) -> usize {
    FIREWALL_POLICY_SECTIONS[section]
        .members
        .iter()
        .map(|key| console::measure_text_width(policy_key_title(*key)))
        .max()
        .unwrap_or(0)
}

fn format_member_row(
    row: &FirewallPolicyEditorRow,
    active: bool,
    title_width: usize,
    profile: &NpmFirewallPolicyProfile,
) -> String {
    let title = policy_key_title(row.key);
    let padding = " ".repeat(title_width.saturating_sub(console::measure_text_width(title)) + 2);
    let title = if active {
        title.bold()
    } else {
        title.to_string()
    };
    let choice = choice_label(row, row.choice, profile);
    let choice = match (active, row.choice) {
        (true, _) => format!("‹ {} ›", choice.cyan().bold()),
        (false, Some(_)) => choice.bold(),
        (false, None) => choice.dimmed(),
    };
    format!("{title}{padding}{choice}")
}

fn format_row_choices(row: &FirewallPolicyEditorRow, profile: &NpmFirewallPolicyProfile) -> String {
    let mut rendered = String::with_capacity(96);
    for (index, choice) in row.choices.iter().enumerate() {
        if index > 0 {
            rendered.push_str("  ");
        }
        let label = choice_label(row, *choice, profile);
        if *choice == row.choice {
            rendered.push_str(&format!("{} {}", "●".cyan(), label.bold()));
        } else {
            rendered.push_str(&format!("○ {label}"));
        }
    }
    rendered
}

/// `choice` as the editor names it: an action, or for an optional key left
/// unset the parent it follows and what that parent does now.
fn choice_label(
    row: &FirewallPolicyEditorRow,
    choice: Option<NpmFirewallPolicyAction>,
    profile: &NpmFirewallPolicyProfile,
) -> String {
    match (choice, row.key.parent()) {
        (Some(action), _) => policy_action_label(action).to_string(),
        (None, Some(parent)) => format!(
            "Same as {} ({})",
            policy_key_title(parent),
            policy_action_label(profile.effective_action(parent))
        ),
        (None, None) => unreachable!("only an optional key offers to follow its parent"),
    }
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
    use NpmFirewallPolicyAction::{Allow, Block, Warn};
    use NpmFirewallPolicyKey as PolicyKey;

    const TALL: usize = 500;
    const WIDE: usize = 500;

    fn editor_for(
        current: NpmFirewallPolicyProfile,
        enforced: NpmFirewallPolicyProfile,
    ) -> FirewallPolicyEditor {
        FirewallPolicyEditor::new(&FirewallPolicyEditorProfiles {
            current,
            offered: vec![enforced],
        })
    }

    fn default_editor() -> FirewallPolicyEditor {
        editor_for(
            NpmFirewallPolicyProfile::default(),
            NpmFirewallPolicyProfile::default(),
        )
    }

    fn plain_frame(editor: &mut FirewallPolicyEditor, height: usize, width: usize) -> String {
        console::strip_ansi_codes(&editor.frame(height, width)).into_owned()
    }

    fn row_for(editor: &FirewallPolicyEditor, key: PolicyKey) -> &FirewallPolicyEditorRow {
        editor
            .rows
            .iter()
            .find(|row| row.key == key)
            .expect("every policy key must have an editor row")
    }

    fn move_cursor_to(editor: &mut FirewallPolicyEditor, key: PolicyKey) {
        for _ in 0..editor.rows.len() {
            if editor.rows[editor.cursor].key == key {
                return;
            }
            editor.move_cursor(CursorMove::Down);
        }
        panic!("{key:?} is not visible");
    }

    fn choices(row: &FirewallPolicyEditorRow) -> Vec<Option<NpmFirewallPolicyAction>> {
        row.choices.clone()
    }

    #[test]
    fn the_editor_has_a_row_for_every_policy_key() {
        let editor = default_editor();

        let keys: Vec<PolicyKey> = editor.rows.iter().map(|row| row.key).collect();

        assert_eq!(keys, crate::npm_firewall_config::POLICY_DISPLAY_ORDER);
    }

    #[test]
    fn the_editor_opens_with_every_section_folded_under_its_parent() {
        let frame = plain_frame(&mut default_editor(), TALL, WIDE);

        for title in [
            "Trusted public malicious advisories",
            "AI-confirmed malware  ▸ 12 types",
            "Policy blocks  ▸ 5 rules",
            "LPM Firewall dependency script approval policy",
            "LPM Firewall AI-agent control-surface policy",
            "Telemetry",
            "Critical vulnerabilities",
            "LPM Firewall AI-suspicious findings",
        ] {
            assert!(frame.contains(title), "{title}\n{frame}");
        }
        assert!(!frame.contains("Remote code execution"), "{frame}");
        assert!(!frame.contains("Policy · Review rule"), "{frame}");
        assert!(frame.contains("Tab to open or close a group"), "{frame}");
    }

    #[test]
    fn tab_opens_a_section_and_its_unset_rows_follow_the_parent() {
        let mut editor = default_editor();
        move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);

        editor.toggle_section();
        let frame = plain_frame(&mut editor, TALL, WIDE);

        assert!(
            frame.contains("AI-confirmed malware  ▾ 12 types"),
            "{frame}"
        );
        for key in PolicyKey::AI_MALWARE_TYPES {
            let line = frame
                .lines()
                .find(|line| line.contains(policy_key_title(key)))
                .unwrap_or_else(|| panic!("{key:?} row is missing\n{frame}"));
            assert!(
                line.ends_with("Same as AI-confirmed malware (Block)"),
                "{line}"
            );
        }
        assert!(!frame.contains("Policy · Review rule"), "{frame}");
    }

    #[test]
    fn the_site_labels_name_every_category_and_malware_type() {
        let titles: Vec<&str> = PolicyKey::POLICY_BLOCK_CATEGORIES
            .into_iter()
            .chain(PolicyKey::AI_MALWARE_TYPES)
            .map(policy_key_title)
            .collect();

        assert_eq!(
            titles,
            [
                "Policy · Credential sent to publisher",
                "Policy · Unreviewed code",
                "Policy · Acts for publisher",
                "Policy · Sends user data",
                "Policy · Review rule",
                "Remote code execution",
                "Remote payload execution",
                "Credential exfiltration",
                "Data exfiltration",
                "Install hook abuse",
                "Protestware",
                "Crypto miner",
                "Typosquat",
                "Persistence",
                "Destructive action",
                "Dependency confusion",
                "Other malware",
            ]
        );
    }

    #[test]
    fn an_unset_policy_category_names_the_action_it_inherits_through_policy_blocks() {
        let mut editor = editor_for(
            NpmFirewallPolicyProfile {
                lpm_ai_confirmed_malware: Warn,
                ..NpmFirewallPolicyProfile::default()
            },
            NpmFirewallPolicyProfile::default(),
        );
        move_cursor_to(&mut editor, PolicyKey::LpmPolicyBlocks);
        editor.toggle_section();

        let frame = plain_frame(&mut editor, TALL, WIDE);

        assert!(
            frame.contains(
                "● Same as AI-confirmed malware (Warn only)  ○ Block  ○ Warn only  ○ Allow"
            ),
            "{frame}"
        );
        assert!(
            frame
                .lines()
                .any(|line| line.contains("Policy · Review rule")
                    && line.ends_with("Same as Policy blocks (Warn only)")),
            "{frame}"
        );
    }

    #[test]
    fn a_follow_label_tracks_the_parent_as_it_changes() {
        let mut editor = default_editor();
        move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);
        editor.toggle_section();

        editor.step_choice(PolicyActionStep::Next);
        let frame = plain_frame(&mut editor, TALL, WIDE);

        assert!(
            frame.lines().any(|line| line.contains("Typosquat")
                && line.ends_with("Same as AI-confirmed malware (Warn only)")),
            "{frame}"
        );
    }

    #[test]
    fn a_category_cycles_from_following_its_parent_through_every_action() {
        let mut editor = default_editor();
        move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);
        editor.toggle_section();
        move_cursor_to(&mut editor, PolicyKey::LpmAiMalwareTyposquat);

        let mut seen = vec![editor.rows[editor.cursor].choice];
        for _ in 0..4 {
            editor.step_choice(PolicyActionStep::Next);
            seen.push(editor.rows[editor.cursor].choice);
        }

        assert_eq!(seen, [None, Some(Block), Some(Warn), Some(Allow), None]);
        editor.step_choice(PolicyActionStep::Previous);
        assert_eq!(editor.rows[editor.cursor].choice, Some(Allow));
    }

    #[test]
    fn the_cursor_skips_folded_rows_and_closing_from_a_row_returns_to_its_parent() {
        let mut editor = default_editor();
        move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);

        editor.move_cursor(CursorMove::Down);
        assert_eq!(editor.rows[editor.cursor].key, PolicyKey::LpmPolicyBlocks);

        editor.move_cursor(CursorMove::Up);
        editor.toggle_section();
        editor.move_cursor(CursorMove::Down);
        assert_eq!(
            editor.rows[editor.cursor].key,
            PolicyKey::LpmAiMalwareRemoteCodeExecution
        );

        editor.move_cursor(CursorMove::Down);
        editor.toggle_section();
        assert_eq!(
            editor.rows[editor.cursor].key,
            PolicyKey::LpmAiConfirmedMalware
        );
        assert!(!editor.expanded[0]);
    }

    #[test]
    fn a_folded_section_counts_the_rows_set_apart_from_their_parent() {
        let mut editor = editor_for(
            NpmFirewallPolicyProfile {
                lpm_ai_malware_typosquat: Some(Warn),
                lpm_ai_malware_protestware: Some(Block),
                ..NpmFirewallPolicyProfile::default()
            },
            NpmFirewallPolicyProfile::default(),
        );

        let frame = plain_frame(&mut editor, TALL, WIDE);

        assert!(
            frame.contains("AI-confirmed malware  ▸ 12 types · 2 set"),
            "{frame}"
        );
    }

    #[test]
    fn the_editor_saves_unset_rows_unset_and_set_rows_as_set() {
        let profile = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: Warn,
            lpm_policy_unreviewed_code: Some(Allow),
            lpm_ai_malware_typosquat: Some(Warn),
            ..NpmFirewallPolicyProfile::default()
        };

        let editor = editor_for(profile, profile);

        assert_eq!(editor.profile(), profile);
        assert_eq!(editor.profile().lpm_policy_blocks, None);
    }

    #[test]
    fn firewall_policy_editor_round_trips_every_key_through_rows() {
        let mut profile = NpmFirewallPolicyProfile::default();
        for (index, key) in PolicyKey::ALL.into_iter().enumerate() {
            profile.set_action(key, [Allow, Warn, Block][index % 3]);
        }

        let editor = editor_for(profile, profile);

        assert_eq!(editor.profile(), profile);
    }

    #[test]
    fn a_frame_taller_than_the_terminal_keeps_the_cursor_row_in_view() {
        let mut editor = default_editor();
        move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);
        editor.toggle_section();
        move_cursor_to(&mut editor, PolicyKey::LpmAiSuspicious);
        let height = 20;

        let frame = plain_frame(&mut editor, height, 200);

        assert!(frame.lines().count() < height, "{frame}");
        assert!(
            frame.contains("› LPM Firewall AI-suspicious findings"),
            "{frame}"
        );
        assert!(frame.contains("↑ more"), "{frame}");
        assert!(frame.ends_with("└\n"), "{frame}");

        editor.move_cursor(CursorMove::Down);
        let wrapped = plain_frame(&mut editor, height, 200);
        assert!(
            wrapped.contains("› Trusted public malicious advisories"),
            "{wrapped}"
        );
        assert!(wrapped.contains("↓ more"), "{wrapped}");
    }

    #[test]
    fn every_frame_fits_the_terminal_rows_it_wraps_to() {
        for (height, width) in [(25, 80), (24, 80), (25, 60), (30, 40), (12, 120)] {
            let mut editor = default_editor();
            move_cursor_to(&mut editor, PolicyKey::LpmAiConfirmedMalware);
            editor.toggle_section();
            move_cursor_to(&mut editor, PolicyKey::LpmPolicyBlocks);
            editor.toggle_section();
            for _ in 0..editor.rows.len() + 1 {
                let frame = plain_frame(&mut editor, height, width);
                let rows: usize = frame.lines().map(|line| terminal_rows(line, width)).sum();
                assert!(
                    rows < height,
                    "{rows} rows at {height}x{width} leave no row for the cursor:\n{frame}"
                );
                let cursor = editor.rows[editor.cursor].key;
                assert!(
                    frame.contains(&format!("› {}", policy_key_title(cursor))),
                    "{cursor:?} at {height}x{width}:\n{frame}"
                );
                editor.move_cursor(CursorMove::Down);
            }
        }
    }

    #[test]
    fn the_window_moves_only_as_far_as_the_cursor_needs() {
        let lines: Vec<String> = (0..30).map(|index| format!("line {index}")).collect();
        let mut scroll = 0;

        assert_eq!(visible_body_lines(&lines, 3..4, &mut scroll, 12, 80), 0..10);
        assert_eq!(
            visible_body_lines(&lines, 12..13, &mut scroll, 12, 80),
            3..13
        );
        assert_eq!(scroll, 3);
        assert_eq!(visible_body_lines(&lines, 8..9, &mut scroll, 12, 80), 3..13);
        assert_eq!(visible_body_lines(&lines, 1..2, &mut scroll, 12, 80), 1..11);
        assert_eq!(visible_body_lines(&lines, 1..2, &mut scroll, 40, 80), 0..30);
        assert_eq!(scroll, 0);
    }

    #[test]
    fn the_window_counts_a_wrapped_line_as_the_rows_it_takes() {
        let mut lines: Vec<String> = (0..10).map(|index| format!("line {index}")).collect();
        lines[1] = "x".repeat(25);
        let mut scroll = 0;

        assert_eq!(visible_body_lines(&lines, 0..1, &mut scroll, 6, 10), 0..2);
    }

    #[test]
    fn firewall_policy_editor_places_telemetry_after_ai_agent_control_surface() {
        let order = crate::npm_firewall_config::POLICY_DISPLAY_ORDER;
        let agent = order
            .iter()
            .position(|key| *key == PolicyKey::LpmAiAgentControlSurface)
            .unwrap();

        assert_eq!(order[agent + 1], PolicyKey::LpmAiTelemetry);
    }

    #[test]
    fn firewall_policy_editor_defaults_telemetry_to_warn_and_offers_block() {
        let editor = default_editor();
        let telemetry = row_for(&editor, PolicyKey::LpmAiTelemetry);

        assert_eq!(choices(telemetry), [Some(Block), Some(Warn), Some(Allow)]);
        assert_eq!(telemetry.choice, Some(Warn));
    }

    #[test]
    fn firewall_policy_editor_defaults_dependency_script_policy_to_block() {
        let editor = default_editor();
        let script_policy = row_for(&editor, PolicyKey::LpmAiDependencyScriptPolicy);

        assert_eq!(
            choices(script_policy),
            [Some(Block), Some(Warn), Some(Allow)]
        );
        assert_eq!(script_policy.choice, Some(Block));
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

        let editor = editor_for(profile, profile);

        assert_eq!(
            row_for(&editor, PolicyKey::LpmAiTelemetry).choice,
            Some(Block)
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
                lpm_ai_telemetry: Warn,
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

    fn offered_choices(
        config: &str,
        local: &[(&str, &str)],
        managed: &str,
        key: PolicyKey,
    ) -> Vec<Option<NpmFirewallPolicyAction>> {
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

            let editor =
                FirewallPolicyEditor::new(&read_firewall_policy_profiles(&config_path).unwrap());

            choices(row_for(&editor, key))
        })
    }

    #[test]
    fn the_editor_offers_the_local_action_a_save_is_measured_against() {
        let choices = offered_choices(
            "[firewall]\nmode = \"enforce\"\n",
            &[("lpm_ai_suspicious", "block")],
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
            PolicyKey::LpmAiSuspicious,
        );

        assert!(choices.contains(&Some(Block)), "{choices:?}");
    }

    #[test]
    fn the_editor_offers_a_managed_action_that_binds_once_enforce_is_chosen() {
        let choices = offered_choices(
            "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"warn\"\n",
            &[],
            "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\n",
            PolicyKey::LpmAiSuspicious,
        );

        assert!(choices.contains(&Some(Block)), "{choices:?}");
    }

    #[test]
    fn the_editor_opens_on_a_category_the_approved_posture_sets() {
        let temp = tempfile::tempdir().unwrap();
        crate::security_approval::test_support::with_test_env(temp.path(), || {
            crate::security_approval::persist_authorized_posture(
                &crate::security_approval::AuthorizedPosture {
                    firewall_mode: NpmFirewallMode::Enforce.as_str().to_string(),
                    firewall_policies: std::collections::BTreeMap::from([
                        ("lpm_ai_confirmed_malware".to_string(), "allow".to_string()),
                        ("lpm_ai_malware_typosquat".to_string(), "block".to_string()),
                    ]),
                    ..crate::security_approval::AuthorizedPosture::default()
                },
            )
            .unwrap();
            let config_path = temp.path().join("config.toml");
            std::fs::write(
                &config_path,
                "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_confirmed_malware = \"allow\"\n",
            )
            .unwrap();

            let editor =
                FirewallPolicyEditor::new(&read_firewall_policy_profiles(&config_path).unwrap());

            assert_eq!(
                row_for(&editor, PolicyKey::LpmAiConfirmedMalware).choice,
                Some(Allow)
            );
            assert_eq!(
                row_for(&editor, PolicyKey::LpmAiMalwareTyposquat).choice,
                Some(Block)
            );
            assert_eq!(
                row_for(&editor, PolicyKey::LpmAiMalwareProtestware).choice,
                None
            );
        });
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
            lpm_ai_suspicious: Warn,
            ..NpmFirewallPolicyProfile::default()
        };
        let enforced = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: Block,
            ..NpmFirewallPolicyProfile::default()
        };

        let editor = editor_for(current, enforced);

        let suspicious = row_for(&editor, PolicyKey::LpmAiSuspicious);
        assert_eq!(suspicious.choice, Some(Warn));
        assert!(
            suspicious.choices.contains(&Some(Block)),
            "{:?}",
            suspicious.choices
        );
    }

    #[test]
    fn firewall_policy_editor_orders_critical_vulnerability_actions_like_blocking_groups() {
        let editor = default_editor();
        let critical = row_for(&editor, PolicyKey::CriticalVulnerability);

        assert_eq!(choices(critical), [Some(Block), Some(Warn), Some(Allow)]);
        assert_eq!(critical.choice, Some(Warn));
    }

    #[test]
    fn firewall_policy_editor_defaults_ai_agent_control_surface_to_warn() {
        let editor = default_editor();
        let ai_agent = row_for(&editor, PolicyKey::LpmAiAgentControlSurface);

        assert_eq!(choices(ai_agent), [Some(Block), Some(Warn), Some(Allow)]);
        assert_eq!(ai_agent.choice, Some(Warn));
    }

    #[test]
    fn firewall_policy_editor_preserves_manual_ai_suspicious_block_action() {
        let manual_block = NpmFirewallPolicyProfile {
            lpm_ai_suspicious: Block,
            ..NpmFirewallPolicyProfile::default()
        };

        let editor = editor_for(manual_block, manual_block);

        let ai_suspicious = row_for(&editor, PolicyKey::LpmAiSuspicious);
        assert_eq!(ai_suspicious.choice, Some(Block));
        assert!(ai_suspicious.choices.contains(&Some(Block)));
    }

    #[test]
    fn saving_a_profile_writes_the_categories_it_sets_and_drops_the_rest() {
        let mut config = GlobalConfig::from_table(
            toml::from_str(
                "[firewall.npm.policies]\nlpm_ai_malware_typosquat = \"allow\"\nlpm_policy_blocks = \"warn\"\nstatic_only_suspicious = \"allow\"\n",
            )
            .unwrap(),
        );
        let profile = NpmFirewallPolicyProfile {
            lpm_policy_review_rule: Some(Block),
            ..NpmFirewallPolicyProfile::default()
        };

        persist_firewall_policy_profile_in_config_value(&mut config, profile).unwrap();

        let policies = crate::npm_firewall_config::firewall_policy_table(config.table())
            .unwrap()
            .unwrap();
        let mut keys: Vec<&str> = policies.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "critical_vulnerability",
                "lpm_ai_agent_control_surface",
                "lpm_ai_confirmed_malware",
                "lpm_ai_dependency_script_policy",
                "lpm_ai_suspicious",
                "lpm_ai_telemetry",
                "lpm_policy_review_rule",
                "trusted_public_malicious_advisories",
            ]
        );
        assert_eq!(
            crate::npm_firewall_config::parse_policy_table(policies).unwrap(),
            profile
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
            lpm_ai_confirmed_malware: Allow,
            ..NpmFirewallPolicyProfile::default()
        };

        assert!(should_persist_firewall_policy_profile(
            &cfg,
            NpmFirewallPolicyProfile::default(),
            approved,
        ));
    }
}
