mod effective;
mod io;
mod values;
mod wizards;

#[cfg(test)]
mod tests;

use crate::install_ui;
use crate::lpm_insights_config::FETCH_LPM_SECURITY_INSIGHTS_KEY;
use crate::lpm_skills_config::{
    AUTO_INSTALL_LPM_SKILLS_KEY, LEGACY_NO_SKILLS_KEY, LPM_DEV_PACKAGES_SETTING,
    OTHER_PACKAGES_SETTING, SECURITY_PROVIDER_SETTING,
};
use crate::npm_firewall_config::{FIREWALL_CONFIG_SECTION, NpmFirewallMode};
use crate::prompt::prompt_err;
use crate::sandbox_config::ResolvedSandboxMode;
use crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY;
use lpm_common::{LpmError, LpmRoot};
use std::io::IsTerminal;

pub use lpm_cli_config::GlobalConfig;
pub(crate) use lpm_cli_config::{parse_env_bool, parse_user_bool};
pub(crate) use wizards::{
    TRUST_POLICY_KEY, TYPOSQUAT_GUARD_KEY, TyposquatGuardSelection, resolve_object_integrity_policy,
};

use effective::EffectiveConfig;
#[cfg(test)]
pub(crate) use io::wait_for_config_lock_contention;
use io::{
    config_value_at_path, config_value_for_display, config_value_to_json,
    firewall_policy_profile_after_delete, guard_generic_delete_against_force_floor,
    guard_generic_set_against_force_floor, local_policy_table_base, read_config,
    remove_config_value_at_path,
};
pub(crate) use io::{redact_config_json_value, update_config, with_config_transaction_lock};
use wizards::{
    FIREWALL_GUIDED_MENU_LABEL, INTEGRATIONS_GUIDED_MENU_LABEL, INTEGRITY_GUIDED_MENU_LABEL,
    INTEGRITY_KEY, RELEASE_AGE_GUIDED_MENU_LABEL, RELEASE_AGE_KEY, RELEASE_AGE_POLICY_KEY,
    SANDBOX_MODE_VALUES, SCRIPT_POLICY_KEY, SCRIPT_POLICY_VALUES, SIGNATURES_KEY,
    SIGSTORE_AVAILABILITY_VALUES, SIGSTORE_SCOPE_VALUES, SIGSTORE_VERIFY_VALUES, SKILL_SETTINGS,
    TRIAGE_ADVISOR_KEY, TRIAGE_ADVISOR_VALUES, apply_firewall_mode, apply_sandbox_mode,
    apply_sigstore_assignment, format_bool_enabled, format_current_firewall_mode,
    format_current_integrity_policy, format_current_release_age, format_current_skill_settings,
    format_current_typosquat_guard, format_socket_settings, parse_config_bool,
    parse_firewall_mode_selection, parse_integrity_policy_selection, parse_sigstore_assignment,
    parse_trust_policy_value, parse_typosquat_guard_selection, persist_skill_settings,
    persist_socket_firewall, read_skill_settings, read_socket_settings, read_string_value,
    run_exotic_subdeps_wizard, run_firewall_wizard, run_integrations_menu, run_integrity_wizard,
    run_lpm_dev_wizard, run_lpm_insights_wizard, run_lpm_skills_wizard, run_npm_skills_wizard,
    run_release_age_configuration_wizard, run_release_age_policy_wizard, run_release_age_wizard,
    run_sandbox_wizard, run_scripts_wizard, run_signatures_wizard, run_sigstore_wizard,
    run_skills_wizard, run_socket_wizard, run_source_analysis_wizard, run_triage_wizard,
    run_trust_policy_ignore_after_wizard, run_trust_policy_wizard, run_typosquat_wizard,
    run_vercel_wizard,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GenericSetTarget {
    Scalar,
    ReleaseAgeExcludeList,
    AllowUnverifiableRegistries,
    TrustPolicyExcludeList,
    Sandbox,
    Sigstore,
    Firewall,
    /// `skills.lpm-dev-packages`, `skills.other-packages`, or the legacy
    /// `auto-install-lpm-skills`, which writes `skills.lpm-dev-packages`.
    SkillSetting,
    /// The `[skills]` table itself, which holds the skill settings.
    SkillsSection,
    /// `skills.security-provider`.
    SkillSecurityProvider,
    /// `socket.firewall`.
    SocketFirewall,
    /// The `[socket]` table itself, which holds the Socket.dev settings.
    SocketSection,
    UnsupportedNested,
}

/// Where `key` is stored in `table`, the user config: the legacy
/// `auto-install-lpm-skills` reads the setting that replaced it once that
/// is written.
fn stored_setting_path<'a>(table: &toml::value::Table, key: &'a str) -> &'a str {
    if key == AUTO_INSTALL_LPM_SKILLS_KEY
        && config_value_at_path(table, LPM_DEV_PACKAGES_SETTING).is_some()
    {
        LPM_DEV_PACKAGES_SETTING
    } else {
        key
    }
}

/// Removes the LPM.dev package-skills setting from `table`, the user
/// config, with the legacy keys it replaced, so the default applies again.
/// Whether any of them was set.
fn remove_lpm_dev_skills_setting(table: &mut toml::value::Table) -> bool {
    let mut existed = remove_config_value_at_path(table, LPM_DEV_PACKAGES_SETTING);
    existed |= table.remove(AUTO_INSTALL_LPM_SKILLS_KEY).is_some();
    existed |= table.remove(LEGACY_NO_SKILLS_KEY).is_some();
    existed
}

fn generic_set_target(key: &str) -> GenericSetTarget {
    match key {
        crate::commands::release_age_exclude::USER_KEY => GenericSetTarget::ReleaseAgeExcludeList,
        crate::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY => {
            GenericSetTarget::AllowUnverifiableRegistries
        }
        crate::commands::trust_policy_exclude::USER_KEY => GenericSetTarget::TrustPolicyExcludeList,
        "sandbox" => GenericSetTarget::Sandbox,
        "sigstore" => GenericSetTarget::Sigstore,
        "firewall" => GenericSetTarget::Firewall,
        AUTO_INSTALL_LPM_SKILLS_KEY => GenericSetTarget::SkillSetting,
        _ if SKILL_SETTINGS.contains(&key) => GenericSetTarget::SkillSetting,
        crate::lpm_skills_config::SKILLS_TABLE => GenericSetTarget::SkillsSection,
        SECURITY_PROVIDER_SETTING => GenericSetTarget::SkillSecurityProvider,
        crate::socket_config::FIREWALL_SETTING => GenericSetTarget::SocketFirewall,
        crate::socket_config::SOCKET_TABLE => GenericSetTarget::SocketSection,
        "policy" | "tunnel" => GenericSetTarget::UnsupportedNested,
        _ if key.starts_with("custom.")
            && key.len() > "custom.".len()
            && !key["custom.".len()..].contains('.') =>
        {
            GenericSetTarget::Scalar
        }
        _ if key.contains('.') => GenericSetTarget::UnsupportedNested,
        _ => GenericSetTarget::Scalar,
    }
}

/// Every action `lpm config` accepts, aliases included. The `--help` text,
/// the unknown-action error and the argument checks all follow this list.
pub(crate) const ACTIONS: &[&str] = &[
    "get",
    "set",
    "delete",
    "unset",
    "list",
    "ls",
    "scripts",
    "triage",
    "sandbox",
    "sigstore",
    "signatures",
    "trust-policy",
    "trust-policy-ignore-after",
    "trust-policy-exclude",
    "exotic-subdeps",
    "typosquat",
    "firewall",
    "integrity",
    "release-age",
    "release-age-policy",
    "release-age-exclude",
    "source-analysis",
    "skills",
    "lpm-skills",
    "npm-skills",
    "lpm-dev",
    "lpm-insights",
    "socket",
    "vercel",
];

/// The focused settings that `--set <VALUE>` writes without a prompt.
pub(crate) const SET_ACTIONS: &[&str] = &[
    "scripts",
    "triage",
    "sandbox",
    "sigstore",
    "signatures",
    "trust-policy",
    "trust-policy-ignore-after",
    "exotic-subdeps",
    "typosquat",
    "firewall",
    "integrity",
    "release-age",
    "release-age-policy",
    "source-analysis",
    "lpm-skills",
    "npm-skills",
    "lpm-insights",
];

/// Other names `lpm config` accepts for an action, as (alias, action).
const ACTION_ALIASES: &[(&str, &str)] = &[("unset", "delete"), ("ls", "list")];

/// What `lpm config <action>` runs. [`ConfigAction::parse`] accepts exactly
/// the names in [`ACTIONS`], and `run` matches every variant, so the help,
/// the errors and the dispatcher can't disagree on which actions exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigAction {
    Get,
    Set,
    Delete,
    List,
    Scripts,
    Triage,
    Sandbox,
    Sigstore,
    Signatures,
    TrustPolicy,
    TrustPolicyIgnoreAfter,
    TrustPolicyExclude,
    ExoticSubdeps,
    Typosquat,
    Firewall,
    Integrity,
    ReleaseAge,
    ReleaseAgePolicy,
    ReleaseAgeExclude,
    SourceAnalysis,
    Skills,
    LpmSkills,
    NpmSkills,
    LpmDev,
    LpmInsights,
    Socket,
    Vercel,
}

impl ConfigAction {
    /// The action `name` names, or `None` for a name outside [`ACTIONS`].
    fn parse(name: &str) -> Option<Self> {
        if !ACTIONS.contains(&name) {
            return None;
        }
        let name = ACTION_ALIASES
            .iter()
            .find_map(|(alias, action)| (*alias == name).then_some(*action))
            .unwrap_or(name);
        Some(match name {
            "get" => Self::Get,
            "set" => Self::Set,
            "delete" => Self::Delete,
            "list" => Self::List,
            "scripts" => Self::Scripts,
            "triage" => Self::Triage,
            "sandbox" => Self::Sandbox,
            "sigstore" => Self::Sigstore,
            "signatures" => Self::Signatures,
            "trust-policy" => Self::TrustPolicy,
            "trust-policy-ignore-after" => Self::TrustPolicyIgnoreAfter,
            "trust-policy-exclude" => Self::TrustPolicyExclude,
            "exotic-subdeps" => Self::ExoticSubdeps,
            "typosquat" => Self::Typosquat,
            "firewall" => Self::Firewall,
            "integrity" => Self::Integrity,
            "release-age" => Self::ReleaseAge,
            "release-age-policy" => Self::ReleaseAgePolicy,
            "release-age-exclude" => Self::ReleaseAgeExclude,
            "source-analysis" => Self::SourceAnalysis,
            "skills" => Self::Skills,
            "lpm-skills" => Self::LpmSkills,
            "npm-skills" => Self::NpmSkills,
            "lpm-dev" => Self::LpmDev,
            "lpm-insights" => Self::LpmInsights,
            "socket" => Self::Socket,
            "vercel" => Self::Vercel,
            other => unreachable!("ACTIONS lists `{other}`, which no ConfigAction runs"),
        })
    }
}

/// CLI configuration management.
///
/// Stores config in ~/.lpm/config.toml (user/machine config).
/// Project config lives in package.json under "lpm" key.
///
/// Bare `lpm config` opens a guided editor that routes into the focused
/// wizards below. The direct forms stay available for scripts and deep links.
///
/// Beyond `get`/`set`/`delete`/`list`, focused wizards live here:
/// - `lpm config scripts` owns `script-policy = deny | triage | allow`.
/// - `lpm config triage` owns `triage-advisor = none | claude-cli | codex | ollama`.
/// - `lpm config sandbox` owns `[sandbox] mode = default | strict | none`.
/// - `lpm config sigstore` owns verification, package scope, and
///   attestation-availability policy under `[sigstore]`.
/// - `lpm config signatures` owns `signatures = true | false`
///   (operator persistent toggle for npm registry package signatures).
/// - `lpm config trust-policy` owns `trust-policy = off | no-downgrade`
///   (operator persistent toggle for npm publisher/provenance downgrade checks).
/// - `lpm config typosquat` owns `typosquat-guard = default | on | off`
///   (operator persistent toggle for suspicious package-name analysis).
/// - `lpm config firewall` owns `[firewall] mode = off | monitor | enforce`
///   (operator persistent toggle for npm package firewall verdict checks).
/// - `lpm config integrity` owns `integrity = source | tree`
///   (operator preference for v2 expanded-store object validation).
/// - `lpm config release-age` owns `minimum-release-age-secs = <seconds>`
///   via human-friendly duration inputs.
/// - `lpm config release-age-policy` owns `release-age-policy = direct | strict`.
///   Bare `lpm config` groups both settings in one editor.
/// - `lpm config release-age-exclude` owns the user-wide package exclusion list.
/// - `lpm config skills` edits `[skills]`: `lpm-dev-packages` and
///   `other-packages`. `lpm config lpm-skills` and `lpm config npm-skills`
///   set each one, for scripts.
/// - `lpm config source-analysis` owns
///   `install-time-source-analysis = true | false`.
/// - `lpm config lpm-insights` owns
///   `fetch-lpm-security-insights = true | false`.
/// - `lpm config lpm-dev` groups the two LPM.dev preferences.
/// - `lpm config socket` edits the Socket.dev firewall and the
///   dependency-skills security provider.
/// - `lpm config vercel` selects Vercel Remote Cache for the current project.
///
/// Focused settings default to interactive in a TTY; `--set <value>` is the
/// non-interactive setter required for CI / scripted setup.
pub async fn run(
    action: Option<&str>,
    key: Option<&str>,
    value: Option<&str>,
    set: Option<&str>,
    custom: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    validate_action_arguments(action, key, value, set, custom)?;
    if json_output && set.is_none() && action.is_some_and(|action| SET_ACTIONS.contains(&action)) {
        return Err(LpmError::Config(
            "focused config commands require --set <VALUE> with --json".into(),
        ));
    }
    let config_path = LpmRoot::from_env()?.root().join("config.toml");

    let Some(action) = action else {
        return run_guided_config_menu(&config_path, key, value, set, json_output).await;
    };

    let Some(parsed) = ConfigAction::parse(action) else {
        return Err(unknown_action_error(action));
    };
    match parsed {
        ConfigAction::Scripts => return run_scripts_wizard(&config_path, set, json_output).await,
        ConfigAction::Triage => return run_triage_wizard(&config_path, set, json_output).await,
        ConfigAction::Sandbox => return run_sandbox_wizard(&config_path, set, json_output).await,
        ConfigAction::Sigstore => return run_sigstore_wizard(&config_path, set, json_output).await,
        ConfigAction::Signatures => {
            return run_signatures_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::TrustPolicy => {
            return run_trust_policy_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::TrustPolicyIgnoreAfter => {
            return run_trust_policy_ignore_after_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::TrustPolicyExclude => {
            let operation =
                crate::commands::trust_policy_exclude::parse_config_operation(key, value, set)?;
            return crate::commands::trust_policy_exclude::run_user(
                &config_path,
                operation,
                json_output,
            )
            .await;
        }
        ConfigAction::ExoticSubdeps => {
            return run_exotic_subdeps_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::Typosquat => {
            return run_typosquat_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::Firewall => return run_firewall_wizard(&config_path, set, json_output).await,
        ConfigAction::Integrity => {
            return run_integrity_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::ReleaseAge => {
            return run_release_age_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::ReleaseAgePolicy => {
            return run_release_age_policy_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::ReleaseAgeExclude => {
            let operation =
                crate::commands::release_age_exclude::parse_config_operation(key, value, set)?;
            return crate::commands::release_age_exclude::run_user(
                &config_path,
                operation,
                json_output,
            )
            .await;
        }
        ConfigAction::LpmSkills => {
            return run_lpm_skills_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::NpmSkills => {
            return run_npm_skills_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::Skills => return run_skills_wizard(&config_path, set, json_output).await,
        ConfigAction::LpmDev => return run_lpm_dev_wizard(&config_path, set, json_output).await,
        ConfigAction::LpmInsights => {
            return run_lpm_insights_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::SourceAnalysis => {
            return run_source_analysis_wizard(&config_path, set, json_output).await;
        }
        ConfigAction::Socket => return run_socket_wizard(&config_path, set, json_output).await,
        ConfigAction::Vercel => return run_vercel_wizard(set, json_output).await,
        ConfigAction::Get | ConfigAction::Set | ConfigAction::Delete | ConfigAction::List => {}
    }

    match parsed {
        ConfigAction::Get => {
            let key = key.ok_or_else(|| LpmError::Config("missing key".into()))?;
            let config = read_config(&config_path)?;
            let value = config
                .as_table()
                .and_then(|table| config_value_at_path(table, stored_setting_path(table, key)));
            if json_output {
                let envelope = serde_json::json!({
                    "success": true,
                    "action": "get",
                    "key": key,
                    "value": value.map_or(serde_json::Value::Null, config_value_to_json),
                    "found": value.is_some(),
                });
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else if let Some(value) = value {
                if let Some(raw) = value.as_str() {
                    println!("{}", lpm_common::sanitize_terminal_inline(raw));
                } else {
                    println!(
                        "{}",
                        lpm_common::sanitize_terminal_inline(&config_value_for_display(value))
                    );
                }
            } else {
                install_ui::warn_untrusted(&format!("{key} is not set"));
            }
        }
        ConfigAction::Set => {
            let key = key.ok_or_else(|| LpmError::Config("missing key".into()))?;
            let value = value.ok_or_else(|| LpmError::Config("missing value".into()))?;
            match generic_set_target(key) {
                GenericSetTarget::ReleaseAgeExcludeList => {
                    return Err(LpmError::Config(format!(
                        "`lpm config set {key} {value}` cannot write an array setting. Use `lpm config release-age-exclude add {value}` instead"
                    )));
                }
                GenericSetTarget::AllowUnverifiableRegistries => {
                    let raw_entries: Vec<String> = value
                        .split(',')
                        .map(|part| part.trim().to_string())
                        .filter(|part| !part.is_empty())
                        .collect();
                    if raw_entries.is_empty() {
                        return Err(LpmError::Config(format!(
                            "`{key}` requires at least one private registry host or origin URL (use `lpm config delete {key}` to clear)"
                        )));
                    }
                    let normalized =
                        crate::release_age_config::validate_allow_unverifiable_registries(
                            key,
                            &raw_entries,
                        )?;
                    let merged = update_config(&config_path, |config| {
                        let existing: Vec<String> = config
                            .get_value(key)
                            .and_then(toml::Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|item| item.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut combined =
                            crate::release_age_config::validate_allow_unverifiable_registries(
                                key, &existing,
                            )?;
                        lpm_cli_config::release_age_config::extend_unique_excludes(
                            &mut combined,
                            normalized.clone(),
                        );
                        crate::security_approval::authorize_persistent_unverifiable_registries(
                            &combined,
                            json_output,
                            &format!("lpm config set {key} {value}"),
                        )?;
                        config.table_mut().insert(
                            key.to_string(),
                            toml::Value::Array(
                                combined.iter().cloned().map(toml::Value::String).collect(),
                            ),
                        );
                        Ok((combined, true))
                    })
                    .await?;
                    announce_generic_set(key, value, serde_json::json!(merged), json_output);
                    return Ok(());
                }
                GenericSetTarget::TrustPolicyExcludeList => {
                    return Err(LpmError::Config(format!(
                        "`lpm config set {key} {value}` cannot write an array setting. Use `lpm config trust-policy-exclude add {value}` instead"
                    )));
                }
                GenericSetTarget::SkillSetting => {
                    let enabled = parse_config_bool(value)
                        .map_err(|message| LpmError::Config(format!("`{key}` {message}")))?;
                    let other = key == OTHER_PACKAGES_SETTING;
                    persist_skill_settings(
                        &config_path,
                        (!other).then_some(enabled),
                        other.then_some(enabled),
                    )
                    .await?;
                    announce_generic_set(key, value, serde_json::json!(enabled), json_output);
                    return Ok(());
                }
                GenericSetTarget::SkillSecurityProvider => {
                    let provider = wizards::persist_security_provider(&config_path, value).await?;
                    announce_generic_set(
                        key,
                        value,
                        serde_json::json!(provider.as_str()),
                        json_output,
                    );
                    return Ok(());
                }
                GenericSetTarget::SocketFirewall => {
                    let enabled = persist_socket_firewall(&config_path, value, json_output).await?;
                    announce_generic_set(key, value, serde_json::json!(enabled), json_output);
                    return Ok(());
                }
                GenericSetTarget::SocketSection => {
                    return Err(LpmError::Config(format!(
                        "`{key}` holds the Socket.dev settings; use `lpm config set {} <true|false>`, or `lpm config socket`",
                        crate::socket_config::FIREWALL_SETTING
                    )));
                }
                GenericSetTarget::Sandbox => {
                    apply_sandbox_mode(
                        &config_path,
                        value,
                        json_output,
                        &format!("lpm config set {key} {value}"),
                    )
                    .await?;
                    announce_generic_set(
                        key,
                        value,
                        serde_json::json!({ "mode": value }),
                        json_output,
                    );
                    return Ok(());
                }
                GenericSetTarget::Sigstore => {
                    let assignment = parse_sigstore_assignment(value)?;
                    apply_sigstore_assignment(
                        &config_path,
                        assignment,
                        json_output,
                        &format!("lpm config set {key} {value}"),
                    )
                    .await?;
                    announce_generic_set(
                        key,
                        value,
                        serde_json::json!({
                            (assignment.setting.key()): assignment.value,
                        }),
                        json_output,
                    );
                    return Ok(());
                }
                GenericSetTarget::Firewall => {
                    let mode = parse_firewall_mode_selection(value)?;
                    apply_firewall_mode(
                        &config_path,
                        mode,
                        json_output,
                        &format!("lpm config set {key} {value}"),
                    )
                    .await?;
                    announce_generic_set(
                        key,
                        value,
                        serde_json::json!({ "mode": mode.as_str() }),
                        json_output,
                    );
                    return Ok(());
                }
                GenericSetTarget::SkillsSection => {
                    return Err(LpmError::Config(format!(
                        "`{key}` holds several settings; use `lpm config set {LPM_DEV_PACKAGES_SETTING} <true|false>`, `lpm config set {OTHER_PACKAGES_SETTING} <true|false>`, `lpm config set {SECURITY_PROVIDER_SETTING} <none|socket>`, or `lpm config skills`"
                    )));
                }
                GenericSetTarget::UnsupportedNested => {
                    return Err(LpmError::Config(format!(
                        "`lpm config set` cannot write nested section `{key}` from one value. Edit `~/.lpm/config.toml` instead."
                    )));
                }
                GenericSetTarget::Scalar => {}
            }
            values::validate_known_scalar_key(key, custom)?;
            values::validate_scalar(key, value)?;
            let (json_value, floor_weakened) = update_config(&config_path, |config| {
                let floor_weakened = key == "force-security-floor"
                    && crate::security_floor::force_security_floor_enabled(config)
                    && parse_user_bool(value) == Some(false);
                guard_generic_set_against_force_floor(config, key, value)?;
                match key {
                    SCRIPT_POLICY_KEY => {
                        let requested = crate::script_policy_config::ScriptPolicy::parse(value)
                            .map_err(|e| LpmError::Config(e.to_string()))?;
                        crate::security_approval::authorize_persistent_script_policy(
                            requested,
                            json_output,
                            &format!("lpm config set {key} {value}"),
                        )?;
                    }
                    RELEASE_AGE_KEY => {
                        let requested_secs = crate::release_age_config::parse_strict_u64_string(
                            value,
                        )
                        .ok_or_else(|| {
                            LpmError::Config(format!(
                                "`{RELEASE_AGE_KEY}` must be a non-negative integer second count"
                            ))
                        })?;
                        crate::security_approval::authorize_persistent_release_age(
                            requested_secs,
                            json_output,
                            &format!("lpm config set {key} {value}"),
                        )?;
                    }
                    RELEASE_AGE_POLICY_KEY => {
                        let requested =
                            crate::release_age_config::ReleaseAgePolicy::parse(key, value)?;
                        crate::security_approval::authorize_persistent_release_age_policy(
                            requested,
                            json_output,
                            &format!("lpm config set {key} {}", requested.as_str()),
                        )?;
                    }
                    SIGNATURES_KEY | FETCH_LPM_SECURITY_INSIGHTS_KEY => {
                        parse_config_bool(value)
                            .map_err(|message| LpmError::Config(format!("`{key}` {message}")))?;
                    }
                    INSTALL_TIME_SOURCE_ANALYSIS_KEY => {
                        let requested = parse_config_bool(value)
                            .map_err(|message| LpmError::Config(format!("`{key}` {message}")))?;
                        crate::security_approval::authorize_persistent_install_time_source_analysis(
                        requested,
                        json_output,
                        &format!("lpm config set {key} {value}"),
                    )?;
                    }
                    TRUST_POLICY_KEY => {
                        let requested = parse_trust_policy_value(value)?;
                        let current_config_mode = config.get_trust_policy()?;
                        crate::security_approval::authorize_persistent_trust_policy(
                            requested,
                            current_config_mode,
                            json_output,
                            &format!("lpm config set {key} {}", requested.as_str()),
                        )?;
                    }
                    crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY => {
                        let requested =
                            crate::trust_policy_config::parse_trust_policy_ignore_after(value)?;
                        let current_req =
                            crate::trust_policy_config::trust_policy_ignore_after_request(config)?;
                        let current_config = (current_req.source
                            == crate::trust_policy_config::TrustPolicyRequestSource::Config)
                            .then_some(current_req.secs);
                        crate::security_approval::authorize_persistent_trust_policy_ignore_after(
                            requested,
                            current_config,
                            json_output,
                            &format!("lpm config set {key} {value}"),
                        )?;
                    }
                    crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY => {
                        let requested = parse_config_bool(value)
                            .map_err(|message| LpmError::Config(format!("`{key}` {message}")))?;
                        crate::security_approval::authorize_persistent_block_exotic_subdeps(
                            requested,
                            json_output,
                            &format!("lpm config set {key} {requested}"),
                        )?;
                    }
                    INTEGRITY_KEY => {
                        parse_integrity_policy_selection(value)?;
                    }
                    lpm_common::PACKAGE_IMPORT_METHOD_KEY => {
                        let requested = lpm_cli_config::parse_package_import_method(
                            value,
                            "lpm config set",
                        )?;
                        crate::security_approval::enforce_managed_package_import_method_for_config_set(
                            requested,
                        )?;
                    }
                    TYPOSQUAT_GUARD_KEY => {
                        let requested = parse_typosquat_guard_selection(value)?;
                        crate::security_approval::authorize_persistent_typosquat_guard(
                            requested,
                            json_output,
                            &format!("lpm config set {key} {}", requested.as_str()),
                        )?;
                    }
                    lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY => {
                        let requested = lpm_common::key_storage::KeyStorageMode::parse(value)
                            .map_err(LpmError::Config)?;
                        if requested == lpm_common::key_storage::KeyStorageMode::File {
                            let root = lpm_common::LpmRoot::from_env()?;
                            lpm_common::key_storage::check_file_key_storage_allowed_for_root(&root)
                                .map_err(LpmError::Config)?;
                            lpm_common::key_storage::check_file_key_storage_platform_policy()
                                .map_err(LpmError::Config)?;
                            if lpm_auth::has_active_keychain_credentials()
                                .map_err(LpmError::CredentialStorage)?
                            {
                                return Err(LpmError::Config(
                                    "refusing to switch to `key-storage = \"file\"` while OS keychain login credentials remain active; run `lpm logout` first"
                                        .to_string(),
                                ));
                            }
                            if lpm_vault::has_existing_keyring_vault_state()
                                .map_err(LpmError::Config)?
                            {
                                return Err(LpmError::Config(
                                    "refusing to switch to `key-storage = \"file\"` while OS keyring vault keys or vaults remain active; keep `key-storage = \"keyring\"` or migrate vaults first"
                                        .to_string(),
                                ));
                            }
                            if crate::security_approval::has_existing_keyring_signed_security_state()? {
                                return Err(LpmError::Config(
                                    "refusing to switch to `key-storage = \"file\"` while existing keyring-signed security state exists; unlock your OS keyring or run `lpm security repair` first"
                                        .to_string(),
                                ));
                            }
                        }
                    }
                    _ => {}
                }
                {
                    let table = config.table_mut();
                    if key == TYPOSQUAT_GUARD_KEY
                        && parse_typosquat_guard_selection(value)?
                            == TyposquatGuardSelection::Default
                    {
                        table.remove(key);
                    } else if key == crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY {
                        let stored_secs =
                            crate::trust_policy_config::parse_trust_policy_ignore_after(value)?
                                .unwrap_or(0);
                        table.insert(
                            key.to_string(),
                            toml::Value::Integer(i64::try_from(stored_secs).unwrap_or(i64::MAX)),
                        );
                    } else if let Some(custom_leaf) = key.strip_prefix("custom.") {
                        let entry = table
                            .entry("custom".to_string())
                            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
                        if !entry.is_table() {
                            return Err(LpmError::Config(
                                "`custom` in ~/.lpm/config.toml is not a table".into(),
                            ));
                        }
                        if let Some(custom_table) = entry.as_table_mut() {
                            custom_table.insert(
                                custom_leaf.to_string(),
                                toml::Value::String(value.to_string()),
                            );
                        }
                    } else {
                        let value = if matches!(
                            key,
                            SIGNATURES_KEY
                                | FETCH_LPM_SECURITY_INSIGHTS_KEY
                                | INSTALL_TIME_SOURCE_ANALYSIS_KEY
                                | crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY
                        ) {
                            toml::Value::Boolean(parse_config_bool(value).map_err(|message| {
                                LpmError::Config(format!("`{key}` {message}"))
                            })?)
                        } else if key == crate::prefer_offline_config::PREFER_OFFLINE_KEY {
                            toml::Value::Boolean(
                                crate::prefer_offline_config::parse_prefer_offline_bool(value)
                                    .ok_or_else(|| {
                                        LpmError::Config(format!(
                                            "invalid value for configuration key `{key}`"
                                        ))
                                    })?,
                            )
                        } else if key == crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_KEY {
                            toml::Value::String(
                                crate::verify_deps_config::VerifyDepsMode::parse_str(value)
                                    .ok_or_else(|| {
                                        LpmError::Config(format!(
                                            "invalid value for configuration key `{key}`"
                                        ))
                                    })?
                                    .as_str()
                                    .to_string(),
                            )
                        } else if key == crate::package_manager_policy::PM_ON_FAIL_KEY {
                            toml::Value::String(
                                crate::package_manager_policy::PmOnFailMode::parse_str(value)
                                    .ok_or_else(|| {
                                        LpmError::Config(format!(
                                            "invalid value for configuration key `{key}`"
                                        ))
                                    })?
                                    .as_str()
                                    .to_string(),
                            )
                        } else if key == RELEASE_AGE_POLICY_KEY {
                            toml::Value::String(
                                crate::release_age_config::ReleaseAgePolicy::parse(key, value)?
                                    .as_str()
                                    .to_string(),
                            )
                        } else if key == INTEGRITY_KEY {
                            toml::Value::String(
                                parse_integrity_policy_selection(value)?
                                    .as_str()
                                    .to_string(),
                            )
                        } else if key == lpm_common::PACKAGE_IMPORT_METHOD_KEY {
                            toml::Value::String(
                                lpm_cli_config::parse_package_import_method(
                                    value,
                                    "lpm config set",
                                )?
                                .as_str()
                                .to_string(),
                            )
                        } else if key == TYPOSQUAT_GUARD_KEY {
                            toml::Value::String(
                                parse_typosquat_guard_selection(value)?.as_str().to_string(),
                            )
                        } else if key == lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY {
                            toml::Value::String(
                                lpm_common::key_storage::KeyStorageMode::parse(value)
                                    .map_err(LpmError::Config)?
                                    .as_str()
                                    .to_string(),
                            )
                        } else {
                            toml::Value::String(value.to_string())
                        };
                        table.insert(key.to_string(), value);
                    }
                }
                let json_value = if matches!(
                    key,
                    SIGNATURES_KEY
                        | FETCH_LPM_SECURITY_INSIGHTS_KEY
                        | INSTALL_TIME_SOURCE_ANALYSIS_KEY
                        | crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY
                        | "runtime-auto-download"
                ) {
                    serde_json::Value::Bool(
                        parse_config_bool(value)
                            .map_err(|message| LpmError::Config(format!("`{key}` {message}")))?,
                    )
                } else if key == crate::prefer_offline_config::PREFER_OFFLINE_KEY {
                    serde_json::Value::Bool(
                        crate::prefer_offline_config::parse_prefer_offline_bool(value).ok_or_else(
                            || {
                                LpmError::Config(format!(
                                    "invalid value for configuration key `{key}`"
                                ))
                            },
                        )?,
                    )
                } else if key == crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_KEY {
                    serde_json::Value::String(
                        crate::verify_deps_config::VerifyDepsMode::parse_str(value)
                            .ok_or_else(|| {
                                LpmError::Config(format!(
                                    "invalid value for configuration key `{key}`"
                                ))
                            })?
                            .as_str()
                            .to_string(),
                    )
                } else if key == crate::package_manager_policy::PM_ON_FAIL_KEY {
                    serde_json::Value::String(
                        crate::package_manager_policy::PmOnFailMode::parse_str(value)
                            .ok_or_else(|| {
                                LpmError::Config(format!(
                                    "invalid value for configuration key `{key}`"
                                ))
                            })?
                            .as_str()
                            .to_string(),
                    )
                } else if key == RELEASE_AGE_POLICY_KEY {
                    serde_json::Value::String(
                        crate::release_age_config::ReleaseAgePolicy::parse(key, value)?
                            .as_str()
                            .to_string(),
                    )
                } else if key == INTEGRITY_KEY {
                    serde_json::Value::String(
                        parse_integrity_policy_selection(value)?
                            .as_str()
                            .to_string(),
                    )
                } else if key == lpm_common::PACKAGE_IMPORT_METHOD_KEY {
                    serde_json::Value::String(
                        lpm_cli_config::parse_package_import_method(value, "lpm config set")?
                            .as_str()
                            .to_string(),
                    )
                } else if key == TYPOSQUAT_GUARD_KEY {
                    serde_json::Value::String(
                        parse_typosquat_guard_selection(value)?.as_str().to_string(),
                    )
                } else if key == lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY {
                    serde_json::Value::String(
                        lpm_common::key_storage::KeyStorageMode::parse(value)
                            .map_err(LpmError::Config)?
                            .as_str()
                            .to_string(),
                    )
                } else if key == crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY {
                    serde_json::json!(
                        crate::trust_policy_config::parse_trust_policy_ignore_after(value)?
                            .unwrap_or(0)
                    )
                } else {
                    serde_json::Value::String(value.to_string())
                };
                Ok(((json_value, floor_weakened), true))
            })
            .await?;
            if floor_weakened {
                crate::security_approval::record_force_floor_removed();
            }
            if key == lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY {
                lpm_common::key_storage::invalidate_key_storage_cache();
                if lpm_common::key_storage::KeyStorageMode::parse(value)
                    .is_ok_and(|mode| mode == lpm_common::key_storage::KeyStorageMode::File)
                    && let Ok(root) = lpm_common::LpmRoot::from_env()
                {
                    lpm_common::key_storage::record_sticky_mode(
                        &root,
                        lpm_common::key_storage::KeyStorageMode::File,
                    )
                    .map_err(LpmError::Config)?;
                }
            }
            announce_generic_set(key, value, json_value, json_output);
        }
        ConfigAction::Delete => {
            let key = key.ok_or_else(|| LpmError::Config("missing key".into()))?;
            let (existed, floor_weakened) =
                if matches!(key, AUTO_INSTALL_LPM_SKILLS_KEY | LPM_DEV_PACKAGES_SETTING) {
                    update_config(&config_path, |config| {
                        let existed = remove_lpm_dev_skills_setting(config.table_mut());
                        Ok(((existed, false), existed))
                    })
                    .await?
                } else {
                    update_config(&config_path, |config| {
                if config_value_at_path(config.table(), key).is_none() {
                    return Ok(((false, false), false));
                }
                let floor_weakened = key == "force-security-floor"
                    && crate::security_floor::force_security_floor_enabled(config);
                guard_generic_delete_against_force_floor(config, key)?;
                match key {
                    SCRIPT_POLICY_KEY => {
                        crate::security_approval::authorize_persistent_script_policy(
                            crate::script_policy_config::ScriptPolicy::Deny,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?
                    }
                    RELEASE_AGE_KEY => crate::security_approval::authorize_persistent_release_age(
                        crate::release_age_config::DEFAULT_MIN_RELEASE_AGE_SECS,
                        json_output,
                        &format!("lpm config delete {key}"),
                    )?,
                    RELEASE_AGE_POLICY_KEY => {
                        crate::security_approval::authorize_persistent_release_age_policy(
                            crate::release_age_config::ReleaseAgePolicy::Direct,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    crate::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY => {
                        crate::security_approval::authorize_persistent_unverifiable_registries(
                            &[],
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    "sandbox" | "sandbox.mode" => {
                        crate::security_approval::authorize_persistent_sandbox_mode(
                            ResolvedSandboxMode::Default,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?
                    }
                    "sigstore" | "sigstore.verify" => {
                        crate::security_approval::authorize_persistent_sigstore(
                            crate::provenance_fetch::EnforceMode::Deny,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    TYPOSQUAT_GUARD_KEY => {
                        crate::security_approval::authorize_persistent_typosquat_guard(
                            TyposquatGuardSelection::Default,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    FIREWALL_CONFIG_SECTION | "firewall.mode" => {
                        crate::security_approval::authorize_persistent_npm_firewall_mode(
                            NpmFirewallMode::Off,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    INSTALL_TIME_SOURCE_ANALYSIS_KEY => {
                        crate::security_approval::authorize_persistent_install_time_source_analysis(
                        crate::source_analysis_config::DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS,
                        json_output,
                        &format!("lpm config delete {key}"),
                    )?;
                    }
                    crate::socket_config::SOCKET_TABLE | crate::socket_config::FIREWALL_SETTING => {
                        crate::security_approval::authorize_persistent_socket_firewall(
                            crate::socket_config::DEFAULT_FIREWALL,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    TRUST_POLICY_KEY => {
                        let current_config_mode = config.get_trust_policy()?;
                        if current_config_mode != Some(lpm_resolver::TrustPolicyMode::Off) {
                            crate::security_approval::authorize_persistent_trust_policy(
                                crate::trust_policy_config::DEFAULT_TRUST_POLICY,
                                current_config_mode,
                                json_output,
                                &format!("lpm config delete {key}"),
                            )?;
                        }
                    }
                    crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY => {
                        let current_req =
                            crate::trust_policy_config::trust_policy_ignore_after_request(config)?;
                        let current_config = (current_req.source
                            == crate::trust_policy_config::TrustPolicyRequestSource::Config)
                            .then_some(current_req.secs);
                        let effective =
                            crate::security_approval::load_effective_authorized_posture()?;
                        let post_delete = if effective.sources.trust_policy_ignore_after_secs
                            == crate::security_approval::PostureSourceKind::ManagedPolicy
                        {
                            effective.posture.trust_policy_ignore_after_secs()
                        } else {
                            None
                        };
                        crate::security_approval::authorize_persistent_trust_policy_ignore_after(
                            post_delete,
                            current_config,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    crate::trust_policy_config::TRUST_POLICY_EXCLUDE_KEY => {
                        crate::security_approval::authorize_persistent_trust_policy_exclude_clear(
                            json_output,
                        )?;
                    }
                    crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY => {
                        crate::security_approval::authorize_persistent_block_exotic_subdeps(
                            crate::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS,
                            json_output,
                            &format!("lpm config delete {key}"),
                        )?;
                    }
                    _ => {}
                }
                if let Some(after) =
                    firewall_policy_profile_after_delete(config, key, local_policy_table_base)?
                {
                    crate::security_approval::tighten_persistent_npm_firewall_policies(
                        &after,
                        json_output,
                    )?;
                }
                let existed = remove_config_value_at_path(config.table_mut(), key);
                Ok(((existed, floor_weakened), existed))
            })
            .await?
                };
            if floor_weakened {
                crate::security_approval::record_force_floor_removed();
            }
            if json_output {
                let mut payload = serde_json::json!({
                    "success": true,
                    "action": "delete",
                    "key": key,
                    "existed": existed,
                });
                attach_pending_security_warnings(&mut payload);
                println!("{payload}");
            } else {
                let _ = crate::security_approval::take_security_warnings();
                if existed {
                    install_ui::done_line(crate::install_ui::terminal_line!(
                        "Deleted {}",
                        install_ui::bold(key)
                    ));
                } else {
                    install_ui::warn_untrusted(&format!("{key} was not set"));
                }
            }
        }
        ConfigAction::List => {
            let current_dir = std::env::current_dir()?;
            let config = EffectiveConfig::load(&current_dir)?;
            if json_output {
                config.print_json()?;
            } else {
                config.print_human();
            }
        }
        _ => unreachable!("run returns for every other action before this match"),
    }

    Ok(())
}

/// The error for an action that isn't in [`ACTIONS`], listing the ones that are.
fn unknown_action_error(action: &str) -> LpmError {
    let accepted = ACTIONS
        .iter()
        .filter(|name| !ACTION_ALIASES.iter().any(|(alias, _)| alias == *name))
        .map(
            |name| match ACTION_ALIASES.iter().find(|(_, action)| action == name) {
                Some((alias, _)) => format!("{name} (alias: {alias})"),
                None => (*name).to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join(", ");
    LpmError::Config(format!("unknown config action: {action}. Use: {accepted}"))
}

pub(in crate::commands::config) fn attach_pending_security_warnings(
    payload: &mut serde_json::Value,
) {
    let warnings = crate::security_approval::take_security_warnings();
    if !warnings.is_empty() {
        payload["warnings"] = serde_json::json!(warnings);
    }
}

fn announce_generic_set(
    key: &str,
    display_value: &str,
    json_value: serde_json::Value,
    json_output: bool,
) {
    let json_value = redact_config_json_value(key, json_value);
    let display_value = match &json_value {
        serde_json::Value::String(value) => value.as_str(),
        _ => display_value,
    };
    if json_output {
        let mut envelope = serde_json::json!({
            "success": true,
            "action": "set",
            "key": key,
            "value": json_value,
        });
        attach_pending_security_warnings(&mut envelope);
        println!("{envelope}");
    } else {
        let _ = crate::security_approval::take_security_warnings();
        let key = lpm_common::sanitize_terminal_inline(key);
        let display_value = lpm_common::sanitize_terminal_inline(display_value);
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · {} = {}",
            key,
            install_ui::section(&format!("\"{display_value}\""))
        ));
    }
}

fn validate_action_arguments(
    action: Option<&str>,
    key: Option<&str>,
    value: Option<&str>,
    set: Option<&str>,
    custom: bool,
) -> Result<(), LpmError> {
    match action.map(ConfigAction::parse) {
        Some(Some(ConfigAction::Get)) if key.is_none() => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message:
                    "missing configuration key for `lpm config get`; expected `lpm config get <key>`"
                        .into(),
            });
        }
        Some(Some(ConfigAction::Delete)) if key.is_none() => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: "missing configuration key for `lpm config delete`; expected `lpm config delete <key>`".into(),
            });
        }
        Some(Some(ConfigAction::Set)) if key.is_none() || value.is_none() => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: "missing key or value for `lpm config set`; expected `lpm config set <key> <value>`".into(),
            });
        }
        _ => {}
    }
    let invalid = match action.map(ConfigAction::parse) {
        None => key.is_some() || value.is_some() || set.is_some() || custom,
        Some(Some(ConfigAction::Get | ConfigAction::Delete)) => {
            key.is_none() || value.is_some() || set.is_some() || custom
        }
        Some(Some(ConfigAction::Set)) => key.is_none() || value.is_none() || set.is_some(),
        Some(Some(ConfigAction::List)) => {
            key.is_some() || value.is_some() || set.is_some() || custom
        }
        Some(Some(ConfigAction::ReleaseAgeExclude | ConfigAction::TrustPolicyExclude)) => custom,
        // A focused setting or editor: `--set` at most.
        Some(Some(_)) => key.is_some() || value.is_some() || custom,
        // An unknown action is refused by name.
        Some(None) => false,
    };
    if invalid {
        let action = action.unwrap_or("guided editor");
        return Err(LpmError::Config(format!(
            "invalid arguments for `lpm config {action}`; run `lpm config --help` for the supported command shape"
        )));
    }
    Ok(())
}

async fn run_guided_config_menu(
    config_path: &std::path::Path,
    key: Option<&str>,
    value: Option<&str>,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    if key.is_some() || value.is_some() || set.is_some() {
        return Err(LpmError::Config(
            "lpm config needs a setting before --set; use `lpm config scripts --set triage` or run `lpm config` interactively".into(),
        ));
    }
    if json_output {
        return Err(LpmError::Config(
            "lpm config requires an interactive terminal; use `lpm config list --json` for machine-readable config".into(),
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(LpmError::Config(
            "lpm config requires an interactive terminal; use `lpm config list` or `lpm config <setting> --set <value>` instead".into(),
        ));
    }

    loop {
        let summary = read_guided_config_summary(config_path)?;
        println!();
        let choice: &str = cliclack::select("What do you want to configure?")
            .item(
                "scripts",
                "Lifecycle scripts",
                format!("current: {}", summary.script_policy),
            )
            .item(
                "triage",
                "Triage advisor",
                format!("current: {}", summary.triage_advisor),
            )
            .item(
                "sandbox",
                "Sandbox mode",
                format!("current: {}", summary.sandbox_mode),
            )
            .item(
                "sigstore",
                "Sigstore provenance",
                format!(
                    "verify={}, scope={}, availability={}",
                    summary.sigstore_verify, summary.sigstore_scope, summary.sigstore_availability,
                ),
            )
            .item(
                "signatures",
                "Registry signatures",
                format!("current: {}", summary.signatures),
            )
            .item(
                "trust-policy",
                "Trust downgrade policy",
                format!("current: {}", summary.trust_policy),
            )
            .item(
                "exotic-subdeps",
                "Block exotic subdependencies",
                format!("current: {}", summary.block_exotic_subdeps),
            )
            .item(
                "typosquat",
                "Typosquat guard",
                format!("current: {}", summary.typosquat_guard),
            )
            .item(
                "firewall",
                FIREWALL_GUIDED_MENU_LABEL,
                format!("current: {}", summary.firewall_mode),
            )
            .item(
                "integrity",
                INTEGRITY_GUIDED_MENU_LABEL,
                format!("current: {}", summary.integrity_mode),
            )
            .item(
                "release-age-configuration",
                RELEASE_AGE_GUIDED_MENU_LABEL,
                format!(
                    "scope={}, minimum={}",
                    summary.release_age_policy, summary.release_age
                ),
            )
            .item(
                "source-analysis",
                "Install-time source analysis",
                format!("current: {}", summary.source_analysis),
            )
            .item("skills", "Skill settings", summary.skill_settings.clone())
            .item(
                "integrations",
                INTEGRATIONS_GUIDED_MENU_LABEL,
                summary.integrations.clone(),
            )
            .item(
                "lpm-insights",
                "LPM.dev security insights",
                format!("current: {}", summary.lpm_insights),
            )
            .item("done", "Done", "exit")
            .interact()
            .map_err(prompt_err)?;

        let outcome = match choice {
            "scripts" => {
                async {
                    run_scripts_wizard(config_path, None, false).await?;
                    maybe_offer_triage_advisor(config_path).await
                }
                .await
            }
            "triage" => run_triage_wizard(config_path, None, false).await,
            "sandbox" => run_sandbox_wizard(config_path, None, false).await,
            "sigstore" => run_sigstore_wizard(config_path, None, false).await,
            "signatures" => run_signatures_wizard(config_path, None, false).await,
            "trust-policy" => run_trust_policy_wizard(config_path, None, false).await,
            "exotic-subdeps" => run_exotic_subdeps_wizard(config_path, None, false).await,
            "typosquat" => run_typosquat_wizard(config_path, None, false).await,
            "firewall" => run_firewall_wizard(config_path, None, false).await,
            "integrity" => run_integrity_wizard(config_path, None, false).await,
            "release-age-configuration" => run_release_age_configuration_wizard(config_path).await,
            "source-analysis" => run_source_analysis_wizard(config_path, None, false).await,
            "skills" => run_skills_wizard(config_path, None, false).await,
            "integrations" => run_integrations_menu(config_path).await,
            "lpm-insights" => run_lpm_insights_wizard(config_path, None, false).await,
            "done" => return Ok(()),
            _ => unreachable!("guided config select returned unexpected setting"),
        };
        match outcome {
            Ok(()) => {}
            // A "no" to one setting's confirmation returns to the menu.
            Err(LpmError::ConfirmationDeclined(message)) => println!("  {message}"),
            Err(error) => return Err(error),
        }
    }
}

async fn maybe_offer_triage_advisor(config_path: &std::path::Path) -> Result<(), LpmError> {
    if read_string_value(config_path, SCRIPT_POLICY_KEY)?.as_deref() != Some("triage") {
        return Ok(());
    }

    let configure = cliclack::confirm("Configure the triage advisor now?")
        .initial_value(false)
        .interact()
        .map_err(prompt_err)?;
    if configure {
        run_triage_wizard(config_path, None, false).await?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct GuidedConfigSummary {
    script_policy: String,
    triage_advisor: String,
    sandbox_mode: String,
    sigstore_verify: String,
    sigstore_scope: String,
    sigstore_availability: String,
    signatures: &'static str,
    trust_policy: String,
    block_exotic_subdeps: &'static str,
    typosquat_guard: String,
    firewall_mode: String,
    integrity_mode: String,
    release_age: String,
    release_age_policy: String,
    source_analysis: &'static str,
    skill_settings: String,
    integrations: String,
    lpm_insights: &'static str,
}

fn read_guided_config_summary(
    config_path: &std::path::Path,
) -> Result<GuidedConfigSummary, LpmError> {
    let global = GlobalConfig::from_value(read_config(config_path)?)?;
    let sandbox_mode = global
        .get_table("sandbox")
        .and_then(|table| table.get("mode"))
        .and_then(toml::Value::as_str);
    let sigstore_value = |key: &str| {
        global
            .get_table("sigstore")
            .and_then(|table| table.get(key))
            .and_then(toml::Value::as_str)
    };
    let release_age_policy = global
        .get_str(RELEASE_AGE_POLICY_KEY)
        .map(|raw| crate::release_age_config::ReleaseAgePolicy::parse(RELEASE_AGE_POLICY_KEY, raw))
        .transpose()?;
    Ok(GuidedConfigSummary {
        script_policy: global
            .get_str(SCRIPT_POLICY_KEY)
            .map(str::to_string)
            .filter(|value| SCRIPT_POLICY_VALUES.contains(&value.as_str()))
            .unwrap_or_else(|| "deny".to_string()),
        triage_advisor: global
            .get_str(TRIAGE_ADVISOR_KEY)
            .map(str::to_string)
            .filter(|value| TRIAGE_ADVISOR_VALUES.contains(&value.as_str()))
            .unwrap_or_else(|| "none".to_string()),
        sandbox_mode: sandbox_mode
            .filter(|value| SANDBOX_MODE_VALUES.contains(value))
            .map_or_else(|| "default".to_string(), str::to_string),
        sigstore_verify: sigstore_value("verify")
            .filter(|value| SIGSTORE_VERIFY_VALUES.contains(value))
            .map_or_else(|| "deny".to_string(), str::to_string),
        sigstore_scope: sigstore_value("scope")
            .filter(|value| SIGSTORE_SCOPE_VALUES.contains(value))
            .map_or_else(|| "approved".to_string(), str::to_string),
        sigstore_availability: sigstore_value("availability")
            .filter(|value| SIGSTORE_AVAILABILITY_VALUES.contains(value))
            .map_or_else(|| "best-effort".to_string(), str::to_string),
        signatures: format_bool_enabled(global.get_bool(SIGNATURES_KEY).unwrap_or(false)),
        trust_policy: {
            let configured = global
                .get_str(TRUST_POLICY_KEY)
                .and_then(lpm_resolver::TrustPolicyMode::parse);
            let posture = crate::security_approval::load_effective_authorized_posture()?
                .posture
                .trust_policy();
            match configured {
                Some(mode) if !mode.loosens(posture) => mode,
                _ => posture,
            }
            .as_str()
            .to_string()
        },
        block_exotic_subdeps: format_bool_enabled(match global.get_block_exotic_subdeps()? {
            Some(value) => value,
            None => crate::security_approval::load_effective_authorized_posture()?
                .posture
                .block_exotic_subdeps(),
        }),
        typosquat_guard: format_current_typosquat_guard(global.get_typosquat_guard_mode()),
        firewall_mode: format_current_firewall_mode(crate::npm_firewall_config::config_mode(
            &global,
        )?),
        integrity_mode: format_current_integrity_policy(global.get_integrity_policy()?),
        release_age: format_current_release_age(global.get_u64(RELEASE_AGE_KEY)),
        release_age_policy: release_age_policy.unwrap_or_default().as_str().to_string(),
        source_analysis: format_bool_enabled(
            crate::source_analysis_config::read_install_time_source_analysis(&global)?,
        ),
        skill_settings: format_current_skill_settings(read_skill_settings(config_path)?),
        integrations: format_socket_settings(read_socket_settings(config_path)?),
        lpm_insights: format_bool_enabled(
            crate::lpm_insights_config::read_fetch_lpm_security_insights(&global)?,
        ),
    })
}
