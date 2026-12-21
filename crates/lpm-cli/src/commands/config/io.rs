use crate::sandbox_config::ResolvedSandboxMode;
use crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY;
use lpm_common::LpmError;

use super::GlobalConfig;
use super::wizards::{
    RELEASE_AGE_KEY, RELEASE_AGE_POLICY_KEY, SCRIPT_POLICY_KEY, TYPOSQUAT_GUARD_KEY,
    TyposquatGuardSelection, parse_config_bool,
};

#[cfg(test)]
pub(crate) use lpm_cli_config::io::wait_for_config_lock_contention;
pub(super) use lpm_cli_config::io::{
    ConfigFileSnapshot, acquire_config_lock, config_value_at_path, config_value_for_display,
    config_value_to_json, ensure_config_parent, read_config, remove_config_value_at_path,
    write_config,
};
pub(crate) use lpm_cli_config::io::{redact_config_json_value, with_config_transaction_lock};

pub(crate) async fn update_config<R>(
    path: &std::path::Path,
    update: impl FnOnce(&mut GlobalConfig) -> Result<(R, bool), LpmError>,
) -> Result<R, LpmError> {
    ensure_config_parent(path)?;
    let lock_path = path.with_file_name(".config.lock");
    let _lock = acquire_config_lock(&lock_path).await?;
    let snapshot = ConfigFileSnapshot::capture(path)?;
    let posture_transaction = crate::security_approval::begin_authorized_posture_transaction()?;
    let mut config = GlobalConfig::from_value(snapshot.parse(path)?)?;
    let (result, storage_changed) = update(&mut config)?;
    config.validate_security_controls()?;
    let config = config.into_value();
    let config_changed = storage_changed && snapshot.differs_from(&config, path)?;
    if config_changed {
        write_config(path, &config, snapshot.content.as_deref())?;
    }
    if let Err(error) = posture_transaction.commit() {
        let rollback = if config_changed {
            snapshot.restore(path)
        } else {
            Ok(())
        };
        return Err(posture_commit_failure(error, rollback));
    }
    Ok(result)
}

fn posture_commit_failure(error: LpmError, config_rollback: Result<(), LpmError>) -> LpmError {
    let Err(rollback_error) = config_rollback else {
        return error;
    };
    let (error, unreported) =
        error.with_note(format!("config rollback also failed: {rollback_error}"));
    if let Some(note) = unreported {
        crate::output::warn(&note);
    }
    error
}

pub(super) fn guard_generic_set_against_force_floor(
    config: &GlobalConfig,
    key: &str,
    value: &str,
) -> Result<(), LpmError> {
    let global = config;
    match key {
        "force-security-floor"
            if crate::security_floor::force_security_floor_enabled(global)
                && lpm_cli_config::parse_user_bool(value) == Some(false) =>
        {
            authorize_force_floor_removal()?;
        }
        SCRIPT_POLICY_KEY => {
            if let Ok(requested) = crate::script_policy_config::ScriptPolicy::parse(value) {
                crate::security_floor::reject_looser_script_policy_write(global, requested)?;
            }
        }
        RELEASE_AGE_KEY => {
            if let Some(requested_secs) = crate::release_age_config::parse_strict_u64_string(value)
            {
                crate::security_floor::reject_looser_release_age_write(global, requested_secs)?;
            }
        }
        RELEASE_AGE_POLICY_KEY => {
            if let Ok(requested) = crate::release_age_config::ReleaseAgePolicy::parse(key, value) {
                crate::security_floor::reject_looser_release_age_policy_write(global, requested)?;
            }
        }
        TYPOSQUAT_GUARD_KEY => {
            if let Some(requested) = TyposquatGuardSelection::parse(value) {
                crate::security_floor::reject_looser_typosquat_guard_write(global, requested)?;
            }
        }
        INSTALL_TIME_SOURCE_ANALYSIS_KEY => {
            if let Ok(requested) = parse_config_bool(value) {
                crate::security_floor::reject_looser_install_time_source_analysis_write(
                    global, requested,
                )?;
            }
        }
        crate::trust_policy_config::TRUST_POLICY_KEY => {
            if let Some(requested) = lpm_resolver::TrustPolicyMode::parse(value) {
                crate::security_floor::reject_looser_trust_policy_write(global, requested)?;
            }
        }
        crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY => {
            if let Ok(requested) =
                crate::trust_policy_config::parse_trust_policy_ignore_after(value)
            {
                crate::security_floor::reject_looser_trust_policy_ignore_after_write(
                    global, requested,
                )?;
            }
        }
        crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY => {
            if let Ok(requested) = parse_config_bool(value) {
                crate::security_floor::reject_looser_block_exotic_subdeps_write(global, requested)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn guard_generic_delete_against_force_floor(
    config: &GlobalConfig,
    key: &str,
) -> Result<(), LpmError> {
    let global = config;
    match key {
        RELEASE_AGE_KEY => crate::security_floor::reject_looser_release_age_write(
            global,
            crate::release_age_config::DEFAULT_MIN_RELEASE_AGE_SECS,
        )?,
        RELEASE_AGE_POLICY_KEY => crate::security_floor::reject_looser_release_age_policy_write(
            global,
            crate::release_age_config::ReleaseAgePolicy::Direct,
        )?,
        "sandbox" | "sandbox.mode" => crate::security_floor::reject_looser_sandbox_mode_write(
            global,
            ResolvedSandboxMode::Default,
        )?,
        TYPOSQUAT_GUARD_KEY => crate::security_floor::reject_looser_typosquat_guard_write(
            global,
            TyposquatGuardSelection::Default,
        )?,
        INSTALL_TIME_SOURCE_ANALYSIS_KEY => {
            crate::security_floor::reject_looser_install_time_source_analysis_write(
                global,
                crate::source_analysis_config::DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS,
            )?
        }
        crate::trust_policy_config::TRUST_POLICY_KEY => {
            if crate::security_floor::force_security_floor_enabled(global)
                && global.get_trust_policy()? != Some(lpm_resolver::TrustPolicyMode::Off)
            {
                crate::security_floor::reject_looser_trust_policy_write(
                    global,
                    crate::trust_policy_config::DEFAULT_TRUST_POLICY,
                )?;
            }
        }
        crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY => {
            if crate::security_floor::force_security_floor_enabled(global) {
                let effective = crate::security_approval::load_effective_authorized_posture()?;
                let post_delete = if effective.sources.trust_policy_ignore_after_secs
                    == crate::security_approval::PostureSourceKind::ManagedPolicy
                {
                    effective.posture.trust_policy_ignore_after_secs()
                } else {
                    None
                };
                crate::security_floor::reject_looser_trust_policy_ignore_after_write(
                    global,
                    post_delete,
                )?;
            }
        }
        crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY => {
            crate::security_floor::reject_looser_block_exotic_subdeps_write(
                global,
                crate::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS,
            )?
        }
        "force-security-floor" if crate::security_floor::force_security_floor_enabled(global) => {
            authorize_force_floor_removal()?;
        }
        crate::socket_config::SOCKET_TABLE | crate::socket_config::FIREWALL_SETTING => {
            crate::security_floor::reject_looser_socket_firewall_write(
                global,
                crate::socket_config::DEFAULT_FIREWALL,
            )?
        }
        crate::npm_firewall_config::FIREWALL_CONFIG_SECTION | "firewall.mode" => {
            // A section delete also drops the policy table, whose floor
            // check would otherwise answer before a managed policy holding
            // the mode.
            crate::security_floor::reject_looser_firewall_mode_write(
                global,
                crate::npm_firewall_config::NpmFirewallMode::Off,
            )?;
            reject_looser_firewall_policy_delete_of(global, key)?;
        }
        _ => reject_looser_firewall_policy_delete_of(global, key)?,
    }
    Ok(())
}

fn reject_looser_firewall_policy_delete_of(
    global: &GlobalConfig,
    key: &str,
) -> Result<(), LpmError> {
    if let Some(after) =
        firewall_policy_profile_after_delete(global, key, effective_policy_table_base)?
    {
        crate::security_floor::reject_looser_firewall_policy_delete(global, &after)?;
    }
    Ok(())
}

/// The profile installs run once `key` is deleted from `config.toml`, or
/// `None` when deleting `key` leaves `[firewall.npm.policies]` alone.
/// `base` gives what the approved profile makes of the groups a table leaves
/// out, and is asked only for a key that touches the policies.
pub(super) fn firewall_policy_profile_after_delete(
    config: &GlobalConfig,
    key: &str,
    base: impl FnOnce() -> Result<crate::npm_firewall_config::PolicyTableBase, LpmError>,
) -> Result<Option<lpm_registry::client::NpmFirewallPolicyProfile>, LpmError> {
    let firewall = crate::npm_firewall_config::FIREWALL_CONFIG_SECTION;
    let affects_policies = key == firewall
        || key == "firewall.npm"
        || key == "firewall.npm.policies"
        || key.starts_with("firewall.npm.policies.");
    if !affects_policies {
        return Ok(None);
    }
    let mut after = config.table().clone();
    remove_config_value_at_path(&mut after, key);
    let after = GlobalConfig::from_value(toml::Value::Table(after))?;
    let base = base()?;
    Ok(Some(
        crate::npm_firewall_config::config_policy_request_over(&after, base)?
            .unwrap_or(base.tableless),
    ))
}

/// What the effective approved posture makes of the groups a table leaves
/// out, as installs read it.
pub(super) fn effective_policy_table_base()
-> Result<crate::npm_firewall_config::PolicyTableBase, LpmError> {
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    Ok(crate::npm_firewall_config::policy_table_base_of_posture(
        &effective,
    ))
}

/// The same as the local signed posture alone sets it, without a managed
/// policy's actions, for updating that posture: a managed action copied there
/// would outlive its removal from the policy.
pub(super) fn local_policy_table_base()
-> Result<crate::npm_firewall_config::PolicyTableBase, LpmError> {
    let local = crate::security_approval::load_authorized_posture()?;
    Ok(crate::npm_firewall_config::PolicyTableBase::of(
        local.firewall_policy_profile(),
        local.firewall_mode(),
        false,
    ))
}

fn authorize_force_floor_removal() -> Result<(), LpmError> {
    crate::security_approval::ensure_global_unlock(
        crate::security_approval::ApprovalScope::FloorEdit,
        true,
        crate::security_approval::ApprovalSource::ConfigMutation,
        "Disabling force-security-floor requires an active global floor-edit grant.",
        &[],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_config_rollback_after_a_failed_posture_commit_keeps_the_commit_error_code() {
        let error = posture_commit_failure(
            LpmError::SecurityApprovalStore("approved posture write failed".into()),
            Err(LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "config.toml is read-only",
            ))),
        );

        assert_eq!(error.error_code(), "security_approval_store");
        assert!(
            error.to_string().contains(
                "approved posture write failed; config rollback also failed: \
                 IO error: config.toml is read-only"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_restored_config_after_a_failed_posture_commit_reports_the_commit_error_alone() {
        let error = posture_commit_failure(
            LpmError::SecurityApprovalStore("approved posture write failed".into()),
            Ok(()),
        );

        assert_eq!(
            error.to_string(),
            LpmError::SecurityApprovalStore("approved posture write failed".into()).to_string()
        );
    }
}
