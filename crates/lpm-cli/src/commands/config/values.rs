use lpm_common::LpmError;

pub(super) fn validate_scalar(key: &str, value: &str) -> Result<(), LpmError> {
    let valid = match key {
        "" => false,
        "script-read-allow" | "max-sandbox-write-roots" => {
            return Err(LpmError::Config(format!(
                "`{key}` requires a TOML array; edit ~/.lpm/config.toml instead"
            )));
        }
        "engine-strict-dependencies" => {
            return Err(LpmError::Config(
                "`engine-strict-dependencies` is derived from `engine-strict`; set `engine-strict` instead"
                    .to_string(),
            ));
        }
        "save-prefix" => crate::save_spec::SavePrefix::parse_value(value).is_ok(),
        "save-exact" => {
            crate::save_config::coerce_bool(&toml::Value::String(value.to_string())).is_some()
        }
        "prefer-offline" => {
            crate::prefer_offline_config::parse_prefer_offline_bool(value).is_some()
        }
        "verify-deps-before-run" => {
            crate::verify_deps_config::VerifyDepsMode::parse_str(value).is_some()
        }
        "pm-on-fail" => crate::package_manager_policy::PmOnFailMode::parse_str(value).is_some(),
        "resolution-mode" => lpm_resolver::ResolutionMode::parse_str(value).is_ok(),
        "engine-strict"
        | "strict-peer-dependencies"
        | "auto-install-peers"
        | "audit-after-install"
        | "force-security-floor"
        | "runtime-auto-download"
        | "allowNew"
        | "autoBuild"
        | "noSecuritySummary"
        | "noSkills" => super::global_config::parse_user_bool(value).is_some(),
        "workspace-concurrency" => {
            crate::workspace_concurrency_config::parse_workspace_concurrency(value).is_ok()
        }
        "linker" => matches!(value, "hoisted" | "isolated"),
        "triage-advisor" => super::TRIAGE_ADVISOR_VALUES.contains(&value),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(LpmError::Config(format!(
            "invalid value for configuration key `{key}`"
        )))
    }
}
