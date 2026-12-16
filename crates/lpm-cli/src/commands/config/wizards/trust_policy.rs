use super::prelude::*;

pub(crate) const TRUST_POLICY_KEY: &str = crate::trust_policy_config::TRUST_POLICY_KEY;
pub(in crate::commands::config) const TRUST_POLICY_VALUES: &[&str] = &["off", "no-downgrade"];

pub(in crate::commands::config) async fn run_trust_policy_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let mode = if let Some(value) = set {
        parse_trust_policy_value(value)?
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(LpmError::Config(
                "lpm config trust-policy requires a TTY; use `--set off|no-downgrade` instead"
                    .to_string(),
            ));
        }

        let configured = read_string_value(config_path, TRUST_POLICY_KEY)?
            .and_then(|v| lpm_resolver::TrustPolicyMode::parse(&v));
        let posture = crate::security_approval::load_effective_authorized_posture()?
            .posture
            .trust_policy();
        let current = match configured {
            Some(mode) if !mode.loosens(posture) => mode,
            _ => posture,
        };
        println!();
        println!("  current: {}", current.as_str().cyan());
        let selected = cliclack::select("How should LPM handle npm trust downgrades?")
            .item("off", "off", "default")
            .item(
                "no-downgrade",
                "no-downgrade",
                "block versions that drop publisher/provenance trust",
            )
            .initial_value(current.as_str())
            .interact()
            .map_err(prompt_err)?;
        parse_trust_policy_value(selected)?
    };

    let value = mode.as_str();
    update_config(config_path, |config| {
        let current_config_mode = config.get_trust_policy()?;
        crate::security_floor::reject_looser_trust_policy_write(config, mode)?;
        crate::security_approval::authorize_persistent_trust_policy(
            mode,
            current_config_mode,
            json_output,
            &format!("lpm config trust-policy --set {value}"),
        )?;
        let table = config.table_mut();
        table.insert(
            TRUST_POLICY_KEY.to_string(),
            toml::Value::String(value.to_string()),
        );
        Ok(((), true))
    })
    .await?;
    announce_trust_policy_set(value, json_output);
    Ok(())
}

pub(in crate::commands::config) fn parse_trust_policy_value(
    value: &str,
) -> Result<lpm_resolver::TrustPolicyMode, LpmError> {
    lpm_resolver::TrustPolicyMode::parse(value).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid trust-policy '{value}'; must be one of: {}",
            TRUST_POLICY_VALUES.join(" | ")
        ))
    })
}

pub(in crate::commands::config) fn announce_trust_policy_set(value: &str, json_output: bool) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                TRUST_POLICY_KEY: value,
            }))
            .unwrap()
        );
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Set trust-policy = {}",
            install_ui::bold(value),
        ));
    }
}
