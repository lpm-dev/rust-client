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
        let mut payload = serde_json::json!({
            "success": true,
            TRUST_POLICY_KEY: value,
        });
        super::super::attach_pending_security_warnings(&mut payload);
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        let _ = crate::security_approval::take_security_warnings();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Set trust-policy = {}",
            install_ui::bold(value),
        ));
    }
}

pub(in crate::commands::config) async fn run_trust_policy_ignore_after_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let ignore_after_secs = if let Some(raw) = set {
        crate::trust_policy_config::parse_trust_policy_ignore_after(raw)?
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(LpmError::Config(
                "lpm config trust-policy-ignore-after requires a TTY; use `--set <duration|off>` instead"
                    .to_string(),
            ));
        }
        let cfg = GlobalConfig::from_value(read_config(config_path)?)?;
        let current = if cfg
            .get_value(crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY)
            .is_some()
        {
            crate::trust_policy_config::read_trust_policy_ignore_after_secs(&cfg)?
        } else {
            crate::security_approval::load_effective_authorized_posture()?
                .posture
                .trust_policy_ignore_after_secs()
        };
        let current_label = crate::trust_policy_config::format_trust_policy_ignore_after(current);
        println!();
        println!("  current: {}", current_label.cyan());
        let selected = cliclack::select(
            "Ignore trust-policy downgrades for versions published longer ago than:",
        )
        .item(
            "off",
            "off",
            "default; check all versions regardless of age",
        )
        .item("1y", "1y", "ignore downgrades older than 365 days")
        .item("180d", "180d", "ignore downgrades older than 180 days")
        .item("30d", "30d", "ignore downgrades older than 30 days")
        .initial_value(match current_label.as_str() {
            "1y" => "1y",
            "180d" => "180d",
            "30d" => "30d",
            _ => "off",
        })
        .interact()
        .map_err(prompt_err)?;
        crate::trust_policy_config::parse_trust_policy_ignore_after(selected)?
    };

    let formatted = crate::trust_policy_config::format_trust_policy_ignore_after(ignore_after_secs);
    update_config(config_path, |config| {
        crate::security_floor::reject_looser_trust_policy_ignore_after_write(
            config,
            ignore_after_secs,
        )?;
        let current_req = crate::trust_policy_config::trust_policy_ignore_after_request(config)?;
        let current_config = (current_req.source
            == crate::trust_policy_config::TrustPolicyRequestSource::Config)
            .then_some(current_req.secs);
        crate::security_approval::authorize_persistent_trust_policy_ignore_after(
            ignore_after_secs,
            current_config,
            json_output,
            &format!("lpm config trust-policy-ignore-after --set {formatted}"),
        )?;
        let table = config.table_mut();
        let stored_secs = ignore_after_secs.unwrap_or(0);
        table.insert(
            crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY.to_string(),
            toml::Value::Integer(i64::try_from(stored_secs).unwrap_or(i64::MAX)),
        );
        Ok(((), true))
    })
    .await?;

    if json_output {
        let mut payload = serde_json::json!({
            "success": true,
            crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY: ignore_after_secs.unwrap_or(0),
            "formatted": formatted,
        });
        super::super::attach_pending_security_warnings(&mut payload);
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        let _ = crate::security_approval::take_security_warnings();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Set trust-policy-ignore-after = {}",
            install_ui::bold(&formatted),
        ));
    }
    Ok(())
}
