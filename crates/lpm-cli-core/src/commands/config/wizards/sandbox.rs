use super::prelude::*;

pub(in crate::commands::config) const SANDBOX_MODE_VALUES: &[&str] = &["default", "strict", "none"];

pub(in crate::commands::config) async fn run_sandbox_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(v) = set {
        apply_sandbox_mode(
            config_path,
            v,
            json_output,
            &format!("lpm config sandbox --set {v}"),
        )
        .await?;
        announce_sandbox_set(v, json_output);
        return Ok(());
    }

    if !std::io::stdin().is_terminal() {
        return Err(LpmError::Config(
            "lpm config sandbox requires a TTY; use `--set default|strict|none` instead"
                .to_string(),
        ));
    }

    let current = read_sandbox_mode(config_path)?
        .filter(|value| SANDBOX_MODE_VALUES.contains(&value.as_str()))
        .unwrap_or_else(|| "default".to_string());
    println!();
    println!("  current: {}", current.cyan());
    let new_value: &str = cliclack::select("How strict should the install-time sandbox be?")
        .item(
            "default",
            "default — filesystem + env containment, outbound network allowed",
            "recommended",
        )
        .item(
            "strict",
            "strict  — + outbound network denied",
            "paranoid / CI / enterprise",
        )
        .item(
            "none",
            "none    — sandbox off",
            "NOT recommended — full host access for every script",
        )
        .initial_value(current.as_str())
        .interact()
        .map_err(prompt_err)?;

    // DX redline: confirm when the user picks `none` in
    // the interactive wizard. The `--set none` form trusts the
    // operator (no TTY check); only the wizard prompts.
    if new_value == "none" {
        println!();
        println!(
            "  {}: setting sandbox mode to {} means every lifecycle script that runs \
             gets full host access — filesystem open, full env (credentials), network. \
             This is the npm-default shape; LPM does not recommend it as a persistent \
             posture.",
            "warning".yellow(),
            "none".yellow().bold()
        );
        let confirmed = cliclack::confirm(
            "Are you sure you want sandbox = none for every install on this machine?",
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

    apply_sandbox_mode(
        config_path,
        new_value,
        json_output,
        &format!("lpm config sandbox --set {new_value}"),
    )
    .await?;
    announce_sandbox_set(new_value, json_output);
    Ok(())
}

pub(in crate::commands::config) async fn apply_sandbox_mode(
    config_path: &std::path::Path,
    value: &str,
    json_output: bool,
    proposed_command: &str,
) -> Result<(), LpmError> {
    if !SANDBOX_MODE_VALUES.contains(&value) {
        return Err(LpmError::Config(format!(
            "invalid sandbox mode '{value}'; must be one of: {}",
            SANDBOX_MODE_VALUES.join(" | ")
        )));
    }
    let requested = ResolvedSandboxMode::parse_for_security_floor(value)
        .ok_or_else(|| LpmError::Config(format!("invalid sandbox mode '{value}'")))?;
    update_config(config_path, |config| {
        validate_sandbox_table(config, config_path)?;
        crate::security_floor::reject_looser_sandbox_mode_write(config, requested)?;
        crate::security_approval::authorize_persistent_sandbox_mode(
            requested,
            json_output,
            proposed_command,
        )?;
        let top = config.table_mut();
        let sandbox_section = top
            .entry("sandbox".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let sandbox_table = sandbox_section.as_table_mut().ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `[sandbox]` is not a TOML table — refusing to clobber",
                config_path.display(),
            ))
        })?;
        sandbox_table.insert("mode".to_string(), toml::Value::String(value.to_string()));
        Ok(((), true))
    })
    .await
}

fn validate_sandbox_table(
    config: &GlobalConfig,
    config_path: &std::path::Path,
) -> Result<(), LpmError> {
    if config
        .get_value("sandbox")
        .is_some_and(|section| !section.is_table())
    {
        return Err(LpmError::Config(format!(
            "{}: `[sandbox]` is not a TOML table — refusing to clobber",
            config_path.display(),
        )));
    }
    Ok(())
}

pub(in crate::commands::config) fn read_sandbox_mode(
    config_path: &std::path::Path,
) -> Result<Option<String>, LpmError> {
    let cfg = read_config(config_path)?;
    Ok(cfg
        .get("sandbox")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("mode"))
        .and_then(|v| v.as_str())
        .map(String::from))
}

pub(in crate::commands::config) fn announce_sandbox_set(value: &str, json_output: bool) {
    if json_output {
        let mut payload = serde_json::json!({
            "success": true,
            "sandbox": { "mode": value },
        });
        super::super::attach_pending_security_warnings(&mut payload);
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        let _ = crate::security_approval::take_security_warnings();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Set [sandbox] mode = {}",
            install_ui::bold(value)
        ));
    }
}
