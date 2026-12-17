use super::prelude::*;
use crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY;

pub(in crate::commands::config) async fn run_exotic_subdeps_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let enabled = if let Some(value) = set {
        parse_config_bool(value).map_err(|message| {
            LpmError::Config(format!("`{BLOCK_EXOTIC_SUBDEPS_KEY}` {message}"))
        })?
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(LpmError::Config(
                "lpm config exotic-subdeps requires a TTY; use `--set true|false` instead"
                    .to_string(),
            ));
        }
        let current = read_block_exotic_subdeps(config_path)?;
        println!();
        println!("  current: {}", format_bool_enabled(current).cyan());
        let selected: &str = cliclack::select(
            "Block exotic transitive dependencies (git, tarball URL, file:, link:)?",
        )
        .item(
            "true",
            "enabled",
            "default; require direct declarations or overrides for non-registry sources",
        )
        .item(
            "false",
            "disabled",
            "allow workspace-source-graph and lockfile exotic subdeps",
        )
        .initial_value(if current { "true" } else { "false" })
        .interact()
        .map_err(prompt_err)?;
        parse_config_bool(selected).map_err(|message| {
            LpmError::Config(format!("`{BLOCK_EXOTIC_SUBDEPS_KEY}` {message}"))
        })?
    };

    update_config(config_path, |config| {
        crate::security_floor::reject_looser_block_exotic_subdeps_write(config, enabled)?;
        crate::security_approval::authorize_persistent_block_exotic_subdeps(
            enabled,
            json_output,
            &format!("lpm config exotic-subdeps --set {enabled}"),
        )?;
        let table = config.table_mut();
        table.insert(
            BLOCK_EXOTIC_SUBDEPS_KEY.to_string(),
            toml::Value::Boolean(enabled),
        );
        Ok(((), true))
    })
    .await?;
    announce_bool_set(BLOCK_EXOTIC_SUBDEPS_KEY, enabled, json_output);
    Ok(())
}

pub(in crate::commands::config) fn read_block_exotic_subdeps(
    config_path: &std::path::Path,
) -> Result<bool, LpmError> {
    let config = read_config(config_path)?;
    let global = GlobalConfig::from_value(config)?;
    if let Some(value) = global.get_block_exotic_subdeps()? {
        return Ok(value);
    }
    Ok(
        crate::security_approval::load_effective_authorized_posture().map_or(
            crate::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS,
            |effective| effective.posture.block_exotic_subdeps(),
        ),
    )
}
