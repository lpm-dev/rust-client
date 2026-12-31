use crate::install_ui;
use lpm_common::LpmError;
use lpm_plugin::registry::PluginDef;

const PROJECT_OWNED_TOOLS: &[&str] = &["tsdown"];

#[derive(Debug, Clone)]
struct ManagedToolRow {
    name: String,
    installed: Vec<String>,
    current: String,
    latest: String,
    status: String,
    update_supported: bool,
    error: Option<String>,
}

/// Manage the tools behind lint, fmt, bundle, and check.
#[derive(Clone, Debug, clap::Subcommand)]
pub enum PluginCmd {
    /// List installed managed plugins.
    #[command(alias = "ls")]
    List,
    /// List managed plugins with a newer release.
    Outdated,
    /// Update a plugin to its latest version.
    #[command(alias = "upgrade")]
    Update {
        /// Plugin to update; omit to update every plugin.
        name: Option<String>,
    },
    /// Remove a plugin.
    #[command(aliases = ["rm", "uninstall"])]
    Remove {
        /// Plugin to remove, as `<name>` for every version or `<name>@<version>`.
        name: String,
    },
}

/// Handle `lpm plugin` subcommands.
pub async fn run(action: PluginCmd, json_output: bool) -> Result<(), LpmError> {
    match action {
        PluginCmd::List => list(json_output).await,
        PluginCmd::Outdated => outdated(json_output).await,
        PluginCmd::Update { name } => update(name.as_deref(), json_output).await,
        PluginCmd::Remove { name } => remove(&name, json_output),
    }
}

/// List installed plugins and check for updates.
async fn list(json_output: bool) -> Result<(), LpmError> {
    let rows = local_managed_tool_rows().await?;

    if json_output {
        let plugins = rows_to_json(&rows);
        let json = serde_json::json!({
            "success": true,
            "plugins": plugins,
            "count": plugins.len(),
        });
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
        return Ok(());
    }

    print_plugin_table(&rows);
    install_ui::done_untrusted(&format!(
        "{} managed {}",
        rows.len(),
        if rows.len() == 1 { "plugin" } else { "plugins" }
    ));

    Ok(())
}

async fn outdated(json_output: bool) -> Result<(), LpmError> {
    let rows = upstream_managed_tool_rows().await?;

    if json_output {
        let plugins = rows_to_json(&rows);
        let project_owned: Vec<serde_json::Value> = PROJECT_OWNED_TOOLS
            .iter()
            .map(|name| {
                serde_json::json!({
                    "name": name,
                    "kind": "project",
                    "update_supported": false,
                    "note": "project dependency; use lpm outdated or lpm upgrade",
                })
            })
            .collect();
        let outdated_count = rows
            .iter()
            .filter(|row| row.status == "update available")
            .count();
        let json = serde_json::json!({
            "success": true,
            "plugins": plugins,
            "project_owned": project_owned,
            "outdated_count": outdated_count,
            "count": rows.len(),
        });
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
        return Ok(());
    }

    print_plugin_table(&rows);
    eprintln!(
        "  {}",
        install_ui::dim("tsdown is project-owned; use `lpm outdated` or `lpm upgrade`")
    );
    install_ui::done_untrusted(&format!(
        "Checked {} managed {}",
        rows.len(),
        if rows.len() == 1 { "plugin" } else { "plugins" }
    ));
    Ok(())
}

fn print_plugin_table(rows: &[ManagedToolRow]) {
    let plugin_width = rows
        .iter()
        .map(|row| row.name.len())
        .chain(std::iter::once("Plugin".len()))
        .max()
        .unwrap_or("Plugin".len());
    let current_width = rows
        .iter()
        .map(|row| row.current.len())
        .chain(std::iter::once("Current".len()))
        .max()
        .unwrap_or("Current".len());
    let latest_width = rows
        .iter()
        .map(|row| row.latest.len())
        .chain(std::iter::once("Latest".len()))
        .max()
        .unwrap_or("Latest".len());

    let header = format!(
        "{:<plugin_width$}  {:<current_width$}  {:<latest_width$}  Status",
        "Plugin", "Current", "Latest"
    );
    println!("{}", install_ui::dim(&header));
    for row in rows {
        let name = &row.name;
        let current = &row.current;
        let latest = &row.latest;
        let status = &row.status;
        let current_col = install_ui::dim(&format!("{current:<current_width$}"));
        let latest_col = if status == "update available" {
            install_ui::yellow(&format!("{latest:<latest_width$}"))
        } else {
            install_ui::field(&format!("{latest:<latest_width$}"))
        };
        let status_col = match status.as_str() {
            "current" => install_ui::status_ok(status),
            "update available" => install_ui::yellow(status),
            "not installed" => install_ui::dim(status),
            "check failed" => install_ui::red(status),
            _ => install_ui::field(status),
        };
        println!("{name:<plugin_width$}  {current_col}  {latest_col}  {status_col}");
        if let Some(error) = &row.error {
            println!("{}  {}", " ".repeat(plugin_width), install_ui::dim(error));
        }
    }
    println!();
}

async fn local_managed_tool_rows() -> Result<Vec<ManagedToolRow>, LpmError> {
    let plugin_latest = lpm_plugin::versions::get_all_latest_versions().await;
    let mut rows = Vec::new();
    for def in sorted_plugin_defs() {
        let selected = plugin_latest
            .get(def.name)
            .cloned()
            .unwrap_or_else(|| def.latest_version.to_string());
        let installed = lpm_plugin::store::list_installed_versions(def.name)?;
        rows.push(local_managed_tool_row(def.name, installed, selected));
    }
    for &engine_name in lpm_plugin::user_facing_engine_tool_names() {
        let selected = lpm_plugin::get_latest_engine_version(engine_name)?;
        let installed = lpm_plugin::list_installed_engine_versions(engine_name)?;
        rows.push(local_managed_tool_row(engine_name, installed, selected));
    }
    Ok(rows)
}

async fn upstream_managed_tool_rows() -> Result<Vec<ManagedToolRow>, LpmError> {
    let plugin_latest = lpm_plugin::versions::get_all_latest_versions().await;
    let defs = sorted_plugin_defs();
    let engine_names = lpm_plugin::user_facing_engine_tool_names();
    let (plugin_upstreams, engine_upstreams) = futures::join!(
        lpm_plugin::versions::peek_latest_from_github_batch(&defs),
        futures::future::join_all(
            engine_names
                .iter()
                .map(|name| lpm_plugin::peek_latest_engine_version(name))
        ),
    );
    let mut rows = Vec::with_capacity(defs.len() + engine_names.len());
    for (def, upstream) in defs.into_iter().zip(plugin_upstreams) {
        let current = plugin_latest
            .get(def.name)
            .cloned()
            .unwrap_or_else(|| def.latest_version.to_string());
        rows.push(match upstream {
            Ok(latest) => managed_plugin_row(def, current, latest, None)?,
            Err(error) => managed_plugin_row(def, current.clone(), current, Some(error))?,
        });
    }

    for (&engine_name, engine_upstream) in engine_names.iter().zip(engine_upstreams) {
        let current = lpm_plugin::get_latest_engine_version(engine_name)?;
        match engine_upstream {
            Ok(latest) => rows.push(managed_engine_row(engine_name, current, latest, None)?),
            Err(error) => rows.push(managed_engine_row(
                engine_name,
                current.clone(),
                current,
                Some(error),
            )?),
        }
    }
    Ok(rows)
}

fn sorted_plugin_defs() -> Vec<&'static PluginDef> {
    let mut defs: Vec<&'static PluginDef> = lpm_plugin::registry::list_plugins().iter().collect();
    defs.sort_by_key(|def| def.name);
    defs
}

fn managed_plugin_row(
    def: &PluginDef,
    current: String,
    latest: String,
    error: Option<String>,
) -> Result<ManagedToolRow, LpmError> {
    let installed = lpm_plugin::store::list_installed_versions(def.name)?;
    Ok(managed_tool_row(
        def.name, installed, current, latest, error,
    ))
}

fn managed_engine_row(
    name: &str,
    current: String,
    latest: String,
    error: Option<String>,
) -> Result<ManagedToolRow, LpmError> {
    let installed = lpm_plugin::list_installed_engine_versions(name)?;
    Ok(managed_tool_row(name, installed, current, latest, error))
}

fn managed_tool_row(
    name: &str,
    installed: Vec<String>,
    current: String,
    latest: String,
    error: Option<String>,
) -> ManagedToolRow {
    let status = if error.is_some() {
        "check failed".to_string()
    } else if version_is_newer(&latest, &current) {
        "update available".to_string()
    } else if installed.is_empty() {
        "not installed".to_string()
    } else {
        "current".to_string()
    };

    ManagedToolRow {
        name: name.to_string(),
        installed,
        current,
        latest,
        status,
        update_supported: true,
        error,
    }
}

fn local_managed_tool_row(name: &str, installed: Vec<String>, selected: String) -> ManagedToolRow {
    let (current, status) = if installed.is_empty() {
        ("not installed".to_string(), "not installed".to_string())
    } else if installed.iter().any(|version| version == &selected) {
        (installed.join(", "), "current".to_string())
    } else {
        (installed.join(", "), "update available".to_string())
    };

    ManagedToolRow {
        name: name.to_string(),
        installed,
        current,
        latest: selected,
        status,
        update_supported: true,
        error: None,
    }
}

fn rows_to_json(rows: &[ManagedToolRow]) -> Vec<serde_json::Value> {
    rows.iter()
        .map(|row| {
            serde_json::json!({
                "name": row.name,
                "kind": "plugin",
                "installed": row.installed,
                "current": row.current,
                "latest": row.latest,
                "status": row.status,
                "outdated": row.status == "update available",
                "update_supported": row.update_supported,
                "error": row.error,
            })
        })
        .collect()
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    match (
        lpm_semver::Version::parse(candidate),
        lpm_semver::Version::parse(current),
    ) {
        (Ok(candidate), Ok(current)) => candidate > current,
        _ => candidate > current,
    }
}

/// Remove a plugin (specific version or all versions).
fn remove(name: &str, json_output: bool) -> Result<(), LpmError> {
    // Check if name contains @ for specific version: "oxlint@1.57.0"
    let (plugin, version) = if let Some((n, v)) = name.split_once('@') {
        (n, Some(v))
    } else {
        (name, None)
    };

    if PROJECT_OWNED_TOOLS.contains(&plugin) {
        return Err(LpmError::Plugin(format!(
            "{plugin} is project-owned. Use `lpm uninstall {plugin}` or edit package.json dependencies."
        )));
    }

    const RETIRED_PLUGINS: &[&str] = &["biome"];

    if lpm_plugin::user_facing_engine_tool_names().contains(&plugin) {
        return remove_engine_plugin(plugin, version, json_output);
    }
    if lpm_plugin::registry::get_plugin(plugin).is_none() && !RETIRED_PLUGINS.contains(&plugin) {
        return Err(LpmError::Plugin(format!(
            "unknown managed plugin: {plugin:?}"
        )));
    }

    if let Some(ver) = version {
        let removed = lpm_plugin::store::remove_version(plugin, ver)?;
        if json_output {
            let json = serde_json::json!({
                "success": true,
                "removed": removed,
                "plugin": plugin,
                "version": ver,
            });
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if removed {
            install_ui::done_untrusted(&format!("Removed {plugin}@{ver}"));
        } else {
            install_ui::warn_untrusted(&format!("{plugin}@{ver} not installed"));
        }
    } else {
        let count = lpm_plugin::store::remove_all(plugin)?;
        if json_output {
            let json = serde_json::json!({
                "success": true,
                "removed": count,
                "plugin": plugin,
            });
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if count > 0 {
            install_ui::done_untrusted(&format!(
                "Removed {plugin} ({count} {})",
                if count == 1 { "version" } else { "versions" }
            ));
        } else {
            install_ui::warn_untrusted(&format!("{plugin} not installed"));
        }
    }

    Ok(())
}

fn remove_engine_plugin(
    plugin: &str,
    version: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(ver) = version {
        let removed = lpm_plugin::remove_engine_version(plugin, ver)?;
        if json_output {
            let json = serde_json::json!({
                "success": true,
                "removed": removed,
                "plugin": plugin,
                "version": ver,
            });
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if removed {
            install_ui::done_untrusted(&format!("Removed {plugin}@{ver}"));
        } else {
            install_ui::warn_untrusted(&format!("{plugin}@{ver} not installed"));
        }
    } else {
        let count = lpm_plugin::remove_all_engine_versions(plugin)?;
        if json_output {
            let json = serde_json::json!({
                "success": true,
                "removed": count,
                "plugin": plugin,
            });
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if count > 0 {
            install_ui::done_untrusted(&format!(
                "Removed {plugin} ({count} {})",
                if count == 1 { "version" } else { "versions" }
            ));
        } else {
            install_ui::warn_untrusted(&format!("{plugin} not installed"));
        }
    }

    Ok(())
}

/// Update a specific plugin or all plugins to latest version.
async fn update(plugin_name: Option<&str>, json_output: bool) -> Result<(), LpmError> {
    if let Some(name) = plugin_name {
        if PROJECT_OWNED_TOOLS.contains(&name) {
            return Err(LpmError::Plugin(format!(
                "{name} is project-owned and is not updated by `lpm plugin update`. \
                 Use `lpm outdated` or `lpm upgrade`."
            )));
        }

        // Update specific plugin
        let previous = latest_installed_version(name)?;
        let outcome = if lpm_plugin::user_facing_engine_tool_names().contains(&name) {
            let version = if json_output {
                lpm_plugin::update_engine(name).await?
            } else {
                let mut observer = render_engine_update_event;
                lpm_plugin::update_engine_with_observer(name, &mut observer).await?
            };
            lpm_plugin::PluginUpdateOutcome {
                version,
                check_error: None,
            }
        } else if json_output {
            lpm_plugin::update_plugin_outcome(name).await?
        } else {
            let mut observer = render_plugin_update_event;
            lpm_plugin::update_plugin_with_observer(name, &mut observer).await?
        };
        if json_output {
            let mut json = serde_json::json!({
                "success": true,
                "plugin": name,
                "version": outcome.version,
            });
            if let Some(err) = &outcome.check_error {
                json["update_check_failed"] = serde_json::json!(true);
                json["warning"] =
                    serde_json::json!(format!("failed to check for {name} updates: {err}"));
            }
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else if let Some(err) = &outcome.check_error {
            install_ui::warn_untrusted(&format!("Failed to check for {name} updates: {err}"));
            if previous.is_some() {
                install_ui::warn_untrusted(&format!(
                    "Kept {name} {}; update check failed",
                    outcome.version
                ));
            } else {
                install_ui::warn_untrusted(&format!(
                    "Using cached/bundled {name} {}; update check failed",
                    outcome.version
                ));
            }
        } else {
            install_ui::done_line(format_update_message(
                name,
                previous.as_deref(),
                &outcome.version,
            ));
        }
    } else {
        // Update all managed tools that are installed.
        let mut updated = Vec::new();
        let mut installed_plugins = Vec::new();
        for def in lpm_plugin::registry::list_plugins() {
            let installed = lpm_plugin::store::list_installed_versions(def.name)?;
            if !installed.is_empty() {
                installed_plugins.push((def, installed));
            }
        }
        let installed_defs: Vec<_> = installed_plugins.iter().map(|(def, _)| *def).collect();
        let prefetched_versions =
            lpm_plugin::versions::peek_latest_from_github_batch(&installed_defs).await;

        for ((def, installed), prefetched) in installed_plugins.into_iter().zip(prefetched_versions)
        {
            let previous = installed.last().map(String::as_str);
            let outcome = if json_output {
                lpm_plugin::update_plugin_with_prefetched_latest(def.name, prefetched).await?
            } else {
                let mut observer = render_plugin_update_event;
                lpm_plugin::update_plugin_with_prefetched_latest_and_observer(
                    def.name,
                    prefetched,
                    &mut observer,
                )
                .await?
            };
            if !json_output {
                if let Some(err) = &outcome.check_error {
                    install_ui::warn_untrusted(&format!(
                        "Failed to check for {} updates: {err}",
                        def.name
                    ));
                    install_ui::warn_untrusted(&format!(
                        "Kept {} {}; update check failed",
                        def.name, outcome.version
                    ));
                } else {
                    install_ui::done_line(format_update_message(
                        def.name,
                        previous,
                        &outcome.version,
                    ));
                }
            }
            let mut row = serde_json::json!({
                "plugin": def.name,
                "version": outcome.version,
            });
            if let Some(err) = &outcome.check_error {
                row["update_check_failed"] = serde_json::json!(true);
                row["warning"] =
                    serde_json::json!(format!("failed to check for {} updates: {err}", def.name));
            }
            updated.push(row);
        }

        let mut engine_errors: Vec<(String, String)> = Vec::new();
        for &engine_name in lpm_plugin::user_facing_engine_tool_names() {
            let installed_engine = lpm_plugin::list_installed_engine_versions(engine_name)?;
            if !installed_engine.is_empty() {
                let previous = installed_engine.last().map(String::as_str);
                let result = if json_output {
                    lpm_plugin::update_engine(engine_name).await
                } else {
                    let mut observer = render_engine_update_event;
                    lpm_plugin::update_engine_with_observer(engine_name, &mut observer).await
                };
                match result {
                    Ok(version) => {
                        if !json_output {
                            install_ui::done_line(format_update_message(
                                engine_name,
                                previous,
                                &version,
                            ));
                        }
                        updated.push(serde_json::json!({
                            "plugin": engine_name,
                            "version": version,
                        }));
                    }
                    Err(error) => {
                        if !json_output {
                            install_ui::warn_untrusted(&format!(
                                "Failed to update {engine_name}: {error}"
                            ));
                        }
                        engine_errors.push((engine_name.to_string(), error.to_string()));
                    }
                }
            }
        }

        if json_output {
            let mut json = serde_json::json!({
                "success": engine_errors.is_empty(),
                "updated": updated,
                "count": updated.len(),
            });
            if !engine_errors.is_empty() {
                json["errors"] = serde_json::json!(
                    engine_errors
                        .iter()
                        .map(|(plugin, message)| serde_json::json!({
                            "plugin": plugin,
                            "error": message,
                        }))
                        .collect::<Vec<_>>()
                );
            }
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
            if !engine_errors.is_empty() {
                return Err(LpmError::ExitCode(1));
            }
        } else if !engine_errors.is_empty() {
            let detail = engine_errors
                .into_iter()
                .map(|(plugin, msg)| format!("{plugin}: {msg}"))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(LpmError::Engine(detail));
        } else if updated.is_empty() {
            install_ui::warn("No managed plugins installed to update");
            eprintln!(
                "  {}",
                install_ui::dim(
                    "Run `lpm lint`, `lpm fmt`, or `lpm bundle` to install on first use"
                )
            );
        }
    }

    Ok(())
}

fn latest_installed_version(plugin_name: &str) -> Result<Option<String>, LpmError> {
    if lpm_plugin::user_facing_engine_tool_names().contains(&plugin_name) {
        let installed = lpm_plugin::list_installed_engine_versions(plugin_name)?;
        return Ok(installed.last().cloned());
    }
    let installed = lpm_plugin::store::list_installed_versions(plugin_name)?;
    Ok(installed.last().cloned())
}

fn render_plugin_update_event(event: lpm_plugin::PluginInstallEvent) {
    match event {
        lpm_plugin::PluginInstallEvent::Downloading { plugin, version } => {
            install_ui::phase_line(crate::install_ui::terminal_line!(
                "Downloading {} {}",
                plugin,
                install_ui::yellow(&version)
            ));
        }
        lpm_plugin::PluginInstallEvent::VerifiedChecksum { .. } => {
            install_ui::done("Verified SHA-256 checksum");
        }
    }
}

fn render_engine_update_event(event: lpm_plugin::EngineInstallEvent) {
    match event {
        lpm_plugin::EngineInstallEvent::ResolvingLatest { engine } => {
            install_ui::phase_untrusted(&format!("Checking {engine} releases"));
        }
        lpm_plugin::EngineInstallEvent::Downloading { engine, version } => {
            install_ui::phase_line(crate::install_ui::terminal_line!(
                "Downloading {} {}",
                engine,
                install_ui::yellow(&version)
            ));
        }
        lpm_plugin::EngineInstallEvent::VerifiedIntegrity { .. } => {
            install_ui::done("Verified npm package integrity");
        }
    }
}

fn format_update_message(
    plugin_name: &str,
    previous: Option<&str>,
    version: &str,
) -> install_ui::TerminalLine {
    match previous {
        Some(previous) if previous != version => crate::install_ui::terminal_line!(
            "Updated {} {} {} {}",
            plugin_name,
            install_ui::yellow(previous),
            install_ui::dim("→"),
            install_ui::yellow(version),
        ),
        _ => crate::install_ui::terminal_line!(
            "Updated {} to {}",
            plugin_name,
            install_ui::yellow(version)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::format_update_message;
    use std::sync::Mutex;

    static COLOR_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn plugin_update_message_colors_versions_and_arrow() {
        let _guard = COLOR_LOCK.lock().unwrap();
        let previous_color = lpm_common::color::enabled();
        lpm_common::color::set_enabled(true);

        let message = format_update_message("oxlint", Some("1.57.0"), "1.58.0");

        lpm_common::color::set_enabled(previous_color);
        assert!(
            message.contains("\x1b[33m1.57.0\x1b[39m")
                && message.contains("\x1b[2m→\x1b[22m")
                && message.contains("\x1b[33m1.58.0\x1b[39m"),
            "update message must color both versions yellow and dim the arrow, got: {message:?}"
        );
    }

    #[test]
    fn plugin_help_uses_command_description_instead_of_internal_comment() {
        use clap::CommandFactory as _;
        let cli = crate::cli::args::Cli::command();
        let plugin_cmd = cli
            .find_subcommand("plugin")
            .expect("plugin subcommand must exist");
        let about = plugin_cmd
            .get_about()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            !about.contains("What `lpm plugin` does"),
            "internal doc comment must not leak into plugin help: {about}"
        );
    }
}
