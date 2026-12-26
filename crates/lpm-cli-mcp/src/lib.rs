//! `lpm mcp`: the LPM MCP server, and its entries in editors' configurations.

mod hosted;
mod local_tools;
mod serve;

use lpm_cli_ui::install_ui;
use lpm_common::{LpmError, LpmRoot};
use lpm_registry::RegistryClient;
use serde_json::{Map, Value};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

#[derive(clap::Subcommand)]
pub enum McpAction {
    /// Configure the LPM server in existing editor configurations.
    Setup { name: Option<String> },
    /// Run the stdio server for an MCP client.
    Serve,
    /// Remove a named server from existing editor configurations.
    Remove { name: String },
    /// List configured servers for supported editors.
    Status,
}

/// `explicit_token` is the `--token` the command runs with, which the
/// commands `lpm mcp serve` runs for its local tools need too.
pub fn run<'fut>(
    client: &'fut RegistryClient,
    action: McpAction,
    json_output: bool,
    explicit_token: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        match action {
            McpAction::Setup { name } => setup(client, name.as_deref(), json_output).await,
            McpAction::Serve => {
                require_stdio_transport(std::io::stdin().is_terminal(), json_output)?;
                serve::serve(client, explicit_token).await
            }
            McpAction::Remove { name } => remove(&name, json_output).await,
            McpAction::Status => status(json_output).await,
        }
    })
}

/// Editor MCP config locations.
#[derive(Clone, Debug)]
struct EditorConfig {
    name: &'static str,
    global_path: Option<PathBuf>,
    server_key: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EditorSetupState {
    Configured,
    SkippedConfigNotFound,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EditorSetupResult {
    name: &'static str,
    state: EditorSetupState,
}

impl EditorSetupResult {
    fn configured_name(&self) -> Option<&'static str> {
        match &self.state {
            EditorSetupState::Configured => Some(self.name),
            EditorSetupState::SkippedConfigNotFound | EditorSetupState::Failed(_) => None,
        }
    }
}

fn get_editors() -> Result<Vec<EditorConfig>, LpmError> {
    let home = dirs::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            LpmError::Mcp("MCP configuration requires an absolute home directory".into())
        })?;

    #[allow(unused_mut)] // Mutated on macOS via cfg-gated .push() calls below
    let mut editors = vec![
        EditorConfig {
            name: "Claude Code",
            global_path: Some(home.join(".claude.json")),
            server_key: "mcpServers",
        },
        EditorConfig {
            name: "Cursor",
            global_path: Some(home.join(".cursor").join("mcp.json")),
            server_key: "mcpServers",
        },
        EditorConfig {
            name: "Windsurf",
            global_path: Some(
                home.join(".codeium")
                    .join("windsurf")
                    .join("mcp_config.json"),
            ),
            server_key: "mcpServers",
        },
    ];

    // Platform-specific editors
    #[cfg(target_os = "macos")]
    {
        editors.push(EditorConfig {
            name: "VS Code",
            global_path: Some(
                home.join("Library")
                    .join("Application Support")
                    .join("Code")
                    .join("User")
                    .join("mcp.json"),
            ),
            server_key: "servers",
        });
        editors.push(EditorConfig {
            name: "Claude Desktop",
            global_path: Some(
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json"),
            ),
            server_key: "mcpServers",
        });
    }

    #[cfg(target_os = "linux")]
    {
        editors.push(EditorConfig {
            name: "VS Code",
            global_path: Some(
                home.join(".config")
                    .join("Code")
                    .join("User")
                    .join("mcp.json"),
            ),
            server_key: "servers",
        });
    }

    Ok(editors)
}

fn default_server_config() -> Result<Value, LpmError> {
    let executable = std::env::current_exe()?;
    let command = executable
        .to_str()
        .ok_or_else(|| LpmError::Mcp("MCP launcher path must contain valid UTF-8".into()))?;
    // Editors must not resolve a project-controlled PATH entry.
    Ok(serde_json::json!({
        "command": command,
        "args": ["mcp", "serve"],
    }))
}

fn require_stdio_transport(stdin_is_terminal: bool, json_output: bool) -> Result<(), LpmError> {
    if json_output {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message:
                "`lpm mcp serve` owns stdout for MCP JSON-RPC and cannot be combined with `--json`"
                    .into(),
        });
    }
    if stdin_is_terminal {
        return Err(LpmError::Mcp(
            "`lpm mcp serve` is a stdio transport launched by an MCP client; run `lpm mcp setup` to configure an editor"
                .into(),
        ));
    }
    Ok(())
}

/// Remove the npm MCP server runtime that `lpm mcp serve` installed before
/// it served natively. An older `lpm` holds the runtime's lock shared while
/// it runs that server, so a held lock leaves the runtime for a later run.
fn remove_retired_runtime() {
    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    let runtime = root.retired_mcp_runtime();
    let Ok(metadata) = std::fs::symlink_metadata(&runtime) else {
        return;
    };
    let lock_path = root.retired_mcp_runtime_lock();
    let Ok(Some(lock)) = lpm_common::try_acquire_exclusive_lock(&lock_path) else {
        return;
    };
    let removed = if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) {
        std::fs::remove_dir_all(&runtime)
    } else {
        std::fs::remove_file(&runtime)
    };
    if let Err(error) = removed {
        tracing::debug!(
            target: "lpm_cli::mcp",
            "the retired MCP runtime at {} could not be removed: {error}",
            runtime.display()
        );
    }
    drop(lock);
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> Result<String, &'static str> {
    let stripped = lpm_common::strip_utf8_bom_str(input);
    let bytes = stripped.as_bytes();
    let mut no_comments = String::with_capacity(stripped.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_string {
            let ch = stripped[i..].chars().next().unwrap();
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment");
            }
        } else {
            let ch = stripped[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    // Remove trailing commas immediately before `}` or `]` outside strings.
    let mut out = String::with_capacity(no_comments.len());
    let nb = no_comments.as_bytes();
    let mut j = 0usize;
    in_string = false;
    escaped = false;
    while j < nb.len() {
        if in_string {
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += ch.len_utf8();
            continue;
        }
        if nb[j] == b'"' {
            in_string = true;
            out.push('"');
            j += 1;
        } else if nb[j] == b',' {
            let mut look = j + 1;
            while look < nb.len() && matches!(nb[look], b' ' | b'\t' | b'\r' | b'\n') {
                look += 1;
            }
            if look < nb.len() && matches!(nb[look], b'}' | b']') {
                j += 1;
            } else {
                out.push(',');
                j += 1;
            }
        } else {
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
        }
    }
    Ok(out)
}

fn load_config(path: &Path) -> Result<Value, LpmError> {
    let content =
        match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(serde_json::json!({}));
            }
            Err(error) => return Err(error.into()),
        };
    let clean = strip_jsonc_comments_and_trailing_commas(&content).map_err(|reason| {
        LpmError::Mcp(format!(
            "failed to parse MCP config at {}: {reason}",
            path.display()
        ))
    })?;
    serde_json::from_str(&clean).map_err(|error| {
        LpmError::Mcp(format!(
            "failed to parse MCP config at {}: {error}",
            path.display()
        ))
    })
}

fn existing_writable_config(path: &Path) -> Result<bool, LpmError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_file() {
        return Err(LpmError::Mcp(format!(
            "MCP config at {} must be a regular file, not a symlink or directory junction",
            path.display()
        )));
    }
    Ok(true)
}

fn write_config(path: &Path, config: &Value) -> Result<(), LpmError> {
    existing_writable_config(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let content = serde_json::to_string_pretty(config)?;
    lpm_common::write_file_atomic(path, format!("{content}\n"))?;
    Ok(())
}

fn ensure_server_map<'a>(
    config: &'a mut Value,
    server_key: &str,
) -> Result<&'a mut Map<String, Value>, LpmError> {
    if !config.is_object() {
        return Err(LpmError::Mcp(
            "MCP config root must be a JSON object".to_string(),
        ));
    }

    if config.get(server_key).is_none() {
        config[server_key] = serde_json::json!({});
    }

    config[server_key].as_object_mut().ok_or_else(|| {
        LpmError::Mcp(format!(
            "MCP config key \"{server_key}\" must be a JSON object"
        ))
    })
}

fn read_server_map<'a>(
    config: &'a Value,
    server_key: &str,
) -> Result<Option<&'a Map<String, Value>>, LpmError> {
    match config.get(server_key) {
        Some(value) => value.as_object().map(Some).ok_or_else(|| {
            LpmError::Mcp(format!(
                "MCP config key \"{server_key}\" must be a JSON object"
            ))
        }),
        None => Ok(None),
    }
}

fn add_server_to_config(
    config: &mut Value,
    server_key: &str,
    name: &str,
    server_config: &Value,
) -> Result<(), LpmError> {
    ensure_server_map(config, server_key)?.insert(name.to_string(), server_config.clone());
    Ok(())
}

fn remove_server_from_config(
    config: &mut Value,
    server_key: &str,
    name: &str,
) -> Result<bool, LpmError> {
    Ok(ensure_server_map(config, server_key)?
        .remove(name)
        .is_some())
}

fn list_servers(config: &Value, server_key: &str) -> Result<Vec<String>, LpmError> {
    Ok(read_server_map(config, server_key)?
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default())
}

fn setup_editors(
    editors: &[EditorConfig],
    name: &str,
    server_config: &Value,
) -> Vec<EditorSetupResult> {
    let mut results = Vec::with_capacity(editors.len());

    for editor in editors {
        let Some(path) = editor.global_path.as_ref() else {
            results.push(EditorSetupResult {
                name: editor.name,
                state: EditorSetupState::SkippedConfigNotFound,
            });
            continue;
        };
        let exists = match existing_writable_config(path) {
            Ok(exists) => exists,
            Err(error) => {
                results.push(EditorSetupResult {
                    name: editor.name,
                    state: EditorSetupState::Failed(error.to_string()),
                });
                continue;
            }
        };
        if !exists {
            results.push(EditorSetupResult {
                name: editor.name,
                state: EditorSetupState::SkippedConfigNotFound,
            });
            continue;
        }

        let outcome = load_config(path).and_then(|mut config| {
            add_server_to_config(&mut config, editor.server_key, name, server_config)?;
            write_config(path, &config)
        });
        match outcome {
            Ok(()) => results.push(EditorSetupResult {
                name: editor.name,
                state: EditorSetupState::Configured,
            }),
            Err(error) => results.push(EditorSetupResult {
                name: editor.name,
                state: EditorSetupState::Failed(error.to_string()),
            }),
        }
    }

    results
}

struct EditorRemoveOutcome {
    removed_from: Vec<&'static str>,
    failures: Vec<(&'static str, String)>,
}

fn remove_from_editors(editors: &[EditorConfig], name: &str) -> EditorRemoveOutcome {
    let mut removed_from = Vec::new();
    let mut failures = Vec::new();

    for editor in editors {
        let Some(path) = editor.global_path.as_ref() else {
            continue;
        };
        match existing_writable_config(path) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                failures.push((editor.name, error.to_string()));
                continue;
            }
        }

        let outcome = load_config(path).and_then(|mut config| {
            if remove_server_from_config(&mut config, editor.server_key, name)? {
                write_config(path, &config)?;
                Ok(true)
            } else {
                Ok(false)
            }
        });
        match outcome {
            Ok(true) => removed_from.push(editor.name),
            Ok(false) => {}
            Err(error) => failures.push((editor.name, error.to_string())),
        }
    }

    EditorRemoveOutcome {
        removed_from,
        failures,
    }
}

fn status_for_editors(editors: &[EditorConfig]) -> Vec<Value> {
    let mut results = Vec::new();

    for editor in editors {
        let path = match &editor.global_path {
            Some(path) => path,
            None => continue,
        };

        if !path.exists() {
            results.push(serde_json::json!({
                "editor": editor.name,
                "config_exists": false,
                "servers": [],
            }));
            continue;
        }

        match load_config(path).and_then(|config| list_servers(&config, editor.server_key)) {
            Ok(servers) => results.push(serde_json::json!({
                "editor": editor.name,
                "config_exists": true,
                "servers": servers,
            })),
            Err(error) => results.push(serde_json::json!({
                "editor": editor.name,
                "config_exists": true,
                "servers": [],
                "error": error.to_string(),
            })),
        }
    }

    results
}

async fn setup(
    client: &RegistryClient,
    server_name: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let name = server_name.unwrap_or("lpm-registry");
    let editors = get_editors()?;
    if !json_output {
        install_ui::phase("Configuring MCP servers for supported editors");
    }
    let server_config = default_server_config()?;
    let setup_results = setup_editors(&editors, name, &server_config);
    let configured: Vec<&'static str> = setup_results
        .iter()
        .filter_map(|result| result.configured_name())
        .collect();
    let failed: Vec<(&'static str, &str)> = setup_results
        .iter()
        .filter_map(|result| match &result.state {
            EditorSetupState::Failed(reason) => Some((result.name, reason.as_str())),
            _ => None,
        })
        .collect();
    remove_retired_runtime();
    let registry_server = client.hosted_mcp_url();

    if json_output {
        let mut payload = serde_json::json!({
            "success": failed.is_empty(),
            "server": name,
            "configured": configured,
            "command": server_config["command"],
            "args": server_config["args"],
            "registry_server": registry_server,
        });
        if !failed.is_empty() {
            payload["failed"] = serde_json::json!(
                failed
                    .iter()
                    .map(|(editor, reason)| serde_json::json!({"editor": editor, "error": reason}))
                    .collect::<Vec<_>>()
            );
        }
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        let editor_name_width = setup_results
            .iter()
            .map(|result| result.name.len())
            .max()
            .unwrap_or(0);
        for result in &setup_results {
            let name = format!("{:<editor_name_width$}", result.name);
            match &result.state {
                EditorSetupState::Configured => install_ui::done_line(
                    install_ui::TerminalLine::new("")
                        .field(&name)
                        .text(" ")
                        .green("configured"),
                ),
                EditorSetupState::SkippedConfigNotFound => install_ui::skipped_line(
                    install_ui::TerminalLine::new("")
                        .field(&name)
                        .text(" ")
                        .yellow("skipped (config not found)"),
                ),
                EditorSetupState::Failed(reason) => install_ui::warn_line(
                    install_ui::TerminalLine::new("")
                        .field(&name)
                        .text(" ")
                        .red("failed")
                        .text(" (")
                        .field(&lpm_common::sanitize_terminal_inline(reason))
                        .text(")"),
                ),
            }
        }

        if configured.is_empty() && failed.is_empty() {
            install_ui::warn("No supported editors detected");
            return Ok(());
        }

        if !configured.is_empty() {
            install_ui::done_line(install_ui::TerminalLine::new("Server name: ").yellow(name));
            install_ui::detail_line(
                install_ui::TerminalLine::new("  Registry tools come from ")
                    .field(&registry_server)
                    .text(", and install, add, and audit run here"),
            );
            install_ui::done("Done · restart your editor to pick up the new MCP server");
        }
    }

    if !failed.is_empty() {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

async fn remove(name: &str, json_output: bool) -> Result<(), LpmError> {
    let editors = get_editors()?;
    let EditorRemoveOutcome {
        removed_from,
        failures,
    } = remove_from_editors(&editors, name);

    if json_output {
        let mut payload = serde_json::json!({
            "success": failures.is_empty(),
            "server": name,
            "removed_from": removed_from,
        });
        if !failures.is_empty() {
            payload["failed"] = serde_json::json!(
                failures
                    .iter()
                    .map(|(editor, reason)| serde_json::json!({"editor": editor, "error": reason}))
                    .collect::<Vec<_>>()
            );
        }
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        for (editor, reason) in &failures {
            install_ui::warn_line(
                install_ui::TerminalLine::new("Failed to update ")
                    .field(editor)
                    .text(": ")
                    .field(&lpm_common::sanitize_terminal_inline(reason)),
            );
        }
        if removed_from.is_empty() && failures.is_empty() {
            install_ui::warn_line(
                install_ui::TerminalLine::new("Server \"")
                    .field(name)
                    .text("\" not found in any editor config"),
            );
        } else if !removed_from.is_empty() {
            for editor in &removed_from {
                install_ui::done_line(
                    install_ui::TerminalLine::new("Removed \"")
                        .field(name)
                        .text("\" from ")
                        .field(editor),
                );
            }
            install_ui::done_line(
                install_ui::TerminalLine::new("Removed \"")
                    .field(name)
                    .text("\" from ")
                    .field(&removed_from.len().to_string())
                    .text(if removed_from.len() == 1 {
                        " editor"
                    } else {
                        " editors"
                    }),
            );
        }
    }

    if !failures.is_empty() {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

async fn status(json_output: bool) -> Result<(), LpmError> {
    let editors = get_editors()?;
    let results = status_for_editors(&editors);
    let any_failed = results.iter().any(|r| r.get("error").is_some());

    if json_output {
        let json = serde_json::json!({
            "success": !any_failed,
            "editors": results,
        });
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
    } else {
        println!();
        for r in &results {
            let editor = r["editor"].as_str().unwrap_or("");
            if let Some(error) = r["error"].as_str() {
                println!(
                    "{}",
                    lpm_cli_ui::install_ui::terminal_line!(
                        "  {} {} {}",
                        install_ui::red("✗"),
                        install_ui::bold(editor),
                        install_ui::red(&lpm_common::sanitize_terminal_inline(error))
                    )
                );
                continue;
            }
            let servers = r["servers"].as_array().map_or(0, |a| a.len());
            let icon = if servers > 0 {
                install_ui::green("✓")
            } else {
                install_ui::dim("·")
            };
            let names = if servers > 0 {
                let names = r["servers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>();
                names.join(", ")
            } else {
                "no servers".to_string()
            };
            println!(
                "{}",
                lpm_cli_ui::install_ui::terminal_line!(
                    "  {} {} {}",
                    icon,
                    install_ui::bold(editor),
                    install_ui::dim(&names)
                )
            );
        }
        println!();
        if !any_failed {
            install_ui::done("MCP status loaded");
        }
    }

    if any_failed {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_editor(name: &'static str, path: PathBuf, server_key: &'static str) -> EditorConfig {
        EditorConfig {
            name,
            global_path: Some(path),
            server_key,
        }
    }

    #[test]
    fn load_config_rejects_oversized_editor_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();

        let error = load_config(&path).unwrap_err();

        let message = error.to_string();
        assert!(
            message.contains(&path.display().to_string())
                && message.contains("16777216-byte limit"),
            "error must identify MCP config and limit: {message}"
        );
    }

    #[test]
    fn setup_editors_updates_existing_configs_and_preserves_existing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let claude_path = dir.path().join("claude.json");
        let vscode_path = dir.path().join("vscode.json");

        std::fs::write(
            &claude_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "theme": "dark",
                "mcpServers": {
                    "existing": {
                        "command": "node",
                        "args": ["server.js"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(&vscode_path, "{}").unwrap();

        let editors = vec![
            test_editor("Claude", claude_path.clone(), "mcpServers"),
            test_editor("VS Code", vscode_path.clone(), "servers"),
        ];

        let setup_results =
            setup_editors(&editors, "lpm-registry", &default_server_config().unwrap());
        let configured: Vec<_> = setup_results
            .iter()
            .filter_map(|result| result.configured_name())
            .collect();

        assert_eq!(configured, vec!["Claude", "VS Code"]);

        let claude_config: Value =
            serde_json::from_str(&std::fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert_eq!(claude_config["theme"], "dark");
        assert!(claude_config["mcpServers"].get("existing").is_some());
        assert!(claude_config["mcpServers"].get("lpm-registry").is_some());

        let vscode_config: Value =
            serde_json::from_str(&std::fs::read_to_string(&vscode_path).unwrap()).unwrap();
        assert!(vscode_config["servers"].get("lpm-registry").is_some());
    }

    #[test]
    fn remove_from_editors_deletes_only_requested_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude.json");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "keep": {
                        "command": "node"
                    },
                    "drop": {
                        "command": "npx"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let editors = vec![test_editor("Claude", path.clone(), "mcpServers")];
        let outcome = remove_from_editors(&editors, "drop");

        assert_eq!(outcome.removed_from, vec!["Claude"]);
        assert!(outcome.failures.is_empty());

        let config: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(config["mcpServers"].get("drop").is_none());
        assert!(config["mcpServers"].get("keep").is_some());
    }

    #[test]
    fn status_for_editors_reports_server_lists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("windsurf.json");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "alpha": {},
                    "beta": {}
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let editors = vec![
            test_editor("Windsurf", path, "mcpServers"),
            test_editor("VS Code", dir.path().join("missing.json"), "servers"),
        ];

        let status = status_for_editors(&editors);

        assert_eq!(status.len(), 2);
        assert_eq!(status[0]["editor"], "Windsurf");
        assert_eq!(status[0]["servers"].as_array().unwrap().len(), 2);
        assert_eq!(status[1]["editor"], "VS Code");
        assert!(!status[1]["config_exists"].as_bool().unwrap());
    }

    #[test]
    fn setup_editors_fails_on_malformed_existing_config_without_overwriting_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude.json");
        std::fs::write(&path, "{not json").unwrap();
        let original = std::fs::read_to_string(&path).unwrap();
        let editors = vec![test_editor("Claude", path.clone(), "mcpServers")];

        let results = setup_editors(&editors, "lpm-registry", &default_server_config().unwrap());

        assert_eq!(results.len(), 1);
        match &results[0].state {
            EditorSetupState::Failed(message) => {
                assert!(
                    message.contains("failed to parse MCP config"),
                    "unexpected error: {message}"
                );
            }
            other => panic!("expected Failed state, got {other:?}"),
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    // ── gap-filling additions ────────────────────────

    #[test]
    fn setup_editors_skips_missing_config_path() {
        let dir = tempfile::tempdir().unwrap();
        let nested_path = dir
            .path()
            .join("never")
            .join("created")
            .join("yet")
            .join("config.json");
        let editors = vec![test_editor("Cursor", nested_path.clone(), "mcpServers")];

        let results = setup_editors(&editors, "lpm-registry", &default_server_config().unwrap());

        assert_eq!(
            results,
            vec![EditorSetupResult {
                name: "Cursor",
                state: EditorSetupState::SkippedConfigNotFound
            }]
        );
        assert!(
            !nested_path.exists(),
            "setup must not create config files for absent editors"
        );
    }

    #[test]
    fn write_config_creates_parent_directories_for_nested_config_path() {
        let dir = tempfile::tempdir().unwrap();
        let nested_path = dir
            .path()
            .join("never")
            .join("created")
            .join("yet")
            .join("config.json");
        let config = serde_json::json!({
            "mcpServers": {
                "lpm-registry": default_server_config().unwrap()
            }
        });

        write_config(&nested_path, &config).expect("nested config path must be writable");

        assert!(nested_path.exists(), "config file should now exist");
        let written: Value =
            serde_json::from_str(&std::fs::read_to_string(&nested_path).unwrap()).unwrap();
        assert!(written["mcpServers"].get("lpm-registry").is_some());
    }

    #[test]
    fn add_server_to_config_overwrites_existing_entry_with_same_name() {
        // Re-running setup must update an existing entry in place rather than
        // duplicating or refusing. This is the expected idempotent behavior.
        let mut config = serde_json::json!({
            "mcpServers": {
                "lpm-registry": {
                    "command": "old-binary",
                    "args": []
                }
            }
        });
        let new_config = default_server_config().unwrap();

        add_server_to_config(&mut config, "mcpServers", "lpm-registry", &new_config).unwrap();

        assert_eq!(
            config["mcpServers"]["lpm-registry"]["command"],
            std::env::current_exe().unwrap().to_str().unwrap()
        );
        assert_eq!(
            config["mcpServers"]["lpm-registry"]["args"],
            serde_json::json!(["mcp", "serve"])
        );
    }

    #[test]
    fn ensure_server_map_errors_when_root_is_not_an_object() {
        let mut config = serde_json::json!(["not", "an", "object"]);

        let error = ensure_server_map(&mut config, "mcpServers").unwrap_err();
        assert!(
            error.to_string().contains("must be a JSON object"),
            "expected root-type error, got: {error}"
        );
    }

    #[test]
    fn ensure_server_map_errors_when_server_key_has_wrong_type() {
        // If a user (or another tool) wrote `mcpServers` as an array, we
        // must hard-error rather than silently overwrite.
        let mut config = serde_json::json!({
            "mcpServers": ["not", "an", "object"]
        });

        let error = ensure_server_map(&mut config, "mcpServers").unwrap_err();
        assert!(
            error.to_string().contains("must be a JSON object"),
            "expected wrong-type error, got: {error}"
        );
    }

    #[test]
    fn read_server_map_errors_when_server_key_has_wrong_type() {
        let config = serde_json::json!({
            "servers": "not an object either"
        });

        let error = read_server_map(&config, "servers").unwrap_err();
        assert!(error.to_string().contains("must be a JSON object"));
    }

    #[test]
    fn read_server_map_returns_none_when_key_is_absent() {
        let config = serde_json::json!({});

        let result = read_server_map(&config, "mcpServers").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn list_servers_returns_empty_when_server_key_is_absent() {
        let config = serde_json::json!({});

        let names = list_servers(&config, "mcpServers").unwrap();
        assert!(names.is_empty());
    }

    #[test]
    fn list_servers_returns_all_keys_in_order_independent_set() {
        let config = serde_json::json!({
            "mcpServers": {
                "alpha": {},
                "beta": {},
                "gamma": {}
            }
        });

        let names = list_servers(&config, "mcpServers").unwrap();
        assert_eq!(names.len(), 3);
        assert!(names.contains(&"alpha".to_string()));
        assert!(names.contains(&"beta".to_string()));
        assert!(names.contains(&"gamma".to_string()));
    }

    #[test]
    fn remove_from_editors_returns_empty_when_server_is_not_present() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude.json");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "other": { "command": "node" }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let original = std::fs::read_to_string(&path).unwrap();

        let editors = vec![test_editor("Claude", path.clone(), "mcpServers")];
        let outcome = remove_from_editors(&editors, "absent");

        assert!(outcome.removed_from.is_empty());
        assert!(outcome.failures.is_empty());
        // No write should have happened — file stays byte-identical.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn remove_from_editors_skips_editors_with_no_existing_config_file() {
        // If an editor's config file doesn't exist on disk, removal should
        // skip it cleanly (no error, no created file).
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.json");

        let editors = vec![test_editor("Cursor", missing.clone(), "mcpServers")];
        let outcome = remove_from_editors(&editors, "lpm-registry");

        assert!(outcome.removed_from.is_empty());
        assert!(outcome.failures.is_empty());
        assert!(
            !missing.exists(),
            "remove must not create config files for absent editors"
        );
    }

    #[test]
    fn setup_editors_reports_skipped_for_editors_with_no_global_path() {
        let editors = vec![EditorConfig {
            name: "Phantom",
            global_path: None,
            server_key: "mcpServers",
        }];

        let results = setup_editors(&editors, "lpm-registry", &default_server_config().unwrap());

        assert_eq!(
            results,
            vec![EditorSetupResult {
                name: "Phantom",
                state: EditorSetupState::SkippedConfigNotFound
            }]
        );
    }

    #[test]
    fn status_for_editors_reports_zero_servers_when_config_is_empty_object() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.json");
        std::fs::write(&path, "{}").unwrap();

        let editors = vec![test_editor("Empty", path, "mcpServers")];
        let status = status_for_editors(&editors);

        assert_eq!(status.len(), 1);
        assert!(status[0]["config_exists"].as_bool().unwrap());
        assert_eq!(status[0]["servers"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn status_for_editors_reports_malformed_config_errors_without_aborting_healthy_editors() {
        let dir = tempfile::tempdir().unwrap();
        let broken = dir.path().join("broken.json");
        let healthy = dir.path().join("healthy.json");
        std::fs::write(&broken, "{not valid json").unwrap();
        std::fs::write(&healthy, r#"{"mcpServers":{"alpha":{}}}"#).unwrap();

        let editors = vec![
            test_editor("Broken", broken, "mcpServers"),
            test_editor("Healthy", healthy, "mcpServers"),
        ];
        let status = status_for_editors(&editors);

        assert_eq!(status.len(), 2);
        assert!(
            status[0]["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("failed to parse MCP config")),
            "broken editor must carry parse error: {:?}",
            status[0]
        );
        assert_eq!(status[1]["editor"], "Healthy");
        assert_eq!(status[1]["servers"], serde_json::json!(["alpha"]));
        assert!(status[1].get("error").is_none());
    }

    #[test]
    fn load_config_accepts_jsonc_bom_comments_and_trailing_commas() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            "\u{feff}{\n  // line comment with https://example.com\n  \"servers\": {\n    /* block comment */\n    \"existing\": { \"command\": \"node\", },\n  },\n}\n",
        )
        .unwrap();

        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded["servers"]["existing"]["command"], "node");
    }

    #[test]
    fn setup_and_remove_continue_for_healthy_editors_when_another_editor_config_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let broken = dir.path().join("broken.json");
        let healthy = dir.path().join("healthy.json");
        std::fs::write(&broken, "{invalid").unwrap();
        std::fs::write(&healthy, r#"{"mcpServers":{}}"#).unwrap();

        let editors = vec![
            test_editor("Broken", broken.clone(), "mcpServers"),
            test_editor("Healthy", healthy, "mcpServers"),
        ];

        let setup_results =
            setup_editors(&editors, "lpm-registry", &default_server_config().unwrap());
        assert!(matches!(
            setup_results[0].state,
            EditorSetupState::Failed(_)
        ));
        assert_eq!(setup_results[1].state, EditorSetupState::Configured);
        assert_eq!(std::fs::read_to_string(&broken).unwrap(), "{invalid");

        let outcome = remove_from_editors(&editors, "lpm-registry");
        assert_eq!(outcome.removed_from, vec!["Healthy"]);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].0, "Broken");
    }

    #[test]
    fn default_server_config_runs_this_lpm_binary() {
        let cfg = default_server_config().unwrap();
        let executable = std::env::current_exe().unwrap();
        assert_eq!(cfg["command"], executable.to_str().unwrap());
        assert_eq!(cfg["args"], serde_json::json!(["mcp", "serve"]));
        assert!(cfg.get("env").is_none());
    }

    #[test]
    fn mcp_serve_refuses_an_interactive_terminal() {
        let error = require_stdio_transport(true, false).unwrap_err();

        assert!(error.to_string().contains("stdio transport"));
    }

    #[test]
    fn mcp_serve_reserves_stdout_for_the_protocol() {
        let error = require_stdio_transport(false, true).unwrap_err();

        assert!(error.to_string().contains("owns stdout"));
    }

    #[test]
    fn write_config_round_trips_through_load_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("roundtrip.json");
        let config = serde_json::json!({
            "mcpServers": {
                "lpm-registry": {
                    "command": "/usr/local/bin/lpm",
                    "args": ["mcp", "serve"]
                }
            }
        });

        write_config(&path, &config).unwrap();
        let loaded = load_config(&path).unwrap();

        assert_eq!(loaded, config);
    }

    #[cfg(unix)]
    #[test]
    fn write_config_preserves_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("permissions.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        write_config(&path, &serde_json::json!({"mcpServers": {}})).unwrap();

        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn load_config_returns_empty_object_for_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.json");

        let config = load_config(&path).unwrap();
        assert!(config.is_object());
        assert_eq!(config.as_object().unwrap().len(), 0);
    }
}
