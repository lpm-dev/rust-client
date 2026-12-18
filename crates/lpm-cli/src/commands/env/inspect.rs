use super::prelude::*;
use lpm_common::sanitize_terminal_inline;
use lpm_runner::inspect::{
    InspectEnvOptions, InspectKeyResult, KeyVisibility, LayerStatus, SchemaEvaluationStatus,
    inspect_project_env_key,
};
use std::path::Path;

pub(super) fn env_inspect(
    env_input: Option<&str>,
    scope: &super::arguments::Scope,
    script: Option<&str>,
    open: bool,
    key: &str,
    project_dir: &Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = inspect_project_env_key(
        project_dir,
        key,
        InspectEnvOptions {
            env: env_input,
            stage: scope.stage.unwrap_or_default(),
            service: scope.service.as_deref(),
            script,
        },
    )?;

    if open {
        open_in_vault(&result)?;
    }

    if json_output {
        println!("{}", inspect_json(&result, open));
    } else {
        print_human(&result, open);
    }

    Ok(())
}

fn open_in_vault(result: &InspectKeyResult) -> Result<(), LpmError> {
    let Some(url) = result.vault_url.as_deref() else {
        return Err(LpmError::Env(
            "this project is not linked to a Vault ID yet; save a value or run `lpm env link` first"
                .to_owned(),
        ));
    };
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("open")
            .arg(url)
            .status()
            .map_err(|err| LpmError::Env(format!("failed to launch LPM Vault: {err}")))?;
        if !status.success() {
            return Err(LpmError::Env(
                "LPM Vault did not accept the open request; ensure LPM Vault is installed on this Mac"
                    .to_owned(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
        Err(LpmError::Env(
            "`lpm env inspect --open` is only supported on macOS where LPM Vault is installed"
                .to_owned(),
        ))
    }
}

fn inspect_json(result: &InspectKeyResult, opened: bool) -> serde_json::Value {
    let mut map = match serde_json::to_value(result) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    map.insert("success".to_owned(), serde_json::Value::Bool(true));
    if opened {
        map.insert("opened".to_owned(), serde_json::Value::Bool(true));
    }
    serde_json::Value::Object(map)
}

fn print_human(result: &InspectKeyResult, opened: bool) {
    let env_line = match &result.alias {
        Some(alias) if alias != &result.canonical_env => format!(
            "{} (from alias \"{}\" via {})",
            result.canonical_env,
            sanitize_terminal_inline(alias),
            result.resolution_source
        ),
        _ => format!("{} (via {})", result.canonical_env, result.resolution_source),
    };

    println!("{}", install_ui::bold(&result.key));
    println!("  {} {}", "Environment:".dimmed(), env_line);
    if let Some(winning_env) = &result.winning_env {
        println!(
            "  {} {} ({})",
            "Winner:".dimmed(),
            result.winning_source.display_label().bold(),
            sanitize_terminal_inline(winning_env)
        );
    } else {
        println!(
            "  {} {}",
            "Winner:".dimmed(),
            result.winning_source.display_label().bold()
        );
    }

    let visibility_label = match result.visibility {
        KeyVisibility::Public => "public",
        KeyVisibility::Hidden => "hidden",
        KeyVisibility::ThroughLpm => "Through LPM",
    };
    println!("  {} {}", "Visibility:".dimmed(), visibility_label);

    match (&result.value, result.visibility) {
        (Some(val), KeyVisibility::Public) => {
            println!("  {} {}", "Value:".dimmed(), sanitize_terminal_inline(val));
        }
        (Some(masked), KeyVisibility::Hidden) => {
            println!("  {} {}", "Value:".dimmed(), masked.dimmed());
        }
        (Some(hidden_form), KeyVisibility::ThroughLpm) => {
            let ctx = result
                .brokered
                .as_ref()
                .map(|b| format!(" {}", b.context.dimmed()))
                .unwrap_or_default();
            println!("  {} {}{}", "Value:".dimmed(), hidden_form.dimmed(), ctx);
        }
        (None, _) => {
            println!("  {} {}", "Value:".dimmed(), "(not set)".dimmed());
        }
    }

    if let Some(explanation) = &result.fallback_explanation {
        println!("  {} {}", "Fallback:".dimmed(), explanation);
    }
    if let Some(note) = &result.override_unset_note {
        println!("  {} {}", "Override:".dimmed(), note);
    }
    if let Some(allowlist) = &result.vault_env_allowlist {
        println!(
            "  {} {}",
            "Task vaultEnv:".dimmed(),
            if allowlist.is_empty() {
                "(none)".to_owned()
            } else {
                allowlist.join(", ")
            }
        );
    }

    if !result.layers.is_empty() {
        println!("  {}", "Layers:".dimmed());
        for layer in &result.layers {
            let status = match layer.status {
                LayerStatus::Active => "active",
                LayerStatus::Shadowed => "shadowed",
                LayerStatus::Dropped => "dropped",
                LayerStatus::Filtered => "filtered",
            };
            println!(
                "    - {} [{}]",
                sanitize_terminal_inline(&layer.label),
                status.dimmed()
            );
        }
    }

    let schema = &result.schema;
    if schema.declared {
        let mut rule_parts: Vec<String> = Vec::new();
        if schema.required {
            rule_parts.push("required".to_owned());
        }
        if schema.secret {
            rule_parts.push("secret".to_owned());
        }
        if schema.client {
            rule_parts.push("client".to_owned());
        }
        if let Some(fmt) = &schema.format {
            rule_parts.push(format!("format: {fmt}"));
        }
        rule_parts.extend(schema.constraints.iter().cloned());
        if schema.has_default {
            rule_parts.push("has default".to_owned());
        }
        let summary = if rule_parts.is_empty() {
            "declared".to_owned()
        } else {
            rule_parts.join(", ")
        };
        println!("  {} {}", "Schema rule:".dimmed(), summary);
        if let Some(desc) = &schema.description {
            println!("  {} {}", "Description:".dimmed(), desc);
        }
    }

    let eval_text = match schema.evaluation {
        SchemaEvaluationStatus::Valid => "valid",
        SchemaEvaluationStatus::Invalid => "invalid",
        SchemaEvaluationStatus::Undeclared => "undeclared",
        SchemaEvaluationStatus::NotChecked => "no envSchema configured",
        SchemaEvaluationStatus::NotEvaluatedThroughLpm => "not evaluated (Through LPM)",
    };
    println!("  {} {}", "Rule status:".dimmed(), eval_text);
    for problem in &schema.problems {
        println!("    - {}", problem);
    }

    if let Some(brokered) = &result.brokered {
        match brokered.metadata_status {
            lpm_runner::inspect::BrokerMetadataStatus::Authoritative => {
                if let Some(state) = &brokered.state {
                    println!("  {} {}", "Broker state:".dimmed(), state);
                }
                if let Some(held) = &brokered.held_reason {
                    println!("  {} {}", "Held reason:".dimmed(), held);
                }
                if let Some(hosts) = &brokered.hosts
                    && !hosts.is_empty()
                {
                    println!("  {} {}", "Allowed hosts:".dimmed(), hosts.join(", "));
                }
                if let Some(policy) = &brokered.path_policy_summary {
                    println!("  {} {}", "Path policy:".dimmed(), policy);
                }
            }
            lpm_runner::inspect::BrokerMetadataStatus::Unavailable => {
                println!(
                    "  {} {}",
                    "Broker details:".dimmed(),
                    "unavailable (LPM Vault Agent offline; showing shared mirror)".dimmed()
                );
            }
        }
    }
    if let Some(suggestion) = &result.broker_suggestion {
        let reason = suggestion
            .reason
            .as_deref()
            .map(|r| format!(" — {r}"))
            .unwrap_or_default();
        println!(
            "  {} preset '{}' (from {}){}",
            "Suggested conversion:".dimmed(),
            suggestion.preset_id,
            suggestion.source,
            reason
        );
    }

    if opened && let Some(url) = &result.vault_url {
        println!("  {} {}", "Opened in Vault:".dimmed(), url.dimmed());
    }
}
