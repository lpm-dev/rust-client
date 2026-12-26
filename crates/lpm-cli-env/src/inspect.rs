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
    lpm_runner::shell::set_strict_scrub_env(false);
    let effective_stage = scope.stage.unwrap_or_else(|| {
        script.map_or_else(lpm_env::EnvStage::default, lpm_env::EnvStage::for_script)
    });
    let result = inspect_project_env_key(
        project_dir,
        key,
        InspectEnvOptions {
            env: env_input,
            stage: effective_stage,
            service: scope.service.as_deref(),
            script,
        },
    )?;

    if open {
        open_in_vault(&result)?;
    }

    if json_output {
        let payload = inspect_json(&result, open);
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize env inspect json")
        );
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
        let status = std::process::Command::new("/usr/bin/open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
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
    let layers: Vec<serde_json::Value> = result
        .layers
        .iter()
        .map(|layer| {
            serde_json::json!({
                "source": layer.source,
                "label": layer.label,
                "environment": layer.environment,
                "status": layer.status,
            })
        })
        .collect();

    let schema = serde_json::json!({
        "declared": result.schema.declared,
        "required": result.schema.required,
        "secret": result.schema.secret,
        "client": result.schema.client,
        "format": result.schema.format,
        "description": result.schema.description,
        "has_default": result.schema.has_default,
        "constraints": result.schema.constraints,
        "evaluation": result.schema.evaluation,
        "evaluation_note": result.schema.evaluation_note,
        "problems": result.schema.problems,
    });

    let brokered = result.brokered.as_ref().map(|b| {
        serde_json::json!({
            "binding_id": b.binding_id,
            "generation": b.generation,
            "kind": b.kind,
            "label": b.label,
            "hidden_form": b.hidden_form,
            "placeholder_shape": b.placeholder_shape,
            "context": b.context,
            "metadata_status": b.metadata_status,
            "preset_id": b.preset_id,
            "state": b.state,
            "held_reason": b.held_reason,
            "hosts": b.hosts,
            "placements_summary": b.placements_summary,
            "path_policy_summary": b.path_policy_summary,
            "is_admin_class": b.is_admin_class,
        })
    });

    let broker_request = result.broker_request.as_ref().map(|r| {
        serde_json::json!({
            "canonical_environment": r.canonical_environment,
            "status": r.status,
            "kind": r.kind,
            "preset_id": r.preset_id,
            "action": r.action,
            "hosts": r.hosts,
            "placements_summary": r.placements_summary,
            "path_policy_summary": r.path_policy_summary,
            "is_broad_grant": r.is_broad_grant,
            "missing_inputs": r.missing_inputs,
            "reason": r.reason,
            "diagnostic": r.diagnostic,
        })
    });

    let broker_suggestion = result.broker_suggestion.as_ref().map(|s| {
        serde_json::json!({
            "preset_id": s.preset_id,
            "action": s.action,
            "reason": s.reason,
            "source": s.source,
        })
    });

    let mut obj = serde_json::json!({
        "success": true,
        "key": result.key,
        "requested_env": result.requested_env,
        "alias": result.alias,
        "canonical_env": result.canonical_env,
        "resolution_source": result.resolution_source,
        "winning_env": result.winning_env,
        "winning_source": result.winning_source,
        "visibility": result.visibility,
        "present": result.present,
        "value": result.value,
        "fallback_explanation": result.fallback_explanation,
        "override_unset_passthrough": result.override_unset_passthrough,
        "override_unset_note": result.override_unset_note,
        "vault_env_allowlist": result.vault_env_allowlist,
        "layers": layers,
        "layer_count": layers.len(),
        "schema": schema,
        "brokered": brokered,
        "broker_request": broker_request,
        "broker_suggestion": broker_suggestion,
        "vault_id": result.vault_id,
        "vault_url": result.vault_url,
    });
    if let Some(source) = result.vault_env_filter_source
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "vault_env_filter_source".to_owned(),
            serde_json::json!(source),
        );
    }
    if opened && let Some(map) = obj.as_object_mut() {
        map.insert("opened".to_owned(), serde_json::Value::Bool(true));
    }
    obj
}

fn print_human(result: &InspectKeyResult, opened: bool) {
    let env_line = match &result.alias {
        Some(alias) if alias != &result.canonical_env => format!(
            "{} (from alias \"{}\" via {})",
            result.canonical_env,
            sanitize_terminal_inline(alias),
            result.resolution_source
        ),
        _ => format!(
            "{} (via {})",
            result.canonical_env, result.resolution_source
        ),
    };

    println!("{}", install_ui::bold(&result.key));
    println!("  {} {}", "Environment:".dimmed(), env_line);
    let winner_label =
        if result.winning_source == lpm_runner::inspect::WinningSource::FilteredByVaultEnv {
            result
                .vault_env_filter_source
                .map_or(result.winning_source.display_label(), |src| {
                    src.filtered_winner_label()
                })
        } else {
            result.winning_source.display_label()
        };
    if let Some(winning_env) = &result.winning_env {
        println!(
            "  {} {} ({})",
            "Winner:".dimmed(),
            winner_label.bold(),
            sanitize_terminal_inline(winning_env)
        );
    } else {
        println!("  {} {}", "Winner:".dimmed(), winner_label.bold());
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
        let label = result
            .vault_env_filter_source
            .map_or("Task vaultEnv:", |src| src.allowlist_label());
        let sanitized: Vec<String> = allowlist
            .iter()
            .take(32)
            .map(|entry| sanitize_terminal_inline(entry).into_owned())
            .collect();
        let display = if sanitized.is_empty() {
            "(none)".to_owned()
        } else if allowlist.len() > sanitized.len() {
            format!(
                "{} (+{} more)",
                sanitized.join(", "),
                allowlist.len() - sanitized.len()
            )
        } else {
            sanitized.join(", ")
        };
        println!("  {} {}", label.dimmed(), display);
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
        rule_parts.extend(
            schema
                .constraints
                .iter()
                .map(|c| sanitize_terminal_inline(c).into_owned()),
        );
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
            println!(
                "  {} {}",
                "Description:".dimmed(),
                sanitize_terminal_inline(desc)
            );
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
                    println!(
                        "  {} {}",
                        "Broker state:".dimmed(),
                        sanitize_terminal_inline(state)
                    );
                }
                if let Some(held) = &brokered.held_reason {
                    println!(
                        "  {} {}",
                        "Held reason:".dimmed(),
                        sanitize_terminal_inline(held)
                    );
                }
                if let Some(hosts) = &brokered.hosts
                    && !hosts.is_empty()
                {
                    let sanitized_hosts: Vec<String> = hosts
                        .iter()
                        .map(|h| sanitize_terminal_inline(h).into_owned())
                        .collect();
                    println!(
                        "  {} {}",
                        "Allowed hosts:".dimmed(),
                        sanitized_hosts.join(", ")
                    );
                }
                if let Some(policy) = &brokered.path_policy_summary {
                    println!(
                        "  {} {}",
                        "Path policy:".dimmed(),
                        sanitize_terminal_inline(policy)
                    );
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
    if let Some(req) = &result.broker_request {
        println!(
            "  {} {} ({})",
            "Proposed broker request:".dimmed(),
            req.status.display_label(),
            sanitize_terminal_inline(&req.canonical_environment)
        );
        if !req.hosts.is_empty() {
            let hosts: Vec<String> = req
                .hosts
                .iter()
                .map(|h| sanitize_terminal_inline(h).into_owned())
                .collect();
            println!("    {} {}", "Proposed hosts:".dimmed(), hosts.join(", "));
        }
        if let Some(policy) = &req.path_policy_summary {
            println!(
                "    {} {}",
                "Proposed policy:".dimmed(),
                sanitize_terminal_inline(policy)
            );
        }
        if !req.missing_inputs.is_empty() {
            println!(
                "    {} {}",
                "Missing inputs:".dimmed(),
                req.missing_inputs.join(", ")
            );
        }
        if let Some(diag) = &req.diagnostic {
            println!(
                "    {} {}",
                "Diagnostic:".dimmed(),
                sanitize_terminal_inline(diag)
            );
        }
    }
    if let Some(suggestion) = &result.broker_suggestion {
        let action = suggestion
            .action
            .as_deref()
            .map(|a| format!(" · action '{a}'"))
            .unwrap_or_default();
        let reason = suggestion
            .reason
            .as_deref()
            .map(|r| format!(" — {r}"))
            .unwrap_or_default();
        println!(
            "  {} preset '{}'{} (from {}){}",
            "Suggested conversion:".dimmed(),
            suggestion.preset_id,
            action,
            suggestion.source,
            reason
        );
    }

    if opened && let Some(url) = &result.vault_url {
        println!("  {} {}", "Opened in Vault:".dimmed(), url.dimmed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_inspect_configures_project_command_policy_for_inherited_app_vars() {
        const CHILD: &str = "LPM_TEST_ENV_INSPECT_PROJECT_CMD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "inspect::tests::env_inspect_configures_project_command_policy_for_inherited_app_vars",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("VITE_MAPS_KEY", "shell-maps-key")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"env-inspect-test","version":"1.0.0"}"#,
        )
        .unwrap();

        assert_eq!(
            lpm_runner::shell::active_child_env_policy(),
            lpm_common::child_env::ChildEnvPolicy::StrictScrub,
            "fresh process starts in StrictScrub before env_inspect runs"
        );
        env_inspect(
            None,
            &super::super::arguments::Scope {
                stage: None,
                service: None,
            },
            None,
            false,
            "VITE_MAPS_KEY",
            dir.path(),
            true,
        )
        .expect("env_inspect must succeed");
        assert_eq!(
            lpm_runner::shell::active_child_env_policy(),
            lpm_common::child_env::ChildEnvPolicy::ProjectCommand
        );
        let inspected = inspect_project_env_key(
            dir.path(),
            "VITE_MAPS_KEY",
            InspectEnvOptions {
                env: None,
                stage: lpm_env::EnvStage::default(),
                service: None,
                script: None,
            },
        )
        .expect("inspect_project_env_key must observe inherited VITE_MAPS_KEY");
        assert!(inspected.present);
        assert_eq!(
            inspected.winning_source,
            lpm_runner::inspect::WinningSource::ProcessEnv
        );
        assert_eq!(inspected.value.as_deref(), Some("shell-maps-key"));
    }
}
