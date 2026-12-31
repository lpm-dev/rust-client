use super::prelude::*;
use lpm_cli_ui::prompt::PromptResultExt as _;

enum PushTarget {
    Personal,
    Platform,
}

fn parse_push_target(args: &[&str]) -> Result<PushTarget, LpmError> {
    const PLATFORM_USAGE: &str = "usage: lpm env push --to <platform> [--org <org-slug>] [--env <environment>] [--clean] [--yes]";
    let command_args = args.get(1..).unwrap_or_default();
    let platform_selected = command_args
        .iter()
        .any(|argument| *argument == "--to" || argument.starts_with("--to="));
    if platform_selected {
        super::platform::validate_platform_push_arguments(command_args, PLATFORM_USAGE)?;
        if command_args
            .iter()
            .any(|argument| *argument == "--oidc" || argument.starts_with("--from"))
        {
            return Err(LpmError::Env(
                "platform push cannot be combined with another cloud scope selector".into(),
            ));
        }
        return Ok(PushTarget::Platform);
    }

    for argument in command_args {
        if !matches!(*argument, "--force" | "--yes" | "-y") {
            return Err(LpmError::Env(format!("unknown push argument: {argument}")));
        }
    }
    Ok(PushTarget::Personal)
}

pub(super) async fn vars_push(
    client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    if matches!(parse_push_target(args)?, PushTarget::Platform) {
        return super::platform::vars_platform_push(client, &args[1..], project_dir, json_output)
            .await;
    }

    let force = args.contains(&"--force");
    let yes = args.iter().any(|a| *a == "--yes" || *a == "-y");
    let manifest = super::sync_payload::CloudManifestSnapshot::read(project_dir)?;
    manifest.ensure_folder_linked(project_dir, json_output)?;
    let schema_value = std::sync::Arc::new(super::sync_payload::checked_push_schema_value(
        manifest.config.as_ref(),
    )?);
    let vault_id = manifest
        .vault
        .vault_id()
        .map_err(LpmError::Env)?
        .map(str::to_owned)
        .ok_or_else(|| LpmError::Env("no vault configured. Run `lpm env set` first".into()))?;

    let all_envs = lpm_vault::try_get_all_environments_for_vault_id(&vault_id)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    let environment_count = all_envs.len();
    let total_keys: usize = all_envs.values().map(|e| e.len()).sum();
    if all_envs.is_empty() {
        return Err(LpmError::Env(
            "no environments configured, nothing to push".into(),
        ));
    }

    let schema_snapshot = manifest
        .sources
        .ok_or_else(|| LpmError::Env("env.source_changed at lpm.json".into()))?;
    let vault_manifest = std::sync::Arc::new(manifest.vault);

    let project_name = vault_manifest.project_name(project_dir);
    let expected_principal_id = vault_manifest
        .personal_expected_principal_for_registry(client.base_url())
        .map_err(LpmError::Env)?;

    // Enforce destination approval before any confirmation prompt or outbound write.
    let pre_provider = super::protection::lpm_provider_for_registry(client.base_url())?;
    let gate_principal_id = if let Some(principal_id) = expected_principal_id.as_deref() {
        super::protection::require_destination_approved_for_vault_id(
            &vault_id,
            lpm_vault::DestinationKind::CloudPush,
            &pre_provider,
            principal_id,
            &vault_id,
            "all",
        )?;
        Some(principal_id.to_owned())
    } else {
        let protection = super::protection::require_any_approved_destination_for_vault_id(
            &vault_id,
            lpm_vault::DestinationKind::CloudPush,
            &pre_provider,
            "personal",
            Some(&vault_id),
            Some("all"),
        )?;
        if protection.is_protected() {
            let (resolved_principal, resolved_registry_url) =
                super::auth::execute_sync_with_bearer(
                    client,
                    |registry_url, auth_token| async move {
                        let state =
                            lpm_vault::sync::get_my_public_key_state(&registry_url, &auth_token)
                                .await?;
                        Ok((state.principal_id, registry_url))
                    },
                )
                .await?;
            let resolved_provider =
                super::protection::lpm_provider_for_registry(&resolved_registry_url)?;
            super::protection::require_destination_approved_for_vault_id(
                &vault_id,
                lpm_vault::DestinationKind::CloudPush,
                &resolved_provider,
                &resolved_principal,
                &vault_id,
                "all",
            )?;
            Some(resolved_principal)
        } else {
            None
        }
    };

    match super::SyncConfirmation::current(yes, json_output) {
        super::SyncConfirmation::Proceed => {}
        super::SyncConfirmation::Required => {
            return Err(LpmError::ConfirmationRequired {
                command: "lpm env push",
                change: format!(
                    "overwrite the cloud vault of {project_name} with your local secrets"
                ),
                help: "Compare them with `lpm env diff`, then run it again with `--yes`. It asks only in an interactive terminal.",
                agent_command: None,
            });
        }
        super::SyncConfirmation::Ask => {
            output::warn("this will overwrite the cloud vault with your local secrets");
            output::field("project", &project_name);
            output::field("environments", &format!("{environment_count}"));
            output::field("total keys", &format!("{}", total_keys));
            if force {
                output::field("mode", "force (overwrite regardless of version)");
            }
            let confirm = cliclack::confirm("Continue?")
                .initial_value(false)
                .interact()
                .map_prompt_err(|e| LpmError::Env(format!("prompt failed: {e}")))?;
            if !confirm {
                return Err(LpmError::ConfirmationDeclined(
                    "Push cancelled; nothing changed.".into(),
                ));
            }
        }
    }

    if !json_output {
        output::info("pushing vault to cloud...");
    }

    let secrets_json = std::sync::Arc::new(super::sync_payload::build_sync_payload(all_envs)?);

    let project_dir = project_dir.to_path_buf();
    let gate_error: std::sync::Arc<std::sync::Mutex<Option<LpmError>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let push_outcome = super::auth::execute_sync_with_bearer(
        client,
        |registry_url, auth_token| {
            let project_name = project_name.clone();
            let schema_value = std::sync::Arc::clone(&schema_value);
            let schema_snapshot = schema_snapshot.clone();
            let current_manifest = std::sync::Arc::clone(&vault_manifest);
            let vault_id = vault_id.clone();
            let secrets_json = std::sync::Arc::clone(&secrets_json);
            let project_dir = project_dir.clone();
            let expected_principal_id = expected_principal_id.clone();
            let gate_principal_id = gate_principal_id.clone();
            let gate_error = std::sync::Arc::clone(&gate_error);
            async move {
                let sync_principal_id = current_manifest
                    .personal_sync_principal_for_registry(&registry_url)?;
                let expected_version = if let Some(sync_principal_id) = sync_principal_id.as_deref() {
                    Some(
                        current_manifest
                            .personal_sync_version_for_principal(
                            lpm_vault::vault_id::SyncPrincipal {
                                registry_url: &registry_url,
                                principal_id: sync_principal_id,
                            },
                        )
                            .ok_or_else(|| {
                            lpm_vault::sync::SyncError::from(
                                "this checkout has no durable revision checkpoint for the bound personal cloud vault; pull it before pushing, or use a new vault ID if the remote was deleted before revision floors were recorded",
                            )
                        })?,
                    )
                } else {
                    None
                };
                let effective_expected_principal = expected_principal_id
                    .as_deref()
                    .or(gate_principal_id.as_deref());
                let before_write = || {
                    super::sync_payload::verify_personal_mutation_snapshot(
                        &project_dir,
                        &vault_id,
                        &registry_url,
                        expected_principal_id.as_deref(),
                        &schema_snapshot,
                    )?;
                    let check = super::protection::lpm_provider_for_registry(&registry_url)
                        .and_then(|send_provider| {
                            if let Some(principal_id) = effective_expected_principal {
                                super::protection::require_destination_approved_for_vault_id(
                                    &vault_id,
                                    lpm_vault::DestinationKind::CloudPush,
                                    &send_provider,
                                    principal_id,
                                    &vault_id,
                                    "all",
                                )
                            } else {
                                match lpm_vault::read_effective_protection_for_vault_id(&vault_id) {
                                    Ok(protection) if !protection.is_protected() => Ok(()),
                                    Ok(_) => Err(LpmError::env_hidden_destination_not_approved(
                                        Some(super::protection::safe_destination_target(
                                            &send_provider,
                                            "personal",
                                            &vault_id,
                                            "all",
                                        )),
                                    )),
                                    Err(err) => {
                                        Err(lpm_runner::dotenv::vault_error(LpmError::Env)(err))
                                    }
                                }
                            }
                        });
                    if let Err(err) = check {
                        let msg = err.to_string();
                        if let Ok(mut slot) = gate_error.lock() {
                            *slot = Some(err);
                        }
                        return Err(msg);
                    }
                    Ok(())
                };
                let push_metadata = lpm_vault::sync::PushMetadata {
                    name: Some(&project_name),
                    schema: schema_value.as_ref().as_ref(),
                    before_write: Some(&before_write),
                };
                let result = lpm_vault::sync::push_raw_with_options(
                    &registry_url,
                    &auth_token,
                    &vault_id,
                    secrets_json.as_str(),
                    lpm_vault::sync::PersonalPushOptions {
                        expected_version,
                        expected_principal_id: effective_expected_principal,
                        force,
                        metadata: Some(&push_metadata),
                    },
                )
                .await?;
                if effective_expected_principal
                    .is_some_and(|expected| result.principal_id.as_deref() != Some(expected))
                {
                    return Err(lpm_vault::sync::SyncError::from(
                        "personal cloud vault principal changed during push",
                    ));
                }
                Ok((result, registry_url))
            }
        },
    )
    .await;
    let (result, registry_url) = match push_outcome {
        Ok(value) => value,
        Err(err) => {
            if let Ok(mut slot) = gate_error.lock()
                && let Some(structured) = slot.take()
            {
                return Err(structured);
            }
            return Err(err);
        }
    };

    let version = result
        .version
        .ok_or_else(|| LpmError::Env("sync response omitted the revision".into()))?;
    let principal_id = result
        .principal_id
        .as_deref()
        .ok_or_else(|| LpmError::Env("sync response omitted the principal ID".into()))?;
    let checkpoint_result = super::sync_payload::persist_personal_sync_version(
        &project_dir,
        &vault_id,
        version,
        &registry_url,
        principal_id,
    );
    let warnings = super::sync_payload::personal_sync_checkpoint_warnings(
        result.local_key_checkpoint_failed,
        checkpoint_result,
    );
    if json_output {
        let mut response = serde_json::json!({
            "success": true,
            "status": result.status,
            "version": result.version,
        });
        let server_warnings = result
            .warnings
            .iter()
            .map(|warning| serde_json::json!(warning));
        let all_warnings: Vec<_> = server_warnings
            .chain(warnings.iter().map(|warning| serde_json::json!(warning)))
            .collect();
        if !all_warnings.is_empty() {
            response["warnings"] = serde_json::json!(all_warnings);
        }
        super::response::print_json_value(&response);
    } else {
        output::success_line(lpm_cli_ui::install_ui::terminal_line!(
            "env synced (version {})",
            install_ui::bold(&version.to_string())
        ));
        for warning in &result.warnings {
            output::warn(&format!("{} {}", warning.message, warning.hint));
        }
        for warning in warnings {
            output::warn(warning);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_push_rejects_organization_and_unknown_arguments() {
        for args in [
            &["push", "--org", "acme", "--yes"][..],
            &["push", "--org=acme"][..],
            &["push", "--unknown"][..],
        ] {
            assert!(parse_push_target(args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn push_rejects_conflicting_platform_scope_selectors() {
        for args in [
            &["push", "--to", "vercel", "--oidc"][..],
            &["push", "--to", "vercel", "--orgg", "acme", "--yes"][..],
            &["push", "--to", "vercel", "stray"][..],
            &["push", "--to", "vercel", "--to", "railway"][..],
        ] {
            assert!(parse_push_target(args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn platform_push_accepts_an_explicit_organization_scope() {
        let target = parse_push_target(&["push", "--to=vercel", "--org=acme"])
            .expect("platform organization scope should parse");

        assert!(matches!(target, PushTarget::Platform));
    }
}
