use super::prelude::*;
use lpm_cli_ui::prompt::PromptResultExt as _;

#[derive(Clone, Copy)]
enum PullTarget<'a> {
    Personal,
    Organization(&'a str),
    Platform,
    Oidc,
}

fn parse_pull_target<'a>(args: &'a [&str]) -> Result<PullTarget<'a>, LpmError> {
    const USAGE: &str =
        "usage: lpm env pull [--yes] [--org <org-slug> | --from <platform> | --oidc]";

    let command_args = args.get(1..).unwrap_or_default();
    let platform_selected = command_args
        .iter()
        .any(|argument| *argument == "--from" || argument.starts_with("--from="));
    let oidc_selected = command_args.contains(&"--oidc");
    let org_selected = command_args
        .iter()
        .any(|argument| *argument == "--org" || argument.starts_with("--org="));

    if oidc_selected && (platform_selected || org_selected) {
        return Err(LpmError::Env(USAGE.into()));
    }
    if platform_selected {
        super::platform::validate_platform_pull_arguments(command_args, USAGE)?;
        return Ok(PullTarget::Platform);
    }
    if oidc_selected {
        return Ok(PullTarget::Oidc);
    }

    let mut org_slug = None;
    let mut index = 0;
    while index < command_args.len() {
        let argument = command_args[index];
        if matches!(argument, "--yes" | "-y") {
        } else if argument == "--org" {
            index += 1;
            let slug =
                super::remote::parse_org_slug_value(command_args.get(index).copied(), USAGE)?;
            if org_slug.replace(slug).is_some() {
                return Err(LpmError::Env(USAGE.into()));
            }
        } else if let Some(slug) = argument.strip_prefix("--org=") {
            let slug = super::remote::parse_org_slug_value(Some(slug), USAGE)?;
            if org_slug.replace(slug).is_some() {
                return Err(LpmError::Env(USAGE.into()));
            }
        } else {
            return Err(LpmError::Env(format!("unknown pull argument: {argument}")));
        }
        index += 1;
    }

    Ok(org_slug.map_or(PullTarget::Personal, PullTarget::Organization))
}

pub(super) async fn vars_pull(
    client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    let target = parse_pull_target(args)?;
    if matches!(target, PullTarget::Platform) {
        return super::platform::vars_platform_pull(client, &args[1..], project_dir, json_output)
            .await;
    }
    if matches!(target, PullTarget::Oidc) {
        return super::oidc::vars_oidc_pull(client, &args[1..], project_dir, json_output, host)
            .await;
    }

    let yes = args.iter().any(|a| *a == "--yes" || *a == "-y");
    let org_flag = match target {
        PullTarget::Organization(slug) => Some(slug),
        PullTarget::Personal => None,
        PullTarget::Platform | PullTarget::Oidc => unreachable!("delegated pull target"),
    };

    let manifest = super::sync_payload::CloudManifestSnapshot::read(project_dir)?;
    manifest.ensure_folder_linked(project_dir, json_output)?;
    // A pull reads the cloud copy of the vault `lpm.json` names. Without one
    // there is nothing to read, and a new random ID written here would be
    // left in `lpm.json` by a pull that fails.
    let vault_id = manifest
        .vault
        .vault_id()
        .map_err(LpmError::Env)?
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            LpmError::Env(
                "no vault configured. Commit `lpm.json` with its `vault` field from the project that pushed, or run `lpm env set` first".into(),
            )
        })?;

    // Org pull: different flow with X25519 decryption
    if let Some(org_slug) = org_flag {
        if !json_output {
            output::info_line(lpm_cli_ui::install_ui::terminal_line!(
                "pulling vault from org {}...",
                install_ui::bold(org_slug)
            ));
        }

        let baseline_environments = lpm_vault::try_get_all_environments_for_vault_id(&vault_id)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
        let expected_principal_id = manifest
            .vault
            .org_sync_principal_for_registry(org_slug, client.base_url())
            .map_err(LpmError::Env)?;

        let (pulled, registry_url) = super::rotation::pull_org_with_local_key_first(
            client,
            org_slug,
            &vault_id,
            "pull",
            expected_principal_id.as_deref(),
            host,
        )
        .await?;

        let remote_environments =
            super::sync_payload::parse_remote_pull_payload_for_overwrite(&pulled.raw_json)
                .map_err(LpmError::Env)?;
        let target = lpm_vault::RemoteSyncTarget::Organization {
            slug: org_slug.to_owned(),
        };
        let committed = lpm_vault::commit_remote_environments_for_principal(
            project_dir,
            &vault_id,
            &baseline_environments,
            remote_environments,
            &target,
            pulled.version,
            lpm_vault::vault_id::SyncPrincipal {
                registry_url: &registry_url,
                principal_id: &pulled.principal_id,
            },
        )
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
        let committed_environments = match committed {
            lpm_vault::RemoteEnvironmentCommit::Committed(environments) => environments,
            lpm_vault::RemoteEnvironmentCommit::Conflict(_) => {
                return Err(LpmError::Env(
                    "local secrets changed while the organization vault was downloading; no remote changes were applied. Review the local values and retry."
                        .into(),
                ));
            }
        };
        let total_keys = committed_environments
            .values()
            .map(|env| env.len())
            .sum::<usize>();

        if json_output {
            super::response::print_json_value(&super::history::with_history_field(
                serde_json::json!({
                    "success": true,
                    "status": "pulled",
                    "org": org_slug,
                    "version": pulled.version,
                    "content_key_version": pulled.content_key_version,
                    "count": total_keys,
                }),
            ));
        } else {
            super::history::report_write();
            output::success_line(lpm_cli_ui::install_ui::terminal_line!(
                "pulled {} key{} from org {} (version {})",
                install_ui::bold(&total_keys.to_string()),
                if total_keys == 1 { "" } else { "s" },
                install_ui::bold(org_slug),
                install_ui::bold(&pulled.version.to_string())
            ));
        }
        return Ok(());
    }

    let project_name = manifest.vault.project_name(project_dir);
    let baseline_environments = lpm_vault::try_get_all_environments_for_vault_id(&vault_id)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    let local_key_count = baseline_environments
        .values()
        .map(|env| env.len())
        .sum::<usize>();

    match super::SyncConfirmation::current(yes, json_output) {
        super::SyncConfirmation::Proceed => {}
        super::SyncConfirmation::Required => {
            return Err(LpmError::ConfirmationRequired {
                command: "lpm env pull",
                change: format!(
                    "overwrite the local secrets of {project_name} with the cloud vault"
                ),
                help: "Compare them with `lpm env diff`, then run it again with `--yes`. It asks only in an interactive terminal.",
                agent_command: None,
            });
        }
        super::SyncConfirmation::Ask => {
            output::warn("this will overwrite your local secrets with the cloud vault");
            output::field("project", &project_name);
            output::field("local keys", &format!("{local_key_count}"));
            let confirm = cliclack::confirm("Continue?")
                .initial_value(false)
                .interact()
                .map_prompt_err(|e| LpmError::Env(format!("prompt failed: {e}")))?;
            if !confirm {
                return Err(LpmError::ConfirmationDeclined(
                    "Pull cancelled; nothing changed.".into(),
                ));
            }
        }
    }

    if !json_output {
        output::info("pulling vault from cloud...");
    }
    let expected_principal_id = manifest
        .vault
        .personal_expected_principal_for_registry(client.base_url())
        .map_err(LpmError::Env)?;

    let (pulled, registry_url) =
        super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
            let vault_id = vault_id.clone();
            let expected_principal_id = expected_principal_id.clone();
            async move {
                let pulled = lpm_vault::sync::pull_raw_bound_to_principal(
                    &registry_url,
                    &auth_token,
                    &vault_id,
                    expected_principal_id.as_deref(),
                )
                .await?;
                Ok((pulled, registry_url))
            }
        })
        .await?;

    let remote_envs =
        super::sync_payload::parse_remote_pull_payload_for_overwrite(&pulled.raw_json)
            .map_err(LpmError::Env)?;
    let committed = lpm_vault::commit_remote_environments_for_principal(
        project_dir,
        &vault_id,
        &baseline_environments,
        remote_envs,
        &lpm_vault::RemoteSyncTarget::Personal,
        pulled.version,
        lpm_vault::vault_id::SyncPrincipal {
            registry_url: &registry_url,
            principal_id: &pulled.principal_id,
        },
    )
    .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    let committed_environments = match committed {
        lpm_vault::RemoteEnvironmentCommit::Committed(environments) => environments,
        lpm_vault::RemoteEnvironmentCommit::Conflict(_) => {
            return Err(LpmError::Env(
                "local secrets changed while the cloud vault was downloading; no remote changes were applied. Review the local values and retry."
                    .into(),
            ));
        }
    };
    let total_keys = committed_environments
        .values()
        .map(|env| env.len())
        .sum::<usize>();

    if json_output {
        super::response::print_json_value(&super::history::with_history_field(serde_json::json!({
            "success": true,
            "status": "pulled",
            "version": pulled.version,
            "count": total_keys,
        })));
    } else {
        super::history::report_write();
        output::success_line(lpm_cli_ui::install_ui::terminal_line!(
            "pulled {} key{} (version {})",
            install_ui::bold(&total_keys.to_string()),
            if total_keys == 1 { "" } else { "s" },
            install_ui::bold(&pulled.version.to_string())
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pull_target_accepts_joined_and_separate_organization_selectors() {
        for args in [
            &["pull", "--org", "acme", "--yes"][..],
            &["pull", "--org=acme", "-y"][..],
        ] {
            let PullTarget::Organization(slug) =
                parse_pull_target(args).expect("organization selector must parse")
            else {
                panic!("organization selector selected another pull target")
            };
            assert_eq!(slug, "acme");
        }
    }

    #[test]
    fn pull_target_rejects_missing_option_like_and_unknown_arguments() {
        for args in [
            &["pull", "--org"][..],
            &["pull", "--org", "--yes"][..],
            &["pull", "--oidc=true"][..],
            &["pull", "--unknown"][..],
        ] {
            assert!(parse_pull_target(args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn pull_target_rejects_conflicting_scope_selectors() {
        for args in [
            &["pull", "--org=acme", "--oidc"][..],
            &["pull", "--oidc", "--from", "vercel"][..],
            &["pull", "--from", "vercel", "--orgg", "acme", "--yes"][..],
            &["pull", "--from", "vercel", "stray"][..],
            &["pull", "--from", "vercel", "--from", "railway"][..],
        ] {
            assert!(parse_pull_target(args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn platform_pull_accepts_an_explicit_organization_scope() {
        let target = parse_pull_target(&["pull", "--from=vercel", "--org=acme"])
            .expect("platform organization scope should parse");

        assert!(matches!(target, PullTarget::Platform));
    }
}
