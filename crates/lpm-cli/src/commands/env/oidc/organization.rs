use crate::commands::env::{auth, sync_payload};
use lpm_common::LpmError;

pub(super) fn validate_selector(value: &str) -> Result<(), LpmError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(LpmError::Env(
            "--org must be a lowercase organization slug".into(),
        ));
    }
    Ok(())
}

pub(super) fn selector<'a>(args: &[&'a str]) -> Result<Option<&'a str>, LpmError> {
    let mut org = None;
    for arg in args {
        let value = arg
            .strip_prefix("--org=")
            .ok_or_else(|| LpmError::Env(format!("unknown OIDC argument: {arg}")))?;
        validate_selector(value)?;
        if org.replace(value).is_some() {
            return Err(LpmError::Env("supply --org only once".into()));
        }
    }
    Ok(org)
}

#[expect(
    clippy::too_many_arguments,
    reason = "organization CI escrow upload re-verifies the exact OIDC destination right before send"
)]
pub(super) async fn enable(
    client: &lpm_registry::RegistryClient,
    project_dir: &std::path::Path,
    org: &str,
    vault_id: &str,
    principal_id: &str,
    dest_provider: &str,
    dest_account: &str,
    dest_project: &str,
    dest_envs: &[String],
) -> Result<(), LpmError> {
    let gate_error: std::sync::Arc<std::sync::Mutex<Option<LpmError>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let outcome = auth::execute_sync_with_bearer(client, |registry_url, token| {
        let gate_error = std::sync::Arc::clone(&gate_error);
        async move {
            let escrow = lpm_vault::sync::prepare_org_ci_escrow(
                &registry_url,
                &token,
                org,
                vault_id,
                principal_id,
            )
            .await?;
            sync_payload::fresh_org_mutation_manifest(
                project_dir,
                vault_id,
                org,
                &registry_url,
                Some(principal_id),
            )?;
            let check = crate::commands::env::protection::oidc_provider_for_registry(
                dest_provider,
                &registry_url,
            )
            .and_then(|send_provider| {
                crate::commands::env::protection::require_destinations_approved_for_vault_id(
                    vault_id,
                    lpm_vault::DestinationKind::Oidc,
                    &send_provider,
                    dest_account,
                    dest_project,
                    dest_envs,
                )
            });
            if let Err(err) = check {
                let msg = err.to_string();
                if let Ok(mut slot) = gate_error.lock() {
                    *slot = Some(err);
                }
                return Err(lpm_vault::sync::SyncError::from(msg));
            }
            escrow.upload(&token).await
        }
    })
    .await;
    match outcome {
        Ok(()) => Ok(()),
        Err(error) => {
            if let Ok(mut slot) = gate_error.lock()
                && let Some(structured) = slot.take()
            {
                return Err(structured);
            }
            Err(super::oidc_escrow_setup_error(
                "enabling organization CI decryption",
                &error.to_string(),
                org,
            ))
        }
    }
}

pub(super) async fn disable(
    client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let Some(org) = selector(args)? else {
        return crate::commands::env::rotation::rotate_personal_key(
            client,
            project_dir,
            json_output,
            true,
        )
        .await;
    };
    let manifest = sync_payload::CloudManifestSnapshot::read(project_dir)?;
    let vault_id = manifest
        .vault
        .vault_id()
        .map_err(LpmError::Env)?
        .ok_or_else(|| LpmError::Env("no env project configured".into()))?;
    let principal = manifest.vault.org_sync_principal_for_registry(org, client.base_url()).map_err(LpmError::Env)?
        .ok_or_else(|| LpmError::Env("this checkout has no authenticated organization binding; pull the env project before disabling CI access".into()))?;
    let pre_provider =
        crate::commands::env::protection::lpm_provider_for_registry(client.base_url())?;
    crate::commands::env::protection::require_destination_approved_for_vault_id(
        vault_id,
        lpm_vault::DestinationKind::CiPolicy,
        &pre_provider,
        &principal,
        vault_id,
        "all",
    )?;
    let gate_error: std::sync::Arc<std::sync::Mutex<Option<LpmError>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let disable_outcome = auth::execute_sync_with_bearer(client, |registry_url, token| {
        let principal = &principal;
        let gate_error = std::sync::Arc::clone(&gate_error);
        async move {
            sync_payload::fresh_org_mutation_manifest(
                project_dir,
                vault_id,
                org,
                &registry_url,
                Some(principal),
            )?;
            let check = crate::commands::env::protection::lpm_provider_for_registry(&registry_url)
                .and_then(|send_provider| {
                    crate::commands::env::protection::require_destination_approved_for_vault_id(
                        vault_id,
                        lpm_vault::DestinationKind::CiPolicy,
                        &send_provider,
                        principal,
                        vault_id,
                        "all",
                    )
                });
            if let Err(err) = check {
                let msg = err.to_string();
                if let Ok(mut slot) = gate_error.lock() {
                    *slot = Some(err);
                }
                return Err(lpm_vault::sync::SyncError::from(msg));
            }
            lpm_vault::sync::disable_org_ci_escrow(&registry_url, &token, org, vault_id, principal)
                .await
        }
    })
    .await;
    if let Err(err) = disable_outcome {
        if let Ok(mut slot) = gate_error.lock()
            && let Some(structured) = slot.take()
        {
            return Err(structured);
        }
        return Err(err);
    }
    if json_output {
        println!("{{\"status\":\"disabled\"}}");
    } else {
        crate::output::info(
            "Organization CI decryption disabled; existing CI credentials were revoked",
        );
    }
    Ok(())
}
