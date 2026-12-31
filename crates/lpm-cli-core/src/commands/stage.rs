use crate::commands::{npm_auth, npm_stage, publish, publish_common, publish_npm};
use crate::install_ui;
use crate::prompt::PromptResultExt as _;
use lpm_common::LpmError;
use lpm_runner::lpm_json::{self, NpmPublishConfig};
use std::path::Path;

pub(crate) struct StagePublishOptions<'a> {
    pub(crate) tag: Option<&'a str>,
    pub(crate) access: Option<&'a str>,
    pub(crate) dry_run: bool,
    pub(crate) provenance: bool,
    pub(crate) no_provenance: bool,
    pub(crate) provenance_file: Option<&'a Path>,
    pub(crate) min_score: Option<u32>,
    pub(crate) allow_secrets: bool,
    pub(crate) allow_ts_exports: bool,
    pub(crate) yes: bool,
    pub(crate) ignore_scripts: bool,
    pub(crate) npm_registry: Option<&'a str>,
    pub(crate) json_output: bool,
}

/// Every npm request goes over a client with `tls`'s `.npmrc` TLS settings
/// for the stage registry, as in the other `lpm stage` commands.
pub(crate) async fn publish_current_project(
    tls: &lpm_registry::RegistryClient,
    project_dir: &Path,
    options: StagePublishOptions<'_>,
) -> Result<(), LpmError> {
    publish::with_publish_install_lock_for_project(
        project_dir,
        false,
        publish_current_project_locked(tls, project_dir, options),
    )
    .await
}

async fn publish_current_project_locked(
    tls: &lpm_registry::RegistryClient,
    project_dir: &Path,
    options: StagePublishOptions<'_>,
) -> Result<(), LpmError> {
    let started_at = std::time::Instant::now();
    if options.access == Some("restricted")
        && (options.provenance || options.provenance_file.is_some())
    {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "npm provenance requires public access; `--access restricted` can't be combined with `--provenance` or `--provenance-file`".into(),
        });
    }
    let publish_lifecycle = publish::PublishLifecycle::load_for_stage(
        project_dir,
        options.yes,
        options.ignore_scripts,
        options.json_output,
    )?;
    if let Some(lifecycle) = &publish_lifecycle {
        lifecycle.run_before_pack(project_dir, options.json_output)?;
    }
    let mut prepared = publish::prepare_publish_project_with_options(
        project_dir,
        !options.allow_secrets,
        false,
        options.allow_ts_exports,
    )?;
    if let Some(lifecycle) = &publish_lifecycle {
        lifecycle.run_after_pack(project_dir, options.json_output)?;
    }
    let mut warnings = match &prepared.lpm_config {
        Some(document) => publish::check_source_config(
            document,
            &prepared.tarball_files,
            &prepared.tarball_data,
            false,
        )?,
        None => Vec::new(),
    };
    warnings.append(&mut prepared.warnings);
    if !options.json_output {
        for warning in &warnings {
            crate::install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    let npm_config = prepared
        .publish_config
        .as_ref()
        .and_then(|config| config.npm.as_ref());
    let npm_name = publish_npm::resolve_npm_name(&prepared.name, npm_config)?;
    let rewritten_tarball = publish_common::rewrite_tarball_name_for_publish(
        &prepared.tarball_data,
        &prepared.name,
        &npm_name,
        !options.allow_secrets,
    )?;
    if let Some(rewritten) = &rewritten_tarball {
        publish::validate_publish_tarball_size(rewritten.len())?;
    }
    let final_tarball_hashes = rewritten_tarball
        .as_ref()
        .map_or(&prepared.tarball_hashes, |tarball| &tarball.hashes);
    let registry =
        npm_stage::resolve_npm_stage_registry_with_source(npm_config, options.npm_registry)?;
    let access = resolve_stage_access(options.access, &npm_name, npm_config)?;
    let (tag, tag_explicit) = resolve_stage_tag(options.tag, npm_config)?;
    let (provenance_source, provenance_pkg_json) = prepared
        .publish_control
        .as_ref()
        .map_or((&prepared.source_dir, &prepared.pkg_json), |control| {
            (&control.source_dir, &control.pkg_json)
        });
    let provenance_request = publish::resolve_provenance_request_from_project_source(
        project_dir,
        provenance_source,
        provenance_pkg_json,
        options.provenance,
        options.no_provenance,
        options.provenance_file,
    )?;
    if !matches!(provenance_request, publish::ProvenanceRequest::Disabled)
        && access.as_deref() == Some("restricted")
    {
        return Err(LpmError::Publish(format!(
            "npm provenance requires public access for {npm_name}. \
             Pass --access public or set publish.npm.access to \"public\"."
        )));
    }
    let version_data = publish::build_publish_version_data(
        &prepared.pkg_json,
        &npm_name,
        &prepared.version,
        prepared.readme.as_deref(),
        &prepared.tarball_hashes,
        &prepared.tarball_files,
    );
    let file_artifact = if matches!(provenance_request, publish::ProvenanceRequest::File(_)) {
        let provenance_context =
            publish::materialize_provenance_request(provenance_request.clone()).await?;
        Some(
            publish::prepare_npm_target_artifact(publish::NpmTargetArtifactInput {
                npm_name: &npm_name,
                version: &prepared.version,
                base_version_data: &version_data,
                source_bin_string: prepared
                    .pkg_json
                    .get("bin")
                    .and_then(serde_json::Value::as_str),
                final_tarball_hashes: std::sync::Arc::clone(final_tarball_hashes),
                provenance_context: provenance_context.as_ref(),
                target_label: "npm",
                json_output: options.json_output,
            })
            .await?,
        )
    } else {
        None
    };

    let mut final_secret_scans = Vec::with_capacity(2);
    if !options.allow_secrets {
        final_secret_scans.push(prepared.secret_scan.as_ref().ok_or_else(|| {
            LpmError::Internal("base stage artifact was prepared without a secret scan".into())
        })?);
        if let Some(rewritten) = &rewritten_tarball {
            final_secret_scans.push(rewritten.secret_scan.as_ref().ok_or_else(|| {
                LpmError::Internal(
                    "rewritten stage artifact was prepared without a secret scan".into(),
                )
            })?);
        }
    }
    publish::run_publish_secret_scan(
        final_secret_scans,
        &prepared.pkg_json,
        options.json_output,
        options.allow_secrets,
    )?;
    let mut collector = prepared.quality_collector.take().ok_or_else(|| {
        LpmError::Internal("stage artifact was prepared without quality collection".into())
    })?;
    let staged_manifest = if let Some(tarball) = &rewritten_tarball {
        let rewritten_manifest = tarball.package_json_content.as_deref().ok_or_else(|| {
            LpmError::Internal(format!(
                "missing rewritten package.json for renamed package {npm_name}"
            ))
        })?;
        collector.replace_manifest_size(rewritten_manifest.len() as u64);
        (rewritten_manifest.len() as u64 <= lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .then_some(rewritten_manifest)
    } else {
        prepared.package_json_bytes.as_deref()
    };
    let quality = publish::run_publish_quality_gate(publish::PublishQualityGateInput {
        collector,
        manifest: staged_manifest,
        swift_manifest: prepared.swift_manifest.as_ref(),
        min_score: options.min_score,
        json_output: options.json_output,
        check_only: false,
    })?;

    if options.dry_run {
        let mut json = serde_json::json!({
            "success": true,
            "dry_run": true,
            "target": "npm",
            "registry": registry.url(),
            "name": npm_name,
            "version": prepared.version,
            "tag": tag,
            "access": access,
            "files": prepared.tarball_files.len(),
            "tarball_size": rewritten_tarball.as_ref().map_or(prepared.tarball_size, |tarball| tarball.len()),
            "quality": publish::quality_json(&quality),
        });
        if !warnings.is_empty() {
            json["warnings"] = serde_json::json!(warnings);
            json["warning_details"] =
                serde_json::json!(publish_common::structured_warning_details(&warnings));
        }
        if options.json_output {
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        } else {
            install_ui::done_line(crate::install_ui::terminal_line!(
                "Dry run · would stage {}",
                install_ui::yellow(&format!("{}@{}", npm_name, prepared.version))
            ));
        }
        return Ok(());
    }

    if !options.json_output && !options.yes {
        let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
        if is_tty {
            let confirm = cliclack::confirm(crate::prompt::untrusted(format!(
                "Stage {}@{} to npm?",
                npm_name, prepared.version
            )))
            .initial_value(true)
            .interact()
            .map_prompt_err(LpmError::Io)?;
            if !confirm {
                return Err(LpmError::ConfirmationDeclined("Stage cancelled".into()));
            }
        }
    }

    let auth = npm_auth::resolve_publish_auth_with_policy(
        tls,
        &npm_name,
        registry.url(),
        auth_policy(&registry),
    )
    .await?;
    if auth.source() == npm_auth::NpmAuthSource::Oidc && !options.json_output {
        install_ui::phase("Using npm Trusted Publishing (OIDC)");
    }
    let metadata =
        npm_stage::fetch_package_metadata(tls, auth.token(), &npm_name, registry.url()).await?;
    publish_npm::enforce_npm_version_policy(&metadata, &npm_name, &prepared.version, tag_explicit)?;
    let artifact = if let Some(artifact) = file_artifact {
        drop(provenance_request);
        artifact
    } else {
        if access.is_none() && matches!(provenance_request, publish::ProvenanceRequest::Generate) {
            let clients = publish_npm::NpmRegistryClients::new(
                tls,
                publish_npm::build_npm_publish_preflight_client,
            );
            publish_npm::require_public_package_for_provenance(
                &clients.for_registry(registry.url()).await?,
                auth.token(),
                &npm_name,
                registry.url(),
                publish_npm::configured_npm_access(npm_config).1,
            )
            .await?;
        }
        let provenance_context =
            publish::materialize_provenance_request(provenance_request).await?;
        publish::prepare_npm_target_artifact(publish::NpmTargetArtifactInput {
            npm_name: &npm_name,
            version: &prepared.version,
            base_version_data: &version_data,
            source_bin_string: prepared
                .pkg_json
                .get("bin")
                .and_then(serde_json::Value::as_str),
            final_tarball_hashes: std::sync::Arc::clone(final_tarball_hashes),
            provenance_context: provenance_context.as_ref(),
            target_label: "npm",
            json_output: options.json_output,
        })
        .await?
    };
    if rewritten_tarball.is_some() {
        prepared.tarball_data = std::sync::Arc::new(Vec::new());
    }
    let final_tarball_data = rewritten_tarball.as_ref().map_or_else(
        || Ok(std::sync::Arc::clone(&prepared.tarball_data)),
        |tarball| tarball.read_data().map(std::sync::Arc::new),
    )?;

    let upload_spinner = if options.json_output {
        None
    } else {
        Some(install_ui::spin_line(crate::install_ui::terminal_line!(
            "Staging {} to npm",
            install_ui::yellow(&format!("{}@{}", npm_name, prepared.version))
        )))
    };

    let result = npm_stage::stage_publish(
        tls,
        auth.token(),
        &npm_name,
        &prepared.version,
        &artifact.version_data,
        &final_tarball_data,
        &artifact.tarball_hashes,
        artifact.provenance_attachment.as_ref(),
        access.as_deref(),
        &tag,
        registry.url(),
    )
    .await?;
    if let Some(spinner) = upload_spinner {
        spinner.settle();
    }

    if options.json_output {
        let mut json = serde_json::json!({
            "success": true,
            "target": "npm",
            "registry": registry.url(),
            "auth": auth.source().as_str(),
            "stageId": result.stage_id,
            "duration_ms": result.duration.as_millis() as u64,
            "data": result.data,
        });
        if !warnings.is_empty() {
            json["warnings"] = serde_json::json!(warnings);
            json["warning_details"] =
                serde_json::json!(publish_common::structured_warning_details(&warnings));
        }
        print_json(json);
    } else {
        let elapsed = install_ui::green(&install_ui::format_duration(started_at.elapsed()));
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · staged {} with id {} in {}",
            install_ui::yellow(&format!("{}@{}", npm_name, prepared.version)),
            install_ui::cyan(&result.stage_id),
            elapsed,
        ));
    }

    Ok(())
}

pub(crate) async fn list(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    package: Option<&str>,
    npm_registry: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let npm_config = read_npm_config(cwd)?;
    let registry =
        npm_stage::resolve_npm_stage_registry_with_source(npm_config.as_ref(), npm_registry)?;
    let package_filter = package.filter(|name| !name.is_empty());
    let token = npm_token(&registry)?;
    let result =
        npm_stage::list_staged_packages(tls, &token, registry.url(), package_filter).await?;

    if json_output {
        print_json(serde_json::json!({
            "success": true,
            "target": "npm",
            "registry": registry.url(),
            "total": result.total,
            "data": result.items,
        }));
    } else if result.items.is_empty() {
        install_ui::done("No staged packages found");
    } else {
        for item in result.items {
            print_stage_item(&item);
        }
    }

    Ok(())
}

pub(crate) async fn view(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    stage_id: &npm_stage::StageId,
    npm_registry: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let npm_config = read_npm_config(cwd)?;
    let registry =
        npm_stage::resolve_npm_stage_registry_with_source(npm_config.as_ref(), npm_registry)?;
    let token = npm_token(&registry)?;
    let data = npm_stage::view_staged_package(tls, &token, registry.url(), stage_id).await?;

    if json_output {
        print_json(serde_json::json!({
            "success": true,
            "target": "npm",
            "registry": registry.url(),
            "stageId": stage_id.as_str(),
            "data": data,
        }));
    } else {
        print_stage_item(&data);
    }

    Ok(())
}

pub(crate) async fn approve(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    stage_id: &npm_stage::StageId,
    otp: Option<&str>,
    npm_registry: Option<&str>,
    json_output: bool,
    yes: bool,
) -> Result<(), LpmError> {
    mutate_stage(
        tls,
        cwd,
        stage_id,
        otp,
        npm_registry,
        json_output,
        yes,
        true,
    )
    .await
}

pub(crate) async fn reject(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    stage_id: &npm_stage::StageId,
    otp: Option<&str>,
    npm_registry: Option<&str>,
    json_output: bool,
    yes: bool,
) -> Result<(), LpmError> {
    mutate_stage(
        tls,
        cwd,
        stage_id,
        otp,
        npm_registry,
        json_output,
        yes,
        false,
    )
    .await
}

pub(crate) async fn download(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    stage_id: &npm_stage::StageId,
    npm_registry: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let npm_config = read_npm_config(cwd)?;
    let registry =
        npm_stage::resolve_npm_stage_registry_with_source(npm_config.as_ref(), npm_registry)?;
    let token = npm_token(&registry)?;
    let result =
        npm_stage::download_staged_package(tls, &token, registry.url(), stage_id, cwd).await?;

    if json_output {
        print_json(serde_json::json!({
            "success": true,
            "target": "npm",
            "registry": registry.url(),
            "stageId": stage_id.as_str(),
            "path": result.path,
            "bytes": result.bytes,
            "data": result.manifest,
        }));
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Downloaded staged package to {}",
            install_ui::cyan(&result.path.display().to_string())
        ));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn mutate_stage(
    tls: &lpm_registry::RegistryClient,
    cwd: &Path,
    stage_id: &npm_stage::StageId,
    otp: Option<&str>,
    npm_registry: Option<&str>,
    json_output: bool,
    yes: bool,
    approve: bool,
) -> Result<(), LpmError> {
    let npm_config = read_npm_config(cwd)?;
    let registry =
        npm_stage::resolve_npm_stage_registry_with_source(npm_config.as_ref(), npm_registry)?;
    let token = npm_token(&registry)?;
    let data = if approve {
        npm_stage::approve_staged_package(
            tls,
            &token,
            registry.url(),
            stage_id,
            otp,
            json_output,
            yes,
        )
        .await?
    } else {
        npm_stage::reject_staged_package(
            tls,
            &token,
            registry.url(),
            stage_id,
            otp,
            json_output,
            yes,
        )
        .await?
    };
    let action = if approve { "approved" } else { "rejected" };

    if json_output {
        print_json(serde_json::json!({
            "success": true,
            "target": "npm",
            "registry": registry.url(),
            "stageId": stage_id.as_str(),
            "action": action,
            "data": data,
        }));
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Staged package {} {}",
            install_ui::cyan(stage_id.as_str()),
            action,
        ));
    }

    Ok(())
}

fn npm_token(registry: &npm_stage::NpmStageRegistry) -> Result<String, LpmError> {
    npm_auth::resolve_token_auth_for_registry(registry.url(), auth_policy(registry))
        .map(|auth| auth.token().to_string())
}

fn auth_policy(registry: &npm_stage::NpmStageRegistry) -> npm_auth::NpmRegistryAuthPolicy {
    if registry.source() == npm_stage::NpmStageRegistrySource::Config
        && !npm_auth::registry_is_default_npm(registry.url())
    {
        npm_auth::NpmRegistryAuthPolicy::RequireRegistryScopedToken
    } else {
        npm_auth::NpmRegistryAuthPolicy::AllowAmbientNpmToken
    }
}

/// The npm publish settings `lpm stage publish` in `cwd` would use, so the
/// other stage commands reach the registry it staged to.
fn read_npm_config(cwd: &Path) -> Result<Option<NpmPublishConfig>, LpmError> {
    let config = read_lpm_json_npm_config(cwd)?;
    let read_manifest = |directory: &Path| -> Result<Option<serde_json::Value>, LpmError> {
        let content = match lpm_common::read_text_file_capped(
            &directory.join("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(LpmError::PackageJson(error.to_string())),
        };
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
            .map(Some)
            .map_err(|error| LpmError::PackageJson(error.to_string()))
    };
    let Some(pkg_json) = read_manifest(cwd)? else {
        return Ok(config);
    };
    let published = match publish_common::publish_directory(&pkg_json)? {
        Some(directory) => read_manifest(&cwd.join(directory))?,
        None => None,
    };
    let published_name = published
        .as_ref()
        .unwrap_or(&pkg_json)
        .get("name")
        .and_then(serde_json::Value::as_str);
    Ok(publish_common::with_package_publish_config(
        config,
        &pkg_json,
        published_name,
    ))
}

fn read_lpm_json_npm_config(cwd: &Path) -> Result<Option<NpmPublishConfig>, LpmError> {
    let path = cwd.join("lpm.json");
    let content =
        match lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(error) => {
                return Err(LpmError::Publish(format!(
                    "invalid lpm.json: failed to read lpm.json: {error}"
                )));
            }
        };
    let config = lpm_json::parse_lpm_json_in(cwd, &content).map_err(|error| {
        LpmError::Publish(format!(
            "invalid lpm.json: {}",
            publish::lpm_json_refusal(&content, error)
        ))
    })?;
    Ok(config.publish.and_then(|publish| publish.npm))
}

fn resolve_stage_access(
    cli_access: Option<&str>,
    npm_name: &str,
    npm_config: Option<&NpmPublishConfig>,
) -> Result<Option<String>, LpmError> {
    let (access, source) = match cli_access {
        Some(access) => (Some(access), "--access"),
        None => publish_npm::configured_npm_access(npm_config),
    };
    let Some(access) = access else {
        return Ok(None);
    };
    if access == "restricted" && !npm_name.starts_with('@') {
        return Err(LpmError::Publish(
            "npm cannot restrict access to an unscoped package".into(),
        ));
    }
    if !matches!(access, "public" | "restricted") {
        return Err(LpmError::Publish(format!(
            "invalid npm access in {source}: expected public or restricted"
        )));
    }
    Ok(Some(access.to_string()))
}

fn resolve_stage_tag(
    cli_tag: Option<&str>,
    npm_config: Option<&NpmPublishConfig>,
) -> Result<(String, bool), LpmError> {
    let explicit_tag = match cli_tag {
        Some(tag) => {
            debug_assert!(
                publish_npm::npm_dist_tag_problem(tag).is_none(),
                "clap accepts only dist-tags npm takes for --tag"
            );
            Some(tag)
        }
        None => npm_config.and_then(|config| config.tag.as_deref()),
    };
    if cli_tag.is_none()
        && let Some(config) = npm_config
    {
        publish_npm::validate_npm_config_tag(config)?;
    }
    Ok((
        explicit_tag.unwrap_or("latest").to_string(),
        explicit_tag.is_some(),
    ))
}

fn print_stage_item(item: &serde_json::Value) {
    let id = item
        .get("id")
        .or_else(|| item.get("stageId"))
        .and_then(|value| value.as_str())
        .unwrap_or("-");
    let package = item
        .get("packageName")
        .or_else(|| item.get("name"))
        .and_then(|value| value.as_str())
        .unwrap_or("-");
    let version = item
        .get("version")
        .and_then(|value| value.as_str())
        .unwrap_or("-");
    let tag = item
        .get("tag")
        .and_then(|value| value.as_str())
        .unwrap_or("latest");

    println!(
        "{} {} {}",
        install_ui::cyan(id),
        install_ui::yellow(&format!("{package}@{version}")),
        install_ui::yellow(tag)
    );
}

fn print_json(value: serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version_policy_metadata(value: serde_json::Value) -> publish_npm::NpmVersionPolicyMetadata {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn resolve_stage_tag_treats_config_tag_as_explicit() {
        let config = NpmPublishConfig {
            tag: Some("next".to_string()),
            ..NpmPublishConfig::default()
        };
        assert_eq!(
            resolve_stage_tag(None, Some(&config)).unwrap(),
            ("next".to_string(), true)
        );
    }

    #[test]
    fn enforce_stage_version_policy_blocks_duplicate_published_version() {
        let metadata = version_policy_metadata(serde_json::json!({
            "name": "pkg",
            "versions": { "1.0.0": { "name": "pkg", "version": "1.0.0" } }
        }));
        let err =
            publish_npm::enforce_npm_version_policy(&metadata, "pkg", "1.0.0", false).unwrap_err();
        assert!(matches!(err, LpmError::VersionExists(_)), "{err:?}");
    }

    #[test]
    fn enforce_stage_version_policy_requires_explicit_tag_for_prerelease() {
        let metadata = version_policy_metadata(serde_json::json!({
            "name": "pkg",
            "versions": { "1.0.0": { "name": "pkg", "version": "1.0.0" } }
        }));
        let err = publish_npm::enforce_npm_version_policy(&metadata, "pkg", "1.1.0-beta.1", false)
            .unwrap_err();
        assert!(
            matches!(&err, LpmError::Publish(message) if message.contains("--tag")),
            "{err:?}"
        );
    }

    #[test]
    fn enforce_stage_version_policy_blocks_implicit_latest_for_lower_version() {
        let metadata = version_policy_metadata(serde_json::json!({
            "name": "pkg",
            "versions": { "2.0.0": { "name": "pkg", "version": "2.0.0" } }
        }));
        let err =
            publish_npm::enforce_npm_version_policy(&metadata, "pkg", "1.9.0", false).unwrap_err();
        assert!(
            matches!(&err, LpmError::Publish(message) if message.contains("\"latest\"")),
            "{err:?}"
        );
    }

    #[test]
    fn enforce_stage_version_policy_allows_lower_version_with_explicit_tag() {
        let metadata = version_policy_metadata(serde_json::json!({
            "name": "pkg",
            "versions": { "2.0.0": { "name": "pkg", "version": "2.0.0" } }
        }));
        assert!(publish_npm::enforce_npm_version_policy(&metadata, "pkg", "1.9.0", true).is_ok());
    }

    #[test]
    fn enforce_stage_version_policy_rejects_mismatched_package_identity() {
        let metadata = version_policy_metadata(serde_json::json!({
            "name": "different-package",
            "versions": {}
        }));

        let error =
            publish_npm::enforce_npm_version_policy(&metadata, "pkg", "1.0.0", false).unwrap_err();

        assert!(
            matches!(&error, LpmError::Registry(message) if message.contains("unexpected package")),
            "{error:?}"
        );
    }
}
