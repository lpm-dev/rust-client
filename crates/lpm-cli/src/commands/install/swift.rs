use super::*;
use crate::prompt::PromptResultExt as _;

#[derive(Clone, Copy)]
pub(super) struct SwiftInstallOptions<'a> {
    pub(super) yes: bool,
    pub(super) force: bool,
    pub(super) json_output: bool,
    pub(super) audit_after_install: bool,
    pub(super) client: &'a RegistryClient,
}

pub(super) struct SwiftInstallRequest<'a> {
    pub(super) name: &'a lpm_common::PackageName,
    pub(super) version: &'a str,
    pub(super) ver_meta: &'a lpm_registry::VersionMetadata,
    pub(super) requirement: crate::swift_manifest::SwiftRequirement,
}

struct XcodeInstallContext<'a> {
    link: &'a crate::xcode_project::XcodeLinkResult,
    containers: &'a [crate::xcode_project::native::Container],
    setup: crate::commands::swift_registry::SwiftRegistrySetupOutcome,
    anonymous: bool,
}

struct PreparedSwiftInstall<'a> {
    request: &'a SwiftInstallRequest<'a>,
    se0292_id: String,
    product: &'a lpm_registry::SwiftProduct,
    platforms: &'a [lpm_registry::SwiftPlatform],
}

async fn resolve_swift_tools_version(
    xcode: bool,
) -> Result<lpm_registry::SwiftToolsVersion, LpmError> {
    tokio::task::spawn_blocking(move || {
        let tools = swift_tools_version(false)?;
        if xcode && tools != swift_tools_version(true)? {
            return Err(LpmError::Registry("SwiftPM and Xcode use different tools versions. Select the same Swift toolchain before installing this package.".into()));
        }
        Ok(tools)
    })
    .await
    .map_err(|error| LpmError::Registry(format!("Swift tools version check failed: {error}")))?
}

async fn prepare_swift_installs<'a>(
    requests: &'a [SwiftInstallRequest<'a>],
    xcode: bool,
) -> Result<Vec<PreparedSwiftInstall<'a>>, LpmError> {
    let needs_tools = requests.iter().any(|request| {
        request
            .ver_meta
            .swift_meta
            .as_ref()
            .is_some_and(|meta| meta.manifest_set.is_some())
    });
    let current = if needs_tools {
        Some(resolve_swift_tools_version(xcode).await?)
    } else {
        None
    };
    requests
        .iter()
        .map(|request| {
            let selected = request
                .ver_meta
                .swift_meta
                .as_ref()
                .map(|meta| meta.select_manifest(current))
                .transpose()?;
            let product = selected
                .as_ref()
                .and_then(|manifest| manifest.library_product())
                .ok_or_else(|| {
                    LpmError::Registry(format!(
                        "{}@{} does not publish a Swift library product",
                        request.name.scoped(),
                        request.version
                    ))
                })?;
            if product.targets.is_empty() {
                return Err(LpmError::Registry(format!(
                    "Swift library product '{}' for {}@{} does not declare an importable module",
                    product.name,
                    request.name.scoped(),
                    request.version
                )));
            }
            Ok(PreparedSwiftInstall {
                request,
                se0292_id: crate::swift_manifest::lpm_to_se0292_id(request.name),
                product,
                platforms: selected.map_or(&[], |manifest| manifest.platforms),
            })
        })
        .collect()
}

fn swift_tools_version(xcode: bool) -> Result<lpm_registry::SwiftToolsVersion, LpmError> {
    let mut command = if xcode {
        let mut command = std::process::Command::new("xcrun");
        crate::swift_manifest::sanitize_swift_environment(&mut command);
        command.arg("swift");
        command
    } else {
        crate::swift_manifest::swift_command()
    };
    command.args(["package", "--version"]);
    let output = crate::swift_manifest::run_bounded_swift_output(command, "SwiftPM tools version")?;
    let text = String::from_utf8_lossy(&output.stdout);
    if output.status.success()
        && let Some(version) = text
            .trim()
            .split_once("Swift Package Manager - Swift ")
            .filter(|(vendor, _)| {
                vendor.len() <= 64
                    && vendor
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '.'))
            })
            .map(|(_, version)| version)
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.split('-').next())
            .and_then(lpm_registry::SwiftToolsVersion::parse)
    {
        return Ok(version);
    }
    Err(LpmError::Registry("Cannot determine the SwiftPM tools version. Check that the selected Swift toolchain is installed.".into()))
}

pub(super) async fn run_swift_install_batch(
    project_dir: &Path,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
) -> Result<serde_json::Value, LpmError> {
    if requests.is_empty() {
        return Ok(serde_json::json!({"packages": []}));
    }
    let manifest_path = crate::swift_manifest::find_package_swift(project_dir);
    let xcodeproj_path = crate::xcode_project::find_xcodeproj(project_dir)?;
    match (manifest_path, xcodeproj_path) {
        (Some(manifest), _) => {
            run_swift_install_spm_batch(project_dir, &manifest, requests, options).await
        }
        (None, Some(xcodeproj)) => {
            run_swift_install_xcode_batch(project_dir, &xcodeproj, requests, options).await
        }
        (None, None) => Err(LpmError::Registry(
            "No Package.swift or .xcodeproj found. Initialize a Swift project first.".into(),
        )),
    }
}

pub(super) async fn run_swift_install_spm_batch(
    project_dir: &Path,
    manifest_path: &Path,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
) -> Result<serde_json::Value, LpmError> {
    let manifest_dir = manifest_path.parent().unwrap_or(project_dir);
    crate::commands::swift_registry::preflight_configuration(
        options.client.base_url(),
        manifest_dir,
    )?;
    let prepared = prepare_swift_installs(requests, false).await?;
    let targets = {
        let dir = manifest_dir.to_path_buf();
        tokio::task::spawn_blocking(move || crate::swift_manifest::get_spm_targets(&dir))
            .await
            .map_err(|error| {
                LpmError::Registry(format!("Swift target discovery failed: {error}"))
            })?
    }?;
    let target_name = select_spm_target(&targets, options.yes)?;
    let dependencies = prepared
        .iter()
        .map(|package| crate::swift_manifest::RegistryDependency {
            se0292_id: &package.se0292_id,
            requirement: package.request.requirement.clone(),
            product_name: &package.product.name,
            module_names: &package.product.targets,
        })
        .collect::<Vec<_>>();
    let edits = crate::swift_manifest::reconcile_registry_dependencies(
        manifest_path,
        &target_name,
        &dependencies,
    )?;
    finish_swift_batch(manifest_dir, &prepared, &edits, &target_name, None, options).await
}

fn select_spm_target(targets: &[String], yes: bool) -> Result<String, LpmError> {
    match targets {
        [] => Err(LpmError::Registry(
            "No non-test targets found in Package.swift (binary and system targets cannot consume package products).".into(),
        )),
        [target] => Ok(target.clone()),
        [first, ..] if yes => Ok(first.clone()),
        _ => {
            let mut selection = cliclack::select("Which target should use this dependency?");
            for (index, target) in targets.iter().enumerate() {
                selection = selection.item(
                    target.clone(),
                    lpm_common::sanitize_terminal_inline(target).into_owned(),
                    "",
                );
                if index == 0 {
                    selection = selection.initial_value(target.clone());
                }
            }
            selection
                .interact()
                .map_prompt_err(|error| LpmError::Registry(format!("prompt failed: {error}")))
        }
    }
}

pub(super) async fn run_swift_install_xcode_batch(
    project_dir: &Path,
    xcodeproj_path: &Path,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
) -> Result<serde_json::Value, LpmError> {
    let project_root = xcodeproj_path.parent().unwrap_or(project_dir);
    let containers = crate::xcode_project::native::containers(project_dir, xcodeproj_path)?;
    crate::commands::swift_registry::preflight_xcode_configuration(
        options.client.base_url(),
        &project_root.join(crate::swift_manifest::LPM_DEPS_REL_PATH),
        &containers,
    )?;
    let prepared = prepare_swift_installs(requests, true).await?;
    let wrapper = crate::swift_manifest::ensure_wrapper_package(project_root)?;
    let wrapper_dir = wrapper.manifest_path.parent().unwrap_or(project_root);
    let coordinates = requests
        .iter()
        .map(|request| {
            lpm_registry::ManagedInstallRoot::new(request.name.scoped(), request.version)
        })
        .collect::<Vec<_>>();
    let anonymous = options.client.can_install_anonymously(&coordinates).await?;
    let mut setup = crate::commands::swift_registry::ensure_configured_for_install(
        options.client.session().map(|session| session.as_ref()),
        options.client.base_url(),
        wrapper_dir,
        options.json_output,
        anonymous,
    )
    .await?;
    setup.include_scope_repair(
        crate::commands::swift_registry::ensure_xcode_registry_scope(options.client.base_url())?,
    );
    let mut platforms = {
        let project = xcodeproj_path.to_path_buf();
        tokio::task::spawn_blocking(move || crate::xcode_project::deployment_targets(&project))
            .await
            .map_err(|error| {
                LpmError::Registry(format!("Xcode deployment target discovery failed: {error}"))
            })?
    }?;
    for package in &prepared {
        for platform in package.platforms {
            let name = match platform.platform_name.as_deref() {
                Some("macos") => "macOS",
                Some("ios") => "iOS",
                Some("tvos") => "tvOS",
                Some("watchos") => "watchOS",
                Some("visionos") => "visionOS",
                _ => continue,
            };
            let Some(version) = platform
                .version
                .as_ref()
                .filter(|value| crate::xcode_project::deployment_version(value).is_some())
            else {
                continue;
            };
            let existing = platforms
                .entry(name.to_owned())
                .or_insert_with(|| version.clone());
            if crate::xcode_project::deployment_version(version)
                > crate::xcode_project::deployment_version(existing)
            {
                *existing = version.clone();
            }
        }
    }
    crate::swift_manifest::reconcile_wrapper_platforms(&wrapper.manifest_path, &platforms)?;
    let dependencies = prepared
        .iter()
        .map(|package| crate::swift_manifest::RegistryDependency {
            se0292_id: &package.se0292_id,
            requirement: package.request.requirement.clone(),
            product_name: &package.product.name,
            module_names: &package.product.targets,
        })
        .collect::<Vec<_>>();
    let edits = crate::swift_manifest::reconcile_wrapper_dependencies(
        &wrapper.manifest_path,
        &dependencies,
    )?;
    let link_result = crate::xcode_project::link_local_package(
        xcodeproj_path,
        crate::swift_manifest::LPM_DEPS_PACKAGE_NAME,
        crate::swift_manifest::LPM_DEPS_REL_PATH,
    )?;
    let wrapper_dir = wrapper.manifest_path.parent().unwrap_or(project_root);
    let report = finish_swift_batch(
        wrapper_dir,
        &prepared,
        &edits,
        &link_result.target_name,
        Some(XcodeInstallContext {
            link: &link_result,
            containers: &containers,
            setup,
            anonymous,
        }),
        options,
    )
    .await?;
    if link_result.package_ref_added && !options.json_output {
        output::warn("If Xcode is open, close and reopen the project to pick up changes.");
    }
    Ok(report)
}

async fn run_swift_resolve_blocking(resolve_dir: &Path, force: bool) -> Result<(), LpmError> {
    let dir = resolve_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        crate::swift_manifest::run_swift_resolve_with_force(&dir, force)
    })
    .await
    .map_err(|error| LpmError::Registry(format!("Swift resolve task failed: {error}")))?
}

async fn finish_swift_batch(
    resolve_dir: &Path,
    packages: &[PreparedSwiftInstall<'_>],
    edits: &[crate::swift_manifest::ManifestEdit],
    target_name: &str,
    xcode: Option<XcodeInstallContext<'_>>,
    options: SwiftInstallOptions<'_>,
) -> Result<serde_json::Value, LpmError> {
    let coordinates = packages
        .iter()
        .map(|package| {
            lpm_registry::ManagedInstallRoot::new(
                package.request.name.scoped(),
                package.request.version,
            )
        })
        .collect::<Vec<_>>();
    let anonymous = match &xcode {
        Some(context) => context.anonymous,
        None => options.client.can_install_anonymously(&coordinates).await?,
    };
    let warnings = options.client.check_install_access(&coordinates).await?;
    if !options.json_output {
        for warning in warnings {
            output::warn(&warning);
        }
    }
    let (xcode_link, containers, registry_setup) = match xcode {
        Some(context) => (Some(context.link), context.containers, context.setup),
        None => (
            None,
            &[][..],
            crate::commands::swift_registry::ensure_configured_for_install(
                options.client.session().map(|session| session.as_ref()),
                options.client.base_url(),
                resolve_dir,
                options.json_output,
                anonymous,
            )
            .await?,
        ),
    };
    if !options.json_output {
        output::info("Resolving Swift packages...");
    }
    if let Err(error) = run_swift_resolve_blocking(resolve_dir, options.force).await {
        let has_credential = options
            .client
            .session()
            .map(|session| session.current_source())
            .transpose()?
            .flatten()
            .is_some();
        let should_retry_auth =
            (anonymous && has_credential) || registry_setup.auth_skipped_from_cache();
        if !should_retry_auth {
            return Err(error);
        }
        if registry_setup.auth_skipped_from_cache() {
            crate::commands::swift_registry::invalidate_cached_auth(options.client.base_url());
        }
        crate::commands::swift_registry::ensure_configured(
            options.client.session().map(|session| session.as_ref()),
            options.client.base_url(),
            resolve_dir,
            options.json_output,
        )
        .await?;
        run_swift_resolve_blocking(resolve_dir, options.force).await?;
    }
    if !containers.is_empty() {
        let owned_containers = containers.to_vec();
        tokio::task::spawn_blocking(move || {
            crate::xcode_project::native::resolve(&owned_containers)
        })
        .await
        .map_err(|error| LpmError::Registry(format!("Xcode resolve task failed: {error}")))??;
    }
    let resolved = {
        let dir = resolve_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            crate::swift_manifest::validate_swift_dependency_graph(&dir)
        })
        .await
        .map_err(|error| {
            LpmError::Registry(format!("Swift dependency graph validation failed: {error}"))
        })??
    };
    let coordinates = resolved
        .nodes
        .iter()
        .filter(|node| lpm_common::package_name::is_lpm_package(&node.name))
        .map(|node| lpm_registry::ManagedInstallRoot::new(&node.name, &node.version))
        .collect::<Vec<_>>();
    let resolved_warnings = options.client.check_install_access(&coordinates).await?;
    if !options.json_output {
        for warning in resolved_warnings {
            output::warn(&warning);
        }
    }

    if !coordinates.is_empty() {
        options
            .client
            .report_managed_pool_install(&resolved, lpm_registry::ManagedInstallAccounting)
            .await?;
    }

    let package_reports = packages
        .iter()
        .zip(edits)
        .map(|(package, edit)| {
            let audit_summary = options.audit_after_install.then(|| {
                crate::commands::audit::summarize_registry_install(
                    &package.request.name.scoped(),
                    package.request.version,
                    package.request.ver_meta,
                )
            });
            let mut report = serde_json::json!({
                "package": package.request.name.scoped(),
                "version": package.request.version,
                "mode": "registry",
                "se0292_id": package.se0292_id,
                "product_name": package.product.name,
                "modules": package.product.targets,
                "target": target_name,
                "already_existed": edit.already_exists,
            });
            if let Some(summary) = audit_summary {
                report["audit_summary"] =
                    serde_json::to_value(summary).unwrap_or(serde_json::Value::Null);
            }
            report
        })
        .collect::<Vec<_>>();

    if !options.json_output {
        for (package, edit) in packages.iter().zip(edits) {
            if edit.already_exists {
                output::info_line(crate::install_ui::terminal_line!(
                    "{} is already installed",
                    install_ui::dim(&package.se0292_id)
                ));
                continue;
            }
            output::success_line(crate::install_ui::terminal_line!(
                "Installed {}@{} via SE-0292 registry",
                install_ui::bold(&package.request.name.scoped()),
                package.request.version,
            ));
            output::success_line(crate::install_ui::terminal_line!(
                "Added {} to target {}",
                install_ui::bold(&package.product.name),
                install_ui::bold(target_name),
            ));
            for module in &package.product.targets {
                println!("  import {}", install_ui::bold(module));
            }
            if package.request.ver_meta.has_security_issues() {
                crate::commands::add::print_install_security_warnings(
                    &package.request.name.scoped(),
                    package.request.version,
                    package.request.ver_meta,
                );
            }
            if options.audit_after_install {
                let summary = crate::commands::audit::summarize_registry_install(
                    &package.request.name.scoped(),
                    package.request.version,
                    package.request.ver_meta,
                );
                crate::commands::audit::print_install_summary(&summary, false);
            }
        }
    }

    let mut report = if package_reports.len() == 1 {
        package_reports[0].clone()
    } else {
        serde_json::json!({
            "success": true,
            "mode": "registry",
        })
    };
    report["packages"] = serde_json::Value::Array(package_reports);
    report["registry_setup"] = registry_setup.to_json();
    if let Some(link) = xcode_link {
        report["project_type"] = serde_json::json!("xcode");
        report["wrapper_package"] = serde_json::json!("Packages/LPMDependencies");
        report["xcode_target"] = serde_json::json!(link.target_name);
    }
    Ok(report)
}

// the legacy `parse_package_spec` was deleted. Its replacement
// is `crate::save_spec::parse_user_save_intent`, which returns a strongly
// typed `UserSaveIntent` instead of `(String, String)`. The Swift routing
// site in `run_add_packages` calls `intent_to_range_string` directly to get
// a range string for metadata fetching.
//
// See `crate::save_spec` for the parser tests; the old in-file
// `parse_spec_*` tests were superseded by `save_spec::tests::parse_*`
// which cover the same matrix without the legacy `*`-default behavior.

/// Render a [`UserSaveIntent`] back to a string range for the legacy
/// metadata-fetch path. Used at the Swift ecosystem routing site only;
/// the manifest-write path uses [`SaveSpecDecision`] directly.
pub(super) fn intent_to_range_string(intent: &crate::save_spec::UserSaveIntent) -> String {
    use crate::save_spec::UserSaveIntent;
    match intent {
        UserSaveIntent::Bare | UserSaveIntent::Wildcard => "*".to_string(),
        UserSaveIntent::Exact(s)
        | UserSaveIntent::Range(s)
        | UserSaveIntent::DistTag(s)
        | UserSaveIntent::Workspace(s) => s.clone(),
    }
}

pub(super) fn swift_requirement_from_intent(
    intent: &crate::save_spec::UserSaveIntent,
    resolved_version: &str,
    save_flags: crate::save_spec::SaveFlags,
) -> Result<crate::swift_manifest::SwiftRequirement, LpmError> {
    use crate::save_spec::{SavePrefix, UserSaveIntent};
    use crate::swift_manifest::SwiftRequirement;

    let parsed = lpm_semver::Version::parse(resolved_version)?;
    let exact = matches!(intent, UserSaveIntent::Exact(_))
        || (!matches!(intent, UserSaveIntent::Range(_) | UserSaveIntent::Wildcard)
            && (save_flags.exact
                || save_flags.save_prefix == Some(SavePrefix::Empty)
                || parsed.is_prerelease()));
    if exact {
        return Ok(SwiftRequirement::Exact(resolved_version.to_string()));
    }

    let tilde = matches!(intent, UserSaveIntent::Range(range) if range.starts_with('~'))
        || (!matches!(intent, UserSaveIntent::Range(_) | UserSaveIntent::Wildcard)
            && (save_flags.tilde || save_flags.save_prefix == Some(SavePrefix::Tilde)));
    if tilde {
        return Ok(SwiftRequirement::UpToNextMinor {
            lower: resolved_version.to_string(),
            upper: format!("{}.{}.0", parsed.major(), parsed.minor().saturating_add(1)),
        });
    }

    if matches!(intent, UserSaveIntent::Range(range) if !range.starts_with('^'))
        || matches!(intent, UserSaveIntent::Wildcard)
    {
        return Ok(SwiftRequirement::Exact(resolved_version.to_string()));
    }

    Ok(SwiftRequirement::UpToNextMajor(
        resolved_version.to_string(),
    ))
}

/// Resolve the user-specified version range against a package's available versions.
///
/// When the user specifies a version (e.g., `@1.0.0` or `@^2.0.0`), find the best
/// matching version from metadata. When no version is specified (`*`), fall back to
/// `latest_ver`.
///
/// Returns the resolved version string.
pub(super) fn resolve_version_from_spec<'a>(
    range_spec: &str,
    metadata: &'a lpm_registry::PackageMetadata,
    latest_ver: &'a str,
) -> Result<&'a str, LpmError> {
    // If no version specified (wildcard), use latest
    if range_spec == "*" {
        return Ok(latest_ver);
    }

    if let Some(tagged_version) = metadata.dist_tags.get(range_spec) {
        return Ok(tagged_version.as_str());
    }

    let range = lpm_semver::VersionReq::parse(range_spec).map_err(|_| {
        LpmError::InvalidVersionRange(format!("invalid version range: {range_spec}"))
    })?;

    // Parse all available versions and find the best match
    let mut parsed_versions: Vec<(lpm_semver::Version, &str)> = metadata
        .versions
        .keys()
        .filter_map(|v_str| {
            lpm_semver::Version::parse(v_str)
                .ok()
                .map(|v| (v, v_str.as_str()))
        })
        .collect();

    // Sort so max_satisfying-style logic works
    parsed_versions.sort_by(|a, b| a.0.cmp(&b.0));

    // Find the highest version satisfying the range
    let best = parsed_versions.iter().rev().find(|(v, _)| range.matches(v));

    match best {
        Some((_, ver_str)) => Ok(ver_str),
        None => Err(LpmError::NotFound(format!(
            "no version matching {range_spec} found (available: {})",
            metadata
                .versions
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::save_spec::{SaveFlags, SavePrefix, UserSaveIntent};
    use crate::swift_manifest::SwiftRequirement;

    #[test]
    fn explicit_swift_version_uses_an_exact_requirement() {
        let requirement = swift_requirement_from_intent(
            &UserSaveIntent::Exact("1.2.3".into()),
            "1.2.3",
            SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(requirement, SwiftRequirement::Exact("1.2.3".into()));
    }

    #[test]
    fn swift_tilde_flag_uses_a_next_minor_requirement() {
        let requirement = swift_requirement_from_intent(
            &UserSaveIntent::Bare,
            "1.2.3",
            SaveFlags {
                save_prefix: Some(SavePrefix::Tilde),
                ..SaveFlags::default()
            },
        )
        .unwrap();

        assert_eq!(
            requirement,
            SwiftRequirement::UpToNextMinor {
                lower: "1.2.3".into(),
                upper: "1.3.0".into(),
            }
        );
    }

    #[test]
    fn swift_prerelease_dist_tag_is_pinned_exactly() {
        let requirement = swift_requirement_from_intent(
            &UserSaveIntent::DistTag("beta".into()),
            "2.0.0-beta.1",
            SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(requirement, SwiftRequirement::Exact("2.0.0-beta.1".into()));
    }
}
