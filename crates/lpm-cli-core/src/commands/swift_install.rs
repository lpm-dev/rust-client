use crate::commands::install::host::{
    RoutedSwiftPackage, SwiftBatchInstallOptions, SwiftSingleInstallOutcome,
    SwiftWorkspaceInstallOutcome,
};
use crate::commands::install::{InstallCompletion, PoolAttribution};
use crate::{install_ui, output};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
struct SwiftInstallOptions<'a> {
    yes: bool,
    force: bool,
    json_output: bool,
    audit_after_install: bool,
    client: &'a RegistryClient,
    before_cutoff_nanos: Option<i128>,
}

/// A finished Swift install: its JSON report, deferred human summary printer,
/// and Pool attribution completion state.
#[must_use = "commit the Swift manifest edits, then return the completion's result"]
struct SwiftInstalled {
    report: serde_json::Value,
    completion: InstallCompletion,
    on_commit_print: Option<Box<dyn FnOnce() + Send>>,
}

struct SwiftInstallRequest<'a> {
    name: &'a lpm_common::PackageName,
    version: &'a str,
    ver_meta: &'a lpm_registry::VersionMetadata,
    requirement: crate::swift_manifest::SwiftRequirement,
    requirement_warning: Option<String>,
}

/// Resolved Swift manifest requirement plus any disclosure warning (for example
/// when an unbounded or disjoint npm range had to be pinned).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedSwiftRequirement {
    pub(crate) requirement: crate::swift_manifest::SwiftRequirement,
    pub(crate) warning: Option<String>,
}

fn selected_swift_install_locations(
    member_manifests: &[PathBuf],
) -> Result<
    (
        Vec<crate::swift_manifest::project::SwiftProject>,
        Option<lpm_registry::SwiftToolsVersion>,
    ),
    LpmError,
> {
    let mut cached_tools: Option<lpm_registry::SwiftToolsVersion> = None;
    let mut locations = Vec::new();
    for package_json in member_manifests {
        let root = crate::commands::install_targets::install_root_for(package_json);
        let project = crate::swift_manifest::project::discover_swift_project_in_dir(root, || {
            if let Some(version) = cached_tools {
                return Ok(version);
            }
            let version = crate::swift_manifest::project::swift_tools_version(false)?;
            cached_tools = Some(version);
            Ok(version)
        })?;
        if let Some(project) = project {
            locations.push(project);
        }
    }
    Ok((locations, cached_tools))
}

fn collect_xcode_snapshot_and_rollback(
    cwd: &Path,
    xcodeproj: &Path,
    required_paths: &mut Vec<PathBuf>,
    optional_paths: &mut Vec<PathBuf>,
    rollback_created_trees: &mut Vec<(PathBuf, Vec<PathBuf>)>,
    rollback_created_dirs: &mut Vec<(PathBuf, Vec<PathBuf>)>,
) -> Result<(), LpmError> {
    required_paths.push(xcodeproj.join("project.pbxproj"));
    optional_paths.extend([
        crate::xcode_project::project_backup_path(xcodeproj),
        crate::xcode_project::legacy_project_backup_path(xcodeproj),
    ]);
    optional_paths.extend(
        crate::xcode_project::native::containers(cwd, xcodeproj)?
            .iter()
            .map(|container| container.lockfile()),
    );
    let project_root = xcodeproj.parent().unwrap_or(cwd);
    let wrapper_rel = PathBuf::from(crate::swift_manifest::LPM_DEPS_REL_PATH);
    let wrapper_root = project_root.join(&wrapper_rel);
    optional_paths.extend([
        wrapper_root.join("Package.swift"),
        wrapper_root.join("Package.resolved"),
        wrapper_root.join("Sources/LPMDependencies/Exports.swift"),
        wrapper_root.join(".swiftpm/configuration/registries.json"),
    ]);
    rollback_created_trees.push((
        project_root.to_path_buf(),
        vec![wrapper_rel.join(".build"), wrapper_rel.join(".swiftpm")],
    ));
    rollback_created_dirs.push((
        project_root.to_path_buf(),
        vec![
            wrapper_rel.join("Sources/LPMDependencies"),
            wrapper_rel.join("Sources"),
            wrapper_rel,
            PathBuf::from("Packages"),
        ],
    ));
    Ok(())
}

pub(crate) async fn install_swift_in_project(
    project_dir: &Path,
    swift_packages: &[RoutedSwiftPackage],
    options: SwiftBatchInstallOptions<'_>,
) -> Result<SwiftSingleInstallOutcome, LpmError> {
    let (project, mut cached_tools) = {
        let dir = project_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut cached = None;
            let project =
                crate::swift_manifest::project::discover_swift_project(&dir, &mut cached, || {
                    crate::swift_manifest::project::swift_tools_version(false)
                })?;
            Ok::<_, LpmError>((project, cached))
        })
        .await
        .map_err(|error| LpmError::Internal(format!("Swift project discovery failed: {error}")))??
    };
    let Some(project) = project else {
        return Err(LpmError::ProjectFile(
            "No Package.swift or .xcodeproj found. Initialize a Swift project first.".into(),
        ));
    };

    let mut required_paths = Vec::new();
    let mut optional_paths = Vec::new();
    let mut rollback_created_trees = Vec::new();
    let mut rollback_created_dirs = Vec::new();
    match &project {
        crate::swift_manifest::project::SwiftProject::Spm {
            active_manifest,
            resolved,
            ..
        } => {
            crate::swift_manifest::project::ensure_manifest_supports_registry(active_manifest)?;
            required_paths.push(active_manifest.clone());
            optional_paths.push(resolved.clone());
        }
        crate::swift_manifest::project::SwiftProject::Xcode {
            project: xcodeproj, ..
        } => {
            collect_xcode_snapshot_and_rollback(
                project_dir,
                xcodeproj,
                &mut required_paths,
                &mut optional_paths,
                &mut rollback_created_trees,
                &mut rollback_created_dirs,
            )?;
        }
    }
    let required_refs = required_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let optional_refs = optional_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let mut transaction = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
        &required_refs,
        &optional_refs,
        &[],
    )?;
    for (anchor, trees) in rollback_created_trees {
        transaction.remove_created_trees_on_rollback(&anchor, trees);
    }
    for (anchor, dirs) in rollback_created_dirs {
        transaction.remove_created_dirs_on_rollback(&anchor, dirs);
    }

    let requests = swift_packages
        .iter()
        .map(|package| {
            let resolved_req = swift_requirement_for_install(
                &package.intent,
                &package.version,
                options.save_flags,
                options.before_cutoff_nanos,
            )?;
            Ok(SwiftInstallRequest {
                name: &package.name,
                version: &package.version,
                ver_meta: &package.metadata,
                requirement: resolved_req.requirement,
                requirement_warning: resolved_req.warning,
            })
        })
        .collect::<Result<Vec<_>, LpmError>>()?;
    let installed = run_swift_install_batch_in_project(
        project_dir,
        &project,
        &requests,
        SwiftInstallOptions {
            yes: options.yes,
            force: options.force,
            json_output: options.json_output,
            audit_after_install: options.audit_after_install,
            client: options.client,
            before_cutoff_nanos: options.before_cutoff_nanos,
        },
        &mut cached_tools,
    )
    .await?;
    if let Some(printer) = installed.on_commit_print {
        transaction.on_commit(printer);
    }
    Ok(SwiftSingleInstallOutcome {
        transaction,
        report: installed.report,
        completion: installed.completion,
    })
}

pub(crate) async fn install_swift_in_workspace_targets(
    cwd: &Path,
    member_manifests: &[PathBuf],
    swift_packages: &[RoutedSwiftPackage],
    options: SwiftBatchInstallOptions<'_>,
) -> Result<SwiftWorkspaceInstallOutcome, LpmError> {
    let (swift_locations, mut cached_tools) = {
        let manifests = member_manifests.to_vec();
        tokio::task::spawn_blocking(move || selected_swift_install_locations(&manifests))
            .await
            .map_err(|error| {
                LpmError::Internal(format!("Swift workspace target discovery failed: {error}"))
            })??
    };
    if swift_locations.is_empty() {
        return Err(LpmError::ProjectFile(
            "the selected workspace targets do not contain a Package.swift or .xcodeproj for the requested Swift package"
                .into(),
        ));
    }

    for location in &swift_locations {
        match location {
            crate::swift_manifest::project::SwiftProject::Spm {
                root,
                active_manifest,
                ..
            } => {
                crate::swift_manifest::project::ensure_manifest_supports_registry(active_manifest)?;
                crate::commands::swift_registry::preflight_configuration(
                    options.client.base_url(),
                    root,
                )?;
            }
            crate::swift_manifest::project::SwiftProject::Xcode {
                project: xcodeproj_path,
                wrapper_root,
                ..
            } => {
                crate::commands::swift_registry::preflight_xcode_configuration(
                    options.client.base_url(),
                    wrapper_root,
                    &crate::xcode_project::native::containers(cwd, xcodeproj_path)?,
                )?;
            }
        }
    }

    let mut required_paths = Vec::new();
    let mut optional_paths = Vec::new();
    let mut rollback_created_trees = Vec::new();
    let mut rollback_created_dirs = Vec::new();
    for location in &swift_locations {
        match location {
            crate::swift_manifest::project::SwiftProject::Spm {
                active_manifest,
                resolved,
                ..
            } => {
                required_paths.push(active_manifest.clone());
                optional_paths.push(resolved.clone());
            }
            crate::swift_manifest::project::SwiftProject::Xcode {
                project: xcodeproj_path,
                ..
            } => {
                collect_xcode_snapshot_and_rollback(
                    cwd,
                    xcodeproj_path,
                    &mut required_paths,
                    &mut optional_paths,
                    &mut rollback_created_trees,
                    &mut rollback_created_dirs,
                )?;
            }
        }
    }
    required_paths.sort();
    required_paths.dedup();
    optional_paths.sort();
    optional_paths.dedup();
    let required = required_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let optional = optional_paths
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let mut transaction =
        crate::manifest_tx::ManifestTransaction::snapshot_install_state(&required, &optional, &[])?;
    for (anchor, trees) in rollback_created_trees {
        transaction.remove_created_trees_on_rollback(&anchor, trees);
    }
    for (anchor, dirs) in rollback_created_dirs {
        transaction.remove_created_dirs_on_rollback(&anchor, dirs);
    }

    let requests = swift_packages
        .iter()
        .map(|package| {
            let resolved_req = swift_requirement_for_install(
                &package.intent,
                &package.version,
                options.save_flags,
                options.before_cutoff_nanos,
            )?;
            Ok(SwiftInstallRequest {
                name: &package.name,
                version: &package.version,
                ver_meta: &package.metadata,
                requirement: resolved_req.requirement,
                requirement_warning: resolved_req.warning,
            })
        })
        .collect::<Result<Vec<_>, LpmError>>()?;
    let swift_options = SwiftInstallOptions {
        yes: options.yes,
        force: options.force,
        json_output: options.json_output,
        audit_after_install: options.audit_after_install,
        client: options.client,
        before_cutoff_nanos: options.before_cutoff_nanos,
    };
    let mut completion = InstallCompletion::confirmed();
    let mut swift_reports = Vec::with_capacity(swift_locations.len());
    for location in &swift_locations {
        let installed = run_swift_install_batch_in_project(
            cwd,
            location,
            &requests,
            swift_options,
            &mut cached_tools,
        )
        .await?;
        if let Some(printer) = installed.on_commit_print {
            transaction.on_commit(printer);
        }
        completion.merge(installed.completion);
        swift_reports.push(installed.report);
    }

    Ok(SwiftWorkspaceInstallOutcome {
        transaction,
        reports: swift_reports,
        completion,
    })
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
    all_products: &'a [lpm_registry::SwiftProduct],
    platforms: &'a [lpm_registry::SwiftPlatform],
}

async fn resolve_swift_tools_version(
    cached_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
    xcode: bool,
) -> Result<lpm_registry::SwiftToolsVersion, LpmError> {
    let existing = *cached_tools;
    let tools = tokio::task::spawn_blocking(move || {
        let tools = match existing {
            Some(version) => version,
            None => crate::swift_manifest::project::swift_tools_version(false)?,
        };
        if xcode && tools != crate::swift_manifest::project::swift_tools_version(true)? {
            return Err(LpmError::Swift("SwiftPM and Xcode use different tools versions. Select the same Swift toolchain before installing this package.".into()));
        }
        Ok(tools)
    })
    .await
    .map_err(|error| LpmError::Internal(format!("Swift tools version check failed: {error}")))??;
    *cached_tools = Some(tools);
    Ok(tools)
}

async fn prepare_swift_installs<'a>(
    requests: &'a [SwiftInstallRequest<'a>],
    xcode: bool,
    cached_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
) -> Result<Vec<PreparedSwiftInstall<'a>>, LpmError> {
    let needs_tools = requests.iter().any(|request| {
        request
            .ver_meta
            .swift_meta
            .as_ref()
            .is_some_and(|meta| meta.manifest_set.is_some())
    });
    let current = if needs_tools {
        Some(resolve_swift_tools_version(cached_tools, xcode).await?)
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
                    LpmError::Swift(format!(
                        "{}@{} does not publish a Swift library product",
                        request.name.scoped(),
                        request.version
                    ))
                })?;
            if product.targets.is_empty() {
                return Err(LpmError::Swift(format!(
                    "Swift library product '{}' for {}@{} does not declare an importable module",
                    product.name,
                    request.name.scoped(),
                    request.version
                )));
            }
            let (all_products, platforms) = selected.map_or((&[][..], &[][..]), |manifest| {
                (manifest.products, manifest.platforms)
            });
            Ok(PreparedSwiftInstall {
                request,
                se0292_id: crate::swift_manifest::lpm_to_se0292_id(request.name),
                product,
                all_products,
                platforms,
            })
        })
        .collect()
}

async fn run_swift_install_batch_in_project(
    cwd: &Path,
    project: &crate::swift_manifest::project::SwiftProject,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
    cached_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
) -> Result<SwiftInstalled, LpmError> {
    if requests.is_empty() {
        return Ok(SwiftInstalled {
            report: serde_json::json!({
                "schema_version": lpm_cli_ui::json_contract::INSTALL_JSON_SCHEMA_VERSION,
                "success": true,
                "count": 0,
                "packages": [],
            }),
            completion: InstallCompletion::confirmed(),
            on_commit_print: None,
        });
    }
    match project {
        crate::swift_manifest::project::SwiftProject::Spm {
            root,
            active_manifest,
            ..
        } => {
            run_swift_install_spm_batch(root, active_manifest, requests, options, cached_tools)
                .await
        }
        crate::swift_manifest::project::SwiftProject::Xcode {
            project: xcodeproj, ..
        } => run_swift_install_xcode_batch(cwd, xcodeproj, requests, options, cached_tools).await,
    }
}

async fn run_swift_install_spm_batch(
    project_dir: &Path,
    manifest_path: &Path,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
    cached_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
) -> Result<SwiftInstalled, LpmError> {
    let manifest_dir = manifest_path.parent().unwrap_or(project_dir);
    crate::swift_manifest::project::ensure_manifest_supports_registry(manifest_path)?;
    {
        let base_url = options.client.base_url().to_owned();
        let dir = manifest_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            crate::commands::swift_registry::preflight_configuration(&base_url, &dir)
        })
        .await
        .map_err(|error| LpmError::Internal(format!("Swift preflight task failed: {error}")))??;
    }
    let prepared = prepare_swift_installs(requests, false, cached_tools).await?;
    let consumers = crate::swift_manifest::index_registry_consumers(manifest_path)?;
    let needs_target_selection = prepared.iter().any(|package| {
        !consumers
            .existing_consumers
            .contains_key(&package.se0292_id)
            && !(consumers.consumer_index_incomplete
                && consumers.existing_packages.contains(&package.se0292_id))
    });
    let selected_target = if needs_target_selection {
        let targets = {
            let dir = manifest_dir.to_path_buf();
            tokio::task::spawn_blocking(move || crate::swift_manifest::get_spm_targets(&dir))
                .await
                .map_err(|error| {
                    LpmError::Internal(format!("Swift target discovery failed: {error}"))
                })?
        }?;
        Some(select_spm_target(
            &targets,
            options.yes,
            options.json_output,
        )?)
    } else {
        None
    };
    let dependencies = prepared
        .iter()
        .map(|package| crate::swift_manifest::RegistryDependency {
            se0292_id: &package.se0292_id,
            requirement: package.request.requirement.clone(),
            product_name: &package.product.name,
            module_names: &package.product.targets,
        })
        .collect::<Vec<_>>();
    let edits = crate::swift_manifest::reconcile_registry_dependencies_preserving_consumers(
        manifest_path,
        selected_target.as_deref(),
        &dependencies,
    )?;
    finish_swift_batch(manifest_dir, &prepared, &edits, None, cached_tools, options).await
}

fn select_spm_target(targets: &[String], yes: bool, json_output: bool) -> Result<String, LpmError> {
    use std::io::IsTerminal;

    match targets {
        [] => Err(LpmError::Swift(
            "No non-test targets found in Package.swift (binary and system targets cannot consume package products).".into(),
        )),
        [target] => Ok(target.clone()),
        [first, ..] if yes => Ok(first.clone()),
        [first, ..]
            if json_output || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() =>
        {
            Err(LpmError::ConfirmationRequired {
                command: "lpm install",
                change: format!(
                    "add the package to `{}`, the first of {} targets in Package.swift",
                    lpm_common::sanitize_terminal_inline(first),
                    targets.len(),
                ),
                help: "Package.swift has more than one target that can use the package. Run it in an interactive terminal to choose one, or pass `--yes` to use the first.",
                agent_command: None,
            })
        }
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
            selection.interact().map_err(crate::prompt::prompt_err)
        }
    }
}

async fn run_swift_install_xcode_batch(
    project_dir: &Path,
    xcodeproj_path: &Path,
    requests: &[SwiftInstallRequest<'_>],
    options: SwiftInstallOptions<'_>,
    cached_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
) -> Result<SwiftInstalled, LpmError> {
    let project_root = xcodeproj_path.parent().unwrap_or(project_dir);
    let (containers, wrapper) = run_xcode_preflight_and_wrapper_blocking(
        project_dir,
        xcodeproj_path,
        project_root,
        options.client.base_url(),
        |_| {},
    )
    .await?;
    let prepared = prepare_swift_installs(requests, true, cached_tools).await?;
    let wrapper_dir = wrapper.manifest_path.parent().unwrap_or(project_root);
    let coordinates = requests
        .iter()
        .map(|request| {
            lpm_registry::ManagedInstallRoot::new(request.name.scoped(), request.version)
        })
        .collect::<Vec<_>>();
    let anonymous = options
        .client
        .can_install_anonymously(&coordinates)
        .await
        .map_err(install_check_error)?;
    let xcode_scope_repaired = {
        let base_url = options.client.base_url().to_owned();
        run_cancelable_blocking("Xcode scope setup", move |cancel| {
            crate::commands::swift_registry::ensure_xcode_registry_scope_cancelable(
                &base_url,
                Some(cancel),
            )
        })
        .await?
    };
    let mut setup = crate::commands::swift_registry::ensure_configured_for_install(
        options.client.session().map(|session| session.as_ref()),
        options.client.base_url(),
        wrapper_dir,
        options.json_output,
        anonymous,
    )
    .await?;
    setup.include_scope_repair(xcode_scope_repaired);
    let mut platforms = {
        let project = xcodeproj_path.to_path_buf();
        run_cancelable_blocking("Xcode deployment target discovery", move |cancel| {
            crate::xcode_project::deployment_targets_cancelable(&project, Some(cancel))
        })
        .await?
    };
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
    let installed = finish_swift_batch(
        wrapper_dir,
        &prepared,
        &edits,
        Some(XcodeInstallContext {
            link: &link_result,
            containers: &containers,
            setup,
            anonymous,
        }),
        cached_tools,
        options,
    )
    .await?;
    Ok(installed)
}

struct FinishOnDrop(std::sync::Arc<crate::swift_manifest::ProcessCancellation>);

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        self.0.mark_finished();
    }
}

struct CancelOnDrop {
    cancel: std::sync::Arc<crate::swift_manifest::ProcessCancellation>,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            let finished = if matches!(
                tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
                Ok(tokio::runtime::RuntimeFlavor::MultiThread)
            ) {
                tokio::task::block_in_place(|| self.cancel.cancel_and_wait())
            } else {
                self.cancel.cancel_and_wait()
            };
            if !finished {
                use std::io::Write as _;
                let message = "Timed out waiting for cancelled Swift/Xcode background worker to exit; project may contain partial Swift scaffolding until it finishes";
                tracing::warn!("{message}");
                let _ = writeln!(std::io::stderr().lock(), "warning: {message}");
            }
        }
    }
}

async fn run_cancelable_blocking<T, F>(task_label: &str, work: F) -> Result<T, LpmError>
where
    T: Send + 'static,
    F: FnOnce(&crate::swift_manifest::ProcessCancellation) -> Result<T, LpmError> + Send + 'static,
{
    let cancel = crate::swift_manifest::ProcessCancellation::new();
    // Create `FinishOnDrop` before starting the thread and move it into the
    // closure, so a closure that never runs still signals completion. The
    // Swift and Xcode resolves it runs can take minutes, so they get a
    // thread of their own rather than a capped blocking-pool thread.
    let finish = FinishOnDrop(std::sync::Arc::clone(&cancel));
    let mut cancel_guard = CancelOnDrop {
        cancel: std::sync::Arc::clone(&cancel),
        armed: true,
    };
    let label = task_label.to_owned();
    let result = lpm_common::own_thread::run_on_own_thread(
        "lpm-swift",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || {
            let _finish = finish;
            if !cancel.try_start() {
                return Err(LpmError::Internal(format!("{label} was cancelled")));
            }
            work(&cancel)
        },
    )
    .await
    .map_err(|error| LpmError::Internal(format!("{task_label} task: {error}")))?;
    cancel_guard.armed = false;
    result
}

async fn run_xcode_preflight_and_wrapper_blocking(
    project_dir: &Path,
    xcodeproj_path: &Path,
    project_root: &Path,
    base_url: &str,
    before_scaffold: impl FnOnce(&crate::swift_manifest::ProcessCancellation) + Send + 'static,
) -> Result<
    (
        Vec<crate::xcode_project::native::Container>,
        crate::swift_manifest::WrapperPackageResult,
    ),
    LpmError,
> {
    let project_dir = project_dir.to_path_buf();
    let xcodeproj_path = xcodeproj_path.to_path_buf();
    let project_root = project_root.to_path_buf();
    let base_url = base_url.to_owned();
    run_cancelable_blocking("Xcode preflight", move |cancel| {
        let containers = crate::xcode_project::native::containers(&project_dir, &xcodeproj_path)?;
        if cancel.is_cancelled() {
            return Err(LpmError::Internal("Xcode preflight was cancelled".into()));
        }
        crate::commands::swift_registry::preflight_xcode_configuration(
            &base_url,
            &project_root.join(crate::swift_manifest::LPM_DEPS_REL_PATH),
            &containers,
        )?;
        if cancel.is_cancelled() {
            return Err(LpmError::Internal("Xcode preflight was cancelled".into()));
        }
        let wrapper = crate::swift_manifest::ensure_wrapper_package_with_hook(
            &project_root,
            Some(cancel),
            || before_scaffold(cancel),
        )?;
        Ok((containers, wrapper))
    })
    .await
}

async fn run_swift_resolve_blocking(resolve_dir: &Path, force: bool) -> Result<(), LpmError> {
    let dir = resolve_dir.to_path_buf();
    run_cancelable_blocking("Swift resolve", move |cancel| {
        crate::swift_manifest::run_swift_resolve_with_force_cancelable(&dir, force, Some(cancel))
    })
    .await
}

async fn run_xcode_resolve_blocking(
    containers: &[crate::xcode_project::native::Container],
) -> Result<(), LpmError> {
    let owned_containers = containers.to_vec();
    run_cancelable_blocking("Xcode resolve", move |cancel| {
        crate::xcode_project::native::resolve_cancelable(&owned_containers, Some(cancel))
    })
    .await
}

async fn invalidate_cached_auth_blocking(registry_url: &str) {
    let url = registry_url.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = crate::commands::swift_registry::invalidate_cached_auth(&url);
    })
    .await;
}

/// The error a failed anonymous install check ends the install with, after
/// warning the note naming the check when the error couldn't carry it.
fn install_check_error(failure: lpm_registry::InstallCheckError) -> LpmError {
    if let Some(note) = failure.unreported_note {
        output::warn(&note);
    }
    failure.error
}

async fn finish_swift_batch(
    resolve_dir: &Path,
    packages: &[PreparedSwiftInstall<'_>],
    edits: &[crate::swift_manifest::ManifestEdit],
    xcode: Option<XcodeInstallContext<'_>>,
    resolved_tools: &mut Option<lpm_registry::SwiftToolsVersion>,
    options: SwiftInstallOptions<'_>,
) -> Result<SwiftInstalled, LpmError> {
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
        None => options
            .client
            .can_install_anonymously(&coordinates)
            .await
            .map_err(install_check_error)?,
    };
    // Printed as they come, or listed in the JSON report under `--json`.
    let mut report_warnings = Vec::new();
    for package in packages {
        if let Some(warning) = &package.request.requirement_warning {
            if options.json_output {
                report_warnings.push(warning.clone());
            } else {
                output::warn(warning);
            }
        }
    }
    let access_warnings = options.client.check_install_access(&coordinates).await?;
    if options.json_output {
        report_warnings.extend(access_warnings);
    } else {
        for warning in access_warnings {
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
    let mut auth_was_refreshed = false;
    if let Err(error) = run_swift_resolve_blocking(resolve_dir, options.force).await {
        let has_credential = options
            .client
            .session()
            .map(|session| session.current_source())
            .transpose()?
            .flatten()
            .is_some();
        let can_retry_auth =
            (anonymous && has_credential) || registry_setup.auth_skipped_from_cache();
        let should_retry_auth =
            can_retry_auth && crate::swift_manifest::looks_like_auth_failure(&error, true);
        if !should_retry_auth {
            return Err(error);
        }
        if registry_setup.auth_skipped_from_cache() {
            invalidate_cached_auth_blocking(options.client.base_url()).await;
        }
        crate::commands::swift_registry::ensure_configured(
            options.client.session().map(|session| session.as_ref()),
            options.client.base_url(),
            resolve_dir,
            options.json_output,
        )
        .await?;
        auth_was_refreshed = true;
        run_swift_resolve_blocking(resolve_dir, options.force).await?;
    }
    if !containers.is_empty()
        && let Err(error) = run_xcode_resolve_blocking(containers).await
    {
        let has_credential = options
            .client
            .session()
            .map(|session| session.current_source())
            .transpose()?
            .flatten()
            .is_some();
        let can_retry_auth =
            (anonymous && has_credential) || registry_setup.auth_skipped_from_cache();
        let should_retry_auth = !auth_was_refreshed
            && can_retry_auth
            && crate::swift_manifest::looks_like_auth_failure(&error, true);
        if !should_retry_auth {
            return Err(error);
        }
        if registry_setup.auth_skipped_from_cache() {
            invalidate_cached_auth_blocking(options.client.base_url()).await;
        }
        crate::commands::swift_registry::ensure_configured(
            options.client.session().map(|session| session.as_ref()),
            options.client.base_url(),
            resolve_dir,
            options.json_output,
        )
        .await?;
        run_xcode_resolve_blocking(containers).await?;
    }
    let resolved = {
        let dir = resolve_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            crate::swift_manifest::validate_swift_dependency_graph(&dir)
        })
        .await
        .map_err(|error| {
            LpmError::Internal(format!("Swift dependency graph validation failed: {error}"))
        })??
    };
    let resolved_versions = verify_requested_direct_registry_dependencies(&resolved, packages)?;
    let mut resolved_ver_metas: Vec<Option<lpm_registry::VersionMetadata>> =
        Vec::with_capacity(packages.len());
    for (package, resolved_version) in packages.iter().zip(&resolved_versions) {
        let ver_meta = if resolved_version == package.request.version {
            Some(package.request.ver_meta.clone())
        } else {
            let loaded = options
                .client
                .get_package_metadata(package.request.name)
                .await
                .ok()
                .and_then(|meta| meta.versions.get(resolved_version).cloned());
            if loaded.is_none() {
                let note = format!(
                    "Could not load registry metadata for resolved {}@{}; omitting registry audit summary and security warnings for that version.",
                    package.request.name.scoped(),
                    resolved_version
                );
                if options.json_output {
                    report_warnings.push(note);
                } else {
                    output::warn(&note);
                }
            }
            loaded
        };
        resolved_ver_metas.push(ver_meta);
    }
    let coordinates = resolved
        .nodes
        .iter()
        .filter(|node| lpm_common::package_name::is_lpm_package(&node.name))
        .map(|node| lpm_registry::ManagedInstallRoot::new(&node.name, &node.version))
        .collect::<Vec<_>>();
    if let Some(before_cutoff_nanos) =
        crate::before_config::resolve_effective_before_cutoff_nanos(options.before_cutoff_nanos)?
    {
        let mut cutoff_coordinates = coordinates.clone();
        for container in containers {
            let lockfile = container.lockfile();
            if lockfile.exists() {
                cutoff_coordinates
                    .extend(extract_lpm_registry_pins_from_package_resolved(&lockfile)?);
            }
        }
        if !cutoff_coordinates.is_empty() {
            validate_swift_resolved_before_cutoff(
                options.client,
                &cutoff_coordinates,
                before_cutoff_nanos,
            )
            .await?;
        }
    }
    let resolved_warnings = options.client.check_install_access(&coordinates).await?;
    if options.json_output {
        report_warnings.extend(resolved_warnings);
    } else {
        for warning in resolved_warnings {
            output::warn(&warning);
        }
    }

    let completion = if coordinates.is_empty() {
        InstallCompletion::confirmed()
    } else {
        let attribution = PoolAttribution::from_report(
            options
                .client
                .report_managed_pool_install(&resolved, lpm_registry::ManagedInstallAccounting)
                .await,
            options.json_output,
        );
        report_warnings.extend(attribution.warning);
        attribution.completion
    };

    let needs_resolved_tools = resolved_tools.is_none()
        && packages
            .iter()
            .zip(&resolved_versions)
            .zip(&resolved_ver_metas)
            .any(|((package, resolved_version), ver_meta)| {
                resolved_version != package.request.version
                    && ver_meta
                        .as_ref()
                        .and_then(|meta| meta.swift_meta.as_ref())
                        .is_some_and(|swift_meta| swift_meta.manifest_set.is_some())
            });
    if needs_resolved_tools
        && let Err(error) = resolve_swift_tools_version(resolved_tools, xcode_link.is_some()).await
    {
        let note = format!(
            "Could not determine Swift tools version to inspect resolved manifest variants ({error}); omitting guessed module names."
        );
        if options.json_output {
            report_warnings.push(note);
        } else {
            output::warn(&note);
        }
    }

    let current_tools = *resolved_tools;
    let effective_items = packages
        .iter()
        .enumerate()
        .map(|(idx, package)| {
            let edit = &edits[idx];
            let effective_target = if let Some(link) = xcode_link {
                Some(link.target_name.clone())
            } else if !edit.target_name.is_empty() {
                Some(edit.target_name.clone())
            } else {
                None
            };
            let effective_product = if edit.product_name.is_empty() {
                package.product.name.clone()
            } else {
                edit.product_name.clone()
            };
            let resolved_matches_requested = resolved_versions[idx] == package.request.version;
            let resolved_modules = resolved_ver_metas[idx]
                .as_ref()
                .and_then(|meta| meta.swift_meta.as_ref())
                .and_then(|swift_meta| {
                    let products = swift_meta.select_manifest(current_tools).ok()?.products;
                    products
                        .iter()
                        .find(|prod| prod.name == effective_product && !prod.targets.is_empty())
                        .map(|prod| prod.targets.clone())
                });
            let effective_modules = if let Some(modules) = resolved_modules {
                modules
            } else if resolved_matches_requested {
                package
                    .all_products
                    .iter()
                    .find(|prod| prod.name == effective_product && !prod.targets.is_empty())
                    .map_or_else(
                        || {
                            if effective_product == package.product.name {
                                package.product.targets.clone()
                            } else {
                                vec![effective_product.clone()]
                            }
                        },
                        |prod| prod.targets.clone(),
                    )
            } else {
                Vec::new()
            };
            (effective_target, effective_product, effective_modules)
        })
        .collect::<Vec<_>>();

    let package_reports = packages
        .iter()
        .enumerate()
        .map(|(idx, package)| {
            let edit = &edits[idx];
            let (eff_target, eff_product, eff_modules) = &effective_items[idx];
            let resolved_version = &resolved_versions[idx];
            let audit_summary = options
                .audit_after_install
                .then(|| {
                    resolved_ver_metas[idx].as_ref().map(|ver_meta| {
                        crate::commands::audit::summarize_registry_install(
                            &package.request.name.scoped(),
                            resolved_version,
                            ver_meta,
                        )
                    })
                })
                .flatten();
            let mut report = serde_json::json!({
                "package": package.request.name.scoped(),
                "version": resolved_version,
                "mode": "registry",
                "se0292_id": package.se0292_id,
                "product_name": eff_product,
                "modules": eff_modules,
                "target": eff_target,
                "already_existed": edit.already_exists,
            });
            if let Some(summary) = audit_summary {
                report["audit_summary"] =
                    serde_json::to_value(summary).unwrap_or(serde_json::Value::Null);
            }
            report
        })
        .collect::<Vec<_>>();

    let on_commit_print: Option<Box<dyn FnOnce() + Send>> = if !options.json_output
        && completion.is_confirmed()
    {
        struct DeferredSwiftItem {
            scoped_name: String,
            version: String,
            se0292_id: String,
            edit: crate::swift_manifest::ManifestEdit,
            target_name: Option<String>,
            product_name: String,
            modules: Vec<String>,
            ver_meta: Option<lpm_registry::VersionMetadata>,
            audit_after_install: bool,
        }
        let deferred_items = packages
            .iter()
            .enumerate()
            .map(|(idx, package)| {
                let edit = &edits[idx];
                let (eff_target, eff_product, eff_modules) = &effective_items[idx];
                DeferredSwiftItem {
                    scoped_name: package.request.name.scoped(),
                    version: resolved_versions[idx].clone(),
                    se0292_id: package.se0292_id.clone(),
                    edit: edit.clone(),
                    target_name: eff_target.clone(),
                    product_name: eff_product.clone(),
                    modules: eff_modules.clone(),
                    ver_meta: resolved_ver_metas[idx].clone(),
                    audit_after_install: options.audit_after_install,
                }
            })
            .collect::<Vec<_>>();
        let xcode_reopen_hint = xcode_link.is_some_and(|link| link.package_ref_added);
        Some(Box::new(move || {
            for item in deferred_items {
                if item.edit.already_exists {
                    output::info_line(crate::install_ui::terminal_line!(
                        "{} is already installed",
                        install_ui::dim(&item.se0292_id)
                    ));
                    continue;
                }
                if item.edit.requirement_updated
                    && !item.edit.package_added
                    && !item.edit.product_added
                {
                    output::success_line(crate::install_ui::terminal_line!(
                        "Updated {}@{} via SE-0292 registry",
                        install_ui::bold(&item.scoped_name),
                        item.version,
                    ));
                } else {
                    output::success_line(crate::install_ui::terminal_line!(
                        "Installed {}@{} via SE-0292 registry",
                        install_ui::bold(&item.scoped_name),
                        item.version,
                    ));
                }
                if item.edit.product_added
                    && let Some(target_name) = &item.target_name
                {
                    output::success_line(crate::install_ui::terminal_line!(
                        "Added {} to target {}",
                        install_ui::bold(&item.product_name),
                        install_ui::bold(target_name),
                    ));
                    for module in &item.modules {
                        println!("  import {}", install_ui::bold(module));
                    }
                }
                if let Some(ver_meta) = &item.ver_meta {
                    if ver_meta.has_security_issues() {
                        crate::commands::add::print_install_security_warnings(
                            &item.scoped_name,
                            &item.version,
                            ver_meta,
                        );
                    }
                    if item.audit_after_install {
                        let summary = crate::commands::audit::summarize_registry_install(
                            &item.scoped_name,
                            &item.version,
                            ver_meta,
                        );
                        crate::commands::audit::print_install_summary(&summary, false);
                    }
                }
            }
            if xcode_reopen_hint {
                output::warn("If Xcode is open, close and reopen the project to pick up changes.");
            }
        }))
    } else {
        None
    };

    let count = package_reports.len();
    let mut report = if count == 1 {
        package_reports[0].clone()
    } else {
        serde_json::json!({
            "mode": "registry",
        })
    };
    report["schema_version"] =
        serde_json::json!(lpm_cli_ui::json_contract::INSTALL_JSON_SCHEMA_VERSION);
    report["success"] = serde_json::json!(true);
    report["count"] = serde_json::json!(count);
    report["packages"] = serde_json::Value::Array(package_reports);
    report["registry_setup"] = registry_setup.to_json();
    report["warnings"] = serde_json::json!(report_warnings);
    if let Some(link) = xcode_link {
        report["project_type"] = serde_json::json!("xcode");
        report["wrapper_package"] = serde_json::json!("Packages/LPMDependencies");
        report["xcode_target"] = serde_json::json!(link.target_name);
    }
    Ok(SwiftInstalled {
        report,
        completion,
        on_commit_print,
    })
}

/// Verifies that every requested Swift package resolved as a direct SE-0292
/// registry dependency in SwiftPM's dependency graph and satisfies the
/// requirement written to the active manifest. Returns the actual resolved
/// version for each requested package in request order.
fn verify_requested_direct_registry_dependencies(
    resolved: &lpm_registry::ManagedInstallGraph,
    packages: &[PreparedSwiftInstall<'_>],
) -> Result<Vec<String>, LpmError> {
    let mut resolved_versions = Vec::with_capacity(packages.len());
    for package in packages {
        let expected_scoped = package.request.name.scoped();
        let direct_node = resolved
            .roots
            .iter()
            .filter_map(|&idx| resolved.nodes.get(idx))
            .find(|node| node.name == expected_scoped);
        let Some(node) = direct_node else {
            return Err(LpmError::Swift(format!(
                "SwiftPM resolved the package graph without direct SE-0292 registry dependency `{}` (`{}`). Check that the active Swift manifest declares it as a registry dependency (not a Git URL or inactive manifest variant).",
                expected_scoped, package.se0292_id
            )));
        };
        let resolved_ver = lpm_semver::Version::parse(&node.version).map_err(|error| {
            LpmError::Swift(format!(
                "SwiftPM resolved `{expected_scoped}` to non-semver version `{}`: {error}",
                node.version
            ))
        })?;
        if !package.request.requirement.matches_version(&resolved_ver)? {
            return Err(LpmError::Swift(format!(
                "SwiftPM resolved `{expected_scoped}` to version `{}`, which does not satisfy the requested requirement `{}`.",
                node.version,
                package.request.requirement.render_requirement_expr()
            )));
        }
        resolved_versions.push(node.version.clone());
    }
    Ok(resolved_versions)
}

fn extract_lpm_registry_pins_from_package_resolved(
    lockfile_path: &Path,
) -> Result<Vec<lpm_registry::ManagedInstallRoot>, LpmError> {
    let raw = std::fs::read_to_string(lockfile_path).map_err(|error| {
        LpmError::Swift(format!(
            "failed to read Swift lockfile '{}' for --before validation: {error}",
            lockfile_path.display()
        ))
    })?;
    let doc: serde_json::Value = serde_json::from_str(&raw).map_err(|error| {
        LpmError::Swift(format!(
            "failed to parse Swift lockfile '{}' for --before validation: {error}",
            lockfile_path.display()
        ))
    })?;
    let pins = doc
        .get("pins")
        .and_then(serde_json::Value::as_array)
        .or_else(|| {
            doc.get("object")
                .and_then(|obj| obj.get("pins"))
                .and_then(serde_json::Value::as_array)
        })
        .ok_or_else(|| {
            LpmError::Swift(format!(
                "Swift lockfile '{}' is missing a pins array",
                lockfile_path.display()
            ))
        })?;
    let mut coordinates = Vec::new();
    for pin in pins {
        let kind = pin.get("kind").and_then(serde_json::Value::as_str);
        if let Some(kind) = kind
            && kind != "registry"
        {
            continue;
        }
        let identity = match pin
            .get("identity")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
        {
            Some(identity) => identity,
            None if kind == Some("registry") => {
                return Err(LpmError::Swift(format!(
                    "Swift lockfile '{}' has a registry pin without an identity",
                    lockfile_path.display()
                )));
            }
            None => continue,
        };
        let Some(identifier) = identity.strip_prefix("lpmdev.") else {
            continue;
        };
        let (owner, pkg_name) = identifier.split_once('_').ok_or_else(|| {
            LpmError::Swift(format!(
                "Invalid LPM Swift registry pin identity '{identity}' in '{}'",
                lockfile_path.display()
            ))
        })?;
        let scoped =
            lpm_common::PackageName::parse(&format!("@lpm.dev/{owner}.{pkg_name}"))?.scoped();
        let version = pin
            .get("state")
            .and_then(|state| state.get("version"))
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                LpmError::Swift(format!(
                    "Swift lockfile '{}' has an LPM registry pin '{scoped}' without a pinned version",
                    lockfile_path.display()
                ))
            })?;
        coordinates.push(lpm_registry::ManagedInstallRoot::new(scoped, version));
    }
    Ok(coordinates)
}

async fn validate_swift_resolved_before_cutoff(
    client: &RegistryClient,
    coordinates: &[lpm_registry::ManagedInstallRoot],
    before_cutoff_nanos: i128,
) -> Result<(), LpmError> {
    use futures::StreamExt as _;

    let mut versions_by_package: std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<String>,
    > = std::collections::BTreeMap::new();
    for coord in coordinates {
        versions_by_package
            .entry(coord.name.clone())
            .or_default()
            .insert(coord.version.clone());
    }
    let cutoff = lpm_resolver::format_before_cutoff_nanos_rfc3339(before_cutoff_nanos);
    let concurrency = versions_by_package.len().clamp(1, 8);
    let mut fetched = futures::stream::iter(versions_by_package)
        .map(|(name, versions)| async move {
            let package_name = lpm_common::PackageName::parse(&name)?;
            let mut metadata = client.get_package_metadata(&package_name).await?;
            if versions
                .iter()
                .any(|version| !metadata.time.contains_key(version))
            {
                metadata = client
                    .refetch_package_metadata_after_missing_version(&package_name)
                    .await?;
            }
            Ok::<_, LpmError>((name, versions, metadata))
        })
        .buffered(concurrency);
    while let Some(item) = fetched.next().await {
        let (name, versions, metadata) = item?;
        for version in versions {
            let published_nanos = metadata
                .time
                .get(&version)
                .and_then(|raw| lpm_resolver::parse_npm_time_nanos(raw));
            match published_nanos {
                Some(published) if published <= before_cutoff_nanos => {}
                Some(published) => {
                    return Err(LpmError::Resolution(Box::new(
                        lpm_common::ResolutionErrorContext {
                            package: name.clone(),
                            requested: version.clone(),
                            dependency: name.clone(),
                            required_by: None,
                            kind: lpm_common::ResolutionFailureKind::PolicyBlocked,
                            reason: format!(
                                "Swift resolved {name}@{version} published at {} after --before {cutoff}; pin transitive or existing Swift dependencies explicitly if needed",
                                lpm_resolver::format_before_cutoff_nanos_rfc3339(published),
                            ),
                            available_versions: None,
                            newest_version: None,
                            derivation: None,
                        },
                    )));
                }
                None => {
                    return Err(LpmError::Resolution(Box::new(
                        lpm_common::ResolutionErrorContext {
                            package: name.clone(),
                            requested: version.clone(),
                            dependency: name.clone(),
                            required_by: None,
                            kind: lpm_common::ResolutionFailureKind::PolicyBlocked,
                            reason: format!(
                                "Swift resolved {name}@{version} missing publish time for --before {cutoff}; pin transitive or existing Swift dependencies explicitly if needed"
                            ),
                            available_versions: None,
                            newest_version: None,
                            derivation: None,
                        },
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Computes the [`crate::swift_manifest::SwiftRequirement`] recorded in `Package.swift` / Xcode for a
/// resolved `@lpm.dev/*` Swift package, pinning exact versions when a
/// `--before` cutoff or exact save flag applies.
pub(crate) fn swift_requirement_for_install(
    intent: &crate::save_spec::UserSaveIntent,
    resolved_version: &str,
    save_flags: crate::save_spec::SaveFlags,
    before_cutoff_nanos: Option<i128>,
) -> Result<ResolvedSwiftRequirement, LpmError> {
    if before_cutoff_nanos.is_some() {
        return Ok(ResolvedSwiftRequirement {
            requirement: crate::swift_manifest::SwiftRequirement::Exact(
                resolved_version.to_string(),
            ),
            warning: None,
        });
    }
    swift_requirement_from_intent(intent, resolved_version, save_flags)
}

#[derive(Clone, Debug)]
struct PartialVersion {
    major: u64,
    minor: Option<u64>,
    patch: Option<u64>,
    prerelease: Option<String>,
}

impl PartialVersion {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let trimmed = trimmed.strip_prefix('V').unwrap_or(trimmed);
        if trimmed.is_empty() {
            return None;
        }
        // Strip build metadata (`+...`) since semver ignores it in range bounds.
        let without_build = trimmed.split('+').next()?;
        let (core, prerelease) = match without_build.split_once('-') {
            Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_owned())),
            Some(_) => return None,
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }
        let parse_num = |s: &str| -> Option<Option<u64>> {
            if matches!(s, "*" | "x" | "X") {
                Some(None)
            } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                Some(Some(s.parse::<u64>().ok()?))
            } else {
                None
            }
        };
        let major = parse_num(parts[0])??;
        let minor = match parts.get(1) {
            Some(p) => parse_num(p)?,
            None => None,
        };
        let patch = match parts.get(2) {
            Some(p) => parse_num(p)?,
            None => None,
        };
        if minor.is_none() && patch.is_some() {
            return None;
        }
        if prerelease.is_some() && (minor.is_none() || patch.is_none()) {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    fn as_lower_version(&self) -> Result<lpm_semver::Version, LpmError> {
        let minor = self.minor.unwrap_or(0);
        let patch = self.patch.unwrap_or(0);
        let text = match &self.prerelease {
            Some(pre) => format!("{}.{}.{}-{pre}", self.major, minor, patch),
            None => format!("{}.{}.{}", self.major, minor, patch),
        };
        lpm_semver::Version::parse(&text)
    }

    fn next_major(&self) -> Result<lpm_semver::Version, LpmError> {
        let next = self.major.checked_add(1).ok_or_else(|| {
            LpmError::InvalidVersionRange(format!(
                "version range upper bound overflows major version `{}`",
                self.major
            ))
        })?;
        lpm_semver::Version::parse(&format!("{next}.0.0"))
    }

    fn next_minor(&self) -> Result<lpm_semver::Version, LpmError> {
        let minor = self.minor.unwrap_or(0);
        let next = minor.checked_add(1).ok_or_else(|| {
            LpmError::InvalidVersionRange(format!(
                "version range upper bound overflows minor version `{}.{}`",
                self.major, minor
            ))
        })?;
        lpm_semver::Version::parse(&format!("{}.{next}.0", self.major))
    }

    fn next_patch(&self) -> Result<lpm_semver::Version, LpmError> {
        let minor = self.minor.unwrap_or(0);
        let patch = self.patch.unwrap_or(0);
        let next = patch.checked_add(1).ok_or_else(|| {
            LpmError::InvalidVersionRange(format!(
                "version range upper bound overflows patch version `{}.{}.{}`",
                self.major, minor, patch
            ))
        })?;
        lpm_semver::Version::parse(&format!("{}.{minor}.{next}", self.major))
    }
}

#[derive(Clone, Debug)]
struct Bound {
    version: lpm_semver::Version,
    inclusive: bool,
}

fn tighten_lower(slot: &mut Option<Bound>, candidate: Bound) {
    match slot {
        None => *slot = Some(candidate),
        Some(existing) => {
            if candidate.version > existing.version
                || (candidate.version == existing.version
                    && existing.inclusive
                    && !candidate.inclusive)
            {
                *existing = candidate;
            }
        }
    }
}

fn tighten_upper(slot: &mut Option<Bound>, candidate: Bound) {
    match slot {
        None => *slot = Some(candidate),
        Some(existing) => {
            if candidate.version < existing.version
                || (candidate.version == existing.version
                    && existing.inclusive
                    && !candidate.inclusive)
            {
                *existing = candidate;
            }
        }
    }
}

fn parse_comparator_tokens(set: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut iter = set.split_whitespace().peekable();
    while let Some(part) = iter.next() {
        if matches!(part, "^" | "~" | ">=" | "<=" | ">" | "<" | "=")
            && let Some(next) = iter.next()
        {
            tokens.push(format!("{part}{next}"));
        } else {
            tokens.push(part.to_owned());
        }
    }
    tokens
}

type ParsedRangeBounds = (Option<Bound>, Option<Bound>);

fn parse_single_range_bounds(set: &str) -> Result<Option<ParsedRangeBounds>, LpmError> {
    let trimmed = set.trim();
    if trimmed.is_empty() || matches!(trimmed, "*" | "x" | "X") {
        return Ok(Some((None, None)));
    }
    if let Some((lhs, rhs)) = trimmed.split_once(" - ") {
        let Some(lhs_ver) = PartialVersion::parse(lhs) else {
            return Ok(None);
        };
        let Some(rhs_ver) = PartialVersion::parse(rhs) else {
            return Ok(None);
        };
        let lower = Bound {
            version: lhs_ver.as_lower_version()?,
            inclusive: true,
        };
        let upper = match (rhs_ver.minor, rhs_ver.patch) {
            (Some(_), Some(_)) => Bound {
                version: rhs_ver.as_lower_version()?,
                inclusive: true,
            },
            (Some(_), None) => Bound {
                version: rhs_ver.next_minor()?,
                inclusive: false,
            },
            (None, _) => Bound {
                version: rhs_ver.next_major()?,
                inclusive: false,
            },
        };
        return Ok(Some((Some(lower), Some(upper))));
    }

    let mut lower: Option<Bound> = None;
    let mut upper: Option<Bound> = None;
    for token in parse_comparator_tokens(trimmed) {
        if matches!(token.as_str(), "*" | "x" | "X") {
            continue;
        }
        if let Some(rest) = token.strip_prefix(">=") {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            tighten_lower(
                &mut lower,
                Bound {
                    version: pv.as_lower_version()?,
                    inclusive: true,
                },
            );
        } else if let Some(rest) = token.strip_prefix("<=") {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            let candidate = match (pv.minor, pv.patch) {
                (Some(_), Some(_)) => Bound {
                    version: pv.as_lower_version()?,
                    inclusive: true,
                },
                (Some(_), None) => Bound {
                    version: pv.next_minor()?,
                    inclusive: false,
                },
                (None, _) => Bound {
                    version: pv.next_major()?,
                    inclusive: false,
                },
            };
            tighten_upper(&mut upper, candidate);
        } else if let Some(rest) = token.strip_prefix('>') {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            let candidate = match (pv.minor, pv.patch) {
                (Some(_), Some(_)) => Bound {
                    version: pv.as_lower_version()?,
                    inclusive: false,
                },
                (Some(_), None) => Bound {
                    version: pv.next_minor()?,
                    inclusive: true,
                },
                (None, _) => Bound {
                    version: pv.next_major()?,
                    inclusive: true,
                },
            };
            tighten_lower(&mut lower, candidate);
        } else if let Some(rest) = token.strip_prefix('<') {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            tighten_upper(
                &mut upper,
                Bound {
                    version: pv.as_lower_version()?,
                    inclusive: false,
                },
            );
        } else if let Some(rest) = token.strip_prefix('^') {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            tighten_lower(
                &mut lower,
                Bound {
                    version: pv.as_lower_version()?,
                    inclusive: true,
                },
            );
            let upper_ver = if pv.major > 0 {
                pv.next_major()?
            } else if let Some(minor) = pv.minor {
                if minor > 0 || pv.patch.is_none() {
                    pv.next_minor()?
                } else {
                    pv.next_patch()?
                }
            } else {
                pv.next_major()?
            };
            tighten_upper(
                &mut upper,
                Bound {
                    version: upper_ver,
                    inclusive: false,
                },
            );
        } else if let Some(rest) = token.strip_prefix('~') {
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            tighten_lower(
                &mut lower,
                Bound {
                    version: pv.as_lower_version()?,
                    inclusive: true,
                },
            );
            let upper_ver = if pv.minor.is_some() {
                pv.next_minor()?
            } else {
                pv.next_major()?
            };
            tighten_upper(
                &mut upper,
                Bound {
                    version: upper_ver,
                    inclusive: false,
                },
            );
        } else {
            let rest = token.strip_prefix('=').unwrap_or(&token);
            let Some(pv) = PartialVersion::parse(rest) else {
                return Ok(None);
            };
            match (pv.minor, pv.patch) {
                (Some(_), Some(_)) => {
                    let v = pv.as_lower_version()?;
                    tighten_lower(
                        &mut lower,
                        Bound {
                            version: v.clone(),
                            inclusive: true,
                        },
                    );
                    tighten_upper(
                        &mut upper,
                        Bound {
                            version: v,
                            inclusive: true,
                        },
                    );
                }
                (Some(_), None) => {
                    tighten_lower(
                        &mut lower,
                        Bound {
                            version: pv.as_lower_version()?,
                            inclusive: true,
                        },
                    );
                    tighten_upper(
                        &mut upper,
                        Bound {
                            version: pv.next_minor()?,
                            inclusive: false,
                        },
                    );
                }
                (None, _) => {
                    tighten_lower(
                        &mut lower,
                        Bound {
                            version: pv.as_lower_version()?,
                            inclusive: true,
                        },
                    );
                    tighten_upper(
                        &mut upper,
                        Bound {
                            version: pv.next_major()?,
                            inclusive: false,
                        },
                    );
                }
            }
        }
    }
    Ok(Some((lower, upper)))
}

fn swift_requirement_from_intent(
    intent: &crate::save_spec::UserSaveIntent,
    resolved_version: &str,
    save_flags: crate::save_spec::SaveFlags,
) -> Result<ResolvedSwiftRequirement, LpmError> {
    use crate::save_spec::{SavePrefix, UserSaveIntent};
    use crate::swift_manifest::SwiftRequirement;

    let parsed = lpm_semver::Version::parse(resolved_version)?;

    match intent {
        UserSaveIntent::Exact(_) => Ok(ResolvedSwiftRequirement {
            requirement: SwiftRequirement::Exact(resolved_version.to_string()),
            warning: None,
        }),
        UserSaveIntent::Bare | UserSaveIntent::DistTag(_) => {
            if save_flags.exact
                || save_flags.save_prefix == Some(SavePrefix::Empty)
                || parsed.is_prerelease()
            {
                return Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                    warning: None,
                });
            }
            if save_flags.tilde || save_flags.save_prefix == Some(SavePrefix::Tilde) {
                let next_minor = parsed.minor().checked_add(1).ok_or_else(|| {
                    LpmError::InvalidVersionRange(format!(
                        "tilde range upper bound overflows minor version for `{resolved_version}`"
                    ))
                })?;
                return Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Range {
                        lower: resolved_version.to_string(),
                        upper: format!("{}.{next_minor}.0", parsed.major()),
                    },
                    warning: None,
                });
            }
            if parsed.major() == 0 {
                if parsed.minor() == 0 {
                    return Ok(ResolvedSwiftRequirement {
                        requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                        warning: None,
                    });
                }
                let next_minor = parsed.minor().checked_add(1).ok_or_else(|| {
                    LpmError::InvalidVersionRange(format!(
                        "caret range upper bound overflows minor version for `{resolved_version}`"
                    ))
                })?;
                return Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Range {
                        lower: resolved_version.to_string(),
                        upper: format!("0.{next_minor}.0"),
                    },
                    warning: None,
                });
            }
            Ok(ResolvedSwiftRequirement {
                requirement: SwiftRequirement::UpToNextMajor(resolved_version.to_string()),
                warning: None,
            })
        }
        UserSaveIntent::Wildcard => Ok(ResolvedSwiftRequirement {
            requirement: SwiftRequirement::Exact(resolved_version.to_string()),
            warning: Some(format!(
                "Swift Package.swift cannot represent unbounded wildcard range `*`; pinned to exact version {resolved_version}. Use a bounded range (for example `^1.0.0`) or edit Package.swift directly if you want automatic updates."
            )),
        }),
        UserSaveIntent::Range(raw) => {
            let trimmed = raw.trim();
            lpm_semver::VersionReq::parse(trimmed)?;
            let disjuncts: Vec<&str> = trimmed.split("||").map(str::trim).collect();
            if disjuncts.len() > 1 {
                return Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                    warning: Some(format!(
                        "Swift Package.swift cannot represent disjoint version range `{trimmed}`; pinned to exact version {resolved_version}. Use a single bounded range or edit Package.swift directly."
                    )),
                });
            }
            let Some((lower, upper)) = parse_single_range_bounds(disjuncts[0])? else {
                return Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                    warning: Some(format!(
                        "Swift Package.swift cannot faithfully represent version range `{trimmed}`; pinned to exact version {resolved_version}. Use a bounded range (for example `^1.0.0` or `>=1.0.0 <2.0.0`) or edit Package.swift directly."
                    )),
                });
            };
            match (lower, upper) {
                (Some(low), Some(high)) if low.inclusive => {
                    if (!high.inclusive && low.version >= high.version)
                        || (high.inclusive && low.version > high.version)
                    {
                        return Err(LpmError::InvalidVersionRange(format!(
                            "version range `{trimmed}` is empty (lower bound {} is not less than upper bound {})",
                            low.version, high.version
                        )));
                    }
                    if low.version == high.version && high.inclusive {
                        return Ok(ResolvedSwiftRequirement {
                            requirement: SwiftRequirement::Exact(low.version.to_string()),
                            warning: None,
                        });
                    }
                    if parsed.is_prerelease()
                        && !low.version.is_prerelease()
                        && !high.version.is_prerelease()
                    {
                        return Ok(ResolvedSwiftRequirement {
                            requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                            warning: Some(format!(
                                "Resolved prerelease {resolved_version} cannot be matched by a stable SwiftPM range for `{trimmed}`; pinned to exact version {resolved_version}."
                            )),
                        });
                    }
                    if !high.inclusive {
                        let is_pure_caret = trimmed.starts_with('^')
                            && !trimmed.contains(char::is_whitespace)
                            && low.version.major() >= 1
                            && !low.version.is_prerelease()
                            && low
                                .version
                                .major()
                                .checked_add(1)
                                .is_some_and(|next_major| {
                                    high.version.major() == next_major
                                        && high.version.minor() == 0
                                        && high.version.patch() == 0
                                        && !high.version.is_prerelease()
                                });
                        if is_pure_caret {
                            return Ok(ResolvedSwiftRequirement {
                                requirement: SwiftRequirement::UpToNextMajor(
                                    low.version.to_string(),
                                ),
                                warning: None,
                            });
                        }
                        let warning = low.version.is_prerelease().then(|| {
                            format!(
                                "SwiftPM range `\"{}\"..<\"{}\"` for `{trimmed}` also matches prereleases on newer versions below {}; pin an exact version if you only want prereleases of {}.",
                                low.version, high.version, high.version, low.version
                            )
                        });
                        return Ok(ResolvedSwiftRequirement {
                            requirement: SwiftRequirement::Range {
                                lower: low.version.to_string(),
                                upper: high.version.to_string(),
                            },
                            warning,
                        });
                    }
                    Ok(ResolvedSwiftRequirement {
                        requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                        warning: Some(format!(
                            "Swift Package.swift cannot faithfully represent closed-upper range `{trimmed}` without rewriting into a half-open range; pinned to exact version {resolved_version}. Use a half-open range (for example `>=1.0.0 <2.0.0`) or edit Package.swift directly."
                        )),
                    })
                }
                _ => Ok(ResolvedSwiftRequirement {
                    requirement: SwiftRequirement::Exact(resolved_version.to_string()),
                    warning: Some(format!(
                        "Swift Package.swift cannot faithfully represent unbounded or open-lower range `{trimmed}`; pinned to exact version {resolved_version}. Use a bounded range (for example `^1.0.0` or `>=1.0.0 <2.0.0`) or edit Package.swift directly."
                    )),
                }),
            }
        }
        UserSaveIntent::Workspace(_) | UserSaveIntent::Source(_) => Ok(ResolvedSwiftRequirement {
            requirement: SwiftRequirement::Exact(resolved_version.to_string()),
            warning: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::save_spec::{SaveFlags, SavePrefix, UserSaveIntent};
    use crate::swift_manifest::SwiftRequirement;

    #[test]
    fn a_package_swift_without_a_consuming_target_is_a_swift_error() {
        let error = select_spm_target(&[], true, false).unwrap_err();

        assert_eq!(error.error_code(), "swift", "{error}");
        assert!(error.to_string().contains("No non-test targets"), "{error}");
    }

    #[test]
    fn json_target_selection_asks_for_yes_instead_of_prompting() {
        let targets = ["FirstTarget".to_string(), "SecondTarget".to_string()];

        let error = select_spm_target(&targets, false, true).unwrap_err();

        assert_eq!(error.error_code(), "confirmation_required", "{error}");
        assert!(error.to_string().contains("FirstTarget"), "{error}");
        assert_eq!(
            select_spm_target(&targets, true, true).unwrap(),
            "FirstTarget"
        );
    }

    #[test]
    fn explicit_swift_version_uses_an_exact_requirement() {
        let resolved = swift_requirement_from_intent(
            &UserSaveIntent::Exact("1.2.3".into()),
            "1.2.3",
            SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(
            resolved.requirement,
            SwiftRequirement::Exact("1.2.3".into())
        );
        assert!(resolved.warning.is_none());
    }

    #[test]
    fn swift_tilde_flag_uses_a_next_minor_requirement() {
        let resolved = swift_requirement_from_intent(
            &UserSaveIntent::Bare,
            "1.2.3",
            SaveFlags {
                save_prefix: Some(SavePrefix::Tilde),
                ..SaveFlags::default()
            },
        )
        .unwrap();

        assert_eq!(
            resolved.requirement,
            SwiftRequirement::Range {
                lower: "1.2.3".into(),
                upper: "1.3.0".into(),
            }
        );
        assert!(resolved.warning.is_none());
    }

    #[test]
    fn swift_prerelease_dist_tag_is_pinned_exactly() {
        let resolved = swift_requirement_from_intent(
            &UserSaveIntent::DistTag("beta".into()),
            "2.0.0-beta.1",
            SaveFlags::default(),
        )
        .unwrap();

        assert_eq!(
            resolved.requirement,
            SwiftRequirement::Exact("2.0.0-beta.1".into())
        );
        assert!(resolved.warning.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_swift_resolve_terminates_child_before_returning() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let marker = dir.path().join("child-survived-cancel");
        let fake_swift = bin_dir.join("swift");
        std::fs::write(
            &fake_swift,
            format!(
                "#!/bin/sh\nsleep 0.4\ntouch '{}'\nexit 0\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_swift, std::fs::Permissions::from_mode(0o755)).unwrap();

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut combined = bin_dir.into_os_string();
        combined.push(":");
        combined.push(existing_path);
        let _env = crate::test_env::ScopedEnv::update([
            ("HOME", Some(dir.path().as_os_str().to_owned())),
            ("XDG_CONFIG_HOME", None),
            ("PATH", Some(combined)),
        ]);

        let resolve_fut = run_swift_resolve_blocking(dir.path(), false);
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(80), resolve_fut)
            .await
            .is_err();
        assert!(timed_out, "resolve should still be running when cancelled");

        tokio::time::sleep(std::time::Duration::from_millis(550)).await;
        assert!(
            !marker.exists(),
            "cancelling run_swift_resolve_blocking must terminate the spawned swift child before rollback"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn xcode_resolve_invalidates_cached_auth_and_retries_after_cached_swift_resolve() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let bin_dir = dir.path().join("bin");
        let project_dir = dir.path().join("app");
        let xcodeproj = project_dir.join("MyApp.xcodeproj");
        let wrapper_dir = project_dir.join("Packages/LPMDependencies");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&xcodeproj).unwrap();
        std::fs::create_dir_all(wrapper_dir.join(".swiftpm/configuration")).unwrap();

        let registry_url = "https://127.0.0.1:44443";
        let swift_registry_url = format!("{registry_url}/api/swift-registry");
        std::fs::write(
            wrapper_dir.join(".swiftpm/configuration/registries.json"),
            serde_json::json!({
                "version": 1,
                "registries": {
                    "lpmdev": {
                        "url": swift_registry_url,
                        "supportsAvailability": false
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let login_count_file = dir.path().join("swift-login-count");
        let xcode_calls_file = dir.path().join("xcode-calls");
        let fake_swift = bin_dir.join("swift");
        std::fs::write(
            &fake_swift,
            format!(
                r#"#!/bin/sh
if [ "$1" = "package-registry" ] && [ "$2" = "login" ]; then
  config_dir=""
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "--config-path" ]; then
      config_dir="$arg"
    fi
    prev="$arg"
  done
  printf 'login\n' >> '{}'
  mkdir -p "$config_dir"
  printf '{{"version":1,"registries":{{}},"authentication":{{"127.0.0.1:44443":{{"type":"token","loginAPIPath":"/api/swift-registry"}}}}}}' > "$config_dir/registries.json"
  exit 0
fi
if [ "$1" = "package" ]; then
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --config-path|--security-path|--scratch-path|--cache-path)
        shift 2
        ;;
      --disable-dependency-cache)
        shift
        ;;
      *)
        break
        ;;
    esac
  done
  if [ "$1" = "resolve" ]; then
    exit 0
  fi
  if [ "$1" = "show-dependencies" ]; then
    printf '{{"name":"LPMDependencies","dependencies":[]}}'
    exit 0
  fi
fi
exit 0
"#,
                login_count_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_swift, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Fake `xcodebuild` fails until `swift package-registry login` has been called a second time.
        let fake_xcodebuild = bin_dir.join("xcodebuild");
        std::fs::write(
            &fake_xcodebuild,
            format!(
                r#"#!/bin/sh
printf 'resolve\n' >> '{}'
logins=$(wc -l < '{}' 2>/dev/null || echo 0)
if [ "$logins" -lt 2 ]; then
  echo "401 unauthorized" >&2
  exit 1
fi
exit 0
"#,
                xcode_calls_file.display(),
                login_count_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_xcodebuild, std::fs::Permissions::from_mode(0o755)).unwrap();

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut combined = bin_dir.into_os_string();
        combined.push(":");
        combined.push(existing_path);
        let _env = crate::test_env::ScopedEnv::update([
            ("HOME", Some(home.as_os_str().to_owned())),
            ("LPM_HOME", Some(home.join(".lpm").into_os_string())),
            ("XDG_CONFIG_HOME", None),
            ("PATH", Some(combined)),
        ]);

        let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
            registry_url,
            Some("cached-token".to_string()),
        ));
        // First call populates the SwiftPM auth cache (login #1).
        let first_setup = crate::commands::swift_registry::ensure_configured_for_install(
            Some(session.as_ref()),
            registry_url,
            &wrapper_dir,
            true,
            false,
        )
        .await
        .unwrap();
        assert!(!first_setup.auth_skipped_from_cache());

        // Second call skips `swift package-registry login` via cache.
        let cached_setup = crate::commands::swift_registry::ensure_configured_for_install(
            Some(session.as_ref()),
            registry_url,
            &wrapper_dir,
            true,
            false,
        )
        .await
        .unwrap();
        assert!(cached_setup.auth_skipped_from_cache());

        let containers =
            crate::xcode_project::native::containers(&project_dir, &xcodeproj).unwrap();
        let client = RegistryClient::new()
            .with_base_url(registry_url)
            .with_session(session);
        let link = crate::xcode_project::XcodeLinkResult {
            package_ref_added: false,
            _already_linked: true,
            target_name: "MyApp".to_string(),
        };
        let options = SwiftInstallOptions {
            yes: true,
            force: false,
            json_output: true,
            audit_after_install: false,
            client: &client,
            before_cutoff_nanos: None,
        };

        let mut cached_tools = None;
        let installed = finish_swift_batch(
            &wrapper_dir,
            &[],
            &[],
            Some(XcodeInstallContext {
                link: &link,
                containers: &containers,
                setup: cached_setup,
                anonymous: false,
            }),
            &mut cached_tools,
            options,
        )
        .await
        .expect("xcode resolve should invalidate cached auth, re-login, and retry");
        installed
            .completion
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            .unwrap();

        let logins = std::fs::read_to_string(&login_count_file)
            .unwrap()
            .lines()
            .count();
        let xcode_calls = std::fs::read_to_string(&xcode_calls_file)
            .unwrap()
            .lines()
            .count();
        assert_eq!(logins, 2, "expected fresh swift login retry");
        assert_eq!(xcode_calls, 2, "expected xcodebuild retry after re-login");
    }

    #[test]
    fn a_cancelable_swift_task_runs_and_drops_while_the_blocking_pool_is_saturated() {
        use std::sync::{Arc, Barrier};
        use std::time::Duration;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let started = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let s2 = Arc::clone(&started);
        let r2 = Arc::clone(&release);
        let blocker = rt.spawn_blocking(move || {
            s2.wait();
            r2.wait();
        });
        started.wait();

        let (outcome_tx, outcome_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            let ran = rt.block_on(async move {
                let (running_tx, running_rx) = tokio::sync::oneshot::channel();
                let mut task = Box::pin(run_cancelable_blocking("test task", move |cancel| {
                    let _ = running_tx.send(());
                    let _cancelled = cancel.wait_cancelled_for(Duration::from_secs(30));
                    Ok(())
                }));
                let ran = tokio::select! {
                    running = tokio::time::timeout(Duration::from_secs(5), running_rx) => {
                        running.is_ok()
                    }
                    result = &mut task => panic!("the task ended before its worker ran: {result:?}"),
                };
                drop(task);
                ran
            });
            let _ = outcome_tx.send(ran);
            drop(blocker);
        });

        let outcome = outcome_rx.recv_timeout(Duration::from_secs(10));
        release.wait();
        let _ = dropper.join();
        assert_eq!(
            outcome,
            Ok(true),
            "a Swift task must run, and its future drop, without a blocking-pool thread"
        );
    }

    #[test]
    fn dropping_a_running_cancelable_task_waits_for_its_worker_to_finish() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let (cancelled_tx, cancelled_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let dropper = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                let mut task = Box::pin(run_cancelable_blocking("test task", move |cancel| {
                    let _ = started_tx.send(());
                    let deadline = Instant::now() + Duration::from_secs(30);
                    let mut cancelled = false;
                    while !cancelled && Instant::now() < deadline {
                        cancelled = cancel
                            .wait_cancelled_for(deadline.saturating_duration_since(Instant::now()));
                    }
                    let _ = cancelled_tx.send(cancelled);
                    let _ = release_rx.recv_timeout(Duration::from_secs(30));
                    Ok(())
                }));
                tokio::select! {
                    Ok(()) = started_rx => {}
                    result = &mut task => panic!("the task ended before its worker started: {result:?}"),
                }
                drop(task);
            });
            let _ = dropped_tx.send(());
        });

        assert_eq!(
            cancelled_rx.recv_timeout(Duration::from_secs(30)),
            Ok(true),
            "dropping the task must cancel its running worker"
        );
        // `CancelOnDrop` stops waiting after 3 s, so this check stays well inside that.
        assert!(
            dropped_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "dropping the task must wait while its worker is still running"
        );
        release_tx.send(()).unwrap();
        dropped_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("dropping the task must return once its worker finishes");
        dropper.join().unwrap();
    }

    #[tokio::test]
    async fn cancelling_xcode_preflight_before_scaffolding_prevents_post_rollback_wrapper_creation()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().join("app");
        let xcodeproj = project_dir.join("MyApp.xcodeproj");
        std::fs::create_dir_all(&xcodeproj).unwrap();

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let resumed_on_cancel = Arc::new(AtomicBool::new(false));
        let resumed_on_cancel_worker = Arc::clone(&resumed_on_cancel);
        let mut fut = Box::pin(run_xcode_preflight_and_wrapper_blocking(
            &project_dir,
            &xcodeproj,
            &project_dir,
            "https://lpm.dev",
            move |cancel| {
                let _ = arrived_tx.send(());
                let deadline = Instant::now() + Duration::from_secs(30);
                let mut cancelled = false;
                while !cancelled && Instant::now() < deadline {
                    cancelled = cancel
                        .wait_cancelled_for(deadline.saturating_duration_since(Instant::now()));
                }
                resumed_on_cancel_worker.store(cancelled, Ordering::SeqCst);
            },
        ));

        // Cancel only once the worker is parked before scaffolding: a cancel that
        // lands earlier ends the preflight before the hook and tests nothing.
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                Ok(()) = arrived_rx => {}
                result = &mut fut => match result {
                    Ok(_) => panic!("Xcode preflight finished without stopping at the scaffolding hook"),
                    Err(error) => panic!("Xcode preflight failed before scaffolding: {error}"),
                },
            }
        })
        .await
        .expect("the preflight worker reaches the scaffolding hook within 30 s");
        drop(fut);

        assert!(
            resumed_on_cancel.load(Ordering::SeqCst),
            "dropping the install future must cancel the worker parked before scaffolding"
        );
        assert!(
            !project_dir
                .join(crate::swift_manifest::LPM_DEPS_REL_PATH)
                .exists(),
            "cancelled Xcode preflight must finish before rollback and never scaffold Packages/LPMDependencies"
        );
    }

    #[tokio::test]
    async fn swift_resolved_before_cutoff_rejects_post_cutoff_and_undated_nodes() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));

        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "@lpm.dev/acme.swift-logger",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": { "name": "@lpm.dev/acme.swift-logger", "version": "1.0.0", "ecosystem": "swift" },
                    "2.0.0": { "name": "@lpm.dev/acme.swift-logger", "version": "2.0.0", "ecosystem": "swift" },
                    "3.0.0": { "name": "@lpm.dev/acme.swift-logger", "version": "3.0.0", "ecosystem": "swift" }
                },
                "time": {
                    "1.0.0": "2025-06-01T00:00:00.000Z",
                    "2.0.0": "2026-06-01T00:00:00.000Z"
                }
            })))
            .mount(&server)
            .await;

        let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
        let allowed = [lpm_registry::ManagedInstallRoot::new(
            "@lpm.dev/acme.swift-logger",
            "1.0.0",
        )];
        validate_swift_resolved_before_cutoff(&client, &allowed, cutoff)
            .await
            .expect("pre-cutoff Swift package node should pass");

        let post_cutoff = [lpm_registry::ManagedInstallRoot::new(
            "@lpm.dev/acme.swift-logger",
            "2.0.0",
        )];
        let err = validate_swift_resolved_before_cutoff(&client, &post_cutoff, cutoff)
            .await
            .expect_err("post-cutoff Swift package node must be rejected");
        assert!(
            matches!(
                &err,
                LpmError::Resolution(ctx)
                    if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
            ),
            "expected PolicyBlocked, got {err:?}"
        );

        let undated = [lpm_registry::ManagedInstallRoot::new(
            "@lpm.dev/acme.swift-logger",
            "3.0.0",
        )];
        let err = validate_swift_resolved_before_cutoff(&client, &undated, cutoff)
            .await
            .expect_err("undated Swift package node must fail closed");
        assert!(
            matches!(
                &err,
                LpmError::Resolution(ctx)
                    if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
            ),
            "expected PolicyBlocked for undated node, got {err:?}"
        );
    }

    #[tokio::test]
    async fn xcode_package_resolved_extracts_lpm_registry_pins_and_rejects_post_cutoff_transitive_pins()
     {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let dir = tempfile::tempdir().unwrap();
        let lockfile = dir.path().join("Package.resolved");
        std::fs::write(
            &lockfile,
            serde_json::json!({
                "version": 3,
                "pins": [
                    {
                        "identity": "lpmdev.acme_swift-logger",
                        "kind": "registry",
                        "location": "",
                        "state": { "version": "1.0.0" }
                    },
                    {
                        "identity": "lpmdev.acme_swift-transitive",
                        "kind": "registry",
                        "location": "",
                        "state": { "version": "2.0.0" }
                    },
                    {
                        "identity": "swift-algorithms",
                        "kind": "remoteSourceControl",
                        "location": "https://github.com/apple/swift-algorithms.git",
                        "state": { "version": "1.2.0" }
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();

        let pins = extract_lpm_registry_pins_from_package_resolved(&lockfile).unwrap();
        assert_eq!(
            pins,
            vec![
                lpm_registry::ManagedInstallRoot::new("@lpm.dev/acme.swift-logger", "1.0.0"),
                lpm_registry::ManagedInstallRoot::new("@lpm.dev/acme.swift-transitive", "2.0.0"),
            ]
        );

        let server = MockServer::start().await;
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));

        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "@lpm.dev/acme.swift-logger",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": "@lpm.dev/acme.swift-logger", "version": "1.0.0", "ecosystem": "swift" }
                },
                "time": { "1.0.0": "2025-06-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/registry/@lpm.dev/acme.swift-transitive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "@lpm.dev/acme.swift-transitive",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "2.0.0": { "name": "@lpm.dev/acme.swift-transitive", "version": "2.0.0", "ecosystem": "swift" }
                },
                "time": { "2.0.0": "2026-06-01T00:00:00.000Z" }
            })))
            .mount(&server)
            .await;

        let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
        let err = validate_swift_resolved_before_cutoff(&client, &pins, cutoff)
            .await
            .expect_err("post-cutoff Xcode container transitive pin must be rejected");
        assert!(
            matches!(
                &err,
                LpmError::Resolution(ctx)
                    if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
                        && ctx.package == "@lpm.dev/acme.swift-transitive"
            ),
            "expected PolicyBlocked for @lpm.dev/acme.swift-transitive, got {err:?}"
        );

        let malformed_lockfile = dir.path().join("Malformed.resolved");
        std::fs::write(
            &malformed_lockfile,
            serde_json::json!({
                "version": 3,
                "pins": [
                    { "kind": "registry", "state": { "version": "2.0.0" } }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let malformed_err = extract_lpm_registry_pins_from_package_resolved(&malformed_lockfile)
            .expect_err("registry pin missing identity must fail closed");
        assert!(
            matches!(malformed_err, LpmError::Swift(_)),
            "expected LpmError::Swift, got {malformed_err:?}"
        );
    }

    #[test]
    fn swift_requirement_for_install_pins_exact_when_before_cutoff_is_active() {
        let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
        let bare = swift_requirement_for_install(
            &UserSaveIntent::Bare,
            "1.2.0",
            SaveFlags::default(),
            Some(cutoff),
        )
        .unwrap();
        assert_eq!(
            bare.requirement,
            SwiftRequirement::Exact("1.2.0".to_string())
        );
        assert!(bare.warning.is_none());

        let caret = swift_requirement_for_install(
            &UserSaveIntent::Range("^1.0.0".to_string()),
            "1.2.0",
            SaveFlags::default(),
            Some(cutoff),
        )
        .unwrap();
        assert_eq!(
            caret.requirement,
            SwiftRequirement::Exact("1.2.0".to_string())
        );
        assert!(caret.warning.is_none());

        let normal_bare = swift_requirement_for_install(
            &UserSaveIntent::Bare,
            "1.2.0",
            SaveFlags::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            normal_bare.requirement,
            SwiftRequirement::UpToNextMajor("1.2.0".to_string())
        );
        assert!(normal_bare.warning.is_none());
    }

    #[test]
    fn swift_requirements_preserve_representable_ranges_and_disclose_unsupported_ones() {
        let major_bare = swift_requirement_from_intent(
            &UserSaveIntent::Range("1".into()),
            "1.2.0",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            major_bare.requirement,
            SwiftRequirement::Range {
                lower: "1.0.0".into(),
                upper: "2.0.0".into(),
            }
        );
        assert!(major_bare.warning.is_none());

        let major_x = swift_requirement_from_intent(
            &UserSaveIntent::Range("1.x".into()),
            "1.2.0",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(major_x.requirement, major_bare.requirement);
        assert!(major_x.warning.is_none());

        let minor_x = swift_requirement_from_intent(
            &UserSaveIntent::Range("1.2.x".into()),
            "1.2.3",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            minor_x.requirement,
            SwiftRequirement::Range {
                lower: "1.2.0".into(),
                upper: "1.3.0".into(),
            }
        );
        assert!(minor_x.warning.is_none());

        let bounded = swift_requirement_from_intent(
            &UserSaveIntent::Range(">=1.0.0 <2".into()),
            "1.2.0",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            bounded.requirement,
            SwiftRequirement::Range {
                lower: "1.0.0".into(),
                upper: "2.0.0".into(),
            }
        );
        assert!(bounded.warning.is_none());

        let zero_major_caret = swift_requirement_from_intent(
            &UserSaveIntent::Range("^0.2.3".into()),
            "0.2.5",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            zero_major_caret.requirement,
            SwiftRequirement::Range {
                lower: "0.2.3".into(),
                upper: "0.3.0".into(),
            }
        );
        assert!(zero_major_caret.warning.is_none());

        let zero_minor_caret = swift_requirement_from_intent(
            &UserSaveIntent::Range("^0.0.3".into()),
            "0.0.3",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            zero_minor_caret.requirement,
            SwiftRequirement::Range {
                lower: "0.0.3".into(),
                upper: "0.0.4".into(),
            }
        );
        assert!(zero_minor_caret.warning.is_none());

        let wildcard =
            swift_requirement_from_intent(&UserSaveIntent::Wildcard, "2.0.0", SaveFlags::default())
                .unwrap();
        assert_eq!(
            wildcard.requirement,
            SwiftRequirement::Exact("2.0.0".into())
        );
        assert!(
            wildcard
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("pinned to exact version 2.0.0")),
            "{wildcard:?}"
        );

        let disjoint = swift_requirement_from_intent(
            &UserSaveIntent::Range("^1.0.0 || ^2.0.0".into()),
            "2.0.0",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            disjoint.requirement,
            SwiftRequirement::Exact("2.0.0".into())
        );
        assert!(
            disjoint
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("disjoint")),
            "{disjoint:?}"
        );

        let overflow = swift_requirement_from_intent(
            &UserSaveIntent::Range("18446744073709551615.x".into()),
            "1.0.0",
            SaveFlags::default(),
        );
        assert!(
            overflow.is_err(),
            "overflowing upper bound must fail cleanly"
        );
    }

    #[test]
    fn swift_requirement_rejects_inverted_and_empty_ranges() {
        let inverted = swift_requirement_from_intent(
            &UserSaveIntent::Range(">=2.0.0 <1.0.0".into()),
            "1.5.0",
            SaveFlags::default(),
        )
        .expect_err("inverted exclusive range must fail");
        assert!(
            matches!(inverted, LpmError::InvalidVersionRange(_)),
            "expected InvalidVersionRange, got {inverted:?}"
        );

        let empty_equal = swift_requirement_from_intent(
            &UserSaveIntent::Range(">=2.0.0 <2.0.0".into()),
            "2.0.0",
            SaveFlags::default(),
        )
        .expect_err("empty exclusive range must fail");
        assert!(
            matches!(empty_equal, LpmError::InvalidVersionRange(_)),
            "expected InvalidVersionRange, got {empty_equal:?}"
        );
    }

    #[test]
    fn swift_requirement_discloses_prerelease_range_widening_for_prerelease_lower_bound() {
        let pre_caret = swift_requirement_from_intent(
            &UserSaveIntent::Range("^1.2.3-alpha.1".into()),
            "1.2.3-alpha.2",
            SaveFlags::default(),
        )
        .unwrap();
        assert_eq!(
            pre_caret.requirement,
            SwiftRequirement::Range {
                lower: "1.2.3-alpha.1".into(),
                upper: "2.0.0".into(),
            }
        );
        assert!(
            pre_caret
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("prereleases on newer versions")),
            "expected prerelease widening disclosure, got {pre_caret:?}"
        );
    }
}
