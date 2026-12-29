use crate::commands::{publish, publish_common};
use crate::install_ui;
use crate::output;
use crate::release_plan::{self, ReleasePlan};
use crate::workspace_select;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use lpm_semver::VersionBump;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(any(debug_assertions, feature = "acceptance-test-hooks"))]
const RELEASE_WORKSPACE_DISCOVERY_MARKER_ENV: &str =
    "LPM_INTERNAL_TEST_RELEASE_WORKSPACE_DISCOVERY_MARKER";

#[derive(Debug, Clone)]
pub(crate) struct ReleaseSelection {
    pub(crate) all: bool,
    pub(crate) affected: bool,
    pub(crate) base: String,
    pub(crate) filter: Vec<String>,
    pub(crate) filter_prod: Vec<String>,
    pub(crate) changed_files_ignore_pattern: Vec<String>,
    pub(crate) test_pattern: Vec<String>,
    pub(crate) fail_if_no_match: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ReleasePublishOptions {
    pub(crate) dry_run: bool,
    pub(crate) yes: bool,
    pub(crate) ignore_scripts: bool,
    pub(crate) otp: Option<String>,
    pub(crate) min_score: Option<u32>,
    pub(crate) allow_secrets: bool,
    pub(crate) allow_ts_exports: bool,
    pub(crate) npm: bool,
    pub(crate) lpm: bool,
    pub(crate) github: bool,
    pub(crate) gitlab: bool,
    pub(crate) publish_registry: Option<String>,
    pub(crate) provenance: bool,
    pub(crate) no_provenance: bool,
    pub(crate) provenance_file: Option<PathBuf>,
}

struct ReleasePublishMember {
    path: PathBuf,
    source_identity: publish_common::DirectoryIdentity,
    intent: publish::PublishIntent,
    publish_lifecycle: Option<Arc<publish::PublishLifecycle>>,
}

struct ReleasePublishWorkspace {
    member_paths_by_name: HashMap<String, PathBuf>,
    member_paths: Vec<PathBuf>,
    generation: lpm_workspace::PublishWorkspaceGeneration,
}

impl ReleasePublishWorkspace {
    fn from_snapshot_and_generation(
        snapshot: lpm_workspace::Workspace,
        generation: lpm_workspace::PublishWorkspaceGeneration,
    ) -> Self {
        let mut member_paths_by_name = HashMap::with_capacity(snapshot.members.len());
        let mut member_paths = Vec::with_capacity(snapshot.members.len());
        for member in &snapshot.members {
            member_paths.push(member.path.clone());
            if let Some(name) = member.package.name.as_ref() {
                member_paths_by_name.insert(name.clone(), member.path.clone());
            }
        }
        Self {
            member_paths_by_name,
            member_paths,
            generation,
        }
    }
}

struct SelectedReleaseWorkspaceRoot {
    path: PathBuf,
    directory: cap_std::fs::Dir,
    identity: same_file::Handle,
}

impl SelectedReleaseWorkspaceRoot {
    fn from_open_project(
        project_path: &Path,
        project_directory: &cap_std::fs::Dir,
    ) -> Result<Self, LpmError> {
        let workspace =
            lpm_workspace::find_workspace_root_from_open_project(project_path, project_directory)
                .map_err(|error| LpmError::Workspace(error.to_string()))?
                .ok_or_else(|| {
                    LpmError::Workspace(
                        "no workspace found. `lpm release` requires a monorepo.".into(),
                    )
                })?;
        let (path, directory) = workspace.into_parts();
        Self::from_open_directory(path, directory)
    }

    fn from_open_directory(path: PathBuf, directory: cap_std::fs::Dir) -> Result<Self, LpmError> {
        let identity = same_file::Handle::from_file(
            directory.try_clone().map_err(LpmError::Io)?.into_std_file(),
        )
        .map_err(LpmError::Io)?;
        Ok(Self {
            path,
            directory,
            identity,
        })
    }

    fn try_clone(&self) -> Result<Self, LpmError> {
        let directory = self.directory.try_clone().map_err(LpmError::Io)?;
        let identity = same_file::Handle::from_file(
            directory.try_clone().map_err(LpmError::Io)?.into_std_file(),
        )
        .map_err(LpmError::Io)?;
        Ok(Self {
            path: self.path.clone(),
            directory,
            identity,
        })
    }

    fn validate_named_path(&self) -> Result<(), LpmError> {
        let current = publish_common::open_tarball_source_root(&self.path)?;
        let current_identity =
            same_file::Handle::from_file(current.into_std_file()).map_err(LpmError::Io)?;
        if current_identity != self.identity {
            return Err(LpmError::Release(format!(
                "release workspace root changed while waiting for the transaction lock: {}; retry the command",
                self.path.display()
            )));
        }
        Ok(())
    }

    fn open_member(&self, path: &Path) -> Result<cap_std::fs::Dir, LpmError> {
        self.validate_named_path()?;
        let relative = path
            .strip_prefix(&self.path)
            .map_err(|_| LpmError::Release("release member is outside the workspace".into()))?;
        publish_common::open_cap_directory_path(&self.directory, relative)?.ok_or_else(|| {
            LpmError::Release(format!(
                "release member directory changed: {}",
                path.display()
            ))
        })
    }

    fn record_discovery_marker(&self) -> Result<(), LpmError> {
        #[cfg(any(debug_assertions, feature = "acceptance-test-hooks"))]
        if let Some(marker_path) = std::env::var_os(RELEASE_WORKSPACE_DISCOVERY_MARKER_ENV) {
            use std::io::Write as _;

            let mut marker = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(marker_path)
                .map_err(LpmError::Io)?;
            marker.write_all(b"discover\n").map_err(LpmError::Io)?;
        }
        Ok(())
    }

    fn discover(&self, start_dir: &Path) -> Result<lpm_workspace::Workspace, LpmError> {
        self.record_discovery_marker()?;
        lpm_workspace::discover_release_workspace_from_open_root(
            &self.path,
            &self.directory,
            start_dir,
        )
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace("no workspace found. `lpm release` requires a monorepo.".into())
        })
    }

    fn discover_with_generation(
        &self,
        start_dir: &Path,
    ) -> Result<
        (
            lpm_workspace::Workspace,
            lpm_workspace::PublishWorkspaceGeneration,
        ),
        LpmError,
    > {
        self.record_discovery_marker()?;
        lpm_workspace::discover_release_workspace_with_generation_from_open_root(
            &self.path,
            &self.directory,
            start_dir,
        )
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .ok_or_else(|| {
            LpmError::Workspace("no workspace found. `lpm release` requires a monorepo.".into())
        })
    }
}

pub(crate) fn plan(
    project_dir: &Path,
    selection: &ReleaseSelection,
    bump: Option<&VersionBump>,
    json_output: bool,
) -> Result<(), LpmError> {
    let (plan, changes) = build_plan_read_only(project_dir, selection, bump)?;
    emit_plan(
        &plan,
        &changes.updates_for(&plan.released_names()),
        true,
        json_output,
    )
}

pub(crate) fn apply(
    project_dir: &Path,
    selection: &ReleaseSelection,
    bump: Option<&VersionBump>,
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if dry_run {
        let (plan, changes) = build_plan_read_only(project_dir, selection, bump)?;
        return emit_plan(
            &plan,
            &changes.updates_for(&plan.released_names()),
            true,
            json_output,
        );
    }

    let (initial_root, lock_directory, scope) = open_release_transaction(project_dir)?;
    let transaction_operation = release_apply_transaction_operation(selection, bump)?;
    let plan = lpm_common::with_project_exclusive_lock(
        lock_directory,
        lpm_common::ProjectLockKind::Install,
        || {
            scope.validate()?;
            let allowed_manifests = lpm_workspace::workspace_manifest_paths_from_open_root(
                &initial_root.path,
                &initial_root.directory,
            )
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
            if matches!(
                scope.recover(&allowed_manifests, &transaction_operation)?,
                release_plan::ReleaseOperationRecoveryOutcome::Completed { .. }
            ) {
                return Ok(None);
            }
            let workspace = initial_root.discover(scope.project_path())?;
            let (plan, changes) =
                build_plan_for_workspace(&workspace, &initial_root.directory, selection, bump)?;
            scope.validate()?;
            let planned = plan.planned_manifests()?;
            let released = plan.released_names();
            scope.write_workspace(
                &planned,
                &changes.writes_for(&released),
                transaction_operation,
            )?;
            let consumed = changes.updates_for(&released);
            Ok(Some((plan, consumed)))
        },
    )?;
    match plan {
        Some((plan, consumed)) => emit_plan(&plan, &consumed, false, json_output),
        None if json_output => {
            println!(
                "{}",
                output::format_json_answer(&serde_json::json!({
                    "success": true,
                    "dry_run": false,
                    "recovered": true,
                }))?
            );
            Ok(())
        }
        None => {
            install_ui::done("Recovered completed release apply");
            Ok(())
        }
    }
}

fn release_apply_transaction_operation(
    selection: &ReleaseSelection,
    bump: Option<&VersionBump>,
) -> Result<release_plan::ReleaseTransactionOperation, LpmError> {
    let identity = serde_json::to_vec(&serde_json::json!({
        "all": selection.all,
        "affected": selection.affected,
        "base": selection.base,
        "filter": selection.filter,
        "filter_prod": selection.filter_prod,
        "changed_files_ignore_pattern": selection.changed_files_ignore_pattern,
        "test_pattern": selection.test_pattern,
        "fail_if_no_match": selection.fail_if_no_match,
        "bump": bump.map(VersionBump::as_str),
    }))?;
    Ok(release_plan::ReleaseTransactionOperation::new(
        release_plan::ReleaseTransactionOperationKind::ReleaseApply,
        &identity,
    ))
}

/// Refuses target flags that contradict each other, as plain `lpm publish`
/// refuses them while it parses its arguments. A release checks them once
/// a package needs publishing, after an interrupted `release apply` is
/// recovered, so a retry whose versions are all published still skips them.
fn check_release_publish_flags(options: &ReleasePublishOptions) -> Result<(), LpmError> {
    if options.lpm && options.provenance_file.is_some() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::ArgumentConflict,
            message: "--provenance-file can't be used with --lpm: a provenance file is only supported for npm-compatible publish targets".into(),
        });
    }
    publish::check_target_flag_conflicts(
        options.npm,
        options.lpm,
        options.github,
        options.gitlab,
        options.publish_registry.as_deref(),
        options.min_score,
        false,
    )
}

pub(crate) async fn publish(
    client: &RegistryClient,
    project_dir: &Path,
    selection: &ReleaseSelection,
    options: &ReleasePublishOptions,
    json_output: bool,
) -> Result<(), LpmError> {
    let project_source = publish::PublishSource::open(project_dir)?;
    let project_dir = project_source.project_dir().to_path_buf();
    let initial_root = SelectedReleaseWorkspaceRoot::from_open_project(
        &project_dir,
        &project_source.try_clone_directory()?,
    )?;
    let lock_directory = lpm_common::ProjectLockDirectory::open_or_create(
        &initial_root.directory,
        &initial_root.path,
    )?;
    let publication_lock_directory = lock_directory.try_clone()?;
    let transaction = async move {
        let members = plan_release_publish_under_workspace_lock(
            &project_dir,
            selection,
            options,
            json_output,
            initial_root.try_clone()?,
        )
        .await?;
        lpm_common::with_project_exclusive_lock_async(
            publication_lock_directory,
            lpm_common::ProjectLockKind::Publish,
            publish_intent_members(client, initial_root, members, options, json_output),
        )
        .await
    };
    if options.dry_run {
        lpm_common::with_project_shared_lock_async(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            transaction,
        )
        .await
    } else {
        lpm_common::with_project_exclusive_lock_async(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            transaction,
        )
        .await
    }
}

/// Refuses, before any member's lifecycle scripts run, a release that would
/// publish more LPM.dev packages than the job's fixed OIDC token covers:
/// one, since the registry takes each token once. It counts only on what
/// those scripts can't change, and never a member publishing would refuse
/// as private: the target flags, or, when no member runs a script before
/// packing, each member's `lpm.json` `publish.registries`, read as
/// publishing reads it. Otherwise, and for a member whose files can't be
/// read, the count after the scripts decides.
fn refuse_more_lpm_packages_than_a_fixed_token_covers(
    initial_root: &SelectedReleaseWorkspaceRoot,
    workspace: &lpm_workspace::Workspace,
    publish_order: &[usize],
    options: &ReleasePublishOptions,
) -> Result<(), LpmError> {
    if publish_order.len() < 2 {
        return Ok(());
    }
    let Some(variable) = crate::oidc::fixed_publish_token_variable() else {
        return Ok(());
    };
    let target_flags = options.npm
        || options.lpm
        || options.github
        || options.gitlab
        || options.publish_registry.is_some();
    if target_flags && !options.lpm {
        return Ok(());
    }
    let scripts_can_change_targets = !target_flags && !options.ignore_scripts;
    let mut lpm_packages = 0;
    for index in publish_order {
        let path = &workspace.members[*index].path;
        let read = initial_root.open_member(path).ok().and_then(|directory| {
            publish::manifest_before_scripts(path, &directory)
                .ok()
                .map(|manifest| (directory, manifest))
        });
        let Some((directory, manifest)) = read else {
            if scripts_can_change_targets {
                return Ok(());
            }
            continue;
        };
        if scripts_can_change_targets && manifest.runs_scripts_before_pack {
            return Ok(());
        }
        if manifest.publishable && (target_flags || publishes_to_lpm_dev(directory, path)) {
            lpm_packages += 1;
        }
    }
    if lpm_packages > 1 {
        return Err(crate::oidc::fixed_token_publishes_one_package(
            variable,
            lpm_packages,
        ));
    }
    Ok(())
}

/// Whether the member in `directory` publishes to LPM.dev without target
/// flags, as far as its `lpm.json` can be read.
fn publishes_to_lpm_dev(directory: cap_std::fs::Dir, path: &Path) -> bool {
    publish::configured_publish_targets(&Arc::new(directory), path)
        .is_ok_and(|targets| targets.contains(&publish::PublishTarget::Lpm))
}

async fn plan_release_publish_under_workspace_lock(
    project_dir: &Path,
    selection: &ReleaseSelection,
    options: &ReleasePublishOptions,
    json_output: bool,
    initial_root: SelectedReleaseWorkspaceRoot,
) -> Result<Vec<ReleasePublishMember>, LpmError> {
    initial_root.validate_named_path()?;
    if options.dry_run {
        release_plan::ensure_no_pending_release_transaction_from_open_root(
            &initial_root.path,
            &initial_root.directory,
        )?;
    } else {
        let allowed_manifests = lpm_workspace::workspace_manifest_paths_from_open_root(
            &initial_root.path,
            &initial_root.directory,
        )
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
        release_plan::recover_pending_release_transaction_from_open_root(
            &initial_root.path,
            &initial_root.directory,
            &allowed_manifests,
        )?;
    }
    publish::check_publish_registry_flag(options.publish_registry.as_deref())?;
    let mut workspace = initial_root.discover(project_dir)?;
    let (graph, selected) = resolve_workspace_selection_for(&workspace, selection)?;
    release_plan::validate_workspace_internal_ranges(&workspace)?;
    let selected = release_plan::ensure_unique_selection(&selected);
    let selected_set: HashSet<usize> = selected.iter().copied().collect();
    let mut publish_order = release_plan::sorted_selected_indices(&graph, &selected_set)?;
    refuse_more_lpm_packages_than_a_fixed_token_covers(
        &initial_root,
        &workspace,
        &publish_order,
        options,
    )?;
    let planned_paths: HashSet<PathBuf> = publish_order
        .iter()
        .map(|index| workspace.members[*index].path.clone())
        .collect();
    let mut source_identities = HashMap::with_capacity(publish_order.len());
    for index in &publish_order {
        let path = &workspace.members[*index].path;
        let directory = initial_root.open_member(path)?;
        source_identities.insert(
            path.clone(),
            publish_common::DirectoryIdentity::from_directory(&directory).map_err(LpmError::Io)?,
        );
    }
    let mut lifecycles = HashMap::with_capacity(publish_order.len());
    let mut has_lifecycle = false;
    let read_cache = Arc::new(publish::PublishReadCache::default());
    for index in &publish_order {
        let member_path = &workspace.members[*index].path;
        let directory = initial_root.open_member(member_path)?;
        if source_identities.get(member_path)
            != Some(
                &publish_common::DirectoryIdentity::from_directory(&directory)
                    .map_err(LpmError::Io)?,
            )
        {
            return Err(LpmError::Release(
                "release member directory changed before lifecycle execution".into(),
            ));
        }
        let lifecycle = publish::PublishLifecycle::load_for_release(
            member_path,
            &directory,
            options.yes,
            options.ignore_scripts,
            json_output,
            &read_cache,
        )?
        .map(Arc::new);
        if let Some(lifecycle) = &lifecycle {
            lifecycle.run_before_pack(member_path, json_output)?;
            has_lifecycle = true;
        }
        lifecycles.insert(member_path.clone(), lifecycle);
    }
    if has_lifecycle {
        workspace = initial_root.discover(project_dir)?;
        release_plan::validate_workspace_internal_ranges(&workspace)?;
        let (graph, selected) = resolve_workspace_selection_for(&workspace, selection)?;
        let selected = release_plan::ensure_unique_selection(&selected);
        let selected_set: HashSet<usize> = selected.iter().copied().collect();
        publish_order = release_plan::sorted_selected_indices(&graph, &selected_set)?;
        let current_paths: HashSet<PathBuf> = publish_order
            .iter()
            .map(|index| workspace.members[*index].path.clone())
            .collect();
        if current_paths != planned_paths {
            return Err(LpmError::Release(
                "release workspace selection changed while running publish lifecycle scripts; retry the command"
                    .into(),
            ));
        }
    }
    let mut members = Vec::with_capacity(publish_order.len());
    for idx in publish_order {
        let member = &workspace.members[idx];
        let relative = member.path.strip_prefix(&initial_root.path).map_err(|_| {
            LpmError::Release(format!(
                "release workspace member is outside the selected root: {}",
                member.path.display()
            ))
        })?;
        let directory = publish_common::open_cap_directory_path(&initial_root.directory, relative)?
            .ok_or_else(|| {
                LpmError::Release(format!(
                    "release workspace member changed during publish preflight: {}",
                    member.path.display()
                ))
            })?;
        let source_identity =
            publish_common::DirectoryIdentity::from_directory(&directory).map_err(LpmError::Io)?;
        if source_identities.get(&member.path) != Some(&source_identity) {
            return Err(LpmError::Release(
                "release member directory changed after lifecycle execution".into(),
            ));
        }
        let source = publish::PublishSource::from_open_directory(member.path.clone(), directory)?;
        let intent = publish::plan_publish_intent_from_source(
            source,
            &workspace,
            options.npm,
            options.lpm,
            options.github,
            options.gitlab,
            options.publish_registry.as_deref(),
            options.allow_ts_exports,
        )?;
        members.push(ReleasePublishMember {
            path: member.path.clone(),
            source_identity,
            intent,
            publish_lifecycle: lifecycles.remove(&member.path).unwrap_or(None),
        });
    }
    Ok(members)
}

fn should_validate_workspace_generation(
    dry_run: bool,
    is_published: bool,
    needs_generation_check: bool,
) -> bool {
    !dry_run && (needs_generation_check || !is_published)
}

async fn publish_intent_members(
    client: &RegistryClient,
    initial_root: SelectedReleaseWorkspaceRoot,
    members: Vec<ReleasePublishMember>,
    options: &ReleasePublishOptions,
    json_output: bool,
) -> Result<(), LpmError> {
    validate_unique_publication_destinations(client, &members)?;
    let mut results = Vec::with_capacity(members.len());
    let has_npm_compatible_targets = members
        .iter()
        .any(|member| member.intent.has_npm_compatible_targets());
    let lpm_packages = members
        .iter()
        .filter(|member| member.intent.has_lpm_target())
        .count();
    if lpm_packages > 1
        && let Some(variable) = crate::oidc::fixed_publish_token_variable()
    {
        return Err(crate::oidc::fixed_token_publishes_one_package(
            variable,
            lpm_packages,
        ));
    }
    let has_lpm_target = lpm_packages > 0;
    let has_npm_target = members.iter().any(|member| member.intent.has_npm_target());
    let publish_clients = publish::ReleasePublishClients::new(
        client,
        has_npm_compatible_targets,
        has_lpm_target,
        has_npm_target,
        !options.dry_run,
    )
    .await?;
    let already_published = preflight_publish_members(client, &members, &publish_clients).await?;
    if already_published.iter().any(|published| !published) {
        check_release_publish_flags(options)?;
    }
    let mut workspace = refresh_release_publish_workspace(&initial_root, &members)?;
    let mut declined = Vec::new();
    let mut needs_generation_check = false;

    for (index, (member, is_published)) in members.iter().zip(&already_published).enumerate() {
        let name = member.intent.package_name().to_string();
        let version = member.intent.package_version().to_string();
        let validate_workspace_generation = should_validate_workspace_generation(
            options.dry_run,
            *is_published,
            needs_generation_check,
        );
        if *is_published {
            if let Err(error) = validate_release_publish_member(
                &initial_root,
                &mut workspace,
                member,
                options,
                validate_workspace_generation,
            ) {
                append_failed_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                    &release_publish_failure(&error),
                    &[],
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Failed,
                )?;
                return Err(LpmError::ExitCode(1));
            }
            needs_generation_check = false;
            results.push(serde_json::json!({
                "name": name,
                "version": version,
                "path": member.path,
                "status": "skipped",
                "reason": "already_published",
            }));
            if !json_output {
                install_ui::detail_untrusted(&format!("skip {name}@{version}: already published"));
            }
            continue;
        }

        let prepared = match prepare_release_publish_member(
            &initial_root,
            &mut workspace,
            member,
            options,
            validate_workspace_generation,
            json_output,
        )
        .await
        {
            Ok(prepared) => {
                needs_generation_check = false;
                prepared
            }
            Err(error) => {
                append_failed_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                    &release_publish_failure(&error),
                    &[],
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Failed,
                )?;
                return Err(LpmError::ExitCode(1));
            }
        };

        if options.dry_run {
            let member_warnings = prepared.warnings().to_vec();
            let lifecycle_result = member
                .publish_lifecycle
                .as_ref()
                .map_or(Ok(()), |lifecycle| {
                    lifecycle.run_after_publish(&member.path, json_output)
                });
            drop(prepared);
            if let Err(error) = lifecycle_result {
                append_failed_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                    &release_publish_failure(&error),
                    &[],
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Failed,
                )?;
                return Err(LpmError::ExitCode(1));
            }
            let mut entry = serde_json::json!({
                "name": name,
                "version": version,
                "path": member.path,
                "status": "planned",
            });
            if !member_warnings.is_empty() {
                entry["warnings"] = serde_json::json!(member_warnings);
                entry["warning_details"] = serde_json::json!(
                    crate::commands::publish_common::structured_warning_details(&member_warnings)
                );
            }
            results.push(entry);
            continue;
        }

        needs_generation_check = true;
        let publish_result: Result<publish::PublishExecutionReport, LpmError> =
            publish::execute_prepared_for_release(client, prepared, &publish_clients).await;
        let member_warnings = match publish_result {
            Ok(report) if report.success => report.warnings,
            Ok(report) => {
                append_failed_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                    &report.failure(),
                    &report.results,
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Failed,
                )?;
                return Err(LpmError::ExitCode(1));
            }
            Err(LpmError::ConfirmationDeclined(_)) => {
                results.push(serde_json::json!({
                    "name": name,
                    "version": version,
                    "path": member.path,
                    "status": "declined",
                }));
                if !json_output {
                    install_ui::detail_untrusted(&format!("skip {name}@{version}: declined"));
                }
                declined.push(format!("{name}@{version}"));
                continue;
            }
            Err(error @ LpmError::ExitCode(crate::prompt::PROMPT_CANCELLED_EXIT_CODE)) => {
                append_interrupted_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Interrupted,
                )?;
                return Err(error);
            }
            Err(error) => {
                append_failed_and_unattempted_results(
                    &mut results,
                    member,
                    &members[index + 1..],
                    &release_publish_failure(&error),
                    &[],
                );
                emit_release_publish_results(
                    &results,
                    members.len(),
                    options,
                    json_output,
                    ReleasePublishEnd::Failed,
                )?;
                return Err(LpmError::ExitCode(1));
            }
        };
        let mut entry = serde_json::json!({
            "name": name,
            "version": version,
            "path": member.path,
            "status": "published",
        });
        if !member_warnings.is_empty() {
            entry["warnings"] = serde_json::json!(member_warnings);
            entry["warning_details"] = serde_json::json!(
                crate::commands::publish_common::structured_warning_details(&member_warnings)
            );
        }
        results.push(entry);
    }

    if declined.is_empty() {
        return emit_release_publish_results(
            &results,
            members.len(),
            options,
            json_output,
            ReleasePublishEnd::Completed,
        );
    }
    emit_release_publish_results(
        &results,
        members.len(),
        options,
        json_output,
        ReleasePublishEnd::Declined,
    )?;
    // The prompt never runs under `--json`, but if it did, the results
    // document above already reports the declined packages.
    Err(if json_output {
        LpmError::ExitCode(1)
    } else {
        LpmError::ConfirmationDeclined(format!("Publish cancelled for {}", declined.join(", ")))
    })
}

fn append_failed_and_unattempted_results(
    results: &mut Vec<serde_json::Value>,
    failed: &ReleasePublishMember,
    remaining: &[ReleasePublishMember],
    failure: &publish::ReportedFailure,
    target_results: &[serde_json::Value],
) {
    let mut failed_result = serde_json::json!({
        "name": failed.intent.package_name(),
        "version": failed.intent.package_version(),
        "path": failed.path,
        "status": "failed",
        "error": failure.message,
        "error_code": failure.code,
    });
    if let Some(help) = &failure.help {
        failed_result["help"] = serde_json::Value::String(help.clone());
    }
    if !target_results.is_empty() {
        failed_result["targets"] = serde_json::Value::Array(target_results.to_vec());
    }
    results.push(failed_result);
    results.reserve(remaining.len());
    for member in remaining {
        results.push(serde_json::json!({
            "name": member.intent.package_name(),
            "version": member.intent.package_version(),
            "path": member.path,
            "status": "not_attempted",
            "reason": "a previous package failed",
        }));
    }
}

fn append_interrupted_and_unattempted_results(
    results: &mut Vec<serde_json::Value>,
    interrupted: &ReleasePublishMember,
    remaining: &[ReleasePublishMember],
) {
    results.reserve(remaining.len() + 1);
    results.push(serde_json::json!({
        "name": interrupted.intent.package_name(),
        "version": interrupted.intent.package_version(),
        "path": interrupted.path,
        "status": "interrupted",
    }));
    for member in remaining {
        results.push(serde_json::json!({
            "name": member.intent.package_name(),
            "version": member.intent.package_version(),
            "path": member.path,
            "status": "not_attempted",
            "reason": "publishing was stopped at a previous package",
        }));
    }
}

/// How a release publish ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReleasePublishEnd {
    Completed,
    Failed,
    /// The user pressed Ctrl+C at a package's publish prompt.
    Interrupted,
    /// Every package was processed, but the user said no at the publish
    /// prompt of at least one.
    Declined,
}

/// The statuses of packages a release publish left unpublished that a retry
/// should cover, as the retry advice names them.
const RETRY_STATUSES: [(&str, &str); 4] = [
    ("failed", "failed"),
    ("declined", "declined"),
    ("interrupted", "interrupted"),
    ("not_attempted", "not-attempted"),
];

/// The kinds of unpublished package among `results` a retry should cover,
/// as in "failed, declined and not-attempted".
fn retry_scope(results: &[serde_json::Value]) -> String {
    let present: Vec<&str> = RETRY_STATUSES
        .iter()
        .filter(|(status, _)| results.iter().any(|result| result["status"] == *status))
        .map(|(_, label)| *label)
        .collect();
    match present.split_last() {
        None => "unpublished".to_string(),
        Some((last, [])) => (*last).to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// Why a package failed to publish, as the release's result for it
/// reports it.
fn release_publish_failure(error: &LpmError) -> publish::ReportedFailure {
    match error {
        LpmError::ExitCode(_) => publish::ReportedFailure::new(publish::TARGETS_FAILED, "publish"),
        error => {
            let mut failure = publish::ReportedFailure::from_error(error);
            failure.message = lpm_common::sanitize_terminal_inline(&failure.message)
                .chars()
                .take(500)
                .collect();
            failure
        }
    }
}

fn emit_release_publish_results(
    results: &[serde_json::Value],
    package_count: usize,
    options: &ReleasePublishOptions,
    json_output: bool,
    end: ReleasePublishEnd,
) -> Result<(), LpmError> {
    let success = end == ReleasePublishEnd::Completed;
    let uploaded = results.iter().any(|result| {
        result["status"] == "published"
            || result["targets"]
                .as_array()
                .is_some_and(|targets| targets.iter().any(|target| target["success"] == true))
    });
    let warning = match end {
        ReleasePublishEnd::Completed => None,
        _ if uploaded => Some(format!(
            "Publishing is not transactional. Successful uploads were not rolled back; retry only {} packages.",
            retry_scope(results)
        )),
        ReleasePublishEnd::Failed => Some(format!(
            "Publishing stopped before all selected packages were processed; retry {} packages.",
            retry_scope(results)
        )),
        ReleasePublishEnd::Interrupted | ReleasePublishEnd::Declined => None,
    };
    let mut json = serde_json::json!({
        "success": success,
        "dry_run": options.dry_run,
        "packages": package_count,
        "results": results,
    });
    if let Some(warning) = &warning {
        json["warning"] = serde_json::Value::from(warning.as_str());
    }
    if json_output {
        println!("{}", output::format_json_answer(&json)?);
    } else {
        if !success {
            for result in results.iter().filter(|result| result["status"] == "failed") {
                let name = result["name"].as_str().unwrap_or("package");
                let version = result["version"].as_str().unwrap_or("unknown");
                let error = result["error"].as_str().unwrap_or("publish failed");
                install_ui::failed_untrusted(&format!("{name}@{version}: {error}"));
                if let Some(help) = result["help"].as_str() {
                    install_ui::detail_line(publish::format_failure_help(help));
                }
            }
        }
        if let Some(warning) = &warning {
            install_ui::warn_untrusted(warning);
        } else if success {
            install_ui::done_untrusted(&format!(
                "release publish processed {package_count} packages"
            ));
        }
    }
    Ok(())
}

fn refresh_release_publish_workspace(
    initial_root: &SelectedReleaseWorkspaceRoot,
    members: &[ReleasePublishMember],
) -> Result<ReleasePublishWorkspace, LpmError> {
    initial_root.validate_named_path()?;
    let (workspace, generation) = initial_root.discover_with_generation(&initial_root.path)?;
    release_plan::validate_workspace_internal_ranges(&workspace)?;
    let current_member_paths: HashSet<&Path> = workspace
        .members
        .iter()
        .map(|member| member.path.as_path())
        .collect();
    for member in members {
        if !current_member_paths.contains(member.path.as_path()) {
            return Err(LpmError::Release(format!(
                "{} changed after release publish preflight; retry the command",
                member.path.display()
            )));
        }
    }
    Ok(ReleasePublishWorkspace::from_snapshot_and_generation(
        workspace, generation,
    ))
}

fn current_release_publish_projection(
    initial_root: &SelectedReleaseWorkspaceRoot,
    workspace: &mut ReleasePublishWorkspace,
    member: &ReleasePublishMember,
    validate_workspace_generation: bool,
) -> Result<(lpm_workspace::Workspace, publish::PublishManifest), LpmError> {
    initial_root.validate_named_path()?;
    let relative = member.path.strip_prefix(&initial_root.path).map_err(|_| {
        LpmError::Release(format!(
            "release workspace member is outside the selected root: {}",
            member.path.display()
        ))
    })?;
    let directory = publish_common::open_cap_directory_path(&initial_root.directory, relative)?
        .ok_or_else(|| {
            LpmError::Release(format!(
                "release workspace member changed during publish: {}",
                member.path.display()
            ))
        })?;
    if publish_common::DirectoryIdentity::from_directory(&directory).map_err(LpmError::Io)?
        != member.source_identity
    {
        return Err(LpmError::Release(
            "release member directory changed after preflight".into(),
        ));
    }
    let source = publish::PublishSource::from_open_directory(member.path.clone(), directory)?;
    let publish_manifest =
        publish::select_publish_projection(publish::read_publish_manifest_from_source(source)?)?;
    if validate_workspace_generation {
        workspace
            .generation
            .refresh_if_changed_from_open_root(
                &initial_root.path,
                &initial_root.directory,
                &workspace.member_paths_by_name,
                &workspace.member_paths,
            )
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
    }
    let projection_context = lpm_workspace::PublishProjectionContext::new(
        &workspace.member_paths_by_name,
        &workspace.member_paths,
        &workspace.generation,
        false,
    );
    let projection = lpm_workspace::read_publish_projection_from_open_root(
        &initial_root.path,
        &initial_root.directory,
        &member.path,
        &publish_manifest.package_json_content,
        &projection_context,
    )
    .map_err(|error| LpmError::Workspace(error.to_string()))?;
    release_plan::validate_workspace_internal_ranges(&projection)?;
    Ok((projection, publish_manifest))
}

fn validate_release_publish_member(
    initial_root: &SelectedReleaseWorkspaceRoot,
    workspace: &mut ReleasePublishWorkspace,
    member: &ReleasePublishMember,
    options: &ReleasePublishOptions,
    validate_workspace_generation: bool,
) -> Result<(), LpmError> {
    let (projection, publish_manifest) = current_release_publish_projection(
        initial_root,
        workspace,
        member,
        validate_workspace_generation,
    )?;
    publish::validate_intent_with_workspace_lock_held(
        &member.path,
        &publish_manifest,
        &projection,
        &member.intent,
        options.npm,
        options.lpm,
        options.github,
        options.gitlab,
        options.publish_registry.as_deref(),
        options.allow_ts_exports,
    )
}

async fn prepare_release_publish_member(
    initial_root: &SelectedReleaseWorkspaceRoot,
    workspace: &mut ReleasePublishWorkspace,
    member: &ReleasePublishMember,
    options: &ReleasePublishOptions,
    validate_workspace_generation: bool,
    json_output: bool,
) -> Result<publish::PreparedPublish, LpmError> {
    let (projection, publish_manifest) = current_release_publish_projection(
        initial_root,
        workspace,
        member,
        validate_workspace_generation,
    )?;
    let prepared = publish::prepare_intent_with_workspace_lock_held(
        &member.path,
        publish_manifest,
        &projection,
        &member.intent,
        options.dry_run,
        false,
        false,
        None,
        options.otp.as_deref(),
        options.yes || json_output,
        json_output,
        options.min_score,
        options.allow_secrets,
        options.allow_ts_exports,
        options.npm,
        options.lpm,
        options.github,
        options.gitlab,
        options.publish_registry.as_deref(),
        options.provenance,
        options.no_provenance,
        options.provenance_file.as_deref(),
    )
    .await?;
    publish::finish_release_publish_preparation(
        prepared,
        member.publish_lifecycle.as_ref().map(Arc::clone),
        &member.path,
        json_output,
    )
}

const RELEASE_PREFLIGHT_CONCURRENCY: usize = 4;
const RELEASE_PREFLIGHT_HEAVY_METADATA_CONCURRENCY: usize = 1;

async fn preflight_publish_members(
    client: &RegistryClient,
    members: &[ReleasePublishMember],
    clients: &publish::ReleasePublishClients,
) -> Result<Vec<bool>, LpmError> {
    let permits = publish::ReleasePreflightPermits::new(
        RELEASE_PREFLIGHT_CONCURRENCY,
        RELEASE_PREFLIGHT_HEAVY_METADATA_CONCURRENCY,
    );
    let mut jobs = members
        .iter()
        .enumerate()
        .flat_map(|(member_index, member)| {
            (0..member.intent.preflight_target_count())
                .map(move |target_index| (member_index, target_index, member))
        })
        .enumerate();
    let mut in_flight = FuturesUnordered::new();
    for _ in 0..RELEASE_PREFLIGHT_CONCURRENCY {
        let Some((job_index, (member_index, target_index, member))) = jobs.next() else {
            break;
        };
        in_flight.push(run_release_preflight_job(
            job_index,
            member_index,
            target_index,
            member,
            client,
            clients,
            &permits,
        ));
    }

    let mut checked_targets = vec![0usize; members.len()];
    let mut existing_targets = vec![Vec::new(); members.len()];
    let mut already_published = vec![false; members.len()];
    let mut ordered_outcomes = BTreeMap::new();
    let mut next_ordered_job = 0usize;
    let mut earliest_observed_error = None;

    while let Some((job_index, member_index, outcome)) = in_flight.next().await {
        if outcome.is_err() {
            earliest_observed_error = Some(
                earliest_observed_error
                    .map_or(job_index, |earliest: usize| earliest.min(job_index)),
            );
        }
        ordered_outcomes.insert(job_index, (member_index, outcome));

        while let Some((member_index, outcome)) = ordered_outcomes.remove(&next_ordered_job) {
            let outcome = outcome?;
            checked_targets[member_index] += 1;
            if outcome.version_exists {
                existing_targets[member_index].push(outcome.target_display);
            }
            if checked_targets[member_index]
                == members[member_index].intent.preflight_target_count()
            {
                let existing = &existing_targets[member_index];
                let all_exist = existing.len() == checked_targets[member_index];
                if !all_exist && !existing.is_empty() {
                    let member = &members[member_index];
                    return Err(LpmError::Release(format!(
                        "{}@{} already exists on {}; release publish cannot partially skip targets. Re-run with a narrower publish target.",
                        member.intent.package_name(),
                        member.intent.package_version(),
                        existing.join(", ")
                    )));
                }
                already_published[member_index] = all_exist;
            }
            next_ordered_job += 1;
        }

        while in_flight.len() < RELEASE_PREFLIGHT_CONCURRENCY {
            let Some((job_index, (member_index, target_index, member))) = jobs.next() else {
                break;
            };
            if earliest_observed_error.is_some_and(|error_index| job_index > error_index) {
                break;
            }
            in_flight.push(run_release_preflight_job(
                job_index,
                member_index,
                target_index,
                member,
                client,
                clients,
                &permits,
            ));
        }
    }
    Ok(already_published)
}

#[allow(clippy::too_many_arguments)]
async fn run_release_preflight_job(
    job_index: usize,
    member_index: usize,
    target_index: usize,
    member: &ReleasePublishMember,
    client: &RegistryClient,
    clients: &publish::ReleasePublishClients,
    permits: &publish::ReleasePreflightPermits,
) -> (
    usize,
    usize,
    Result<publish::PublishTargetPreflight, LpmError>,
) {
    let outcome = member
        .intent
        .preflight_target(target_index, client, clients, permits)
        .await;
    (job_index, member_index, outcome)
}

fn validate_unique_publication_destinations(
    client: &RegistryClient,
    members: &[ReleasePublishMember],
) -> Result<(), LpmError> {
    let mut destinations = HashMap::new();
    for member in members {
        for (protocol, endpoint, name, version) in
            member.intent.publication_coordinates(client.base_url())
        {
            let endpoint = normalize_publication_endpoint(endpoint)?;
            let coordinate = (protocol.to_string(), endpoint, name.to_string());
            if let Some((previous_path, previous_version)) =
                destinations.insert(coordinate, (&member.path, version))
            {
                let detail = if previous_version == version {
                    format!("the same publication destination for {name}@{version}")
                } else {
                    format!(
                        "the same remote package {name} at different versions ({previous_version} and {version})"
                    )
                };
                return Err(LpmError::Release(format!(
                    "{} and {} resolve to {detail}",
                    previous_path.display(),
                    member.path.display()
                )));
            }
        }
    }
    Ok(())
}

fn normalize_publication_endpoint(endpoint: &str) -> Result<String, LpmError> {
    let mut parsed = reqwest::Url::parse(endpoint).map_err(|error| {
        LpmError::Release(format!("invalid publish registry endpoint: {error}"))
    })?;
    let normalized_path = canonicalize_url_path(parsed.path());
    let normalized_path = normalized_path.trim_end_matches('/');
    parsed.set_path(if normalized_path.is_empty() {
        "/"
    } else {
        normalized_path
    });
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn canonicalize_url_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut normalized = String::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            let decoded = (high << 4) | low;
            if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                normalized.push(char::from(decoded));
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                normalized.push('%');
                normalized.push(char::from(HEX[usize::from(high)]));
                normalized.push(char::from(HEX[usize::from(low)]));
            }
            index += 3;
            continue;
        }
        normalized.push(char::from(bytes[index]));
        index += 1;
    }
    normalized
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn build_plan_read_only(
    project_dir: &Path,
    selection: &ReleaseSelection,
    bump: Option<&VersionBump>,
) -> Result<(ReleasePlan, release_plan::ReleaseChanges), LpmError> {
    let (initial_root, lock_directory, scope) = open_release_transaction(project_dir)?;
    lpm_common::with_project_shared_lock(
        lock_directory,
        lpm_common::ProjectLockKind::Install,
        || {
            scope.ensure_no_pending()?;
            let workspace = initial_root.discover(scope.project_path())?;
            let planned =
                build_plan_for_workspace(&workspace, &initial_root.directory, selection, bump)?;
            scope.validate()?;
            Ok(planned)
        },
    )
}

fn open_release_transaction(
    project_dir: &Path,
) -> Result<
    (
        SelectedReleaseWorkspaceRoot,
        lpm_common::ProjectLockDirectory,
        release_plan::VersionTransactionScope,
    ),
    LpmError,
> {
    let source = publish::PublishSource::open(project_dir)?;
    let initial_root = SelectedReleaseWorkspaceRoot::from_open_project(
        source.project_dir(),
        &source.try_clone_directory()?,
    )?;
    let lock_directory = lpm_common::ProjectLockDirectory::open_or_create(
        &initial_root.directory,
        &initial_root.path,
    )?;
    let scope = release_plan::VersionTransactionScope::new(
        &initial_root.path,
        initial_root.directory.try_clone().map_err(LpmError::Io)?,
        &lock_directory,
        source.project_dir(),
        source.try_clone_directory()?,
    )?;
    Ok((initial_root, lock_directory, scope))
}

pub(crate) fn release_workspace_manifest_paths(
    workspace: &lpm_workspace::Workspace,
    include_root: bool,
) -> Vec<PathBuf> {
    let mut manifests = Vec::with_capacity(workspace.members.len() + usize::from(include_root));
    if include_root {
        manifests.push(workspace.root.join("package.json"));
    }
    manifests.extend(
        workspace
            .members
            .iter()
            .map(|member| member.path.join("package.json")),
    );
    manifests
}

fn build_plan_for_workspace(
    workspace: &lpm_workspace::Workspace,
    root: &cap_std::fs::Dir,
    selection: &ReleaseSelection,
    bump: Option<&VersionBump>,
) -> Result<(ReleasePlan, release_plan::ReleaseChanges), LpmError> {
    let (graph, selected) = resolve_workspace_selection_for(workspace, selection)?;
    let selected = release_plan::ensure_unique_selection(&selected);
    let changes = release_plan::load_release_changes(&workspace.root, root)?;
    let selected_set: HashSet<usize> = selected.iter().copied().collect();
    let sorted = release_plan::sorted_selected_indices(&graph, &selected_set)?;
    let plan = release_plan::plan_workspace_from_open_root(
        workspace,
        root,
        &sorted,
        &changes.bumps,
        bump,
    )?;
    plan.validate_transaction(&workspace.root, root)?;
    Ok((plan, changes))
}

fn resolve_workspace_selection_for(
    workspace: &lpm_workspace::Workspace,
    selection: &ReleaseSelection,
) -> Result<(lpm_task::graph::WorkspaceGraph, Vec<usize>), LpmError> {
    let graph = lpm_task::graph::WorkspaceGraph::from_workspace(workspace);
    let selected_set: HashSet<usize> = if selection.all {
        (0..graph.len()).collect()
    } else {
        // Checked here rather than by the parser so a bare `apply` or
        // `publish` still recovers a pending journal first; an empty
        // selection would select every member.
        if !selection.affected && selection.filter.is_empty() && selection.filter_prod.is_empty() {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message:
                    "`lpm release` needs an explicit selection: pass --all, --affected, or --filter."
                        .into(),
            });
        }
        workspace_select::select_workspace_target_set(
            &graph,
            &workspace.root,
            &selection.filter,
            &selection.filter_prod,
            &selection.changed_files_ignore_pattern,
            &selection.test_pattern,
            selection.affected,
            &selection.base,
        )?
    };

    if selected_set.is_empty() && selection.fail_if_no_match {
        return Err(LpmError::NotFound(
            "no workspace packages matched the release selection (--fail-if-no-match)".into(),
        ));
    }
    Ok((graph, selected_set.into_iter().collect()))
}

fn emit_plan(
    plan: &ReleasePlan,
    change_files: &[release_plan::ChangeFileUpdate],
    dry_run: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if json_output {
        let mut json = plan.to_json(dry_run);
        json["change_files"] = serde_json::to_value(change_files)?;
        println!("{}", output::format_json_answer(&json)?);
        return Ok(());
    }
    if plan.packages.is_empty() {
        install_ui::done("release plan is empty");
        return Ok(());
    }
    for package in &plan.packages {
        install_ui::detail_untrusted(&format!(
            "{} {} -> {}",
            package.name, package.old_version, package.new_version
        ));
    }
    for change in change_files {
        let action = match (dry_run, change.remaining) {
            (true, 0) => "would be removed",
            (true, _) => "would lose its applied entries",
            (false, 0) => "removed",
            (false, _) => "applied entries removed",
        };
        install_ui::detail_untrusted(&format!("{} {action}", change.path));
    }
    let verb = if dry_run { "planned" } else { "applied" };
    install_ui::done_untrusted(&format!("{verb} {} packages", plan.packages.len()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_endpoint_normalization_decodes_unreserved_path_bytes() {
        let plain = normalize_publication_endpoint("https://registry.example.test/npm").unwrap();
        let encoded_lower =
            normalize_publication_endpoint("https://registry.example.test/%6epm").unwrap();
        let encoded_upper =
            normalize_publication_endpoint("https://registry.example.test/%6Epm").unwrap();

        assert_eq!(encoded_lower, plain);
        assert_eq!(encoded_upper, plain);
    }

    // Windows refuses to rename a directory while it is open, so this
    // replacement cannot happen there; see `publish_common`'s
    // `an_open_tarball_source_root_keeps_its_directory_in_place`.
    #[cfg(unix)]
    #[test]
    fn release_workspace_selection_keeps_the_opened_generation_after_same_path_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("workspace");
        let displaced = temp.path().join("displaced");
        let project = selected.join("packages/app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            selected.join("package.json"),
            r#"{"name":"original","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"original-app","version":"1.0.0"}"#,
        )
        .unwrap();
        let selected = selected.canonicalize().unwrap();
        let project = project.canonicalize().unwrap();
        let project_source = publish::PublishSource::open(&project).unwrap();
        let root = SelectedReleaseWorkspaceRoot::from_open_project(
            &project,
            &project_source.try_clone_directory().unwrap(),
        )
        .unwrap();

        std::fs::rename(&selected, &displaced).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            selected.join("package.json"),
            r#"{"name":"replacement","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            project.join("package.json"),
            r#"{"name":"replacement-app","version":"9.9.9"}"#,
        )
        .unwrap();

        let rediscovered = root.discover(&project).unwrap();

        assert_eq!(rediscovered.root_package.name.as_deref(), Some("original"));
    }

    // Unix only, as the test above is.
    #[cfg(unix)]
    #[test]
    fn release_workspace_identity_rejects_same_path_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("workspace");
        let displaced = temp.path().join("displaced");
        std::fs::create_dir(&selected).unwrap();
        let selected = selected.canonicalize().unwrap();
        let directory = publish_common::open_tarball_source_root(&selected).unwrap();
        let initial_root =
            SelectedReleaseWorkspaceRoot::from_open_directory(selected.clone(), directory).unwrap();
        std::fs::rename(&selected, &displaced).unwrap();
        std::fs::create_dir(&selected).unwrap();

        let error = initial_root
            .validate_named_path()
            .expect_err("same-path replacement must change the workspace identity")
            .to_string();

        assert!(error.contains("changed"), "{error}");
    }

    #[test]
    fn release_publish_validates_generation_before_uploads_and_after_publish_but_skips_consecutive_already_published()
     {
        assert!(should_validate_workspace_generation(false, false, false));
        assert!(!should_validate_workspace_generation(false, true, false));
        assert!(should_validate_workspace_generation(false, true, true));
        assert!(!should_validate_workspace_generation(true, false, true));
    }
}

#[cfg(all(test, unix))]
mod selected_path_tests {
    use super::*;

    #[test]
    fn release_plan_and_apply_use_the_selected_canonical_project_path() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("workspace");
        std::fs::create_dir_all(root.join("packages/core")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/package.json"),
            r#"{"name":"core","version":"1.0.0"}"#,
        )
        .unwrap();
        let alias = fixture.path().join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let selection = ReleaseSelection {
            all: true,
            affected: false,
            base: "main".into(),
            filter: Vec::new(),
            filter_prod: Vec::new(),
            changed_files_ignore_pattern: Vec::new(),
            test_pattern: Vec::new(),
            fail_if_no_match: false,
        };
        for start in [&alias, &alias.join("packages/core")] {
            build_plan_read_only(start, &selection, Some(&VersionBump::Patch))
                .unwrap_or_else(|error| panic!("canonical project selection was lost: {error}"));
        }
        apply(&alias, &selection, Some(&VersionBump::Patch), false, true).unwrap();
        let package: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("packages/core/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(package["version"], "1.0.1");
    }
}
