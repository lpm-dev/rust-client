//! `lpm-cli` implementation of [`InstallHost`] bridging the hot install core
//! to the cold `audit`, `release_plan`, `skills`/`dependency_skills`, and
//! `swift_install` domains.

use crate::commands::install::InstallOmitPolicy;
use crate::commands::install::host::{
    AuditSummaryOps, DependencySkillsReportOps, InstallAuditSummary, InstallDependencySkillsReport,
    InstallHost, ProjectSkillsRequest, RoutedSwiftPackage, SwiftBatchInstallOptions,
    SwiftSingleInstallOutcome, SwiftWorkspaceInstallOutcome,
};
use crate::output;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

pub(crate) struct CliInstallHost;

pub(crate) static CLI_INSTALL_HOST: CliInstallHost = CliInstallHost;

pub(crate) fn register() {
    crate::commands::install::register_install_host(&CLI_INSTALL_HOST);
}

struct CliAuditSummary(crate::commands::audit::AuditCounts);

impl AuditSummaryOps for CliAuditSummary {
    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or(serde_json::Value::Null)
    }

    fn print(&self, show_audit_follow_up: bool) {
        crate::commands::audit::print_install_summary(&self.0, show_audit_follow_up);
    }
}

struct CliDependencySkillsReport(crate::dependency_skills::ReconcileReport);

impl DependencySkillsReportOps for CliDependencySkillsReport {
    fn attach_to_json(&self, report: &mut serde_json::Value) {
        attach_dependency_skills(report, &self.0);
    }

    fn print(&self) {
        crate::dependency_skills::print_report(&self.0);
    }
}

impl InstallHost for CliInstallHost {
    fn run_audit_install_summary<'a>(
        &'a self,
        client: &'a RegistryClient,
        project_dir: &'a Path,
        store_version: lpm_store::StoreVersion,
    ) -> Pin<Box<dyn Future<Output = Result<Option<InstallAuditSummary>, LpmError>> + Send + 'a>>
    {
        Box::pin(async move {
            let Some(counts) =
                crate::commands::audit::run_install_summary(client, project_dir, store_version)
                    .await?
            else {
                return Ok(None);
            };
            Ok(Some(InstallAuditSummary::new(CliAuditSummary(counts))))
        })
    }

    fn ensure_no_pending_release_transaction(&self, workspace_root: &Path) -> Result<(), LpmError> {
        crate::release_plan::ensure_no_pending_release_transaction(workspace_root)
    }

    fn ensure_no_pending_release_transaction_for_install(
        &self,
        workspace_root: &Path,
        holds_install_lock: bool,
    ) -> Result<(), LpmError> {
        crate::release_plan::ensure_no_pending_release_transaction_for_install(
            workspace_root,
            holds_install_lock,
        )
    }

    fn skills_ready_for_sync_noop(
        &self,
        project_dir: &Path,
        package_json: &str,
        global: &lpm_cli_config::GlobalConfig,
        importers: &[PathBuf],
    ) -> bool {
        let Ok(settings) = crate::dependency_skills::Settings::from_config(global) else {
            return false;
        };
        let lpm_dev_packages = settings.lpm_dev_packages;
        (!lpm_dev_packages
            || crate::commands::skills::package::materialization_complete(
                project_dir,
                package_json,
            ))
            && crate::commands::skills::project_skills_ready(project_dir)
            && importers
                .iter()
                .filter(|importer| importer.as_path() != project_dir)
                .all(|member| {
                    (!lpm_dev_packages
                        || crate::commands::skills::package::added_sources_materialized(member))
                        && crate::commands::skills::project_skills_ready(member)
                })
            && crate::dependency_skills::links_ready_for_manifest_text(
                project_dir,
                package_json,
                settings,
                importers,
            )
    }

    fn package_skill_version_is_materialized(
        &self,
        project_dir: &Path,
        name: &str,
        version: &str,
    ) -> bool {
        crate::commands::skills::package::version_is_materialized(project_dir, name, version)
    }

    fn install_project_skills<'a>(
        &'a self,
        input: ProjectSkillsRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + 'a>> {
        Box::pin(install_project_skills_impl(input))
    }

    fn reconcile_dependency_skills(
        &self,
        project_dir: &Path,
        preference: crate::lpm_skills_config::LpmSkillsPreference,
        omitted: InstallOmitPolicy,
        offline: bool,
    ) -> InstallDependencySkillsReport {
        let reconciled = reconcile_dependency_skills(project_dir, preference, omitted, offline);
        InstallDependencySkillsReport::new(CliDependencySkillsReport(reconciled))
    }

    fn print_unlinked_skill_hints(
        &self,
        project_dir: &Path,
        requested: &[&str],
        preference: crate::lpm_skills_config::LpmSkillsPreference,
    ) {
        crate::dependency_skills::print_unlinked_skill_hints(project_dir, requested, preference);
    }

    fn validate_swift_requirement(
        &self,
        intent: &crate::save_spec::UserSaveIntent,
        resolved_version: &str,
        save_flags: crate::save_spec::SaveFlags,
        before_cutoff_nanos: Option<i128>,
    ) -> Result<(), LpmError> {
        crate::commands::swift_install::swift_requirement_for_install(
            intent,
            resolved_version,
            save_flags,
            before_cutoff_nanos,
        )
        .map(|_| ())
    }

    fn install_swift_in_project<'a>(
        &'a self,
        project_dir: &'a Path,
        packages: &'a [RoutedSwiftPackage],
        options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftSingleInstallOutcome, LpmError>> + Send + 'a>>
    {
        Box::pin(crate::commands::swift_install::install_swift_in_project(
            project_dir,
            packages,
            options,
        ))
    }

    fn install_swift_in_workspace_targets<'a>(
        &'a self,
        cwd: &'a Path,
        member_manifests: &'a [PathBuf],
        packages: &'a [RoutedSwiftPackage],
        options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftWorkspaceInstallOutcome, LpmError>> + Send + 'a>>
    {
        Box::pin(
            crate::commands::swift_install::install_swift_in_workspace_targets(
                cwd,
                member_manifests,
                packages,
                options,
            ),
        )
    }
}

/// Reconciles the dependency skills of the project at `project_dir`, at
/// its workspace root in a workspace, after an install that left out
/// `omitted` and ran `offline` or not. Never fails: what goes wrong is a
/// warning in the report.
pub(crate) fn reconcile_dependency_skills(
    project_dir: &Path,
    preference: crate::lpm_skills_config::LpmSkillsPreference,
    omitted: InstallOmitPolicy,
    offline: bool,
) -> crate::dependency_skills::ReconcileReport {
    let root = crate::dependency_skills::skills_root(project_dir);
    if !crate::dependency_skills::may_have_skill_work(&root) {
        return crate::dependency_skills::ReconcileReport::default();
    }
    match crate::dependency_skills::Settings::resolve(preference) {
        Ok(Some(settings)) => crate::dependency_skills::reconcile_project(
            &root,
            settings.omitting(omitted).offline(offline),
        ),
        Ok(None) => crate::dependency_skills::ReconcileReport::default(),
        Err(error) => crate::dependency_skills::ReconcileReport {
            warnings: vec![format!("dependency skills were not linked: {error}")],
            ..Default::default()
        },
    }
}

/// Adds what reconciling dependency skills did to a command's JSON
/// `report`: a `dependency_skills` block when anything is linked or
/// changed, and its warnings to the report's `warnings`.
pub(crate) fn attach_dependency_skills(
    report: &mut serde_json::Value,
    reconciled: &crate::dependency_skills::ReconcileReport,
) {
    if !reconciled.is_quiet() || reconciled.unchanged > 0 {
        report["dependency_skills"] = crate::dependency_skills::report_json(reconciled);
    }
    if reconciled.warnings.is_empty() {
        return;
    }
    let warnings = reconciled
        .warnings
        .iter()
        .map(|warning| serde_json::Value::String(warning.clone()));
    match report
        .get_mut("warnings")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(existing) => existing.extend(warnings),
        None => report["warnings"] = serde_json::Value::Array(warnings.collect()),
    }
}

async fn install_project_skills_impl(input: ProjectSkillsRequest<'_>) -> Vec<String> {
    let mut warnings = Vec::new();
    if input.package_skills {
        let added =
            missing_added_source_skills(input.project_dir, input.direct).unwrap_or_else(|error| {
                let warning = format!(
                    "package skills recorded in {} were not restored: {}",
                    crate::added_sources_state::FILENAME,
                    crate::commands::skills::warning_detail(&error)
                );
                if !input.json_output {
                    output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                }
                warnings.push(warning);
                Vec::new()
            });
        let mut packages = input.dependencies.to_vec();
        packages.extend(
            added
                .iter()
                .map(|(name, version)| (name.as_str(), version.as_str())),
        );
        if !packages.is_empty() {
            match input.client.request_client() {
                Ok(client) => warnings.extend(
                    install_skills_for_packages(
                        client,
                        &packages,
                        input.project_dir,
                        input.json_output,
                    )
                    .await,
                ),
                Err(error) => {
                    let warning = format!(
                        "package skills were not installed: {}",
                        crate::commands::skills::warning_detail(&error)
                    );
                    if !input.json_output {
                        output::warn(&lpm_common::sanitize_terminal_inline(&warning));
                    }
                    warnings.push(warning);
                }
            }
        }
    }
    if input.managed_skills {
        warnings.extend(restore_managed_project_skills(input.project_dir, input.json_output).await);
    }
    warnings
}

fn missing_added_source_skills(
    project_dir: &Path,
    direct: &BTreeSet<&str>,
) -> Result<Vec<(String, String)>, LpmError> {
    Ok(
        crate::commands::skills::package::added_source_skills(project_dir, direct)?
            .into_iter()
            .filter(|(name, version)| {
                !crate::commands::skills::package::version_is_materialized(
                    project_dir,
                    name,
                    version,
                )
            })
            .collect(),
    )
}

async fn restore_managed_project_skills(project_dir: &Path, json_output: bool) -> Vec<String> {
    if crate::commands::skills::project_skills_ready(project_dir) {
        return Vec::new();
    }
    let warnings = match crate::commands::skills::restore_project_skills(project_dir).await {
        Ok(summary) => {
            if !json_output && !summary.restored.is_empty() {
                output::info(&format!(
                    "Restored {} managed agent skill(s)",
                    summary.restored.len()
                ));
            }
            summary.warnings
        }
        Err(error) => vec![format!(
            "managed agent skills were not restored: {}",
            crate::commands::skills::warning_detail(&error)
        )],
    };
    if !json_output {
        for warning in &warnings {
            output::warn(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    warnings
}

async fn install_skills_for_packages(
    client: &RegistryClient,
    packages: &[(&str, &str)],
    project_dir: &Path,
    json_output: bool,
) -> Vec<String> {
    let (total_installed, warnings) =
        materialize_package_skills(client, packages, project_dir).await;
    if !json_output {
        if total_installed > 0 || warnings.is_empty() {
            output::info(&format!(
                "Materialized {total_installed} package-published skill(s)"
            ));
        }
        for warning in &warnings {
            output::warn(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    warnings
}

async fn materialize_package_skills(
    client: &RegistryClient,
    packages: &[(&str, &str)],
    project_dir: &Path,
) -> (usize, Vec<String>) {
    let mut total_installed = 0usize;
    let mut warnings = Vec::new();
    for fetched in fetch_published_skills(client, packages).await {
        match fetched.write(project_dir) {
            Ok(installed) => total_installed += installed,
            Err(warning) => warnings.push(warning),
        }
    }
    (total_installed, warnings)
}

/// One LPM.dev package's published skills as the registry answered for
/// its version, checked but not written yet, or why there are none to
/// write.
pub(crate) struct FetchedPackageSkills {
    short_name: String,
    version: String,
    response: Result<lpm_registry::SkillsResponse, String>,
    /// Why the registry said it offers no skills for this version, when it
    /// answered so.
    refusal: Option<crate::commands::skills::package::SkillsUnavailable>,
}

impl FetchedPackageSkills {
    /// Records the registry's answer that it offers no skills for this
    /// version, when it gave one, so later runs needn't ask again yet.
    pub(crate) fn record_refusal(&self) -> Result<(), LpmError> {
        match self.refusal {
            Some(refusal) => crate::commands::skills::reviews::write_refusal(
                &self.short_name,
                &self.version,
                refusal == crate::commands::skills::package::SkillsUnavailable::UnderReview,
            ),
            None => Ok(()),
        }
    }

    /// Writes the skills into `project_dir`'s `.lpm/skills` and returns how
    /// many were written, or the warning that says why the package keeps
    /// the skills it had.
    pub(crate) fn write(self, project_dir: &Path) -> Result<usize, String> {
        let response = self.response?;
        crate::commands::skills::package::materialize(
            project_dir,
            &self.short_name,
            Some(&self.version),
            &response.skills,
            &response.skill_directories,
        )
        .map(|result| result.installed)
        .map_err(|error| {
            format!(
                "package skills for @lpm.dev/{}@{} could not be written: {}",
                self.short_name,
                self.version,
                crate::commands::skills::warning_detail(&error)
            )
        })
    }
}

/// Fetches the package-published skills of `packages`, by full name and
/// version, concurrently and in their order, writing nothing.
pub(crate) async fn fetch_published_skills(
    client: &RegistryClient,
    packages: &[(&str, &str)],
) -> Vec<FetchedPackageSkills> {
    futures::future::join_all(packages.iter().map(|(package, version)| {
        let short_name = package.strip_prefix("@lpm.dev/").unwrap_or(package);
        async move {
            let (response, refusal) = match fetch_package_skills(client, short_name, version).await
            {
                Ok(response) => (Ok(response), None),
                Err((warning, refusal)) => (Err(warning), refusal),
            };
            FetchedPackageSkills {
                short_name: short_name.to_owned(),
                version: (*version).to_owned(),
                response,
                refusal,
            }
        }
    }))
    .await
}

async fn fetch_package_skills(
    client: &RegistryClient,
    short_name: &str,
    version: &str,
) -> Result<
    lpm_registry::SkillsResponse,
    (
        String,
        Option<crate::commands::skills::package::SkillsUnavailable>,
    ),
> {
    let label = format!("@lpm.dev/{short_name}@{version}");
    let response = client
        .get_skills(short_name, Some(version))
        .await
        .map_err(|error| {
            (
                format!(
                    "package skills for {label} could not be fetched: {}; existing skills were kept",
                    crate::commands::skills::warning_detail(&error)
                ),
                None,
            )
        })?;
    crate::commands::skills::package::answers_for(&response, short_name, Some(version)).map_err(
        |error| {
            (
                format!(
                    "package skills for {label} were refused: {}; existing skills were kept",
                    crate::commands::skills::warning_detail(&error)
                ),
                None,
            )
        },
    )?;
    if let Some(reason) = crate::commands::skills::package::unavailable_reason(&response) {
        return Err((reason.message(&label), Some(reason)));
    }
    crate::commands::skills::package::validate(&response.skills).map_err(|error| {
        (
            format!(
                "package skills for {label} were refused: {}; existing skills were kept",
                crate::commands::skills::warning_detail(&error)
            ),
            None,
        )
    })?;
    Ok(response)
}
