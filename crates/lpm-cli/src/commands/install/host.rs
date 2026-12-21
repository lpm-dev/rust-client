//! Cold-domain host callbacks injected by `lpm-cli` into the hot install core:
//! audit-after-install summaries, release-transaction guards, skills/dependency
//! skills reconciliation, and Swift/Xcode package installation.

use super::{InstallCompletion, InstallOmitPolicy};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::OnceLock;

/// Opaque audit-after-install summary returned by [`InstallHost::run_audit_install_summary`].
pub struct InstallAuditSummary {
    pub json: serde_json::Value,
    print_fn: Box<dyn Fn(bool) + Send + Sync>,
}

impl InstallAuditSummary {
    pub fn new(json: serde_json::Value, print_fn: impl Fn(bool) + Send + Sync + 'static) -> Self {
        Self {
            json,
            print_fn: Box::new(print_fn),
        }
    }

    pub fn print(&self, show_audit_follow_up: bool) {
        (self.print_fn)(show_audit_follow_up);
    }
}

/// Request payload for [`InstallHost::install_project_skills`].
pub struct ProjectSkillsRequest<'a> {
    pub client: Result<&'a RegistryClient, String>,
    pub project_dir: &'a Path,
    pub dependencies: &'a [(&'a str, &'a str)],
    pub direct: &'a BTreeSet<&'a str>,
    pub package_skills: bool,
    pub managed_skills: bool,
    pub json_output: bool,
}

/// Opaque dependency-skills reconciliation report returned by
/// [`InstallHost::reconcile_dependency_skills`].
#[derive(Default)]
pub struct InstallDependencySkillsReport {
    pub json_block: Option<serde_json::Value>,
    pub warnings: Vec<String>,
    print_fn: Option<Box<dyn Fn() + Send + Sync>>,
}

impl InstallDependencySkillsReport {
    pub fn new(
        json_block: Option<serde_json::Value>,
        warnings: Vec<String>,
        print_fn: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            json_block,
            warnings,
            print_fn: Some(Box::new(print_fn)),
        }
    }

    pub fn attach_to_json(&self, report: &mut serde_json::Value) {
        if let Some(block) = &self.json_block {
            report["dependency_skills"] = block.clone();
        }
        if self.warnings.is_empty() {
            return;
        }
        let warnings = self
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

    pub fn print(&self) {
        if let Some(print_fn) = &self.print_fn {
            print_fn();
        }
    }
}

/// A requested `@lpm.dev/*` package routed to Swift installation.
pub struct RoutedSwiftPackage {
    pub name: lpm_common::PackageName,
    pub version: String,
    pub metadata: lpm_registry::VersionMetadata,
    pub intent: crate::save_spec::UserSaveIntent,
}

#[derive(Clone, Copy)]
pub struct SwiftBatchInstallOptions<'a> {
    pub save_flags: crate::save_spec::SaveFlags,
    pub yes: bool,
    pub force: bool,
    pub json_output: bool,
    pub audit_after_install: bool,
    pub client: &'a RegistryClient,
    pub before_cutoff_nanos: Option<i128>,
}

pub struct SwiftSingleInstallOutcome {
    pub transaction: crate::manifest_tx::ManifestTransaction,
    pub report: serde_json::Value,
    pub completion: InstallCompletion,
}

pub struct SwiftWorkspaceInstallOutcome {
    pub transaction: crate::manifest_tx::ManifestTransaction,
    pub reports: Vec<serde_json::Value>,
    pub completion: InstallCompletion,
}

pub trait InstallHost: Send + Sync {
    fn run_audit_install_summary<'a>(
        &'a self,
        client: &'a RegistryClient,
        project_dir: &'a Path,
        store_version: lpm_store::StoreVersion,
    ) -> Pin<Box<dyn Future<Output = Result<Option<InstallAuditSummary>, LpmError>> + Send + 'a>>;

    fn ensure_no_pending_release_transaction(&self, workspace_root: &Path) -> Result<(), LpmError>;

    fn skills_ready_for_sync_noop(
        &self,
        project_dir: &Path,
        package_json: &str,
        global: &lpm_cli_config::GlobalConfig,
        importers: &[PathBuf],
    ) -> bool;

    fn package_skill_version_is_materialized(
        &self,
        project_dir: &Path,
        name: &str,
        version: &str,
    ) -> bool;

    fn install_project_skills<'a>(
        &'a self,
        input: ProjectSkillsRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + 'a>>;

    fn reconcile_dependency_skills(
        &self,
        project_dir: &Path,
        preference: crate::lpm_skills_config::LpmSkillsPreference,
        omitted: InstallOmitPolicy,
        offline: bool,
    ) -> InstallDependencySkillsReport;

    fn print_unlinked_skill_hints(
        &self,
        project_dir: &Path,
        requested: &[&str],
        preference: crate::lpm_skills_config::LpmSkillsPreference,
    );

    fn validate_swift_requirement(
        &self,
        intent: &crate::save_spec::UserSaveIntent,
        resolved_version: &str,
        save_flags: crate::save_spec::SaveFlags,
        before_cutoff_nanos: Option<i128>,
    ) -> Result<(), LpmError>;

    fn install_swift_in_project<'a>(
        &'a self,
        project_dir: &'a Path,
        packages: &'a [RoutedSwiftPackage],
        options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftSingleInstallOutcome, LpmError>> + Send + 'a>>;

    fn install_swift_in_workspace_targets<'a>(
        &'a self,
        cwd: &'a Path,
        member_manifests: &'a [PathBuf],
        packages: &'a [RoutedSwiftPackage],
        options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftWorkspaceInstallOutcome, LpmError>> + Send + 'a>>;
}

struct NoopInstallHost;

impl InstallHost for NoopInstallHost {
    fn run_audit_install_summary<'a>(
        &'a self,
        _client: &'a RegistryClient,
        _project_dir: &'a Path,
        _store_version: lpm_store::StoreVersion,
    ) -> Pin<Box<dyn Future<Output = Result<Option<InstallAuditSummary>, LpmError>> + Send + 'a>>
    {
        Box::pin(async { Ok(None) })
    }

    fn ensure_no_pending_release_transaction(
        &self,
        _workspace_root: &Path,
    ) -> Result<(), LpmError> {
        Ok(())
    }

    fn skills_ready_for_sync_noop(
        &self,
        _project_dir: &Path,
        _package_json: &str,
        _global: &lpm_cli_config::GlobalConfig,
        _importers: &[PathBuf],
    ) -> bool {
        true
    }

    fn package_skill_version_is_materialized(
        &self,
        _project_dir: &Path,
        _name: &str,
        _version: &str,
    ) -> bool {
        true
    }

    fn install_project_skills<'a>(
        &'a self,
        _input: ProjectSkillsRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + 'a>> {
        Box::pin(async { Vec::new() })
    }

    fn reconcile_dependency_skills(
        &self,
        _project_dir: &Path,
        _preference: crate::lpm_skills_config::LpmSkillsPreference,
        _omitted: InstallOmitPolicy,
        _offline: bool,
    ) -> InstallDependencySkillsReport {
        InstallDependencySkillsReport::default()
    }

    fn print_unlinked_skill_hints(
        &self,
        _project_dir: &Path,
        _requested: &[&str],
        _preference: crate::lpm_skills_config::LpmSkillsPreference,
    ) {
    }

    fn validate_swift_requirement(
        &self,
        _intent: &crate::save_spec::UserSaveIntent,
        _resolved_version: &str,
        _save_flags: crate::save_spec::SaveFlags,
        _before_cutoff_nanos: Option<i128>,
    ) -> Result<(), LpmError> {
        Err(LpmError::Swift(
            "Swift package installation is unavailable without a CLI install host".into(),
        ))
    }

    fn install_swift_in_project<'a>(
        &'a self,
        _project_dir: &'a Path,
        _packages: &'a [RoutedSwiftPackage],
        _options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftSingleInstallOutcome, LpmError>> + Send + 'a>>
    {
        Box::pin(async {
            Err(LpmError::Swift(
                "Swift package installation is unavailable without a CLI install host".into(),
            ))
        })
    }

    fn install_swift_in_workspace_targets<'a>(
        &'a self,
        _cwd: &'a Path,
        _member_manifests: &'a [PathBuf],
        _packages: &'a [RoutedSwiftPackage],
        _options: SwiftBatchInstallOptions<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SwiftWorkspaceInstallOutcome, LpmError>> + Send + 'a>>
    {
        Box::pin(async {
            Err(LpmError::Swift(
                "Swift package installation is unavailable without a CLI install host".into(),
            ))
        })
    }
}

static NOOP_INSTALL_HOST: NoopInstallHost = NoopInstallHost;
static INSTALL_HOST: OnceLock<&'static dyn InstallHost> = OnceLock::new();

pub fn register_install_host(host: &'static dyn InstallHost) {
    let _ = INSTALL_HOST.set(host);
}

pub fn install_host() -> &'static dyn InstallHost {
    INSTALL_HOST.get().copied().unwrap_or(&NOOP_INSTALL_HOST)
}
