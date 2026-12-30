//! Cold-domain host callbacks injected by `lpm-cli` into the hot install core:
//! audit-after-install summaries, release-transaction guards, skills/dependency
//! skills reconciliation, and Swift/Xcode package installation.

use super::accounting::InstallRequestClient;
use super::{InstallCompletion, InstallOmitPolicy};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::OnceLock;

/// Trait-object backing for [`InstallAuditSummary`] so JSON serialization is
/// deferred until JSON output is requested.
pub trait AuditSummaryOps: Send + Sync {
    fn to_json(&self) -> serde_json::Value;
    fn print(&self, show_audit_follow_up: bool);
}

/// Opaque audit-after-install summary returned by [`InstallHost::run_audit_install_summary`].
pub struct InstallAuditSummary {
    inner: Box<dyn AuditSummaryOps>,
}

impl InstallAuditSummary {
    pub fn new(inner: impl AuditSummaryOps + 'static) -> Self {
        Self {
            inner: Box::new(inner),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        self.inner.to_json()
    }

    pub fn print(&self, show_audit_follow_up: bool) {
        self.inner.print(show_audit_follow_up);
    }
}

/// Request payload for [`InstallHost::install_project_skills`].
pub struct ProjectSkillsRequest<'a> {
    pub client: &'a (dyn InstallRequestClient + Sync),
    pub project_dir: &'a Path,
    pub dependencies: &'a [(&'a str, &'a str)],
    pub direct: &'a BTreeSet<&'a str>,
    pub package_skills: bool,
    pub managed_skills: bool,
    pub json_output: bool,
}

/// Trait-object backing for [`InstallDependencySkillsReport`] so JSON block
/// construction and warning merging stay single-sourced and deferred until
/// JSON output is emitted.
pub trait DependencySkillsReportOps: Send + Sync {
    fn attach_to_json(&self, report: &mut serde_json::Value);
    fn print(&self);
}

/// Opaque dependency-skills reconciliation report returned by
/// [`InstallHost::reconcile_dependency_skills`].
#[derive(Default)]
pub struct InstallDependencySkillsReport {
    inner: Option<Box<dyn DependencySkillsReportOps>>,
}

impl InstallDependencySkillsReport {
    pub fn new(inner: impl DependencySkillsReportOps + 'static) -> Self {
        Self {
            inner: Some(Box::new(inner)),
        }
    }

    pub fn attach_to_json(&self, report: &mut serde_json::Value) {
        if let Some(inner) = &self.inner {
            inner.attach_to_json(report);
        }
    }

    pub fn print(&self) {
        if let Some(inner) = &self.inner {
            inner.print();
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

#[must_use = "commit the Swift manifest edits once the install succeeds"]
pub struct SwiftSingleInstallOutcome {
    pub transaction: crate::manifest_tx::ManifestTransaction,
    pub report: serde_json::Value,
    pub completion: InstallCompletion,
}

#[must_use = "commit the Swift manifest edits once the install succeeds"]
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

    fn ensure_no_pending_release_transaction_for_install(
        &self,
        workspace_root: &Path,
        holds_install_lock: bool,
    ) -> Result<(), LpmError> {
        let _ = holds_install_lock;
        self.ensure_no_pending_release_transaction(workspace_root)
    }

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
        #[cfg(test)]
        {
            Ok(())
        }
        #[cfg(not(test))]
        {
            Err(LpmError::Config(
                "install host is not registered: cannot verify pending release transactions"
                    .to_string(),
            ))
        }
    }

    fn skills_ready_for_sync_noop(
        &self,
        _project_dir: &Path,
        _package_json: &str,
        _global: &lpm_cli_config::GlobalConfig,
        _importers: &[PathBuf],
    ) -> bool {
        cfg!(test)
    }

    fn package_skill_version_is_materialized(
        &self,
        _project_dir: &Path,
        _name: &str,
        _version: &str,
    ) -> bool {
        cfg!(test)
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
static INSTALL_HOST: OnceLock<(&'static dyn InstallHost, std::any::TypeId)> = OnceLock::new();

pub fn register_install_host<H: InstallHost + 'static>(host: &'static H) {
    let type_id = std::any::TypeId::of::<H>();
    if INSTALL_HOST.set((host, type_id)).is_err()
        && let Some((existing, existing_type)) = INSTALL_HOST.get().copied()
    {
        debug_assert!(
            existing_type == type_id && std::ptr::addr_eq(existing, host),
            "conflicting InstallHost registered"
        );
    }
}

pub fn install_host() -> &'static dyn InstallHost {
    INSTALL_HOST
        .get()
        .map_or(&NOOP_INSTALL_HOST, |(host, _)| *host)
}
