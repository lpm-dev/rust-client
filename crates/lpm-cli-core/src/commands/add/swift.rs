use super::{AddRequest, run_locked};
use crate::commands::install::FirewallBypassReport;
use crate::output;
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_registry::{RegistryClient, VersionMetadata};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Default)]
pub(super) struct SwiftTraversal {
    resolved: HashMap<String, String>,
    warnings: Vec<String>,
    warning_details: Vec<serde_json::Value>,
    pub(super) preview: super::preview::PreviewState,
    firewall_bypass_report: Arc<FirewallBypassReport>,
}

impl SwiftTraversal {
    /// Resets per-target warnings and firewall bypass reporting while keeping
    /// the cross-target version-resolution map and dry-run preview state.
    pub(super) fn begin_root_target(&mut self) {
        self.warnings.clear();
        self.warning_details.clear();
        self.firewall_bypass_report = Arc::new(FirewallBypassReport::default());
    }

    /// What LPM Firewall bypass rules let through in every install the
    /// traversal runs, so the root `add` reports its source dependencies'
    /// installs too.
    pub(super) fn firewall_bypass_report(&self) -> Arc<FirewallBypassReport> {
        Arc::clone(&self.firewall_bypass_report)
    }

    /// Records an explicit top-level target's resolved version so later
    /// recursive Swift dependencies cannot silently select a conflicting
    /// version, without suppressing explicit top-level delivery.
    pub(super) fn record_explicit_resolution(
        &mut self,
        package: &str,
        version: &str,
    ) -> Result<(), LpmError> {
        let Some(existing) = self.resolved.get(package) else {
            self.resolved
                .insert(package.to_string(), version.to_string());
            return Ok(());
        };
        if existing == version {
            return Ok(());
        }
        Err(LpmError::SourcePackage(format!(
            "Swift source dependency '{}' resolved to incompatible versions '{}' and '{}'",
            sanitize_terminal_inline(package),
            sanitize_terminal_inline(existing),
            sanitize_terminal_inline(version)
        )))
    }

    pub(super) fn record_swift_dependency(
        &mut self,
        package: &str,
        version: &str,
    ) -> Result<bool, LpmError> {
        let Some(existing) = self.resolved.get(package) else {
            self.resolved
                .insert(package.to_string(), version.to_string());
            return Ok(true);
        };
        if existing == version {
            return Ok(false);
        }
        Err(LpmError::SourcePackage(format!(
            "Swift source dependency '{}' resolved to incompatible versions '{}' and '{}'",
            sanitize_terminal_inline(package),
            sanitize_terminal_inline(existing),
            sanitize_terminal_inline(version)
        )))
    }

    fn already_satisfies(&self, package: &str, range: &str) -> Result<bool, LpmError> {
        let Some(version) = self.resolved.get(package) else {
            return Ok(false);
        };
        let requirement = lpm_semver::VersionReq::parse(range).map_err(|_| {
            LpmError::InvalidVersionRange(format!(
                "invalid Swift source dependency range '{}' for '{}'",
                sanitize_terminal_inline(range),
                sanitize_terminal_inline(package)
            ))
        })?;
        let resolved = lpm_semver::Version::parse(version).map_err(|_| {
            LpmError::Registry(format!(
                "invalid resolved Swift source dependency version '{}' for '{}'",
                sanitize_terminal_inline(version),
                sanitize_terminal_inline(package)
            ))
        })?;
        if requirement.matches(&resolved) {
            return Ok(true);
        }
        Err(LpmError::SourcePackage(format!(
            "Swift source dependency '{}' requires '{}', but the source graph already selected '{}'",
            sanitize_terminal_inline(package),
            sanitize_terminal_inline(range),
            sanitize_terminal_inline(version)
        )))
    }

    pub(super) fn push_warning(&mut self, warning: String) {
        self.warnings.push(warning);
    }

    pub(super) fn push_warning_details(&mut self, details: Vec<serde_json::Value>) {
        self.warning_details.extend(details);
    }

    /// The warnings given so far, leaving none.
    pub(super) fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    pub(super) fn take_warning_details(&mut self) -> Vec<serde_json::Value> {
        std::mem::take(&mut self.warning_details)
    }
}

pub(super) struct SwiftDepsOutcome {
    pub(super) completion: crate::commands::install::InstallCompletion,
    pub(super) needs_skill_reconciliation: bool,
    pub(super) merge_conflicts: Vec<String>,
}

/// For Swift packages: recursively install LPM dependencies.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_swift_lpm_deps(
    client: &RegistryClient,
    project_dir: &Path,
    project_ctx: &super::ProjectAddContext,
    ver_meta: &VersionMetadata,
    yes: bool,
    json_output: bool,
    force: bool,
    dry_run: bool,
    no_install_deps: bool,
    skills: crate::lpm_skills_config::LpmSkillsPreference,
    no_engine_strict: bool,
    update_options: super::AddUpdateOptions,
    traversal: &mut SwiftTraversal,
) -> Result<SwiftDepsOutcome, LpmError> {
    let mut completion = crate::commands::install::InstallCompletion::confirmed();
    let mut needs_skill_reconciliation = false;
    let mut merge_conflicts = Vec::new();
    // Check versionMeta for swift manifest dependencies
    // These are in the version's metadata, not in lpm.config.json
    let deps = &ver_meta.dependencies;
    if deps.is_empty() {
        return Ok(SwiftDepsOutcome {
            completion,
            needs_skill_reconciliation,
            merge_conflicts,
        });
    }

    // Filter to LPM deps only
    let lpm_deps: Vec<(&String, &String)> = deps
        .iter()
        .filter(|(name, _)| name.starts_with("@lpm.dev/"))
        .collect();

    if lpm_deps.is_empty() {
        return Ok(SwiftDepsOutcome {
            completion,
            needs_skill_reconciliation,
            merge_conflicts,
        });
    }

    if !json_output {
        output::info(&format!(
            "This package has {} LPM dependencies -- installing recursively",
            lpm_deps.len()
        ));
    }

    for (dep_name, dep_range) in &lpm_deps {
        if traversal.already_satisfies(dep_name, dep_range)? {
            continue;
        }
        if !json_output {
            output::info(&format!(
                "  Adding dependency: {}@{}",
                sanitize_terminal_inline(dep_name),
                sanitize_terminal_inline(dep_range)
            ));
        }
        let outcome = Box::pin(run_locked(
            client,
            project_dir,
            project_ctx,
            AddRequest::SwiftDependency {
                name: dep_name,
                range: dep_range,
            },
            None,
            yes,
            json_output,
            force,
            dry_run,
            no_install_deps,
            skills,
            no_engine_strict,
            None,
            None,
            traversal,
            super::JsonOutputMode::Suppress,
            false,
            false,
            false,
            update_options,
        ))
        .await?;
        completion.merge(outcome.completion);
        needs_skill_reconciliation |= outcome.needs_skill_reconciliation;
        merge_conflicts.extend(outcome.merge_conflicts);
    }

    Ok(SwiftDepsOutcome {
        completion,
        needs_skill_reconciliation,
        merge_conflicts,
    })
}
