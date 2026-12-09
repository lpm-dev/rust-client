//! A workspace member installed on its own links the workspace members it
//! depends on to their directories, where each resolves its own dependencies
//! from its own `node_modules`: the install puts those members' own installs
//! in place first. A member a package in an install's graph reaches (a
//! registry package's dependency or peer) is linked the same way, and gets
//! its own install once the installs that reached it finish.

use super::{
    InstallCompletion, InstallOmitPolicy, RecursiveInstallOptions, run_recursive_workspace_install,
};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

/// What the member's install passes on to its workspace members' installs.
#[derive(Clone)]
pub(super) struct MemberClosureOptions<'a> {
    pub(super) json_output: bool,
    pub(super) offline: bool,
    pub(super) frozen_lockfile: super::FrozenLockfileMode,
    pub(super) force: bool,
    pub(super) allow_new: bool,
    pub(super) strict_integrity: bool,
    pub(super) no_engine_strict: bool,
    pub(super) strict_peer_dependencies_override: Option<bool>,
    pub(super) linker_override: Option<lpm_linker::LinkerMode>,
    pub(super) lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference,
    pub(super) auto_build: bool,
    pub(super) script_policy_override: Option<crate::script_policy_config::ScriptPolicy>,
    pub(super) advisor_override: Option<String>,
    pub(super) min_release_age_override: Option<u64>,
    pub(super) min_release_age_exclude: &'a [String],
    pub(super) drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy,
    pub(super) verify_policy: crate::provenance_fetch::VerifyPolicy,
    pub(super) omit_policy: InstallOmitPolicy,
    pub(super) strict_sandbox: bool,
    pub(super) no_sandbox: bool,
    pub(super) verbose: bool,
}

impl MemberClosureOptions<'_> {
    /// The options of the members' installs: a filtered recursive install
    /// that reports without its summary, so a `--json` report stays the
    /// member's own.
    pub(super) fn recursive_options(self) -> RecursiveInstallOptions {
        RecursiveInstallOptions {
            json_output: self.json_output,
            emit_summary: false,
            offline: self.offline,
            frozen_lockfile: self.frozen_lockfile,
            force: self.force,
            allow_new: self.allow_new,
            strict_integrity: self.strict_integrity,
            no_engine_strict: self.no_engine_strict,
            strict_peer_dependencies_override: self.strict_peer_dependencies_override,
            linker_override: self.linker_override,
            lpm_skills_preference: self.lpm_skills_preference,
            no_security_summary: true,
            auto_build: self.auto_build,
            script_policy_override: self.script_policy_override,
            advisor_override: self.advisor_override,
            min_release_age_override: self.min_release_age_override,
            min_release_age_exclude: self.min_release_age_exclude.to_vec(),
            drift_ignore_policy: self.drift_ignore_policy,
            verify_policy: self.verify_policy,
            omit_policy: self.omit_policy,
            strict_sandbox: self.strict_sandbox,
            no_sandbox: self.no_sandbox,
            verbose: self.verbose,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
        }
    }
}

type MembersInstall<'a> = Pin<Box<dyn Future<Output = Result<(), LpmError>> + Send + 'a>>;

/// Install the workspace members `project_dir` links, transitively, when
/// `project_dir` is a workspace project installed outside a recursive
/// install: they resolve their own dependencies from their own
/// `node_modules`, which their own installs provide. With `--omit dev`, the
/// members' installs leave their dev dependencies out too.
pub(super) async fn install_workspace_dependency_members(
    client: &RegistryClient,
    project_dir: &Path,
    options: MemberClosureOptions<'_>,
) -> Result<(), LpmError> {
    if super::workspace::in_recursive_install() || super::experimental_resolver::benchmark_only() {
        return Ok(());
    }
    let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .ok()
        .flatten()
    else {
        return Ok(());
    };
    if !lpm_workspace::is_same_directory(&workspace.root, project_dir)
        && !lpm_workspace::workspace_declares_member(&workspace.root, project_dir)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
    {
        return Ok(());
    }
    let Some(names) = linked_member_names(project_dir, options.omit_policy) else {
        return Ok(());
    };
    install_members(client, &workspace.root, names, options.recursive_options()).await
}

/// Install the workspace members the installs that just finished linked
/// from their graphs and this command hasn't installed (see
/// [`super::workspace::note_graph_linked_members`]), until there are none.
pub(super) fn install_graph_linked_members<'a>(
    client: &'a RegistryClient,
    project_dir: &'a Path,
    options: &RecursiveInstallOptions,
) -> MembersInstall<'a> {
    let options = RecursiveInstallOptions {
        emit_summary: false,
        no_security_summary: true,
        audit_after_install: false,
        timing: false,
        ..options.clone()
    };
    Box::pin(async move {
        loop {
            let dirs = super::workspace::take_members_needing_install();
            if dirs.is_empty() || super::experimental_resolver::benchmark_only() {
                return Ok(());
            }
            let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
                .ok()
                .flatten()
            else {
                return Ok(());
            };
            let names = super::workspace::member_names_for_dirs(&workspace, &dirs)?;
            if names.is_empty() {
                return Ok(());
            }
            install_members(client, &workspace.root, names, options.clone()).await?;
        }
    })
}

/// Install the workspace members `names` and the members they depend on,
/// leaving members' dev dependencies out with `--omit dev`.
fn install_members<'a>(
    client: &'a RegistryClient,
    workspace_root: &'a Path,
    names: Vec<String>,
    options: RecursiveInstallOptions,
) -> MembersInstall<'a> {
    // Type-erased: the members' installs run this install pipeline again,
    // which would otherwise make its future type contain itself.
    Box::pin(async move {
        let (filters, filter_prod) = if options.omit_policy.dev {
            (Vec::new(), names)
        } else {
            (names, Vec::new())
        };
        let completion: InstallCompletion = run_recursive_workspace_install(
            client,
            workspace_root,
            &filters,
            &filter_prod,
            &[],
            &[],
            false,
            options,
        )
        .await?;
        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
    })
}

/// The names of the workspace members the install of `project_dir` links,
/// found as the install finds them (`workspace:`, a range a member's version
/// satisfies, a `file:` or `link:` path, an alias, an own peer), with the
/// members they link in turn; `None` when there are none. A manifest the
/// install can't read, or a reference it rejects, is left for the install
/// itself to report.
pub(super) fn linked_member_names(
    project_dir: &Path,
    omit_policy: InstallOmitPolicy,
) -> Option<Vec<String>> {
    let package = lpm_workspace::read_package_json(&project_dir.join("package.json")).ok()?;
    let mut deps = super::manifest_install_deps(&package);
    if omit_policy.dev {
        deps.retain(|name, _| {
            package.dependencies.contains_key(name)
                || package.optional_dependencies.contains_key(name)
        });
    }
    let context = super::workspace::prepare_workspace_install_context(
        project_dir,
        &package,
        &mut deps,
        false,
        omit_policy,
        true,
    )
    .ok()?;
    let mut members = context.workspace_member_deps;
    members.extend(context.own_workspace_peers.links);
    super::workspace::expand_workspace_member_deps_with_transitives(
        &mut members,
        &context.all_workspace_members,
    )
    .ok()?;
    let mut names: Vec<String> = members
        .into_iter()
        .filter(|member| !lpm_workspace::is_same_directory(&member.package_dir, project_dir))
        .map(|member| member.name)
        .collect();
    names.sort_unstable();
    names.dedup();
    (!names.is_empty()).then_some(names)
}
