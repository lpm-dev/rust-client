//! A workspace project an install links to its folder (a member, or the
//! root when it has a name) resolves its own dependencies from its own
//! `node_modules`, which its own install provides. An install of one project
//! installs the projects it links first. A project a package in an install's
//! graph reaches (a registry package's dependency or peer) is linked the
//! same way, and gets its own install once the command's installs finish;
//! its importer in `lpm.lock` records it, so the installs after that put it
//! in place first.

use super::workspace::{WorkspaceMemberLink, WorkspaceMemberLinks};
use super::{InstallCompletion, InstallOmitPolicy, RecursiveInstallOptions};
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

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
    pub(super) no_security_summary: bool,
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
    pub(super) audit_after_install: bool,
}

impl MemberClosureOptions<'_> {
    /// The options of the members' installs: a recursive install that
    /// reports without its summary, so a `--json` report stays the member's
    /// own, and that keeps the command's security summary and audit.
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
            no_security_summary: self.no_security_summary,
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
            audit_after_install: self.audit_after_install,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
        }
    }
}

/// The root's index in a [`WorkspaceLinkGraph`]; member `i` of the
/// workspace is `i + 1`.
pub(super) const ROOT: usize = 0;

/// The projects of a workspace, the root and the members, and the projects
/// each one's install links to their folders, found as that install finds
/// them: through its manifest, and through the rows of its `lpm.lock`
/// importer that packages in its graph reach. A project's links are found
/// once, when first asked for.
pub(super) struct WorkspaceLinkGraph<'w> {
    workspace: &'w lpm_workspace::Workspace,
    paths: Vec<PathBuf>,
    canonical: Vec<PathBuf>,
    /// Canonical package and publish directories, to their projects.
    by_dir: HashMap<PathBuf, usize>,
    all_members: Vec<WorkspaceMemberLink>,
    omit_policy: InstallOmitPolicy,
    links: Vec<Option<Vec<usize>>>,
    lockfile: Option<Option<Arc<lpm_lockfile::Lockfile>>>,
}

impl<'w> WorkspaceLinkGraph<'w> {
    /// The graph of `workspace` for installs that leave out what
    /// `omit_policy` omits.
    pub(super) fn new(
        workspace: &'w lpm_workspace::Workspace,
        omit_policy: InstallOmitPolicy,
    ) -> Result<Self, LpmError> {
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let all_members = super::workspace::all_workspace_members(Some(workspace))?;
        let mut paths = Vec::with_capacity(workspace.members.len() + 1);
        paths.push(workspace.root.clone());
        paths.extend(workspace.members.iter().map(|member| member.path.clone()));
        let canonical: Vec<PathBuf> = paths.iter().map(|path| canonicalize(path)).collect();
        let mut by_dir = HashMap::with_capacity(paths.len() * 2);
        for (id, dir) in canonical.iter().enumerate() {
            by_dir.insert(dir.clone(), id);
        }
        for member in &all_members {
            if member.source_dir == member.package_dir {
                continue;
            }
            if let Some(&id) = by_dir.get(&canonicalize(&member.package_dir)) {
                by_dir.entry(canonicalize(&member.source_dir)).or_insert(id);
            }
        }
        let project_count = paths.len();
        Ok(Self {
            workspace,
            paths,
            canonical,
            by_dir,
            all_members,
            omit_policy,
            links: vec![None; project_count],
            lockfile: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.paths.len()
    }

    /// The project whose package or publish directory is the canonical
    /// `dir`.
    pub(super) fn project_of(&self, dir: &Path) -> Option<usize> {
        self.by_dir.get(dir).copied()
    }

    /// The project's directory, as the workspace discovered it.
    pub(super) fn path(&self, id: usize) -> &Path {
        &self.paths[id]
    }

    pub(super) fn canonical(&self, id: usize) -> &Path {
        &self.canonical[id]
    }

    fn package(&self, id: usize) -> &lpm_workspace::PackageJson {
        match id.checked_sub(1) {
            None => &self.workspace.root_package,
            Some(member) => &self.workspace.members[member].package,
        }
    }

    /// The projects `id`'s install links to their folders.
    pub(super) fn links(&mut self, id: usize) -> &[usize] {
        if self.links[id].is_none() {
            let mut found = self.declared_links(id);
            found.extend(self.lockfile_links(id));
            found.sort_unstable();
            found.dedup();
            found.retain(|&other| other != id);
            self.links[id] = Some(found);
        }
        self.links[id].as_deref().unwrap_or_default()
    }

    /// The projects `id`'s manifest links, as the install extracts them. A
    /// manifest the install can't read, or a reference it rejects, is left
    /// for the install itself to report.
    fn declared_links(&self, id: usize) -> Vec<usize> {
        let package = self.package(id);
        let mut deps = super::manifest_install_deps(package);
        if self.omit_policy.dev {
            deps.retain(|name, _| {
                package.dependencies.contains_key(name)
                    || package.optional_dependencies.contains_key(name)
            });
        }
        let Ok(WorkspaceMemberLinks {
            mut member_deps,
            own_peers,
            ..
        }) = super::workspace::extract_workspace_member_links(
            &self.paths[id],
            package,
            &mut deps,
            Some(self.workspace),
            &self.all_members,
            self.omit_policy,
            true,
        )
        else {
            return Vec::new();
        };
        member_deps.extend(own_peers.links);
        if self.omit_policy.optional {
            super::workspace::filter_optional_workspace_member_links(&mut member_deps);
        }
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        member_deps
            .iter()
            .filter_map(|member| self.project_of(&canonicalize(&member.package_dir)))
            .collect()
    }

    /// The projects packages in `id`'s graph reach, as its importer in
    /// `lpm.lock` records them: the rows whose folder is a project's.
    fn lockfile_links(&mut self, id: usize) -> Vec<usize> {
        let root = &self.workspace.root;
        let union = self
            .lockfile
            .get_or_insert_with(|| {
                lpm_lockfile::Lockfile::read_shared(&root.join(lpm_lockfile::LOCKFILE_NAME)).ok()
            })
            .clone();
        let Some(union) = union else {
            return Vec::new();
        };
        let Ok(importer) = super::workspace_lockfile::importer_key(root, &self.paths[id]) else {
            return Vec::new();
        };
        let Ok(projection) = union.project_importer(&importer) else {
            return Vec::new();
        };
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        projection
            .packages
            .iter()
            .filter_map(|row| {
                let source = row.source.as_deref()?;
                let path = source
                    .strip_prefix("directory+")
                    .or_else(|| source.strip_prefix("link+"))?;
                self.project_of(&canonicalize(&self.paths[id].join(path)))
            })
            .collect()
    }

    /// The projects `starts` link, directly or through the projects they
    /// link, without `starts` themselves.
    pub(super) fn closure(&mut self, starts: &[usize]) -> Vec<usize> {
        let mut seen = vec![false; self.len()];
        let mut queue: VecDeque<usize> = VecDeque::with_capacity(starts.len());
        for &start in starts {
            if !seen[start] {
                seen[start] = true;
                queue.push_back(start);
            }
        }
        let mut reached = Vec::new();
        while let Some(id) = queue.pop_front() {
            for index in 0..self.links(id).len() {
                let next = self.links(id)[index];
                if !seen[next] {
                    seen[next] = true;
                    reached.push(next);
                    queue.push_back(next);
                }
            }
        }
        reached
    }
}

type MembersInstall<'a> = Pin<Box<dyn Future<Output = Result<(), LpmError>> + Send + 'a>>;

/// Install the workspace projects `project_dir` links, transitively, when
/// `project_dir` is a workspace project installed outside a recursive
/// install: they resolve their own dependencies from their own
/// `node_modules`, which their own installs provide.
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
    let omit_policy = options.omit_policy;
    let dirs = crate::workspace_discovery_cache::scope_discovery(
        project_dir,
        Some(Arc::clone(&workspace)),
        async {
            let mut graph = WorkspaceLinkGraph::new(&workspace, omit_policy)?;
            let project = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
            let Some(id) = graph.project_of(&project) else {
                return Ok::<_, LpmError>(Vec::new());
            };
            Ok(graph
                .closure(&[id])
                .into_iter()
                .map(|id| graph.path(id).to_path_buf())
                .collect())
        },
    )
    .await?;
    install_projects(client, &workspace.root, dirs, options.recursive_options()).await
}

/// Install the workspace projects the command's installs linked from their
/// graphs and the command hasn't installed (see
/// [`super::workspace::note_graph_linked_members`]), with the projects they
/// link, until there are none.
pub(super) fn install_graph_linked_members<'a>(
    client: &'a RegistryClient,
    project_dir: &'a Path,
    options: &RecursiveInstallOptions,
) -> MembersInstall<'a> {
    let options = RecursiveInstallOptions {
        emit_summary: false,
        timing: false,
        ..options.clone()
    };
    Box::pin(async move {
        loop {
            let reached = super::workspace::take_graph_linked_member_dirs();
            if reached.is_empty() || super::experimental_resolver::benchmark_only() {
                return Ok(());
            }
            let Some(workspace) = crate::workspace_discovery_cache::discover_workspace(project_dir)
                .ok()
                .flatten()
            else {
                return Ok(());
            };
            let omit_policy = options.omit_policy;
            let dirs = crate::workspace_discovery_cache::scope_discovery(
                project_dir,
                Some(Arc::clone(&workspace)),
                async {
                    let mut graph = WorkspaceLinkGraph::new(&workspace, omit_policy)?;
                    let mut starts: Vec<usize> = reached
                        .iter()
                        .filter_map(|dir| graph.project_of(dir))
                        .collect();
                    starts.sort_unstable();
                    starts.dedup();
                    let mut projects = starts.clone();
                    projects.extend(graph.closure(&starts));
                    projects.retain(|&id| {
                        !super::workspace::project_installed_by_command(graph.canonical(id))
                    });
                    Ok::<_, LpmError>(
                        projects
                            .into_iter()
                            .map(|id| graph.path(id).to_path_buf())
                            .collect::<Vec<_>>(),
                    )
                },
            )
            .await?;
            install_projects(client, &workspace.root, dirs, options.clone()).await?;
        }
    })
}

/// Install the workspace projects at `dirs` the command hasn't installed,
/// in the order their links need, as one recursive install that reports
/// nothing of its own.
fn install_projects<'a>(
    client: &'a RegistryClient,
    workspace_root: &'a Path,
    dirs: Vec<PathBuf>,
    options: RecursiveInstallOptions,
) -> MembersInstall<'a> {
    // Type-erased: the projects' installs run this install pipeline again,
    // which would otherwise make its future type contain itself.
    Box::pin(async move {
        if dirs.is_empty() {
            return Ok(());
        }
        let _serial = super::workspace::LINKED_MEMBER_INSTALLS.lock().await;
        let canonicalize = crate::workspace_discovery_cache::canonicalize_or_original;
        let dirs: Vec<PathBuf> = dirs
            .into_iter()
            .filter(|dir| !super::workspace::project_installed_by_command(&canonicalize(dir)))
            .collect();
        if dirs.is_empty() {
            return Ok(());
        }
        for dir in &dirs {
            super::workspace::note_installed_project(dir);
        }
        let completion: InstallCompletion = super::recursive::run_workspace_install_for_projects(
            client,
            workspace_root,
            &dirs,
            options,
        )
        .await?;
        completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
    })
}
